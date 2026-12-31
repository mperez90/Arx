"""Arx · `arx account` — las cuentas desde la terminal (rc14). Ver arx/accounts.py y DevelopDocs/diseno-cuentas-rc14.md.

    arx account                         las cuentas, sus roles y permisos, y quién es el superadmin
    arx account init <nombre>           crear el superadmin (instalación nueva, o al migrar desde la palabra)
    arx account invite <nombre> --role admin|subadmin|operator [--perms read,operate,…] [--display «…»]
    arx account enroll <nombre>         la persona invitada completa su alta (código, clave, autenticador, semilla)
    arx account remove <nombre>         borrar una cuenta por debajo
    arx account perms <nombre> <permisos>
    arx account custodian <nombre> on|off   quién puede firmar lo que sale de custodia (solo el superadmin)
    arx account passwd                  cambiar tu clave
    arx account transfer <admin>        ofrecer el puesto de superadmin; quien lo recibe: arx account accept
    arx account claim | veto            sucesión de emergencia (dos admins, 72 h) y su veto
    arx account recover <nombre>        con la semilla y root en el servidor: clave, autenticador y semilla nuevos
    arx account reopen <nombre> [canal] reabrir un canal cerrado para esa cuenta por intentos fallidos (0.1.2)
    arx account key [list|add|remove]   las llaves de tu cuenta: el factor cuyo secreto no está en el servidor (0.1.2)
"""
from __future__ import annotations

import argparse
import os
import secrets
import subprocess
import sys

from arx import accounts, config, runcmd, totp
from arx.i18n import tr


def _say_strict() -> None:
    """Tras la salida con las 12 palabras: si el gate rige lo más estricto (su configuración sin avalar porque su estado
    no se pudo creer), lo crítico pide una llave; se dice aquí mismo, con cómo salir de ahí."""
    try:
        from arx.modules import selfprotect
        st = selfprotect.ask_gate({"op": "status"}, timeout=3.0) or {}
    except Exception:  # noqa: BLE001 - sin gate, nada que decir
        return
    if st.get("config_unknown"):
        print("⚠ " + tr("Arx's configuration is {note}", note=selfprotect.strict_note()))


def register(sub) -> None:
    p = sub.add_parser("account", help=tr("the Arx accounts: superadmin, admins and subadmins"))
    s = p.add_subparsers(dest="account_cmd")
    s.add_parser("list", help=tr("the accounts, their roles and permissions"))
    i = s.add_parser("init", help=tr("create the superadmin (a new install, or moving on from the authorization word)"))
    i.add_argument("name")
    i.add_argument("--display", default="")
    i.add_argument("--start-over", dest="start_over", action="store_true",
                   help=tr("this server had Arx accounts and nobody has the superadmin's 12 words: start over "
                           "(critical, told on every channel)"))
    v = s.add_parser("invite", help=tr("invite someone as admin, subadmin or operator: they choose their own key"))
    v.add_argument("name")
    v.add_argument("--role", required=True, choices=["admin", "subadmin", "operator"])
    v.add_argument("--perms", default="read", help=tr("for a subadmin: read, operate, decide, maintain, configure, "
                                                      "window (an operator always has read and window)"))
    v.add_argument("--display", default="")
    e = s.add_parser("enroll", help=tr("complete your enrollment with the code you were given"))
    e.add_argument("name")
    r = s.add_parser("remove", help=tr("remove an account below yours"))
    r.add_argument("name")
    pe = s.add_parser("perms", help=tr("change a subadmin's permissions"))
    pe.add_argument("name")
    pe.add_argument("perms", help=tr("comma-separated: read, operate, decide, maintain, configure"))
    cu = s.add_parser("custodian", help=tr("say who can sign what comes out of custody (only the superadmin)"))
    cu.add_argument("name")
    cu.add_argument("state", choices=["on", "off"])
    s.add_parser("passwd", help=tr("change your security key"))
    t = s.add_parser("transfer", help=tr("offer the superadmin role to an admin"))
    t.add_argument("name")
    s.add_parser("accept", help=tr("accept the superadmin role you were offered"))
    s.add_parser("claim", help=tr("emergency: ask for the superadmin role (two admins, 72 h, it can be vetoed)"))
    s.add_parser("veto", help=tr("the superadmin vetoes an emergency claim"))
    s.add_parser("bind", help=tr("this session's account of the server is yours: from the chat it is never contained "
                                 "by default"))
    rc = s.add_parser("recover", help=tr("with your 12 recovery words and root on this server: a new key, code and words"))
    rc.add_argument("name")
    k = s.add_parser("key", help=tr("your account's keys (an SSH or FIDO2 key): the factor whose secret is not on the "
                                    "server"))
    k.add_argument("action", nargs="?", default="list", choices=["list", "add", "remove"])
    k.add_argument("id", nargs="?", help=tr("remove: the id of the key"))
    k.add_argument("--key", help=tr("the public key line (ssh-ed25519 AAAA… or sk-ssh-ed25519@openssh.com AAAA…)"))
    k.add_argument("--key-file", help=tr("a .pub file"))
    k.add_argument("--label", default="", help=tr("a name for it (laptop, yubikey…)"))
    k.add_argument("--pin", action="store_true",
                   help=tr("a FIDO2 key made with -O verify-required: every signature must carry its PIN"))
    ro = s.add_parser("reopen", help=tr("reopen a channel closed for an account after too many failed attempts"))
    ro.add_argument("name")
    ro.add_argument("channel", nargs="?", help=tr("telegram, console or remote; without it, every channel"))
    ch = s.add_parser("channel", help=tr("which account Telegram or the web console act as (a dedicated subadmin; "
                                         "with none, the channel only reads and hardens)"))
    ch.add_argument("channel", choices=list(accounts.CHANNELS))
    ch.add_argument("name", nargs="?", help=tr("the account; without it, shows the current one"))
    ch.add_argument("--person", metavar="ID", help=tr("one person: for telegram, their Telegram user id (orders from a "
                                                       "group); for console, the name of their passkey on the console "
                                                       "(arx console person add)"))
    ch.add_argument("--remove", action="store_true", help=tr("undo the link"))


# ── preguntas ────────────────────────────────────────────────────────────────
def _ask(prompt: str) -> str:
    try:
        return input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        return ""


def _new_key(name: str) -> str | None:
    for _ in range(3):
        k1 = config.read_word(tr("New security key (12-128 characters; a phrase is fine): "))
        problem = accounts.password_problem(k1, name)
        if problem:
            print("⚠ " + problem)
            continue
        if config.read_word(tr("Repeat it: ")) != k1:
            print("⚠ " + tr("they do not match"))
            continue
        return k1
    return None


_LAST: list = []   # las credenciales de quien actúa, para que la autoprotección adopte el cambio (rc14, B1)


def _actor(prompt_name: str | None = None) -> str | None:
    """Quién actúa: su cuenta, su clave y su segundo factor (no se mira ningún permiso: eso lo decide cada operación).
    0.1.2 (01-H1): gestionar cuentas es de lo crítico: una cuenta con llaves firma con una; las demás, su código."""
    name = prompt_name or os.environ.get("ARX_ACCOUNT") or _ask(tr("Arx account: "))
    a = accounts.load()["accounts"].get(name)
    key = config.read_word(tr("Security key: "))
    problem, typed = accounts.second_factor(name, a, key, "accounts", f"account {_CMD[0]}", _ask)
    if problem:
        print("⛔ " + problem)
        return None
    _LAST[:] = [name, key, typed.get("code")]
    return name


_CMD = ["manage"]


def _key_cmd(args, actor: str) -> tuple[bool, str]:
    """`arx account key add|remove` para la cuenta que ya se autenticó."""
    if args.action == "remove":
        if not args.id:
            return False, tr("say which key:  arx account key remove <id>  (arx account key lists them)")
        return accounts.key_remove(actor, args.id)
    line = args.key
    if args.key_file:
        try:
            with open(args.key_file, encoding="utf-8", newline="\n") as f:
                line = f.readline()
        except OSError as e:
            return False, tr("cannot read {f}: {e}", f=args.key_file, e=type(e).__name__)
    if not line:
        print(tr("Paste the PUBLIC key (the line of your .pub file: ssh-ed25519 AAAA… or sk-ssh-ed25519@openssh.com "
                 "AAAA…). To make one:  ssh-keygen -t ed25519-sk -O verify-required  (a FIDO2 key)  ·  ssh-keygen -t "
                 "ed25519  (a key file, with a passphrase)"))
        line = _ask(tr("Public key: "))
    k, why = accounts.parse_key(line)
    if k is None:
        return False, why
    # la prueba: una firma hecha AHORA con esa llave. Quien no sabe firmar con ella no la da de alta (y no se queda
    # fuera después), y quien pega la llave pública de otro tampoco
    ch = accounts.challenge(actor, "accounts", "key add")
    print(tr("Prove you hold that key: sign this with it on your computer."))
    probe = {"keys": [{"id": "new", "blob": k["blob"], "pin": bool(args.pin)}]}
    sig = accounts.sign_flow(probe, ch["text"], _ask)
    ok, why, _kid = accounts.check_signature(probe, ch["text"], sig)
    if not ok:
        return False, tr("that signature is not from that key for this challenge ({why}): nothing was enrolled", why=why)
    ok, res = accounts.key_add(actor, line, args.label, args.pin)
    if not ok:
        return False, res
    return True, tr("key {id} enrolled ({type}). From now on, what is critical for {name} (opening self-protection, the "
                    "configuration, the accounts, removing or downgrading Arx) asks for your security key and a "
                    "signature from one of your keys instead of the 6-digit code. Enroll a second key as a spare.",
                    id=res, type=k["type"], name=actor)


def _refresh_gate() -> None:
    """Tras cambiar cuentas: la autoprotección en marcha adopta el cambio con las credenciales de quien lo hizo (las de
    su foto). Lo que se quita ya lo respeta en el acto; esto es para lo que se añade o cambia de clave."""
    # 0.1.2 (01-H2): cada operación de cuentas se lo anuncia al gate con el pase de quien la hizo (accounts.announce)
    # y el gate adopta lo que esa cuenta puede cambiar. Aquí ya no queda nada que hacer.
    return


QR_TIMEOUT_S = 10


def show_totp(name: str, secret: str) -> None:
    """El alta en el autenticador: un QR en la terminal si hay qrencode; si no, la clave en grupos y el enlace."""
    import socket
    uri = totp.uri(secret, f"{name}@{socket.gethostname()}")
    print(tr("\nAdd this account to your authenticator app (Google Authenticator, Microsoft Authenticator…):"))
    if runcmd.tool("qrencode") and sys.stdout.isatty():
        try:   # el QR es una ayuda: la clave y el enlace salen igual. El enlace, por la entrada estándar: en la línea
            # de órdenes lo vería cualquiera en /proc/<pid>/cmdline (y auditd lo guardaría)
            runcmd.run(["qrencode", "-t", "ANSIUTF8"], input=uri.encode("utf-8"), check=False, timeout=QR_TIMEOUT_S)
        except (OSError, subprocess.TimeoutExpired):
            pass
    print(tr("  Key to type by hand: {k}", k=" ".join(secret[i:i + 4] for i in range(0, len(secret), 4))))
    print(tr("  Or this link: {u}", u=uri))


def verify_totp(name: str) -> bool:
    for _ in range(3):
        problem = accounts.check_code(name, _ask(tr("Code your app shows now (6 digits): ")), perm="activate")
        if problem is None:
            print(tr("✓ Authenticator verified."))
            return True
        print("⚠ " + problem)
    return False


def show_seed(seed: list[str]) -> bool:
    """Las 12 palabras, una sola vez; luego se piden dos al azar para comprobar que quedaron apuntadas."""
    print(tr("\nYour 12 recovery words. Write them on paper NOW and keep them off this server (a safe). They are "
             "shown only once; with them and root on this server you can get back in if you lose your phone or your "
             "computer:"))
    for i in range(0, 12, 4):
        print("   " + "   ".join(f"{n + 1:>2}. {w:<10}" for n, w in enumerate(seed[i:i + 4], start=i)))
    picks = sorted(secrets.SystemRandom().sample(range(12), 2))
    for _ in range(3):
        got = [_ask(tr("Word number {n}: ", n=k + 1)) for k in picks]
        if [accounts._plain(g) for g in got] == [accounts._plain(seed[k]) for k in picks]:
            if sys.stdout.isatty():
                print("\033[2J\033[H", end="")   # fuera de la pantalla
            print(tr("✓ Recovery words noted."))
            return True
        print("⚠ " + tr("those are not the words: look at what you wrote"))
    return False


def _bind_here(name: str, say: bool = False) -> bool:
    """0.1.3: the account of the server this session logged in with is that person's (its login identity, from the
    kernel). Only ever used to protect it: containing from the chat never takes it by default."""
    from arx.modules import contain
    me = contain.requester()
    if me.get("loginuid") is None:
        if say:
            print(tr("⚠ This terminal is not a login session the kernel can name: log in with your own account of the "
                     "server and run it again."))
        return False
    contain.bind(name)
    print(tr("✓ {user} (uid {uid}) is {name}'s account on this server: from the chat it is never contained by "
             "default.", user=me.get("user") or me["loginuid"], uid=me["loginuid"], name=name))
    return True


def _finish_enrollment(name: str, secret: str, seed: list[str]) -> int:
    show_totp(name, secret)
    if not verify_totp(name):
        print(tr("The account stays pending: finish it with  arx account recover {name}  and your recovery words.",
                 name=name))
    show_seed(seed)
    return 0


# ── comandos ─────────────────────────────────────────────────────────────────
def run(args: argparse.Namespace) -> int:
    from arx.modules import response
    cmd = getattr(args, "account_cmd", None) or "list"
    _CMD[0] = "key add" if cmd == "key" and getattr(args, "action", None) == "add" else cmd
    if cmd == "key" and args.action == "list":
        any_key = False
        for n, a in sorted(accounts.load()["accounts"].items()):
            for k in accounts.keys_of(a):
                any_key = True
                print(f"  {n:<20} {k.get('id')}  {k.get('type'):<34} {k.get('fp')}  {k.get('label') or ''}"
                      + (f"  [{tr('PIN required')}]" if k.get("pin") else ""))
        if not any_key:
            print(tr("No account has a key yet. For what is critical, a key is stronger than the 6-digit code. Add one:  "
                     "sudo arx account key add"))
        return 0
    if cmd != "list" and not response._is_linux_root():
        print(tr("This needs root:  sudo arx account …"))
        return 1
    if cmd == "list":
        d = accounts.load()
        if not d["accounts"]:
            print(accounts.warning() if accounts.lost() else
                  tr("No Arx accounts yet: the authorization word still works. Create the superadmin:  "
                     "sudo arx account init <name>"))
            return 0
        for n, a in sorted(d["accounts"].items(), key=lambda kv: accounts.ROLES.index(kv[1].get("role", "subadmin"))):
            perms = "all" if a.get("role") in ("superadmin", "admin") else \
                ",".join(sorted(accounts.perms_of(a))) or "—"
            mark = "  " + tr("· custodian") if a.get("custodian") else ""
            print(f"  {n:<20} {a.get('role'):<11} {a.get('status'):<9} {perms:<36} {a.get('display', '')}{mark}")
        if (w := accounts.warning()):
            print("\n" + w)
        if d.get("claims"):
            print(tr("\n🚨 Emergency claim for the superadmin role by {who}.", who=", ".join(d["claims"].get("by") or [])))
        print("\n" + "  ".join(tr("{c} acts as {a}", c=c, a=accounts.channel_account(c) or tr("nobody (reads and "
                                                                                                 "hardens only)"))
                                 for c in accounts.CHANNELS))
        return 0
    if cmd == "channel":
        if not accounts.exist():
            print(tr("No Arx accounts yet: create the superadmin first (sudo arx account init <name>)."))
            return 1
        channel = args.channel
        if getattr(args, "person", None) and args.channel == "console":   # 0.1.3 (F5): a person of the console
            channel = f"console:{args.person}"
            if not accounts.CONSOLE_PERSON.fullmatch(channel):
                print(tr("--person for console is the name given with  arx console person add  (2-32: lowercase, digits, "
                         ". - _)"))
                return 1
        elif getattr(args, "person", None):
            channel = f"telegram:{args.person}"
            if args.channel != "telegram" or not accounts.TG_PERSON.fullmatch(channel):
                print(tr("--person is a Telegram user id (only digits), and only for telegram"))
                return 1
            if args.person in accounts.TG_SERVICE_IDS:
                print(tr("{p} is a Telegram service account (an anonymous administrator, a channel or Telegram "
                         "itself), not a person: it never gives orders to Arx", p=args.person))
                return 1
        if getattr(args, "remove", False):
            if accounts.authorize("configure", f"account channel {channel} --remove") is None:
                return 1
            ok, msg = accounts.unbind_channel(channel)
            print(("✓ " if ok else "⚠ ") + msg)
            return 0 if ok else 1
        if not args.name:
            if channel == "telegram":
                for pid, name in sorted(accounts.telegram_people().items()):
                    print(tr("  Telegram user {id} gives orders from a group as {a}", id=pid, a=name))
            print(tr("{c} acts as {a}", c=channel,
                     a=accounts.channel_account(channel) or tr("nobody (reads and hardens only)")))
            return 0
        if accounts.authorize("configure", f"account channel {channel}") is None:
            return 1
        ok, msg = accounts.bind_channel(channel, args.name)
        print(("✓ " if ok else "⚠ ") + msg)
        return 0 if ok else 1
    if cmd == "init":
        if accounts.load()["accounts"]:
            print(tr("There are already accounts: the superadmin is {o}.", o=accounts.owner()))
            return 1
        cfg0 = config.load_config() or {}
        start_over = bool(getattr(args, "start_over", False))
        if not cfg0.get("auth_word") and (traces := accounts.governed_traces(cfg0)):
            # alta12: ya hubo cuentas (o un Arx anterior): las 12 palabras, o empezar de nuevo a la vista
            if not start_over:
                print("⚠ " + accounts.no_free_first_text(traces))
                return 1
            print(tr("⚠ Starting over: what this server had before ({traces}) will have no continuity. It is recorded "
                     "as critical and told on every channel.", traces=accounts.traces_text(traces)))
        word = None
        if config.load_config().get("auth_word"):   # migrar: quien sabe la palabra crea el superadmin
            creds = accounts.authorize_creds("configure", "account init")
            if creds is None:
                return 1
            word = creds[1] if creds[0] == "word" else None
        problem = accounts.name_problem(args.name)
        if problem:
            print("⚠ " + problem)
            return 1
        key = _new_key(args.name)
        if not key:
            return 1
        ok, why, secret, seed = accounts.init_superadmin(args.name, args.display or args.name, key, by="cli",
                                                         require_key_if_new=True, start_over=start_over)
        if not ok:
            print("⚠ " + why)
            return 1
        print(tr("✓ {name} is the superadmin of Arx on this server.", name=args.name))
        if accounts.require_key():   # decisión 17 de 0.1.2: una instalación nueva
            print(accounts.first_key_text(args.name))
        from arx.modules import selfprotect
        if (warn := selfprotect.adopt_accounts(word)):   # el gate en marcha las adopta con esa misma palabra
            print(warn)
        if accounts.gate_rules() and args.name not in (selfprotect.ask_gate({"op": "names"}) or {}).get("names", []):
            # 0.1.2 (01-H3): el gate conoce OTRAS cuentas (las de antes de que accounts.json se perdiera): no toma la
            # nueva por las buenas. Quien de verdad las perdió reinicia el gate, y eso se ve y se avisa
            print(tr("⚠ Self-protection still holds the accounts from before and does not take this one: nothing can be "
                     "authorized with it yet. If those accounts are really gone, restart the gate (every channel is "
                     "told):  sudo systemctl restart arx-gate"))
        _bind_here(args.name)
        return _finish_enrollment(args.name, secret, seed)
    if cmd == "enroll":
        code = _ask(tr("Enrollment code you were given: "))
        key = _new_key(args.name)
        if not key:
            return 1
        ok, why, secret, seed = accounts.enroll(args.name, code, key)
        if not ok:
            print("⚠ " + why)
            return 1
        _bind_here(args.name)
        return _finish_enrollment(args.name, secret, seed)
    if cmd == "recover":
        words = config.read_word(tr("Your 12 recovery words, separated by spaces: "))
        key = _new_key(args.name)
        if not key:
            return 1
        ok, why, secret, seed = accounts.recover(args.name, words, key)
        if not ok:
            print("⚠ " + why)
            return 1
        print(tr("✓ Recovered: new key. Now a new authenticator entry and new recovery words (the old ones stop "
                 "working)."))
        rc = _finish_enrollment(args.name, secret, seed)
        _say_strict()
        return rc
    if cmd == "accept":
        actor = _actor()
        if not actor:
            return 1
        ok, msg = accounts.transfer_accept(actor)
        print(("✓ " if ok else "⚠ ") + msg)
        if ok:
            _refresh_gate()
        return 0 if ok else 1
    actor = _actor()
    if not actor:
        return 1
    if cmd == "bind":   # 0.1.3: what doctor asks for when Arx does not know which accounts of the server are yours
        return 0 if _bind_here(actor, say=True) else 1
    if cmd == "invite":
        perms = [p.strip() for p in str(args.perms or "").split(",") if p.strip()]
        ok, res = accounts.invite(actor, args.name, args.display or args.name, args.role, perms)
        if not ok:
            print("⚠ " + res)
            return 1
        print(tr("✓ Invited. Give {name} this enrollment code (valid 48 h, once): {code}", name=args.name, code=res))
        print(tr("  {name} completes it on this server with:  sudo arx account enroll {name}", name=args.name))
        return 0
    if cmd == "remove":
        ok, msg = accounts.remove(actor, args.name)
    elif cmd == "perms":
        ok, msg = accounts.set_perms(actor, args.name, [p.strip() for p in args.perms.split(",")])
    elif cmd == "custodian":
        ok, msg = accounts.set_custodian(actor, args.name, args.state == "on")
    elif cmd == "passwd":
        key = _new_key(actor)
        if not key:
            return 1
        ok, msg = accounts.passwd(actor, key)
    elif cmd == "transfer":
        ok, msg = accounts.transfer_start(actor, args.name)
    elif cmd == "claim":
        ok, msg = accounts.claim(actor)
    elif cmd == "veto":
        ok, msg = accounts.veto(actor)
    elif cmd == "key":      # 0.1.2 (01-H1)
        ok, msg = _key_cmd(args, actor)
    elif cmd == "reopen":   # 0.1.2 (01-M1): quien se autentica en la terminal reabre lo suyo o lo de quien gestiona
        accts = accounts.load()["accounts"]
        if args.name != actor and not (accts.get(args.name) and accounts.can_manage(accts.get(actor) or {},
                                                                                  accts[args.name])):
            ok, msg = False, tr("you can only reopen your own account or the accounts below yours")
        else:
            ok, msg = accounts.reopen(args.name, args.channel)
    else:
        return 1
    print(("✓ " if ok else "⚠ ") + msg)
    if ok and cmd in ("remove", "perms", "custodian", "passwd", "transfer", "key"):
        _refresh_gate()
    return 0 if ok else 1
