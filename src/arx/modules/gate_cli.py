"""Arx · gate_cli: `arx gate …` (W5, 0.1.0)

  arx gate                          estado: modo pedido y efectivo, zonas, cuentas, lo último decidido
  arx gate on                       empezar a observar (anota lo que habría denegado; no deniega nada)
  arx gate prevent [--force]        denegar de verdad (palabra; guardián con --enforce y días de observación)
  arx gate observe                  volver a observar (palabra: es aflojar)
  arx gate off                      apagarlo (palabra)
  arx gate allow PATRÓN [--unit U] [--sha256 H]   permitir una costumbre legítima (palabra)
  arx gate allow --learned          permitir todo lo observado hasta ahora (palabra)
  arx gate immutable IMAGEN [--remove]   contenedores de esa imagen: solo lo que traía la imagen
  arx gate deny-hash SHA256         denegar siempre ese fichero en las zonas marcadas
  arx gate log [--n N]              lo último que decidió
  arx gate run                      el servicio (lo lanza systemd)
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import time
from datetime import datetime, timezone

from arx import config
from arx.i18n import tr
from arx.modules import unitpath
from arx.redact import printable
from arx.textio import textlines, textread


def register(sub) -> None:
    p = sub.add_parser("gate", help=tr("prevention: stop what services and containers try to run from writable "
                                       "places, before it runs"))
    s = p.add_subparsers(dest="gate_cmd")
    s.add_parser("status", help=tr("requested and effective mode, zones, counts, latest decisions"))
    # sin `help`, la ayuda no las describe (con SUPPRESS, argparse escribe «==SUPPRESS==»): las lanza systemd
    s.add_parser("tpm-lock")   # arx-tpm-lock.service: leer y cerrar la mitad del TPM
    s.add_parser("custody-close")   # arx-early-custody.service
    s.add_parser("on", help=tr("start observing (records what it would deny; denies nothing)"))
    pp = s.add_parser("prevent", help=tr("deny for real (asks for your word; needs guard --enforce and days of "
                                         "observation)"))
    pp.add_argument("--force", action="store_true", help=tr("without the days of observation or with pending "
                                                            "would-denies"))
    s.add_parser("observe", help=tr("go back to observing (asks for your word)"))
    s.add_parser("off", help=tr("turn it off (asks for your word)"))
    pa = s.add_parser("allow", help=tr("allow a legitimate habit (asks for your word)"))
    pa.add_argument("pattern", nargs="?", help=tr("path or glob (/tmp/*/build-helper)"))
    pa.add_argument("--unit", default=None, help=tr("only for this service"))
    pa.add_argument("--user", default=None, help=tr("only for this account (one without administration)"))
    pa.add_argument("--sha256", default=None, help=tr("only this exact file"))
    pa.add_argument("--learned", action="store_true", help=tr("allow everything observed so far"))
    pi = s.add_parser("immutable", help=tr("containers of this image: only what the image brought may run"))
    pi.add_argument("image")
    pi.add_argument("--remove", action="store_true")
    pd = s.add_parser("deny-hash", help=tr("always deny this file in the marked places"))
    pd.add_argument("sha256")
    pb = s.add_parser("backend", help=tr("who denies: fanotify (default) or bpf-lsm, in the kernel (experimental; asks "
                                         "for your word)"))
    pb.add_argument("name", choices=("fanotify", "bpf-lsm"))
    pl = s.add_parser("log", help=tr("what it decided last"))
    pl.add_argument("--n", type=int, default=30)
    s.add_parser("run", help=tr("the service (systemd runs it)"))
    pr = s.add_parser("relay", help=tr("keeps the gate's protection during a package update (the guardian runs it)"))
    pr.add_argument("--set", dest="relay_set", action="append", required=True)
    pr.add_argument("--pyz-digest", dest="relay_digest", default=None)
    pr.add_argument("--probe-pids", dest="relay_probes", default="")


def _word(cfg: dict, perm: str = "configure", action: str = "gate") -> bool:
    """rc14: una cuenta con el permiso, su clave y su código (sin cuentas todavía, la palabra de siempre; sin ninguna
    de las dos, lo dice y la orden para crear la cuenta)."""
    from arx import accounts
    return accounts.authorize(perm, action) is not None


def _hardening_free() -> bool:
    """Sin ninguna cuenta todavía (ni palabra), lo que solo endurece no pide a nadie: arx gate on y subir a prevent."""
    from arx import accounts
    return not accounts.exist() and not (config.load_config() or {}).get("auth_word")


def _set(**values) -> dict:
    with config.locked():
        cfg = config.load_config_disk() or {}
        g = cfg.setdefault("gate", {})
        for k, v in values.items():
            if v is None:
                g.pop(k, None)
            else:
                g[k] = v
        config.save_config(cfg)
    return cfg


def _off_waits() -> str:
    """Turns the gate off in the configuration. With files in custody the gate asks for two signatures first: the file
    goes back to what it was, and this is what to tell; otherwise, nothing."""
    from arx import accounts
    before = config.load_config_disk() or {}
    accounts.last_announced("config", forget=True)
    _set(mode="off")
    waits = (accounts.last_announced("config") or {}).get("custody")
    if not waits:
        return ""
    from arx.modules import custody
    with accounts.unannounced():
        config.save_config(before)
    return custody.hold_text(waits)


def _events(n: int = 2000) -> list[dict]:
    from arx.modules import gate
    try:
        lines = textlines(textread(gate.events_path(), encoding="utf-8", errors="replace"))[-n:]
    except OSError:
        return []
    out = []
    for line in lines:
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if isinstance(e, dict):
            out.append(e)
    return out


def _observed_habits(days: int = 30) -> dict[tuple, int]:
    """(ruta de la unidad o «uid:N», forma de la ruta) → veces que se habría denegado en los últimos días."""
    from arx.modules import gate
    cut = time.time() - days * 86400
    out: dict[tuple, int] = {}
    for e in _events(20000):
        if e.get("action") not in ("would_deny", "denied", "pending") or float(e.get("at") or 0) < cut:
            continue
        w = e.get("who") or {}
        if w.get("rule") == "unknown":   # no hay costumbre que permitir: no se supo qué era
            continue
        who = gate.service_of(w) or (f"uid:{w['uid']}" if w.get("uid") is not None else None)
        key = (who, gate.shape(str(e.get("path") or "")))
        out[key] = out.get(key, 0) + 1
    return out


def _restart_gate() -> None:
    from arx import accounts
    from arx.modules import gate, selfprotect, vitals
    held = selfprotect.gate_holds_accounts()
    if isinstance(held, tuple) and held[0] == "ahead":
        # una orden que activaba una cuenta murió tras validar su código y antes de escribirlo: el gate la tiene activa
        # y sellada; accounts.json se pone al día ahora y el gate se reinicia sin perder nada
        print(tr("  Arx's gate already holds active an account that accounts.json still shows pending (its code was "
                 "checked; the command that activated it did not finish): the file is brought up to date and the gate "
                 "is restarted."))
        for name in sorted(held[1]):        # solo las que el gate tiene activas (otra pendiente nueva, no)
            try:
                accounts._activate_if_pending(name)
            except (accounts.BaseRefused, OSError) as _err:   # el fichero, otra vez: lo que el gate tiene no se pierde
                vitals.swallowed("gate_cli._restart_gate", _err)
    elif not held:
        # lo último que se escribió de las cuentas (una activación, un alta) aún no está en lo que el gate tiene
        # sellado: reiniciarlo ahora lo perdería. No se reinicia: el cambio de modo lo toma en su repaso
        print(tr("  Arx's gate has not sealed yet what was just written to the accounts: it is not restarted now "
                 "(it takes the new mode within 15 s; a new backend, the next time it starts)."))
        return
    if gate.install_unit():
        gate.systemctl("daemon-reload")
        gate.systemctl("enable", "arx-gate.service")
        if not gate.systemctl("restart", "arx-gate.service") and os.path.exists(selfprotect.DROPIN_GATE):
            # la autoprotección no deja reiniciarlo: el modo lo toma en su repaso (15 s); lo demás, al arrancar
            print(tr("  Self-protection keeps the gate running: it takes the new mode within 15 s; a new backend, the "
                     "next time it starts (arx protect unlock, then: systemctl restart arx-gate)."))


def run(args: argparse.Namespace) -> int:
    from arx.modules import gate, guard
    cmd = getattr(args, "gate_cmd", None) or "status"
    if cmd == "run":
        from arx.modules import gaterelay, sysctls, vitals
        try:
            gaterelay.hold_archive()   # lo que importe después sale del archivo con el que arrancó, aunque lo cambien
        except Exception as err:  # noqa: BLE001 - el gate arranca igual
            vitals.swallowed("gate_cli.run", err)
        try:
            from arx.modules import selfprotect
            selfprotect.own_gate_starts()   # antes de leer la configuración: quien no contesta aún es él mismo
        except Exception as err:  # noqa: BLE001 - el gate arranca igual
            vitals.swallowed("gate_cli.run", err)
        try:
            sysctls.keep()   # antes de abrir sus grupos: con un límite por debajo de lo que necesita, el núcleo no se los da
        except Exception as err:  # noqa: BLE001 - el gate arranca igual
            vitals.swallowed("gate_cli.run", err)
        return gate.run_service()
    if cmd == "tpm-lock":
        from arx.modules import tpmlock
        return tpmlock.run_unit()
    if cmd == "custody-close":
        from arx.modules import custodyboot
        return custodyboot.run_unit()
    if cmd == "relay":
        from arx.modules import gaterelay
        return gaterelay.run(args.relay_set, args.relay_digest,
                             [int(x) for x in str(args.relay_probes or "").split(",") if x.strip().isdigit()][:32])
    cfg = config.load_config() or {}
    s = {**gate.settings(cfg), "learned": gate.Apart._rows(((config.read_json(gate._state_path(), {}) or {}).get("learning") or {})
                                                           .get("habits"))}
    if cmd == "on":
        if s["mode"] != "off":
            print(tr("The gate is already on ({mode}).", mode=s["mode"]))
            return 0
        _set(mode="observe", since=datetime.now(timezone.utc).isoformat(timespec="seconds"))
        _restart_gate()
        print(tr("✓ Gate observing: it records what it WOULD deny and denies nothing. After {d} days, review "
                 "arx gate log and, if all is in order, arx gate prevent.", d=gate.OBSERVE_DAYS))
        return 0
    if cmd == "prevent":
        if guard.mode_seen() is not True:
            print(tr("The guard runs in observe-only mode: the gate only denies when Arx acts (arx service install "
                     "--enforce)."))
            return 1
        since = s.get("since")
        try:
            days = (datetime.now(timezone.utc) - datetime.fromisoformat(since)).days if since else 0
        except ValueError:
            days = 0
        habits = {k: n for k, n in _observed_habits(gate.OBSERVE_DAYS).items() if not _covered(k, s)}
        already = s["mode"] == "prevent"     # ya impide: solo acaba lo que por ahora mira sin parar (gatebreak)
        if not args.force and not already and (s["mode"] == "off" or days < gate.OBSERVE_DAYS):
            print(tr("Only {d} day(s) observing (it takes {n}): arx gate on, wait, and review arx gate log. "
                     "--force to skip it.", d=days, n=gate.OBSERVE_DAYS))
            return 1
        if habits and not args.force and not already:
            print(tr("In prevent mode these would be denied (allow what is legitimate first, or --force):"))
            for (unit, sh), n in sorted(habits.items(), key=lambda kv: -kv[1])[:20]:
                print(f"  {n:5}×  {printable(unitpath.label(unit) if unit else '—')}  {printable(sh)}")
            return 1
        if not _hardening_free() and not _word(cfg, action="gate prevent"):
            return 1
        _set(mode="prevent")
        def asked(st: dict) -> None:
            st.pop("avalanche", None)
            st.pop("watching", None)
            st["prevent_asked"] = time.time()
        if not gate._update_state(asked, wait=config.LOCK_WAIT_S):
            print(tr("⚠ The gate is in prevent mode in the configuration, but its state could not be updated (another "
                     "Arx process holds it): what it only watches now goes on for up to an hour. Run  arx gate prevent  "
                     "again in a moment."))
            return 1
        _restart_gate()
        print(tr("✓ Gate in prevent mode: services, containers and accounts without administration can no longer run "
                 "files from writable places (what you allowed still runs; root and administrators, always)."))
        return 0
    if cmd in ("observe", "off"):
        if cmd == "observe" and s["mode"] == "off":
            print(tr("The gate is off: to start observing, run  arx gate on"))
            return 1
        if s["mode"] == "off" or (cmd == "observe" and s["mode"] == "observe"):
            print(tr("Nothing to change (the gate is {mode}).", mode=s["mode"]))
            return 0
        if not _word(cfg, "maintain" if cmd == "observe" else "configure", f"gate {cmd}"):
            return 1
        if cmd == "off":
            # el bloqueo previo se apaga; el proceso sigue (quién abre los ficheros sensibles): al reiniciar, sin zonas
            if (why := _off_waits()):
                print("⚠ " + why)
                return 1
            gate.systemctl("restart", "arx-gate.service")
            print(tr("✓ Exec prevention off (arx-gate keeps watching who opens the sensitive files)."))
        else:
            _set(mode="observe")
            print(tr("✓ Gate observing again (it applies within 15 s)."))
        return 0
    if cmd == "allow":
        rules = list(s["allow"])
        if args.learned:
            # solo costumbres de un servicio con nombre: una de un contenedor (sin unidad) valdría para todos los
            # servicios; esas, a mano y con su ruta exacta
            new = [_habit_rule(who, sh) for (who, sh) in _observed_habits(365)
                   if who and not _covered((who, sh), s)]
        elif args.pattern or args.sha256:
            if args.sha256 and not re.fullmatch(r"[0-9a-fA-F]{64}", args.sha256):
                print(tr("The sha256 is 64 hexadecimal characters."))
                return 1
            if args.pattern and not args.pattern.startswith("/"):
                print(tr("The pattern is an absolute path (globs allowed: /tmp/*/helper)."))
                return 1
            uid = None
            if args.user:
                import pwd
                try:
                    uid = pwd.getpwnam(args.user).pw_uid
                except KeyError:
                    print(tr("No account called {u}.", u=args.user))
                    return 1
            new = [{k: v for k, v in {"path": args.pattern, "unit": args.unit, "uid": uid,
                                      "sha256": (args.sha256 or "").lower() or None}.items() if v is not None
                    and v != ""}]
        else:
            print(tr("Say what: arx gate allow /tmp/*/helper [--unit x.service], or --learned."))
            return 1
        if not new:
            print(tr("Nothing new to allow."))
            return 0
        for r in new:
            print(f"  + {printable(r.get('unit') or '*')}  {printable(r.get('path') or '')}  "
                  f"{(r.get('sha256') or '')[:16]}")
        if not _word(cfg, action="gate allow"):
            return 1
        _set(allow=rules + new)
        print(tr("✓ Allowed ({n}). The gate applies it within 15 s.", n=len(new)))
        return 0
    if cmd == "immutable":
        imgs = [i for i in s["immutable"] if i != args.image]
        if args.remove:
            if not _word(cfg, action="gate immutable remove"):
                return 1
            _set(immutable=imgs)
            print(tr("✓ {i} is no longer immutable.", i=printable(args.image)))
        else:
            _set(immutable=imgs + [args.image])
            print(tr("✓ Containers of {i}: only what the image brought may run (in prevent mode).",
                     i=printable(args.image)))
        return 0
    if cmd == "deny-hash":
        h = args.sha256.lower()
        if not re.fullmatch(r"[0-9a-f]{64}", h):
            print(tr("The sha256 is 64 hexadecimal characters."))
            return 1
        _set(deny_sha256=sorted(set(s["deny_sha256"]) | {h}))
        print(tr("✓ That file is denied in every marked place (applies within 15 s)."))
        return 0
    if cmd == "backend":
        if args.name == s["backend"]:
            print(tr("Nothing to change (the backend is {b}).", b=s["backend"]))
            return 0
        if args.name == "bpf-lsm":
            from arx.modules import bpflsm
            ok, why = bpflsm.available()
            if not ok:
                print(tr("bpf-lsm is not possible on this host: {why}", why=why))
                return 1
            if any(not a.get("unit") for a in s["allow"]):
                print(tr("There are allows without a service (by path or hash): the kernel cannot match them. Scope "
                         "them with --unit first."))
                return 1
        if not _word(cfg, action=f"gate backend {args.name}"):
            return 1
        _set(backend=args.name)
        _restart_gate()
        print(tr("✓ Backend {b}. In prevent mode, a service or an account without administration that runs a file "
                 "from a tmpfs is denied {how}.", b=args.name,
                 how=tr("by the kernel itself (bpf-lsm, experimental): arx gate status says if it loaded")
                 if args.name == "bpf-lsm" else tr("by the gate process (fanotify)")))
        return 0
    if cmd == "log":
        evs = _events(max(1, args.n))
        if not evs:
            print(tr("Nothing decided yet."))
            return 0
        for e in evs:
            at = datetime.fromtimestamp(float(e.get("at") or 0), timezone.utc).isoformat(timespec="seconds")[:19]
            w = e.get("who") or {}
            svc = gate.service_of(w)
            actor = (unitpath.label(svc) if svc else None) or w.get("container") or w.get("group") or w.get("kind") or "?"
            print(f"  {at}  {e.get('action', '?'):10}  {printable(actor)[:30]:30}  {printable(e.get('path') or '')}")
        return 0
    st = gate.status()
    print(tr("\n▸ Arx: gate (prevention)"))
    print(tr("  mode           {req} (effective: {eff})", req=st["configured"], eff=st["effective"]))
    now = st.get("watching") or {}
    if st["effective"] == "prevent" and now.get("units") and (now.get("until") or 0) > time.time():
        print(tr("  ⚠ until {at} UTC it watches instead of stopping: {units} (arx gate log; arx gate prevent to stop them already)",
                 at=datetime.fromtimestamp(now["until"], timezone.utc).strftime("%H:%M"), units=printable(", ".join(now["units"]))))
    if st.get("zones"):
        print(tr("  zones          {z}", z=", ".join(printable(z) for z in st["zones"])))
        for line in gate.cover_lines(st.get("cover") or {}, st.get("dir_marks", 0)):
            print(line)
    b = st.get("backend") or {}
    if b.get("name") == "bpf-lsm" or s["backend"] == "bpf-lsm":
        print(tr("  backend        bpf-lsm (experimental): {v}", v=tr("in the kernel, {n} cgroups (services and accounts), {d} denied",
                                                                       n=b.get("protected", 0), d=b.get("denied", 0))
                 if b.get("kernel") else tr("not active: {why}", why=printable(b.get("why") or "—"))))
        if b.get("kernel"):   # 0.1.2 (gatepin): fijado en el conjunto de la autoprotección, o por qué no; el latido
            if b.get("pinned"):
                print(tr("  pinned         in the self-protection set: the kernel keeps the protection while the gate "
                         "comes back"))
            elif b.get("pin_why"):
                print(tr("  pinned         no: {why}", why=printable(b["pin_why"])))
            if b.get("beat_why"):
                print(tr("  heartbeat      not written: {why}", why=printable(b["beat_why"])))
    week, wait = (st.get("learning") or {}) if st["configured"] == "prevent" else {}, []
    if (week.get("until") or 0) > time.time():
        wait = sorted(h for h in gate.Apart._rows(week.get("pending")) if not _covered(h, s))
        day = datetime.fromtimestamp(week["until"], timezone.utc).date().isoformat()
        print(tr("  learning       until {date}, the services outside system.slice: {n} learned, {p} waiting for you", date=day,
                 n=len(week.get("habits") or []), p=len(wait)))
        if wait:
            print(tr("  waiting        they run until {date}; to keep them:", date=day))
            for unit, sh in wait[:10]:
                print(f"    arx gate allow {shlex.quote(printable(sh))} --unit {shlex.quote(printable(unitpath.label(unit)))}")
    c = st.get("counts") or {}
    print(tr("  decided        {d} · denied {x} · would deny {w}", d=c.get("decided", 0), x=c.get("denied", 0),
             w=c.get("would_deny", 0)))
    if c.get("unknown"):
        print(tr("  not known      {n} could not be decided (arx gate log)", n=c["unknown"]))
    if st.get("failed"):
        print(tr("  not marked     {f}", f="; ".join(printable(f) for f in st["failed"][:5])))
    habits = {k: n for k, n in _observed_habits(gate.OBSERVE_DAYS).items() if k not in wait and not _covered(k, s)}
    if habits:
        print(tr("  would deny     {n} habit(s) in the last {d} days (arx gate log; arx gate allow …)", n=len(habits),
                 d=gate.OBSERVE_DAYS))
    print()
    return 0


def _habit_rule(who: str, sh: str) -> dict:
    """La regla que permite una costumbre observada: de su servicio, o de su cuenta («uid:N», B2)."""
    if who.startswith("uid:"):
        return {"uid": int(who[4:]), "path": sh}
    return {"unit": unitpath.label(who), "path": sh}


def _covered(habit: tuple, s: dict) -> bool:
    """¿Una regla permitida ya cubre esta costumbre (ruta de la unidad o «uid:N», forma)?"""
    from arx.modules import gate
    unit, sh = habit
    uid = int(unit[4:]) if isinstance(unit, str) and unit.startswith("uid:") else None
    if habit in (s.get("learned") or ()):
        return True   # la aprendió el gate (los servicios de otros slices)
    for a in s["allow"]:
        if a.get("unit") and not (unit and unitpath.named(a["unit"], unit)):
            continue
        if a.get("uid") is not None and a.get("uid") != uid:
            continue
        if a.get("path") and (a["path"] == sh or gate.path_matches(sh, a["path"])):
            return True
    return False
