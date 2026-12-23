"""Arx · secretreads: qué programa intentó leer lo que solo lee el gate, y cuándo volver a decirlo.

Una copia de seguridad, un antivirus o un comprobador de integridad recorren /var/lib y tropiezan con los ficheros que el
núcleo solo deja abrir al gate (los secretos de los códigos de las cuentas y la llave de lo que se sella en el TPM). El
núcleo lo niega siempre. Aquí se decide quién fue y si hay algo que decir.

Quién fue es el programa, no el intérprete que lo corre:
  · un guion de Python, Perl, Ruby o de shell es su guion (borg, rsnapshot, /root/copia.sh), por su sitio en la línea de
    órdenes (nunca lo que va detrás de un -c);
  · una orden general (cat, cp, dd) lanzada por un guion es ese guion, y la de una herramienta conocida (el rsync de
    rsnapshot), esa herramienta;
  · lo demás, su ejecutable.
Es «de su paquete» si lo instaló un paquete de un repositorio firmado, sigue como lo instaló, su intérprete también, y
nadie le puso en el entorno código de otro (LD_PRELOAD, PYTHONPATH…).

Qué se dice (el elemento, `item`, es el programa con la versión de su paquete o, sin paquete, con su resumen):
  · un programa de su paquete: alto la primera vez, con la línea exacta para excluir esos ficheros (si es una herramienta
    conocida; si no, los ficheros), y un recordatorio por semana mientras nadie lo excluya ni lo acepte;
  · un programa que no es de ningún paquete, o ya no es como lo instaló: crítico una vez; otra, solo si cambia;
  · lo que no se puede reconocer (una orden general suelta, un proceso que ya no está): crítico, uno por día;
  · lo que alguien con cuenta aceptó (arx accept): nada, mientras el programa y su paquete no cambien. Se sigue contando
    (`summary`, y arx doctor lo dice).
"""
from __future__ import annotations

import os
import re
import time

from arx import config
from arx.i18n import tr
from arx.modules import vitals

SET = "secret_readers"             # el conjunto de la base donde queda lo aceptado
REMIND_S = 7 * 86400
KEEP = 64
STORE = "secret-readers.json"
MAX_SCRIPT = 300
ABOVE = 4                          # cuántos padres se miran para una orden suelta (cp ← sh -c ← copia.sh)
HASH_LIMIT = 1024 * 1024 * 1024
MARKS = (253, 251)                 # bpflsm.SECRET_MARK y ARXFILE_MARK

TOOLS = frozenset({
    "restic", "rustic", "borg", "borgbackup", "borgmatic", "attic", "rsync", "rclone", "duplicity", "duply",
    "rdiff-backup", "rsnapshot", "kopia", "bup", "dirvish", "backintime", "backupninja", "snapraid",
    "proxmox-backup-client", "bacula-fd", "bareos-fd", "urbackupclientbackend", "urbackupclientb", "tar", "bsdtar",
    "cpio", "dar", "zip", "tarsnap", "burp", "zbackup", "obnam", "casync", "amandad", "dump", "xfsdump", "7z", "7za", "7zz", "clamscan", "clamdscan", "clamd", "clamonacc", "aide", "tripwire", "samhain",
    "rkhunter", "chkrootkit", "osqueryd", "wazuh-syscheckd", "ossec-syscheckd", "auditbeat", "sosreport", "sos",
    "veeamagent", "veeamservice", "dsmc", "cohesity_agent", "acronis_agent", "mbagent", "cbagentd", "falcon-sensor",
    "mdatp", "wdavdaemon", "sophos-spl", "savscan", "esets_daemon", "bdsec", "f-secure", "fsav",
})
# La línea exacta de cada una para saltarse un fichero ({path}, su ruta; {name}, su nombre; {re}, la ruta como expresión
# regular), y dónde va. Las que casan por el nombre lo hacen a cualquier profundidad, sea cual sea la raíz de la copia
_ARGS = {**dict.fromkeys(("restic", "borg", "borgbackup", "attic", "duplicity", "rdiff-backup"), "--exclude {path}"),
         **dict.fromkeys(("rsync", "tar", "bsdtar"), "--exclude={name}"), "rclone": "--exclude {name}",
         "bup": "--exclude={path}", "zip": "-x '*/{name}'", "7z": "'-xr!{name}'", "7za": "'-xr!{name}'",
         "7zz": "'-xr!{name}'", "clamscan": "--exclude='^{re}$'",
         "kopia": "kopia policy set --global --add-ignore {name}"}
_LINES = {"borgmatic": ("- {path}", "exclude_patterns"), "duply": ("- {path}", "~/.duply/<profile>/exclude"),
          "rsnapshot": ("exclude\t{name}", "/etc/rsnapshot.conf"),
          "bacula-fd": ("File = {path}", "FileSet → Exclude"), "bareos-fd": ("File = {path}", "FileSet → Exclude"),
          "clamd": ("ExcludePath ^{re}$", "clamd.conf"), "clamdscan": ("ExcludePath ^{re}$", "clamd.conf"),
          "clamonacc": ("OnAccessExcludePath {path}", "clamd.conf"), "aide": ("!{re}$", "aide.conf"),
          "tripwire": ("!{path} ;", "twpol.txt"), "samhain": ("file = {path}", "samhainrc → [IgnoreAll]"),
          "wazuh-syscheckd": ("<ignore>{path}</ignore>", "ossec.conf → <syscheck>"),
          "ossec-syscheckd": ("<ignore>{path}</ignore>", "ossec.conf → <syscheck>")}
_SCRIPTED = re.compile(r"^(?:sh|dash|bash|zsh|ksh|mksh|ash|(?:platform-)?python[0-9.]*|perl[0-9.]*|ruby[0-9.]*)$")
_SHELL = re.compile(r"^(?:sh|dash|bash|zsh|ksh|mksh|ash)$")
_COMMAND_DIRS = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/")


# ── en el gate: quién es, mientras el proceso sigue ahí (sin abrir nada suyo ni lanzar nada) ─────────────────────────
def _script_of(pid: int) -> tuple[str, str | None] | None:
    """(ejecutable, su guion o None) de un proceso; None si ya no está."""
    from arx.modules import execwatch, selfprotect
    got = selfprotect._exe_argv(pid)
    if got is None:
        return None
    exe, argv = got
    base = os.path.basename(exe)
    if not _SCRIPTED.match(base):
        return exe, None
    script, _inline = execwatch._script_argument(base.removeprefix("platform-"), argv)
    if not script:
        return exe, None
    if not script.startswith("/"):
        try:
            script = os.path.join(os.readlink(f"/proc/{int(pid)}/cwd"), script)
        except OSError:
            return exe, None
    return exe, os.path.normpath(script)[:MAX_SCRIPT]


def describe(pid, exe: str | None) -> dict:
    """Lo que hace falta para reconocer después el programa que intentó leer: la identidad de su ejecutable, su guion (o el
    del guion que lanzó esa orden) y qué lleva en su entorno que cargue código de otro."""
    from arx.modules import execwatch, selfprotect
    out: dict = {"exe_id": selfprotect._exe_ident(pid, exe)}
    if not isinstance(pid, int) or not exe:
        return out
    me = _script_of(pid)
    if me is None:
        return out
    if me[1]:
        out["script"] = me[1]
    elif not _SHELL.match(os.path.basename(me[0])) or _runs_a_command(pid):
        up = pid
        for _ in range(ABOVE):
            st = selfprotect._stat(up)
            up = st[0] if st else 0
            above = _script_of(up) if up > 1 else None
            if above is None:
                break
            if above[1]:
                out["by"] = {"exe": above[0], "exe_id": selfprotect._exe_ident(up, above[0]), "script": above[1]}
                break
            if _SHELL.match(os.path.basename(above[0])) and not _runs_a_command(up):
                break              # una consola: lo que se escribe en ella no es de ningún guion
    env = [n for n in execwatch._injected_env(pid) if n != "PATH"]
    if env:
        out["injected"] = env[:8]
    return out


def _runs_a_command(pid: int) -> bool:
    """¿Esa shell corre lo que le dieron con -c (no es una consola)?"""
    from arx.modules import execwatch, selfprotect
    got = selfprotect._exe_argv(pid)
    return bool(got and execwatch._script_argument(os.path.basename(got[0]), got[1])[1])


# ── en el guardián: de qué paquete es, y si hay algo que decir ───────────────────────────────────────────────────────
def _signed(path: str) -> str | None:
    """El paquete (de un repositorio firmado) que instaló ese fichero, si sigue como lo instaló; si no, None. NoAnswer si
    el gestor de paquetes no contesta."""
    from arx.modules import provenance
    if not provenance.available():
        return None
    pkg = provenance.package_of(path)
    return pkg if pkg and provenance.intact(path, pkg) and provenance.signed_origin(pkg)[0] else None


def _sig(path: str) -> list | None:
    from arx.modules import fsworker
    st = fsworker.stat(path)
    return [st["dev"], st["ino"], st["size"], st["mtime_ns"], st["ctime_ns"]] if st else None


def identify(e: dict) -> dict:
    """{path, tool, pkg, item…}: el programa que intentó leer, su paquete si es de verdad lo que ese paquete instaló, y el
    elemento con el que se acepta y se recuerda. Sin `item`, no se pudo reconocer."""
    from arx.modules import fsworker, pkgdb, selfprotect
    none = {"path": None, "tool": None, "pkg": None, "item": None}
    prog, tail, command = e, "", None
    exe = str(e.get("exe") or "")
    by = e.get("by") if isinstance(e.get("by"), dict) and not e.get("script") else None
    if by and exe.startswith(_COMMAND_DIRS) and (
            os.path.basename(exe).lower() not in TOOLS or os.path.basename(str(by.get("script"))).lower() in TOOLS):
        # una orden de un guion: el programa es el guion. También el rsync que lanza rsnapshot; el de una copia propia
        # (copia.sh → rsync) es rsync
        prog, tail, command = by, "|" + os.path.basename(exe), exe
        exe = str(prog.get("exe") or "")
    if not exe.startswith("/") or not selfprotect._same_exe(exe, prog.get("exe_id")) \
            or (command and not selfprotect._same_exe(command, e.get("exe_id"))):
        return none
    script = str(prog.get("script") or "")
    if not script and _SCRIPTED.match(os.path.basename(exe)):
        return none                                                # una consola o código suelto: ningún programa
    path, injected = script or exe, [str(x) for x in e.get("injected") or []]
    tool = os.path.basename(path).lower()
    tool = tool if tool in TOOLS else None
    sig = _sig(path)
    try:
        runs = [p for p in (script and exe, command) if p]         # su intérprete, y la orden que lanzó
        pkg = _signed(path) if not injected and all(_signed(p) for p in runs) else None
        ver = pkgdb.version_of(pkg) if pkg else None
    except Exception as _err:  # noqa: BLE001 - el gestor no contesta (una actualización en marcha): lo ya comprobado
        vitals.swallowed("secretreads.identify", _err)
        for item, r in _load().items():
            if sig and r.get("sig") == sig and r.get("path") == path and r.get("tail") == tail:
                return {"path": path, "tool": tool, "pkg": r.get("pkg"), "item": item, "sig": sig, "tail": tail}
        return none
    if pkg:
        if not tool and not script and path.startswith(_COMMAND_DIRS):
            return {**none, "path": path, "pkg": pkg}              # cat, dd, una orden cualquiera: no es un programa suyo
        item = f"{path}|{pkg}={ver or '?'}{tail}"
    else:
        got = fsworker.file_hash(path, "sha256", limit=HASH_LIMIT, follow=True)
        if not got or not got.get("hex"):
            return none
        item = f"{path}|sha256:{got['hex'][:32]}{tail}" + (f"|{','.join(injected)}" if injected else "")
    return {"path": path, "tool": tool, "pkg": pkg, "item": item, "sig": sig, "tail": tail}


def _load() -> dict:
    d = config.read_json(config.state_dir() / STORE, {})
    d = d.get("readers") if isinstance(d, dict) else None
    return {k: v for k, v in d.items() if isinstance(v, dict)} if isinstance(d, dict) else {}


def _num(v, default: float = 0.0) -> float:
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else default


def _note(who: dict, at: float, n: int) -> float:
    """Apunta el intento de ese programa; devuelve cuándo se le vio la primera vez."""
    with config.locked("secret_readers"):
        d = _load()
        r = d.get(who["item"]) or {"first": at, "n": 0}
        first = min(_num(r.get("first"), at), at)
        d[who["item"]] = {"first": first, "last": max(_num(r.get("last")), at), "n": int(_num(r.get("n"))) + n,
                          "path": who["path"], "pkg": who["pkg"], "sig": who["sig"], "tail": who["tail"]}
        for old in sorted(d, key=lambda k: _num(d[k].get("last")))[:max(0, len(d) - KEEP)]:
            d.pop(old)
        config.write_json(config.state_dir() / STORE, {"readers": d}, soft=True)
    return first


def accepted() -> set[str]:
    from arx.modules import baseline
    return set((((baseline.load() or {}).get("sets") or {}).get(SET)) or ())


def summary() -> list[dict]:
    """Los programas aceptados que siguen intentándolo: [{path, n, last}]."""
    ok = accepted()
    return [{"path": r.get("path"), "n": int(_num(r.get("n"))), "last": _num(r.get("last"))}
            for item, r in sorted(_load().items()) if item in ok]


def summary_line() -> str:
    """Lo mismo, en una frase para `arx doctor`; vacía si no hay ninguno."""
    got = [tr("{path} ({n} time(s), last {at})", path=r["path"], n=r["n"],
              at=time.strftime("%Y-%m-%d", time.gmtime(r["last"]))) for r in summary()]
    return tr("refused without an alert, to the programs you accepted: {who}", who=", ".join(got[:4])) if got else ""


def guarded_files() -> list[str]:
    """Los ficheros que el núcleo solo deja abrir al gate, los que hay aquí (statefile sabe cuáles son)."""
    from arx import statefile
    base = config.state_dir()
    try:
        names = sorted(n for n in os.listdir(base) if statefile._guarded_name(n) and not n.startswith("."))
    except OSError:
        names = []
    return [str(base / n) for n in names or ["gate-totp.json"]]


def exclusion(tool: str | None, files: list[str]) -> str:
    """La línea exacta para que esa herramienta se salte esos ficheros (y dónde va); la lista de ficheros si no se sabe."""
    form, where = (_ARGS[tool], None) if tool in _ARGS else _LINES.get(tool or "", (None, None))
    if form is None:
        return ", ".join(files)
    one = [form.format(path=p, name=os.path.basename(p), re=re.escape(p).replace(r"\-", "-")) for p in files]
    if where is None:
        return (" && " if tool == "kopia" else " ").join(one)
    return f"{'  ·  '.join(one)}   ({where})"


def _called_like_a_tool(e: dict) -> str | None:
    """El nombre de una de esas herramientas, si el proceso o su ejecutable se llaman así (no dice que lo sea)."""
    for name in (os.path.basename(str(e.get("exe") or "")), str(e.get("comm") or "")):
        base = name.split(" ")[0].lower()
        if base in TOOLS:
            return base
    return None


def finding(e: dict) -> dict | None:
    """El aviso de un intento de leer lo que solo lee el gate; None si alguien con cuenta aceptó ese programa."""
    who = identify(e)
    at, n = _num(e.get("at")), int(_num(e.get("n"), 1.0)) or 1
    first = _note(who, at, n) if who["item"] else at
    if who["item"] and who["item"] in accepted():
        return None
    files = guarded_files()
    target = {"pid": e.get("sender"), "exe": e.get("exe"), "comm": e.get("comm"),
              **({"script": who["path"]} if who["path"] and who["path"] != e.get("exe") else {}),
              **({"package": who["pkg"]} if who["pkg"] else {})}
    take = {"set": SET, "item": who["item"]} if who["item"] else {}
    what = next((f for f in files if (os.path.basename(f) == "tpm-auth.key") == (e.get("sig") == 251)), files[0])
    if who["item"] and who["pkg"]:
        name = who["tool"] or os.path.basename(who["path"])
        return {"sev": "high", "kind": "self_secrets_read", **take,
                "detail": tr("the kernel did not let {tool} ({path}, pid {pid}) read {file}, which only Arx's gate reads "
                             "({n} time(s))", tool=name, path=who["path"], pid=e.get("sender"), file=what, n=n),
                "why": (tr("{tool} (package {pkg}) walks /var/lib to back it up or scan it, and backups never carry those "
                           "files (after restoring on another server, the accounts enrol their codes again). To exclude "
                           "them:  {line}", tool=name, pkg=who["pkg"], line=exclusion(who["tool"], files))
                        if who["tool"] else
                        tr("{tool} is a program of the package {pkg}. If it walks /var/lib, exclude from it:  {line}",
                           tool=name, pkg=who["pkg"], line=exclusion(None, files)))
                + "  · " + tr("Or accept it (arx accept): the kernel keeps refusing it and Arx stops telling you while the "
                              "program and its package do not change. Until then, a reminder a week. If {tool} is not "
                              "yours, treat it as an attempt", tool=name),
                "target": target,
                "fp_key": f"self_secrets_read|{who['item']}|{int(max(0.0, at - first)) // REMIND_S}"}
    out = {"sev": "crit", "kind": "self_tamper", **take,
           "detail": tr("the kernel stopped {comm} (pid {pid}, uid {uid}) when it tried to {what} ({n} time(s))",
                        comm=e.get("comm") or "?", pid=e.get("sender"),
                        uid=e.get("uid") if e.get("uid") is not None else "?",
                        what=tr("read the secrets of the Arx accounts' codes") if e.get("sig") == 253 else
                        tr("read the key that unlocks what Arx seals in the TPM"), n=n),
           "why": tr("only Arx's gate reads the secrets of the accounts' codes") if e.get("sig") == 253 else
           tr("only Arx reads the key of what it seals in the TPM"),
           "target": target,
           "fp_key": f"self_tamper|reader|{who['item']}" if who["item"] else
           f"self_tamper|kernel|{e.get('exe')}|{e.get('sig')}|{int(at) // 86400}"}
    if who["item"]:
        out["why"] += ". " + tr("It was {path}, which is not as a signed package installed it. If it is yours, exclude "
                                "from it:  {line}  · Or accept it (arx accept): it is told again only if it changes",
                                path=who["path"], line=exclusion(who["tool"], files))
    elif named := _called_like_a_tool(e):
        out["why"] += ". " + tr("It is called {tool}, like a backup or antivirus tool, but its executable is not the one "
                                "of a signed package, or it could not be checked: if it is yours, exclude {path} from it",
                                tool=named, path=", ".join(files))
    return out
