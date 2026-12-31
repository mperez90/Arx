"""Arx · un paquete firmado que se instala es UN incidente (0.1.3).

Instalar redis-server crea una cuenta, un servicio, programas y un puerto: cada pieza la ve un detector distinto. Aquí se
juntan en un solo incidente que dice qué se instaló, quién lo pidió y qué dejó en el servidor.

Entra en el resumen solo lo que se prueba, pieza a pieza: el fichero es de un paquete de la instalación en curso, de un
repositorio firmado, intacto y con la confianza terminada (`guard._pkg_file_strict`); la cuenta la explicó `pkgaccounts`;
quien escucha en el puerto es un programa del paquete dentro de una unidad del paquete. Lo que no cuadra sigue su camino y
avisa por separado. Las transacciones son las de `pkgtx`: aquí no se lleva otro registro de ellas.

Gravedad: baja; media si deja un puerto abierto a la red o es una herramienta de acceso remoto o de red; alta si es las dos
cosas. Nada se junta si la cuenta que lo pidió tiene una historia de ataque abierta.

Quitar un paquete es otro incidente, con lo que se fue con él: los ficheros vigilados que eran suyos (se apunta de quién es
cada uno mientras está) y sus puertos."""
from __future__ import annotations

import bisect
import hashlib
import os
import re
import shutil
import stat
import time

from arx import config
from arx.i18n import tr
from arx.modules import procnames, vitals
from arx.textio import textlines

UNIT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"   # donde busca systemd un nombre sin ruta
RUN_GAP_S = 30.0        # dos acciones de paquete separadas por menos son la misma instalación
RUN_RECENT_S = 1800.0   # cuánto después se sigue contando un servicio o un programa suyo
PORT_AFTER_S = 600.0    # y un puerto: el servicio arranca al instalarse, o enseguida
SETTLE_S = 45.0         # tras cerrar, lo que tardan en verse servicio y puerto
HOLD_S = 300.0          # un aviso que sale una sola vez espera como mucho esto a que se decida
MAX_RUNS, MAX_PORTS, MAX_HELD, MAX_NAMED = 32, 128, 64, 4
MOVER_AGAIN_S = 3600.0   # lo que tarda en volver a preguntar de quién es un puerto que no pudo atribuir a un servicio
KIND = "package_installed"
KIND_GONE = "package_removed"
_GONE = frozenset({"remove", "purge", "erase", "erased", "obsolete", "obsoleted"})   # las acciones que quitan
_UPDATES = frozenset({"upgrade", "update", "downgrade"})   # y las que cambian de versión uno que ya estaba
PIECES = ("accounts", "services", "ports", "programs")
SEVS = ("low", "med", "high")
SYSV_DIR = "/run/systemd/generator.late/"   # unidades que systemd saca de un guion de /etc/init.d
APT_HISTORY = "/var/log/apt/history.log"

# Paquetes que dan entrada desde fuera, sacan tráfico por otro sitio o unen dos redes: que haya uno nuevo se mira
# aunque venga firmado, porque quien entra en un servidor también los instala con apt o dnf.
NETWORK_TOOLS = frozenset({
    # acceso remoto
    "openssh-server", "dropbear", "dropbear-bin", "telnetd", "inetutils-telnetd", "telnet-server", "rsh-server",
    "cockpit", "cockpit-ws", "xrdp", "x11vnc", "tigervnc-standalone-server", "tigervnc-server", "tightvncserver",
    "novnc", "websockify", "shellinabox", "ttyd", "tmate", "anydesk", "teamviewer", "rustdesk", "guacd", "webmin",
    # proxies y túneles
    "squid", "tinyproxy", "privoxy", "dante-server", "microsocks", "3proxy", "shadowsocks-libev", "tor", "i2pd",
    "stunnel4", "stunnel", "socat", "chisel", "frp", "cloudflared", "ngrok", "autossh", "sshuttle", "iodine",
    "proxychains4", "redsocks",
    # redes privadas
    "openvpn", "wireguard", "wireguard-tools", "strongswan", "strongswan-starter", "libreswan", "openconnect", "ocserv",
    "tailscale", "zerotier-one", "netbird", "nebula", "tinc", "n2n", "softether-vpnserver"})
# Los que protegen o registran: que falte uno se mira, aunque lo quitara el gestor de paquetes
PROTECTORS = frozenset({
    "auditd", "audit", "fail2ban", "apparmor", "ufw", "nftables", "firewalld", "rkhunter", "clamav", "clamav-daemon",
    "crowdsec", "unattended-upgrades", "dnf-automatic", "rsyslog", "selinux-policy", "selinux-policy-targeted"})
# Los programas que el propio gestor de paquetes pone en marcha
MANAGERS = frozenset(d + t for d in ("/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/") for t in (
    "apt", "apt-get", "aptitude", "dpkg", "dpkg-deb", "dpkg-split", "dpkg-trigger", "dpkg-preconfigure", "rpm",
    *procnames.RPM_FRONTENDS)) | {
    "/usr/lib/apt/methods/" + t for t in ("http", "https", "gpgv", "file", "store")}
# Lo que al faltar entero avisa por encima de «bajo» y un paquete se lleva consigo al quitarse. No las piezas de PAM
# que otras incluyen: sin ellas deja de funcionar la entrada de los demás servicios.
GOES_WHOLE = frozenset({"systemd", "unit_files", "pam", "pam_modules", "pam_modules_local"})
PAM_SHARED = re.compile(r"/(?:common-[^/]+|[^/]*-auth|postlogin|other|pam\.conf)$")
_state: dict = {"data": None, "said": {}}   # `said`: lo que se acaba de contar y aún no se sabe registrado


def _path():
    return config.state_dir() / "pkg-story.json"


def _load() -> dict:
    if _state["data"] is None:
        d = config.read_json(_path(), {})
        d = d if isinstance(d, dict) else {}
        for k, kind in (("runs", dict), ("ports", dict), ("warned", dict), ("own", dict), ("held", list)):
            if not isinstance(d.get(k), kind):
                d[k] = kind()
        _state["data"] = d
    return _state["data"]


def clear() -> None:
    _state.clear()
    _state.update(data=None, said={})
    _runs_mem.clear()


# ── la instalación en curso ──────────────────────────────────────────────────
def _runs(now: float, gone: bool) -> list[dict]:
    """Las tandas recientes (_all_runs). El reparto de las acciones en tandas solo depende de lo que dicen los registros
    de paquetes y de si hay un gestor en marcha: se hace una vez mientras sigan iguales."""
    from arx.modules import pkgtx
    wins, log = pkgtx.windows(), _apt_log()
    kept = _runs_mem.get(gone)
    if kept is not None and kept["wins"] is wins and (kept["log"] is log or not kept["log"] and not log) and \
            (kept["open"] is None or kept["ended"] == pkgtx._end(kept["open"])):
        runs = kept["runs"]
    else:
        opened = next((w for ws in wins.values() for w in ws if w["t1"] is None), None)
        ended = None if opened is None else pkgtx._end(opened)
        runs = _all_runs(wins, log, gone)
        _runs_mem[gone] = {"wins": wins, "log": log, "open": opened, "ended": ended, "runs": runs}
    return [dict(r) for r in runs if r["packages"] and (r["t1"] is None or now - r["t1"] < RUN_RECENT_S)]


_runs_mem: dict = {}


def _all_runs(wins: dict, log: list[dict], gone: bool) -> list[dict]:
    """Las tandas de acciones que ponen (o que quitan) paquetes, enteras: la clave de una no cambia mientras
    se la mira. Otra persona, o un paquete que entre medias hizo el camino contrario, empieza otra tanda.
    `quiet`: desde cuándo no se sabe de ella; `later`: los que se volvieron a poner (o a quitar) después."""
    from arx.modules import pkgtx
    acts, other = [], {}
    for name, ws in wins.items():
        for w in ws:
            begin = w["t1"] if "pid" in w else w["t0"]   # (en rpm la ventana empieza antes de la operación, por si acaso)
            if (w["kind"] in _GONE) == gone:
                acts.append((begin, pkgtx._end(w), name, w))
            elif not gone or w["kind"] in pkgtx._PUTS:
                other.setdefault(name, []).append(begin)
    runs: list[dict] = []
    at: dict[str, float] = {}   # la última vez de cada paquete
    starts = [e["start"] for e in log]
    starts = starts if all(a <= b for a, b in zip(starts, starts[1:])) else None
    for begin, end, name, w in sorted(acts, key=lambda a: a[0]):
        puts = gone or w["kind"] in pkgtx._PUTS
        last = runs[-1] if runs else None
        mine = last is not None and name in last["packages"]
        if not puts and not mine:   # lo que dispara en otro paquete (man-db, libc-bin) no es de esta tanda ni la alarga
            continue
        # configurar o disparar algo de lo que se acaba de poner sigue siendo la misma instalación
        gap = RUN_GAP_S if puts else PORT_AFTER_S
        who = _who(w, begin, log, starts) if puts else None
        if last is None or last["t1"] is not None and begin - last["t1"] > gap or \
                puts and mine and any(at[name] < t <= begin for t in other.get(name, ())) or \
                who is not None and last["who"] not in (None, who):
            last = {"key": ("r" if gone else "") + str(int(begin)), "t0": begin, "t1": begin, "quiet": begin, "who": who,
                    "packages": {}, "fresh": set(), "later": set()}
            runs.append(last)
        last["t1"] = None if end is None or last["t1"] is None else max(last["t1"], end)
        last["quiet"] = max(last["quiet"], float(w.get("seen") or end or begin))
        if puts:
            at[name] = begin
            last["who"] = last["who"] if who is None else who
            ver = str(w.get("ver") or "")
            if ver != "<none>" or name not in last["packages"]:
                last["packages"][name] = "" if ver == "<none>" else ver
            if w["kind"] not in _UPDATES or w.get("old") == ver:
                last["fresh"].add(name)
            # (una acción que se quedó a medias no cuenta como hecha y deshecha)
            if w["t1"] is not None and not w.get("cut") and any(t >= begin for t in other.get(name, ())):
                last["later"].add(name)
    return runs


def _who(w: dict, at: float, log: list[dict], starts: list[float] | None = None) -> str | None:
    """Quién pidió una acción: el usuario de la sesión (rpm) o el que anotó apt; "" si apt anotó que nadie con sudo, None
    si no consta. `starts`: los comienzos de `log`, si van en orden (se busca por la mitad)."""
    if "pid" in w:
        return str(w["auid"]) if w.get("auid") is not None else None
    if starts is not None:
        i = bisect.bisect_right(starts, at)
        last = log[i - 1] if i else None
    else:
        last = next((e for e in reversed(log) if e["start"] <= at), None)
    return last["by"] or "" if last and (last["end"] is None or at <= last["end"] + 2) else None


def installs(now: float) -> list[dict]:
    """Las instalaciones recientes: [{key, t0, t1, packages: {nombre: versión}}]; `t1` None si aún no ha cerrado."""
    return _runs(now, False)


def removals(now: float) -> list[dict]:
    """Las retiradas recientes, igual, con los paquetes que ya no están instalados o que se volvieron a poner después."""
    out = []
    for r in _runs(now, True):
        if r["t1"] is not None:
            r["packages"] = {n: v for n, v in r["packages"].items() if n in r["later"] or not _installed(n)}
        if r["packages"]:
            out.append(r)
    return out


def _installed(name: str) -> bool:
    from arx.modules import pkgdb, pkgseal, rpmdb
    if pkgdb.backend() == "rpm":
        base = rpmdb.db()
        return base is None or bool(base.headers_of(name))
    return any(v["name"] == name for v in pkgseal._status_cached().values())


def _requester(run: dict) -> tuple[list, str]:
    """(quiénes, para saber si tienen una historia abierta; nombre que se enseña). Vacío si no consta."""
    from arx.modules import intrusion, pkgaccounts, pkgdb, pkgtx
    who = []
    if not run["key"].startswith("r") and (made := pkgaccounts.made()):
        runs = installs(time.time())
        who = [a for m in made.values() if (_run_of(m, runs) or {}).get("key") == run["key"] for a in m["auids"]]
    if pkgdb.backend() == "rpm":
        who += [str(o.get("auid")) for o in pkgtx._load_ops() if run["t0"] <= o["at"] <= (run["t1"] or o["at"])]
    names = [n for w in who if (n := intrusion._name_of_uid(w) if str(w).isdigit() and w != "4294967295" else None)]
    if not names:   # lo que anotó apt (del entorno de sudo)
        names = _apt_requester(run)
    return sorted(set(names)), ", ".join(sorted(set(names))[:3])


def _apt_requester(run: dict) -> list[str]:
    return _apt_entry(run)[0]


def _apt_log() -> list[dict]:
    """Lo último que anotó apt: [{start, end (None: aún en marcha), by, names (pedidos por su nombre), words}]."""
    from arx.modules import actionlog, statsig
    try:
        with open(APT_HISTORY, "rb") as f:
            sig = (APT_HISTORY, statsig.sig(os.fstat(f.fileno())))
            if _state.get("apt_sig") == sig:
                return _state["apt"]
            f.seek(max(0, os.fstat(f.fileno()).st_size - 65536))
            text = f.read().decode("utf-8", "replace")
    except OSError:
        return []
    out: list[dict] = []
    e: dict | None = None
    for line in textlines(text):
        k, _, v = line.partition(": ")
        if k == "Start-Date":
            start = actionlog._local_epoch(v.replace("  ", " ").strip())
            e = None if start is None else {"start": start, "end": None, "by": None, "names": set(), "words": set()}
            out += [e] if e else []
        elif e is None:
            continue
        elif k == "Requested-By" and (m := re.match(r"^(\S+) \(\d+\)", v.strip())):
            e["by"] = m.group(1)
        elif k == "Install":   # «redis-server:arm64 (7.0), libatomic1:arm64 (14.2, automatic)»
            e["names"] = {m[1] for m in re.finditer(r"([^\s:,()]+)(?::\w+)? \(([^)]*)\)", v) if "automatic" not in m[2]}
        elif k == "Commandline":   # «apt-get purge -y exim4 redis-server:arm64»
            e["words"] = {t.partition("=")[0].partition(":")[0] for t in v.split()}
        elif k == "End-Date":
            e["end"] = actionlog._local_epoch(v.replace("  ", " ").strip())
            if e["end"] is None:
                out.pop()
            e = None
    for x in out[:-1]:   # solo la última puede seguir en marcha: a las demás las cortaron
        x["end"] = x["start"] if x["end"] is None else x["end"]
    _state.update(apt_sig=sig, apt=out)
    return out


def _apt_entry(run: dict) -> tuple[list[str], set[str]]:
    """(quién, qué paquetes pidió por su nombre), de lo que anotó apt de esa instalación."""
    out, asked = [], set()
    for e in _apt_log():
        ran = 0 <= run["t0"] + 2 - e["start"] < RUN_RECENT_S if e["end"] is None else \
            e["start"] <= run["t0"] + 2 and e["end"] >= run["t0"] - 2
        if ran and run.get("who") in (None, e["by"] or ""):
            asked |= e["words"] if run["key"].startswith("r") else e["names"]
            out += [e["by"]] if e["by"] else []
    return out, asked


# ── cada pieza ───────────────────────────────────────────────────────────────
def _file(path: str, packages) -> str:
    """«ok» | «pending» | «no»: el fichero es de uno de esos paquetes, y está como lo dejó un repositorio firmado."""
    from arx.modules import guard, provenance
    try:
        pkg = provenance.package_of(path)
    except provenance.NoAnswer:
        return "pending"
    if not pkg or pkg.partition(":")[0] not in packages:
        return "no"
    return guard._pkg_file_strict(path)


LINK_LAID_S = 600.0        # lo que tarda como mucho un paquete en poner un enlace después del fichero al que lleva


def _link_moved(path: str, real: str, pkg: str) -> bool:
    """¿Se puso el enlace fuera de la instalación? Si no es de una transacción de su paquete, pero tampoco lo es el
    fichero al que lleva, y están puestos a la vez (un sistema copiado o restaurado de una imagen: las horas son las de la
    copia), la hora no dice nada, y se decide por de quién son y si están intactos."""
    from arx.modules import pkgtx
    laid, made = os.lstat(path).st_ctime, os.stat(real).st_ctime
    return pkgtx.transaction(pkg, laid) is None and \
        (laid - made > LINK_LAID_S or pkgtx.transaction(pkg, made) is not None)


def _program(path: str, packages) -> str:
    """Lo que ejecuta una unidad. Un enlace (redis-server → redis-check-rdb) vale si lo puso la instalación en su propia
    transacción y lleva a un fichero de ella."""
    from arx.modules import guard, provenance
    if not os.path.islink(path):
        return guard._pkg_file_strict(path)
    real = os.path.realpath(path)
    try:
        pkg = provenance.package_of(path)
        # el de otro paquete, que lleva a un fichero de ese mismo paquete y se puso a la vez que él: /sbin/modprobe → kmod
        if pkg and pkg.partition(":")[0] not in packages and provenance.package_of(real) == pkg and \
                os.lstat(path).st_ctime - os.stat(real).st_ctime <= LINK_LAID_S:
            return guard._pkg_file_strict(real)
        if not pkg or pkg.partition(":")[0] not in packages or _link_moved(path, real, pkg):
            return "no"
    except provenance.NoAnswer:
        return "pending"
    except OSError:
        return "no"
    return _file(real, packages)


def _worst(verdicts: list[str]) -> str:
    return "no" if not verdicts or "no" in verdicts else "pending" if "pending" in verdicts else "ok"


def _script(path: str, packages) -> str:
    """El guion de /etc/init.d, que es un fichero de configuración del paquete: como lo trajo."""
    from arx.modules import provenance
    try:
        pkg = provenance.package_of(path)
        return "ok" if pkg and pkg.partition(":")[0] in packages and not os.path.islink(path) and \
            provenance.conffile_intact(path, pkg) is True and \
            provenance.signed_origin(pkg, installed_only=True)[0] else "no"
    except provenance.NoAnswer:
        return "pending"


def _arx_wrote(path: str) -> bool:
    """El añadido que Arx pone a una unidad (su perfil, su confinamiento), por su contenido exacto: no cambia de quién es
    el servicio. Tras confinarlo, su puerto de siempre salía como uno nuevo en cuanto volvía a arrancar."""
    from arx.modules import provenance
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            return False
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            return provenance._is_arx_dropin(path, f.read(65536))
    except OSError:
        return False


def _unit(unit: str, packages) -> str:
    """La unidad, sus añadidos, lo que ejecuta y sus ficheros de entorno son de la instalación (lo que ejecuta puede ser
    de otro paquete firmado: un intérprete)."""
    from arx.modules import guard, provenance
    if not unit or guard._TRANSIENT.search(unit):
        return "no"
    frag, drops = guard._unit_files(unit)
    entries = guard._exec_entries(unit)
    script = f"/etc/init.d/{unit.removesuffix('.service')}" if frag.startswith(SYSV_DIR) else ""
    if not frag or not entries or frag.startswith("/run/") and not script:
        return "no"
    out = [_script(script, packages) if script else _file(frag, packages)] + [
        guard._pkg_file_strict(p) for p in drops if not _arx_wrote(p)]
    for path, argv in entries:
        if script:   # systemd escribe esta unidad al leer el guion de arranque: solo puede ejecutar ese guion
            out.append("ok" if path == script else "no")
            continue
        if "/" not in path:   # `ExecReload=kill …`: systemd lo busca en sus directorios, en este orden
            path = shutil.which(path, path=UNIT_PATH) or path
        out += [_program(path, packages)] + [guard._pkg_file_strict(p) for p in guard._interp_scripts(path, argv)]
    for path in guard._unit_env_files(unit):
        path = path.lstrip("-")
        if os.path.lexists(path) and guard._pkg_file_strict(path) != "ok":
            try:
                pkg = provenance.package_of(path)
            except provenance.NoAnswer:
                out.append("pending")
                continue
            out.append("ok" if (provenance.conffile_intact(path, pkg) is True if pkg else _made_env(path, packages))
                       else "no")
    return _worst(out)


def _made_env(path: str, packages) -> bool:
    """El fichero de entorno que escribe el guion del paquete al instalarse (/etc/default/exim4): de root, nacido en su
    transacción y con valores sencillos (ni rutas ni variables que cambien qué se carga)."""
    from arx.modules import execwatch, pkgtx
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022 or st.st_size > 16384 or \
                not any(pkgtx.transaction(p, st.st_ctime) for p in packages):
            return False
        with open(path, encoding="utf-8", newline="") as f:
            lines = [ln.strip() for ln in re.split(r"[\r\n]", f.read())]
    except (OSError, ValueError):
        return False
    for line in lines:
        if not line or line[0] in "#;":
            if line.endswith("\\"):
                return False
            continue
        m = re.fullmatch(r"""([A-Z][A-Z0-9_]*)=(["']?)([\w .,:+-]*)\2""", line, re.ASCII)
        if not m or m[1] in execwatch._INJECT_ENV or m[1].startswith("LD_") or m[1] == "PATH":
            return False
    return True


def _port(target: dict, packages) -> tuple[str, dict]:
    """(veredicto, {exes, units}) de quien escucha en un puerto."""
    from arx.modules import containers, exeid, provenance, sensors, snapwrote
    pids = provenance._listener_pids(str(target.get("proto")), int(target["port"]), target.get("exposed"))
    if not pids or any(containers.of_pid(p) for p in pids):
        return "no", {}
    exes, units, out = set(), set(), []
    for pid in pids:
        unit = sensors._unit_of_pid(str(pid))
        try:
            exe = os.readlink(f"/proc/{pid}/exe")
        except OSError:
            return "pending", {}
        if unit and unit.startswith("snap."):         # sin la revisión: cambia varias veces al mes
            seller, snap = snapwrote.serves(pid, unit)
            out.append("pending" if seller is None else
                       "ok" if snapwrote.trusted(seller) and f"snap:{snap}" in packages else "no")
            at = snapwrote.place(exe)
            exes.add(f"snap:{at.snap}/{at.rest}" if at else exe)
            units.add(unit)
            continue
        if exe.endswith(" (deleted)") or not unit or exeid.another(pid, exe):
            return "no", {}
        if exe not in exes:
            out.append(_file(exe, packages))
        if unit not in units:
            out.append(_unit(unit, packages))
        exes.add(exe)
        units.add(unit)
    return _worst(out), {"exes": sorted(exes), "units": sorted(units)}


_INTERPRETER = re.compile(r"^(?:python|perl|ruby|php|node|java|lua|tclsh|wish|guile|gawk|mawk|busybox|(?:ba|da|z|k|mk|c|tc|fi)?sh)"
                          r"[0-9.\-a-z]*$")


def _harm(exe: str, f: dict) -> bool:
    """Las señales de daño del programa. Los procesos que un servicio saca de sí mismo (los de postgres) no los lanzó
    un servicio de red ajeno: se juzga al primero. En un intérprete, el mismo ejecutable no dice qué se ejecuta."""
    from arx.modules import provenance, response
    pids = response._pids_for_exe(exe)
    if not _INTERPRETER.match(os.path.basename(exe)):
        same = set(pids)
        pids = [p for p in pids if provenance._ppid(p) not in same]
    return bool(provenance.harm_signals(exe, pids, f))


def _item(f: dict, run: dict, now: float, base: dict) -> tuple[str, dict]:
    """(«ok» | «pending» | «no», lo que aporta al resumen) de un hallazgo dentro de una instalación."""
    from arx.modules import baseline, guard, procring
    kind, item, target = f.get("kind"), str(f.get("item") or ""), f.get("target") or {}
    packages = run["packages"]
    if kind == "services":
        v = _unit(item, packages)
        return ("no", {}) if v == "ok" and not baseline.accept("services", item) else (v, {"services": [item]})
    if kind == "executables" and item.startswith("/"):
        v = _file(item, packages)
        own = v != "no"
        if not own and (item in MANAGERS or procring.ran(item, run["t0"] - 5)):
            v = guard._pkg_file_strict(item)   # lo que puso en marcha la instalación, de otro paquete firmado
        if v == "ok" and (_harm(item, f) or own and not baseline.accept("executables", item)):
            return "no", {}
        return v, {"programs": [item]} if own else {}
    if kind == "listen_ports" and target.get("port") and not target.get("gone"):
        if run["t1"] is not None and now - run["t1"] > PORT_AFTER_S:
            return "no", {}
        v, by = _port(target, packages)
        if v == "ok":
            learning = not (base.get("meta") or {}).get("sealed") or baseline.in_maturation(base)
            if not (learning and baseline.accept("listen_ports", item)):
                _keep_port(item, {**by, "packages": sorted(packages)}, now)
        return v, {"ports": [item], "services": by.get("units", [])}   # (el servicio, aunque ya se conociera)
    return "no", {}


def _half_placed(path: str, run: dict, now: float) -> bool:
    """El fichero que el gestor está dejando en su sitio (`cron.daily/x.dpkg-new`), nacido en una instalación en marcha:
    en un momento tiene su nombre y se juzga con él. Si se queda, avisa."""
    from arx.modules import pkgtx
    if pkgtx._stem(path) == path or run["t1"] is not None and now - run["t1"] > RUN_GAP_S:
        return False
    try:
        return os.lstat(path).st_ctime >= run["t0"] - 5
    except FileNotFoundError:
        return True
    except OSError:
        return False


def _known_port(f: dict) -> bool:
    """Un puerto ya contado: sigue abierto por el mismo programa de paquete, en la misma unidad. Si no, vuelve a avisar."""
    known = _load()["ports"].get(str(f.get("item")))
    if not known or (f.get("target") or {}).get("gone"):
        return False
    v, by = _mover(str(f["item"])) if known.get("files") else _port(f["target"], known["packages"])
    if v == "pending":
        f["postponed"] = True
        return False
    if v == "ok" and set(by["exes"]) <= set(known["exes"]) and set(by["units"]) <= set(known["units"]) and \
            by.get("files") == known.get("files"):
        return True
    del _load()["ports"][str(f["item"])]
    return False


def _moving(item: str) -> bool:
    """¿Es un puerto TCP solo local de los que reparte el núcleo? Un programa que pide «el que sea» (containerd) escucha en
    otro cada vez que arranca."""
    from arx.modules import baseline
    m = re.fullmatch(r"tcp (\d+) local", item)
    lo, hi = baseline._ephemeral_range()
    return bool(m) and lo <= int(m[1]) <= hi


def _births(item: str) -> list | None:
    """Los procesos que escuchan en ese puerto: [arranque de la máquina, pid, comienzo]. None si alguno ya no está."""
    from arx.modules import provenance, sensors
    out = [[sensors._boot_id(), pid, sensors._start_ticks(pid)] for pid in provenance._listener_pids("tcp", int(item.split()[1]))]
    return sorted(out) if out and all(b[2] is not None for b in out) else None


def _as_put(path: str) -> tuple[str, list]:
    """(veredicto, [ruta real, contenido]) de un fichero de un servicio puesto a mano: el de un paquete, intacto; el que
    no es de ninguno, por su resumen, y solo si nadie más que root puede cambiarlo."""
    from arx.modules import exeid, fsworker, guard, provenance
    real = os.path.realpath(path)
    try:
        if provenance.package_of(real):
            return guard._pkg_file_strict(real), [real, "package"]
        st = os.lstat(real)
    except provenance.NoAnswer:
        return "pending", []
    except OSError:
        return "no", []
    chain = fsworker.chain(path)   # el fichero y cada directorio, por la ruta escrita y por la real
    if not stat.S_ISREG(st.st_mode) or chain and any(at and (at["uid"] != 0 or at["mode"] & 0o022) for _p, at, *_ in chain):
        return "no", []
    got = exeid._sum(real, st) if chain and all(x[1] for x in chain) else None
    return ("ok", [real, got]) if got else ("pending", [])   # un disco que no contesta no es un cambio


def _by_hand(pids) -> tuple[str, dict]:
    """(veredicto, {exes, units, files}) de un servicio que nadie empaquetó (k3s, o containerd copiado en /usr/local).
    No hay paquete que lo avale: lo que lo identifica es el contenido de cada fichero suyo, y con uno distinto es otro."""
    from arx.modules import containers, exeid, guard, sensors
    exes, units = set(), set()
    for pid in pids:
        unit = sensors._unit_of_pid(str(pid))
        try:
            exe = os.readlink(f"/proc/{pid}/exe")
        except OSError:
            return "pending", {}
        if not unit or unit.startswith("snap.") or guard._TRANSIENT.search(unit) or containers.of_pid(pid) or \
                exe.endswith(" (deleted)") or exeid.another(pid, exe) or _INTERPRETER.match(os.path.basename(exe)):
            return "no", {}
        exes.add(exe)
        units.add(unit)
    parts = set(exes)
    for unit in units:
        frag, drops = guard._unit_files(unit)
        entries = guard._exec_entries(unit)
        if not frag or not entries or frag.startswith("/run/"):
            return "no", {}
        parts |= {frag} | {p for p in drops if not _arx_wrote(p)}
        for path, argv in entries:
            path = path if "/" in path else shutil.which(path, path=UNIT_PATH) or path
            parts |= {path, *guard._interp_scripts(path, argv)}
        parts |= {p for p in guard._unit_env_files(unit) if os.path.lexists(p)}
    files = {}
    for path in sorted(parts):
        v, files[path] = _as_put(path)
        if v != "ok":
            return v, {}
    return "ok", {"exes": sorted(exes), "units": sorted(units), "files": files}


def _mover(item: str) -> tuple[str, dict]:
    """(veredicto, apunte) del servicio que escucha en un puerto de los que cambian de número."""
    from arx.modules import exeid, provenance
    target = {"proto": "tcp", "port": int(item.split()[1])}
    born = _births(item)
    packages = set()
    for _boot, pid, _start in born or ():
        try:
            pkg = exeid.package(pid, os.readlink(f"/proc/{pid}/exe"))
        except (OSError, provenance.NoAnswer):
            return "pending", {}
        if not pkg:
            v, by = _by_hand([b[1] for b in born])
            return v, {**by, "packages": [], "born": born} if by else {}
        packages.add(pkg.partition(":")[0])
    if not packages:
        return "no", {}
    v, by = _port(target, packages)
    # en un intérprete, el mismo ejecutable no dice qué se ejecuta
    if v != "no" and any(_INTERPRETER.match(os.path.basename(exe)) for exe in by.get("exes", ())):
        return "no", {}
    return v, {**by, "packages": sorted(packages), "born": born} if v != "no" and by else {}


def _keep_port(item: str, rec: dict, now: float, where: str = "ports") -> None:
    ports = _load()[where]
    ports[item] = {**rec, "at": now}
    for old in sorted(ports, key=lambda p: ports[p]["at"])[:-MAX_PORTS]:
        del ports[old]


def keep(change) -> None:
    """Cambia la memoria desde fuera de `absorb` y, si de verdad cambia, la guarda."""
    d = _load()
    before = repr(d)
    change()
    if repr(d) != before:
        config.write_json(_path(), d, soft=True)


def _owner(item: str, now: float) -> dict | None:
    """El apunte del servicio que escucha en ese puerto, si lo hay; de lo que no es de uno no se vuelve a preguntar en un
    rato."""
    asked = _state.setdefault("movers", {})
    for old in [i for i, at in asked.items() if not 0 <= now - at < MOVER_AGAIN_S]:
        del asked[old]
    if item in asked:
        return None
    v, rec = _mover(item)
    if v != "pending":
        asked[item] = now
        for old in sorted(asked, key=lambda i: asked[i])[:-MAX_PORTS]:
            del asked[old]
    # «pending» con dueño: falta saber si es de fiar, y eso se exige al reconocer el número nuevo; de quién era este
    # solo se puede apuntar mientras escucha (un reinicio puede llegar antes que la respuesta)
    return rec if rec.get("born") else None


def _note_movers(base: dict, now: float) -> None:
    """De quién es cada puerto conocido de los que cambian de número: cuando su servicio vuelva a arrancar, el nuevo se
    reconoce por el servicio y no por el número."""
    ports = _load()["ports"]
    known = {str(i) for i in (base.get("sets") or {}).get("listen_ports") or ()} | set(ports)
    for item in sorted(i for i in known if (ports.get(i) or {}).get("born") is None and _moving(i))[:MAX_PORTS]:
        if (rec := _owner(item, now)) is not None:
            _keep_port(item, rec, now)


def _note_warned(f: dict, now: float) -> None:
    """De quién es un puerto de esos del que se acaba de avisar. El aviso sigue su camino; cuando su servicio vuelva a
    arrancar con otro número, es el mismo puerto y no otro aviso. El que nadie empaquetó no se apunta aquí: a ese solo lo
    avala la línea base, así que avisa hasta que una persona lo acepte."""
    item, warned = str(f.get("item")), _load()["warned"]
    if (f.get("target") or {}).get("gone") or f.get("postponed") or item in warned or not _moving(item):
        return
    rec = _owner(item, now)
    if rec is not None and rec.get("files"):
        _state["movers"].pop(item, None)   # al aceptarlo se apunta sin esperar
    elif rec is not None and not any(_harm(e, f) for e in rec["exes"]):
        _keep_port(item, rec, now, "warned")


def _moved_port(f: dict, now: float) -> bool:
    """El puerto de siempre de un servicio, con otro número porque el servicio volvió a arrancar: mismo programa y misma
    unidad, intactos (o, sin paquete, con el mismo contenido); procesos nuevos, y el número de antes ya no escucha. Se
    toma en su lugar. Sin alguna de esas cosas, avisa como cualquier puerto nuevo."""
    from arx.modules import provenance
    item, ports, warned = str(f.get("item")), _load()["ports"], _load()["warned"]
    if (f.get("target") or {}).get("gone") or not _moving(item):
        return False
    before = {k: r for k, r in {**warned, **ports}.items() if r.get("born") and k != item and _moving(k)}
    if not before:
        return False
    v, rec = _mover(item)
    if v == "pending":
        f["postponed"] = True
    if v != "ok" or not rec["born"]:
        return False
    for old, was in before.items():
        if was["exes"] == rec["exes"] and was["units"] == rec["units"] and was.get("files") == rec.get("files") and \
                not any(b in was["born"] for b in rec["born"]) and \
                not provenance._listener_pids("tcp", int(old.split()[1])) and not any(_harm(e, f) for e in rec["exes"]):
            ports.pop(old, None)
            warned.pop(old, None)
            _keep_port(item, rec, now)
            return True
    return False


def _passwd(f: dict, base: dict) -> str:
    """El cambio de /etc/passwd que ve la integridad: «ok» si todo lo añadido y todo lo quitado son cuentas ya explicadas (y
    la base pasa a estar así); «pending» mientras la transacción no cierre."""
    from arx.modules import baseline, burst, cfgsem, integrity, pkgaccounts
    if "|perm:" in str(f.get("fp_key") or ""):
        return "no"
    before = (base.get("integrity_files") or {}).get("/etc/passwd")
    now = integrity.state("/etc/passwd", "passwd")
    if not before or not now or not now.get("ok") or any(before.get(k) != now.get(k) for k in ("mode", "uid", "gid")):
        return "no"
    change = cfgsem.classify("passwd", integrity._parsed(before), integrity._parsed(now))
    if change is None:
        return "no"

    def told(lines, accounts: dict) -> bool:
        known = {" ".join(m["line"].split()) for m in accounts.values()}
        return all(" ".join(str(x).split()) in known for x in lines)
    if (change.added or change.removed) and told(change.added, pkgaccounts.made()) and \
            told(change.removed, pkgaccounts.gone()):
        state = {**now, "by_package": True}
        baseline.adopt_integrity_files({"/etc/passwd": state})
        base["integrity_files"]["/etc/passwd"] = state
        burst.forget("/etc/passwd")
        return "ok"
    return "pending" if pkgaccounts.waiting() else "no"


# ── el resumen ───────────────────────────────────────────────────────────────
def _exposed(item: str) -> bool:
    return not item.endswith(" local")


def _port_text(item: str) -> str:
    proto, port = item.split(" ")[:2]
    return port if proto == "tcp" else f"{port}/{proto}"


def _join(items: list[str], n: int = MAX_NAMED) -> str:
    more = len(items) - n
    return ", ".join(items[:n]) + (tr(" and {n} more", n=more) if more > 0 else "")


def _named(run: dict, story: dict) -> list[str]:
    """Los que se pidieron y los que aportan algo primero; del resto se dice cuántos son."""
    from arx.modules import provenance
    count: dict[str, int] = {p: 100 for p in _apt_entry(run)[1] if p in run["packages"]}
    paths = [(p, 1) for p in story.get("programs", [])]
    for unit in story.get("services", []):
        from arx.modules import guard
        paths.append((guard._unit_files(unit)[0], 10))
    for path, weight in paths:
        try:
            pkg = (provenance.package_of(path) or "").partition(":")[0]
        except provenance.NoAnswer:
            continue
        if pkg in run["packages"]:
            count[pkg] = count.get(pkg, 0) + weight
    tools = [p for p in run["packages"] if p in NETWORK_TOOLS]
    first = tools + sorted((p for p in count if p not in tools), key=lambda p: (-count[p], p))
    return first + sorted(p for p in run["packages"] if p not in first)


def _finding(run: dict, story: dict) -> dict:
    from arx.modules import pkgdb
    packages, names = run["packages"], _named(run, story)
    manager = "dnf" if pkgdb.backend() == "rpm" else "apt"
    out = [p for p in story.get("ports", []) if _exposed(p)]
    local = [p for p in story.get("ports", []) if not _exposed(p)]
    tools = [p for p in names if p in NETWORK_TOOLS]
    sev = "high" if out and tools else "med" if out or tools else "low"
    by = story.get("by") or _requester(run)[1]
    story["by"] = by
    # se nombran los que dejaron algo; las bibliotecas que vinieron con ellos, en número
    asked = len(_apt_entry(run)[1] & set(packages))
    shown = names[:max(1, min(MAX_NAMED, max(asked, len(story.get("services", [])) + len(tools))))]
    what = _join([f"{p} {re.sub('^[0-9]+:', '', packages[p])}".strip() for p in shown] +
                 [""] * (len(names) - len(shown)), len(shown))
    if run.get("fresh", packages) & set(shown):
        said = tr("{what} was installed (signed repository; {manager}, started by {who})", what=what, manager=manager,
                  who=by) if by else tr("{what} was installed (signed repository; {manager})", what=what, manager=manager)
    else:
        said = tr("{what} was updated (signed repository; {manager}, started by {who})", what=what, manager=manager,
                  who=by) if by else tr("{what} was updated (signed repository; {manager})", what=what, manager=manager)
    left = []
    shells = story.get("shells") or {}
    if closed := [n for n in story.get("accounts", []) if n not in shells]:
        left.append(tr("system account {names} (it cannot log in)", names=_join(closed)))
    left += [tr("system account {name} (with the shell {shell}, but with no password or keys to log in with)", name=n,
                shell=shells[n]) for n in story.get("accounts", []) if n in shells][:MAX_NAMED]
    if story.get("services"):
        left.append(tr("service {names}", names=_join([s.removesuffix(".service") for s in story["services"]])))
    if local:
        left.append(tr("local port {names}", names=_join([_port_text(p) for p in local])))
    if story.get("logins"):
        left += _signs_in(story["logins"])
    detail = said + (": " + ", ".join(left) if left else "")
    if out:
        detail = tr("port {names} is now open to the network", names=_join([_port_text(p) for p in out])) + " · " + detail
    why = tr("everything it left on the server belongs to the package and is intact; whatever did not match has its own "
             "alert")
    if tools:
        why = tr("{names} gives remote access or carries traffic elsewhere: check that somebody here wanted it",
                 names=_join(tools)) + " · " + why
    elif out:
        why = tr("anyone who reaches this server on the network can reach it: if it should not be so, close the port or "
                 "limit it in its configuration") + " · " + why
    return {"sev": sev, "kind": KIND, "detail": detail[:400], "why": why,
            "target": {"packages": {p: packages[p] for p in names[:40]}, "accounts": story.get("accounts", []),
                       "services": story.get("services", []), "ports": story.get("ports", []),
                       "programs": story.get("programs", [])[:40], "logins": story.get("logins", []), "by": by},
            "fp_key": f"{KIND}|{run['key']}"}


def _run_of(made: dict, runs: list[dict]) -> dict | None:
    """La instalación en la que nació una cuenta: la última con su paquete que ya había empezado."""
    return next((r for r in reversed(runs) if set(r["packages"]) & set(made["packages"]) and
                 made["at"] >= r["t0"] - 5), None)


def _still(name: str, made: dict) -> bool:
    """Una cuenta con intérprete entra solo mientras nada permita usarlo; las demás ya se probaron al crearse."""
    from arx.modules import pkgaccounts
    return not pkgaccounts.shell_of(made["line"]) or pkgaccounts.bare(name, made["line"])


def _again(run: dict, story: dict, f: dict, now: float) -> dict | None:
    """El incidente, si dice algo que no se había dicho. Una pieza más pone al día la misma entrada sin volver a
    notificar; solo se notifica otra vez si sube la gravedad."""
    parts = {f"{k}|{x}" for k in (*PIECES[:3], "files", "logins") for x in story.get(k, [])} | \
        {f"p|{p}|{v}" for p, v in run["packages"].items()}
    n = int(story.get("n") or 0) + 1
    rises = n > 1 and SEVS.index(f["sev"]) > SEVS.index(story.get("sev", "low"))
    if n > 1:
        if parts <= set(story.get("said") or ()) and not rises:
            return None
        at = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(now))
        f["burst"] = {"n": n, "window_s": int(max(0, now - run["t0"])), "phase": "escalated" if rises else "update",
                      "changes": [{"at": at, "sev": f["sev"], "what": f["detail"][:200]}], "omitted": n - 1}
    _state["said"][f["fp_key"]] = (run["key"], {"said": sorted(parts | set(story.get("said") or ())), "n": n,
                                                "sev": f["sev"] if n == 1 or rises else story["sev"]})
    return f


def told(failed=()) -> None:
    """Los incidentes del barrido ya están registrados (menos los `failed`): desde ahora solo se cuenta lo que añadan."""
    said, _state["said"] = _state["said"], {}
    d, new = _load(), False
    for fp, (key, what) in said.items():
        if fp not in failed and key in d["runs"]:
            d["runs"][key].update(what)
            new = True
    if new:
        config.write_json(_path(), d, soft=True)


def _tell(run: dict, runs: list[dict], now: float) -> dict | None:
    """El incidente de esta instalación, cuando ya ha dejado todo, o su puesta al día si después dejó algo más."""
    from arx.modules import pkgaccounts
    if run["t1"] is None:
        return None
    # una cuenta ya probada entra aunque su aviso propio no llegue (un grupo de cuentas se cuenta en otro sitio)
    mine = {n: m for n, m in pkgaccounts.made().items() if _run_of(m, runs) is run and _still(n, m)}
    if mine:
        kept = _load()["runs"].setdefault(run["key"], {})
        have = kept.setdefault("accounts", [])
        have += [n for n in mine if n not in have]
        if shells := {n: sh for n, m in mine.items() if (sh := pkgaccounts.shell_of(m["line"]))}:
            kept.setdefault("shells", {}).update(shells)
    story = _load()["runs"].get(run["key"])
    if not story or not any(story.get(k) for k in (*PIECES, "logins")):
        return None
    if not any(_exposed(p) for p in story.get("ports", [])) and now - run["quiet"] < SETTLE_S:
        return None
    return _again(run, story, _finding(run, story), now)


# ── lo que se quita ──────────────────────────────────────────────────────────
def _barred(run: dict, blocked: dict) -> bool:
    from arx.modules import pkgaccounts
    if run["key"] not in blocked:
        blocked[run["key"]] = pkgaccounts.open_story(_requester(run)[0])
    return blocked[run["key"]]


def _note_owners(base: dict, now: float, gone=()) -> None:
    """De qué paquete es cada fichero vigilado, apuntado mientras está: cuando se quita el paquete ya no se puede
    preguntar. Un enlace es de quien trae el fichero al que lleva. Solo cuando cambian los paquetes o lo vigilado.
    Lo que se llevó una retirada reciente sigue apuntado aunque ya no se vigile: queda por juzgar lo que nombraba."""
    from arx.modules import nssorder, pkgdb, pkgtx, provenance
    d = _load()
    files = base.get("integrity_files") or {}
    libs = {f"libnss_{s}.so.2": s for s in nssorder.names((files.get(nssorder.PATH) or {}).get("canon") or ())}
    paths = sorted({p for p in files if isinstance(p, str) and p.startswith("/")} |
                   {p for s in libs.values() for p in nssorder.libraries(s)} |
                   {p for p in d["own"] if os.path.basename(p) in libs})
    gen = pkgdb.generation() if paths else None
    if gen is None or pkgtx.open_now(now):
        return
    sig = f"{gen}|{hashlib.sha256(chr(0).join(paths).encode('utf-8', 'surrogateescape')).hexdigest()}"
    if d.get("own_sig") == sig:
        return
    real = {p: r for p in paths if os.path.lexists(p) and os.path.exists(r := os.path.realpath(p))}
    try:
        owners = pkgdb.owners(sorted(set(real.values())))
    except provenance.NoAnswer:
        return
    leaving, watched = {n for r in gone for n in r["packages"]}, set(paths)
    own = {p: pkg for p, pkg in d["own"].items()
           if p not in real and (p in watched or pkg in leaving and not os.path.lexists(p))}
    own.update({p: pkg.partition(":")[0] for p, r in real.items() if (pkg := owners.get(r)) and pkg != "?"})
    d.update(own=own, own_sig=sig)


def _as_expected(f: dict, path: str) -> bool:
    """Que falte ese fichero, ¿es lo que hace la retirada de su paquete?"""
    if f.get("sev") in ("info", "low"):
        return True
    group = (f.get("target") or {}).get("file")
    return f.get("sev") in ("med", "high") and group in GOES_WHOLE and \
        not (group == "pam" and PAM_SHARED.search(path))


def _went(f: dict, gone, blocked: dict, base: dict) -> str | None:
    """Un fichero vigilado que ya no está: «ok» si era de un paquete que se acaba de quitar (y deja de vigilarse);
    «pending» mientras se quita; None si no es eso, y sigue su camino."""
    from arx.modules import baseline, burst
    path = str((f.get("target") or {}).get("path") or "")
    if not gone or not path or path == "/etc/passwd" or os.path.lexists(path) or not _as_expected(f, path):
        return None
    d = _load()
    run = next((r for r in reversed(gone) if d["own"].get(path) in r["packages"]), None)
    if run is None or _barred(run, blocked):
        return None
    if run["t1"] is None:
        return "pending"
    baseline.adopt_integrity_files({}, drop=[path])
    (base.get("integrity_files") or {}).pop(path, None)
    burst.forget(path)
    unit = os.path.basename(path) if os.path.dirname(path).endswith((".wants", ".requires")) else ""
    have = d["runs"].setdefault(run["key"], {}).setdefault("services" if unit else "files", [])
    if (item := unit or path) not in have and len(have) < 200:
        have.append(item)
    return "ok"


def _signs_in(paths: list[str]) -> list[str]:
    """Con qué palabras se cuenta lo que un paquete cambió en cómo entran o se buscan las cuentas."""
    from arx.modules import nssorder
    pam = sorted(p for p in paths if p != nssorder.PATH)
    return [tr("its module in how accounts sign in ({names})", names=_join(pam))] * bool(pam) + \
        [tr("its service in where names are looked up ({path})", path=nssorder.PATH)] * (nssorder.PATH in paths)


def _logins(f: dict, runs, gone, blocked: dict, base: dict) -> str | None:
    """Un `/etc/pam.d/common-*` que un paquete hizo rehacer con su perfil: «ok» si dice justo lo que pam-auth-update
    escribe con los perfiles instalados y estos vienen firmados e intactos (y la base pasa a estar así); «pending»
    mientras la transacción no cierre; None si no es uno de esos ficheros; «no» si dice otra cosa. Igual con
    /etc/nsswitch.conf y los servicios de nombres que trae el paquete."""
    from arx.modules import baseline, burst, guard, integrity, nssorder, pamgen, provenance
    path = str((f.get("target") or {}).get("path") or "")
    lookup = path == nssorder.PATH
    if not lookup and pamgen.kind_of(path) is None or not (runs or gone):
        return None
    asked = [r for r in (*runs, *gone) if not _barred(r, blocked)]
    before = (base.get("integrity_files") or {}).get(path)
    now = integrity.state(path, "nss" if lookup else "pam")
    if now is None:
        return None
    if not asked or f.get("postponed") or "|perm:" in str(f.get("fp_key") or "") or not before or not before.get("ok") or \
            not now.get("ok") or any(before.get(k) != now.get(k) for k in ("mode", "uid", "gid")):
        return "no"
    _meta, data = integrity._read_safely(path)
    if data is None or hashlib.sha256(data).hexdigest() != now["sha"]:
        return "pending"            # cambió entre las dos lecturas: en el barrido siguiente

    def owner(profile: str) -> str | None:
        return (provenance.package_of(profile) or "").partition(":")[0] or None
    touched = {p for r in asked for p in r["packages"]}
    d = _load()
    was, text = list(before.get("canon") or ()), data.decode("utf-8", errors="replace")
    quit_ = {p for r in gone if r in asked for p in r["packages"]}
    try:
        found = nssorder.explain(was, text, owner, touched, quit_, d["own"]) if lookup else \
            pamgen.explain(path, was, text, owner, touched, quit_,
                           {os.path.basename(m): pkg for m, pkg in d["own"].items()
                            if pkg in touched and os.path.basename(os.path.dirname(m)) == "security"})
    except provenance.NoAnswer:         # el gestor de paquetes no contestó: en el barrido siguiente
        return "pending"
    if found is None:
        return "no"
    signed, packages = found
    run = next((r for r in reversed(asked) if packages & set(r["packages"])), None)
    if run is None:                 # ningún paquete de estas transacciones cambió nada en él
        return "no"
    if any(r["t1"] is None for r in asked):
        return "pending"
    verdicts = {guard._pkg_file_strict(p) for p in signed}
    if verdicts - {"ok"}:
        return "no" if "no" in verdicts else "pending"
    state = {**now, "by_package": True}
    baseline.adopt_integrity_files({path: state})
    base["integrity_files"][path] = state
    burst.forget(path)
    have = d["runs"].setdefault(run["key"], {}).setdefault("logins", [])
    if path not in have:
        have.append(path)
    return "ok"


def _no_unit(unit: str) -> bool:
    from arx.modules import guard
    frag = guard._unit_files(unit)[0]
    return not frag or not os.path.exists(frag) or os.path.realpath(frag) == "/dev/null"


def _tell_gone(run: dict, runs: list[dict], now: float) -> dict | None:
    """El incidente de una retirada, si se llevó algo de lo que Arx vigila o quitó algo que protege."""
    from arx.modules import pkgaccounts
    if run["t1"] is None:
        return None
    d = _load()
    # sus puertos, si las unidades que escuchaban ya no existen (con el paquete aún puesto a medias, siguen contando)
    # (los que se abrieron después son de una instalación posterior)
    ports = [p for p, by in d["ports"].items() if set(by.get("packages") or ()) & set(run["packages"]) and by.get("units")
             and by.get("at", 0) <= run["t1"] + 1 and all(_no_unit(u) for u in by["units"])]
    for p in ports:
        del d["ports"][p]
    guards = sorted(p for p in run["packages"] if p in PROTECTORS)
    story = d["runs"].get(run["key"]) or {}
    lost = [n for n, m in pkgaccounts.gone().items() if _run_of(m, runs) is run]
    if not guards and not ports and not lost and \
            not any(story.get(k) for k in ("accounts", "services", "ports", "files", "logins")):
        return None
    story = d["runs"].setdefault(run["key"], story)
    story["ports"] = story.get("ports", []) + [p for p in ports if p not in story.get("ports", [])]
    if lost:
        story["accounts"] = story.get("accounts", []) + [n for n in lost if n not in story.get("accounts", [])]
    if now - run["quiet"] < SETTLE_S:   # (apuntado ya: si se vuelve a instalar enseguida, dejará de constar)
        return None
    return _again(run, story, _finding_gone(run, story, guards), now)


def _finding_gone(run: dict, story: dict, guards: list[str]) -> dict:
    from arx.modules import pkgdb
    packages = run["packages"]
    asked = _apt_entry(run)[1] & set(packages)
    owners = {_load()["own"].get(p) for p in story.get("files", [])}
    first = guards + sorted(asked - set(guards)) + sorted((owners & set(packages)) - asked - set(guards))
    names = first + sorted(p for p in packages if p not in first)
    n = max(1, min(MAX_NAMED, max(len(guards), len(asked))))
    what = _join([f"{p} {re.sub('^[0-9]+:', '', packages[p])}".strip() for p in names], n)
    manager = "dnf" if pkgdb.backend() == "rpm" else "apt" if asked or _apt_entry(run)[0] else "dpkg"
    by = story["by"] = story.get("by") or _requester(run)[1]
    said = tr("{what} was removed ({manager}, started by {who})", what=what, manager=manager, who=by) if by else \
        tr("{what} was removed ({manager})", what=what, manager=manager)
    left = []
    if story.get("accounts"):
        left.append(tr("system account {names}", names=_join(story["accounts"])))
    if story.get("services"):
        left.append(tr("service {names}", names=_join([s.removesuffix(".service") for s in story["services"]])))
    if story.get("ports"):
        left.append(tr("port {names}", names=_join([_port_text(p) for p in story["ports"]])))
    if story.get("files"):
        left.append(tr("{n} watched files", n=len(story["files"])) if len(story["files"]) > 1 else story["files"][0])
    if story.get("logins"):
        left += _signs_in(story["logins"])
    why = tr("only what belonged to the package went with it; anything else that is missing has its own alert")
    if guards:
        why = tr("{names} protects or logs this server: check that somebody here wanted to remove it",
                 names=_join(guards)) + " · " + why
    return {"sev": "med" if guards else "low", "kind": KIND_GONE,
            "detail": (said + (": " + tr("with it went {names}", names=", ".join(left)) if left else ""))[:400], "why": why,
            "target": {"packages": {p: packages[p] for p in names[:40]}, "services": story.get("services", []),
                       "ports": story.get("ports", []), "files": story.get("files", [])[:40], "logins": story.get("logins", []),
                       "accounts": story.get("accounts", []), "by": by},
            "fp_key": f"{KIND_GONE}|{run['key']}"}


def absorb(findings: list[dict], base: dict) -> list[dict]:
    """Los hallazgos del barrido, con lo que instaló un paquete firmado contado en un solo incidente."""
    from arx.modules import pkgaccounts
    now = time.time()
    d = _load()
    before = repr(d)
    held = [h for h in d["held"] if isinstance(h, dict) and isinstance(h.get("f"), dict)]
    d["held"] = []
    _state["said"] = {}
    candidates = findings + [{**h["f"], "_held": h["at"]} for h in held]
    try:
        runs, gone = installs(now), removals(now)
        _note_owners(base, now, gone)
        _note_movers(base, now)
        blocked: dict[str, bool] = {}
        out: list[dict] = []
        for f in sorted(candidates, key=lambda f: f.get("kind") == "auditd"):   # lo de auditd, cuando ya se sabe el resto
            since = f.pop("_held", None)
            try:
                v = _place(f, runs, blocked, now, base, gone)
            except Exception as _err:  # noqa: BLE001 - una pieza que no se puede juzgar avisa como siempre
                vitals.swallowed("pkgstory.absorb", _err)
                v = "no"
            if v == "ok":
                continue
            if v == "hold" and now - (since or now) < HOLD_S and len(d["held"]) < MAX_HELD:
                d["held"].append({"at": since or now, "f": f})
                continue
            if v == "pending":
                f["postponed"] = True
            if f.get("kind") == "listen_ports":
                _note_warned(f, now)
            out.append(f)
        for r in runs:
            if (told := _tell(r, runs, now)) is not None:
                out.append(told)
        for r in gone:
            if (told := _tell_gone(r, gone, now)) is not None:
                out.append(told)
        alive = {r["key"] for r in runs + gone}
        for key in [k for k in d["runs"] if k not in alive][:max(0, len(d["runs"]) - MAX_RUNS)]:
            del d["runs"][key]
        return out
    except Exception:
        d["held"] = held   # salen una sola vez: esperan al barrido siguiente
        raise
    finally:
        if repr(d) != before:
            config.write_json(_path(), d, soft=True)
        pkgaccounts.advance()


def _quit_account(f: dict, gone, blocked: dict) -> bool:
    """El apunte de auditd de la cuenta que borró el guion de un paquete al quitarlo: lo cuenta esa retirada."""
    from arx.modules import pkgaccounts
    names = {str(p).partition(":")[0] for p in (f.get("target") or {}).get("packages") or []}
    run = next((r for r in reversed(gone) if names and names <= set(r["packages"])), None)
    return f.get("sev") == "info" and run is not None and not _barred(run, blocked) and \
        any(_run_of(m, gone) is run for m in pkgaccounts.gone().values())


def _place(f: dict, runs: list[dict], blocked: dict, now: float, base: dict, gone=()) -> str:
    """«ok»: ya está en el resumen de su instalación. «pending»: se decide en otro barrido. «hold»: igual, para lo que
    sale una sola vez. «no»: sigue su camino."""
    from arx.modules import pkgaccounts
    kind = f.get("kind")
    if kind == "integrity" and (v := _went(f, gone, blocked, base)) is not None:
        return v
    if kind == "integrity" and (v := _logins(f, runs, gone, blocked, base)) is not None:
        return v
    if gone and not runs and not f.get("postponed") and kind == "integrity" and \
            (f.get("target") or {}).get("path") == "/etc/passwd":
        return _passwd(f, base)
    if kind == "auditd" and (f.get("target") or {}).get("accounts") and _quit_account(f, gone, blocked):
        return "ok"
    if kind == "listen_ports" and not runs:
        return "ok" if _known_port(f) or _moved_port(f, now) else "no"
    if f.get("postponed") or not runs or kind not in ("services", "executables", "listen_ports", "account_new",
                                                      "integrity", "auditd"):
        return "no"

    def story(run: dict) -> dict:
        return _load()["runs"].setdefault(run["key"], {})

    def barred(run: dict) -> bool:
        return _barred(run, blocked)

    def add(run: dict, key: str, item: str) -> None:
        have = story(run).setdefault(key, [])
        if item not in have and len(have) < 200:
            have.append(item)
    target = f.get("target") or {}
    if kind == "integrity":
        path = str(target.get("path") or "")
        if path == "/etc/passwd":
            return _passwd(f, base)
        return "pending" if _half_placed(path, runs[-1], now) and not barred(runs[-1]) else "no"
    if kind == "account_new":
        if f.get("sev") not in ("info", "low"):
            return "no"
        made = pkgaccounts.made().get(str(target.get("user")))
        if made is None or made["line"].split(":")[2] != str(target.get("uid")):
            return "hold" if pkgaccounts.waiting() else "no"
        run = _run_of(made, runs)
        if run is None or barred(run) or not _still(str(target["user"]), made):
            return "no"
        add(run, "accounts", str(target["user"]))
        return "ok"
    if kind == "auditd":
        names = {str(p).partition(":")[0] for p in target.get("packages") or []}
        if f.get("sev") != "info" or not names:
            return "no"
        run = next((r for r in reversed(runs) if names <= set(r["packages"])), None)
        return "ok" if run and any(story(run).values()) and not barred(run) else "no"
    verdicts = []
    for run in reversed(runs):
        v, part = _item(f, run, now, base) if not barred(run) else ("no", {})
        if v == "ok":
            for key, items in part.items():
                for item in items:
                    add(run, key, item)
            return "ok"
        verdicts.append(v)
    if kind == "listen_ports" and (_known_port(f) or _moved_port(f, now)):   # (lo último: un puerto que ya se conocía también cuenta en la nueva)
        return "ok"
    return "pending" if "pending" in verdicts else "no"
