"""Arx · response · intents: las intenciones anotadas antes de actuar y su reconciliación (revisión 0.1.2, 05-B R4)."""
from __future__ import annotations

import contextlib
import json
import os
import re
import secrets
import stat
import subprocess

from arx import config, obstime, runcmd
from arx.i18n import tr
from arx.modules import procsig, vitals
from arx.modules.response import _base, accounts_lock, actuators, blocking, confinement, freezer, nft


# ── write-ahead (revisión 0.1.2, 03-H8) ──────────────────────────────────────────────────────────────────────────
# «Actuar y luego anotar»: el kernel recibía la acción (nft, SIGSTOP, el congelador, un confinamiento con sus drop-ins
# en /etc/systemd, ufw, systemctl) y el registro iba después. Si el servicio moría entre las dos (OOM, el watchdog, un
# SIGKILL) o el registro no cabía, quedaba algo hecho que Arx no sabía deshacer: un proceso parado para siempre, un
# servicio sin red tras cada reinicio, un elemento en el kernel durante días sin que `arx unblock` lo encontrara.
# Ahora, para toda acción:
#   1. la intención se escribe ANTES, estricta: en disco o, si no cabe, en /run/arx (`config.write_json_or_run`);
#   2. se actúa;
#   3. el registro aplicado sustituye a la intención (register_block(replaces=…)); si la acción no se hizo, la intención
#      se retira; si algo lanza a mitad, la intención SE QUEDA (pudo hacerse) y la reconcilia `reconcile_intents`.
# Sin dónde escribir (disco lleno y /run tampoco) solo se hace lo que el kernel deshace solo: un elemento de un set de
# nft con plazo, y nunca sin plazo ni más largo que DEFAULT_TTL_MIN (si Arx lo olvida, caduca en una hora; si el ataque
# sigue, el barrido siguiente lo vuelve a ver). Lo demás (SIGSTOP, congelar, confinar, ufw, una cuenta) no se hace: no
# se deja nada sin dueño. Al arrancar y en cada vuelta, `reconcile_intents` mira las intenciones de procesos que ya no
# existen: lo que el kernel confirma se adopta, lo que no está se retira y lo que no se puede comprobar se adopta
# (deshacer lo que nunca se hizo no hace nada: `_apply_revert` da por deshecho lo que ya no estaba).
INTENT_STALE_S = 3600.0   # una intención de un proceso vivo más vieja que esto también se reconcilia


_own_births: dict[int, int | None] = {}


def _own_birth() -> int | None:
    """El nacimiento de este proceso (campo 22 de /proc/self/stat), leído una vez por pid (por si hace fork)."""
    pid = os.getpid()
    if pid not in _own_births:
        try:
            fd = os.open(f"/proc/{pid}/stat", os.O_RDONLY)
            try:
                raw = os.read(fd, 4096)
            finally:
                os.close(fd)
            _own_births[pid] = int(raw.rpartition(b")")[2].split()[19])
        except (OSError, IndexError, ValueError):
            _own_births[pid] = None
    return _own_births[pid]


# Revisión independiente (E, F, 7d): las intenciones eran entradas de active_blocks.json escritas con el cerrojo de
# estado y, con el disco lleno, en la capa de /run/arx/overlay. Un cerrojo ocupado (un `arx` parado con Ctrl+Z) se
# tomaba por «disco lleno» y no se actuaba; con el disco lleno la intención competía con las cachés por los 16 MiB de
# la capa; y una intención contaba como bloqueo vigente (revisión D). Ahora cada intención es un FICHERO SUELTO, creado
# con O_EXCL, sin cerrojo y fuera de la capa:
#   · /run/arx/intents/<marca>.json, siempre (tmpfs: sobrevive a la muerte del servicio, no a un reinicio);
#   · y, si la acción sobrevive a un reinicio (una cuenta, un confinamiento con sus drop-ins, una regla de ufw, un
#     paquete), también <estado>/intents/<marca>.json (verificación final N3: en disco, o al menos en /run).
# Cada uno de los dos sistemas de ficheros guarda una reserva (`.reserve`, posix_fallocate: 256 KiB en /run, 1 MiB en
# el disco de estado) que se suelta para escribir una intención cuando no cabe, y se repone en la vuelta siguiente.
# Una intención nunca cuenta como bloqueo: lo que evita que dos procesos actúen a la vez es la reserva por huella
# (revisión H, `_reserve_fp`).
_PERSISTENT_TOOLS = frozenset({"usermod", "confine", "ufw", "ufw_ip", "pkg_rollback"})


def _tool_of(revert) -> str | None:
    """La herramienta de una reversión, solo si es un nombre (texto). Revisión 0.1.2, 05-B P2: las tablas por herramienta
    (_NFT_ELEMENT, _PERSISTENT_TOOLS) son diccionarios y conjuntos; con un valor que no es texto en el registro (una
    lista, un objeto) la consulta lanzaba TypeError y cortaba el bucle que la hacía: en expire_blocks, los bloqueos ya
    retirados del registro que venían detrás se quedaban sin deshacer. Ahora es una herramienta desconocida, como
    cualquier otro nombre que Arx no conoce."""
    tool = revert.get("tool") if isinstance(revert, dict) else None
    return tool if isinstance(tool, str) else None
RESERVE_BYTES = {"run": 256 << 10, "disk": 1 << 20}


def _intent_dirs(revert=None) -> list:
    """Dónde va (o se busca) una intención: /run/arx/intents y, si sobrevive a un reinicio, el disco de estado."""
    out = []
    rd = config.run_dir()
    if rd is not None:
        out.append(rd / "intents")
    if revert is None or _tool_of(revert) in _PERSISTENT_TOOLS or rd is None:
        out.append(config.state_dir() / "intents")
    return out


def _reserve_path(d):
    return d.parent / ".reserve"


def ensure_reserves() -> None:
    """Repone las reservas (posix_fallocate: espacio de verdad, no un fichero disperso) si faltan."""
    if not hasattr(os, "posix_fallocate"):
        return
    rd = config.run_dir()
    for kind, base in (("run", rd), ("disk", config.state_dir())):
        if base is None:
            continue
        f = base / ".reserve"
        try:
            if f.exists() and f.stat().st_size >= RESERVE_BYTES[kind]:
                continue
            base.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(f, os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                os.posix_fallocate(fd, 0, RESERVE_BYTES[kind])
            finally:
                os.close(fd)
        except OSError:
            with contextlib.suppress(OSError):
                if f.exists() and f.stat().st_size < RESERVE_BYTES[kind]:
                    f.unlink()


def _write_excl(d, name: str, raw: bytes, durable: bool) -> bool:
    """Crea `d/name` con O_EXCL (nunca pisa otro), 0600 y sin seguir enlaces. Si no cabe, suelta la reserva de ese
    sistema de ficheros y lo intenta otra vez."""
    for attempt in (0, 1):
        try:
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(d / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                view = memoryview(raw)
                while view:
                    view = view[os.write(fd, view):]
                if durable:
                    os.fsync(fd)
            except BaseException:
                os.close(fd)
                with contextlib.suppress(OSError):
                    os.unlink(d / name)
                raise
            os.close(fd)
            if durable:
                config._fsync_dir(d)
            return True
        except OSError as e:
            if attempt or e.errno not in config.UNWRITABLE_ERRNOS:
                return False
            with contextlib.suppress(OSError):
                _reserve_path(d).unlink()   # la reserva existe para esto
    return False


def _write_intent(finding: dict, revert, ttl_min: int | None, decision: str | None, group: str | None) -> str | None:
    """Anota la intención (03-H8) en su fichero suelto. Devuelve su marca, o None si no cupo en ningún sitio."""
    token = secrets.token_hex(8)
    rec = blocking._block_record(finding, revert, ttl_min, _base._now(), decision, group)
    rec.update(intent=token, intent_pid=os.getpid(), intent_boot=obstime._readings()[2])
    if (birth := _own_birth()) is not None:
        rec["intent_birth"] = birth
    raw = json.dumps(rec, ensure_ascii=False).encode("utf-8", "backslashreplace")
    dirs = _intent_dirs(revert)
    wrote = [_write_excl(d, f"{token}.json", raw, durable=not str(d).startswith(str(config.run_dir() or "\0")))
             for d in dirs]
    disk = config.state_dir() / "intents"
    if not any(wrote) and disk not in dirs:   # /run/arx no admite nada (no existe, sin sitio): el disco de estado
        wrote.append(_write_excl(disk, f"{token}.json", raw, durable=True))
    return token if any(wrote) else None


def _drop_intent(token: str) -> None:
    """La acción no se hizo (o ya está registrada): fuera su intención."""
    if not isinstance(token, str) or not re.fullmatch(r"[0-9a-f]{16}", token):
        return
    for d in _intent_dirs():
        with contextlib.suppress(OSError):
            os.unlink(d / f"{token}.json")


def _load_intents() -> list[dict]:
    """Las intenciones que hay (de los dos sitios, sin repetir): solo ficheros normales de este dueño."""
    out, seen = [], set()
    for d in _intent_dirs():
        try:
            names = sorted(os.listdir(d))
        except OSError:
            continue
        for name in names:
            if not re.fullmatch(r"[0-9a-f]{16}\.json", name) or name in seen:
                continue
            try:
                st = os.lstat(d / name)
                if not stat.S_ISREG(st.st_mode) or (hasattr(os, "geteuid") and st.st_uid != os.geteuid()):
                    continue
                with open(d / name, encoding="utf-8") as fh:
                    rec = json.loads(fh.read(1 << 20))
            except (OSError, ValueError):
                continue
            if isinstance(rec, dict) and rec.get("intent") == name[:-5]:
                seen.add(name)
                out.append(rec)
    return out


def _self_expiring(revert) -> bool:
    """¿Lo deshace el kernel solo? Un elemento de un set de nft de Arx (siempre lleva plazo: B104 y 03-H5)."""
    return _tool_of(revert) in nft._NFT_ELEMENT


_KEEP = object()


class _WriteAhead:
    """Una acción con su intención anotada antes (03-H8). Úsese con `with _write_ahead(...) as w:`."""

    def __init__(self, finding: dict, revert, ttl_min: int | None, decision: str | None, group: str | None):
        self.finding, self.revert, self.group = finding, revert, group
        self.ttl_min, self.decision = ttl_min, decision
        self.token = _write_intent(finding, revert, ttl_min, decision, group)
        self.recorded = self.token is not None
        self.degraded = False
        self.done = False
        if not self.recorded and _self_expiring(revert):
            # sin dónde anotarlo: solo con plazo, y corto (si se olvida, caduca solo)
            self.degraded = True
            self.ttl_min = _base.DEFAULT_TTL_MIN if ttl_min is None else min(int(ttl_min), _base.DEFAULT_TTL_MIN)
            self.decision = None

    @property
    def ok(self) -> bool:
        """¿Se puede actuar? Con la intención anotada, o si el kernel lo deshace solo."""
        return self.recorded or self.degraded

    @property
    def refusal(self) -> str:
        return tr("Arx could not write down what it was about to do (disk full, and /run too): it does not act "
                  "without a record, because nothing would undo it")

    @property
    def note(self) -> str:
        """Lo que se añade al texto de la acción si fue sin registro."""
        if not self.degraded:
            return ""
        return tr(" · with nowhere to write it down (disk and /run full): {n} min in the kernel, it expires on its own",
                  n=self.ttl_min)

    def commit(self, revert=None, ttl_min=_KEEP, decision=_KEEP, group=_KEEP, now=None) -> None:
        """Hecho: el registro aplicado, y fuera la intención."""
        rv = self.revert if revert is None else revert
        ttl = self.ttl_min if ttl_min is _KEEP or self.degraded else ttl_min
        dec = self.decision if decision is _KEEP or self.degraded else decision
        grp = self.group if group is _KEEP else group
        try:
            blocking.register_block(self.finding, rv, ttl_min=ttl, now=now, decision=dec, group=grp)
        except OSError:
            if self.recorded:
                raise   # la intención sigue en su sitio: la reconcilia reconcile_intents
            # sin registro posible (la CLI con el disco lleno): lo hecho caduca solo en el kernel
        if self.token:
            _drop_intent(self.token)
        self.done = True


class _write_ahead:
    """Contexto de una acción con write-ahead: intención antes, `w.commit(...)` después. Salir sin commit (la acción no
    se hizo, o se vuelve antes) retira la intención. Revisión D: si algo lanza a mitad, se COMPRUEBA en el momento si
    llegó a hacerse: hecho, se registra; no hecho, se retira; sin forma de saberlo, la intención se queda para
    `reconcile_intents` (sin contar como bloqueo)."""

    def __init__(self, finding: dict, revert, ttl_min: int | None = _base.DEFAULT_TTL_MIN, decision: str | None = None,
                 group: str | None = None):
        self.args = (finding, revert, ttl_min, decision, group)

    def __enter__(self) -> _WriteAhead:
        self.w = _WriteAhead(*self.args)
        return self.w

    def __exit__(self, exc_type, exc, tb) -> bool:
        w = self.w
        if w.done or not w.token:
            return False
        if exc_type is None:
            _drop_intent(w.token)
            return False
        try:
            rec = {**blocking._block_record(w.finding, w.revert, w.ttl_min, _base._now(), w.decision, w.group), "intent": w.token}
            applied, rv = _intent_applied(rec)
            if applied is True:
                w.commit(rv)
            elif applied is False:
                _drop_intent(w.token)
        except Exception as _err:  # noqa: BLE001 - comprobar nunca tapa la excepción de la acción
            vitals.swallowed("response._write_ahead.__exit__", _err)
            pass
        return False


# Revisión independiente (baja; mejor que matizar las notas): los SIGSTOP «en caliente» (el vigía de exec, el gate y
# el de ransomware paran al instante y el barrido registra después) también llevan su intención antes de la señal. Si
# el vigía muere antes de que el barrido lo registre, reconcile_intents la encuentra (proceso parado → bloqueo con su
# plazo; ya no está → fuera). Al registrarlo el barrido, o si el vigía lo suelta, la intención se retira (por pid y
# nacimiento, sin pasar marcas de un proceso a otro).
def hot_stop_intent(pid: int, birth: int | None, exe: str | None, why: str) -> str | None:
    """La intención de un SIGSTOP en caliente, en /run/arx/intents (unos 50 µs: es el instante de la decisión)."""
    if not isinstance(pid, int) or pid <= 1:
        return None
    exe = exe or procsig.exe_of(pid) or ""
    rv = {"tool": "sigstop", "exe": exe, "pids": [pid], "pid_only": True,
          **({"births": {str(pid): birth}} if isinstance(birth, int) else {})}
    try:
        return _write_intent({"kind": "hot_stop", "sev": "high", "detail": f"{why}: pid {pid} ({exe})",
                              "fp_key": f"hot_stop|{pid}|{birth}"}, rv, _base.DEFAULT_TTL_MIN, None, None)
    except Exception as _err:  # noqa: BLE001 - anotar nunca impide parar
        vitals.swallowed("response.hot_stop_intent", _err)
        return None


def _stopped_of(rv) -> dict:
    """{pid: nacimiento o None} de lo que una reversión deja parado (una suspensión o un confinamiento)."""
    if not isinstance(rv, dict):
        return {}
    births = rv.get("births") if isinstance(rv.get("births"), dict) else {}
    pids = rv.get("pids") if rv.get("tool") == "sigstop" else rv.get("stopped") if rv.get("tool") == "confine" else []
    return {p: births.get(str(p)) for p in pids or [] if isinstance(p, int)}


def drop_stop_intents(stopped: dict) -> None:
    """Retira las intenciones de SIGSTOP en caliente de esos procesos (registrados ya, o soltados)."""
    if not stopped:
        return
    for it in _load_intents():
        rv = it.get("revert") if isinstance(it.get("revert"), dict) else {}
        if (it.get("kind") == "hot_stop" or str(it.get("fp_key") or "").startswith("hot_stop|")) \
                and rv.get("tool") == "sigstop":
            mine = _stopped_of(rv)
            if mine and all(p in stopped and (stopped[p] is None or b is None or stopped[p] == b)
                            for p, b in mine.items()):
                _drop_intent(it.get("intent"))


def _intent_writer_alive(b: dict) -> bool:
    """¿Sigue vivo el proceso que anotó esta intención (el mismo arranque, el mismo pid y su nacimiento en /proc)?"""
    pid = b.get("intent_pid")
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    if b.get("intent_boot") and b.get("intent_boot") != obstime._readings()[2]:
        return False   # de un arranque anterior: ese pid ya es otro proceso (revisión: intención con boot_id)
    want = b.get("intent_birth")
    if pid == os.getpid():
        return want is None or want == _own_birth()
    now = procsig.birth_of(pid)
    return now is not None and (want is None or now == want)


def _intent_stale(b: dict, now) -> bool:
    at = _base._parse_dt(b.get("applied_at"))
    return not _intent_writer_alive(b) or (at is not None and (now - at).total_seconds() > INTENT_STALE_S)


def _cgroup_in_set(set_name: str, path: str) -> bool | None:
    """¿Está el cgroup `path` en el set de confinamiento (por netlink: sus claves son ids de cgroup)? None si no se
    sabe."""
    from arx.modules import nftnl
    if set_name not in confinement._CONFINE_SETS.values() or not confinement._CGROUP_PATH_RE.match(path) or ".." in path:
        return None
    try:
        ino = os.stat(f"/sys/fs/cgroup/{path}").st_ino
    except OSError:
        return False
    els = nftnl.set_elements(set_name)
    if els is nftnl.ABSENT:
        return False
    if els is None:
        return None
    return any(nftnl.cgroup_key(e.get("key") or b"") == ino for e in els)


def _unit_pinned(unit: str) -> bool:
    """¿Lleva la unidad el confinamiento persistente de Arx (su drop-in o NFTSet= con un set de Arx)?"""
    if not re.fullmatch(r"[A-Za-z0-9@_.:\\-]{1,200}\.(?:service|scope|slice)", unit):
        return False
    if os.path.exists(os.path.join(confinement._SYSTEMD_DIR, f"{unit}.d", confinement._CONFINE_DROPIN)) or \
            os.path.exists(os.path.join(confinement._SYSTEMD_DIR, f"{unit}.d", confinement._NFTSET_DROPIN)):
        return True
    try:
        out = runcmd.run(["systemctl", "show", "-p", "NFTSet", "--value", unit], capture_output=True, text=True,
                             timeout=15).stdout or ""
    except (OSError, subprocess.TimeoutExpired):
        return False
    return "inet:arx:confined" in out


def _intent_applied(b: dict, view=None) -> tuple[bool | None, dict]:
    """¿Se hizo lo que anunciaba esta intención? (True, la reversión de lo que de verdad está) si el sistema lo
    confirma; (False, …) si no está; (None, …) si no se puede saber (sin root, sin la herramienta). Decisión 2 de la
    revisión: COMPROBAR cada clase (nft, la regla de exfil por su comentario, /etc/shadow, los procesos parados, el
    confinamiento por netlink y su drop-in o NFTSet=, cgroup.freeze, CPUQuota, ufw, la versión del paquete) en vez de
    adoptar a ciegas."""
    rv = b.get("revert") if isinstance(b.get("revert"), dict) else {}
    tool = _tool_of(rv)
    if tool in nft._NFT_ELEMENT:
        try:
            name, element = nft._element_of(rv)
        except ValueError:
            return False, rv   # un elemento que no valida nunca llegó al kernel
        if not (_base._is_linux_root() and nft._nft_available()):
            return None, rv
        return (view or nft._NftView()).state(name, element), rv   # revisión N7: sin saberlo, sin confirmar
    if tool == "nft_exfil":   # revisión G: la regla, por su comentario (el handle no se sabía al anotar)
        from arx.modules import exfil
        path = str(rv.get("path") or "")
        if not exfil._PATH_RE.match(path) or rv.get("tag") != exfil.tag_of(path):
            return False, rv
        if not _base._is_linux_root():
            return None, rv
        h = exfil.find_handle(rv["tag"])   # revisión N6: no está (False) y no se sabe (None) son distintos
        if h is None:
            return None, rv
        return (True, {**rv, "handle": h}) if h is not False else (False, rv)
    if tool == "usermod":
        st = accounts_lock._shadow_state(str(rv.get("user") or ""))
        if st is None:
            return None, rv
        if not st[0]:
            return False, rv
        return (None if rv.get("was_locked") else True), rv   # ya estaba cerrada antes: no se sabe quién
    if tool == "sigstop":
        if not _base._is_linux_root():
            return None, rv
        held = [p for p, h in blocking._held_alive(b) if h]
        return (True, {**rv, "pids": held}) if held else (False, rv)
    if tool == "confine":
        if not _base._is_linux_root():
            return None, rv
        unknown = False
        units, scopes = [], []
        for u in rv.get("units") or []:
            if not isinstance(u, dict):
                continue
            st = _cgroup_in_set(str(u.get("set")), str(u.get("path") or ""))
            if st or _unit_pinned(str(u.get("unit"))):
                units.append(u)
            unknown |= st is None
        for sc in rv.get("scopes") or []:
            if not isinstance(sc, dict):
                continue
            st = _cgroup_in_set(str(sc.get("set")), str(sc.get("path") or ""))
            if st:
                scopes.append(sc)
            unknown |= st is None
        held = [p for p, h in blocking._held_alive({"revert": {"pids": rv.get("stopped") or [], "births": {}}}) if h]
        frozen = [c for c in rv.get("frozen_cgroups") or [] if isinstance(c, str) and freezer._cgroup_frozen(c)]
        if not (units or scopes or held or frozen):
            return (None if unknown else False), rv   # revisión N7: netlink falló: sin confirmar, no «no está»
        return True, {**rv, "units": units, "scopes": scopes, "stopped": held, "frozen_cgroups": frozen}
    if tool == "ctr_freeze":
        got = freezer._cgroup_frozen(str(rv.get("cgroup") or ""))
        return got, rv
    if tool == "cpuquota":
        unit = str(rv.get("unit") or "")
        if not actuators._UNIT_NAME_RE.match(unit) or not _base._is_linux_root():
            return None, rv
        try:
            out = (runcmd.run(["systemctl", "show", "-p", "CPUQuotaPerSecUSec", "--value", unit],
                                  capture_output=True, text=True, timeout=15).stdout or "").strip()
        except (OSError, subprocess.TimeoutExpired):
            return None, rv
        return (out not in ("", "infinity")), rv
    if tool in ("ufw", "ufw_ip"):
        # una intención es siempre de 0.1.2 o posterior: su regla es la del comentario «arx», nunca una igual del
        # administrador (revisión N1, vm_ufw T7: adoptarla haría que al vencer se borrara la del administrador)
        rv = {**rv, "comment": actuators.UFW_COMMENT}
        return actuators._ufw_has_rule(rv), rv
    if tool == "pkg_rollback":
        from arx.modules import vulns
        return vulns.upgrade_applied(rv), rv
    return None, rv


def reconcile_intents(now=None) -> list[dict]:
    """03-H8: las intenciones de procesos que ya no existen (otro arranque, otro pid, o más viejas que
    INTENT_STALE_S). Lo que el sistema confirma se registra (con lo que de verdad está); lo que no está se retira; lo
    que no se puede comprobar se registra con `unconfirmed`. Comprobar, fuera del cerrojo; registrar, dentro.
    Devuelve [{"what": adopted|unconfirmed|dropped, "block"}]."""
    now = now or _base._now()
    ensure_reserves()
    stale = [b for b in _load_intents() if _intent_stale(b, now)]
    if not stale:
        return []
    view = nft._NftView()
    out = []
    registered = [x.get("revert") for x in blocking._load_blocks() if isinstance(x, dict)]
    covered = {p for rv0 in registered for p in _stopped_of(rv0)}
    for b in stale:
        applied, rv = _intent_applied(b, view)
        nb = {k: v for k, v in b.items() if k not in ("intent", "intent_pid", "intent_birth", "intent_boot")}
        if rv in registered or (_stopped_of(rv) and set(_stopped_of(rv)) <= covered):
            _drop_intent(b["intent"])   # ya está registrado (el barrido llegó antes): nada que adoptar ni que decir
            continue
        if applied is False:
            _drop_intent(b["intent"])
            out.append({"what": "dropped", "block": nb})
            continue
        nb["revert"] = rv
        if applied is None:
            nb["unconfirmed"] = True
        hot = b.get("kind") == "hot_stop" and rv.get("tool") == "sigstop" and applied
        if hot:
            # revisión N3: lo que un vigía paró en caliente (ransomware, el gate, exec) nunca lo juzgó el barrido: no
            # se suelta solo a los 60 min. Queda retenido hasta que alguien decida, con su pendiente y su aviso
            nb.update(expires_at=None, hold=True, held_at=_base._iso(now))
            nb.pop("exp_o", None)
        with config.locked():
            blocks = blocking._load_blocks()
            blocks.append(nb)
            blocking._save_blocks(blocks)
        _drop_intent(b["intent"])
        if hot:
            try:
                blocking._hold_pending(nb)
            except Exception as _err:  # noqa: BLE001 - el registro ya está; el pendiente se puede pedir a mano
                vitals.swallowed("response.reconcile_intents", _err)
                pass
        out.append({"what": "adopted" if applied else "unconfirmed", "block": nb})
    for e in out:
        b = e["block"]
        text = {"adopted": tr("Arx stopped between doing this and writing it down: it is in the kernel, so it is "
                              "registered now (arx blocks / arx undo)"),
                "unconfirmed": tr("Arx stopped between doing this and writing it down and it cannot be checked: kept "
                                  "so that you can undo it (arx blocks / arx undo)"),
                "dropped": tr("Arx stopped before doing this: it is not in the system, so its note is removed")}
        _base.record({"kind": "intent_" + e["what"], "sev": "info" if e["what"] == "dropped" else "med",
                "detail": b.get("detail"), "reverted": None, "result": text[e["what"]],
                "target": {"revert": b.get("revert")}})
    return out
