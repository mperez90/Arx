"""Arx · gatecalm: cuándo la vuelta del gate no tiene nada que repetir

El gate repasa cada 2 s quién es Arx, qué ficheros suyos cambiaron y qué tiene el núcleo guardado. Casi siempre es lo
mismo que en la vuelta de antes. Aquí se mira si alguna de sus señales es otra: los procesos de Arx y sus cgroups, lo que
systemd dice de sus unidades, los ficheros que se vigilan, los montajes, la configuración, los objetos del núcleo que
tiene abiertos y lo que se le ha pedido. Sin ninguna, la vuelta entera se da cada CALM_S; con una, en esa misma vuelta.

No hay calma con algo a medias: una ventana abierta, un cambio a la espera de su anuncio, un conjunto sin fijar, una
identidad en duda, algo por escribir. Y lo que no se puede leer cuenta como un cambio.
"""
from __future__ import annotations

import hashlib
import os
import stat
import time

from arx import config
from arx.modules import selfprofile, statsig, sweepwatch, vitals

CALM_S = 20.0           # con todo igual, cada cuánto se da la vuelta entera
# lo que solo pregunta: contestarlo no cambia nada de lo que mira la vuelta. units_state llega cada minuto y va a sus
# hilos: lo que de ahí le toca a la vuelta es la señal «known», y lo que se guarda, la de los ficheros
ONLY_ASKS = frozenset({"status", "windows", "names", "grant_check", "permit_check", "secrets_state", "dest_check", "dest_get",
                       "work_list", "bind_owner", "dns_asked", "config", "config_gen", "lineage", "units_state",
                       "version_drops"})
# lo que el guardián anuncia en cada barrido de lo que escribe: se contesta y se guarda en el acto, y la vuelta no lo mira
GUARD_WRITES = frozenset({"manifest_begin", "manifest_commit"})
STATE_MAX = 4 * 1024 * 1024     # un estado del gate más grande no es suyo: no se lee aquí


# lo que el gate deja para una vuelta siguiente
WAITING = ("totp_wait", "_exit_wait", "_auth_recheck", "_adopt_unverified", "_kernel_due", "_exiting", "_auth_later",
           "_put_later", "_guard_hold", "_keep_wait", "auth_unsaved", "_unsure", "kexec_open", "crash_down")
PARTS = ("asked", "cfg", "mounts", "units", "procs", "files", "state", "tpm", "kdump", "fds", "user_slice", "unlike",
         "slice_writer", "known")


class Changed(Exception):
    """Algo está a medias o no se puede leer: vuelta entera."""


class Calm:
    """La señal de la última vuelta entera que acabó, y la de la que está en curso."""

    def __init__(self):
        self.last, self.at, self.next, self.asked = None, 0.0, None, 0
        self.cfg, self.gen = None, 0
        self.rounds = {"whole": 0, "calm": 0}
        self.because: dict[str, int] = {}       # por qué fueron enteras: cada motivo, cuántas vueltas

    def _say(self, reasons) -> None:
        """Cuenta los motivos; durante un perfilado salen también ahí (calm.<motivo>)."""
        for name in reasons:
            self.because[name] = self.because.get(name, 0) + 1
            with selfprofile.section(f"calm.{name}"):
                pass

    def note(self, op, pid=None) -> None:
        """Se ha pedido algo que puede cambiar lo que tiene el gate."""
        if isinstance(op, str):
            if op in ONLY_ASKS:
                return
            if op in GUARD_WRITES and pid is not None:
                from arx.modules import selfprotect as sp
                if sp.is_service(pid):
                    return
        self.asked += 1

    def start(self, keeper, procs: dict) -> bool:
        """Al empezar la vuelta, antes de mirar nada. True: en calma."""
        now = time.monotonic()
        try:
            if keeper.cfg is not self.cfg:
                self.cfg, self.gen = keeper.cfg, self.gen + 1
            if wait := pending(keeper):
                raise Changed(*wait)
            sign = (self.asked, self.gen, *_sign(keeper, procs))
        except Exception as _err:  # noqa: BLE001 - una señal que no se puede leer cuenta como un cambio
            if not isinstance(_err, Changed):
                vitals.swallowed("gatecalm.Calm.start", _err)
            self._say(_err.args if isinstance(_err, Changed) else ("error",))
            sign = None
        if sign is not None and self.last == sign and 0 <= now - self.at < CALM_S:
            self.rounds["calm"] += 1
            return True
        if sign is not None:
            self._say(["time"] if self.last == sign else ["first"] if self.last is None else
                      [p for p, was, is_ in zip(PARTS, self.last, sign, strict=True) if was != is_])
        self.last, self.next = None, (sign, now)
        self.rounds["whole"] += 1
        return False

    def done(self) -> None:
        """La vuelta entera acabó: su señal, la de cuando empezó, es la que vale desde ahora."""
        if self.next is not None:
            (self.last, self.at), self.next = self.next, None


def pending(k) -> list[str]:
    """Lo que el gate tiene a medias, por su nombre."""
    from arx.modules import selfprotect as sp
    sec, now = k.sec, time.time()
    if k.sg is None or sec is None or k.rl is None or k.mg is None and getattr(k, "mg_mode", None) != "off":
        return ["not loaded"]
    out = [name for name in WAITING if getattr(k, name, None)]
    out += [name for name, on in (
        ("why", k.why), ("mg_why", k.mg_why and k.mg is not None), ("rl_why", k.rl_why),
        ("sec_state", k.sec_state != "kernel"), ("created", _to_record(k)),
        ("unheld", getattr(sec, "unheld", None)), ("accts_unknown", k.accts_unknown is not None),
        ("announce", any(w.get("since") for w in k.watch.values())),
        ("window", sp._window_left(k, "unlock") or sp._window_left(k, "mod_unlock") or
         max(k.unlocked_until, k.mod_unlocked_until) > now),
        ("forged", sp._forged), ("ambiguous", sp._ambiguous), ("refused", any(sp._refused.values())),
        ("unit_cache", sp.unit_cache_stale()), ("disk", config.disk_resting())) if on]
    return out


def _to_record(k) -> bool:
    """¿Hizo este gate el conjunto que guarda y aún no consta en el disco? Lo intenta en cada vuelta hasta que queda
    (Keeper._record_set); `created` se queda puesto mientras vive el gate, así que por sí solo no dice que falte algo."""
    if k._record_behind(k.sec):
        return True
    if getattr(k.sec, "created", None) is not True:
        return False
    done, path = getattr(k, "_recorded", None), getattr(k.sec, "path", None)
    return not (path and isinstance(done, dict) and done.get("name") == os.path.basename(path))


def _paths(k) -> tuple:
    from arx import tpmseal
    from arx.modules import selfprotect as sp
    paths = [str(p) for p in (
        *(p for key in sp.WATCHED for p in sp.watched_paths(key)), sp._totp_path(), tpmseal.auth_path())]
    # de un enlace, también aquello a lo que lleva: es lo que se lee
    return tuple(dict.fromkeys([*paths, *(os.path.realpath(p) for p in paths)]))


def _state(k) -> tuple | None:
    """El estado que guarda el gate (gate-auth.json): None si no está; mientras diga lo que el gate escribió, siempre lo
    mismo, aunque lo haya vuelto a escribir. Es lo que comprueba la vuelta entera (Keeper.watch_auth_file)."""
    from arx import accounts
    path = config.state_dir() / accounts.GATE_STATE
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    sig, who, mine = statsig.sig(st), (st.st_mode, st.st_uid, st.st_gid), getattr(k, "_auth_sig", None)
    if not isinstance(mine, str) or not stat.S_ISREG(st.st_mode) or st.st_size > STATE_MAX:
        if statsig.racy(sig):
            raise Changed("racy")
        return ("as it is", sig, *who)
    seen = k.__dict__.get("_state_seen")
    if seen is None or seen[0] != sig or statsig.racy(sig):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as f:
            seen = k.__dict__["_state_seen"] = (sig, hashlib.sha256(f.read(STATE_MAX + 1)).hexdigest())
    return ("own" if seen[1] == getattr(k, "_auth_sig", None) else seen[1], *who)


def _sign(k, procs: dict) -> tuple:
    """Todo lo que, si es otro, pide la vuelta entera."""
    from arx.modules import kdumpid, modguard, peerid, tpmusers
    from arx.modules import selfprotect as sp
    units = []
    view = sp.unit_view()
    for unit, _role in sp.PROTECTED_UNITS:
        look = view.look(unit)
        if look is None or look[2] is None:
            if sp._systemd_main(unit):
                raise Changed("units")
            look = None                      # parada o sin instalar
        elif look[1] or not all(p in procs for p in look[2]):
            raise Changed("units")           # un cgroup dentro, o alguien que no es de Arx
        units.append((look and (look[0], tuple(look[2])), sp._systemd_main(unit), sp._main_pid(unit)))
    born = tuple((pid, role, (sp._stat(pid) or (0, None))[1]) for pid, role in sorted(procs.items()))
    if any(at is None for _pid, _role, at in born):
        raise Changed("born")                # uno terminó desde que se miró
    files = sweepwatch.files(*_paths(k))
    if statsig.racy(files):
        raise Changed("racy")
    state = _state(k)
    kd, kdump = k.__dict__.get("kd"), None
    if k.mg is not None:                     # quién carga el kernel de volcado, y si ya está cargado
        kdump = (modguard.crash_kernel(), kdumpid.present() if kd is None else tuple(sorted(kd.exes)))
        if kd is not None and kd.stop_ev.is_set():
            raise Changed("kdump")
    tpm = tuple(sorted(tpmusers.exe_stats().items())) if getattr(k.sg, "tpm_guarded", False) else None
    return (sweepwatch.mounts(), tuple(units), born, files, state, tpm, kdump, tuple(k._arx_fds()),
            modguard.user_slice_id(), tuple(peerid.unlike()), bool(getattr(k, "slice_who", None)),
            (k._units_ready(), getattr(k.__dict__.get("known"), "tools", None), bool(sp._PREPARED.get("half_kept"))))
