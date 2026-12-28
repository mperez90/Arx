"""El poder `traceproc` de un servicio: tomar otro proceso para leer o cambiar su memoria (ptrace, process_vm_readv y writev,
/proc/<pid>/mem, pidfd_getfd). Lo aprende y lo niega unitpowers, por (unidad, ejecutable), como lo demás que hace cada servicio.

Lo que no cuenta, decidido en el núcleo y por lo que es, nunca por el nombre de nadie:
  · mirar: /proc/<pid>/{status,maps,exe,fd,environ…} pide PTRACE_MODE_READ, y /proc/<pid>/{stack,syscall}, que pide lo mismo que la
    memoria pero se lee sin abrir nada (no hay una ruta en curso: task->nameidata);
  · lo que lanzó él: el proceso desciende de quien lo toma (un depurador, un recogedor de fallos, strace de una orden);
  · la misma unidad (el cgroup de segundo nivel, como en unitpowers): el sandbox de un navegador, wine, dos procesos de un servicio;
  · un proceso de un contenedor cuyo runtime (el padre del primero de ese contenedor) es también antepasado de quien lo toma: CRIU
    llamado por containerd-shim (Docker, containerd, Kubernetes);
  · quien vive en su propio espacio de pids, systemd (pid 1), lo que lanza el propio núcleo (un volcado) y Arx.
Con conmon (Podman, CRI-O) y con LXD ese padre no es antepasado de quien toma el proceso: al servicio de cada motor se le deja hacerlo
con el programa del motor y con CRIU, si son los de su paquete y están intactos (`engines`).
Lo de una sesión no llega aquí: es de kguard (`ptrace`: sshd, sudo y los agentes de claves)."""
from __future__ import annotations

import os

from arx.i18n import tr
from arx.modules import bpflsm as b

NAME, HOOK, TRAMPOLINE = "traceproc", "tracex", "bpf_lsm_ptrace_access_check"
ATTACH, FSCREDS = 0x02, 0x08        # PTRACE_MODE_* (linux/ptrace.h, los mismos desde 4.5)
DEPTH, RUNTIME_DEPTH = 8, 4         # cuántos padres se suben desde el otro proceso | desde quien lo toma, hasta el runtime
OFFSETS = ("tgid", "comm", "group_leader", "real_parent", "task_nameidata")
BOX_OFFSETS = ("pid_numbers", "upid_ns", "child_reaper")
CRIU = ("/usr/sbin/criu", "/usr/bin/criu")
ENGINES = {"podman.service": ("/usr/bin/podman", *CRIU),
           "crio.service": ("/usr/bin/crio", *CRIU), "cri-o.service": ("/usr/bin/crio", *CRIU),
           "docker.service": ("/usr/bin/dockerd", *CRIU), "containerd.service": ("/usr/bin/containerd", *CRIU),
           "lxd.service": ("/usr/bin/lxd", *CRIU), "snap.lxd.daemon.service": ("/snap/lxd/current/bin/lxd", "/snap/lxd/current/bin/criu",
                                       "/snap/lxd/current/criu/criu"),
           "incus.service": ("/usr/libexec/incus/incusd", "/usr/bin/incusd", "/opt/incus/bin/incusd",
                             "/opt/incus/bin/criu", *CRIU)}


def offsets(btf) -> dict:
    return {"upid_ns": btf.member("upid", "ns"), "child_reaper": btf.member("pid_namespace", "child_reaper")}


def _hop(ks, at: int, no: str) -> list:
    """r3 = el puntero que hay en r3 + `at` (y en [SC])."""
    return [b.add_imm(3, at), *ks._probe(ks.SC, 8, 3), ("jne_imm", 0, 0, no), b.ldx_dw(3, 10, ks.SC), ("jeq_imm", 3, 0, no)]


def _runtime(off: dict, ks) -> list:
    """¿Es de un contenedor que lanzó un antepasado de quien llama? r7 = el otro proceso. Usa r0-r3, r8 y r9."""
    if any(off.get(f) is None for f in BOX_OFFSETS):
        return []
    out = [b.ldx_dw(3, 7, off["thread_pid"]), ("jeq_imm", 3, 0, "tx_host"),
           b.ldx_w(1, 3, off["pid_level"]), ("jne_imm", 1, 1, "tx_host"),
           *_hop(ks, off["pid_numbers"] + 16 + off["upid_ns"], "tx_host"),         # su espacio de pids: numbers[1].ns
           *_hop(ks, off["child_reaper"], "tx_host"), *_hop(ks, off["real_parent"], "tx_host"),
           b.add_imm(3, off["tgid"]), b.st_dw(10, ks.SC, 0), *ks._probe(ks.SC, 4, 3), ("jne_imm", 0, 0, "tx_host"),
           b.ldx_w(8, 10, ks.SC), ("jeq_imm", 8, 0, "tx_host"), ("jeq_imm", 8, 1, "tx_host"),
           b.call(ks.HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, "allow"), b.mov_reg(9, 0)]
    for _ in range(RUNTIME_DEPTH):
        out += [b.ldx_dw(9, 9, off["real_parent"]), ("jeq_imm", 9, 0, "tx_host"),
                b.ldx_w(1, 9, off["tgid"]), ("jeq_reg", 1, 8, "allow")]
    return [*out, "tx_host"]


def filter_tracex(off: dict, fds: dict, sleepable: bool = False) -> list:
    """ptrace_access_check(child, mode)."""
    from arx.modules import kguard as k, kshield as ks, unitpowers
    arg = off["arg"][HOOK]
    if not unitpowers.ready(off, fds):
        return [("ja", "allow")]
    out = [
        *ks._zero_out(), *ks._kind(unitpowers.POWERS[NAME][1]), b.st_dw(10, ks.P, 0),
        b.ldx_dw(8, 6, 8 * arg["mode"]), b.mov_reg(2, 8), b.and_imm(2, ATTACH), ("jeq_imm", 2, 0, "allow"),
        b.ldx_dw(7, 6, 8 * arg["child"]), ("jeq_imm", 7, 0, "allow"),
        b.and_imm(8, FSCREDS), ("jeq_imm", 8, 0, "tx_take"),
        b.call(ks.HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, "allow"),
        b.ldx_dw(1, 0, off["task_nameidata"]), ("jeq_imm", 1, 0, "allow"),         # /proc/<pid>/stack o syscall
        "tx_take",
        b.ldx_w(1, 7, off["tgid"]), b.stx_dw(10, 1, k.V + k.O_A),                  # a = el otro proceso
        b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.mov_reg(8, 0), ("jeq_imm", 8, 1, "allow"),
        b.mov_reg(9, 7), b.ldx_w(1, 9, off["tgid"]), ("jeq_reg", 1, 8, "allow")]
    for _ in range(DEPTH):
        out += [b.ldx_dw(9, 9, off["real_parent"]), ("jeq_imm", 9, 0, "tx_other"),
                b.ldx_w(1, 9, off["tgid"]), ("jeq_reg", 1, 8, "allow"), ("jeq_imm", 1, 1, "tx_other")]
    return [
        *out, "tx_other", *_runtime(off, ks),
        *ks._arx_itself(off, fds, ks.PV, "allow"),
        b.ldx_dw(3, 7, off["group_leader"]), ("jeq_imm", 3, 0, "allow"), b.add_imm(3, off["comm"]),
        b.mov_reg(1, 10), b.add_imm(1, k.V + k.O_COMM2), b.mov_imm(2, 16), b.call(unitpowers.HELPER_READ_KERNEL_STR),
        b.st_dw(10, ks.CV, 0), *unitpowers.cgroup2(off, "tx_far", "txv", [b.mov_reg(3, 7)]), b.stx_dw(10, 9, ks.CV),
        "tx_far",                                                                  # [CV] = el cgroup de su unidad, o 0
        *unitpowers.power(off, fds, NAME, "txp", "tx_end", keyed=False,
                          placed=(b.ldx_dw(1, 10, ks.CV), ("jeq_reg", 1, 9, "allow"))),
        "tx_end"]


def watched(e: dict) -> bool:
    """¿Es de los que ya vigila kguard por su nombre (sshd, sudo, los agentes de claves)?"""
    from arx.modules import kguard
    return e.get("comm2") in kguard.VICTIMS


def denied_too(e: dict, events: list) -> bool:
    """Lo que apuntó kguard de uno de esos y además se negó por ser un poder que ese servicio no tenía: se dice una vez."""
    return any(o.get("hook") == NAME and o.get("denied") and (o.get("pid"), o.get("a")) == (e.get("pid"), e.get("a"))
               for o in events)


def _unit_of(e: dict) -> str:
    """De qué servicio es el otro proceso, si aún vive y se llama igual."""
    from arx.modules import kguard, unitstart
    pid = e.get("a")
    if not isinstance(pid, int) or pid < 1 or kguard._comm(pid)[:15] != (e.get("comm2") or "")[:15]:
        return ""
    return unitstart._service_of(pid)[0] or ""


def whom(e: dict) -> str:
    unit = _unit_of(e)
    name, pid = e.get("comm2") or "?", e.get("a")
    return tr("{name}, pid {pid}, of {unit}", name=name, pid=pid, unit=unit) if unit else tr("{name}, pid {pid}", name=name, pid=pid)


def target_of(e: dict, power: str) -> dict:
    return {"victim_pid": e.get("a"), "victim_comm": e.get("comm2")} if power == NAME else {}


_intact: set[tuple[str, str]] = set()    # (unidad, ruta) de los motores que estaban intactos la última vez


def engines(units) -> set[str]:
    """Los elementos de los motores de contenedores que hay entre esas unidades: el motor y CRIU, solo los que son los de su paquete.
    Se mira cada vez: lo que deja de estar intacto deja de valer, salvo mientras el gestor de paquetes lo está cambiando."""
    from arx.modules import kshield, pkgtx, snapwrote, unitpowers
    asked = {(unit, os.path.realpath(p)) for unit in ENGINES.keys() & set(units) for p in ENGINES[unit] if os.path.isfile(p)}
    paths = {path for _unit, path in asked}
    good = {p for p in paths if (snapwrote.verified(p) or {}).get("verified") is True}
    good |= kshield.verified_files(paths - good)
    out = {(unit, path) for unit, path in asked if path in good}
    if _intact - out and pkgtx.open_now():
        out |= {(unit, path) for unit, path in _intact if unit in units}
    _intact.clear()
    _intact.update(out)
    return {unitpowers.item(unit, path, NAME) for unit, path in out}


def _status(pid, proc: str) -> dict[str, str]:
    try:
        with open(f"{proc}/{pid}/status", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
            return {k: v.strip() for k, _, v in (ln.partition(":") for ln in f.read(1 << 14).split("\n"))}
    except OSError:
        return {}


def holding(pids: list[int], proc: str = "/proc") -> set[int]:
    """Quién tiene tomado ahora a un proceso de otra unidad (TracerPid): eso ya lo hacía antes de mirarlo."""
    from arx.modules import unitstart
    out: set[int] = set()
    for pid in pids:
        by = _status(pid, proc).get("TracerPid", "0")
        if by == "0" or not by.isdigit():
            continue
        by = _status(by, proc).get("Tgid", by)           # el núcleo da el hilo que lo tomó; el proceso es el de su grupo
        if by.isdigit() and int(by) not in out and unitstart._service_of(int(by))[0] != unitstart._service_of(pid)[0]:
            out.add(int(by))
    return out
