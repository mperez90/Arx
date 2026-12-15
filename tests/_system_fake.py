"""Ayuda de las pruebas (0.1.2, 03-H1): los binarios de los directorios del sistema se dan por los del propio sistema
(de root, intactos según su paquete, el mismo fichero que corre), como en un servidor de verdad, y cada proceso se juzga
por la ruta que da la prueba (no por el /proc del equipo que la corre). La prueba de identidad de verdad, con ficheros
y un /proc de mentira, está en test_0112_contencion_identidad_procesos."""
import os
from unittest import mock

from arx.modules import procid


def _trusted(path):
    if isinstance(path, str) and path.startswith(procid.SYSTEM_DIRS) and not path.endswith(" (deleted)") \
            and not any(part.startswith(".") for part in path.split("/") if part):
        return os.stat("/")
    return None


def system_binaries(test) -> None:
    """Además (0.1.2, revisión S-N1: con pid se juzga solo el proceso, que aquí no existe), el proceso que traiga la
    prueba se da por el de la ruta que trae: se juzga esa ruta."""
    for name, value in (("trusted_file", _trusted), ("_same_inode", lambda pid, st: True),
                        ("package_state", lambda path: "intact"), ("running_exe", lambda pid: None)):
        p = mock.patch.object(procid, name, value)
        p.start()
        test.addCleanup(p.stop)

    def by_path(exe=None, pid=None, interpreters=False, verify_package=True, _depth=0):
        if pid == 1:
            return os.path.basename(str(exe or "")) or "init"
        if not exe:
            return None
        return procid._judge_path(exe, interpreters, verify_package)
    p = mock.patch.object(procid, "protected", by_path)
    p.start()
    test.addCleanup(p.stop)


def _others_can_write_above(d: str) -> bool:
    """¿Algún directorio por encima de `d` lo puede reescribir alguien que no es root ni quien corre la prueba (de otro
    dueño, o escribible por el grupo u otros sin el bit pegajoso)? La misma regla que admins._others_can_write."""
    import stat
    trusted = {0, os.getuid()} if hasattr(os, "getuid") else {0}
    p = os.path.dirname(d)
    while True:
        try:
            st = os.stat(p)
        except OSError:
            return True
        if st.st_uid not in trusted or (st.st_mode & 0o022 and not (p != "/" and st.st_mode & stat.S_ISVTX)):
            return True
        if p == "/":
            return False
        p = os.path.dirname(p)


def plain_tmpdir(test, avoid=(), trusted_chain=False) -> str:
    """Un temporal para un «host» de mentira, con su ruta real (sin enlaces) y sin tramos ocultos ni los prefijos de
    `avoid`; se borra al acabar la prueba. Lo que se juzga por su ruta no puede depender de dónde tiene el temporal
    quien corre la suite: procid no se fía de un binario con un tramo oculto (/usr/lib/.x/sshd), y con un TMPDIR como
    ~/.cache/tmp TODO el sistema de mentira lo tenía (27 pruebas de contención-identidad fallaban en macOS); integrity
    deja /home/* para las cuentas de persona. `trusted_chain`: además, ningún directorio por encima escribible por otros
    (un ~/tmp 0775 de una umask 0002: admins tomaba cualquier binario de debajo por reescribible y la concesión, por root).
    Si el temporal no vale, /var/tmp o /tmp (los hay en Linux y en macOS)."""
    import shutil
    import tempfile
    for base in (None, "/var/tmp", "/tmp"):
        try:
            d = os.path.realpath(tempfile.mkdtemp(dir=base))
        except OSError:
            continue
        if any(part.startswith(".") for part in d.split("/") if part) or d.startswith(tuple(avoid)) \
                or (trusted_chain and _others_can_write_above(d)):
            shutil.rmtree(d, True)
            continue
        test.addCleanup(shutil.rmtree, d, True)
        return d
    raise RuntimeError("ni el temporal, ni /var/tmp ni /tmp dan una ruta que valga")


def host_network(test, own=("127.0.0.1", "::1"), gateways=(), resolvers=()) -> None:
    """La red del host de la prueba, no la del equipo que la corre: sus pasarelas y resolutores (0.1.2, selfnet: son
    intocables) podrían ser justo la IP que una prueba usa de atacante (un runner de la CI con su DNS en 10.0.0.2)."""
    from arx.modules import recon, selfnet
    import tempfile
    d = tempfile.mkdtemp()
    test.addCleanup(__import__("shutil").rmtree, d, True)
    path = os.path.join(d, "resolv.conf")
    with open(path, "w") as f:
        f.write("".join(f"nameserver {r}\n" for r in resolvers))
    for obj, name, value in ((recon, "local_ips", lambda: set(own)), (recon, "default_gateways", lambda: set(gateways)),
                             (selfnet, "RESOLV_FILES", (path,))):
        p = mock.patch.object(obj, name, value)
        p.start()
        test.addCleanup(p.stop)
    selfnet.clear_cache()
    test.addCleanup(selfnet.clear_cache)


class FakeProc:
    """Un /proc de mentira con lo que lee procid (0.1.2, revisión S2/O1): el enlace `exe`, `status` (Uid, PPid,
    TracerPid), `maps`, `map_files`, `stat` (su arranque) y el `btime` del sistema. Un «(deleted)» se simula con un
    fichero cuyo nombre lo lleva: `readlink` dice «ruta (deleted)» y `stat` llega al inodo de antes, como en el kernel."""

    BTIME = 1_000_000

    def __init__(self, root: str):
        self.root = root
        os.makedirs(root, exist_ok=True)
        with open(os.path.join(root, "stat"), "w") as f:
            f.write(f"cpu  1 2 3 4\nbtime {self.BTIME}\n")

    def process(self, pid: int, exe: str, uid: int = 0, ppid: int = 1, start: float = 100.0, maps=None,
                tracer: int = 0, euid: int | None = None, nspid: tuple = (), mntns: str = "mnt:[4026531841]") -> int:
        d = os.path.join(self.root, str(pid))
        os.makedirs(d, exist_ok=True)
        link = os.path.join(d, "exe")
        if os.path.lexists(link):
            os.unlink(link)
        os.symlink(exe, link)
        e = uid if euid is None else euid
        with open(os.path.join(d, "status"), "w") as f:
            f.write(f"Name:\t{os.path.basename(exe)[:15]}\nPPid:\t{ppid}\nTracerPid:\t{tracer}\n"
                    f"Uid:\t{uid}\t{e}\t{e}\t{e}\n" + ("NSpid:\t" + "\t".join(map(str, nspid)) + "\n" if nspid else ""))
        os.makedirs(os.path.join(d, "ns"), exist_ok=True)
        if os.path.lexists(os.path.join(d, "ns", "mnt")):
            os.unlink(os.path.join(d, "ns", "mnt"))
        os.symlink(mntns, os.path.join(d, "ns", "mnt"))   # su espacio de montaje (el del host por omisión)
        hz = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
        ticks = int((start - self.BTIME) * hz) if start > self.BTIME else int(start * hz)
        with open(os.path.join(d, "stat"), "w") as f:
            f.write(f"{pid} (x) S {ppid} " + " ".join(["0"] * 17) + f" {ticks} 0 0\n")
        lines, mf = [], os.path.join(d, "map_files")
        os.makedirs(mf, exist_ok=True)
        for i, m in enumerate([exe] if maps is None else maps):
            rng = f"{0x400000 + i * 0x10000:x}-{0x400000 + i * 0x10000 + 0x1000:x}"
            if m is None:
                lines.append(f"{rng} r-xp 00000000 00:00 0")
                continue
            lines.append(f"{rng} r-xp 00000000 08:02 {1000 + i} {m}")
            os.symlink(m, os.path.join(mf, rng))
        with open(os.path.join(d, "maps"), "w") as f:
            f.write("\n".join(lines) + "\n")
        return pid

    def started(self, start: float) -> float:
        hz = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
        return self.BTIME + int((start - self.BTIME) * hz) / hz if start > self.BTIME else self.BTIME + start
