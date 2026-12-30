"""0.1.2 · cobertura-red, 06-H3: contenedores que pueden escapar (lo concedido, leído del kernel), herramientas de
escape dentro, un proceso que ya está fuera (espacio de montaje o raíz del host) y el socket del runtime. Con un /proc
de mentira en un directorio temporal: la lógica es la de verdad."""
import os
import shutil
import struct
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import attack, containers, ctrescape, intrusion, response  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)

CID = "a" * 64
CG = f"0::/system.slice/docker-{CID}.scope\n"
ALL_CAPS = "000001ffffffffff"
DEFAULT_CAPS = "00000000a80425fb"   # las de Docker por defecto


class FakeProc:
    def __init__(self, root):
        self.root = root
        self.proc = os.path.join(root, "proc")
        self.hostroot = os.path.join(root, "hostroot")
        os.makedirs(self.hostroot)
        self.pid(1, ns={"mnt": "4026531840", "pid": "4026531836", "net": "4026531992", "ipc": "4026531839"},
                 mountinfo="22 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n"
                           "23 22 0:21 / /proc rw - proc proc rw\n24 22 0:22 / /sys rw - sysfs sysfs rw\n",
                 root=self.hostroot)

    def pid(self, n, ns=None, status=None, mountinfo="", cgroup="0::/init.scope\n", label="", root=None, exe=None,
            cmdline=b"", ppid=1):
        d = os.path.join(self.proc, str(n))
        os.makedirs(os.path.join(d, "ns"), exist_ok=True)
        os.makedirs(os.path.join(d, "attr"), exist_ok=True)
        for k, v in (ns or {}).items():
            os.symlink(f"{k}:[{v}]", os.path.join(d, "ns", k))
        for name, text in (("status", status or f"Name:\tx\nPPid:\t{ppid}\nCapEff:\t{DEFAULT_CAPS}\nSeccomp:\t2\n"),
                           ("mountinfo", mountinfo), ("cgroup", cgroup), ("attr/current", label)):
            with open(os.path.join(d, name), "w") as f:
                f.write(text)
        with open(os.path.join(d, "cmdline"), "wb") as f:
            f.write(cmdline)
        if root is None:
            root = os.path.join(self.root, f"ctr{n}")
            os.makedirs(root, exist_ok=True)
        os.symlink(root, os.path.join(d, "root"))
        if exe:
            os.symlink(exe, os.path.join(d, "exe"))
        return n


CTR_NS = {"mnt": "4026532500", "pid": "4026532501", "net": "4026532502", "ipc": "4026532503"}
HOST_NS = {"mnt": "4026531840", "pid": "4026531836", "net": "4026531992", "ipc": "4026531839"}
CTR_MOUNTS = "500 400 0:50 / / rw - overlay overlay rw,lowerdir=/x,upperdir=/y\n" \
             "501 500 0:51 / /proc rw - proc proc rw\n502 500 0:52 / /sys ro - sysfs sysfs ro\n"


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.fp = FakeProc(self.tmp)
        self.proc = self.fp.proc
        ctrescape._host.clear()
        ctrescape._risky_cache.clear()
        ctrescape._events.clear()
        ctrescape._budget.update(t=0.0, n=0)
        self.box = {"runtime": "docker", "id": CID, "cgroup": f"system.slice/docker-{CID}.scope"}


class Grants(Base):
    def test_a_default_container_grants_nothing(self):
        self.fp.pid(100, ns=CTR_NS, mountinfo=CTR_MOUNTS, cgroup=CG, label="docker-default (enforce)")
        self.assertEqual(ctrescape.grants(100, self.proc), [])

    def test_privileged_pid_host_socket_host_root_and_proc(self):
        mounts = CTR_MOUNTS + "503 500 0:23 /docker.sock /var/run/docker.sock rw - tmpfs tmpfs rw\n" \
                              "504 500 8:1 / /host rw,relatime - ext4 /dev/sda1 rw\n" \
                              "505 500 0:21 / /host/proc rw - proc proc rw\n" \
                              "506 500 0:24 / /sys rw - sysfs sysfs rw\n"
        ns = dict(CTR_NS, pid="4026531836")
        self.fp.pid(101, ns=ns, mountinfo=mounts, cgroup=CG, label="unconfined",
                    status=f"CapEff:\t{ALL_CAPS}\nSeccomp:\t0\n")
        got = ctrescape.grants(101, self.proc)
        for want in ("privileged", "seccomp:unconfined", "pidns:host", "socket:docker.sock", "mount:host-root",
                     "mount:host-proc", "mount:sys-rw"):
            self.assertIn(want, got)

    def test_single_dangerous_capabilities(self):
        caps = (1 << 21) | (1 << 19)
        self.fp.pid(102, ns=CTR_NS, mountinfo=CTR_MOUNTS, cgroup=CG,
                    status=f"CapEff:\t{caps:016x}\nSeccomp:\t2\n")
        self.assertEqual(ctrescape.grants(102, self.proc), ["cap:SYS_ADMIN", "cap:SYS_PTRACE"])

    def test_drift_inside_a_risky_container_becomes_critical(self):
        self.fp.pid(103, ns=CTR_NS, mountinfo=CTR_MOUNTS + "503 500 0:23 /docker.sock /var/run/docker.sock rw - "
                                                          "tmpfs tmpfs rw\n", cgroup=CG)
        ctrescape.risky(103, self.box, self.proc)
        self.assertEqual(ctrescape.escalate("high", self.box), "crit")
        self.assertEqual(ctrescape.escalate("med", {"id": "b" * 64}), "med")
        self.assertEqual(ctrescape.escalate("info", self.box), "info")   # lo lanzó un administrador


@_fakeproc.isolated
class Escape(Base):
    def test_a_process_in_the_hosts_mount_namespace_or_root_is_out(self):
        self.fp.pid(200, ns=dict(CTR_NS, mnt="4026531840"), cgroup=CG)
        self.fp.pid(201, ns=CTR_NS, cgroup=CG, root=self.fp.hostroot)
        self.fp.pid(202, ns=CTR_NS, cgroup=CG)
        self.assertEqual(ctrescape.escaped(200, self.proc), "mnt")
        self.assertEqual(ctrescape.escaped(201, self.proc), "root")
        self.assertIsNone(ctrescape.escaped(202, self.proc))

    def test_sweep_learns_while_learning_and_reports_after(self):
        self.fp.pid(210, ns=dict(CTR_NS, mnt="4026531840"), cgroup=CG)
        # (una herramienta del host, como el iscsiadm de un driver CSI; una shell en el host es otra cosa: revisión de
        # L1, #10, en test_0112_lim_kernel)
        procs = [{"pid": 210, "exe": "/usr/sbin/iscsiadm", "box": self.box, "image": "sha256:img", "start": 99}]
        # verificación final (N3): un escape, aun sin drift, no se aprende en silencio ni aprendiendo (alto, sin congelar)
        found, learned = ctrescape.sweep(True, {}, self.proc, procs=procs, peers=lambda: b"")
        self.assertEqual(([f["sev"] for f in found if f["kind"] == "container_escape"], learned), (["high"], {}))
        found, _ = ctrescape.sweep(False, {}, self.proc, procs=procs, peers=lambda: b"")
        (f,) = [f for f in found if f["kind"] == "container_escape"]
        # O2: lo que traía su imagen y nada soltado (el nsenter de un driver CSI): alto, se avisa y no se congela
        self.assertEqual((f["sev"], f["target"]["escaped"], f["target"]["drift"]), ("high", "mnt", False))
        self.assertEqual(response.classify(f)["tier"], 0)
        # con algo soltado en ese contenedor: crítico y congelado
        drifted = procs + [{"pid": 211, "exe": "/tmp/x", "box": self.box, "image": "sha256:img", "drift": True,
                            "admin": False}]
        found, _ = ctrescape.sweep(False, {}, self.proc, procs=drifted, peers=lambda: b"")
        (f,) = [f for f in found if f["kind"] == "container_escape"]
        self.assertEqual((f["sev"], f["target"]["escaped"], f["target"]["pids"]), ("crit", "mnt", [210]))
        self.assertEqual(f["target"]["births"], {"210": 99})
        self.assertEqual(attack.technique_ids("container_escape"), ["T1611"])
        self.assertEqual(response.classify(f)["tier"], 1)
        self.assertTrue(intrusion._in_container(f))   # lo de un contenedor no es de una cuenta del host
        # lo soltado no se aprende ni aprendiendo
        found, learned = ctrescape.sweep(True, {}, self.proc, procs=drifted, peers=lambda: b"")
        self.assertEqual(([f["sev"] for f in found if f["kind"] == "container_escape"], learned), (["crit"], {}))
        found, _ = ctrescape.sweep(False, {"container_escape": {"sha256:img": 1}}, self.proc, procs=procs,
                                   peers=lambda: b"")
        self.assertEqual([f for f in found if f["kind"] == "container_escape"], [])

    def test_the_runtime_on_its_way_into_the_container_is_not_out_of_it(self):
        """runc se copia a memoria al crear un contenedor: ya en su cgroup y aún en el espacio de montaje del host."""
        clone, out = "/memfd:runc_cloned:/proc/self/exe (deleted)", dict(CTR_NS, mnt="4026531840")
        host = "0::/system.slice/containerd.service\n"
        self.fp.pid(230, ns=HOST_NS, cgroup=host, exe="/usr/sbin/runc")
        self.fp.pid(231, ns=out, cgroup=CG, exe=clone, ppid=230)
        self.assertIsNone(ctrescape.on_exec(231, self.proc))
        # el mismo nombre, sin runc del host detrás: su padre es otro programa, o está en un contenedor, o fuera del host
        self.fp.pid(232, ns=HOST_NS, cgroup=host, exe="/usr/bin/bash")
        self.fp.pid(233, ns=CTR_NS, cgroup=CG, exe="/usr/sbin/runc")
        self.fp.pid(234, ns=HOST_NS, cgroup=CG, exe="/usr/sbin/runc")
        for i, ppid in enumerate((232, 233, 234, 1)):
            with self.subTest(ppid=ppid):
                self.fp.pid(240 + i, ns=out, cgroup=CG, exe=clone, ppid=ppid)
                self.assertEqual(ctrescape.on_exec(240 + i, self.proc)["escaped"], "mnt")
        self.fp.pid(250, ns=out, cgroup=CG, exe="/tmp/runc_cloned:", ppid=230)
        self.assertEqual(ctrescape.on_exec(250, self.proc)["escaped"], "mnt")
        # y el que se queda fuera lo ve el barrido, venga de donde venga
        ctrescape.drain()
        procs = [{"pid": 231, "exe": clone, "box": self.box, "image": "sha256:img", "start": 1}]
        with mock.patch.object(ctrescape, "_age", lambda *a: ctrescape.ESCAPE_MIN_AGE_S + 1):
            found, _ = ctrescape.sweep(False, {}, self.proc, procs=procs, peers=lambda: b"")
        self.assertEqual([f["kind"] for f in found], ["container_escape"])

    def test_the_exec_thread_notes_breakout_tools_inside_a_container(self):
        self.fp.pid(220, ns=CTR_NS, cgroup=CG, exe="/usr/bin/nsenter", cmdline=b"nsenter\0-t\0" b"1\0-m\0sh\0")
        self.fp.pid(221, ns=CTR_NS, cgroup=CG, exe="/usr/sbin/nginx")
        self.fp.pid(222, ns=HOST_NS, cgroup="0::/user.slice/user-1000.slice/session-3.scope\n", exe="/usr/bin/nsenter")
        ev = ctrescape.on_exec(220, self.proc)
        self.assertEqual((ev["tool"], ev["escaped"], ev["argv"][:2]), (True, None, ["nsenter", "-t"]))
        self.assertIsNone(ctrescape.on_exec(221, self.proc))
        self.assertIsNone(ctrescape.on_exec(222, self.proc))   # en el host, un administrador
        found, _ = ctrescape.sweep(False, {}, self.proc, procs=[], peers=lambda: b"")
        (f,) = found
        self.assertEqual((f["kind"], f["sev"]), ("container_breakout_tool", "high"))
        self.assertEqual(response.classify(f)["tier"], 0)


def unix_diag(entries) -> bytes:
    out = b""
    for ino, name, peer, state in entries:
        attrs = b""
        for t, v in ((0, name.encode()), (2, struct.pack("=I", peer))):
            raw = struct.pack("=HH", 4 + len(v), t) + v
            attrs += raw + b"\0" * ((-len(raw)) % 4)
        body = struct.pack("=BBBBI", 1, 1, state, 0, ino) + struct.pack("=II", 0, 0) + attrs
        out += struct.pack("=IHHII", 16 + len(body), 20, 2, 1, 0) + body
    return out + struct.pack("=IHHIIi", 20, 3, 2, 1, 0, 0)


class RuntimeSocket(Base):
    def test_unix_diag_peers_of_the_runtime_socket(self):
        data = unix_diag([(900, "/run/docker.sock", 7001, 1), (901, "/run/other.sock", 7002, 1),
                          (902, "/run/containerd/containerd.sock", 7003, 1), (903, "/run/docker.sock", 7004, 10)])
        self.assertEqual(ctrescape.unix_peers(lambda: data), {7001: ("docker.sock", 900),
                                                              7003: ("containerd.sock", 902)})

    def test_a_container_with_the_socket_mounted_that_talks_to_it(self):
        mounts = CTR_MOUNTS + "503 500 0:23 /docker.sock /var/run/docker.sock rw - tmpfs tmpfs rw\n"
        self.fp.pid(300, ns=CTR_NS, mountinfo=mounts, cgroup=CG)
        fd = os.path.join(self.proc, "300", "fd")
        os.makedirs(fd)
        os.symlink("socket:[7001]", os.path.join(fd, "3"))
        procs = [{"pid": 300, "exe": "/usr/local/bin/agent", "box": self.box, "image": "sha256:agent"}]
        data = unix_diag([(900, "/run/docker.sock", 7001, 1)])
        found, _ = ctrescape.sweep(False, {}, self.proc, procs=procs, peers=lambda: data)
        kinds = {f["kind"]: f for f in found}
        self.assertEqual(kinds["container_risky"]["sev"], "med")
        self.assertIn("socket:docker.sock", kinds["container_risky"]["target"]["grants"])
        self.assertEqual(kinds["ctr_runtime_socket"]["sev"], "high")
        found, learned = ctrescape.sweep(True, {}, self.proc, procs=procs, peers=lambda: data)
        self.assertEqual(found, [])
        self.assertEqual(learned, {"container_risky": ["sha256:agent"], "ctr_runtime_socket": ["sha256:agent"]})


class RuntimeSocketKernel(unittest.TestCase):
    @unittest.skipUnless(sys.platform.startswith("linux"), "sock_diag de UNIX: solo Linux")
    def test_the_kernel_says_who_is_connected_to_a_socket_named_like_a_runtime(self):
        """Validado en Debian 13 (6.12): el lado aceptado lleva el nombre del socket y el par es el cliente."""
        import socket
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(os.path.join(d, "docker.sock"))
        srv.listen(1)
        cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        cli.connect(os.path.join(d, "docker.sock"))
        conn, _ = srv.accept()
        for s in (srv, cli, conn):
            self.addCleanup(s.close)
        peers = ctrescape.unix_peers()
        self.assertEqual(peers.get(os.fstat(cli.fileno()).st_ino), ("docker.sock", os.fstat(conn.fileno()).st_ino))


class Identify(unittest.TestCase):
    def test_kubernetes_and_podman_boxes_are_recognised_for_the_exec_hook(self):
        self.assertEqual(containers.identify(CG)["runtime"], "docker")


class Review(Base):
    """Revisión 0.1.2 (O2, O3, S10)."""

    def setUp(self):
        super().setUp()
        self.docker = os.path.join(self.tmp, "docker")
        os.makedirs(os.path.join(self.docker, CID))
        real = containers.DOCKER_ROOT
        containers.DOCKER_ROOT = self.docker
        self.addCleanup(setattr, containers, "DOCKER_ROOT", real)
        containers._cache.clear()
        containers._repo_cache.clear()
        self.addCleanup(containers._repo_cache.clear)
        ctrescape._state["accepted"] = set()
        ctrescape._sockets.update(at=0.0, paths=frozenset())

    def _config(self, image: str):
        import json
        with open(os.path.join(self.docker, CID, "config.v2.json"), "w") as f:
            json.dump({"Config": {"Image": image}, "Image": "sha256:" + "1" * 64}, f)
        containers._cache.clear()
        containers._repo_cache.clear()

    def test_what_was_learned_goes_by_repository_and_survives_an_image_upgrade(self):
        self._config("traefik:v3.1")
        self.fp.pid(300, ns=CTR_NS, mountinfo=CTR_MOUNTS + "503 500 0:23 /docker.sock /var/run/docker.sock rw - "
                                                          "tmpfs tmpfs rw\n", cgroup=CG)
        procs = [{"pid": 300, "exe": "/traefik", "box": self.box, "image": "sha256:aaa"}]
        found, learned = ctrescape.sweep(True, {}, self.proc, procs=procs, peers=lambda: b"")
        self.assertEqual(learned, {"container_risky": ["traefik"]})
        self._config("docker.io/library/traefik:v3.2@sha256:" + "2" * 64)   # helm upgrade / watchtower
        ctrescape._risky_cache.clear()
        upgraded = [dict(procs[0], image="sha256:bbb")]
        found, _ = ctrescape.sweep(False, {"container_risky": {"traefik": 1}}, self.proc, procs=upgraded,
                                   peers=lambda: b"")
        self.assertEqual([f for f in found if f["kind"] == "container_risky"], [])
        # lo aprendido antes por id sigue valiendo
        found, _ = ctrescape.sweep(False, {"container_risky": {"sha256:bbb": 1}}, self.proc, procs=upgraded,
                                   peers=lambda: b"")
        self.assertEqual([f for f in found if f["kind"] == "container_risky"], [])

    def test_only_a_new_version_of_a_known_repository_gets_the_grace(self):
        """Ronda 3 (O-N2): la gracia de 15 min aprendía también repositorios nunca vistos (una imagen nueva con el socket
        quedaba aprendida sin aviso). Ahora solo un id nuevo de un repositorio que ya se conocía."""
        self._config("portainer/portainer-ce:2.21")
        self.fp.pid(301, ns=CTR_NS, mountinfo=CTR_MOUNTS + "503 500 0:23 /docker.sock /var/run/docker.sock rw - "
                                                          "tmpfs tmpfs rw\n", cgroup=CG)
        procs = [{"pid": 301, "exe": "/portainer", "box": self.box, "image": "sha256:new"}]
        asked = []

        def fresh(repo, image_id=None):
            asked.append((repo, image_id))
            return repo == "portainer/portainer-ce"   # conocido de antes, y este id es nuevo
        found, learned = ctrescape.sweep(False, {}, self.proc, procs=procs, peers=lambda: b"", images=fresh)
        self.assertEqual((found, learned), ([], {"container_risky": ["portainer/portainer-ce"]}))
        self.assertEqual(asked[0], ("portainer/portainer-ce", "sha256:new"))
        found, _ = ctrescape.sweep(False, {}, self.proc, procs=procs, peers=lambda: b"",
                                   images=lambda repo, image_id=None: False)   # un repositorio nunca visto
        self.assertEqual([f["kind"] for f in found], ["container_risky"])
        containers._repo_cache.clear()
        containers._cache.clear()
        os.unlink(os.path.join(self.docker, CID, "config.v2.json"))
        ctrescape._risky_cache.clear()
        found, _ = ctrescape.sweep(False, {}, self.proc, procs=procs, peers=lambda: b"", images=lambda r, i=None: True)
        self.assertEqual([f["kind"] for f in found], ["container_risky"])   # sin repositorio no hay «versión nueva»

    def test_the_grace_in_netcover_needs_a_repository_seen_before(self):
        from datetime import datetime, timedelta, timezone

        from arx.modules import netcover
        netcover._fresh_seen.clear()
        self.addCleanup(netcover._fresh_seen.clear)
        old = (datetime.now(timezone.utc) - timedelta(hours=3)).isoformat(timespec="seconds")
        fresh = netcover._image_fresh({"meta": {"container_repos": {"acme/api": old, "id:sha256:aaa": old}}})
        self.assertTrue(fresh("acme/api", "sha256:bbb"))        # id nuevo de un repositorio conocido
        self.assertFalse(fresh("acme/api", "sha256:aaa"))       # el id de siempre: no está en sus primeros minutos
        self.assertFalse(fresh("evil/new", "sha256:ccc"))       # repositorio nunca visto
        self.assertFalse(fresh("image:evil/new"))

    def test_drift_from_a_volume_or_in_an_accepted_container_is_not_escalated(self):
        """O3: el workspace de un runner de CI con el socket montado seguía siendo medio antes de 0.1.2."""
        self.fp.pid(302, ns=CTR_NS, mountinfo=CTR_MOUNTS + "503 500 0:23 /docker.sock /var/run/docker.sock rw - "
                                                          "tmpfs tmpfs rw\n", cgroup=CG)
        ctrescape.risky(302, dict(self.box, image="sha256:runner"), self.proc)
        self.assertEqual(ctrescape.escalate("med", self.box, volume="/builds"), "med")
        self.assertEqual(ctrescape.escalate("high", self.box), "crit")
        ctrescape._state["accepted"] = {"sha256:runner"}
        self.assertEqual(ctrescape.escalate("high", self.box), "high")

    def test_a_young_process_outside_waits_for_the_next_sweep_and_runtime_helpers_never_count(self):
        with open(os.path.join(self.proc, "uptime"), "w") as f:
            f.write("100.00 50.00\n")
        tick = os.sysconf("SC_CLK_TCK")
        self.fp.pid(310, ns=dict(CTR_NS, mnt="4026531840"), cgroup=CG)
        young = [{"pid": 310, "exe": "/bin/sh", "box": self.box, "image": "sha256:img", "start": 99 * tick}]
        self.assertEqual(ctrescape.sweep(False, {}, self.proc, procs=young, peers=lambda: b"")[0], [])
        old = [dict(young[0], start=10 * tick)]
        self.assertEqual([f["kind"] for f in ctrescape.sweep(False, {}, self.proc, procs=old, peers=lambda: b"")[0]],
                         ["container_escape"])
        runc = [dict(old[0], exe="/usr/bin/runc")]
        self.assertEqual(ctrescape.sweep(False, {}, self.proc, procs=runc, peers=lambda: b"")[0], [])

    def test_a_process_that_moved_itself_out_of_its_container_is_an_escape(self):
        """S10: setns al host y escribir el propio pid en el cgroup.procs de una unidad antes del exec."""
        moved = [{"pid": 320, "exe": "/bin/bash", "box": self.box, "image": "sha256:img", "start": None,
                  "parent": 319}]
        found, learned = ctrescape.sweep(True, {}, self.proc, procs=[], peers=lambda: b"", moved=moved)
        (f,) = found
        self.assertEqual((f["kind"], f["sev"], f["target"]["escaped"], learned), ("container_escape", "crit",
                                                                                  "cgroup", {}))
        self.assertEqual(response.classify(f)["tier"], 1)

    def test_the_scan_sees_a_child_outside_the_cgroup_of_its_parent(self):
        from arx.modules import sensors
        self.fp.pid(330, ns=CTR_NS, cgroup=CG, exe="/usr/sbin/nginx")
        self.fp.pid(331, ns=dict(CTR_NS, mnt="4026531840"), cgroup="0::/system.slice/cron.service\n",
                    exe="/bin/bash")
        for n, parent in ((330, 1), (331, 330)):
            with open(os.path.join(self.proc, str(n), "stat"), "w") as f:
                f.write(f"{n} (x) S {parent} 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 {n * 10} 0\n")
        real = containers.verify
        containers.verify = lambda pid, box, proc_root=None: box
        self.addCleanup(setattr, containers, "verify", real)
        sensors._drift_seen.clear()
        sensors._container_scan_now(self.proc)
        self.assertEqual([(m["pid"], m["parent"], m["box"]["id"]) for m in sensors._moved], [(331, 330, CID)])

    def test_after_a_double_fork_its_own_namespaces_still_say_which_container_it_left(self):
        """Ronda 3 (S10): con doble fork o setsid el padre es el shim o systemd; los espacios de nombres propios del
        contenedor (aquí el de pids y el de red) siguen diciendo de cuál salió."""
        from arx.modules import sensors
        self.fp.pid(360, ns=CTR_NS, cgroup=CG, exe="/usr/sbin/nginx")
        self.fp.pid(361, ns=dict(CTR_NS, mnt=HOST_NS["mnt"]), cgroup="0::/system.slice/cron.service\n",
                    exe="/bin/bash")
        self.fp.pid(362, ns=HOST_NS, cgroup="0::/system.slice/ssh.service\n", exe="/usr/sbin/sshd")
        # un administrador que entra en la red del contenedor desde su sesión (nsenter -t … -n tcpdump): no ha salido
        self.fp.pid(363, ns=dict(HOST_NS, net=CTR_NS["net"]), cgroup="0::/user.slice/user-0.slice/session-1.scope\n",
                    exe="/usr/bin/tcpdump")
        for n, parent in ((360, 1), (361, 1), (362, 1), (363, 362)):
            with open(os.path.join(self.proc, str(n), "stat"), "w") as f:
                f.write(f"{n} (x) S {parent} 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 {n * 10} 0\n")
        real = containers.verify
        containers.verify = lambda pid, box, proc_root=None: box
        self.addCleanup(setattr, containers, "verify", real)
        sensors._drift_seen.clear()
        sensors._ns_seen.clear()
        sensors._container_scan_now(self.proc)
        self.assertEqual([(m["pid"], m.get("by"), m["box"]["id"]) for m in sensors._moved], [(361, "namespace", CID)])

    def test_release_agent_of_a_cgroup_v1_mounted_in_a_privileged_container(self):
        root = os.path.join(self.tmp, "ctr340")
        os.makedirs(os.path.join(root, "tmp", "cg"))
        with open(os.path.join(root, "tmp", "cg", "release_agent"), "w") as f:
            f.write("/tmp/pwn.sh\n")
        self.fp.pid(340, ns=CTR_NS, cgroup=CG, root=root, status=f"CapEff:\t{ALL_CAPS}\nSeccomp:\t0\n",
                    mountinfo=CTR_MOUNTS + "510 500 0:60 / /tmp/cg rw - cgroup cgroup rw,rdma\n")
        procs = [{"pid": 340, "exe": "/bin/sh", "box": self.box, "image": "sha256:img"}]
        found, _ = ctrescape.sweep(False, {"container_risky": {"sha256:img": 1}}, self.proc, procs=procs,
                                   peers=lambda: b"")
        (f,) = found
        self.assertEqual((f["kind"], f["sev"], f["target"]["escaped"], f["target"]["exe"]),
                         ("container_escape", "crit", "helper", "/tmp/pwn.sh"))

    def test_host_run_var_on_its_own_partition_and_a_runtime_socket_with_another_name(self):
        import time
        with open(os.path.join(self.proc, "1", "mountinfo"), "a") as f:
            f.write("30 22 0:25 / /run rw - tmpfs tmpfs rw\n31 22 8:2 / /var rw - ext4 /dev/sda2 rw\n"
                    "32 22 8:3 / /srv rw - ext4 /dev/sda3 rw\n")
        ctrescape._host.clear()
        ctrescape._sockets.update(at=time.monotonic(), paths=frozenset({"/srv/api.sock"}))
        mounts = CTR_MOUNTS + "510 500 0:25 / /var/run rw - tmpfs tmpfs rw\n" \
                              "511 500 8:2 /lib/docker /hostdocker rw - ext4 /dev/sda2 rw\n" \
                              "512 500 8:3 /api.sock /run/api.sock rw - ext4 /dev/sda3 rw\n"
        self.fp.pid(350, ns=CTR_NS, mountinfo=mounts, cgroup=CG)
        got = ctrescape.grants(350, self.proc)
        for want in ("mount:host-run", "mount:host/var/lib/docker", "socket:api.sock"):
            self.assertIn(want, got)
        ctrescape.risky(350, self.box, self.proc)
        self.assertEqual(ctrescape.escalate("high", self.box), "crit")

    def test_the_uevent_helper_is_watched_like_modprobe(self):
        from arx.modules import tamper
        self.assertEqual(tamper.sysctl_check(["kernel.modprobe=/sbin/modprobe"], ["kernel.hotplug="]),
                         ([], ["kernel.hotplug="], []))
        found, adopt, _ = tamper.sysctl_check(["kernel.hotplug="], ["kernel.hotplug=/tmp/pwn"])
        self.assertEqual(([f["sev"] for f in found], adopt), (["crit"], []))


class Round3(unittest.TestCase):
    """Ronda 3 (O-N3, O13)."""

    def test_fallback_keys_are_not_repositories(self):
        self.assertEqual(containers.repository("lower:0123456789ab"), "")
        self.assertEqual(containers.repository("sha256:" + "a" * 12), "")
        self.assertEqual(containers.repository("traefik:v3.1"), "traefik")

    def test_a_pod_ip_prefers_the_pod_over_the_image(self):
        from arx.modules import imds, netcover
        box = {"runtime": "kubepods", "id": "c" * 64, "cgroup": "kubepods/besteffort/pod1234abcd-12ab-34cd-56ef-"
                                                                "1234567890ab/" + "c" * 64}
        real_addr, real_name, real_pod = containers.addresses, containers.image_name, containers.pod_of
        containers.addresses = lambda pid: ["10.244.1.8"]
        containers.image_name = lambda b: None
        containers.pod_of = lambda cg, logs=None: "web/shop"
        self.addCleanup(setattr, containers, "addresses", real_addr)
        self.addCleanup(setattr, containers, "image_name", real_name)
        self.addCleanup(setattr, containers, "pod_of", real_pod)
        containers._cri_by_ip("10.244.1.8", procs=[{"pid": 5, "box": box, "image": "lower:0123456789ab"}])
        self.assertEqual(netcover.image_of("10.244.1.8"), "pod:web/shop")
        who, _label = imds.principal({"uid": None, "via": "container", "src": "10.244.1.8"}, None,
                                     image_of=netcover.image_of)
        self.assertEqual(who, "pod:web/shop")
        containers.pod_of = lambda cg, logs=None: None
        containers._cri_by_ip("10.244.1.8", procs=[{"pid": 5, "box": box, "image": "lower:0123456789ab"}])
        self.assertEqual(netcover.image_of("10.244.1.8"), "lower:0123456789ab")   # nunca «image:lower»

    def test_beacons_of_host_network_pods_use_the_level_3_cgroup(self):
        from arx.modules import beacon
        text = beacon.rules_text("", cgroup_key=True, kube="kubepods.slice")
        self.assertIn('socket cgroupv2 level 1 "kubepods.slice" update @beaconk4 { meta skuid . socket cgroupv2 '
                      'level 3 . ip daddr . tcp dport counter }', text)
        self.assertNotIn("beaconk4", beacon.rules_text("", cgroup_key=True))
        import struct as _s
        key = _s.pack("=I", 0) + _s.pack("=Q", 99) + bytes([45, 9, 148, 99]) + _s.pack("!H", 443) + b"\0\0"
        self.assertEqual(beacon.decode("beaconk4", key), ("out", 0, 99, "45.9.148.99", 443))


class Kubernetes(unittest.TestCase):
    """Revisión O13: los pods con hostNetwork y las IP de los pods tienen un principal estable."""

    def test_the_pod_and_its_workload_from_the_cgroup(self):
        logs = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, logs, True)
        uid = "1234abcd-12ab-34cd-56ef-1234567890ab"
        os.makedirs(os.path.join(logs, f"kube-system_aws-node-7xk2p_{uid}"))
        cg = f"kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod{uid.replace('-', '_')}.slice"
        self.assertEqual(containers.pod_of(cg, logs), "kube-system/aws-node")
        os.rename(os.path.join(logs, f"kube-system_aws-node-7xk2p_{uid}"),
                  os.path.join(logs, f"web_shop-6d4cf56db6-x8k2q_{uid}"))
        self.assertEqual(containers.pod_of(cg, logs), "web/shop")
        self.assertEqual(containers.pod_of("kubepods.slice/kubepods-burstable.slice", logs), "qos:burstable")
        self.assertIsNone(containers.pod_of("system.slice/nginx.service", logs))

    def test_imds_from_a_host_network_pod_is_not_uid_root(self):
        from arx.modules import imds
        ev = {"uid": 0, "via": "host", "sport": 40001, "cat": "cred", "dst": "169.254.169.254", "method": "GET",
              "path": "/latest/meta-data/iam/security-credentials/r", "src": "10.0.0.4", "token": False}
        cgroups = {(0, 40001): "kubepods.slice/kubepods-burstable.slice",
                   ("l3", 0, 40001): "kubepods.slice/kubepods-burstable.slice/kubepods-burstable-podx.slice"}
        found, _ = imds.judge([ev], (), False, cgroups=cgroups, now=1_765_400_000.0)
        self.assertTrue(found[0]["item"].startswith("pod:"), found[0]["item"])
        self.assertNotIn("uid:root", found[0]["item"])

    def test_a_pod_ip_maps_to_its_image_repository(self):
        box = {"runtime": "kubepods", "id": "c" * 64, "cgroup": "kubepods/besteffort/pod1234abcd-12ab-34cd-56ef-"
                                                                "1234567890ab/" + "c" * 64}
        real_addr, real_name = containers.addresses, containers.image_name
        containers.addresses = lambda pid: ["10.244.1.7"]
        containers.image_name = lambda b: "ghcr.io/acme/api"
        self.addCleanup(setattr, containers, "addresses", real_addr)
        self.addCleanup(setattr, containers, "image_name", real_name)
        got = containers._cri_by_ip("10.244.1.7", procs=[{"pid": 5, "box": box, "image": "lower:abc"}])
        self.assertEqual(got["image"], "ghcr.io/acme/api")
        self.assertIsNone(containers._cri_by_ip("10.244.9.9", procs=[]))

    def test_the_cri_image_name_annotation(self):
        import json
        tasks = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tasks, True)
        cid = "d" * 64
        os.makedirs(os.path.join(tasks, cid))
        with open(os.path.join(tasks, cid, "config.json"), "w") as f:
            json.dump({"annotations": {"io.kubernetes.cri.image-name": "docker.io/longhornio/longhorn-manager:v1.7"}},
                      f)
        real = containers.CRI_TASKS
        containers.CRI_TASKS = (tasks,)
        self.addCleanup(setattr, containers, "CRI_TASKS", real)
        containers._repo_cache.clear()
        self.assertEqual(containers.image_name({"runtime": "containerd", "id": cid}), "longhornio/longhorn-manager")


if __name__ == "__main__":
    unittest.main()
