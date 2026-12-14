"""0.1.2 · cobertura-red, 06-H3: contenedores que pueden escapar (lo concedido, leído del kernel), herramientas de
escape dentro, un proceso que ya está fuera (espacio de montaje o raíz del host) y el socket del runtime. Con un /proc
de mentira en un directorio temporal: la lógica es la de verdad."""
import os
import shutil
import struct
import sys
import tempfile
import unittest

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import attack, containers, ctrescape, intrusion, response  # noqa: E402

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
            cmdline=b""):
        d = os.path.join(self.proc, str(n))
        os.makedirs(os.path.join(d, "ns"), exist_ok=True)
        os.makedirs(os.path.join(d, "attr"), exist_ok=True)
        for k, v in (ns or {}).items():
            os.symlink(f"{k}:[{v}]", os.path.join(d, "ns", k))
        for name, text in (("status", status or f"Name:\tx\nCapEff:\t{DEFAULT_CAPS}\nSeccomp:\t2\n"),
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
        procs = [{"pid": 210, "exe": "/bin/bash", "box": self.box, "image": "sha256:img", "start": 99}]
        found, learned = ctrescape.sweep(True, {}, self.proc, procs=procs, peers=lambda: b"")
        self.assertEqual((found, learned), ([], {"container_escape": ["sha256:img"]}))
        found, _ = ctrescape.sweep(False, {}, self.proc, procs=procs, peers=lambda: b"")
        (f,) = [f for f in found if f["kind"] == "container_escape"]
        self.assertEqual((f["sev"], f["target"]["escaped"], f["target"]["pids"]), ("crit", "mnt", [210]))
        self.assertEqual(f["target"]["births"], {"210": 99})
        self.assertEqual(attack.technique_ids("container_escape"), ["T1611"])
        self.assertEqual(response.classify(f)["tier"], 1)
        self.assertTrue(intrusion._in_container(f))   # lo de un contenedor no es de una cuenta del host
        found, _ = ctrescape.sweep(False, {"container_escape": {"sha256:img": 1}}, self.proc, procs=procs,
                                   peers=lambda: b"")
        self.assertEqual([f for f in found if f["kind"] == "container_escape"], [])

    def test_the_exec_thread_notes_breakout_tools_inside_a_container(self):
        self.fp.pid(220, ns=CTR_NS, cgroup=CG, exe="/usr/bin/nsenter", cmdline=b"nsenter\0-t\0" b"1\0-m\0sh\0")
        self.fp.pid(221, ns=CTR_NS, cgroup=CG, exe="/usr/sbin/nginx")
        self.fp.pid(222, ns=CTR_NS, cgroup="0::/user.slice/user-1000.slice/session-3.scope\n", exe="/usr/bin/nsenter")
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


if __name__ == "__main__":
    unittest.main()
