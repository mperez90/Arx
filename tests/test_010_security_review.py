"""v0.1.0 · revisión de seguridad de la fase 1 (/security-review sobre v0.0.9.2..HEAD).

1. Un usuario sin privilegios (`bash -c '…' xmrig`) o un contenedor (un binario llamado /usr/sbin/sshd) hacía que la
   contención se extendiera a TODOS los procesos del host de ese programa: las bash de root, el sshd del host.
2. Un usuario creaba un scope «docker-<hex>.scope» en su subárbol delegado y su implante pasaba por contenedor: fuera
   de la comparación del host y sin contención.
3. Lo que un contenedor ejecuta desde un volumen (bind mount, emptyDir, tmpfs) no estaba en la capa escribible: no
   era drift y ya no salía como ejecutable del host.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import born, containers, execwatch, guard, response, sensors  # noqa: E402
from _system_fake import system_binaries  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)

H = "d" * 64
DOCKER_CG = f"0::/system.slice/docker-{H}.scope"
FAKE_CG = f"0::/user.slice/user-1001.slice/user@1001.service/app.slice/docker-{H}.scope"
PODMAN_RL = f"0::/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-{H}.scope"


class Extension(unittest.TestCase):
    """1 · la contención nunca se extiende a un programa compartido ni a lo del propio Arx."""

    def setUp(self):
        self.sigs, self.blocks = [], []
        for p in (mock.patch.object(response, "_is_linux_root", lambda: True),
                  mock.patch.object(response, "_pids_for_exe", lambda exe, births=None: [101, 102, 103]),
                  mock.patch.object(response, "_signal", lambda pid, sig, **k: self.sigs.append(pid) or True),
                  mock.patch.object(response, "_is_own_process", lambda pid: pid == 103),
                  mock.patch.object(response, "_save_blocks", lambda b: None),
                  mock.patch.object(response, "_load_blocks", lambda: self.blocks),
                  mock.patch.object(response, "record", lambda e: None)):
            p.start()
            self.addCleanup(p.stop)
        system_binaries(self)   # 0.1.2, 03-H1: «compartido» = puesto por root en el sistema, como aquí

    def extend(self, exe, **revert):
        # el bloqueo que se extiende está en el registro (0.1.2 · apunte: lo nuevo se suma a él tal como está)
        blk = {"fp": "x", "revert": {"tool": "sigstop", "exe": exe, "pids": [101], **revert}}
        self.blocks[:] = [blk]
        return response._extend_containment(blk)

    def test_shared_programs_are_never_extended(self):
        for exe in ("/usr/bin/bash", "/bin/sh", "/usr/bin/python3.12", "/usr/sbin/sshd", "/usr/sbin/auditd",
                    "/usr/lib/systemd/systemd-journald", "/usr/bin/containerd", "/usr/bin/perl5.36", "/usr/bin/php8.3"):
            self.assertEqual(self.extend(exe), 0, exe)
        self.assertEqual(self.sigs, [])

    def test_a_dropped_program_is_extended_but_never_to_arx(self):
        self.assertEqual(self.extend("/tmp/.x"), 1)
        self.assertEqual(self.sigs, [102])

    def test_pid_only_is_never_extended(self):
        self.assertEqual(self.extend("/tmp/.x", pid_only=True), 0)

    def test_the_new_containments_are_per_process(self):
        with mock.patch.object(response, "register_block", lambda f, r, **k: self.reverts.append(r)), \
                mock.patch.object(response, "quarantine_file", lambda *a, **k: None), \
                mock.patch.object(response.procsig, "birth_of", lambda pid: 7), \
                mock.patch.object(response, "_proc_state", lambda pid: "S"):
            self.reverts = []
            response._contain_fileless({"exe": "/usr/bin/python3.12", "pids": [101]}, {"kind": "cryptominer"})
            response._suspend_tracer({"pid": 102, "exe": "/usr/bin/python3.12", "victim_pid": 900},
                                     {"kind": "ptrace_attach"})
            box = containers.identify(DOCKER_CG)
            with mock.patch.object(containers, "of_process", lambda pid: box):
                response._contain_container_drift({"exe": "/usr/sbin/sshd", "pids": [104], "container": box},
                                                  {"kind": "container_drift", "sev": "high"})
        self.assertEqual([r.get("pid_only") for r in self.reverts], [True, True, True])


class MinerWords(unittest.TestCase):
    """1 · un nombre de minero en los argumentos de un programa compartido o de un paquete no lo marca."""

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        self.verified = {"/usr/bin/grep"}
        for p in (mock.patch.object(sensors, "_verified_exe", lambda exe, now, *_who: exe in self.verified),
                  mock.patch.object(response, "_is_own_process", lambda pid: False),
                  mock.patch.object(sensors, "_cpu_seen", {}),
                  mock.patch.object(execwatch, "_stat", lambda pid: None)):
            p.start()
            self.addCleanup(p.stop)
        system_binaries(self)

    def proc(self, pid, exe, cmd):
        d = os.path.join(self.root, str(pid))
        os.makedirs(d)
        os.symlink(exe, os.path.join(d, "exe"))
        with open(os.path.join(d, "cmdline"), "wb") as f:
            f.write(cmd.replace(" ", "\0").encode())
        with open(os.path.join(d, "stat"), "w") as f:
            f.write(f"{pid} (x) S 1 " + " ".join(["0"] * 17) + " 1000 0 0\n")

    def test_weak_words_only_mark_a_dropped_program(self):
        self.proc(10, "/usr/bin/grep", "grep xmrig /var/log/syslog")
        self.proc(11, "/usr/bin/bash", "bash -c sleep xmrig")
        self.proc(12, "/tmp/.k", "/tmp/.k --pool supportxmr")
        self.proc(13, "/usr/bin/python3.12", "python3 m.py -o stratum+tcp://p:3333")  # fuerte: siempre
        out = sensors.detect_miners(now=0.0, proc_root=self.root)
        self.assertEqual(sorted(f["target"]["exe"] for f in out), ["/tmp/.k", "/usr/bin/python3.12"])


class FakeContainer(unittest.TestCase):
    """2 · en un subárbol delegado, un nombre de cgroup no basta: hacen falta otros espacios de nombres y otra raíz."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.proc = os.path.join(self.tmp, "proc")
        self.hostroot, self.ctrroot = os.path.join(self.tmp, "hostroot"), os.path.join(self.tmp, "ctrroot")
        os.makedirs(self.hostroot)
        os.makedirs(self.ctrroot)
        self.task("self", "4026531837", "4026531840", self.hostroot)
        p = mock.patch.object(containers, "PROC_ROOT", self.proc)
        p.start()
        self.addCleanup(p.stop)

    def task(self, who, user_ns, mnt_ns, root):
        d = os.path.join(self.proc, who, "ns")
        os.makedirs(d)
        os.symlink(f"user:[{user_ns}]", os.path.join(d, "user"))
        os.symlink(f"mnt:[{mnt_ns}]", os.path.join(d, "mnt"))
        os.symlink(root, os.path.join(self.proc, who, "root"))

    def test_a_scope_named_like_docker_in_a_user_subtree_is_not_a_container(self):
        self.task("50", "4026531837", "4026531840", self.hostroot)  # systemd-run --user --scope: sin nada propio
        self.assertIsNone(containers.verify(50, containers.identify(FAKE_CG)))

    def test_unshare_without_another_root_is_not_a_container(self):
        self.task("51", "4026532001", "4026532002", self.hostroot)  # unshare -Urm
        self.assertIsNone(containers.verify(51, containers.identify(FAKE_CG)))

    def test_rootless_podman_is_a_container(self):
        self.task("52", "4026532001", "4026532002", self.ctrroot)
        box = containers.verify(52, containers.identify(PODMAN_RL))
        self.assertEqual((box["runtime"], box["rootless"]), ("podman", True))

    def test_paths_only_root_creates_are_trusted_by_name(self):
        with mock.patch.object(containers, "CGROUP_FS", os.path.join(self.tmp, "nocgroup")):
            self.assertEqual(containers.verify(53, containers.identify(DOCKER_CG))["id"], H)

    def test_a_cgroup_not_owned_by_root_counts_as_delegated(self):
        cg = os.path.join(self.tmp, "cg")
        os.makedirs(os.path.join(cg, "system.slice", f"docker-{H}.scope"))
        with mock.patch.object(containers, "CGROUP_FS", cg):
            box = containers.identify(DOCKER_CG)
            self.assertEqual(containers.delegated(box), os.getuid() != 0)


@_fakeproc.isolated
class Volumes(unittest.TestCase):
    """3 · lo que se ejecuta desde un montaje escribible que no es la raíz del contenedor también es drift."""

    MOUNTINFO = (
        "500 400 0:52 / / rw,relatime - overlay overlay rw,lowerdir=/l,upperdir={upper},workdir=/w\n"
        "501 500 0:5 / /proc rw,nosuid - proc proc rw\n"
        "502 500 8:1 /var/lib/docker/volumes/data/_data /data rw,relatime - ext4 /dev/sda1 rw\n"
        "503 500 8:1 /srv/secrets /run/secrets ro,relatime - ext4 /dev/sda1 rw\n"
        "504 500 0:60 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw\n"
        "505 500 0:61 / /dev/shm rw,nosuid,nodev,noexec - tmpfs shm rw\n"
        "506 500 8:1 /home/u/my\\040code /my\\040code rw - ext4 /dev/sda1 rw\n"
    )

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.proc = os.path.join(self.tmp, "proc")
        self.upper = os.path.join(self.tmp, "upper")
        os.makedirs(self.upper)
        for p in (mock.patch.object(containers, "PROC_ROOT", self.proc),
                  mock.patch.object(containers, "_upper_cache", {}),
                  mock.patch.object(containers, "_mounts_cache", {}),
                  mock.patch.object(sensors, "_drift_seen", {})):
            p.start()
            self.addCleanup(p.stop)

    def ps(self, pid, exe, ppid=100, nspid=None):
        d = os.path.join(self.proc, str(pid))
        os.makedirs(d)
        os.symlink(exe, os.path.join(d, "exe"))
        with open(os.path.join(d, "stat"), "w") as f:
            f.write(f"{pid} (x) S {ppid} " + " ".join(["0"] * 17) + " 1000 0 0\n")
        with open(os.path.join(d, "cgroup"), "w") as f:
            f.write(DOCKER_CG + "\n")
        with open(os.path.join(d, "status"), "w") as f:
            f.write(f"NSpid:\t{nspid or f'{pid} 7'}\n")
        with open(os.path.join(d, "mountinfo"), "w") as f:
            f.write(self.MOUNTINFO.format(upper=self.upper))

    def test_which_mount_a_path_lives_on(self):
        self.ps(100, "/usr/bin/node", ppid=1, nspid="100 1")
        box = containers.identify(DOCKER_CG)
        got = {p: containers.volume_of(100, box, p) for p in
               ("/data/x", "/run/secrets/x", "/tmp/x", "/dev/shm/x", "/usr/bin/node", "/my code/run", "/database/x")}
        self.assertEqual(got, {"/data/x": "/data", "/run/secrets/x": None, "/tmp/x": "/tmp", "/dev/shm/x": None,
                               "/usr/bin/node": None, "/my code/run": "/my code", "/database/x": None})

    def test_a_volume_exec_is_drift_and_from_tmp_it_is_critical(self):
        self.ps(100, "/usr/bin/node", ppid=1, nspid="100 1")
        self.ps(101, "/data/x")
        self.ps(102, "/tmp/x")
        with mock.patch.object(containers, "CGROUP_FS", os.path.join(self.tmp, "nocg")):
            out = {f["target"]["exe"]: f for f in sensors.detect_container_drift(proc_root=self.proc)}
        self.assertEqual((out["/data/x"]["sev"], out["/data/x"]["target"]["volume"]), ("med", "/data"))
        self.assertEqual(out["/tmp/x"]["sev"], "crit")
        self.assertIn("volumen", out["/data/x"]["why"])
        self.assertEqual(response.classify(out["/data/x"])["tier"], 0)
        self.assertEqual(response.classify(out["/tmp/x"])["tier"], 1)

    def test_the_realtime_path_sees_it_too(self):
        self.ps(100, "/usr/bin/node", ppid=1, nspid="100 1")
        self.ps(103, "/data/y")
        with mock.patch.object(execwatch, "_ctr_events", execwatch.collections.deque(maxlen=8)), \
                mock.patch.dict(born._alive), mock.patch.dict(born._state), \
                mock.patch.object(execwatch, "_ctr_budget", {"t": 0.0, "n": 0}), \
                mock.patch.object(execwatch, "_read", lambda path, limit=4096: sensors._read_text(path)), \
                mock.patch.object(execwatch, "_stat", lambda pid: sensors._stat_of(self.proc, str(pid))), \
                mock.patch.object(containers, "CGROUP_FS", os.path.join(self.tmp, "nocg")):
            ev = execwatch.container_exec(103, self.proc, now=1.0)
        self.assertEqual(ev["volume"], "/data")


class LouderImages(unittest.TestCase):
    """2/3 · contenedores sin root o sin capa legible: lo nuevo se dice más alto y no hay gracia que lo aprenda solo."""

    def test_rootless_or_undecided_images(self):
        from datetime import datetime, timezone
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        base = {"sets": {"container_exec": {"rl|/usr/bin/a": 1}}, "meta": {"container_images": {"rl": now}}}
        learned = []
        with mock.patch.object(sensors, "image_flags", lambda: {"rootless": {"rl", "new"}, "undecided": set()}), \
                mock.patch("arx.modules.baseline.learn_container_exec", lambda items: learned.extend(items)):
            out = guard._container_exec(base, {"sets": {"container_exec": ["rl|/tmp/b", "new|/x"]}})
        self.assertEqual(sorted((f["kind"], f["sev"]) for f in out), [("container_exec", "med"),
                                                                       ("container_image", "low")])
        self.assertEqual(learned, ["new|/x"])  # la imagen nueva se aprende; lo de dentro de su gracia, no


if __name__ == "__main__":
    unittest.main()
