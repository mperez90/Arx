"""v0.1.0 · W2 · drift en contenedores y base por imagen.

Una imagen no cambia: un ejecutable que aparece en la capa escribible (upperdir) y se ejecuta lo puso alguien después.
Lo que sí venía en la imagen se aprende por imagen y deja de compararse con los paquetes del host. Un contenedor
crítico se congela entero (como `docker pause`), nunca se saca un proceso de su contenedor, y nada se borra.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import baseline, containers, execwatch, guard, response, sensors  # noqa: E402
from arx.modules.response import freezer  # noqa: E402
import _fakecgroup  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)

H = "d" * 64
K = "e" * 64
DOCKER_CG = f"0::/system.slice/docker-{H}.scope"
K8S_CG = f"0::/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-podab12cd34_ef56.slice/cri-containerd-{K}.scope"


class _FakeProc(unittest.TestCase):
    """Un /proc de mentira: exe (enlace), stat (padre y arranque), cgroup, status (NSpid) y mountinfo."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.proc = os.path.join(self.tmp, "proc")
        self.upper = os.path.join(self.tmp, "upper")
        os.makedirs(self.proc)
        os.makedirs(self.upper)
        for p in (mock.patch.object(containers, "PROC_ROOT", self.proc),
                  mock.patch.object(containers, "_upper_cache", {}),
                  mock.patch.object(sensors, "_drift_seen", {})):
            p.start()
            self.addCleanup(p.stop)

    def drop(self, path: str) -> None:
        """Un fichero en la capa escribible: lo puso alguien después de arrancar el contenedor."""
        full = self.upper + path
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as f:
            f.write("#!/bin/sh\n")

    def ps(self, pid: int, exe: str, cgroup: str = "0::/system.slice/sshd.service", ppid: int = 1,
           nspid: str | None = None, start: int = 1000, overlay: bool = True) -> None:
        d = os.path.join(self.proc, str(pid))
        os.makedirs(d)
        os.symlink(exe, os.path.join(d, "exe"))
        with open(os.path.join(d, "stat"), "w") as f:
            f.write(f"{pid} (x) S {ppid} " + " ".join(["0"] * 17) + f" {start} 0 0\n")
        with open(os.path.join(d, "cgroup"), "w") as f:
            f.write(cgroup + "\n")
        with open(os.path.join(d, "status"), "w") as f:
            f.write(f"Name:\tx\nNSpid:\t{nspid or pid}\n")
        with open(os.path.join(d, "mountinfo"), "w") as f:
            if overlay:
                f.write(f"500 400 0:52 / / rw,relatime master:1 - overlay overlay rw,lowerdir={self.tmp}/l2:"
                        f"{self.tmp}/l1,upperdir={self.upper},workdir={self.tmp}/work\n")
            f.write("501 500 0:53 / /proc rw,nosuid - proc proc rw\n")


class Layers(_FakeProc):
    def test_the_writable_layer_and_an_image_key_come_from_the_root_mount(self):
        self.ps(10, "/usr/bin/node", DOCKER_CG.replace("docker", "libpod"))
        upper, image = containers.layers(10, {"runtime": "podman", "id": H})
        self.assertEqual(upper, self.upper)
        self.assertTrue(image.startswith("lower:"))
        self.assertEqual(containers.layers(10, {"runtime": "podman", "id": H}), (upper, image))  # una vez por contenedor

    def test_without_overlay_drift_is_unknown_not_invented(self):
        self.ps(11, "/usr/bin/node", overlay=False)
        upper, image = containers.layers(11, {"runtime": "podman", "id": K})
        self.assertIsNone(upper)
        self.assertEqual(image, f"podman:{K[:12]}")
        self.assertIsNone(containers.drifted("/usr/bin/node", upper))

    def test_what_is_seen_while_it_starts_is_not_remembered(self):
        """Quien arranca un contenedor entra en su cgroup antes que en su raíz: entonces aún no se ven sus capas."""
        from arx.modules import fusefence
        self.ps(13, "/usr/bin/crun", overlay=False)
        root, box = os.path.join(self.proc, "13", "root"), {"runtime": "podman", "id": K}
        os.symlink("/", root)
        self.assertEqual(containers.layers(13, box), (None, f"podman:{K[:12]}"))
        self.ps(14, "/usr/bin/node")
        upper, image = containers.layers(14, box)
        self.assertEqual(upper, self.upper)
        self.assertEqual(containers.layers(13, box), (upper, image))
        for there, why, kept in ((self.tmp, None, 1), (None, "missing", 0), (None, "risky", 1)):
            containers._upper_cache.clear()
            os.unlink(root) if os.path.islink(root) else None
            if there:
                os.symlink(there, root)
            with mock.patch.object(fusefence, "safe_stat", lambda p, w=why: fusefence._no(w)) if why else mock.MagicMock():
                self.assertEqual(containers.layers(13, box)[0], None)
            self.assertEqual(len(containers._upper_cache), kept, (there, why))

    def test_docker_image_id_and_mount_id_when_the_mount_does_not_say(self):
        mount = "f" * 64
        layerdb = os.path.join(self.tmp, "layerdb")
        os.makedirs(os.path.join(layerdb, H))
        with open(os.path.join(layerdb, H, "mount-id"), "w") as f:
            f.write(mount)
        root = os.path.join(self.tmp, "containers")
        os.makedirs(os.path.join(root, H))
        with open(os.path.join(root, H, "config.v2.json"), "w") as f:
            f.write('{"Image": "sha256:0123456789abcdef0123"}')
        self.ps(12, "/app/run", DOCKER_CG, overlay=False)
        with mock.patch.object(containers, "DOCKER_LAYERDB", layerdb), \
                mock.patch.object(containers, "DOCKER_OVERLAY", "/ov"), \
                mock.patch.object(containers, "DOCKER_ROOT", root):
            upper, image = containers.layers(12, {"runtime": "docker", "id": H})
        self.assertEqual(upper, f"/ov/{mount}/diff")
        self.assertEqual(image, "sha256:0123456789ab")

    def test_drifted_only_for_a_regular_file_in_the_writable_layer(self):
        self.drop("/tmp/x")
        os.symlink("/usr/bin/true", self.upper + "/tmp/link")
        self.assertTrue(containers.drifted("/tmp/x", self.upper))
        self.assertFalse(containers.drifted("/usr/bin/node", self.upper))
        self.assertFalse(containers.drifted("/tmp/link", self.upper))
        self.assertIsNone(containers.drifted("/tmp/../etc/passwd", self.upper))
        self.assertIsNone(containers.drifted("relative", self.upper))
        self.assertIsNone(containers.drifted("/tmp/x", None))


class Drift(_FakeProc):
    def setUp(self):
        super().setUp()
        self.drop("/tmp/xmrig")
        self.drop("/opt/tool")
        self.drop("/opt/adm")
        self.drop("/srv/evil")
        self.ps(100, "/usr/bin/node", DOCKER_CG, ppid=1, nspid="100 1")           # el init de la imagen
        self.ps(101, "/tmp/xmrig", DOCKER_CG, ppid=100, nspid="101 7")
        self.ps(102, "/opt/tool", DOCKER_CG, ppid=100, nspid="102 8")
        self.ps(103, "/opt/adm", DOCKER_CG, ppid=1, nspid="103 9")                # docker exec desde el host
        self.ps(1, "/usr/lib/systemd/systemd", "0::/init.scope", ppid=0)
        self.ps(200, "/usr/sbin/sshd")

    def by_exe(self, known=()):
        return {f["target"]["exe"]: f for f in sensors.detect_container_drift(known=known, proc_root=self.proc)}

    def test_severity_follows_how_and_from_where(self):
        f = self.by_exe()
        self.assertEqual(set(f), {"/tmp/xmrig", "/opt/tool", "/opt/adm"})
        self.assertEqual(f["/tmp/xmrig"]["sev"], "crit")
        self.assertEqual(f["/opt/tool"]["sev"], "high")
        self.assertEqual(f["/opt/adm"]["sev"], "info")
        self.assertEqual(f["/opt/tool"]["target"]["container"]["id"], H)
        self.assertEqual(f["/opt/tool"]["target"]["pids"], [102])
        self.assertIn("no venía en su imagen", f["/opt/tool"]["detail"])

    def test_a_known_miner_name_is_critical_anywhere(self):
        self.drop("/opt/kinsing")
        self.ps(104, "/opt/kinsing", DOCKER_CG, ppid=100, nspid="104 10")
        self.assertEqual(self.by_exe()["/opt/kinsing"]["sev"], "crit")

    def test_the_container_init_running_a_dropped_file_is_not_an_administrator(self):
        shutil.rmtree(os.path.join(self.proc, "100"))
        self.ps(100, "/srv/evil", DOCKER_CG, ppid=1, nspid="100 1")  # el init hizo execve de algo soltado
        self.assertEqual(self.by_exe()["/srv/evil"]["sev"], "high")

    def test_what_the_baseline_knows_for_this_image_is_not_reported(self):
        image = sensors.container_processes(self.proc)[0]["image"]
        self.assertNotIn("/opt/tool", self.by_exe(known={f"{image}|/opt/tool"}))

    def test_items_split_image_programs_from_drift(self):
        image = containers.layers(100, {"runtime": "docker", "id": H})[1]
        self.assertEqual(sensors.container_exec_items(self.proc), [f"{image}|/usr/bin/node"])
        self.assertEqual(sensors.container_drift_items(self.proc),
                         sorted(f"{image}|{e}" for e in ("/opt/adm", "/opt/tool", "/tmp/xmrig")))
        self.assertEqual(sensors.container_pids(self.proc), {100, 101, 102, 103})

    def test_system_containers_have_no_image_baseline(self):
        self.ps(300, "/usr/sbin/nginx", "0::/lxc.payload.web01/system.slice/nginx.service")
        self.assertNotIn(300, sensors.container_pids(self.proc))

    def test_a_dead_process_leaves_the_cache(self):
        sensors.container_processes(self.proc)
        shutil.rmtree(os.path.join(self.proc, "102"))
        sensors.container_processes(self.proc)
        self.assertFalse(any(k[0] == 102 for k in sensors._drift_seen))


class LayerSymlinks(_FakeProc):
    """La capa escribible se lee desde el host: un directorio cambiado por un enlace no puede hacer que Arx mire (ni
    copie) un fichero del HOST."""

    def test_a_directory_swapped_for_a_link_is_not_followed(self):
        outside = os.path.join(self.tmp, "host-etc")
        os.makedirs(outside)
        with open(os.path.join(outside, "shadow"), "w") as f:
            f.write("root:x")
        os.symlink(outside, self.upper + "/opt")
        self.assertFalse(containers.drifted("/opt/shadow", self.upper))
        self.assertIsNone(containers.open_in_layer(self.upper, "/opt/shadow"))

    def test_a_dropped_file_is_opened_from_the_layer(self):
        self.drop("/tmp/xmrig")
        fd = containers.open_in_layer(self.upper, "/tmp/xmrig")
        self.assertIsNotNone(fd)
        try:
            self.assertEqual(os.read(fd, 9), b"#!/bin/sh")
        finally:
            os.close(fd)
        self.assertIsNone(containers.open_in_layer(self.upper, "/tmp/nothing"))
        self.assertIsNone(containers.open_in_layer(None, "/tmp/xmrig"))


@_fakeproc.isolated
class RealTime(_FakeProc):
    """W2: el hilo de exec ve el drift al momento; el barrido lo juzga aunque el proceso ya haya terminado."""

    def setUp(self):
        super().setUp()
        for p in (mock.patch.object(execwatch, "_ctr_events", execwatch.collections.deque(maxlen=8)),
                  mock.patch.object(execwatch, "_ctr_budget", {"t": 0.0, "n": 0}),
                  mock.patch.object(execwatch, "_state", {"mode": None, "lost": 0, "ctr_checked": 0,
                                                           "ctr_skipped": 0}),
                  mock.patch.object(execwatch, "_read", lambda path, limit=4096: sensors._read_text(path)),
                  mock.patch.object(execwatch, "_stat", lambda pid: sensors._stat_of(self.proc, str(pid)))):
            p.start()
            self.addCleanup(p.stop)
        self.drop("/tmp/xmrig")
        self.ps(100, "/usr/bin/node", DOCKER_CG, ppid=1, nspid="100 1")
        self.ps(101, "/tmp/xmrig", DOCKER_CG, ppid=100, nspid="101 7", start=2000)
        self.ps(200, "/usr/bin/vim")

    def test_drift_is_noted_and_nothing_else(self):
        self.assertIsNone(execwatch.container_exec(100, self.proc, now=1.0))
        self.assertIsNone(execwatch.container_exec(200, self.proc, now=1.0))
        ev = execwatch.container_exec(101, self.proc, now=1.0)
        self.assertEqual((ev["exe"], ev["start"], ev["admin"], ev["upper"]), ("/tmp/xmrig", 2000, False, self.upper))
        self.assertEqual([e["pid"] for e in execwatch.drain_containers()], [101])
        self.assertEqual(execwatch.drain_containers(), [])

    def test_a_storm_is_capped_per_second(self):
        with mock.patch.object(execwatch, "CTR_CHECKS_PER_S", 2):
            for _ in range(5):
                execwatch.container_exec(200, self.proc, now=5.0)
            self.assertEqual(execwatch.status()["containers"], {"checked": 2, "skipped": 3})
            execwatch.container_exec(200, self.proc, now=6.5)  # otro segundo, otro cupo
            self.assertEqual(execwatch.status()["containers"]["checked"], 3)

    def test_an_ended_dropper_is_still_a_finding_with_its_layer(self):
        ev = execwatch.container_exec(101, self.proc, now=1.0)
        shutil.rmtree(os.path.join(self.proc, "101"))
        out = sensors.detect_container_drift(proc_root=self.proc, extra=[ev])
        self.assertEqual(len(out), 1)
        f = out[0]
        self.assertEqual((f["sev"], f["target"]["pids"], f["target"]["ended"]), ("crit", [], [101]))
        self.assertEqual(f["target"]["upper"], self.upper)
        self.assertIn("ya terminado", f["detail"])

    def test_alive_it_is_one_finding_not_two(self):
        ev = execwatch.container_exec(101, self.proc, now=1.0)
        out = sensors.detect_container_drift(proc_root=self.proc, extra=[ev])
        self.assertEqual([(f["target"]["pids"], f["target"].get("ended")) for f in out], [([101], None)])


class EndedContainment(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.makedirs(self.tmp + "/upper/tmp")
        with open(self.tmp + "/upper/tmp/xmrig", "wb") as f:
            f.write(b"\x7fELF")
        self.calls = {"freeze": [], "quarantine": []}
        for p in (mock.patch.object(response, "_freeze_container",
                                    lambda cg, on: self.calls["freeze"].append(cg) or True),
                  mock.patch.object(response, "quarantine_file", self._quarantine),
                  mock.patch.object(response, "register_block", lambda f, r, **k: None)):
            p.start()
            self.addCleanup(p.stop)

    def _quarantine(self, path, source=None, remove=True, fd=None):
        if fd is not None:   # 0.1.2 (03-H4): el descriptor ya validado, no una ruta /dev/fd
            self.calls["quarantine"].append((path, os.pread(fd, 1 << 20, 0), remove))
            return "/vault/q2"
        with open(source, "rb") as f:
            self.calls["quarantine"].append((path, f.read(), remove))
        return "/vault/q2"

    def contain(self, sev):
        box = containers.identify(DOCKER_CG)
        return response._contain_container_drift(
            {"exe": "/tmp/xmrig", "pids": [], "ended": [101], "container": box, "upper": self.tmp + "/upper"},
            {"kind": "container_drift", "sev": sev, "fp_key": "y"})

    def test_critical_freezes_the_container_and_keeps_the_layer_copy(self):
        status, revert = self.contain("crit")
        self.assertEqual(revert["tool"], "ctr_freeze")
        self.assertEqual(self.calls["quarantine"], [("/tmp/xmrig", b"\x7fELF", False)])
        self.assertIn("q2", status)

    def test_high_only_keeps_the_evidence(self):
        status, revert = self.contain("high")
        self.assertIsNone(revert)
        self.assertEqual(self.calls["freeze"], [])
        self.assertIn("ya había terminado", status)


class Classify(unittest.TestCase):
    def test_an_administrator_exec_is_only_logged(self):
        self.assertEqual(response.classify({"kind": "container_drift", "sev": "info"})["tier"], 0)

    def test_drift_is_contained(self):
        self.assertEqual(response.classify({"kind": "container_drift", "sev": "high"})["tier"], 1)
        self.assertEqual(response.brake_class({"kind": "container_drift"}), "proc")


class Freeze(unittest.TestCase):
    def setUp(self):
        self.fs = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.fs, True)
        for p in (mock.patch.object(response, "CGROUP_FS", self.fs),
                  mock.patch.object(freezer, "kernel_set", _fakecgroup.kernel_set)):
            p.start()
            self.addCleanup(p.stop)

    def _cg(self, path):
        os.makedirs(os.path.join(self.fs, path), exist_ok=True)
        return path

    def test_only_a_whole_container_is_frozen(self):
        good = self._cg(f"system.slice/docker-{H}.scope")
        self.assertTrue(response._freeze_container(good, True))
        with open(os.path.join(self.fs, good, "cgroup.freeze")) as f:
            self.assertEqual(f.read(), "1")
        for bad in ("system.slice/nginx.service", f"{good}/child", "user.slice"):
            self.assertFalse(response._freeze_container(self._cg(bad), True), bad)
        for bad in (f"system.slice/../docker-{H}.scope", ""):
            self.assertFalse(response._freeze_container(bad, True), bad)

    def test_the_revert_thaws_it(self):
        good = self._cg(f"system.slice/docker-{H}.scope")
        response._freeze_container(good, True)
        msg = response._apply_revert({"tool": "ctr_freeze", "cgroup": good, "cid": H})
        self.assertIn(H[:12], msg)
        with open(os.path.join(self.fs, good, "cgroup.freeze")) as f:
            self.assertEqual(f.read(), "0")


class Contain(unittest.TestCase):
    def setUp(self):
        self.calls = {"freeze": [], "stop": [], "quarantine": []}
        for p in (
            mock.patch.object(response, "_freeze_container",
                              lambda cg, on: self.calls["freeze"].append((cg, on)) or True),
            mock.patch.object(response, "_signal", lambda pid, sig, **kw: self.calls["stop"].append(pid) or True),
            mock.patch.object(response, "quarantine_file",
                              lambda path, source=None, remove=True: self.calls["quarantine"].append(
                                  (path, source, remove)) or "/vault/q1"),
            mock.patch.object(response, "register_block", lambda f, r, **k: None),
            mock.patch.object(response, "_is_own_process", lambda pid: False),
            mock.patch.object(response, "_isolate_container",
                              lambda pid, f: self.calls.setdefault("iso", []).append(pid) or ["10.42.0.7"]),
        ):
            p.start()
            self.addCleanup(p.stop)

    def run_(self, sev, cg):
        box = containers.identify(cg)
        with mock.patch.object(containers, "of_process", lambda pid: box):
            return response._contain_container_drift(
                {"exe": "/tmp/xmrig", "pids": [101], "container": box},
                {"kind": "container_drift", "sev": sev, "fp_key": "x"})

    def test_critical_docker_freezes_the_container_and_keeps_evidence_without_deleting(self):
        status, revert = self.run_("crit", DOCKER_CG)
        self.assertEqual(revert["tool"], "ctr_freeze")
        self.assertEqual(self.calls["freeze"], [(f"system.slice/docker-{H}.scope", True)])
        self.assertEqual(self.calls["quarantine"], [("/tmp/xmrig", "/proc/101/exe", False)])
        self.assertEqual(self.calls["stop"], [])

    def test_kubernetes_suspends_the_process_instead(self):  # el kubelet mataría el contenedor congelado
        status, revert = self.run_("crit", K8S_CG)
        self.assertEqual(revert["tool"], "sigstop")
        self.assertEqual(self.calls["freeze"], [])
        self.assertEqual(self.calls["stop"], [101])
        self.assertEqual(self.calls["iso"], [101])  # y el contenedor sin red
        self.assertIn("10.42.0.7", status)

    def test_high_suspends_only_the_process(self):
        status, revert = self.run_("high", DOCKER_CG)
        self.assertEqual(revert["tool"], "sigstop")
        self.assertEqual(self.calls["freeze"], [])
        self.assertNotIn("iso", self.calls)

    def test_info_touches_nothing(self):
        status, revert = self.run_("info", DOCKER_CG)
        self.assertIsNone(revert)
        self.assertEqual(self.calls, {"freeze": [], "stop": [], "quarantine": []})

    def test_a_process_that_ends_between_the_sweep_and_the_response_still_freezes_its_container(self):
        """CI, lab de contenedores (intermitente): el barrido vio vivo el dropper de 2 s, pero cuando la respuesta fue a
        pararlo ya había terminado: «no se pudo suspender» y el contenedor seguía libre."""
        box = containers.identify(DOCKER_CG)
        with mock.patch.object(containers, "of_process", lambda pid: None), \
                mock.patch.object(response, "_signal", lambda *a, **k: False):
            status, revert = response._contain_container_drift(
                {"exe": "/tmp/xmrig", "pids": [101], "container": box},
                {"kind": "container_drift", "sev": "crit", "fp_key": "z"})
        self.assertEqual(revert["tool"], "ctr_freeze")
        self.assertEqual(self.calls["freeze"], [(box["cgroup"], True)])

    def test_a_container_that_moved_is_not_frozen_by_its_old_path(self):
        box = containers.identify(DOCKER_CG)
        with mock.patch.object(containers, "of_process", lambda pid: None):
            _status, revert = response._contain_container_drift(
                {"exe": "/tmp/xmrig", "pids": [101], "container": box},
                {"kind": "container_drift", "sev": "crit", "fp_key": "x"})
        self.assertEqual(revert["tool"], "sigstop")
        self.assertEqual(self.calls["freeze"], [])


class EvidenceCopy(unittest.TestCase):
    """Una copia de evidencia (memfd, contenedor, minero) no quitó nada: ni `undo` ni `restore` la «devuelven». La ruta
    de un contenedor es la de DENTRO: devolverla crearía el binario hostil en el host."""

    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(d, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "c")
        self.src = os.path.join(d, "exe")
        with open(self.src, "wb") as f:
            f.write(b"\x7fELF miner")
        self.dest = os.path.join(d, "tmp-xmrig")  # la ruta «de dentro del contenedor», que en el host no existe

    def test_a_copy_is_kept_but_never_put_back(self):
        q = response.quarantine_file(self.dest, source=self.src, remove=False)
        self.assertTrue(q and os.path.exists(q))
        self.assertTrue(os.path.exists(self.src))
        self.assertEqual([i["copy"] for i in response.list_quarantine()], [True])
        self.assertEqual(response.undoable(), [])
        msg = response.restore_quarantined(os.path.basename(q))
        self.assertIn("copia de evidencia", msg)
        self.assertFalse(os.path.lexists(self.dest))
        self.assertTrue(os.path.exists(q))

    def test_a_real_quarantine_still_goes_back(self):
        q = response.quarantine_file(self.src)
        self.assertFalse(os.path.exists(self.src))
        self.assertEqual([i["kind"] for i in response.undoable()], ["quarantine"])
        self.assertTrue(response.restore_quarantined(os.path.basename(q)).startswith("restaurado"))
        self.assertTrue(os.path.exists(self.src))


class NetworkIsolation(unittest.TestCase):
    """W2: donde congelar no vale (Kubernetes), el contenedor se queda sin red: sus IP propias, por FORWARD."""

    def setUp(self):
        self.proc = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.proc, True)
        for pid, ns in (("self", "net:[1]"), ("50", "net:[2]"), ("60", "net:[1]")):
            os.makedirs(os.path.join(self.proc, pid, "net"))
            os.makedirs(os.path.join(self.proc, pid, "ns"))
            os.symlink(ns, os.path.join(self.proc, pid, "ns", "net"))
        with open(os.path.join(self.proc, "50", "net", "fib_trie"), "w") as f:
            f.write("Main:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 10.42.0.7\n        /32 host LOCAL\n"
                    "     |-- 127.0.0.1\n        /32 host LOCAL\nLocal:\n     |-- 10.42.0.7\n        /32 host LOCAL\n")
        with open(os.path.join(self.proc, "50", "net", "if_inet6"), "w") as f:
            f.write("fd000000000000000000000000000007 02 40 00 80 eth0\n"
                    "fe800000000000000000000000000007 02 40 20 80 eth0\n"
                    "00000000000000000000000000000001 01 80 10 80 lo\n")
        p = mock.patch.object(containers, "PROC_ROOT", self.proc)
        p.start()
        self.addCleanup(p.stop)

    def test_its_own_addresses_only(self):
        self.assertEqual(containers.addresses(50), ["10.42.0.7", "fd00::7"])

    def test_host_network_means_nothing_to_isolate(self):
        self.assertEqual(containers.addresses(60), [])

    def test_isolation_registers_one_finding_with_every_address(self):
        calls, blocks = [], []
        ok = mock.Mock(returncode=0)
        with mock.patch.object(response, "_is_linux_root", lambda: True), \
                mock.patch.object(response, "_nft_available", lambda: True), \
                mock.patch.object(response, "_nft_setup", lambda: True), \
                mock.patch.object(response.subprocess, "run", lambda argv, **kw: calls.append(argv) or ok), \
                mock.patch.object(response, "register_block", lambda f, rv, **k: blocks.append(rv)):
            self.assertEqual(response._isolate_container(50, {"kind": "container_drift"}), ["10.42.0.7", "fd00::7"])
        self.assertEqual([c[5] for c in calls], ["ctr_iso4", "ctr_iso6"])
        self.assertEqual(blocks, [{"tool": "nft_ctr_iso", "ip": "10.42.0.7"}, {"tool": "nft_ctr_iso", "ip": "fd00::7"}])

    def test_revert_and_restore_shapes(self):
        self.assertEqual(response._revert_argv({"tool": "nft_ctr_iso", "ip": "10.42.0.7"}),
                         ["nft", "delete", "element", "inet", "arx", "ctr_iso4", "{ 10.42.0.7 }"])
        self.assertIsNone(response._revert_argv({"tool": "nft_ctr_iso", "ip": "10.42.0.7; rm"}))
        self.assertEqual(response._NFT_ELEMENT["nft_ctr_iso"]({"ip": "fd00::7"}), ("ctr_iso6", "fd00::7"))


def _finding(exe, sev, image="sha256:aaa"):
    return {"sev": sev, "kind": "container_drift", "item": f"{image}|{exe}", "target": {"exe": exe}}


class GuardDrift(unittest.TestCase):
    def test_a_new_baseline_set_passes_findings_through(self):
        found = [_finding("/opt/tool", "high")]
        with mock.patch.object(sensors, "detect_container_drift", lambda known=(), extra=None: found), \
                mock.patch.object(baseline, "adopt_items") as adopt:
            self.assertEqual(guard._container_drift({"container_drift": {}}), found)
        adopt.assert_not_called()

    def test_an_old_baseline_adopts_once_but_never_the_critical(self):
        found = [_finding("/opt/tool", "high"), _finding("/tmp/xmrig", "crit"), _finding("/opt/adm", "info")]
        with mock.patch.object(sensors, "detect_container_drift", lambda known=(), extra=None: found), \
                mock.patch.object(baseline, "adopt_items") as adopt:
            out = guard._container_drift({})
        adopt.assert_called_once_with("container_drift", ["sha256:aaa|/opt/tool", "sha256:aaa|/opt/adm"])
        self.assertEqual([f["sev"] for f in out], ["crit", "info"])
        self.assertIn("2 programa(s)", out[1]["detail"])
        self.assertNotIn("set", out[1])  # el aviso de adopción no se «acepta» en la base


class GuardImages(unittest.TestCase):
    def setUp(self):
        self.learned = []
        p = mock.patch.object(baseline, "learn_container_exec", lambda items: self.learned.extend(items))
        p.start()
        self.addCleanup(p.stop)

    @staticmethod
    def snap(*items):
        return {"sets": {"container_exec": list(items)}}

    def test_a_new_image_is_learned_with_one_info_notice(self):
        base = {"sets": {"container_exec": {"sha256:old|/usr/bin/node": 3}}, "meta": {}}
        out = guard._container_exec(base, self.snap("sha256:new|/app/a", "sha256:new|/app/b"))
        self.assertEqual(self.learned, ["sha256:new|/app/a", "sha256:new|/app/b"])
        self.assertEqual([(f["sev"], f["kind"]) for f in out], [("info", "container_image")])

    def test_a_known_image_running_something_new_is_low_after_its_grace(self):
        old = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat(timespec="seconds")
        base = {"sets": {"container_exec": {"sha256:old|/usr/bin/node": 3}},
                "meta": {"container_images": {"sha256:old": old}}}
        out = guard._container_exec(base, self.snap("sha256:old|/usr/bin/node", "sha256:old|/usr/bin/curl"))
        self.assertEqual([(f["sev"], f["item"]) for f in out], [("low", "sha256:old|/usr/bin/curl")])
        self.assertEqual(self.learned, [])
        self.assertEqual(response.classify(out[0])["tier"], 0)

    def test_inside_the_grace_window_it_is_learned(self):
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        base = {"sets": {"container_exec": {"sha256:old|/usr/bin/node": 1}},
                "meta": {"container_images": {"sha256:old": now}}}
        self.assertEqual(guard._container_exec(base, self.snap("sha256:old|/usr/bin/curl")), [])
        self.assertEqual(self.learned, ["sha256:old|/usr/bin/curl"])

    def test_an_old_baseline_adopts_what_runs_now(self):
        with mock.patch.object(baseline, "adopt_items") as adopt:
            self.assertEqual(guard._container_exec({"sets": {}, "meta": {}}, self.snap("sha256:x|/a")), [])
        adopt.assert_any_call("container_exec", ["sha256:x|/a"])


class BaselineSets(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(d, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "c")

    def test_compare_leaves_container_sets_to_guard(self):
        base = {"sets": {"container_exec": {}, "container_drift": {}, "executables": {"/usr/bin/a": 1}}, "gauges": {}}
        snap = {"sets": {"container_exec": ["i|/x"], "container_drift": ["i|/tmp/y"], "executables": ["/usr/bin/a"]},
                "gauges": {}}
        self.assertEqual(baseline.compare(base, snap), [])

    def test_adopt_creates_a_set_once(self):
        b = baseline.new_baseline()
        baseline.save(b)
        baseline.adopt_items("container_drift", ["i|/a"])
        baseline.adopt_items("container_drift", ["i|/b"])
        self.assertEqual(baseline.load()["sets"]["container_drift"], {"i|/a": 1})

    def test_learning_an_image_records_when_it_was_first_seen(self):
        baseline.save(baseline.new_baseline())
        baseline.learn_container_exec(["sha256:n|/a", "sha256:n|/b"])
        b = baseline.load()
        self.assertEqual(set(b["sets"]["container_exec"]), {"sha256:n|/a", "sha256:n|/b"})
        self.assertIn("sha256:n", b["meta"]["container_images"])

    def test_a_drift_finding_can_be_accepted_into_an_old_baseline(self):
        baseline.save(baseline.new_baseline())
        self.assertTrue(baseline.accept("container_drift", "sha256:n|/opt/tool"))
        self.assertIn("sha256:n|/opt/tool", baseline.load()["sets"]["container_drift"])

    def test_host_executables_skip_container_processes(self):
        fake = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, fake, True)
        for pid, exe in ((1, "/usr/lib/systemd/systemd"), (50, "/usr/sbin/nginx"), (60, "/usr/local/bin/node")):
            os.makedirs(os.path.join(fake, str(pid)))
            os.symlink(exe, os.path.join(fake, str(pid), "exe"))
        real = baseline.Path
        with mock.patch.object(baseline, "Path", lambda p: real(fake) if p == "/proc" else real(p)), \
                mock.patch.object(baseline, "_container_pids", return_value={60}):
            self.assertEqual(baseline._executables(), ["/usr/lib/systemd/systemd", "/usr/sbin/nginx"])

    def test_a_runtime_that_runs_from_its_own_unmounted_copy_is_the_file_on_disk(self):
        """crun, medido con CRI-O: /proc/<pid>/exe dice «/» y es el inodo de /usr/libexec/crio/crun."""
        from arx.modules import fusefence, kshield
        fake = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, fake, True)
        crun, other = os.path.join(fake, "crun"), os.path.join(fake, "other")
        for path in (crun, other):
            with open(path, "w", encoding="ascii") as f:
                f.write(path)
        for pid in (70, 71):
            os.makedirs(os.path.join(fake, str(pid)))
            os.symlink("/", os.path.join(fake, str(pid), "exe"))
        conf_dir = os.path.realpath(fake)
        os.chmod(conf_dir, 0o775)                                            # así deja /usr/libexec/crio su paquete
        crun = os.path.join(conf_dir, "crun")
        real = baseline.Path
        runs = {f"{fake}/70/exe": crun, f"{fake}/71/exe": crun}
        with mock.patch.object(baseline, "Path", lambda p: real(fake) if p == "/proc" else real(p)), \
                mock.patch.object(baseline, "_container_pids", return_value=set()), \
                mock.patch.object(kshield, "find_tools", return_value=[]), \
                mock.patch.object(kshield, "ENGINE_COMMS", ()), mock.patch.object(kshield, "RUNTIME_GLOBS", (conf_dir + "/{n}",)), \
                mock.patch.object(kshield, "RUNTIME_CONFIGS", ()), \
                mock.patch.object(fusefence, "proc_stat", lambda p: os.stat(runs[p])):
            self.assertEqual(baseline._executables(), [crun])
            runs[f"{fake}/71/exe"] = other                                   # no es un runtime de este host
            self.assertEqual(baseline._executables(), ["/", crun])

    def test_a_runtime_that_runs_from_its_own_sealed_overlay_is_the_file_on_disk(self):
        """runc 1.4 en k3s 1.37: «/runc», con otro dispositivo y el inodo, el tamaño y las fechas del suyo (medido)."""
        from arx.modules import fusefence, kshield
        fake = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, fake, True)
        runc = os.path.join(fake, "runc")
        with open(runc, "w", encoding="ascii") as f:
            f.write("runc")
        os.makedirs(os.path.join(fake, "72"))
        os.symlink("/runc", os.path.join(fake, "72", "exe"))
        with open(os.path.join(fake, "72", "cgroup"), "w", encoding="ascii") as f:
            f.write("0::/kubepods.slice/kubepods-pod1.slice/cri-containerd-" + "ab" * 32 + ".scope\n")
        st, real = os.stat(runc), baseline.Path
        seen = mock.Mock(st_dev=st.st_dev + 1, st_ino=st.st_ino, st_size=st.st_size, st_mtime_ns=st.st_mtime_ns,
                         st_ctime_ns=st.st_ctime_ns)
        with mock.patch.object(baseline, "Path", lambda p: real(fake) if p == "/proc" else real(p)), \
                mock.patch.object(baseline, "_container_pids", return_value=set()), \
                mock.patch.object(kshield, "find_tools", return_value=[runc]), \
                mock.patch.object(kshield, "runtime_paths", return_value=[]), \
                mock.patch.object(fusefence, "proc_stat", lambda p: seen):
            self.assertEqual(baseline._executables(), [runc])
            self.assertEqual(sensors._container_scan_now(fake), [])          # ni es un programa de la imagen
            seen.st_ctime_ns += 1                                            # un «/runc» cualquiera
            self.assertEqual(baseline._executables(), ["/runc"])
            self.assertEqual([d["exe"] for d in sensors._container_scan_now(fake)], ["/runc"])


if __name__ == "__main__":
    unittest.main()
