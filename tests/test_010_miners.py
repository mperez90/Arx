"""v0.1.0 · W3 · criptomineros: lo primero que instala quien entra en un servidor expuesto.

Señales: la línea de órdenes de un minero o el nombre de uno conocido (crit, en el mismo barrido en que aparece), o
CPU sostenida ≥ 75 % de un núcleo durante 3 barridos de un programa que no es de ningún paquete (high). En un
contenedor solo cuentan las marcas inequívocas. Nunca el propio Arx. La respuesta copia el programa como evidencia (sin
borrar nada) y lo suspende.
Corre con:  python -m unittest discover -s tests
"""
import shutil  # noqa: E402
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import execwatch, response, sensors  # noqa: E402

HZ = 100


class Miners(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        sensors._cpu_seen.clear()
        sensors._verified_cache.clear()
        sensors._pid_key.clear()
        sensors._cg_cpu.clear()
        self.verified, self.cg, self.own = set(), {}, set()
        for target, name, value in ((sensors, "_verified_exe", lambda exe, now, *_who: exe in self.verified),
                                    (sensors, "_proc_cgroup", lambda pid: self.cg.get(pid, "")),
                                    (response, "_is_own_process", lambda pid: pid in self.own),
                                    (execwatch, "_stat", lambda pid: None),
                                    (sensors.os, "sysconf", lambda name: HZ)):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)

    def proc(self, pid, exe, cmd, ticks, start=500):
        d = os.path.join(self.root, str(pid))
        os.makedirs(d, exist_ok=True)
        fields = ["S", "1"] + ["0"] * 48
        fields[11], fields[12], fields[19] = str(ticks), "0", str(start)
        with open(os.path.join(d, "stat"), "w") as f:
            f.write(f"{pid} (x) " + " ".join(fields))
        with open(os.path.join(d, "cmdline"), "wb") as f:
            f.write(cmd.replace(" ", "\0").encode())
        link = os.path.join(d, "exe")
        if not os.path.lexists(link):
            os.symlink(exe, link)

    def sweep(self, t):
        return sensors.detect_miners(now=t, proc_root=self.root)

    def test_a_pool_on_the_command_line_is_critical_at_first_sight(self):
        self.proc(100, "/tmp/.x/systemd-helper", "/tmp/.x/systemd-helper -o stratum+tcp://pool.example:3333 -u w", 0)
        ev = self.sweep(0)
        self.assertEqual((ev[0]["kind"], ev[0]["sev"]), ("cryptominer", "crit"))
        self.assertEqual(ev[0]["target"]["pids"], [100])

    def test_a_known_miner_name_is_critical(self):
        self.proc(101, "/tmp/kdevtmpfsi", "/tmp/kdevtmpfsi", 0)
        self.assertEqual(self.sweep(0)[0]["sev"], "crit")

    def test_sustained_cpu_from_an_unpackaged_program_is_a_suspicion_you_can_accept(self):
        # revisión de la fase 1: la CPU sola no prueba que mine (un servicio en Go de /opt, un ffmpeg estático): se
        # avisa (med), nunca se suspende por ella sola, y se puede aceptar
        for i in range(5):  # 90 % de un núcleo, un barrido cada 30 s
            self.proc(102, "/opt/app/worker", "/opt/app/worker", int(i * 30 * HZ * 0.9))
            ev = self.sweep(i * 30.0)
        self.assertEqual((ev[0]["sev"], ev[0]["target"]["exe"]), ("med", "/opt/app/worker"))
        self.assertEqual((ev[0]["set"], ev[0]["item"]), ("cpu_heavy", "/opt/app/worker"))
        self.assertEqual(response.classify(ev[0])["tier"], 0)

    def test_what_was_accepted_is_not_reported_again(self):
        for i in range(5):
            self.proc(105, "/opt/app/worker", "/opt/app/worker", int(i * 30 * HZ * 0.9))
            ev = sensors.detect_miners(now=i * 30.0, proc_root=self.root, known={"/opt/app/worker"})
        self.assertEqual(ev, [])

    def test_a_packaged_program_or_a_container_at_full_cpu_is_normal(self):
        self.verified.add("/usr/bin/ffmpeg")
        self.cg[104] = "system.slice/docker-" + "b" * 64 + ".scope"
        for i in range(5):
            self.proc(103, "/usr/bin/ffmpeg", "/usr/bin/ffmpeg -i a.mp4 b.webm", int(i * 30 * HZ))
            self.proc(104, "/usr/local/bin/encoder", "/usr/local/bin/encoder", int(i * 30 * HZ))
            ev = self.sweep(i * 30.0)
        self.assertEqual(ev, [])

    def test_the_container_is_named_and_each_one_apart(self):
        """Incus: el mismo /tmp/xmrig en dos contenedores de sistema y en el host son tres hallazgos."""
        from arx.modules import containers
        self.cg.update({111: "lxc.payload.web1", 112: "lxc.payload.web2"})
        for pid in (110, 111, 112):
            self.proc(pid, "/tmp/xmrig", "/tmp/xmrig 600", 0)
        with mock.patch.object(containers, "verify", lambda pid, box, proc_root=None: box), \
                mock.patch.object(containers, "instance", lambda name: {"image": "debian/trixie"}):
            ev = self.sweep(0.0)
        self.assertEqual([(f["fp_key"], f["target"]["pids"], (f.get("container") or {}).get("name")) for f in ev],
                         [("cryptominer|/tmp/xmrig", [110], None), ("cryptominer|/tmp/xmrig|web1", [111], "web1"),
                          ("cryptominer|/tmp/xmrig|web2", [112], "web2")])
        self.assertIn("contenedor web1 (debian/trixie)", ev[1]["detail"])

    def test_a_short_burst_is_not_a_miner(self):
        for i, frac in enumerate((0, 0.9, 0.9, 0.1, 0.9)):
            prev = sensors._cpu_seen.get((105, 500), {}).get("ticks", 0)
            self.proc(105, "/opt/app/job", "/opt/app/job", prev + int(30 * HZ * frac))
            ev = self.sweep(i * 30.0)
        self.assertEqual(ev, [])

    def test_never_arx_itself(self):
        self.own.add(106)
        self.proc(106, "/usr/bin/python3.12", "python3 -m arx --donate-level 1", 0)
        self.assertEqual(self.sweep(0), [])

    def test_the_response_suspends_and_keeps_a_copy_without_deleting(self):
        plan = response.classify({"kind": "cryptominer", "sev": "crit"})
        self.assertEqual((plan["tier"], plan["reversible"]), (1, True))
        self.assertEqual(response.brake_class({"kind": "cryptominer"}), "proc")


class QuietCgroups(Miners):
    """rc7, CPU en reposo: lo ya visto en un cgroup que no gastó CPU no se relee; lo que se muda no se esconde."""

    def setUp(self):
        super().setUp()
        self.cgroot = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.cgroot, True)
        for name, value in (("PREFILTER_PROC", self.root), ("CG_ROOT", self.cgroot)):
            p = mock.patch.object(sensors, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.usage = {}
        sensors._miner_sweeps[0] = 0

    def cpu(self, cg, usec):
        os.makedirs(os.path.join(self.cgroot, cg), exist_ok=True)
        with open(os.path.join(self.cgroot, cg, "cpu.stat"), "w") as f:
            f.write(f"usage_usec {usec}\nuser_usec 0\n")

    def test_a_process_in_a_quiet_cgroup_is_not_reread_until_its_cgroup_spends(self):
        self.cg[200] = "system.slice/app.service"
        reads = []
        real_open = open

        def counting_open(path, *a, **k):
            if str(path).endswith("/200/stat"):
                reads.append(path)
            return real_open(path, *a, **k)
        self.proc(200, "/opt/app/worker", "/opt/app/worker", 0)
        self.cpu("system.slice/app.service", 0)
        with mock.patch("builtins.open", counting_open):
            self.sweep(0.0)                                   # primera vez: se lee (y es pasada completa)
            self.cpu("system.slice/app.service", 1_000)       # 1 ms en 30 s: tranquilo
            self.sweep(30.0)
            self.sweep(60.0)
        self.assertEqual(len(reads), 1)
        ev = []
        for i in range(3, 9):                                 # el cgroup gasta 90 % de un núcleo: se lee cada barrido
            self.cpu("system.slice/app.service", int(i * 30 * 0.9 * 1e6))
            self.proc(200, "/opt/app/worker", "/opt/app/worker", int(i * 30 * HZ * 0.9))
            ev = self.sweep(i * 30.0)
            if ev:
                break
        self.assertEqual((ev[0]["sev"], ev[0]["target"]["exe"]), ("med", "/opt/app/worker"))

    def test_moving_to_another_cgroup_to_mine_does_not_hide_behind_the_quiet_one(self):
        self.cg[201] = "user.slice/quiet.scope"
        self.cpu("user.slice/quiet.scope", 0)
        self.proc(201, "/home/u/.local/bin/w", "/home/u/.local/bin/w", 0)
        self.sweep(0.0)
        self.cg[201] = "user.slice/busy.scope"                # se muda y mina; el que dejó sigue tranquilo
        ev, found_at = [], None
        for i in range(1, 3 * sensors.FULL_EVERY):
            self.cpu("user.slice/busy.scope", int(i * 30 * 0.95 * 1e6))
            self.proc(201, "/home/u/.local/bin/w", "/home/u/.local/bin/w", int(i * 30 * HZ * 0.95))
            ev = self.sweep(i * 30.0)
            if ev:
                found_at = i
                break
        self.assertTrue(ev, "un minero que cambió de cgroup tiene que salir")
        self.assertLessEqual(found_at, sensors.FULL_EVERY + sensors.MINER_SWEEPS)


if __name__ == "__main__":
    unittest.main()
