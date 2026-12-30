"""v0.1.0 · W12 (medido con Atomic Red Team): un SUID o SGID nuevo se ve en el momento (regla de auditd `arx_privbit`),
no al recorrido de cada hora; y lo que auditd ve en tiempo real lleva su técnica ATT&CK por la ruta tocada.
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

from arx.modules import attack, containers, pkgtx, sensors  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)


def event(syscall: int, a1: str, a2: str, path: str, exe="/usr/bin/chmod", success="yes", mode="0100755"):
    return [f'type=SYSCALL msg=audit(1765000000.1:7): arch=c00000b7 syscall={syscall} success={success} exit=0 '
            f'a0=ffffff9c a1={a1} a2={a2} a3=0 items=1 ppid=1 pid=4242 auid=1000 uid=0 gid=0 euid=0 '
            f'comm="chmod" exe="{exe}" key="arx_privbit"',
            'type=CWD msg=audit(1765000000.1:7): cwd="/tmp"',
            f'type=PATH msg=audit(1765000000.1:7): item=0 name="{path}" inode=12 dev=00:1f mode={mode} '
            f'ouid=0 ogid=0 nametype=NORMAL']


@_fakeproc.isolated
class PrivBit(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.d = d
        p = mock.patch.object(pkgtx, "judge", lambda ev, checker=None: ("unexplained", None))
        p.start()
        self.addCleanup(p.stop)

    def read(self, evs, known=None):
        return sensors.read_privbit_events(evs, known or {"suid": set(), "sgid": set()})

    def test_suid_on_a_file_that_is_already_gone(self):
        """Atomic «Set a SetUID flag on file»: /tmp/evilBinary, chmod u+xs, y borrado en segundos."""
        got = self.read([event(53, "7ffd0000a000", "9ed", "/tmp/evilBinary")])        # fchmodat, 04755
        self.assertEqual([(f["kind"], f["sev"]) for f in got], [("suid_new", "crit")])
        self.assertIn("ya no está", got[0]["detail"])
        self.assertEqual(got[0]["fp_key"], "suid_new|binario SUID nuevo: /tmp/evilBinary")   # la del recorrido
        self.assertEqual(attack.technique_ids("suid_new"), ["T1548.001"])

    def test_the_images_a_container_engine_unpacks(self):
        """Incus 6.0.4 con un almacén de carpeta: unsquashfs pone el set-uid de su, passwd y chfn de cada imagen. A esa
        carpeta (0100) no llega ninguna cuenta del host; si se abre, cuenta como cualquier otro."""
        inst = os.path.join(self.d, "incus", "storage-pools", "default", "containers", "web1")
        binary = os.path.join(inst, "rootfs", "usr", "bin", "chfn")
        os.makedirs(os.path.dirname(binary))
        open(binary, "w").close()
        ev = [event(53, "7ffd0000a000", "9ed", binary, exe="/usr/bin/unsquashfs")]
        real, uid = os.lstat, os.getuid()

        def rooted(p, *a, **k):
            st = real(p, *a, **k)
            return os.stat_result([*st[:4], 0 if st.st_uid == uid else st.st_uid, 0, *st[6:10]])
        self.addCleanup(os.chmod, inst, 0o755)
        with mock.patch.object(containers, "STORES", (os.path.join(self.d, "incus"),)), \
                mock.patch.object(containers.os, "lstat", rooted):
            os.chmod(inst, 0o700)
            self.assertEqual(self.read(ev), [])
            os.chmod(inst, 0o711)
            self.assertEqual([f["kind"] for f in self.read(ev)], ["suid_new"])
        with mock.patch.object(containers.os, "lstat", rooted):          # cerrada, pero no es de ningún motor
            os.chmod(inst, 0o700)
            self.assertEqual([f["kind"] for f in self.read(ev)], ["suid_new"])

    def pair(self, path, inode=None):
        """k3s 1.37 con containerd (auditd, arm64): por cada fichero, un fchmod por su descriptor y un fchmodat con su ruta."""
        st = os.lstat(path)
        ids = f"inode={inode or st.st_ino} dev={pkgtx._dev(st.st_dev)}"
        exe = "/var/lib/rancher/k3s/data/0a1b/bin/k3s"
        return [[line.replace("inode=12 dev=00:1f", ids).replace('name="?"', "name=(null)") for line in ev]
                for ev in (event(52, "9ed", "0", "?", exe=exe, mode="0104755"),
                           event(53, "41871e3cdb90", "9ed", path, exe=exe))]

    def test_a_descriptor_takes_the_name_the_next_event_gives(self):
        store = os.path.join(self.d, "k3s", "agent")
        ping = os.path.join(store, "snapshots", "47", "fs", "bin", "ping")
        out = os.path.join(self.d, "ping")
        os.makedirs(os.path.dirname(ping))
        for p in (ping, out):
            open(p, "w").close()
        os.chmod(store, 0o700)
        real, uid = os.lstat, os.getuid()

        def rooted(p, *a, **k):
            st = real(p, *a, **k)
            return os.stat_result([*st[:4], 0 if st.st_uid == uid else st.st_uid, 0, *st[6:10]])

        def shut(path, memo=None):
            with mock.patch.object(containers, "STORES", (store,)), mock.patch.object(containers.os, "lstat", rooted):
                return real_shut(path, memo)
        real_shut = containers.shut_store
        with mock.patch.object(containers, "shut_store", shut):
            nameless, named = self.pair(ping)
            self.assertEqual(self.read([nameless, named]), [])
            self.assertEqual([f["item"] for f in self.read([nameless])], ["?"])               # nadie lo nombró
            self.assertEqual([f["item"] for f in self.read(self.pair(out))], [out])           # fuera del almacén
            other = self.pair(ping, inode=os.lstat(ping).st_ino + 1)                          # ya no es ese fichero
            self.assertEqual([f["item"] for f in self.read(other)], ["?"])
            stranger = [x.replace("pid=4242", "pid=4243") for x in named]                     # lo nombró otro proceso
            self.assertEqual([f["item"] for f in self.read([nameless, stranger])], ["?"])
            stranger = [x.replace('/bin/k3s"', '/bin/otro"') for x in named]                  # u otro programa
            self.assertEqual([f["item"] for f in self.read([nameless, stranger])], ["?"])
            self.assertEqual(self.sweeps([nameless], [named]), [[], []])     # el último del registro se lee más tarde
            self.assertEqual(self.sweeps([nameless], [], []), [[], ["?"], []])                # no llega: el siguiente avisa
            self.assertEqual(self.sweeps([nameless], start=60), [["?"]])                      # uno de hace rato no espera
            os.link(ping, os.path.join(os.path.dirname(ping), "ping6"))      # los dos nombres, en la misma carpeta
            self.assertEqual(self.read([nameless, named]), [])
            os.link(ping, os.path.join(self.d, "otro"))                      # tiene otro nombre, y no se sabe dónde
            self.assertEqual([f["item"] for f in self.read([nameless, named])], ["?"])

    def test_a_file_of_an_image_that_no_event_names(self):
        """k3s 1.37 desempaquetando redis: 4 de 40 ficheros solo traían el evento de su descriptor."""
        store = os.path.join(self.d, "k3s", "agent")
        layer = os.path.join(store, "snapshots", "91", "fs")
        su, ping, far = (os.path.join(layer, *x) for x in (("bin", "su"), ("bin", "ping"), ("usr", "sbin", "chkpwd")))
        out = os.path.join(self.d, "out", "fs", "bin", "mio")
        for p in (su, ping, far, out):
            os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, "w").close()
        with mock.patch.object(containers, "shut_store", lambda p, memo=None: p.startswith(store + "/")):
            pair, lone, deep = self.pair(su), self.pair(ping)[0], self.pair(far)[0]
            self.assertEqual(self.read([lone, deep, *pair]), [])
            self.assertEqual(self.sweeps([lone], pair), [[], []])                             # en el barrido de detrás
            self.assertEqual(self.sweeps([*pair, lone]), [[]])
            stranger = [x.replace("pid=4242", "pid=4243") for x in lone]                      # otro proceso
            self.assertEqual([f["item"] for f in self.read([stranger, *pair])], ["?"])
            outside = self.pair(out)[0]                                                       # no está en la imagen
            self.assertEqual([f["item"] for f in self.read([outside, *pair])], ["?"])
            self.assertEqual([f["item"] for f in self.read([outside, *self.pair(out)])], [out])
            os.link(ping, os.path.join(self.d, "otro"))                                       # tiene otro nombre fuera
            self.assertEqual([f["item"] for f in self.read([lone, *pair])], ["?"])
            with mock.patch.object(sensors, "_LAYER_ENTRIES", 1):                             # no dio tiempo: se dice
                self.assertEqual([f["item"] for f in self.read([deep, *pair])], ["?"])

    def sweeps(self, *reads, start=0.1, every=15):
        """Lo que dice cada barrido con lo que trae el registro en cada uno. Ninguno se para a esperar."""
        out, queue = [], {}
        for n, new in enumerate(reads):
            clock = mock.Mock(time=lambda n=n: 1765000000.1 + start + n * every, sleep=lambda s: self.fail("espera"))
            with mock.patch.object(sensors, "_audit_pending", queue), mock.patch.object(sensors, "time", clock), \
                    mock.patch.object(sensors, "_audit_poll", lambda: queue.setdefault("arx_privbit", []).extend(new)):
                out.append([f.get("item") for f in sensors.read_privbit_events(known={"suid": set(), "sgid": set()})])
        return out

    def test_what_comes_before_an_image_is_still_told(self):
        """Un barrido con un SUID del host y, detrás, los ficheros de una imagen: se miran todos, no los últimos."""
        host = os.path.join(self.d, "hostfile")
        open(host, "w").close()
        noname = [x.replace('name="?"', "name=(null)") for x in event(52, "9ed", "0", "?")]
        store = os.path.join(self.d, "store") + "/"
        layer = [event(53, "7ffd0000a000", "9ed", f"{store}{n}") for n in range(25)]
        with mock.patch.object(containers, "shut_store", lambda p, memo=None: p.startswith(store)):
            self.assertEqual(self.sweeps([event(53, "7ffd0000a000", "9ed", host), noname], layer), [[host], ["?"]])
            self.assertEqual(self.sweeps([event(53, "7ffd0000a000", "9ed", host), noname, *layer], layer),
                             [[host], ["?"]])

    def test_an_avalanche_is_told_whole(self):
        evs = [event(53, "7ffd0000a000", "5ed", "/tmp/g"), *(event(53, "7ffd0000a000", "9ed", f"/tmp/s{n:02}")
                                                             for n in range(sensors.MAX_EVENTS + 2))]
        got = self.read(evs)
        self.assertEqual(len(got), sensors.MAX_EVENTS + 1)
        self.assertEqual((got[-1]["kind"], got[-1]["sev"]), ("suid_new", "crit"))
        self.assertEqual(got[-1]["target"], {"paths": ["/tmp/g", "/tmp/s20", "/tmp/s21"]})
        self.assertIn("3 ficheros más: /tmp/g, /tmp/s20, /tmp/s21", got[-1]["detail"])

    def test_sgid_and_both(self):
        f = os.path.join(self.d, "x")
        open(f, "w").close()
        got = self.read([event(52, "5f8", "0", f)])                                   # fchmod, 02770
        self.assertEqual([f["kind"] for f in got], ["sgid_new"])
        got = self.read([event(53, "7ffd0000a000", "fed", f)])                        # 06755: los dos
        self.assertEqual(sorted(f["kind"] for f in got), ["sgid_new", "suid_new"])

    def test_a_shared_directory_is_not_a_privilege(self):
        """Soak de 0.1.0rc5 en Ubuntu 24.04: `chmod 2775 /usr/local/share/fonts` (el postinst de fontconfig-config) salía
        alto. En un directorio el SUID no hace nada y el SGID solo hereda el grupo: `chmod g+s /srv/compartido`."""
        d = os.path.join(self.d, "compartido")
        os.mkdir(d)
        self.assertEqual(self.read([event(52, "5fd", "0", d, mode="040755")]), [])    # fchmod, 02775
        # sin modo en el evento, lo que hay en la ruta
        self.assertEqual(self.read([[x.replace("mode=0100755 ", "") for x in event(52, "5fd", "0", d)]]), [])
        # sobre un descriptor (`install -d -m2750`): sin ruta, y el modo del núcleo dice que era un directorio
        noname = [x.replace('name="?"', "name=(null)") for x in event(52, "5e8", "4", "?", mode="040700")]
        self.assertEqual(self.read([noname]), [])
        # el modo es el del momento: un fichero que ahora es un directorio en esa ruta sigue contando
        self.assertEqual([x["kind"] for x in self.read([event(52, "5fd", "0", d)])], ["sgid_new"])
        f = os.path.join(self.d, "fichero")
        open(f, "w").close()
        self.assertEqual([x["kind"] for x in self.read([event(52, "5fd", "0", f)])], ["sgid_new"])

    def test_what_the_baseline_knows_and_package_transactions_are_quiet(self):
        ev = event(53, "7ffd0000a000", "9ed", "/usr/bin/sudo", exe="/usr/bin/dpkg")
        self.assertEqual(self.read([ev], {"suid": {"/usr/bin/sudo"}, "sgid": set()}), [])
        with mock.patch.object(pkgtx, "judge", lambda e, checker=None: ("explained", {"package": "sudo"})):
            self.assertEqual(self.read([ev]), [])

    def test_dpkg_setting_the_bit_on_its_dpkg_new_without_a_path(self):
        """Soak de 0.1.0rc4 en Debian 13 (libc6 por unattended-upgrades): dpkg pone el SUID con fchmod sobre el
        descriptor de su .dpkg-new; auditd no trae ruta y salía «SUID set on ? by /usr/bin/dpkg», crítico."""
        ev = [line for line in event(52, "9ed", "0", "", exe="/usr/bin/dpkg") if not line.startswith("type=PATH")]
        ev = [line.replace('comm="chmod"', 'comm="dpkg"').replace("auid=1000", "auid=4294967295") for line in ev]
        with mock.patch.object(pkgtx.pkgdb, "backend", lambda: "dpkg"), \
                mock.patch.object(pkgtx, "_any_window", lambda at: True):
            self.assertEqual(self.read([ev]), [])
        with mock.patch.object(pkgtx.pkgdb, "backend", lambda: "dpkg"), \
                mock.patch.object(pkgtx, "_any_window", lambda at: False):       # sin transacción: sí avisa
            self.assertEqual([f["detail"].split(" ")[3] for f in self.read([ev])], ["?"])
        other = [line.replace('exe="/usr/bin/dpkg"', 'exe="/tmp/x"') for line in ev]
        with mock.patch.object(pkgtx.pkgdb, "backend", lambda: "dpkg"), \
                mock.patch.object(pkgtx, "_any_window", lambda at: True):       # otro programa, aunque haya una
            self.assertEqual(len(self.read([other])), 1)

    HOOK, NTFS = "/usr/share/initramfs-tools/hooks/ntfs_3g", "/usr/bin/ntfs-3g"
    ROOM = "/var/tmp/mkinitramfs_fRW1Rv/"

    def image(self, exe="/usr/bin/cp", path="", tool=lambda c, p: True, argv=None, top="/usr/sbin/mkinitramfs", read=True,
              has=0o104755):
        """`cp -p` dentro del guion que lanza mkinitramfs, como lo ve el vigilante de procesos; `read`: si llegó a tiempo de
        leer qué corría el guion."""
        from arx.modules import procring
        at, procs, stat_of = 1765000000.1, {}, os.stat
        argv = argv or ["cp", "-pP", self.NTFS, self.ROOM + self.NTFS]

        def runs(pid, ppid, exe, argv):
            procs[pid] = (ppid, exe, argv)
            procring.observe_fork(ppid, pid, now=at - 5)
            procring.observe_exec(pid, now=at - 5)

        def st(p, *a, **k):
            return os.stat_result((has, 1, 1, 1, 0, 0, 9, 0, 0, 0)) if p == self.NTFS else stat_of(p, *a, **k)
        with mock.patch.object(procring, "_ring", {}), mock.patch.object(procring, "_by_pid", {}), \
                mock.patch.object(procring, "_stat", lambda p: (procs[p][0], p * 10) if p in procs else None), \
                mock.patch.object(procring, "_exe", lambda p: procs[p][1] if p in procs else None), \
                mock.patch.object(procring, "_argv", lambda p: procs[p][2] if p in procs else []), \
                mock.patch.object(sensors.os, "stat", st), \
                mock.patch.object(sensors.os.path, "realpath", lambda p, **k: p), \
                mock.patch.object(pkgtx.Checker, "tool", tool):
            runs(4000, 1, "/usr/bin/dash", ["/bin/sh", top, "-o", "/boot/initrd.img-6.12.new"])
            runs(4001, 4000, "/usr/bin/dash" if read else None, ["/bin/sh", self.HOOK] if read else [""])
            runs(4242, 4001, exe if read else None, argv if read else [""])
            self.assertIsNone(procring.ancestry(4242, 4001, at))        # no es un script de mantenimiento
            self.assertFalse(procring.ran(exe, at - 60))
            ev = [line.replace("ppid=1 ", "ppid=4001 ") for line in event(52, "9ed", "0", path, exe=exe)
                  if path or not line.startswith("type=PATH")]
            ev.append("type=PROCTITLE msg=audit(1765000000.1:7): proctitle="
                      + "\0".join(argv).encode().hex().upper())
            return [(f["kind"], f["sev"]) for f in self.read([ev])]

    def test_the_boot_image_takes_a_copy_of_a_packaged_program(self):
        """Medido en Debian 13 con ntfs-3g (set-uid de su paquete): `update-initramfs -u` lo copia a su carpeta de trabajo y
        la borra; salía «SUID puesto en ? por /usr/bin/cp», crítico."""
        told, alarm = [("suid_new", "info")], [("suid_new", "crit")]
        self.assertEqual(self.image(), told)
        self.assertEqual(self.image(read=False), told)               # el guion acabó antes de poder leerlo (una ráfaga)
        self.assertEqual(self.image(path=self.ROOM + self.NTFS), told)
        self.assertEqual(self.image(exe="/usr/bin/gnucp"), told)             # Ubuntu 26.04: cp es un enlace a él
        left = os.path.join(self.d, "ntfs-3g")
        open(left, "w").close()
        self.assertEqual(self.image(path=left), alarm)                                             # sigue en el disco
        room = os.path.join(self.d, "mkinitramfs_fRW1Rv")
        os.mkdir(room)
        open(os.path.join(room, "x"), "w").close()
        self.assertEqual(self.image(argv=["cp", "-p", self.NTFS, room + "/x"]), alarm)              # y con otro nombre
        self.assertEqual(self.image(top="/opt/mkinitramfs"), alarm)
        self.assertEqual(self.image(exe="/usr/bin/install"), alarm)
        self.assertEqual(self.image(has=0o100755), alarm)                            # el del paquete no lleva ese permiso
        self.assertEqual(self.image(has=0o040755), alarm)
        for argv in (["cp", "-p", "/tmp/x", self.ROOM + "x"], ["cp", "-p", self.NTFS, "/usr/local/bin/x"],
                     ["cp", "-p", self.NTFS, self.ROOM + "../../../usr/local/bin/x"], ["cp", self.NTFS],
                     ["cp", "-p", self.NTFS, "/usr/bin/su", self.ROOM], ["cp", "-p", "ntfs-3g", self.ROOM + "x"],
                     ["cp", "-p", self.NTFS, self.ROOM + "x" * 90]):
            with self.subTest(argv):
                self.assertEqual(self.image(argv=argv), alarm)
        for altered in (self.NTFS, "/usr/bin/cp", "/usr/bin/dash", "/usr/sbin/mkinitramfs"):
            with self.subTest(altered):
                self.assertEqual(self.image(tool=lambda c, p, a=altered: p != a), alarm)

    def test_a_long_build_keeps_the_process_everything_hangs_from(self):
        from arx.modules import procring
        ring, by_pid = {}, {}
        with mock.patch.object(procring, "_ring", ring), mock.patch.object(procring, "_by_pid", by_pid), \
                mock.patch.object(procring, "MAX_ENTRIES", 10):
            for pid in range(1, 40):
                procring._store({"pid": pid, "start": pid, "ppid": 1, "at": 100.0 + pid, "kind": "image", "pkg": None,
                                 "parent": None, "exit": None if pid == 1 else 100.5 + pid}, 100.0 + pid)
        self.assertEqual(len(ring), 10)
        self.assertIn((1, 1), ring)

    def test_planted_again_is_new_again(self):
        """Medido con Atomic Red Team: «Set a SetUID flag on file» y su variante replantan el mismo /tmp/evilBinary
        (borrado entre medias); el segundo no avisaba porque el recorrido de cada hora no había visto que se fue. Cada
        chmod es un acto con su número de auditd: otro acto sobre la misma ruta es otra vez; el recorrido, no."""
        from arx.modules import response
        state = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, state, True)
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": state, "ARX_CONFIG_DIR": state}):
            first = self.read([event(53, "7ffd0000a000", "9ed", "/tmp/evilBinary")])[0]
            self.assertEqual(first["target"]["act"], "1765000000.1:7")
            with mock.patch.object(response, "record", lambda e: None), \
                    mock.patch.object(response, "_add_pending", lambda *a, **k: "p1"):
                self.assertTrue(response.handle(first)["new"])
                self.assertFalse(response.handle(first)["new"])                    # el mismo acto, visto otra vez
                scan = {k: v for k, v in first.items()}
                scan["target"] = {"path": "/tmp/evilBinary"}                       # el recorrido: sin acto
                self.assertFalse(response.handle(scan)["new"])
                again = [l.replace("1765000000.1:7", "1765000042.5:9") for l in event(53, "7ffd0000a000", "9ed",
                                                                                       "/tmp/evilBinary")]
                second = self.read([again])[0]
                out = response.handle(second)
                self.assertTrue(out["new"])
                self.assertIn("reappeared", out)

    def test_failed_or_plain_modes_never_alert(self):
        self.assertEqual(self.read([event(53, "7ffd0000a000", "1ed", "/tmp/x")]), [])          # 0755
        self.assertEqual(self.read([event(53, "7ffd0000a000", "9ed", "/tmp/x", success="no")]), [])

    def test_the_rules(self):
        rules = [r for r in sensors._wanted_rules() if r[-1] == sensors.PRIVBIT_KEY]
        self.assertTrue(rules)
        fchmodat = next(r for r in rules if "fchmodat" in r and "arch=b64" in r)
        self.assertIn("a2&0xc00", fchmodat)
        current = "-a always,exit -F arch=b64 -S fchmodat -F a2&0xC00 -F success=1 -F key=arx_privbit\n"
        self.assertTrue(sensors._rule_present(fchmodat, current))                      # como lo escribe auditctl -l
        fchmod = next(r for r in rules if "fchmod" in r and "arch=b64" in r)
        self.assertFalse(sensors._rule_present(fchmod, current))
        self.assertIn(sensors.PRIVBIT_KEY, sensors.AUDIT_KEYS)


if __name__ == "__main__":
    unittest.main()
