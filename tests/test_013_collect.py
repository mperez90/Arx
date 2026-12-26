"""Arx 0.1.3 · collect: qué se entiende de las órdenes que juntan datos, qué se cuenta de lo que sale y qué copias son normales.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from arx.modules import baseline, collect, ctrescape, egressbook, netcover, ransomware, recon, selfprotect, sensors, volume  # noqa: E402

SEALED = {"meta": {"sealed": True, "sealed_at": "2026-01-01T00:00:00+00:00"}}
CRON = "/system.slice/cron.service"
RUNNER = "/system.slice/gitlab-runner.service"
SESSION = "/user.slice/user-1000.slice/session-3.scope"
MB = 1 << 20
NEW, OLD = "203.0.113.9", "198.51.100.7"


class Host(unittest.TestCase):
    """Un /proc y un /sys/fs/cgroup de mentira, con una carpeta de datos y otra que no lo es."""

    def setUp(self):
        self.top = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.top)
        self.proc, self.cg = self.top + "/proc", self.top + "/cg"
        self.data, self.tmp, self.code = self.top + "/data", self.top + "/tmp", self.top + "/code"
        for d in (self.proc, self.cg, self.data, self.tmp, self.code):
            os.makedirs(d)
        self.book = {"days": {}, "uses": {}, "since": {"collect": {"at": 1000}}}
        self.known, self.sets, self.t = set(), {collect.SET: []}, time.time()
        self.paths = {}
        for p in (mock.patch.object(collect, "PROC", self.proc), mock.patch.object(selfprotect, "CGROUP_ROOT", self.cg),
                  mock.patch.object(selfprotect, "_cg_stat", os.stat),
                  mock.patch.object(collect, "_data_places", lambda: (self.data,)), mock.patch.object(collect, "TEMP", (self.tmp,)),
                  mock.patch.object(collect, "_dest", lambda ip: ip), mock.patch.object(netcover, "image_of", lambda c: None),
                  mock.patch.object(netcover, "cgroup_path", self.paths.get),
                  mock.patch.object(egressbook, "part", self.book.__getitem__),
                  mock.patch.object(baseline, "adopt_items"),
                  mock.patch.object(baseline, "update_items", self.learn)):
            p.start()
            self.addCleanup(p.stop)
        collect.reset()
        self.addCleanup(collect.reset)
        self.sent = {}
        self.count()

    def learn(self, key, add=(), remove=()):
        self.assertEqual(key, collect.SET)
        self.sets[key] = sorted(set(self.sets[key]) | set(add))

    def start(self, pid, argv, cwd=None, cgroup=CRON, out="/dev/null", comm=None, observe=True):
        d = f"{self.proc}/{pid}"
        os.makedirs(d + "/fd")
        os.makedirs(self.cg + "/".join(cgroup.split("/")[:3]), exist_ok=True)
        files = {"cmdline": "\0".join(argv) + "\0", "cgroup": f"0::{cgroup}\n", "loginuid": "4294967295", "io": "rchar: 10\n",
                 "comm": (comm or os.path.basename(argv[0]))[:15] + "\n", "stat": f"{pid} (x) S " + " ".join(["0"] * 18) + f" {pid} 0"}
        for name, text in files.items():
            with open(f"{d}/{name}", "w", newline="\n") as f:
                f.write(text)
        for name, to in (("cwd", cwd or self.data), ("exe", "/usr/bin/" + os.path.basename(argv[0])), ("fd/1", out)):
            os.symlink(to, f"{d}/{name}")
        if observe:
            collect.observe_exec(pid, now=self.t)

    def end(self, pid):
        shutil.rmtree(f"{self.proc}/{pid}")

    def cgid(self, cgroup):
        top = "/".join(cgroup.split("/")[:3])
        os.makedirs(self.cg + top, exist_ok=True)
        ino = os.stat(self.cg + top).st_ino
        self.paths[ino] = cgroup
        return ino

    def count(self):
        collect.counted("host", [(k, *v) for k, v in self.sent.items()], now=self.t)

    def send(self, ip, nbytes, cgroup=CRON, packets=None):
        k = (os.getuid(), self.cgid(cgroup), ip)
        b, n = self.sent.get(k, (0, 0))
        self.sent[k] = (b + nbytes, n + (nbytes // 1400 if packets is None else packets))
        self.t += 60
        self.count()

    def sweep(self, base=SEALED):
        return collect.sweep(base, {k: list(v) for k, v in self.sets.items()}, now=self.t)

    def file(self, path, size=0, head=b""):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(head)
            f.truncate(max(size, len(head)))
        return path


class Commands(unittest.TestCase):
    def u(self, line, cwd="/w"):
        argv = line.split()
        return collect.understand(argv[0], argv, cwd)

    def test_packers(self):
        for line, want in {
            "tar czf /b/x.tgz /srv/www": ("pack", "/b/x.tgz", ["/srv/www"]),
            "tar -czf x.tgz -C /srv www": ("pack", "/w/x.tgz", ["/srv/www"]),
            "tar cz /etc": ("pack", "-", ["/etc"]),
            "tar --create --file=/b/x.tar --exclude=*.log /srv": ("pack", "/b/x.tar", ["/srv"]),
            "tar -c --exclude cache -f - .": ("pack", "-", ["/w/."]),
            "zip -r site /srv/www": ("pack", "/w/site.zip", ["/srv/www"]),
            "7z a -mx9 b.7z /srv": ("pack", "/w/b.7z", ["/srv"]),
            "gzip /srv/a.sql": ("pack", "/srv/a.sql.gz", ["/srv/a.sql"]),
            "gzip -c": ("pack", "-", []),
            "zstd -T0 /srv/a -o /b/a.zst": ("pack", "/b/a.zst", ["/srv/a"]),
            "openssl enc -aes-256-cbc -in /srv/a -out /b/a": ("pack", "/b/a", ["/srv/a"]),
        }.items():
            self.assertEqual(self.u(line), want, line)

    def test_dumps(self):
        for line, want in {
            "pg_dump -Fc app -f /b/app.dump": ("dump", "/b/app.dump", []),
            "pg_dump app": ("dump", "-", []),
            "mysqldump --all-databases --result-file=/b/all.sql": ("dump", "/b/all.sql", []),
            "mysqldump -f app": ("dump", "-", []),
            "mongodump --archive=/b/m": ("dump", "/b/m", []),
            "redis-cli --rdb /b/r.rdb": ("dump", "/b/r.rdb", []),
        }.items():
            self.assertEqual(self.u(line), want, line)

    def test_other_uses_of_the_same_tools(self):
        for line in ("tar xzf /b/x.tgz", "tar tf x.tar", "7z x b.7z", "gzip -d a.gz", "gzip -l a.gz", "xz -dc a.xz", "pg_dump --schema-only app",
                     "redis-cli get x", "psql -c select", "gpg --verify a.sig", "openssl s_client -connect a:443", "zstd --test a.zst",
                     "rsync -a u@h:/srv /b", "scp u@h:/srv/a /b"):
            self.assertIsNone(self.u(line), line)


class Copies(Host):
    def test_nightly_dump_learned(self):
        self.start(10, ["pg_dump", "app", "-f", self.data + "/app.sql"])
        self.file(self.data + "/app.sql", 40 * MB)
        self.send(OLD, 45 * MB)
        self.assertEqual(self.sweep({"meta": {}}), [])
        self.assertIn(f"dest|{collect._piles[0]['name']}|{OLD}", self.sets[collect.SET])
        self.end(10)
        self.t += 86400
        collect.reset()
        self.count()
        self.start(11, ["pg_dump", "app", "-f", self.data + "/app.sql"])
        self.send(OLD, 45 * MB)
        self.assertEqual(self.sweep(), [])

    def test_dump_that_stays_is_noted_once(self):
        self.start(10, ["mysqldump", "app"], out=self.data + "/a.sql")
        got = self.sweep()
        self.assertEqual([(f["sev"], f["kind"]) for f in got], [("info", "data_gathered")])
        self.assertIn("volcó una base de datos con mysqldump", got[0]["detail"])
        self.assertEqual(self.sweep(), [])
        self.end(10)
        self.t += 86400
        self.start(11, ["mysqldump", "app"], out=self.data + "/a.sql")
        self.assertEqual(self.sweep(), [])

    def test_known_destination_of_the_book(self):
        self.start(10, ["tar", "czf", self.data + "/b.tgz", self.data])
        self.file(self.data + "/b.tgz", 30 * MB)
        self.sweep()
        who = collect._piles[0]["name"]
        self.book["days"][f"{who}|{OLD}"] = {"first": self.t - 9 * 86400}
        self.book["uses"][f"{who}|{NEW}|443"] = {"who": who, "first": self.t - 8 * 86400, "last": self.t}
        self.send(OLD, 30 * MB)
        self.send(NEW, 30 * MB)
        self.assertEqual(self.sweep(), [])

    def test_download_after_an_archive(self):
        self.start(10, ["tar", "czf", self.data + "/b.tgz", self.data])
        self.file(self.data + "/b.tgz", 4 * MB)
        self.sweep()
        self.send(NEW, 9 * MB, packets=9 * MB // 60)      # solo los acuses de lo que baja
        self.assertEqual(self.sweep(), [])

    def test_another_actor_sends(self):
        self.start(10, ["tar", "czf", self.data + "/b.tgz", self.data])
        self.file(self.data + "/b.tgz", 30 * MB)
        with mock.patch.object(collect, "_actor", wraps=collect._actor):
            collect._piles[0]["who"]["uid"] = 4321
            self.sweep()
            self.send(NEW, 40 * MB, cgroup="/system.slice/proxy.service")
        self.assertEqual(self.sweep(), [])

    def test_code_and_logs_are_not_data(self):
        self.start(10, ["tar", "czf", self.tmp + "/build.tgz", self.code])
        self.start(11, ["gzip", self.tmp + "/x.log"])
        self.start(12, ["tar", "tzf", self.data + "/b.tgz"])
        self.assertEqual(collect._piles, [])

    def test_new_backup_of_reads_is_medium_once(self):
        self.start(10, ["restic", "-r", "sftp:b:/r", "backup", self.data])
        self.send(NEW, 80 * MB)
        got = [f for f in self.sweep() if f["kind"] == "data_out"]
        self.assertEqual([f["sev"] for f in got], ["med"])
        self.assertEqual([f for f in self.sweep() if f["kind"] == "data_out"], [])

    def test_restarted_counters_do_not_go_back(self):
        self.start(10, ["restic", "backup", self.data])
        self.send(NEW, 80 * MB)
        self.sent = {k: (1000, 10) for k in self.sent}
        self.count()
        self.assertGreater(sum(collect._piles[0]["sent"].values()), 70 * MB)


class Jobs(Host):
    """Las tareas de un servicio en su carpeta, y las de un equipo que ya estaba en marcha al empezar a apuntar."""

    def setUp(self):
        super().setUp()
        self.listening, self.held = set(), {}
        for p in (mock.patch.object(recon, "_socket_inodes", lambda pid: self.held.get(pid, set())),
                  mock.patch.object(sensors, "_listen_inodes", lambda: self.listening),
                  mock.patch.object(selfprotect, "_cg_text", lambda path, limit: Path(path).read_text()),
                  mock.patch.object(ctrescape, "_unix_listening", lambda: {})):
            p.start()
            self.addCleanup(p.stop)

    def unit(self, cgroup, *pids):
        d = self.cg + cgroup
        os.makedirs(d, exist_ok=True)
        with open(d + "/cgroup.procs", "w", newline="\n") as f:
            f.write("".join(f"{p}\n" for p in pids))
        collect._serving.clear()

    def test_a_service_in_its_own_home(self):
        who = {"uid": os.getuid(), "login": None, "path": RUNNER}
        place = self.file(self.data + "/runner/builds/a", 10)
        self.unit(RUNNER, 40)
        self.assertEqual(collect.whose(place, who), "other")          # no es la carpeta personal de su cuenta
        with mock.patch.object(collect, "_home", lambda uid: self.data + "/runner"):
            self.assertEqual(collect.whose(place, who), "own")
            self.assertEqual(collect.whose(self.data, who), "other")
            self.assertEqual(collect.whose(place, {**who, "uid": 4321}), "other")
            self.held, self.listening = {40: {"77"}}, {"77"}
            self.assertEqual(collect.whose(place, who), "own")        # se mira una vez por minuto
            self.unit(RUNNER, 40)
            self.assertEqual(collect.whose(place, who), "other")      # atiende a otros: los datos son de ellos

    def test_a_part_of_a_service_that_ended(self):
        unit = "/system.slice/app.service"
        who = {"uid": os.getuid(), "login": None, "path": unit + "/task"}
        self.unit(unit, 40)
        self.held, self.listening = {40: {"77"}}, {"77"}
        self.assertTrue(collect._serves(who))                         # el resto sigue atendiendo
        self.held = {}
        self.unit(unit, 40)
        self.assertFalse(collect._serves(who))
        self.assertFalse(collect._serves({**who, "path": "/system.slice/gone.service"}))
        self.unit(unit)
        self.assertTrue(collect._serves(who))                         # sin saber qué procesos tiene

    def test_home_of_an_account(self):
        import pwd
        for home, want in (("/home/ci", os.path.realpath("/home/ci")), ("/var/www", None), ("/home", None), ("/", None)):
            with mock.patch.object(pwd, "getpwuid", return_value=mock.Mock(pw_dir=home)):
                self.assertEqual(collect._home(998), want, home)

    def test_build_uploaded_is_medium(self):
        self.unit(RUNNER, 40)
        os.makedirs(self.data + "/runner")
        with mock.patch.object(collect, "_home", lambda uid: self.data + "/runner"):
            self.start(40, ["tar", "czf", self.tmp + "/c.tgz", self.data + "/runner"], cgroup=RUNNER)
        self.file(self.tmp + "/c.tgz", 30 * MB)
        self.send(NEW, 31 * MB, cgroup=RUNNER)
        self.assertEqual([f["sev"] for f in self.sweep() if f["kind"] == "data_out"], ["med"])
        self.assertEqual(self.sweep(), [])

    def night(self, cgroup, out):
        """Una noche: vuelca, manda y termina."""
        self.start(50, ["pg_dump", "app", "-f", out], cgroup=cgroup)
        self.file(out, 40 * MB)
        self.sweep()
        self.end(50)
        self.send(NEW, 41 * MB, cgroup=cgroup)
        got = [f for f in self.sweep() if f["kind"] == "data_out"]
        collect.reset()
        self.count()
        self.t += 86400
        return got

    def test_first_week_after_an_update(self):
        for cgroup, out, held, want in ((CRON, "/app.sql", False, ["low"]), (CRON, "/tmp", False, ["med"]),
                                        ("/system.slice/web.service", "/app.sql", True, ["high"]), (SESSION, "/app.sql", False, ["high"])):
            self.sets, self.book["since"] = {collect.SET: []}, {}
            self.sweep()                                              # aún sin nada que juzgar: la semana ya cuenta
            self.assertIn("collect", self.book["since"])
            self.unit(cgroup, 49)
            self.held, self.listening = ({49: {"77"}}, {"77"}) if held else ({}, set())
            got = self.night(cgroup, self.tmp + "/a.sql" if out == "/tmp" else self.data + out)
            self.assertEqual([f["sev"] for f in got], want, cgroup)
            self.assertEqual("menos de una semana" in got[0]["why"], want != ["high"])
            again = self.night(cgroup, self.tmp + "/a.sql" if out == "/tmp" else self.data + out)
            self.assertEqual([f["sev"] for f in again], want if want == ["high"] else [], cgroup)
            shutil.rmtree(self.cg + cgroup)

    def test_after_that_week_it_is_as_always(self):
        self.book["since"] = {}
        self.sweep()
        self.t += egressbook.SETTLE_S + 60
        self.unit(CRON, 49)
        self.assertEqual([f["sev"] for f in self.night(CRON, self.data + "/a.sql")], ["high"])

    def test_sealed_after_the_book_began(self):
        self.book["since"] = {}
        self.unit(CRON, 49)
        base = {"meta": {"sealed": True, "sealed_at": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(self.t + 60))}}
        self.sweep(base)
        self.t += 3600
        with mock.patch.dict(SEALED, base):
            self.assertEqual([f["sev"] for f in self.night(CRON, self.data + "/a.sql")], ["high"])


class Files(Host):
    def wrote(self, path, pid=10):
        fd = os.open(path, os.O_RDONLY)
        try:
            collect.wrote(fd, pid, path, now=self.t)
        finally:
            os.close(fd)

    def test_headers(self):
        self.start(10, ["app"], observe=False)
        for name, head, want in (("a.bin", b"\x1f\x8b\x08", ["pack"]), ("b", b"PGDMP\x01", ["dump"]), ("c.docx", b"PK\x03\x04", []),
                                 ("d.txt", b"hola", []), ("e.tar", b"x" * 257 + b"ustar", ["pack"])):
            collect.reset()
            self.wrote(self.file(f"{self.data}/{name}", 2 * MB, head))
            self.assertEqual([p["kind"] for p in collect._piles], want, name)

    def test_small_files_are_not_opened(self):
        self.start(10, ["app"], observe=False)
        path = self.file(self.data + "/a.gz", 1000, b"\x1f\x8b\x08")
        with mock.patch.object(collect.os, "pread") as pread:
            self.wrote(path)
        pread.assert_not_called()

    def test_reader_of_many_folders(self):
        self.start(10, ["app"], observe=False)
        for d in ("a", "b"):
            collect.baited(10, f"{self.data}/{d}/x.pdf", now=self.t)
        self.assertFalse(collect.wants_temp(self.t))
        collect.baited(10, f"{self.data}/c/x.pdf", now=self.t)
        self.assertEqual([(p["kind"], p["data"]) for p in collect._piles], [("read", "other")])
        self.assertTrue(collect.wants_temp(self.t))
        self.assertFalse(collect.wants_temp(self.t + 2 * collect.NEAR_S))

    def test_a_failure_does_not_stop_the_watch(self):
        with mock.patch.object(ransomware.vitals, "swallowed") as said:
            ransomware._gathered(lambda: 1 / 0)
        said.assert_called_once()

    def test_temp_marks_come_and_go(self):
        w, calls = ransomware.Watch([self.data]), []
        libc = mock.Mock(fanotify_mark=lambda *a: calls.append(a[1] & 3) or 0)
        stat = os.stat
        with mock.patch.object(ransomware.collect, "wants_temp", side_effect=[False, True, True, False]), \
                mock.patch.object(ransomware, "watch_mounts", return_value=[]), \
                mock.patch.object(ransomware.os, "stat", side_effect=lambda p, **k: stat("/", **k)), \
                mock.patch.object(ransomware.os.path, "ismount", lambda m: m == "/tmp"):
            for _ in range(4):
                w.mark_temp(libc)
        self.assertEqual(calls, [ransomware.FAN_MARK_ADD, ransomware.FAN_MARK_REMOVE])


class Reads(Host):
    def test_volume_hands_over_bytes_and_packets(self):
        from arx.modules import nftnl
        for twice, new in ((False, (500, 3)), (True, (250, 2))):
            with mock.patch.object(volume, "SETS", ("vol4",)), mock.patch.object(volume, "ingest") as ingest, \
                    mock.patch.object(volume, "decode", lambda n, k: k), mock.patch.object(collect, "counted") as counted, \
                    mock.patch.object(volume, "counts_twice", return_value=twice), \
                    mock.patch.object(nftnl, "set_elements", return_value=[{"key": (0, 7, NEW), "counter": (500, 3)},
                                                                           {"key": (0, 7, OLD)}]):
                self.assertTrue(volume.read_kernel())
            counted.assert_called_once_with("host", [((0, 7, NEW), *new), ((0, 7, OLD), 0, 0)])
            ingest.assert_called_once_with([((0, 7, NEW), new[0]), ((0, 7, OLD), 0)])

    def test_the_other_readers_count_each_packet_once_too(self):
        import socket
        import struct
        from arx.modules import beacon, flowwatch, nftnl, sensorcap, udpwatch
        ip = socket.inet_aton("45.10.20.30")
        key = struct.pack("=I", 1001) + ip + struct.pack("!Hxx", 443)
        for twice, packets in ((False, 10), (True, 19)):
            elem = [{"key": key, "counter": (packets * 100, packets)}]
            with mock.patch.object(volume, "counts_twice", return_value=twice), mock.patch.object(udpwatch, "ingest") as udp, \
                    mock.patch.object(beacon, "ingest") as tcp, mock.patch.object(beacon, "ingest_bytes") as sizes, \
                    mock.patch.object(beacon, "decode", lambda name, _k: name), mock.patch.object(udpwatch, "decode", lambda name, _k: name), \
                    mock.patch.object(sensorcap, "note_size"), \
                    mock.patch.object(nftnl, "set_elements", lambda name: elem if name.endswith("4") else []):
                udpwatch.read_kernel(1_765_400_000.0)
                beacon.read_kernel(1_765_400_000.0)
                self.assertEqual([x[3] for x in flowwatch.read_quic()], [10])
            self.assertEqual({n for _k, n in udp.call_args[0][0]}, {10})
            got = dict(tcp.call_args[0][0])
            self.assertEqual({got[n] for n in (*beacon.SETS_OUT, *beacon.SETS_FWD) if n in got}, {10})
            # las reglas de estos dos no consultan el conjunto en el que suman
            self.assertEqual({got[n] for n in beacon.SETS_KUBE if n in got}, {packets})
            self.assertIn(packets * 100, [n for _k, n in sizes.call_args_list[0][0][0]])

    def test_a_packet_is_counted_once_on_every_kernel(self):
        for release, twice in (("5.6.19", False), ("4.18.0-553.el8", False), ("5.7.0", True), ("6.12.111+deb13-cloud-arm64", True),
                               ("raro", False)):
            self.assertEqual(volume._twice_by_release(release), twice, release)
        # manda lo que se ve en el núcleo; la versión, solo si no se pudo mirar, y se mira una vez
        old, new = mock.Mock(release="4.18.0-553.el8"), mock.Mock(release="6.12.111")
        for uname, seen, twice in ((old, True, True), (new, False, False), (old, None, False), (new, None, True)):
            with mock.patch.dict(volume._state, {"twice": None}), mock.patch.object(volume.os, "uname", return_value=uname), \
                    mock.patch.object(volume, "_probe", return_value=seen) as probe:
                self.assertEqual([volume.counts_twice() for _ in range(3)], [twice] * 3)
            probe.assert_called_once_with()
        # 1500 bytes por paquete: el primero lo anota el final de la cadena; cada uno de los otros nueve suma dos veces
        self.assertEqual(volume._count({"counter": (19 * 1500, 19)}, True), (14250, 10))
        grows = [volume._count({"counter": (n, n)}, True)[0] for n in range(50)]
        self.assertEqual(grows, sorted(grows))

    def test_cost_of_an_exec(self):
        self.start(10, ["ls"], observe=False)
        t = time.perf_counter()
        for _ in range(20000):
            collect.observe_exec(10, comm="ls")
        self.assertLess((time.perf_counter() - t) / 20000, 20e-6)


if __name__ == "__main__":
    unittest.main()
