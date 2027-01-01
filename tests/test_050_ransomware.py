"""v0.1.0 · fase 5 · W6: ransomware (escrituras masivas con contenido cifrado) sin confundirlo con gzip, copias o tar.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import base64  # noqa: E402
import gzip  # noqa: E402
import io  # noqa: E402
import random  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import attack, ransomware, response  # noqa: E402
from _system_fake import system_binaries  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)


def cipher(n):
    """Bytes al azar como los de un cifrador, sin que su principio coincida por casualidad con la firma de un formato:
    con os.urandom a secas, más o menos una vez de cada 50 000 empezaban por «BM» o por 1f 8b, contaban como un fichero
    de otro formato y no como destruido, y la prueba fallaba sin que nada estuviera mal."""
    sigs = [s for v in ransomware.EXT_MAGIC.values() for s in v if isinstance(s, tuple)]
    while True:
        data = os.urandom(n)
        if not (ransomware.known_format(data) or b"%PDF" in data[:ransomware.HEAD_BYTES]
                or any(data[off:off + len(sig)] == sig for off, sig in sigs)):
            return data


TEXT = ("Informe trimestral de ventas. Clientes, importes y notas del equipo comercial. " * 80).encode()


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class Base(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.tmp, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.tmp, "c")
        self.data = Path(self.tmp) / "srv"
        system_binaries(self)   # 0.1.2, 03-H1: journald es el del sistema por su identidad, como en un servidor
        # Ninguna señal de verdad sale de estas pruebas: sus pids son inventados y en el host pueden ser procesos reales.
        # En la CI (3.10) el 5151 de una prueba era el TID de un hilo de la propia suite: la parada temprana le mandó
        # SIGSTOP y la suite entera se quedó parada hasta que la cancelaron. La que prueba una señal la parchea ella
        p = mock.patch.object(ransomware, "_signal", lambda pid, sig: self.fail(f"señal de verdad a {pid}: {sig}"))
        p.start()
        self.addCleanup(p.stop)

    def files(self, n, dirs, content, ext=""):
        out = []
        for i in range(n):
            d = self.data / f"d{i % dirs}"
            d.mkdir(parents=True, exist_ok=True)
            p = d / f"doc{i}.txt{ext}"
            p.write_bytes(content(i))
            out.append(str(p))
        return out


class Content(Base):
    def test_entropy_and_formats(self):
        self.assertGreater(ransomware.entropy(os.urandom(4096)), 7.9)
        self.assertLess(ransomware.entropy(TEXT[:4096]), 5.0)
        self.assertTrue(ransomware.known_format(gzip.compress(os.urandom(2000))))
        self.assertTrue(ransomware.known_format(b"PK\x03\x04" + os.urandom(100)))
        self.assertFalse(ransomware.known_format(random.Random(7).randbytes(100)))   # denso, sin firma: siempre igual

    def test_looks_encrypted(self):
        enc, gz, txt, small = (Path(self.tmp) / n for n in ("e", "g", "t", "s"))
        enc.write_bytes(cipher(8192))
        gz.write_bytes(gzip.compress(os.urandom(8192)))   # denso, pero con su cabecera: no es cifrado
        txt.write_bytes(TEXT)
        small.write_bytes(os.urandom(100))
        self.assertTrue(ransomware.looks_encrypted(str(enc)))
        self.assertFalse(ransomware.looks_encrypted(str(gz)))
        self.assertFalse(ransomware.looks_encrypted(str(txt)))
        self.assertIsNone(ransomware.looks_encrypted(str(small)))
        self.assertIsNone(ransomware.looks_encrypted(str(Path(self.tmp) / "missing")))
        link = Path(self.tmp) / "l"
        link.symlink_to(enc)
        self.assertIsNone(ransomware.looks_encrypted(str(link)))      # un enlace no se sigue

    def test_verdicts(self):
        enc = self.files(50, 5, lambda i: os.urandom(4096), ext=".lockd")
        j = ransomware.judge(enc)
        self.assertTrue(ransomware.verdict(j))
        self.assertEqual(j["new_ext"], ".lockd")
        gz = self.files(50, 5, lambda i: gzip.compress(TEXT + bytes([i])), ext=".gz")
        self.assertFalse(ransomware.verdict(ransomware.judge(gz)))     # gzip -r: denso con cabecera
        txt = self.files(50, 5, lambda i: TEXT)
        self.assertFalse(ransomware.verdict(ransomware.judge(txt)))    # una copia de documentos

    def test_encrypt_and_rename_away(self):
        paths = [str(self.data / f"d{i}" / f"f{i}.wncry") for i in range(10)]   # ya no están: se renombraron
        enc = Path(self.tmp) / "one.wncry"
        enc.write_bytes(cipher(4096))
        j = ransomware.judge(paths + [str(enc)])
        self.assertTrue(ransomware.verdict(j))


class TrackerTests(unittest.TestCase):
    def test_thresholds_window_and_cooldown(self):
        c = Clock()
        t = ransomware.Tracker(now=c)
        hits = [t.add("pid:1", f"/srv/d{i % 3}/f{i}") for i in range(ransomware.MIN_FILES)]
        self.assertTrue(all(h is None for h in hits[:-1]))
        self.assertIsNotNone(hits[-1])
        self.assertIsNone(t.add("pid:1", "/srv/d0/more"))             # ya juzgado: espera su enfriamiento
        c.t += ransomware.COOLDOWN_S + 1
        self.assertIsNone(t.add("pid:1", "/srv/d0/late"))             # la ventana se vació mientras tanto

    def test_one_directory_or_the_same_file_is_not_enough(self):
        t = ransomware.Tracker(now=Clock())
        self.assertTrue(all(t.add("a", f"/srv/one/f{i}") is None for i in range(100)))   # un solo directorio
        self.assertTrue(all(t.add("b", f"/srv/d{i % 5}/same") is None for i in range(100)))  # los mismos ficheros

    def test_slow_writers_never_cross(self):
        c = Clock()
        t = ransomware.Tracker(now=c)
        out = []
        for i in range(200):
            c.t += 1.0                                                 # uno por segundo: 20 en la ventana
            out.append(t.add("p", f"/srv/d{i % 7}/f{i}"))
        self.assertTrue(all(o is None for o in out))

    def test_memory_is_bounded(self):
        t = ransomware.Tracker(now=Clock())
        for i in range(ransomware.MAX_TRACKED + 50):
            t.add(f"pid:{i}", "/srv/x")
        self.assertEqual(len(t.by), ransomware.MAX_TRACKED)


class Roots(Base):
    def test_roots_config_samba_nfs_and_nesting(self):
        for d in ("srv", "srv/share", "exports", "custom"):
            (Path(self.tmp) / d).mkdir(parents=True, exist_ok=True)
        smb = f"[datos]\n  path = {self.tmp}/srv/share\n  read only = no\n"
        nfs = f"{self.tmp}/exports  10.0.0.0/24(rw)\n# comentario\n"
        cfg = {"ransomware": {"roots": [f"{self.tmp}/custom", "relative/ignored"]}}
        smb_of, nfs_of = ransomware.samba_paths, ransomware.nfs_exports
        from arx.modules import webroots
        with mock.patch.object(ransomware, "DEFAULT_ROOTS", (f"{self.tmp}/srv", "/does/not/exist")), \
                mock.patch.object(ransomware, "samba_paths", lambda: smb_of(smb)), \
                mock.patch.object(ransomware, "nfs_exports", lambda: nfs_of(nfs)), \
                mock.patch.object(webroots, "roots", lambda conf_root="": []):
            roots = ransomware.data_roots(cfg)
        self.assertEqual(roots, sorted([f"{self.tmp}/srv", f"{self.tmp}/exports", f"{self.tmp}/custom"], key=len))

    def test_parsers(self):
        self.assertEqual(ransomware.samba_paths("[a]\npath = /srv/a\n[b]\n  Path=/srv/b ; c\n"), ["/srv/a", "/srv/b"])
        self.assertEqual(ransomware.nfs_exports("/srv/x 10.0.0.1(rw)\n#/no\n"), ["/srv/x"])



@_fakeproc.isolated
class Finding(Base):
    def info(self):
        return {"pid": 4242, "start": 777, "exe": "/tmp/.x/locker", "unit": "session-3.scope", "uid": os.getuid(),
                "cgroup": "/user.slice/user-1000.slice/session-3.scope"}   # quien cifra es dueño de lo que escribe

    def journald(self):
        return {"pid": 311, "start": 55, "exe": "/usr/lib/systemd/systemd-journald", "unit": "systemd-journald.service",
                "uid": 0, "uids": [0], "cgroup": "/system.slice/systemd-journald.service"}

    def daemon(self, uid=os.getuid() + 1):
        return {"pid": 4300, "start": 66, "exe": "/usr/sbin/somed", "unit": "somed.service", "uid": uid,
                "uids": [uid], "cgroup": "/system.slice/somed.service"}

    def test_a_passed_descriptor_never_freezes_someone_else(self):
        """Revisión de seguridad de la fase 5: FAN_CLOSE_WRITE lleva el pid de quien suelta la última referencia.
        Un usuario sin privilegios pasaba sus descriptores por SCM_RIGHTS al socket del journal y Arx congelaba
        journald."""
        paths = self.files(45, 5, lambda i: os.urandom(4096))
        frozen = []
        with mock.patch("arx.modules.execwatch.freeze", lambda ev: frozen.append(ev) or True), \
                mock.patch.object(response, "_is_own_process", lambda pid: False), \
                mock.patch.object(ransomware, "_holds_under", lambda pid, dirs: False):
            ransomware.take()
            ransomware.Watch([str(self.data)], enforce=lambda: True).analyze(311, self.journald(), paths)
            ransomware.Watch([str(self.data)], enforce=lambda: True).analyze(4300, self.daemon(), paths)
        self.assertEqual(frozen, [])
        got = ransomware.take()
        self.assertEqual(len(got), 2)                                   # se avisa igual: algo cifra
        self.assertIn("crítico", got[0]["target"]["attribution"])
        self.assertIn("no es su dueño", got[1]["target"]["attribution"])
        self.assertIn("⚠", got[1]["detail"])
        with mock.patch.object(response, "record", lambda e: None), \
                mock.patch.object(response, "_is_linux_root", lambda: False):
            o1 = response.handle(got[0], enforce=True, cfg={})
            o2 = response.handle(got[1], enforce=True, cfg={})
        self.assertEqual(o1["tier"], 0)                                 # journald: nunca, ni preguntando
        self.assertEqual(o2["tier"], 2)                                 # otro demonio: lo decides tú
        self.assertTrue(o2.get("pending_id"))
        calls = []
        with mock.patch.object(response, "_is_linux_root", lambda: True), \
                mock.patch.object(response, "_contain_process", lambda t, f: calls.append(t["pid"]) or ("congelado", {})):
            self.assertIn("systemd-journald", response._execute_tier2(got[0]))   # ni autorizado se toca
            self.assertEqual(response._execute_tier2(got[1]), "congelado")
        self.assertEqual(calls, [4300])

    def test_the_writer_is_believed(self):
        paths = self.files(45, 5, lambda i: os.urandom(4096))
        self.assertIsNone(ransomware.attribution(self.info(), paths))             # dueño de lo escrito
        root_session = dict(self.info(), uid=0, uids=[0])
        self.assertIsNone(ransomware.attribution(root_session, paths))            # root desde una sesión
        with mock.patch.object(ransomware, "_holds_under", lambda pid, dirs: True):
            self.assertIsNone(ransomware.attribution(self.daemon(), paths))      # con uno abierto ahora mismo
        smbd = dict(self.daemon(uid=0), uids=[0, os.getuid()])                    # efectivo: el usuario
        self.assertIsNone(ransomware.attribution(smbd, paths))
        self.assertIsNone(ransomware.attribution(self.daemon(), [str(self.data / "gone")]))   # nada que comparar

    def test_finding_shape_and_mitre(self):
        paths = self.files(45, 5, lambda i: os.urandom(4096), ext=".lockd")
        f = ransomware.finding_of(self.info(), paths, ransomware.judge(paths))
        self.assertEqual((f["kind"], f["sev"], f["set"]), ("ransomware", "crit", "bulk_writers"))
        self.assertEqual(f["item"], "session-3.scope|/tmp/.x/locker")
        self.assertTrue(f["harm"])
        self.assertEqual(f["target"]["count"], 45)
        self.assertIn(".lockd", f["detail"])
        self.assertEqual(attack.technique_ids("ransomware"), ["T1486"])

    def test_analyze_queues_and_freezes_only_with_enforce(self):
        paths = self.files(45, 5, lambda i: os.urandom(4096))
        frozen = []

        def freeze(ev):
            frozen.append(ev)
            ev["family"] = []
            return True
        with mock.patch("arx.modules.execwatch.freeze", freeze), \
                mock.patch.object(response, "_is_own_process", lambda pid: False):
            ransomware.take()
            ransomware.Watch([str(self.data)], enforce=lambda: False).analyze(4242, self.info(), paths)
            self.assertEqual(frozen, [])
            self.assertEqual(len(ransomware.take()), 1)
            ransomware.Watch([str(self.data)], enforce=lambda: True).analyze(4242, self.info(), paths)
            self.assertEqual(len(frozen), 1)
            got = ransomware.take()
            self.assertTrue(got[0]["target"]["stopped"])

    def test_known_bulk_writer_is_left_alone(self):
        paths = self.files(45, 5, lambda i: os.urandom(4096))
        ransomware.set_known({"session-3.scope|/tmp/.x/locker"})
        self.addCleanup(ransomware.set_known, ())
        ransomware.take()
        ransomware.Watch([str(self.data)], enforce=lambda: True).analyze(4242, self.info(), paths)
        self.assertEqual(ransomware.take(), [])

    def test_plain_copies_are_not_flagged(self):
        paths = self.files(45, 5, lambda i: TEXT)
        ransomware.take()
        ransomware.Watch([str(self.data)]).analyze(4242, self.info(), paths)
        self.assertEqual(ransomware.take(), [])

    def test_response_plans_a_containment(self):
        f = ransomware.finding_of(self.info(), ["/srv/a"] * 1, {"encrypted": 3, "sampled": 3, "new_ext": None})
        with mock.patch.object(response, "record", lambda e: None), \
                mock.patch.object(response, "_is_linux_root", lambda: False):
            o = response.handle(f, enforce=False, cfg={})
        self.assertEqual(o["tier"], 1)
        self.assertTrue(o.get("would_act"))


class Marks(unittest.TestCase):
    def test_a_local_data_disk_mounted_below_a_root_is_watched_too_but_not_a_network_share(self):
        mounts = ["/", "/srv/datos", "/srv/nas", "/home"]
        types = {"/": "ext4", "/srv/datos": "xfs", "/srv/nas": "nfs4", "/home": "ext4"}
        devs = {"/": 1, "/srv/datos": 2, "/srv/nas": 3, "/home": 4}
        marked = []

        class Libc:
            def fanotify_mark(self, fd, flags, mask, dirfd, path):
                marked.append(os.fsdecode(path))
                return 0
        w = ransomware.Watch(["/srv"])
        w.fd = 9
        with mock.patch.object(ransomware, "_mount_points", lambda: mounts), \
                mock.patch("arx.modules.ransomcanary.mount_types", lambda: types), \
                mock.patch.object(ransomware.os, "stat", lambda p: mock.Mock(st_dev=devs[p])):
            w.mark(Libc())
        self.assertEqual(sorted(marked), ["/", "/srv/datos"])

class BaitInTheSameQueue(Base):
    """rc8: la lectura de un cebo llega al vigía en su propia cola, en orden con lo que se escribe después (sin esperar
    al barrido del guardián: un cifrador que lee y escribe «.locked» pasa de carpeta en milisegundos)."""

    def test_the_watch_marks_each_bait_and_hears_it_opened(self):
        bait_path = self.data / "docs" / ".!Facturas_2026-00001.xlsx"
        bait_path.parent.mkdir(parents=True)
        bait_path.write_bytes(b"PK\x03\x04" + b"x" * 64)
        st = os.stat(bait_path)
        calls = []

        class Libc:
            def fanotify_mark(self, fd, flags, mask, dirfd, path):
                calls.append((flags, mask, path and os.fsdecode(path)))
                return 0
        w = ransomware.Watch([str(self.data)])
        w.fd = 7
        items = [{"path": str(bait_path), "dev": st.st_dev, "ino": st.st_ino}]
        with mock.patch("arx.modules.ransomcanary.load", lambda: items):
            self.assertEqual(w.mark_canaries(Libc()), 1)
        self.assertEqual(calls[0][0], ransomware.FAN_MARK_FLUSH)                 # las marcas de inodo viejas, fuera
        self.assertEqual(calls[1], (ransomware.FAN_MARK_ADD, ransomware.FAN_OPEN, str(bait_path)))
        self.addCleanup(ransomware._baited.clear)
        fd = os.open(bait_path, os.O_RDONLY)
        with mock.patch.object(ransomware.os, "readlink", lambda p: str(bait_path)):
            w.handle(fd, 4321, ransomware.FAN_OPEN)
        self.assertTrue(ransomware.canary_touched(4321, directory=str(bait_path.parent)))
        other = self.data / "docs" / "nota.txt"
        other.write_bytes(b"hola")
        fd = os.open(other, os.O_RDONLY)
        with mock.patch.object(ransomware.os, "readlink", lambda p: str(other)):
            w.handle(fd, 9876, ransomware.FAN_OPEN)                              # abrir otra cosa no señala
        self.assertFalse(ransomware.canary_touched(9876))

class Dedupe(unittest.TestCase):
    def test_one_process_in_a_session_is_judged_once(self):
        w = ransomware.Watch(["/srv"])
        judged = []
        w.analyze = lambda pid, info, paths: judged.append((pid, len(paths)))
        info = {"pid": 7, "unit": "session-3.scope", "cgroup": "/user.slice/session-3.scope", "exe": "/usr/bin/x"}
        for i in range(200):
            w.note(7, f"/srv/d{i % 6}/f{i}", proc=lambda pid: info)
        self.assertEqual(len(judged), 1)

    def test_a_script_with_a_process_per_file_is_caught_by_its_session(self):
        w = ransomware.Watch(["/srv"])
        judged = []
        w.analyze = lambda pid, info, paths: judged.append(pid)
        for i in range(60):
            pid = 1000 + i                                      # openssl enc, uno por fichero
            w.note(pid, f"/srv/d{i % 6}/f{i}", proc=lambda p: {"pid": p, "unit": "session-9.scope",
                                                               "cgroup": "/user.slice/session-9.scope"})
        self.assertEqual(len(judged), 1)

    def test_a_service_is_never_pooled(self):
        w = ransomware.Watch(["/srv"])
        judged = []
        w.analyze = lambda pid, info, paths: judged.append(pid)
        for i in range(60):                                     # smbd: un proceso por cliente, cada uno a lo suyo
            w.note(2000 + i, f"/srv/d{i % 6}/f{i}", proc=lambda p: {"pid": p, "unit": "smbd.service",
                                                                    "cgroup": "/system.slice/smbd.service"})
        self.assertEqual(judged, [])


class ProcCache(unittest.TestCase):
    def test_proc_is_read_once_per_pid_not_per_write(self):
        """Hallazgo 10 de la revisión: cada escritura leía /proc del pid (exe, stat, cgroup): en un servidor de
        ficheros, miles por segundo."""
        clock = [100.0]
        w = ransomware.Watch(["/srv"])
        w.tracker = ransomware.Tracker(now=lambda: clock[0])
        w.analyze = lambda pid, info, paths: None
        reads = []

        def proc(p):
            reads.append(p)
            return {"pid": p, "unit": "smbd.service", "cgroup": "/system.slice/smbd.service"}
        for i in range(30):
            w.note(3000, f"/srv/d{i % 2}/f{i}", proc=proc)       # sin cruzar el umbral (pocos directorios)
        self.assertEqual(reads, [3000])
        clock[0] += ransomware.PROC_TTL_S + 0.1                   # el pid pudo cambiar de dueño: se relee
        w.note(3000, "/srv/d0/late", proc=proc)
        self.assertEqual(reads, [3000, 3000])

    def test_judging_always_reads_fresh(self):
        w = ransomware.Watch(["/srv"])
        seen = []
        w.analyze = lambda pid, info, paths: seen.append(info["exe"])
        exe = ["/usr/bin/old"]
        for i in range(ransomware.MIN_FILES + 5):
            if i == 10:
                exe[0] = "/tmp/new"                                # el mismo pid ejecuta otra cosa
            w.note(4000, f"/srv/d{i % 6}/f{i}", proc=lambda p: {"pid": p, "exe": exe[0], "unit": "x.service",
                                                                "cgroup": "/system.slice/x.service"})
        self.assertEqual(seen, ["/tmp/new"])

    def test_cache_is_bounded(self):
        w = ransomware.Watch(["/srv"])
        w.analyze = lambda pid, info, paths: None
        for pid in range(ransomware.PROC_CACHE_MAX + 50):
            w.note(pid + 10, "/srv/a/f", proc=lambda p: {"pid": p, "unit": "x.service", "cgroup": "/x.service"})
        self.assertLessEqual(len(w._who), ransomware.PROC_CACHE_MAX)


class Parse(unittest.TestCase):
    def test_events(self):
        ev = ransomware._EVENT.pack(ransomware._EVENT.size, 3, 0, ransomware._EVENT.size,
                                    ransomware.FAN_CLOSE_WRITE, 9, 4242)
        self.assertEqual(ransomware.parse(ev * 2), [(8, 9, 4242), (8, 9, 4242)])
        self.assertEqual(ransomware.parse(b"\x00" * 5), [])
        bad = ransomware._EVENT.pack(ransomware._EVENT.size, 2, 0, ransomware._EVENT.size, 8, 9, 1)
        self.assertEqual(ransomware.parse(bad), [])
        self.assertTrue(ransomware.under("/srv/a/b", ["/srv"]))
        self.assertFalse(ransomware.under("/srvx/a", ["/srv"]))


# Pids que ningún kernel da (por encima de PID_MAX_LIMIT, 2^22): los de las escrituras con la parada temprana activa. Con
# 4242, 5151 o 6161 la prueba dependía de que en el host no hubiera un proceso (o un hilo) con ese número
NO_PID_A, NO_PID_B, NO_PID_C = 999_904_242, 999_905_151, 999_906_161


@_fakeproc.isolated
class DestroyedFormat(Base):
    """rc8: el fichero destruido desde el primero (la firma de su formato ya no está). Cubre el cifrado intermitente,
    solo de la cabecera o por porcentaje, que la entropía no ve."""

    def write(self, name, data):
        p = self.data / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return str(p)

    def test_each_format_knows_its_signature(self):
        ok = {"a.pdf": b"\n%PDF-1.7\n" + b"x" * 64, "b.docx": b"PK\x03\x04" + b"x" * 64,
              "c.docx": b"\xd0\xcf\x11\xe0" + b"x" * 64,   # guardado con contraseña: contenedor OLE
              "d.jpg": b"\xff\xd8\xff\xe0" + b"x" * 64, "e.png": b"\x89PNG\r\n" + b"x" * 64,
              "f.mp4": b"\x00\x00\x00\x18ftypmp42" + b"x" * 64, "g.xls": b"\xd0\xcf\x11\xe0" + b"x" * 64}
        for name, data in ok.items():
            self.assertIs(ransomware.destroyed(self.write(name, data)), False, name)
        for name in ("h.pdf", "i.docx", "j.jpg", "k.png", "l.mp4", "m.xlsx"):
            self.assertIs(ransomware.destroyed(self.write(name, cipher(256))), True, name)
        self.assertIsNone(ransomware.destroyed(self.write("n.txt", os.urandom(256))))     # sin firma que prometer
        self.assertIsNone(ransomware.destroyed(self.write("o.pdf", b"")))                 # vacío: no prueba nada
        # solo la cabecera cifrada (BlackCat «head only», Kyber por tamaño): el resto intacto no lo salva
        self.assertIs(ransomware.destroyed(self.write("p.pdf", cipher(64) + b"%PDF" * 0 + b"A" * 4096)), True)
        dot = bytearray(b"PK\x03\x04\x14\x00\x06\x00word/document.xml texto del contrato " * 40)
        for i in range(0, len(dot), 32):                   # a saltos de 16 bytes (BlackCat «dot pattern», LockFile)
            dot[i:i + 16] = os.urandom(16)
        self.assertIs(ransomware.destroyed(self.write("q.docx", bytes(dot))), True)
        # sin firma pero sin aspecto de cifrado: no se sabe (nunca congela por sí solo)
        not_proof = {"r.pdf": b"<!DOCTYPE html><html><head><title>404 Not Found</title></head>" + b"<p>x</p>" * 80,
                     "s.pdf": b'{"error": "not found", "status": 404}' + b" " * 300,
                     "t.jpg": b"RIFF\x24\x00\x00\x00WEBPVP8 " + os.urandom(400),     # un WebP con nombre de .jpg
                     "u.png": b"\x00" * 512,
                     "v.docx": base64.b64encode(os.urandom(600))}
        for name, data in not_proof.items():
            self.assertIsNone(ransomware.destroyed(self.write(name, data)), name)
        # cifrado y renombrado antes de que nadie mire: la extensión de dentro es la que promete el formato
        for name in ("w.jpg.lockd", "x.pdf.id-1A2B.[rescate@correo].locked", "y.docx.encrypted"):
            self.assertIs(ransomware.destroyed(self.write(name, cipher(512))), True, name)
        self.assertIs(ransomware.destroyed(self.write("z.jpg.lockd", b"\xff\xd8\xff\xe0" + b"x" * 64)), False)
        self.assertIsNone(ransomware.destroyed(self.write("v1.2.3.tar", os.urandom(512))))   # versiones, no formatos
        for name in ("copia.tar.gz.gpg", "fotos.zip.age", "volcado.sql.gz.aes"):      # cifrado a propósito: no
            self.assertIsNone(ransomware.destroyed(self.write(name, os.urandom(512))), name)

    def test_two_destroyed_files_freeze_at_once_and_a_good_save_never_does(self):
        frozen, flagged = [], []
        w = ransomware.Watch([str(self.data)], enforce=lambda: True)
        w.tracker = ransomware.Tracker(now=Clock())
        info = {"pid": NO_PID_A, "start": 777, "exe": "/tmp/.x/locker", "unit": "session-3.scope", "uid": os.getuid(),
                "cgroup": "/user.slice/user-1000.slice/session-3.scope"}
        with mock.patch.object(w, "analyze", lambda pid, inf, paths, judged=None: flagged.append((pid, judged))):
            for i in range(5):   # guardados buenos: nunca
                w.note(NO_PID_A, self.write(f"ok/doc{i}.docx", b"PK\x03\x04" + os.urandom(512)), proc=lambda pid: info)
            self.assertEqual(flagged, [])
            w.note(NO_PID_A, self.write("x/a.pdf", cipher(512)), proc=lambda pid: info)
            self.assertEqual(flagged, [])                                   # uno solo, sin cebo: aún no
            w.note(NO_PID_A, self.write("x/b.jpg", cipher(512)), proc=lambda pid: info)
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0][1]["destroyed"], 2)
        self.assertEqual(frozen, [])

    def test_after_a_bait_an_encrypted_write_counts_only_next_to_that_bait(self):
        # restic o Duplicati leen los cebos con todo lo demás y escriben su repositorio cifrado en otra parte: nunca
        flagged = []
        w = ransomware.Watch([str(self.data)], enforce=lambda: True)
        ransomware.bait(NO_PID_C, path=str(self.data / "docs" / ".!Facturas_2026-00001.xlsx"))
        self.addCleanup(ransomware._baited.clear)
        with mock.patch.object(w, "analyze", lambda pid, inf, paths, judged=None: flagged.append(judged)):
            for i in range(3):
                w.note(NO_PID_C, self.write(f"backup/data/{i:02x}/{os.urandom(16).hex()}", os.urandom(4096)),
                       proc=lambda pid: {"pid": pid})
            self.assertEqual(flagged, [])
            w.note(NO_PID_C, self.write("docs/factura-7.pdf.locked", cipher(4096)), proc=lambda pid: {"pid": pid})
        self.assertEqual(len(flagged), 1)
        self.assertTrue(flagged[0]["canary"])
        self.assertTrue(ransomware.canary_touched(NO_PID_C))
        self.assertFalse(ransomware.canary_touched(NO_PID_C, directory=str(self.data / "backup")))

    def test_one_destroyed_file_after_a_bait_is_enough(self):
        flagged = []
        w = ransomware.Watch([str(self.data)], enforce=lambda: True)
        ransomware.bait(NO_PID_B)
        self.addCleanup(ransomware._baited.clear)
        with mock.patch.object(w, "analyze", lambda pid, inf, paths, judged=None: flagged.append(judged)):
            w.note(NO_PID_B, self.write("y/a.xlsx", cipher(512)), proc=lambda pid: {"pid": pid})
        self.assertEqual(len(flagged), 1)
        self.assertTrue(flagged[0]["canary"])

    def proc_view(self, exe, uid):
        real_open = open

        def fake_open(path, *a, **k):
            if str(path).startswith("/proc/") and str(path).endswith("/status"):
                pid = str(path).split("/")[2]
                return io.StringIO(f"Name:\tx\nTgid:\t{pid}\nPid:\t{pid}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
            return real_open(path, *a, **k)
        return (mock.patch.object(ransomware.os, "readlink", lambda p: exe),
                mock.patch("builtins.open", fake_open),
                mock.patch.object(response, "_is_own_process", lambda pid: False))

    def test_it_is_stopped_the_instant_it_is_decided_and_let_go_if_it_is_not_frozen(self):
        sigs = []
        info = {"pid": 4242, "start": 777, "exe": "/tmp/.x/locker", "uid": os.getuid()}
        for frozen in (True, False):
            sigs.clear()
            w = ransomware.Watch([str(self.data)], enforce=lambda: True)
            w.tracker = ransomware.Tracker(now=Clock())

            def analyze(pid, inf, paths, judged=None, frozen=frozen):
                self.assertEqual(sigs, [(4242, ransomware.signal.SIGSTOP)])   # ya parado al juzgar
                inf["stopped"] = frozen
            patches = self.proc_view("/tmp/.x/locker", os.getuid())
            for p in patches:
                p.start()
            try:
                with mock.patch.object(ransomware, "_signal", lambda pid, sig: sigs.append((pid, sig)) or True), \
                        mock.patch.object(w, "analyze", analyze):
                    w.note(4242, self.write(f"e{frozen}/a.pdf", cipher(512)), proc=lambda pid: dict(info))
                    w.note(4242, self.write(f"e{frozen}/b.jpg", cipher(512)), proc=lambda pid: dict(info))
            finally:
                for p in patches:
                    p.stop()
            want = [(4242, ransomware.signal.SIGSTOP)] + ([] if frozen else [(4242, ransomware.signal.SIGCONT)])
            self.assertEqual(sigs, want)

    def test_never_stopped_early_a_protected_daemon_or_what_it_does_not_own(self):
        w = ransomware.Watch([str(self.data)], enforce=lambda: True)
        paths = [self.write("f/a.pdf", os.urandom(512))]
        for exe, uid in (("/usr/lib/systemd/systemd-journald", os.getuid()), ("/tmp/.x/locker", os.getuid() + 1)):
            patches = self.proc_view(exe, uid)
            for p in patches:
                p.start()
            try:
                with mock.patch.object(ransomware, "_signal", lambda pid, sig: self.fail("no se para")):
                    self.assertFalse(w._early_stop(4242, paths))
            finally:
                for p in patches:
                    p.stop()
        self.assertFalse(ransomware.Watch([str(self.data)], enforce=lambda: False)._early_stop(4242, paths))

    def test_a_thread_id_is_never_stopped_early(self):
        """/proc/<tid> existe aunque no se liste, y kill() a un TID para el proceso ENTERO: un hilo del propio Arx lo
        dejaba parado sin nadie que lo reanudara (así se colgó la suite en la CI). Solo se para un proceso."""
        w = ransomware.Watch([str(self.data)], enforce=lambda: True)
        paths = [self.write("t/a.pdf", os.urandom(512))]
        uid = os.getuid()
        real_open = open

        def fake_open(path, *a, **k):
            if str(path) == "/proc/4343/status":   # el hilo 4343 del proceso 4242
                return io.StringIO(f"Name:\tlocker\nTgid:\t4242\nPid:\t4343\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
            return real_open(path, *a, **k)
        with mock.patch.object(ransomware.os, "readlink", lambda p: "/tmp/.x/locker"), \
                mock.patch("builtins.open", fake_open), mock.patch.object(response, "_is_own_process", lambda pid: False):
            self.assertFalse(w._early_stop(4343, paths))   # el _signal de Base falla si sale una señal

    @unittest.skipUnless(sys.platform.startswith("linux"), "hilos con su /proc/<tid>: Linux")
    def test_a_thread_of_this_very_process_is_never_stopped_early(self):
        """Lo mismo con un hilo de verdad de esta prueba: antes, su SIGSTOP paraba la prueba entera."""
        import threading
        w = ransomware.Watch([str(self.data)], enforce=lambda: True)
        paths = [self.write("t/b.pdf", os.urandom(512))]
        done = threading.Event()
        t = threading.Thread(target=done.wait, daemon=True)
        t.start()
        self.addCleanup(t.join, 5)
        self.addCleanup(done.set)
        self.assertNotEqual(t.native_id, os.getpid())
        self.assertFalse(w._early_stop(t.native_id, paths))

    def test_the_finding_says_why(self):
        info = {"pid": 4242, "exe": "/tmp/.x/locker", "unit": "session-3.scope"}
        f = ransomware.finding_of(info, ["/srv/a.pdf", "/srv/b.jpg"],
                                  {"encrypted": 0, "sampled": 0, "destroyed": 2, "canary": True})
        self.assertIn("destruyó 2", f["detail"])
        self.assertIn("cebo", f["detail"])

    def test_a_marked_mount_is_not_kept_open(self):
        """De un disco montado se guarda el nombre; se abre para resolver un directorio y se suelta, también si no resuelve."""
        disk, gone = str(self.data), str(self.data / "desmontado")
        os.makedirs(disk, exist_ok=True)
        w = ransomware.Watch([disk], enforce=lambda: True)
        w.del_fd, seen = 90, []
        libc = mock.Mock()
        libc.fanotify_mark.return_value = 0

        def by_handle(mfd, handle, flags):
            seen.append((os.path.samestat(os.fstat(mfd), os.stat(disk)), mfd))
            return os.open(disk, os.O_RDONLY) if handle == b"si" * 4 else -1
        libc.open_by_handle_at = by_handle
        w.places._lib = libc
        w.places.watch([gone, disk])
        with mock.patch.object(ransomware, "watch_mounts", lambda roots: [gone, disk]), \
                mock.patch.object(ransomware.os, "readlink", lambda p: "/srv/d"), \
                mock.patch.dict(ransomware._state):
            before = sorted(os.listdir("/dev/fd"))
            w.mark_deletes(libc)
            self.assertEqual([w.dir_path(b"fsid.uno" + h) for h in (b"si" * 4, b"no" * 4)], ["/srv/d", None])
            self.assertEqual(sorted(os.listdir("/dev/fd")), before)
        self.assertEqual([same for same, _fd in seen], [True, True])


if __name__ == "__main__":
    unittest.main()
