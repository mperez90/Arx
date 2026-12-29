"""0.1.3 (A06): lo que arranca el servidor. El lector de cada formato, de quién es cada fichero, y qué se dice de un
cambio según su historia."""
import bz2
import gzip
import hashlib
import json
import lzma
import os
import shutil
import struct
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from arx import config, notify  # noqa: E402
from arx.modules import bootcheck, bootimg, bootscan, coldfs, guard, logchain, response, sessexec, verifydisk  # noqa: E402

REC, LAST = response.record, logchain.last_record
ELF = b"\x7fELF\x02\x01\x01" + b"\0" * 57


def cpio(files, ino=1):
    """Un archivo newc: [(nombre, modo, datos)], y [(nombre, modo, datos, (ino, enlaces))] para los enlaces duros."""
    out = b""
    for n, f in enumerate([*files, ("TRAILER!!!", 0, b"")]):
        name, mode, data = f[:3]
        i, nlink = f[3] if len(f) > 3 else (ino + n, 1)
        raw = os.fsencode(name) + b"\0"
        head = b"070701" + b"".join(b"%08X" % v for v in (i, mode, 0, 0, nlink, 0, len(data), 0, 0, 0, 0, len(raw), 0))
        out += head + raw + b"\0" * (-(len(head) + len(raw)) % 4) + data + b"\0" * (-len(data) % 4)
    return out + b"\0" * (-len(out) % 512)


def lz4_literal(data):
    """Un bloque lz4 solo de literales, en el formato que usa el núcleo."""
    n = len(data)
    token = bytes([min(n, 15) << 4])
    if n >= 15:
        rest = n - 15
        token += b"\xff" * (rest // 255) + bytes([rest % 255])
    block = token + data
    return b"\x02\x21\x4c\x18" + len(block).to_bytes(4, "little") + block


def zstd_raw(data):
    """Una trama zstd con bloques sin comprimir."""
    out = b"\x28\xb5\x2f\xfd\x00\x58"
    parts = [data[i:i + 65536] for i in range(0, len(data), 65536)] or [b""]
    for n, p in enumerate(parts):
        out += ((len(p) << 3) | (n == len(parts) - 1)).to_bytes(3, "little") + p
    return out


def read(blob, tools=None):
    pos = [0]

    def more(n):
        piece = blob[pos[0]:pos[0] + n]
        pos[0] += len(piece)
        return piece
    return list(bootimg.members(bootimg.Src(more), tools or {}))


def pe(sections):
    """Un PE con esas secciones; una con tilde al final lleva el nombre de la otra, repetido."""
    head = b"MZ".ljust(0x3C, b"\0") + struct.pack("<I", 0x40) + b"PE\0\0" + struct.pack("<HHIIIHH", 0xAA64, len(sections), 0, 0, 0, 0, 0)
    at, table, body = len(head) + 40 * len(sections), b"", b""
    for name, data in sections.items():
        table += name.rstrip("'").encode().ljust(8, b"\0") + struct.pack("<IIII", len(data), 0, len(data), at + len(body)) + bytes(16)
        body += data
    return head + table + body


class Lector(unittest.TestCase):
    FILES = [("bin/x", 0o100755, ELF + b"cuerpo" * 900), ("etc/a", 0o100644, b"hola\n"), ("bin/y", 0o120777, b"x")]

    def test_cada_compresor(self):
        body = cpio(self.FILES)
        for name, pack in (("nada", lambda b: b), ("gzip", gzip.compress), ("xz", lambda b: lzma.compress(b, check=1)),
                           ("lzma", lambda b: lzma.compress(b, lzma.FORMAT_ALONE)), ("bz2", bz2.compress),
                           ("lz4", lz4_literal), ("zstd", zstd_raw)):
            with self.subTest(name):
                early = cpio([("kernel/x86/microcode/GenuineIntel.bin", 0o100644, b"\1" * 700)])
                got = {m.path: m for m in read(early + pack(body))}
                self.assertTrue(got["kernel/x86/microcode/GenuineIntel.bin"].early)
                self.assertEqual(got["bin/x"].sha256, hashlib.sha256(self.FILES[0][2]).hexdigest())
                self.assertFalse(got["bin/x"].early)
                self.assertEqual(got["bin/y"].link, "x")

    def test_enlaces_duros(self):
        got = read(cpio([("a", 0o100755, b"", (7, 2)), ("b", 0o100755, b"#!/bin/sh\n", (7, 2))]))
        self.assertEqual({m.sha256 for m in got}, {hashlib.sha256(b"#!/bin/sh\n").hexdigest()})

    def test_grub_se_rehace_con_una_herramienta_que_sincroniza_su_salida(self):
        image = b"MZ".ljust(0x3C, b"\0") + (0x40).to_bytes(4, "little") + b"PE\0\0" + (0xAA64).to_bytes(2, "little")
        with tempfile.TemporaryDirectory() as top:
            os.makedirs(f"{top}/usr/lib/grub/arm64-efi")
            for name, data in (("core.efi", image), ("other.efi", image + b"x")):
                with open(f"{top}/{name}", "wb") as f:
                    f.write(data)
            tool = f"{top}/mkimage"
            with open(tool, "w", encoding="utf-8") as f:
                f.write(f"#!{sys.executable}\nimport os, sys\nconf = sys.argv[sys.argv.index('-c') + 1]\n"
                        "whole = os.fstat(os.open(conf, 0)).st_size == 4\n"
                        f"os.write(1, open({top + '/core.efi'!r}, 'rb').read() if whole else b'')\n"
                        "os.fsync(1)\n")
            os.chmod(tool, 0o755)
            with mock.patch.object(bootscan.bootimg, "pe_sections", lambda d: {".text": d}), \
                    mock.patch.object(bootscan.bootimg, "grub_modules",
                                      lambda d: [("prefix", b"/boot/grub\0"), ("config", b"set\n\0")]):
                got = [bootscan._remade(bootscan.Tree(top), types.SimpleNamespace(path=f"/{n}"),
                                        {"grub-mkimage": tool}) for n in ("core.efi", "other.efi")]
        self.assertEqual(got, [True, False])

    def test_lo_que_ya_esta_en_memoria_se_lee_a_trozos(self):
        """Miles de ficheros pequeños dentro de una imagen unificada: el tiempo va con el tamaño."""
        src = bootimg.over(bytes(24 << 20))
        self.assertEqual(sum(len(src.exact(512)) for _ in range(40000)), 40000 * 512)
        self.assertLessEqual(len(src._buf), bootimg.CHUNK)

    def test_lo_que_no_se_puede_leer(self):
        body = cpio(self.FILES)
        for blob in (b"", b"otra cosa", body[:300], gzip.compress(body)[:60], body + b"cola suelta"):
            with self.subTest(blob[:12]), self.assertRaises(bootimg.Unreadable):
                read(blob)

    def test_a_trozos_aunque_se_comprima_mucho(self):
        body = cpio([("etc/ceros", 0o100644, bytes(40 << 20))])
        for name, blob in (("gzip", gzip.compress(body)), ("xz", lzma.compress(body, check=1)), ("bz2", bz2.compress(body))):
            with self.subTest(name):
                src = bootimg.Src(lambda _n, parts=iter([blob, b""]): next(parts))
                sizes = [len(p) for p in bootimg._inner(src, blob[:6], {})]
                self.assertEqual(sum(sizes), len(body))
                self.assertLessEqual(max(sizes), bootimg.CHUNK)
                self.assertEqual(read(blob)[0].sha256, hashlib.sha256(bytes(40 << 20)).hexdigest())

    def test_una_cabecera_que_no_es_la_suya(self):
        body = bytearray(cpio(self.FILES))
        self.assertEqual(len(read(bytes(body))), 3)
        for field in (b"-0000001", b" 0000001", b"0x000001", b"0000_001"):
            body[14:22] = field
            with self.subTest(field), self.assertRaises(bootimg.Unreadable):
                read(bytes(body))


class Caso(unittest.TestCase):
    """Un sistema con dpkg en una carpeta: un initrd hecho de sus ficheros, y Arx en otra."""
    LIB = ELF + b"biblioteca" * 50
    TOOL = ELF + b"herramienta" * 50
    SCRIPT = b"#!/bin/sh\necho arrancando\n"

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = self.tmp + "/raiz"
        self.pkgs = {"libc6:arm64": {"usr/lib/libc.so.6": self.LIB}, "busybox": {"usr/bin/busybox": self.TOOL},
                     "initramfs-tools-core": {"usr/share/initramfs-tools/init": self.SCRIPT},
                     "linux-image-6.1": {"boot/vmlinuz-6.1": b"MZ nucleo" * 200}}
        for pkg, files in self.pkgs.items():
            for path, data in files.items():
                self.put(path, data)
            self.put(f"var/lib/dpkg/info/{pkg}.md5sums",
                     "".join(f"{hashlib.md5(d).hexdigest()}  {p}\n" for p, d in files.items()).encode())
            self.put(f"var/lib/dpkg/info/{pkg}.list", b"/.\n")
        self.put("var/lib/dpkg/status", b"")
        self.now = time.time()
        for folder in (self.root,):
            for base, _d, names in os.walk(folder):
                for n in names:
                    os.utime(f"{base}/{n}", (self.now - 9000,) * 2)
        env = mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.tmp + "/estado"})
        env.start()
        self.addCleanup(env.stop)
        os.makedirs(self.tmp + "/estado")
        bootcheck._mem.update(path=None, st=None, file=None, log=None)
        bootcheck._look.update(at=None, wall=None, retry=0.0, mounts=None, accepted=False, owed=False, tries={}, disks={},
                               walls={})
        sessexec.clear()
        self.addCleanup(sessexec.clear)
        self.windows, self.accepted, self.log = [], set(), []
        tree = bootscan.Tree(self.root)
        for obj, name, new in (
                (bootscan, "Tree", lambda *a: tree), (bootcheck, "_distrusted", lambda img: []),
                (bootcheck, "_scan", lambda skip: json.loads(json.dumps(bootscan.scan(tree, {"skip": skip})))),
                (bootcheck, "_pkg_window", lambda a, b: any(x <= b and a <= y for x, y in self.windows)),
                (bootcheck, "_watching", lambda at: True), (bootcheck, "_accepted_items", lambda: self.accepted),
                (response, "record", lambda e, sealed_only=False: self.log.append(e) or dict(e, seq=len(self.log))),
                (logchain, "last_record", lambda *a, **k: self.log[-1] if self.log else None)):
            p = mock.patch.object(obj, name, new)
            p.start()
            self.addCleanup(p.stop)

    def put(self, path, data):
        full = f"{self.root}/{path}"
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as fh:
            fh.write(data)

    def initrd(self, *extra, without=(), ver="6.1"):
        files = [("usr/lib/libc.so.6", 0o100755, self.LIB), ("usr/bin/busybox", 0o100755, self.TOOL),
                 ("init", 0o100755, self.SCRIPT), ("conf/initramfs.conf", 0o100644, b"MODULES=most\nBUSYBOX=auto\n"),
                 ("scripts/init-top/ORDER", 0o100644, b'/scripts/init-top/udev "$@"\n[ -e /conf/param.conf ] && '
                                                      b". /conf/param.conf\n")]
        files = [f for f in files if f[0] not in without] + list(extra)
        self.put(f"boot/initrd.img-{ver}", gzip.compress(cpio(files)))

    def person(self):
        now = time.time()
        sessexec._boot_runs[(1, 1)] = {"exe": "/usr/sbin/update-initramfs", "pid": 1, "start": 1, "t": now - 5,
                                       "loginuid": 1000, "exit": now + 5}

    def test_el_primer_sello_y_nada_mas(self):
        self.initrd()
        self.assertEqual(bootcheck.update(), {})
        self.assertEqual([r["kind"] for r in self.log], ["boot_sealed"])
        self.assertEqual(sorted(self.log[0]["images"]), ["/boot/initrd.img-6.1", "/boot/vmlinuz-6.1"])
        items = bootscan.scan(bootscan.Tree(), {})["images"]
        self.assertEqual([i["items"] for i in items.values()], [[], []])
        self.assertFalse(bootcheck.due())
        self.assertEqual(bootcheck.findings(), [])

    def test_lo_del_administrador_se_aprende(self):
        self.initrd(("usr/sbin/dropbear", 0o100755, ELF + b"mio"), ("root-Xy12/.ssh/authorized_keys", 0o100600, b"k\n"))
        self.assertEqual(bootcheck.update(), {})
        self.assertIn("2 ficheros", self.log[0]["detail"])
        self.initrd(("usr/sbin/dropbear", 0o100755, ELF + b"mio"), ("root-Zz99/.ssh/authorized_keys", 0o100600, b"k\n"),
                    ("conf/arch.conf", 0o100644, b"DPKG_ARCH=arm64\n"))
        self.assertEqual(bootcheck.update(), {})

    def test_una_actualizacion_normal_no_avisa(self):
        self.initrd()
        bootcheck.update()
        new = ELF + b"otra version" * 40
        self.put("usr/lib/libc.so.6", new)
        self.put("var/lib/dpkg/info/libc6:arm64.md5sums", f"{hashlib.md5(new).hexdigest()}  usr/lib/libc.so.6\n".encode())
        self.windows = [(time.time() - 60, time.time() + 5)]
        self.initrd(("usr/lib/libc.so.6", 0o100755, new), without=("usr/lib/libc.so.6",))
        self.assertEqual(bootcheck.update(), {})
        self.assertEqual(len(self.log), 2)

    def test_un_gancho_nuevo_se_acepta_una_vez(self):
        self.initrd()
        bootcheck.update()
        self.put("usr/local/bin/mio", b"#!/bin/sh\necho mio\n")
        self.person()
        self.initrd(("usr/local/bin/mio", 0o100755, b"#!/bin/sh\necho mio\n"))
        (f,) = bootcheck.update().values()
        self.assertEqual((f["sev"], f["kind"], f["set"]), ("med", "boot_content_new", "boot_content"))
        self.assertIn("usr/local/bin/mio", f["detail"])
        self.assertEqual([x["item"] for x in bootcheck.findings()], [f["item"]])
        self.accepted = {f["item"]}
        self.assertEqual(bootcheck.findings(known=self.accepted), [])
        self.assertTrue(bootcheck._look["accepted"])
        self.assertEqual(bootcheck.update(), {})
        self.accepted = set()
        self.initrd(("usr/local/bin/mio", 0o100755, b"#!/bin/sh\necho mio\n"), ("conf/arch.conf", 0o100644, b"A=b\n"))
        self.assertEqual(bootcheck.update(), {})

    def test_el_mismo_gancho_en_cada_nucleo_es_un_solo_aviso(self):
        mio = ("usr/local/bin/mio", 0o100755, b"#!/bin/sh\necho mio\n")
        for ver in ("6.1", "6.2", "6.3"):
            self.put(f"boot/vmlinuz-{ver}", b"MZ nucleo" * 200)
            self.initrd(ver=ver)
        bootcheck.update()
        self.person()
        for ver in ("6.1", "6.2", "6.3"):
            self.initrd(mio, ver=ver)
        with mock.patch("arx.runcmd.tool", lambda n: "/usr/sbin/" + n if n == "update-initramfs" else None):
            self.assertEqual(len(bootcheck.update()), 3)
        (f,) = bootcheck.findings()
        self.assertEqual(len(f["target"]["also"]), 2)
        for ver in ("6.1", "6.2", "6.3"):
            self.assertIn(f"update-initramfs -u -k {ver}", f["detail"])
        self.accepted = {f["item"]}
        self.assertEqual(bootcheck.findings(known=self.accepted), [])
        self.assertEqual(bootcheck.update(), {})

    def test_lo_ya_conocido_se_cierra_en_todas(self):
        mio = ("usr/local/bin/mio", 0o100755, b"#!/bin/sh\necho mio\n")
        self.put("boot/vmlinuz-6.2", b"MZ nucleo" * 200)
        self.initrd()
        self.initrd(ver="6.2")
        bootcheck.update()
        self.person()
        self.initrd(mio)
        self.initrd(mio, ("usr/local/bin/tuyo", 0o100755, b"#!/bin/sh\n:\n"), ver="6.2")
        got = bootcheck.update()
        self.assertEqual(len(bootcheck.findings()), 2)
        self.accepted = {got["/boot/initrd.img-6.2"]["item"]}
        self.assertEqual(bootcheck.update(), {})

    def test_lo_nuevo_por_aceptar_despierta_el_barrido_una_vez(self):
        woken = []
        self.initrd()
        bootcheck.update_safely(woken.append)
        self.assertEqual(woken, [])
        self.person()
        self.initrd(("usr/local/bin/mio", 0o100755, b"#!/bin/sh\necho mio\n"))
        for _ in range(2):
            bootcheck.update_safely(woken.append)
        self.assertEqual(woken, ["boot"])
        self.assertNotIn("boot", guard.LIGHT_WAKES | guard.DEGRADABLE_WAKES)
        self.assertTrue({f["sev"] for f in bootcheck.findings()} <= set(notify.SEV_RANK))

    def test_sin_historia_es_grave_y_dice_como_rehacerlo(self):
        self.initrd()
        bootcheck.update()
        bootcheck._look["wall"] = time.time() - 60
        self.initrd(("scripts/init-top/otro", 0o100755, b"#!/bin/sh\n:\n"))
        with mock.patch("arx.runcmd.tool", lambda n: "/usr/sbin/" + n if n == "update-initramfs" else None):
            (f,) = bootcheck.update().values()
        self.assertEqual((f["sev"], f["kind"]), ("crit", "boot_content_foreign"))
        self.assertTrue(guard.learning_keeps(f))
        self.assertFalse(guard.learning_keeps({**f, "sev": "med"}))
        self.assertIn("scripts/init-top/otro", f["detail"])
        self.assertIn("update-initramfs -u -k 6.1", f["detail"])
        self.initrd()                          # rehecho limpio: deja de decirse
        self.assertEqual(bootcheck.update(), {})

    def test_ilegible_se_compara_entero(self):
        self.put("boot/initrd.img-6.1", b"formato propio" * 50)
        self.assertEqual(bootcheck.update(), {})
        self.assertIn("se comparan enteras", self.log[0]["detail"])
        self.person()
        self.put("boot/initrd.img-6.1", b"formato propio 2" * 50)
        self.assertEqual(bootcheck.update(), {})
        sessexec.clear()
        self.put("boot/initrd.img-6.1", b"formato propio 3" * 50)
        self.assertEqual([f["kind"] for f in bootcheck.update().values()], ["boot_unreadable"])

    def test_cuando_toca(self):
        self.initrd()
        with mock.patch("arx.modules.pkgtx.open_now", lambda now=None: False), \
                mock.patch("arx.modules.bootlock._in_container", lambda: False), \
                mock.patch.object(bootcheck, "CHECK_EVERY_S", 0):
            self.assertFalse(bootcheck.due(), "recién escrito: se deja terminar")
            with mock.patch.object(bootcheck, "SETTLE_S", 0):
                self.assertTrue(bootcheck.due())
                bootcheck.update_safely()
                self.assertFalse(bootcheck.due())
                os.utime(self.root + "/boot/initrd.img-6.1", (self.now - 50,) * 2)
                self.assertTrue(bootcheck.due())
                self.assertEqual(bootcheck.update(), {})
                self.assertEqual(len(bootcheck._load()["images"]), 2)
                with mock.patch("arx.modules.pkgtx.open_now", lambda now=None: True):
                    self.put("boot/initrd.img-6.1", b"x")
                    self.assertFalse(bootcheck.due(), "una transacción de paquetes a medias")

    def test_el_estado_vale_si_es_el_del_registro(self):
        self.initrd(("usr/sbin/mio", 0o100755, ELF + b"mio"))
        bootcheck.update()
        bootcheck._mem.update(path=None, st=None)
        self.assertNotIn("tampered", bootcheck._load())
        path = config.state_dir() / "bootcheck.json"
        st = json.loads(path.read_text())
        st["known"] = {}
        path.write_text(json.dumps(st))
        bootcheck._mem.update(path=None, st=None)
        self.assertIn("tampered", bootcheck._load())
        self.assertEqual(bootcheck.update(), {})      # las imágenes son las selladas: se vuelven a aprender
        self.assertEqual([f["kind"] for f in bootcheck.findings()], ["boot_seal_tampered"])
        self.assertEqual(len(self.log), 2)

    # -- el sello, entre dos arranques de Arx

    def real_log(self):
        for obj, name, new in ((response, "record", REC), (logchain, "last_record", LAST),
                               (logchain, "_held", lambda: False), (logchain, "_may_move_keys", lambda: True)):
            p = mock.patch.object(obj, name, new)
            p.start()
            self.addCleanup(p.stop)

    def restart(self):
        """Lo que se dice del sello al volver a arrancar, sin que haya cambiado nada."""
        bootcheck._mem.update(path=None, st=None, file=None, log=None)
        bootcheck._look.update(at=None, wall=None, retry=0.0, mounts=None, accepted=False, owed=False, tries={}, disks={},
                               walls={})
        bootcheck._load()
        return [f["kind"] for f in bootcheck.findings()]

    def edited(self):
        """Lo que se dice al arrancar con el fichero cambiado a mano, y con el fichero borrado."""
        path = config.state_dir() / "bootcheck.json"
        good, st = path.read_bytes(), json.loads(path.read_text())
        st["known"]["x"] = 1
        path.write_text(json.dumps(st))
        out = self.restart()
        st["root"] = bootcheck.root_of(st)
        path.write_text(json.dumps(st))
        out += self.restart()
        path.unlink()
        out += self.restart()
        path.write_bytes(good)
        self.assertEqual(self.restart(), [])
        return out

    ALL = ["boot_seal_tampered"] * 3

    def test_el_sello_sigue_a_mano_en_un_registro_que_crece(self):
        self.real_log()
        self.initrd(("usr/sbin/mio", 0o100755, ELF + b"mio"))
        log = response._incidents_path()
        with mock.patch.multiple(bootcheck, SEAL_NEAR=1 << 16, SEAL_GROW=1 << 17, SEAL_SCAN_MAX=1 << 18, CHECK_EVERY_S=0,
                                 SETTLE_S=0), \
                mock.patch("arx.modules.pkgtx.open_now", lambda now=None: True), \
                mock.patch("arx.modules.bootlock._in_container", lambda: False):
            bootcheck.update()
            for _ in range(6):
                with open(log, "ab") as fh:
                    fh.write(b'{"kind": "otra"}\n' * 9000)
                self.assertFalse(bootcheck.due(), "una transacción abierta no deja mirar, pero el sello se repite")
                self.assertEqual(self.restart(), [])
            self.assertLessEqual(sum(b'"boot_sealed"' in ln for ln in log.read_bytes().split(b"\n")), 9)
            self.assertEqual(self.edited(), self.ALL)

    def test_lo_pedido_sigue_pedido_si_la_pasada_no_acaba(self):
        self.initrd()
        bootcheck.update()
        for asked in ({"owed": True, "accepted": False}, {"owed": False, "accepted": True}, {"owed": False, "accepted": False}):
            bootcheck._look.update(asked)
            with mock.patch.object(bootcheck, "_scan", side_effect=RuntimeError("x")):
                bootcheck.update_safely()
            self.assertEqual({k: bootcheck._look[k] for k in asked}, asked)

    def test_sin_linea_sellada_el_fichero_no_se_adelanta(self):
        from arx.modules import gatesign
        self.real_log()
        self.initrd()
        bootcheck.update()
        self.person()
        self.initrd(("conf/arch.conf", 0o100644, b"A=b\n"))
        root = config.read_json(bootcheck._path(), {})["root"]
        with mock.patch.object(logchain, "append", side_effect=gatesign.Unavailable("x")):
            bootcheck.update_safely()
        self.assertEqual(config.read_json(bootcheck._path(), {})["root"], root)
        self.assertGreater(bootcheck._look["retry"], time.monotonic())
        self.assertEqual(self.restart(), [])
        bootcheck.update_safely()
        self.assertNotEqual(config.read_json(bootcheck._path(), {})["root"], root)
        self.assertEqual(self.restart(), [])
        self.assertEqual(self.edited(), self.ALL)

    def test_varias_pasadas_sin_poder_escribir_el_fichero(self):
        self.real_log()
        self.initrd()
        bootcheck.update()
        self.person()
        for text in (b"A=b\n", b"A=c\n", b"A=d\n"):
            self.initrd(("conf/arch.conf", 0o100644, text))
            with mock.patch.object(config, "write_json", side_effect=OSError(28, "ENOSPC")):
                bootcheck.update_safely()
        self.assertEqual(self.restart(), [])
        bootcheck.update_safely()
        self.assertEqual(self.restart(), [])
        self.assertEqual(self.edited(), self.ALL)

    def test_un_corte_en_el_primer_sello(self):
        self.real_log()
        self.initrd(("usr/sbin/mio", 0o100755, ELF + b"mio"))
        with mock.patch.object(config, "write_json", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            bootcheck.update()
        self.assertFalse(bootcheck._path().exists())
        self.assertEqual(self.restart(), [])
        self.assertEqual(bootcheck.update(), {})
        self.assertEqual(self.restart(), [])
        self.assertEqual(self.edited(), self.ALL)

    def test_la_copia_de_una_imagen(self):
        self.initrd(("usr/sbin/mio", 0o100755, ELF + b"mio"))
        bootcheck.update()
        old = Path(self.root + "/boot/initrd.img-6.1").read_bytes()
        bootcheck._look["wall"] = time.time() - 60
        self.put("boot/initrd.img-6.1-copia", old)
        self.assertEqual(bootcheck.update(), {})
        self.put("boot/initrd.img-6.1-otra", old[:-8] + b"\0" * 8)
        self.assertEqual(list(bootcheck.update()), ["/boot/initrd.img-6.1-otra"], "no es una copia exacta")

    def test_la_copia_de_una_imagen_con_algo_por_aceptar(self):
        self.initrd()
        bootcheck.update()
        self.person()
        self.initrd(("usr/local/bin/mio", 0o100755, b"#!/bin/sh\necho mio\n"))
        bootcheck.update()
        os.rename(self.root + "/boot/initrd.img-6.1", self.root + "/boot/initrd.img-6.1-antes")
        self.initrd()
        got = bootcheck.update()
        self.assertEqual(list(got), ["/boot/initrd.img-6.1-antes"])
        self.assertIn("/boot/initrd.img-6.1-antes", got["/boot/initrd.img-6.1-antes"]["detail"])

    def test_una_imagen_vieja_en_el_sitio_de_otra(self):
        self.initrd(("usr/sbin/mio", 0o100755, ELF + b"mio"))
        bootcheck.update()
        old = Path(self.root + "/boot/initrd.img-6.1").read_bytes()
        self.put("boot/initrd.img-6.1-copia", old)
        os.utime(self.root + "/boot/initrd.img-6.1-copia", (self.now - 5000,) * 2)
        bootcheck.update()
        images = bootcheck._load()["images"]
        a, b = images["/boot/initrd.img-6.1-copia"], {**images["/boot/initrd.img-6.1"], "sha256": "otra"}
        both = {"/boot/initrd.img-6.1-copia": {**a, "at": 100}, "/boot/initrd.img-6.1": {**b, "at": 200}}
        self.assertIsNone(bootcheck._twin("/boot/initrd.img-6.1", a, both))
        self.assertEqual(bootcheck._twin("/boot/nueva", a, both), "/boot/initrd.img-6.1-copia")

    def test_una_imagen_estropeada_no_para_a_las_demas(self):
        self.put("boot/vmlinuz-6.2", b"MZ nucleo" * 200)
        self.initrd()
        self.initrd(ver="6.2")
        bootcheck.update()
        tree = bootscan.Tree()
        real = type(tree).open
        for exc in (OSError(5, "EIO"), ValueError("x"), IndexError("x"), OverflowError("x"), EOFError(), lzma.LZMAError()):
            self.initrd()
            self.initrd(("usr/sbin/mio", 0o100755, ELF + b"mio"), ver="6.2")

            def broken(t, path, exc=exc):
                if path.endswith("initrd.img-6.1"):
                    raise exc
                return real(t, path)
            with self.subTest(repr(exc)), mock.patch.object(type(tree), "open", broken):
                got = bootscan.scan(tree, {})["images"]
                self.assertEqual((got["/boot/initrd.img-6.1"]["sha256"], got["/boot/initrd.img-6.1"]["items"]), ("", []))
                self.assertIn("unreadable", got["/boot/initrd.img-6.1"]["error"])
                self.assertEqual([i["v"] for i in got["/boot/initrd.img-6.2"]["items"]], ["alien"])

    def test_un_modulo_comprimido_en_el_disco_y_sin_comprimir_dentro(self):
        mod = ELF + b"modulo" * 90
        live = "usr/lib/modules/6.1/updates/dkms/mio.ko"
        for ext, pack in (("", bytes), (".xz", lzma.compress), (".gz", gzip.compress), (".zst", zstd_raw)):
            with self.subTest(ext):
                self.put(live + ext, pack(mod))
                self.initrd((live, 0o100644, mod))
                self.assertEqual(self.items(), [(live, "own")])
                (item,) = bootscan.scan(bootscan.Tree(), {})["images"]["/boot/initrd.img-6.1"]["items"]
                self.assertEqual(item["live"][0], "/" + live + ext)
                self.initrd((live, 0o100644, mod[:-1] + b"X"))
                self.assertEqual(self.items(), [(live, "alien")])
                os.unlink(f"{self.root}/{live}{ext}")

    def test_lo_que_no_cupo_en_memoria_se_vuelve_a_leer(self):
        self.initrd(("scripts/otro/ORDER", 0o100644, b'/scripts/otro/nada "$@"\n'))
        whole = self.items()
        with mock.patch.object(bootimg, "KEEP_TOTAL", 120):
            self.assertEqual(self.items(), whole)

    def test_lo_conocido_no_caduca_mientras_se_usa(self):
        self.initrd(("usr/sbin/mio", 0o100755, ELF + b"mio"))
        bootcheck.update()
        late = time.time() + 2 * bootcheck.KNOWN_KEEP_S
        st = bootcheck._load()
        (used,) = st["known"]
        kept = bootcheck._keep_known({**st["known"], "suelto": int(self.now)}, st["images"], st["images"], late)
        self.assertIn(used, kept)
        self.assertNotIn("suelto", kept)
        gone = bootcheck._keep_known(kept, st["images"], {}, late)
        self.assertEqual(gone[used], int(late), "el plazo empieza cuando deja de usarse")
        self.assertNotIn(used, bootcheck._keep_known(gone, {}, {}, late + 2 * bootcheck.KNOWN_KEEP_S))

    def test_la_particion_que_se_monta_sola(self):
        """Solo se mira recién montada, o si alguien escribió en su disco."""
        dev, count = [None], [7]
        seen = []
        with mock.patch.object(bootcheck, "_automounts", lambda: {"/boot/efi": dev[0]}), \
                mock.patch.object(bootcheck, "_written", lambda d: count[0]):
            for now, mounted, wrote in ((0, None, 7), (15, None, 7), (30, "8:1", 7), (45, "8:1", 7), (60, "8:1", 9),
                                        (75, "8:1", 9), (90, None, 9), (105, "8:1", 9), (6 * 3600 + 1, None, 9)):
                dev[0], count[0] = mounted, wrote
                seen.append(not bootcheck._current(float(now))[1])
        self.assertEqual(seen, [True, False, True, False, True, False, False, True, True])

    def test_la_particion_que_se_monta_sola_con_la_pasada_aplazada(self):
        """Lo que cambió en ella mientras había una transacción abierta se mira al cerrarse, aunque ya no esté montada."""
        self.initrd()
        cfg = b"search.fs_uuid 1234 root\nset prefix=($root)'/boot/grub'\nconfigfile $prefix/grub.cfg\n"
        for unmounted, fails in ((False, False), (True, False), (False, True)):
            self.put("boot/efi/EFI/debian/grub.cfg", cfg)
            dev, count, opened, clock = ["8:1"], [7], [False], [1000.0]
            bootcheck._look.update(at=None, retry=0.0, mounts=None, disks={}, walls={})
            with mock.patch.object(bootcheck, "_automounts", lambda: {"/boot/efi": dev[0]}), \
                    mock.patch.object(bootcheck, "_written", lambda d: count[0]), \
                    mock.patch("arx.modules.pkgtx.open_now", lambda now=None: opened[0]), \
                    mock.patch("arx.modules.bootlock._in_container", lambda: False), \
                    mock.patch.object(bootcheck.time, "monotonic", lambda: clock[0]), \
                    mock.patch.object(bootcheck, "SETTLE_S", 0):
                def due():
                    clock[0] += bootcheck.CHECK_EVERY_S + 1
                    return bootcheck.due()
                bootcheck.update()
                due()
                self.assertFalse(due())
                opened[0], count[0] = True, 9
                self.put("boot/efi/EFI/debian/grub.cfg", cfg + b"# otra\n")
                self.assertFalse(due())
                self.assertFalse(due())
                opened[0] = False
                if unmounted:
                    dev[0] = None
                self.assertTrue(due(), (unmounted, fails))
                if fails:
                    with mock.patch.object(bootcheck, "update", side_effect=OSError(5, "x")):
                        bootcheck.update_safely()
                    clock[0] += bootcheck.RETRY_S
                    self.assertTrue(due())
                bootcheck.update()
                due()
                self.assertFalse(due())

    def test_los_modulos_que_pide_el_administrador(self):
        live = {"/etc/initramfs-tools/modules": b"# nota\nraro ruta=/a/b\n"}.get
        for ok in (b"dm-writeboost \n", b"bonding mode=4\n\n", b"raro  ruta=/a/b \n"):
            self.assertTrue(bootscan.generated("conf/modules", ok, live), ok)
        for no in (b"otro ruta=/a/b\n", b"dm-writeboost;sh \n", b"$(sh)\n"):
            self.assertFalse(bootscan.generated("conf/modules", no, live), no)

    def test_la_consola_que_prepara_dracut(self):
        """Lo que deja `setupcon --setup-dir` (Ubuntu 26.04) tiene el nombre del guion de su paquete, pero lo escribe él."""
        head = b"#!/bin/sh\n# A micro-version of setupcon with static configuration.\n"
        tail = b"mkdir /run/console-setup\n>/run/console-setup/keymap_loaded\nexit 0\n"
        real = b"kbd_mode '-u' \nloadkeys '/etc/console-setup/cached_UTF-8_del.kmap' > '/dev/null' \n"
        more = b"printf '\\033%%G' > '/dev/tty1' \nsetfont '-C' '/dev/tty1' '/etc/console-setup/Lat15-Fixed16.psf' \nstty 'iutf8' < '/dev/tty1' \n"
        for body in (b"", real, more):
            self.assertTrue(bootscan.generated("usr/bin/setupcon", head + body + tail, {}.get), body)
        for body in (b"sh '/etc/console-setup/x' \n", b"loadkeys '/opt/x' \n", b"loadkeys 'a' ; id\n", b"loadkeys $(id)\n", b"\n", b"kbd_mode '-u' > '/etc/x' \n"):
            self.assertFalse(bootscan.generated("usr/bin/setupcon", head + real + body + tail, {}.get), body)
        for whole in (real, head + real, head + real + tail + b"id\n"):
            self.assertFalse(bootscan.generated("usr/bin/setupcon", whole, {}.get), whole)
        pkg = b"#!/bin/sh\n# el del paquete\n"
        self.put("usr/bin/setupcon", pkg)
        self.put("var/lib/dpkg/info/console-setup.md5sums", hashlib.md5(pkg).hexdigest().encode() + b"  usr/bin/setupcon\n")
        self.initrd(("usr/bin/setupcon", 0o100755, head + real + tail))
        self.assertEqual(self.items(), [])
        self.initrd(("usr/bin/setupcon", 0o100755, head + b"id\n" + tail))
        self.assertEqual([k for _p, k in self.items()], ["tampered"])

    def test_lo_que_un_guion_del_paquete_escribe_en_la_imagen(self):
        """El dhcpcd.conf de la imagen (Ubuntu 24.04) lo escribe un guion de initramfs-tools; el paquete da otro para el servidor."""
        text, own = b"persistent\nslaac private\n\nduid ll\n", b"# el del servidor\n"
        hook = b'#!/bin/sh\nmkdir -p "${DESTDIR}/etc"\ncat >"${DESTDIR}/etc/dhcpcd.conf" <<EOF\n' + text + b"EOF\ntrue\n"
        at = "usr/share/initramfs-tools/hooks/dhcpcd"

        def sums(body):
            self.put("var/lib/dpkg/info/dhcp-hook.md5sums",
                     hashlib.md5(body).hexdigest().encode() + b"  " + at.encode() + b"\n")
        self.put("etc/dhcpcd.conf", own)
        self.put("var/lib/dpkg/status", b"Package: dhcpcd-base\nConffiles:\n /etc/dhcpcd.conf "
                 + hashlib.md5(own).hexdigest().encode() + b"\n")
        self.put(at, hook)
        sums(hook)
        self.initrd(("etc/dhcpcd.conf", 0o100644, text))
        self.assertEqual(self.items(), [])
        self.initrd(("etc/dhcpcd.conf", 0o100644, text + b"script /x\n"))      # no es lo que él escribe
        self.assertEqual([k for _p, k in self.items()], ["tampered"])
        self.initrd(("etc/dhcpcd.conf", 0o100644, text))
        self.put(at, hook + b"# cambiado\n")                                   # ni vale un guion que no es el del paquete
        self.assertEqual([k for _p, k in self.items()], ["tampered"])
        moving = hook.replace(b"duid ll", b"duid $ID")                         # ni lo que depende de otra cosa
        self.put(at, moving)
        sums(moving)
        self.initrd(("etc/dhcpcd.conf", 0o100644, text.replace(b"duid ll", b"duid $ID")))
        self.assertEqual([k for _p, k in self.items()], ["tampered"])

    def test_las_lineas_que_un_modulo_de_dracut_quita(self):
        """iscsid.service en la imagen de Ubuntu 26.04: el módulo iscsi le quita su ExecStartPre."""
        pre = b"ExecStartPre=/usr/lib/open-iscsi/startup-checks.sh\n"
        head, tail = b"[Unit]\nBefore=a.target\n\n[Service]\n", b"ExecStart=/usr/sbin/iscsid\n"
        unit, at = "usr/lib/systemd/system/iscsid.service", "usr/lib/dracut/modules.d/74iscsi/module-setup.sh"
        setup = (b"install() {\n        sed -i '/ExecStartPre=\\/usr\\/lib\\/open-iscsi\\/startup-checks.sh/d' \\\n"
                 b'            "${initdir}$systemdsystemunitdir/iscsid.service"\n}\n')

        def sums(pkg, path, body):
            self.put(f"var/lib/dpkg/info/{pkg}.md5sums",
                     hashlib.md5(body).hexdigest().encode() + b"  " + path.encode() + b"\n")

        def seen(body):
            self.initrd((unit, 0o100644, body))
            return [k for _p, k in self.items()]
        self.put(unit, head + pre + tail)
        sums("open-iscsi", unit, head + pre + tail)
        self.assertEqual(seen(head + tail), ["tampered"])                      # sin módulo que lo haga
        self.put(at, setup)
        sums("dracut-network", at, setup)
        self.assertEqual(seen(head + tail), [])
        for other in (head, head + tail + b"ExecStart=/x\n", head.replace(b"Before=a.target\n", b"") + tail,
                      head + tail.replace(b"iscsid", b"otro")):
            self.assertEqual(seen(other), ["tampered"], other)
        self.put(at, setup + b"# cambiado\n")                                  # un módulo que no es el del paquete
        self.assertEqual(seen(head + tail), ["tampered"])
        wide = setup.replace(b"ExecStartPre=", b"ExecStart.*")                 # una expresión que aquí no se interpreta
        self.put(at, wide)
        sums("dracut-network", at, wide)
        self.assertEqual(seen(head + tail), ["tampered"])

    def test_un_programa_de_muchos_nombres_lleva_el_que_le_pidan(self):
        for src in ("/usr/bin/coreutils", "/usr/bin/busybox"):
            self.assertTrue(bootscan._same_name("usr/lib/cargo/bin/coreutils/sort", src), src)
        self.assertFalse(bootscan._same_name("usr/bin/sort", "/usr/bin/tac"))

    def test_lo_que_un_modulo_de_dracut_escribe_entero(self):
        """El complemento de iscsid.service y la unidad iscsi-shutdown.service que escribe el módulo iscsi."""
        at = "usr/lib/dracut/modules.d/74iscsi/module-setup.sh"
        setup = (b'install() {\n        {\n            echo "[Unit]"\n            echo "DefaultDependencies=no"\n'
                 b'        } > "${initdir}/$systemdsystemunitdir/iscsid.service.d/dracut.conf"\n\n'
                 b'        {\n            echo "[Unit]"\n            echo "After=$otra"\n'
                 b'        } > "${initdir}/$systemdsystemunitdir/b.service.d/dracut.conf"\n'
                 b'        cat > "${initdir}/$systemdsystemunitdir/iscsi-shutdown.service" << EOF\n'
                 b'[Service]\nExecStart=-/usr/bin/true\nEOF\n}\n')
        units = "usr/lib/systemd/system/"
        drop, unit = units + "iscsid.service.d/dracut.conf", units + "iscsi-shutdown.service"
        good = {drop: b"[Unit]\nDefaultDependencies=no\n", unit: b"[Service]\nExecStart=-/usr/bin/true\n"}

        def owned(body):
            self.put(at, body)
            self.put("var/lib/dpkg/info/dracut-network.md5sums",
                     hashlib.md5(body).hexdigest().encode() + b"  " + at.encode() + b"\n")

        def seen(files):
            self.initrd(*((p, 0o100644, body) for p, body in files.items()))
            return {p for p, k in self.items() if k == "alien"}
        self.assertEqual(seen(good), {drop, unit})                             # sin módulo que lo escriba
        owned(setup)
        self.assertEqual(seen(good), set())
        self.assertEqual(seen({p: body + b"ExecStartPre=/x\n" for p, body in good.items()}), {drop, unit})
        other = units + "b.service.d/dracut.conf"                              # lo que depende de una variable no se sabe
        self.assertEqual(seen({other: b"[Unit]\nAfter=$otra\n"}), {other})
        self.put(at, setup + b"# cambiado\n")                                  # un módulo que no es el del paquete
        self.assertEqual(seen(good), {drop, unit})

    def test_openssl_cnf_que_se_repite_a_si_mismo(self):
        lines = b"a0 = " + b"x" * 100 + b"\n" + b"".join(b"a%d = $a%d$a%d$a%d$a%d\n" % (n, *(n - 1,) * 4) for n in range(1, 30))
        self.put("etc/pki/tls/openssl.cnf", lines)
        self.initrd(("etc/pki/tls/openssl.cnf", 0o100644, b"# This configuration file was linarized and expanded from "
                                                          b"/etc/pki/tls/openssl.cnf\na0 = x\n"))
        self.assertEqual(self.items(), [("etc/pki/tls/openssl.cnf", "data")])

    def test_la_particion_efi_sin_montar_no_se_toca(self):
        self.initrd()
        self.put("boot/efi/EFI/debian/grub.cfg", b"search.fs_uuid 1234 root\nset prefix=($root)'/boot/grub'\n"
                                                 b"configfile $prefix/grub.cfg\n")
        t = bootscan.Tree()
        self.assertIn("/boot/efi/EFI/debian/grub.cfg", bootscan.boot_set(t))
        self.assertNotIn("/boot/efi/EFI/debian/grub.cfg", bootscan.boot_set(t, ("/boot/efi",)))
        self.assertEqual(bootscan.scan(t, {})["images"]["/boot/efi/EFI/debian/grub.cfg"]["items"], [])

    def test_de_otra_version_de_su_paquete(self):
        """Un paquete que se actualizó sin rehacer el initrd: lo de dentro es de la versión anterior, y no es nada."""
        self.initrd()
        old = ELF + b"antigua" * 60
        self.initrd(("usr/lib/libc.so.6", 0o100755, old), without=("usr/lib/libc.so.6",))
        os.utime(self.root + "/boot/initrd.img-6.1", (self.now - 20000,) * 2)
        (item,) = bootscan.scan(bootscan.Tree(), {})["images"]["/boot/initrd.img-6.1"]["items"]
        self.assertEqual(item["v"], "old")
        shutil.copy(self.root + "/boot/initrd.img-6.1", self.root + "/boot/initrd.img-copia")
        self.assertEqual(self.items("/boot/initrd.img-copia"), [("usr/lib/libc.so.6", "old")])

    def test_una_biblioteca_con_la_version_en_el_nombre(self):
        """La de la versión anterior de su paquete ya no está en el servidor, y se reconoce por el resto del nombre."""
        self.put("usr/lib/systemd/libsystemd-shared-257.9.so", ELF + b"nueva" * 20)
        self.put("var/lib/dpkg/info/libsystemd-shared.md5sums", hashlib.md5(ELF + b"nueva" * 20).hexdigest().encode()
                 + b"  usr/lib/systemd/libsystemd-shared-257.9.so\n")
        self.put("var/lib/dpkg/info/libsystemd-shared.list", b"/.\n")
        self.initrd(("usr/lib/systemd/libsystemd-shared-257.4.so", 0o100755, ELF + b"vieja" * 20),
                    ("usr/lib/systemd/libotra-257.4.so", 0o100755, ELF + b"otra" * 20))
        os.utime(self.root + "/boot/initrd.img-6.1", (self.now - 5000,) * 2)
        self.assertEqual(self.items(), [("usr/lib/systemd/libsystemd-shared-257.4.so", "old"),
                                        ("usr/lib/systemd/libotra-257.4.so", "alien")])


    def disk(self):
        disk = verifydisk.Disk.__new__(verifydisk.Disk)
        disk.fs = coldfs.Folder(self.root)
        disk._top_links()
        return disk

    def items(self, image="/boot/initrd.img-6.1"):
        return [(i["p"], i["v"]) for i in bootscan.scan(bootscan.Tree(), {})["images"][image]["items"]]

    def test_un_grub_entero_de_su_paquete(self):
        """El GRUB que el paquete deja ya hecho en la partición EFI: sus módulos no tienen por qué estar en el servidor."""
        self.put("boot/efi/EFI/rocky/grubaa64.efi", b"MZ entero" * 40)
        self.put("var/lib/dpkg/info/grub2-efi.md5sums", hashlib.md5(b"MZ entero" * 40).hexdigest().encode()
                 + b"  boot/efi/EFI/rocky/grubaa64.efi\n")
        path = "/boot/efi/EFI/rocky/grubaa64.efi"
        with mock.patch.object(bootimg, "pe_sections", lambda d: {"mods": d}), \
                mock.patch.object(bootimg, "grub_modules", lambda d: [("module", ELF + b"m" * 80)]):
            self.assertEqual(self.items(path), [])
            self.put("boot/efi/EFI/rocky/grubaa64.efi", b"MZ otro mas" * 40)
            self.assertEqual({v for _p, v in self.items(path)}, {"alien", "tampered"})

    def test_una_imagen_unificada(self):
        """Núcleo e initrd en un ejecutable: el initrd de dentro se mira como uno suelto; el del paquete, por su suma."""
        self.initrd(("etc/conf.d/x.conf", 0o100644, b"A=1\n"), ("scripts/otro", 0o100755, b"#!/bin/sh\n:\n"))
        self.put("usr/lib/systemd/boot/efi/linuxaa64.efi.stub", pe({".text": b"arranca" * 9}))
        parts = {".text": b"arranca" * 9, ".cmdline": b"ro\0", ".linux": b"MZ nucleo" * 200}
        path = "boot/efi/EFI/Linux/propia.efi"
        for extra, seen in (({}, [("scripts/otro", "alien")]),
                            ({".linux'": b"MZ otro" * 9}, [("<uki>/linux'", "alien"), ("scripts/otro", "alien")])):
            blob = pe({**parts, ".initrd": bootscan.Tree().read("/boot/initrd.img-6.1"), **extra})
            self.put(path, blob)
            self.assertEqual(sorted(x for x in self.items("/" + path) if x[1] != "data"), seen)
        self.put("var/lib/dpkg/info/kernel-uki.md5sums", f"{hashlib.md5(blob).hexdigest()}  usr/lib/modules/uki.efi\n".encode())
        self.assertEqual(self.items("/" + path), [])

    def test_un_fichero_de_configuracion_editado_otra_vez(self):
        """La imagen lleva la edición anterior: es del administrador. Con el del paquete sin tocar, no."""
        first = b"valor = 1\n"
        self.put("etc/lvm/lvm.conf", first)
        self.put("var/lib/dpkg/status", b"Package: lvm2\nConffiles:\n /etc/lvm/lvm.conf "
                 + hashlib.md5(first).hexdigest().encode() + b"\nDescription: x\n")
        self.put("var/lib/dpkg/info/lvm2.list", b"/.\n")
        os.utime(self.root + "/var/lib/dpkg/info/lvm2.list", (self.now - 9000,) * 2)
        self.initrd(("etc/lvm/lvm.conf", 0o100644, b"valor = 2\n"))
        os.utime(self.root + "/boot/initrd.img-6.1", (self.now + 60,) * 2)
        self.assertEqual(self.items(), [("etc/lvm/lvm.conf", "tampered")])
        self.put("etc/lvm/lvm.conf", b"valor = 3\n")
        self.assertEqual(self.items(), [("etc/lvm/lvm.conf", "data")])

    def test_openssl_cnf_en_un_solo_fichero(self):
        """dracut lo mete con sus `.include` y sus variables ya puestos: se compara lo que dice."""
        self.put("etc/pki/tls/openssl.cnf", b"""# ejemplo
HOME\t\t= .
openssl_conf = uno
[ uno ]\t# el primero
ssl_conf = dos
.include /etc/pki/tls/openssl.d
[ dos ]
.include = /etc/crypto/openssl.config
[ ca ]
dir = /etc/pki/CA\t\t# donde
certs = $dir/certs # y esto
name = "/C=FI/CN=Una CA" # fuera
host = your server\\'s name
[ otra ]
cert = $ca::certs
secret = # nada
""")
        self.put("etc/pki/tls/openssl.d/a.cnf", b"mas = 1\n")
        self.put("etc/crypto/openssl.config", b"CipherString = @SECLEVEL=2:!DES\n")
        flat = b"""# This configuration file was linarized and expanded from /etc/pki/tls/openssl.cnf
HOME = .
openssl_conf = uno

[ca]
dir = /etc/pki/CA
certs = /etc/pki/CA/certs
name = /C=FI/CN=Una CA
host = your server\\'s name

[dos]
CipherString = @SECLEVEL=2:!DES

[otra]
cert = /etc/pki/CA/certs
secret = \n
[uno]
ssl_conf = dos
mas = 1
"""
        self.initrd(("etc/pki/tls/openssl.cnf", 0o100644, flat))
        self.assertEqual(self.items(), [])
        self.initrd(("etc/pki/tls/openssl.cnf", 0o100644, flat + b"providers = tres\n"))
        self.assertEqual(self.items(), [("etc/pki/tls/openssl.cnf", "data")])

    def test_en_frio_dice_lo_mismo(self):
        """`verify-disk` mira el disco con el mismo código: el mismo resultado que en marcha."""
        os.symlink("usr/lib", self.root + "/lib")
        self.put("usr/local/bin/mio", ELF + b"del administrador")
        self.initrd(("usr/local/bin/mio", 0o100755, ELF + b"del administrador"),
                    ("scripts/otro", 0o100755, b"#!/bin/sh\nexit 0\n"))
        live = bootscan.scan(bootscan.Tree(self.root), {})
        cold = bootscan.scan(verifydisk.DiskTree(self.disk()), {})
        self.assertEqual(json.loads(json.dumps(live)), json.loads(json.dumps(cold)))
        rep = verifydisk.boot(self.disk())
        self.assertEqual([x["file"] for x in rep["changed"]], ["scripts/otro"])
        self.assertEqual([x["file"] for x in rep["own"]], ["usr/local/bin/mio"])
        self.assertEqual((rep["images"], rep["unread"]), (2, []))

    def test_en_frio_con_el_manifiesto_del_servidor(self):
        """Lo que el servidor sano ya llevaba dentro no se repite; lo que cambió después, sí."""
        hook = ("scripts/otro", 0o100755, b"#!/bin/sh\nexit 0\n")
        self.initrd(hook)
        files = {}
        with mock.patch.object(verifydisk, "_read_live", lambda p: Path(self.root + p).read_bytes()), \
                mock.patch.object(bootcheck, "tools", lambda ours=True: {}):
            man = {"files": files, "boot": verifydisk._live_boot(files, None)}
        self.assertEqual(sorted(files), ["/boot/initrd.img-6.1", "/boot/vmlinuz-6.1"])
        self.assertEqual(verifydisk.boot(self.disk(), man)["changed"], [])
        self.assertEqual(verifydisk.compare_manifest(self.disk(), man)["changed"], [])
        self.initrd(hook, ("scripts/nuevo", 0o100755, b"#!/bin/sh\nexit 1\n"))
        self.assertEqual([x["file"] for x in verifydisk.boot(self.disk(), man)["changed"]], ["scripts/nuevo"])
        self.assertEqual(verifydisk.compare_manifest(self.disk(), man)["changed"], ["/boot/initrd.img-6.1"])
        os.rename(self.root + "/boot/initrd.img-6.1", self.root + "/boot/initrd.img-6.2")
        got = verifydisk.compare_manifest(self.disk(), man)
        self.assertEqual(got["missing"], ["/boot/initrd.img-6.1"])
        self.assertEqual([p for p in got["new"] if p.startswith("/boot")], ["/boot/initrd.img-6.2"])


class Sesiones(unittest.TestCase):
    def test_quien_rehace_el_arranque(self):
        sessexec.clear()
        self.addCleanup(sessexec.clear)
        with mock.patch.object(sessexec, "identity", lambda pid: {"start": 9, "loginuid": 1000}), \
                mock.patch.object(sessexec, "_start", lambda pid: 9):
            sessexec._note_boot("/usr/sbin/update-initramfs", 77)
            self.assertIsNone(sessexec.boot_runs()[0]["exit"])
            self.assertEqual(bootcheck.history(time.time(), time.time())[0], "tool")
            sessexec.observe_exit(77, 0)
            self.assertIsNotNone(sessexec.boot_runs()[0]["exit"])
            self.assertEqual(sessexec.boot_runs(time.time() + 7200), [])


if __name__ == "__main__":
    unittest.main()
