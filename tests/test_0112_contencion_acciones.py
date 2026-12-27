"""Arx 0.1.2 · pista contención-acciones (análisis integral del 13-dic, anexo 03: H4, H10, H11, H12, H15).

Cada prueba reproduce el fallo que describe el anexo y falla con el código de 0.1.1.1:

  03-H4   la cuarentena, la restauración desde el vault, la huella de integridad y el «matar y guardar» abrían con
          `open()` crudo rutas que escribe un usuario: un FIFO colgaba al guardián, un enlace a un dispositivo lo abría
          (/dev/watchdog: reinicio), entre `readlink` y `open` la ruta podía ser otra cosa;
  03-H10  lo «retenido» era un SIGSTOP que la misma cuenta deshacía con `kill -CONT`;
  03-H11  la evidencia llenaba el disco (1 GiB por copia, ficheros dispersos copiados enteros, sin cuota ni dedup);
  03-H12  `executables`/`processes` suspendía TODOS los procesos de un ejecutable, Arx y programas compartidos incluidos;
  03-H15  `tcp_syncookies` con /proc/sys de solo lectura, el SIGSTOP del gate por número de pid, `\\x2d` des-escapado en
          el drop-in de systemd y `expire_blocks` con el cerrojo del estado tomado durante la reversión.

Lo que necesita root, systemd y cgroup v2 de verdad (el congelador) va con `skipUnless` y está descrito para el lab de
campo del integrador en DevelopDocs/coord/0.1.2-notas-contencion-acciones.md.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import shutil  # noqa: E402
import signal  # noqa: E402
import stat  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from datetime import timedelta  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.i18n import tr  # noqa: E402
from arx.modules import (baseline, containers, gate, integrity, intrusion, procid, procsig, response,  # noqa: E402
                         safepath, service)
from arx.modules.response import freezer  # noqa: E402

sys.path.insert(0, os.path.dirname(__file__))
import _fakecgroup  # noqa: E402

LINUX = sys.platform.startswith("linux")
_REAL_TRUSTED = procid.trusted_file


def _system_binary_is_trusted(path):
    """Fusión con contención-identidad: shared_exe es procid.shared, que pide que el binario lo pusiera root donde solo
    root escribe (procid.trusted_file). Los binarios del sistema de estas pruebas (/usr/bin/bash, sshd-session…) no
    tienen por qué existir en la máquina que las corre: se dan por puestos por root; lo demás, como de verdad."""
    path = str(path)
    if path.startswith(procid.SYSTEM_DIRS) and not path.endswith(" (deleted)"):
        return os.stat("/")
    return _REAL_TRUSTED(path)


# como root, los ficheros «de la cuenta» de las pruebas son de nobody (los de root se apartan, no solo se neutralizan)
ACCOUNT = 65534 if hasattr(os, "geteuid") and os.geteuid() == 0 else None


class Isolated(unittest.TestCase):
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.d, "state"),
                                         "ARX_CONFIG_DIR": os.path.join(self.d, "cfg")})
        p.start()
        self.addCleanup(p.stop)
        self.records = []
        r = mock.patch.object(response, "record", lambda e: self.records.append(e))
        r.start()
        self.addCleanup(r.stop)
        if hasattr(response, "_usage"):   # (así la prueba también corre contra 0.1.1.1 y se ve qué fallaba)
            response._usage.update(t=None, n=0)
            self.addCleanup(response._usage.update, t=None, n=0)

    def file(self, name, data=b"payload", mode=0o644):
        p = os.path.join(self.d, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)
        os.chmod(p, mode)
        if ACCOUNT is not None and not name.startswith("etc/"):   # como root: lo de una cuenta, de una cuenta
            os.chown(p, ACCOUNT, ACCOUNT)
        return p

    def manifest(self):
        return config.read_json(response._vault_manifest_path(), {})


class FifoWriter:
    """Un escritor bloqueado en abrir un FIFO: si alguien lo abre para leer (aunque sea O_NONBLOCK), su `open()` vuelve.
    Así se ve, sin ser root ni tener un /dev/watchdog, si Arx ABRIÓ de verdad algo que no es un fichero."""

    def __init__(self, path):
        self.path, self.opened = path, threading.Event()
        os.mkfifo(path)
        self.keep = os.path.join(tempfile.mkdtemp(), "fifo")   # otro nombre del mismo FIFO: para soltar al escritor
        os.link(path, self.keep)                               # aunque la ruta original ya sea otra cosa
        self.t = threading.Thread(target=self._run, daemon=True)
        self.t.start()
        time.sleep(0.05)

    def _run(self):
        try:
            fd = os.open(self.path, os.O_WRONLY)   # bloquea hasta que haya un lector
        except OSError:
            return
        self.opened.set()
        os.close(fd)

    def release(self):
        if not self.opened.is_set():
            try:
                fd = os.open(self.keep, os.O_RDONLY | os.O_NONBLOCK)
                self.opened.wait(2)
                os.close(fd)
            except OSError:
                pass
        self.t.join(2)
        shutil.rmtree(os.path.dirname(self.keep), True)


def tiny_elf(path) -> bool:
    """Un ejecutable ELF mínimo, estático, que espera para siempre (pause en x86_64, ppoll en aarch64). Copiar uno del
    sistema no vale en todas partes: el coreutils de Rust es un binario multiuso, y un Python copiado no encuentra su
    biblioteca. False si esta arquitectura no está aquí."""
    import platform
    import struct
    machine = platform.machine()
    if machine in ("x86_64", "amd64"):
        em, code = 62, bytes.fromhex("b8220000000f05ebf7")                     # mov eax,34; syscall; jmp -9
    elif machine in ("aarch64", "arm64"):
        em, code = 183, b"".join(struct.pack("<I", w) for w in (
            0xd2800000, 0xd2800001, 0xd2800002, 0xd2800003, 0xd2800928, 0xd4000001, 0x17fffffa))  # ppoll(0…); b loop
    else:
        return False
    base, hdr = 0x400000, 64 + 56
    size = hdr + len(code)
    ehdr = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8) + struct.pack(
        "<HHIQQQIHHHHHH", 2, em, 1, base + hdr, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, base, base, size, size, 0x10000)
    with open(path, "wb") as f:
        f.write(ehdr + phdr + code)
    os.chmod(path, 0o755)
    return True


def in_thread(fn, timeout=10.0):
    """Ejecuta `fn` en un hilo; (terminó, resultado). Un `open()` colgado en un FIFO deja el hilo vivo."""
    box = {}
    t = threading.Thread(target=lambda: box.update(r=fn()), daemon=True)
    t.start()
    t.join(timeout)
    return not t.is_alive(), box.get("r")


# ── 03-H4 · descriptores validados ───────────────────────────────────────────────────────────────────────────────
class ValidatedOpen(Isolated):

    def test_a_fifo_a_device_link_and_a_link_are_never_opened(self):
        w = FifoWriter(os.path.join(self.d, "fifo"))
        self.addCleanup(w.release)
        os.symlink("/dev/zero", os.path.join(self.d, "zero"))
        os.symlink(self.file("real"), os.path.join(self.d, "ln"))
        for name in ("fifo", "zero", "ln"):
            self.assertIsNone(safepath.open_regular(os.path.join(self.d, name)), name)
        self.assertFalse(w.opened.wait(0.2), "el FIFO se abrió de verdad")

    def test_a_directory_swapped_for_a_link_to_dev_is_not_opened_by_the_integrity_read(self):
        """El de 03-H4 en `integrity._read_safely`: se mira un fichero normal y, antes de abrirlo, un directorio del
        camino pasa a ser un enlace a algo que no es un fichero (aquí un FIFO con un escritor esperando, en vez de
        /dev/watchdog). Con 0.1.1.1 el `open()` lo abría."""
        real, fifos = os.path.join(self.d, "real"), os.path.join(self.d, "fifos")
        os.makedirs(real)
        os.makedirs(fifos)
        self.file("real/watchdog", b"x")
        w = FifoWriter(os.path.join(fifos, "watchdog"))
        self.addCleanup(w.release)
        link = os.path.join(self.d, "x.wants")
        os.symlink(real, link)
        target = os.path.join(link, "watchdog")
        real_lstat = os.lstat

        def lstat_then_swap(p, *a, **k):
            st = real_lstat(p, *a, **k)
            if p == target:   # el atacante gana la carrera justo después de la comprobación
                os.unlink(link)
                os.symlink(fifos, link)
            return st
        with mock.patch.object(integrity.os, "lstat", lstat_then_swap):
            done, (meta, data) = in_thread(lambda: integrity._read_safely(target))
        self.assertTrue(done)
        self.assertIsNone(data)
        self.assertFalse(w.opened.wait(0.2), "se abrió lo que había detrás del enlace")

    def test_beneath_never_leaves_the_root_nor_follows_links_inside(self):
        root = os.path.join(self.d, "www")
        os.makedirs(os.path.join(root, "up"))
        self.file("www/up/a.php", b"<?php ?>")
        os.symlink("/etc", os.path.join(root, "etc"))
        got = safepath.open_regular(os.path.join(root, "up", "a.php"), beneath=root)
        self.assertIsNotNone(got)
        os.close(got[0])
        self.assertIsNone(safepath.open_regular(os.path.join(root, "etc", "hostname"), beneath=root))
        self.assertIsNone(safepath.open_regular("/etc/hostname", beneath=root))

    def test_expect_ties_the_descriptor_to_the_inode_seen_before(self):
        p = self.file("bin")
        st = os.stat(p)
        got = safepath.open_regular(p, expect=(st.st_dev, st.st_ino))
        self.assertIsNotNone(got)
        os.close(got[0])
        os.rename(p, p + ".viejo")   # sigue existiendo (si se borrara, el sistema de ficheros podría reusar su número)
        self.file("bin", b"otro")   # otro inodo con el mismo nombre
        self.assertIsNone(safepath.open_regular(p, expect=(st.st_dev, st.st_ino)))

    @unittest.skipUnless(LINUX, "openat2 es de Linux ≥ 5.6")
    def test_openat2_is_used_where_the_kernel_has_it_and_the_walk_is_the_same(self):
        status = safepath.openat2_status()
        p = self.file("a/b/c", b"hola")
        shared = os.path.join(self.d, "shared")   # un directorio que escriben otros (como /tmp): su enlace no es de fiar
        os.makedirs(shared)                         # ni para root (revisión de la pista: la prueba fallaba como root)
        os.chmod(shared, 0o1777)
        os.symlink(os.path.join(self.d, "a"), os.path.join(shared, "lnk"))
        for env in ("1", "0"):
            with mock.patch.dict(os.environ, {"ARX_OPENAT2": env}), \
                    mock.patch.dict(safepath._openat2, {"call": None, "why": None}):
                got = safepath.read_regular(p, 100)
                self.assertEqual(got[0], b"hola", env)
                self.assertIsNone(safepath.open_regular(os.path.join(shared, "lnk", "b", "c")), env)
                self.assertEqual(safepath.openat2_status()["mode"], "walk" if env == "0" else status["mode"])

    @unittest.skipUnless(os.path.exists("/proc/self/exe"), "/proc")
    def test_the_magic_link_of_a_process_gives_its_running_inode(self):
        got = safepath.open_source(f"/proc/{os.getpid()}/exe")
        self.assertIsNotNone(got)
        os.close(got[0])
        self.assertEqual((got[1].st_dev, got[1].st_ino), (os.stat(sys.executable).st_dev,
                                                          os.stat(sys.executable).st_ino))
        self.assertIsNone(safepath.open_source("/proc/1/../etc/shadow"))


class QuarantineByDescriptor(Isolated):

    def test_quarantine_of_a_fifo_or_a_device_link_neither_hangs_nor_copies(self):
        w = FifoWriter(os.path.join(self.d, "drop"))
        self.addCleanup(w.release)
        done, q = in_thread(lambda: response.quarantine_file(os.path.join(self.d, "drop")))
        self.assertTrue(done)
        self.assertIsNone(q)
        self.assertTrue(os.path.lexists(os.path.join(self.d, "drop")))
        self.assertFalse(w.opened.wait(0.2))
        # un enlace (a /dev/zero) sale él mismo, como enlace: su destino nunca se abre (revisión de la pista)
        os.symlink("/dev/zero", os.path.join(self.d, "zero"))
        done, q = in_thread(lambda: response.quarantine_file(os.path.join(self.d, "zero")))
        self.assertTrue(done)
        self.assertEqual(q.how, "link")
        self.assertFalse(os.path.lexists(os.path.join(self.d, "zero")))
        self.assertEqual([i.get("link") for i in response.list_quarantine()], ["/dev/zero"])

    def test_what_leaves_its_place_is_the_inode_that_was_copied(self):
        p = self.file("dropper", b"v1")
        real_unlink = safepath.unlink

        def swapped(path, expect=None):   # entre copiar y quitarlo, el atacante pone otro fichero en su lugar
            os.unlink(path)
            with open(path, "wb") as f:
                f.write(b"v2 del atacante")
            return real_unlink(path, expect=expect)
        with mock.patch.object(safepath, "unlink", swapped):
            q = response.quarantine_file(p)
        self.assertEqual(Path(q).read_bytes(), b"v1")
        self.assertEqual(Path(p).read_bytes(), b"v2 del atacante")   # no se borró lo que no se copió

    def test_restore_from_the_vault_with_a_fifo_in_place_does_not_hang(self):
        """03-H4: `_restore_from_vault` hacía `open(path).read()` de lo que hay ahora: con un FIFO, para siempre."""
        p = self.file("home/u/.bashrc", b"bueno\n")
        response.backup_critical({"user_shell_init": [p]})
        os.unlink(p)
        w = FifoWriter(p)
        self.addCleanup(w.release)
        with mock.patch.object(response, "_sealed_files", lambda: None):
            done, out = in_thread(lambda: response._restore_from_vault("user_shell_init", only=p))
        self.assertTrue(done, "se colgó en el FIFO")
        self.assertFalse(w.opened.wait(0.2))
        self.assertEqual(Path(p).read_bytes(), b"bueno\n")            # el bueno, de vuelta, en lugar del FIFO
        self.assertIn("1", out)

    def test_restore_leaves_an_intact_file_alone(self):
        p = self.file("etc/sudoers", b"root ALL=(ALL) ALL\n")
        response.backup_critical({"sudoers": [p]})
        ino = os.stat(p).st_ino
        with mock.patch.object(response, "_sealed_files", lambda: None):
            out = response._restore_from_vault("sudoers", only=p)
        self.assertIn("coincide", out)
        self.assertEqual(os.stat(p).st_ino, ino)

    def test_the_container_layer_copy_never_opens_what_is_not_a_file(self):
        """Con CAP_MKNOD, un proceso del contenedor deja un dispositivo con el nombre de lo que ejecutó; root en el
        host lo abría. Aquí, sin ser root, un FIFO hace de dispositivo."""
        upper = os.path.join(self.d, "upper")
        os.makedirs(os.path.join(upper, "tmp"))
        w = FifoWriter(os.path.join(upper, "tmp", "xmrig"))
        self.addCleanup(w.release)
        self.assertIsNone(containers.open_in_layer(upper, "/tmp/xmrig"))
        self.assertFalse(w.opened.wait(0.2))

    @unittest.skipUnless(LINUX and os.path.exists("/proc/self/exe"), "/proc/<pid>/exe")
    def test_kill_and_quarantine_keeps_the_running_program_and_leaves_a_swapped_path(self):
        """03-H4 (TOCTOU entre readlink y open) + 03-H12: la evidencia es el inodo que corre; la ruta cambiada no se
        borra; y solo muere el proceso retenido (pid + nacimiento), no todos los de ese programa."""
        exe = os.path.join(self.d, "dropper")
        if not tiny_elf(exe):
            self.skipTest("sin ELF de prueba para esta arquitectura")
        held = subprocess.Popen([exe])
        other = subprocess.Popen([exe])
        self.addCleanup(lambda: [p.kill() for p in (held, other)])
        time.sleep(0.2)
        self.assertIsNone(held.poll())
        original = hashlib.sha256(Path(exe).read_bytes()).hexdigest()
        os.unlink(exe)
        with open(exe, "wb") as f:
            f.write(b"lo que puso el atacante")
        finding = {"kind": "processes", "sev": "high", "detail": "x",
                   "target": {"exe": exe, "pids": [held.pid], "births": {str(held.pid): procsig.birth_of(held.pid)}}}
        out = response._kill_and_quarantine(finding)
        self.assertEqual(held.wait(5), -signal.SIGKILL)
        self.assertIsNone(other.poll())                                # el otro proceso del mismo programa, vivo
        self.assertEqual(Path(exe).read_bytes(), b"lo que puso el atacante")
        q = [m for m in self.manifest().values() if m.get("quarantined_from") == exe]
        self.assertEqual(q[0]["sha256"], original)
        self.assertTrue(q[0].get("copy"))
        self.assertIn("1 proceso", out)


class WatchedFingerprint(Isolated):
    """03-H15 (último punto): `arx learn` leía los ficheros vigilados con Path.read_text()."""

    def test_a_fifo_as_authorized_keys_does_not_hang_the_fingerprint(self):
        w = FifoWriter(os.path.join(self.d, "authorized_keys"))
        self.addCleanup(w.release)
        done, out = in_thread(lambda: baseline._hash_files([os.path.join(self.d, "authorized_keys")]))
        self.assertTrue(done)
        self.assertIsNone(out)
        self.assertFalse(w.opened.wait(0.2))

    def test_the_fingerprint_text_is_what_read_text_gave(self):
        p = self.file("crontab", b"a\r\nb\rc\n\xff\n")
        os.symlink(p, os.path.join(self.d, "via-link"))   # un enlace del último tramo se sigue, como antes
        for path in (p, os.path.join(self.d, "via-link")):
            self.assertEqual(baseline._read_watched(path), Path(p).read_text(errors="replace"))


# ── 03-H11 · el vault no llena el disco ──────────────────────────────────────────────────────────────────────────
class VaultLimits(Isolated):
    # 0.1.2 · límites (L4-6): donde se puede, lo que no cabe en el vault ahora se MUEVE sin copiar (mismo sistema de
    # ficheros); estas pruebas son de lo que queda cuando no se puede (otro sistema de ficheros sin reflink, una raíz
    # de montaje que escribe otro): la neutralización en su sitio. Lo movido: test_0112_lim_varios_vault.
    def setUp(self):
        super().setUp()
        p = mock.patch.object(response, "_move_without_copy", lambda *a, **k: None)
        p.start()
        self.addCleanup(p.stop)


    def set_cfg(self, **vault):
        config.write_json(config.config_path(), {"vault": vault})

    def test_a_sparse_file_keeps_its_holes_and_its_true_hash(self):
        p = os.path.join(self.d, "sparse")
        with open(p, "wb") as f:
            f.write(b"\x7fELF" + b"A" * 4092)
            f.seek(48 << 20)
            f.write(b"fin")
        whole = hashlib.sha256(Path(p).read_bytes()).hexdigest()
        q = response.quarantine_file(p, remove=False)
        st = os.stat(q)
        self.assertEqual(st.st_size, (48 << 20) + 3)
        self.assertLess(st.st_blocks * 512, 4 << 20)                  # los huecos no ocupan disco en el vault
        m = self.manifest()[q]
        self.assertEqual(m["sha256"], whole)
        self.assertEqual(hashlib.sha256(Path(q).read_bytes()).hexdigest(), whole)

    def test_above_the_per_file_limit_only_the_hash_and_what_had_to_go_is_neutralized(self):
        self.set_cfg(max_file_mb=1)
        data = os.urandom(2 << 20)
        p = self.file("grande", data, 0o755)
        self.assertIsNone(response.quarantine_file(p, remove=False))   # solo evidencia: su hash, nada se toca
        self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o755)
        q = response.quarantine_file(p)                                 # había que retirarlo: no cabe → neutralizado
        self.assertEqual(q.how, "neutralized")
        self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0)           # ni se ejecuta ni se lee
        item = next(i for i in response.list_quarantine() if i.get("neutralized"))
        m = self.manifest()[str(q)]                     # el hash entero (en streaming, con tope de CPU) y su cabeza
        self.assertEqual(m["head_sha256"], hashlib.sha256(data[:1 << 20]).hexdigest())
        self.assertEqual(item["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual([u["kind"] for u in response.undoable()], ["quarantine"])
        self.assertTrue(response.restore_quarantined(item["id"]).startswith("restaurado"))
        self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o755)       # arx restore le devuelve su modo
        self.assertFalse(any(n.startswith("q-") for n in os.listdir(response._vault_dir())))

    def test_the_quota_counts_and_stops_copies_but_never_the_backups(self):
        self.set_cfg(quota_mb=64)
        with mock.patch.object(response, "vault_usage", lambda fresh=False: 64 << 20):
            p = self.file("otro", b"x" * 100, 0o755)
            self.assertEqual(response.quarantine_file(p).how, "neutralized")   # nada que rotar: en su sitio, inerte
            crit = self.file("etc/passwd", b"root:x:0:0\n")
            self.assertEqual(response.backup_critical({"passwd": [crit]}), 1)   # la copia buena siempre cabe

    def test_the_same_content_is_kept_once(self):
        a, b = self.file("a", b"mismo binario" * 1000), self.file("b", b"mismo binario" * 1000)
        qa, qb = response.quarantine_file(a), response.quarantine_file(b)
        self.assertEqual(os.stat(qa).st_ino, os.stat(qb).st_ino)
        self.assertEqual(os.stat(qa).st_nlink, 2)
        self.assertTrue(response.restore_quarantined(os.path.basename(qa)).startswith("restaurado"))
        self.assertEqual(Path(qb).read_bytes(), b"mismo binario" * 1000)   # la otra entrada, intacta
        self.assertEqual(Path(a).read_bytes(), b"mismo binario" * 1000)

    def test_a_huge_backup_is_not_read_into_memory(self):
        self.set_cfg(max_file_mb=1)
        p = self.file("home/u/.bashrc", b"x" * (2 << 20))
        self.assertIsNone(response._read_for_vault(p))

    def test_the_intrusion_sweep_is_bounded_and_says_what_it_left(self):
        self.set_cfg(max_file_mb=1)
        tmp = os.path.join(self.d, "tmp")
        small = [self.file(f"tmp/d{i}", b"#!/bin/sh\necho " + bytes([65 + i]) * 8, 0o755) for i in range(3)]
        big = self.file("tmp/big", b"\x7fELF" + os.urandom(2 << 20), 0o755)
        import pwd
        me = pwd.getpwuid(os.stat(big).st_uid).pw_name
        with mock.patch.object(intrusion, "_WRITABLE_PLACES", (tmp + "/",)), \
                mock.patch.object(intrusion, "_actor_owns_dropper", lambda path, user: True), \
                mock.patch.object(intrusion, "SWEEP_KEEP_MAX", 2):
            out = intrusion._sweep_drops(me, ran={small[2]})
        self.assertFalse(os.path.exists(small[2]))                       # lo que se ejecutó, primero
        self.assertEqual(sum(not os.path.exists(p) for p in small), 2)   # como mucho SWEEP_KEEP_MAX copias
        for p in [big] + [p for p in small if os.path.exists(p)]:      # lo demás, inerte en su sitio y con su hash
            self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0, p)
        self.assertTrue(any("neutralizaron" in x and "big" in x for x in out), out)
        self.assertEqual(len([i for i in response.list_quarantine() if i.get("neutralized")]), 2)


# ── 03-H10 · lo retenido no lo reanuda un kill -CONT ─────────────────────────────────────────────────────────────
class HeldInTheFreezer(Isolated):
    """El congelador con un árbol de cgroups de mentira (un directorio): la zona de retención, sus celdas y sus
    ficheros `cgroup.freeze`/`cgroup.procs`. Lo que de verdad hace el núcleo, en `FreezerForReal`."""
    AREA = "arxconfine.slice/arxhold.service"

    def setUp(self):
        super().setUp()
        self.events = []
        self.cg = os.path.join(self.d, "cgroup")
        os.makedirs(os.path.join(self.cg, self.AREA))
        self.where = {}   # pid → cgroup (lo que leería /proc/<pid>/cgroup)
        for obj, name, value in (
                (response, "CGROUP_FS", self.cg),
                (freezer, "kernel_set", _fakecgroup.kernel_set),
                (response, "_is_linux_root", lambda: True),
                (response, "_can_freeze", lambda: True),
                (response, "_is_own_process", lambda pid: False),
                (response, "_hold_area", lambda: self.AREA),
                (response, "_ours_frozen_path", lambda path: path.startswith(self.AREA + "/")),
                (response, "_move_into", self.move_into),
                (response, "_cgroup_of", lambda pid: self.where.get(pid, "user.slice/user-1000.slice/session-3.scope")),
                (response, "_signal", lambda pid, sig, **k: self.events.append(("sig", pid, sig)) or True),
                (response, "_brake_thaw", lambda pids, births=None: None),
                (procsig, "birth_of", lambda pid: 777)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        from arx.modules import execwatch
        p = mock.patch.object(execwatch, "freeze_family", lambda pid: [])
        p.start()
        self.addCleanup(p.stop)

    def move_into(self, cell, pid, birth):
        if birth != 777:
            return None
        origin = self.where.get(pid, "user.slice/user-1000.slice/session-3.scope")
        self.where[pid] = cell
        self.events.append(("move", cell, pid))
        return origin

    def frozen(self, cell):
        return Path(self.cg, cell, "cgroup.freeze").read_text().strip()

    def miner(self, pid=4194405):
        return {"kind": "cryptominer", "sev": "crit", "detail": "xmrig", "fp_key": f"cryptominer|/tmp/x|{pid}",
                "target": {"exe": "/tmp/x", "pids": [pid], "births": {str(pid): 777}}}

    def test_a_held_suspension_goes_to_a_frozen_cell_and_undo_thaws_it_first(self):
        with mock.patch.object(response, "quarantine_file", lambda *a, **k: None):
            status, revert = response._contain_fileless(self.miner()["target"], self.miner())
        cell = revert["frozen"][0]
        self.assertTrue(cell.startswith(self.AREA + "/h-4194405-777-"))
        self.assertEqual(self.frozen(cell), "1")
        self.assertEqual(revert["origins"], {"4194405": "user.slice/user-1000.slice/session-3.scope"})
        self.assertIn("kill -CONT", status)
        self.events.clear()
        self.assertTrue(response._apply_revert(revert))
        self.assertEqual(self.frozen(cell), "0")
        self.assertEqual(self.events, [("sig", 4194405, signal.SIGCONT)])

    def test_each_hold_has_its_own_cell(self):
        with mock.patch.object(response, "quarantine_file", lambda *a, **k: None):
            _s, r1 = response._contain_fileless(self.miner(4194405)["target"], self.miner(4194405))
            _s, r2 = response._contain_fileless(self.miner(4194406)["target"], self.miner(4194406))
        self.assertNotEqual(r1["frozen"], r2["frozen"])
        response._apply_revert(r1)                                      # deshacer uno no descongela el otro
        self.assertEqual(self.frozen(r2["frozen"][0]), "1")

    def test_the_cell_is_frozen_before_anyone_enters(self):
        seen = []
        real = self.move_into
        with mock.patch.object(response, "_move_into",
                               lambda cell, pid, b: seen.append(self.frozen(cell)) or real(cell, pid, b)):
            response._freeze_held({"tool": "sigstop", "pids": [4194405], "births": {"4194405": 777}})
        self.assertEqual(seen, ["1"])

    def test_only_the_pids_that_entered_are_held_and_a_wrong_birth_is_not(self):
        revert = {"tool": "sigstop", "pids": [4194405, 4194406], "births": {"4194405": 777, "4194406": 1}}
        self.assertTrue(response._freeze_held(revert))
        self.assertEqual(sorted(revert["origins"]), ["4194405"])            # 4194406 era otro: ni entra ni se retiene

    def test_nobody_entered_no_cell_is_kept(self):
        dropped = []
        revert = {"tool": "sigstop", "pids": [4194405], "births": {"4194405": 1}}
        with mock.patch.object(response, "_drop_cell", dropped.append):
            self.assertEqual(response._freeze_held(revert), [])
        self.assertNotIn("frozen", revert)
        self.assertEqual(len(dropped), 1)                                # la celda vacía se quita (rmdir)

    def test_a_suspension_that_is_not_held_is_not_frozen(self):
        f = {**self.miner(), "sev": "med", "target": {**self.miner()["target"], "heuristic": True}}
        with mock.patch.object(response, "quarantine_file", lambda *a, **k: None):
            _status, revert = response._contain_fileless(f["target"], f)
        self.assertNotIn("frozen", revert)

    def test_a_frozen_process_that_got_sigcont_is_still_held_and_not_reapplied(self):
        """Tras un SIGCONT, un proceso congelado ya no sale como «T» (está en el congelador, «S»): 0.1.1.1 lo daba por
        reanudado en cada barrido."""
        from arx.modules import execwatch
        with mock.patch.object(response, "quarantine_file", lambda *a, **k: None):
            _s, revert = response._contain_fileless(self.miner()["target"], self.miner())
        later = response._now() + timedelta(minutes=61)
        with mock.patch.object(execwatch, "_stat", lambda pid: (1, 777)), \
                mock.patch.object(response, "_proc_state", lambda pid: "S"):
            self.assertEqual(response.expire_blocks(now=later), [])        # retenido (y no «reanudado»)
            self.assertTrue(response._load_blocks()[0]["held_at"])
            self.events.clear()
            response.expire_blocks(now=later + timedelta(minutes=5))
        self.assertFalse(any(e[0] == "sig" for e in self.events))
        self.assertFalse(any(r.get("kind") == "hold_reapplied" for r in self.records))

    def test_a_held_process_from_an_older_version_goes_to_the_freezer_when_it_is_held(self):
        from arx.modules import execwatch
        revert = {"tool": "sigstop", "exe": "/tmp/x", "pids": [4194405], "pid_only": True, "births": {"4194405": 777}}
        response.register_block(self.miner(), revert)
        later = response._now() + timedelta(minutes=61)
        with mock.patch.object(execwatch, "_stat", lambda pid: (1, 777)), \
                mock.patch.object(response, "_proc_state", lambda pid: "T"):
            response.expire_blocks(now=later)
        self.assertTrue(response._load_blocks()[0]["revert"]["frozen"][0].startswith(self.AREA + "/h-4194405-"))

    def test_only_an_arx_scope_of_the_system_root_is_ever_frozen_or_thawed(self):
        real = HeldInTheFreezer._real_ours
        with mock.patch("arx.modules.provenance.system_root", lambda: ""):
            # un usuario se fabrica «arxconfine.slice» dentro de su parte delegada: es suyo, lo podría descongelar
            self.assertFalse(real("user.slice/user-1000.slice/user@1000.service/arxconfine.slice/x.scope"))
            self.assertFalse(real("arxconfine.slice/../system.slice/sshd.service"))
            self.assertFalse(real("system.slice/sshd.service"))


HeldInTheFreezer._real_ours = staticmethod(getattr(response, "_ours_frozen_path", lambda p: True))


@unittest.skipUnless(LINUX and hasattr(os, "geteuid") and os.geteuid() == 0 and os.path.isdir("/run/systemd/system")
                     and shutil.which("busctl") and os.path.exists("/sys/fs/cgroup/cgroup.controllers"),
                     "lab de campo: root, systemd y cgroup v2 de verdad")
class FreezerForReal(Isolated):
    """Lab (integrador, como root en una VM de campo): un bucle que gasta CPU, retenido; su misma cuenta le manda
    SIGCONT; no vuelve a correr. `arx undo` (la reversión) lo suelta."""

    def utime(self, pid):
        with open(f"/proc/{pid}/stat") as f:
            return int(f.read().rsplit(")", 1)[1].split()[11])

    def test_kill_cont_does_not_resume_a_held_process(self):
        busy = subprocess.Popen([sys.executable, "-c", "while True: pass"])
        self.addCleanup(busy.kill)
        time.sleep(0.3)
        birth = procsig.birth_of(busy.pid)
        self.assertTrue(procsig.send(busy.pid, signal.SIGSTOP, birth=birth))
        revert = {"tool": "sigstop", "exe": os.path.realpath(sys.executable), "pids": [busy.pid], "pid_only": True,
                  "births": {str(busy.pid): birth}}
        self.assertTrue(response._freeze_held(revert))
        os.kill(busy.pid, signal.SIGCONT)                 # lo que haría la misma cuenta
        time.sleep(0.3)
        before = self.utime(busy.pid)
        time.sleep(1.0)
        self.assertEqual(self.utime(busy.pid), before)     # congelado: ni un tick más
        self.assertTrue(response._pid_held(busy.pid, revert))
        origin = revert["origins"][str(busy.pid)]
        self.assertTrue(response._apply_revert(revert))
        time.sleep(1.0)
        self.assertGreater(self.utime(busy.pid), before)
        self.assertEqual(response._cgroup_of(busy.pid), origin)   # de vuelta a su cgroup (revisión de la pista)

    def test_a_zombie_among_the_held_does_not_defeat_the_freezer(self):
        """Revisión de la pista: la cuenta mata a uno de sus procesos parados y no lo recoge; el zombi conserva su cgroup
        y systemd no lo movía: se esperaban 2 s y no se congelaba nada. El zombi no entra; los demás, sí y al momento."""
        code = ("import os, sys, time\nkids = []\nfor _ in range(2):\n    p = os.fork()\n    if p == 0:\n"
                "        while True: pass\n    kids.append(p)\nprint(*kids, flush=True)\ntime.sleep(60)\n")
        parent = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)
        self.addCleanup(parent.kill)
        m1, m2 = map(int, parent.stdout.readline().split())
        self.addCleanup(lambda: [self._kill(p) for p in (m1, m2)])
        births = {str(p): procsig.birth_of(p) for p in (m1, m2)}
        for p in (m1, m2):
            self.assertTrue(procsig.send(p, signal.SIGSTOP, birth=births[str(p)]))
        os.kill(m1, signal.SIGKILL)                          # su padre no lo recoge: zombi
        time.sleep(0.2)
        self.assertEqual(response._proc_state(m1), "Z")
        revert = {"tool": "sigstop", "exe": "x", "pids": [m1, m2], "pid_only": True, "births": births}
        t0 = time.monotonic()
        self.assertTrue(response._freeze_held(revert))
        self.assertLess(time.monotonic() - t0, 1.0)
        self.assertEqual(sorted(revert["origins"]), [str(m2)])
        os.kill(m2, signal.SIGCONT)
        time.sleep(0.3)
        before = self.utime(m2)
        time.sleep(1.0)
        self.assertEqual(self.utime(m2), before)
        response._apply_revert(revert)

    @staticmethod
    def _kill(pid):
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


# ── 03-H12 · nunca «todos los de un programa» compartido, del sistema o de Arx ──────────────────────────────────
class ConcreteProcesses(Isolated):

    def setUp(self):
        super().setUp()
        self.sent = []
        for obj, name, value in ((response, "_is_linux_root", lambda: True),
                                 (response, "_can_confine", lambda: False),
                                 (response, "_can_freeze", lambda: False),
                                 (response, "_signal", lambda pid, sig, **k: self.sent.append((pid, sig, k)) or True),
                                 (response, "end", lambda who: [self.sent.append((p, signal.SIGKILL, k)) or p
                                                                for p, k in who.items()]),
                                 # fusión con contención-identidad: shared_exe es procid.shared (lo puso root donde solo
                                 # root escribe); aquí los binarios del sistema de la prueba no existen en el disco
                                 (procid, "trusted_file", _system_binary_is_trusted)):
            p = mock.patch.object(obj, name, value, create=True)
            p.start()
            self.addCleanup(p.stop)

    def exe(self, exe, **target):
        return {"kind": "executables", "sev": "high", "detail": f"nuevo: {exe}", "set": "executables", "item": exe,
                "harm": [tr("static analysis flagged it"), tr("runs from a temporary directory")],
                "target": {"exe": exe, **target}}

    def test_a_shared_program_is_never_suspended_by_its_name(self):
        """`sshd-session` y `python3.12` no están en _PROTECTED_EXES: con 0.1.1.1 se paraban todas las sesiones SSH."""
        for exe in ("/usr/lib/openssh/sshd-session", "/usr/bin/python3.12", "/usr/bin/bash"):
            with mock.patch.object(response, "_pids_for_exe", lambda e, births=None: [4194407, 4194408]):
                status, revert = response._execute_tier1(self.exe(exe))
            self.assertIsNone(revert, exe)
            # fusión con contención-identidad: sshd-session del sistema es ya un demonio protegido por su identidad
            # («proceso crítico»); bash y python3.12, programas compartidos. Ninguno se suspende por su nombre
            self.assertRegex(status, "programa compartido|proceso crítico", exe)
        self.assertEqual(self.sent, [])

    def test_arx_itself_is_never_among_them(self):
        with mock.patch.object(response, "_pids_for_exe", lambda e, births=None: [4194407, 4194410]), \
                mock.patch.object(response, "_is_own_process", lambda pid: pid == 4194410):
            _status, revert = response._execute_tier1(self.exe("/tmp/.x/miner"))
        self.assertEqual([p for p, _s, _k in self.sent], [4194407])
        self.assertEqual(revert["pids"], [4194407])

    def test_a_system_program_is_not_suspended_all_at_once(self):
        with mock.patch.object(response, "_pids_for_exe", lambda e, births=None: [4194407, 4194408]), \
                mock.patch.object(response, "_packaged", lambda exe, *_pid: True):
            status, revert = response._execute_tier1(self.exe("/usr/local/bin/tool"))
        self.assertIsNone(revert)
        self.assertEqual(self.sent, [])
        self.assertIn("directorio del sistema", status)

    def test_an_unpackaged_system_binary_with_strong_harm_and_no_confinement_is_suspended_by_pid(self):
        """Revisión de la pista: sin confinamiento posible, solo avisar dejaba corriendo un binario de ningún paquete que
        el análisis estático señaló. Se suspenden los procesos vistos (pid + nacimiento), no «todos a partir de ahora»."""
        def pids(e, births=None):
            births.update({4194407: 5, 4194408: 6})
            return [4194407, 4194408]
        with mock.patch.object(response, "_pids_for_exe", pids), \
                mock.patch.object(response, "_packaged", lambda exe, *_pid: False):
            status, revert = response._execute_tier1(self.exe("/usr/local/bin/tool"))
        self.assertEqual(sorted(p for p, _s, _k in self.sent), [4194407, 4194408])
        self.assertEqual((revert["pids"], revert["births"], revert["pid_only"]), ([4194407, 4194408], {"4194407": 5, "4194408": 6},
                                                                                  True))
        self.assertIn("uno a uno", status)

    def test_the_processes_of_the_finding_and_only_those(self):
        f = self.exe("/usr/bin/python3.12", pids=[4194409], births={"4194409": 55})
        with mock.patch.object(response, "_pids_for_exe", side_effect=AssertionError("todos los de ese programa")):
            _status, revert = response._execute_tier1(f)
        self.assertEqual([(p, k) for p, _s, k in self.sent], [(4194409, {"exe": "/usr/bin/python3.12", "birth": 55})])
        self.assertEqual((revert["pids"], revert["births"], revert["pid_only"]), ([4194409], {"4194409": 55}, True))

    def test_ending_what_was_held_ends_those_processes_only(self):
        f = {"kind": "processes", "sev": "high", "detail": "x",
             "target": {"exe": "/usr/bin/bash", "pids": [4194409], "births": {"4194409": 55}}}
        with mock.patch.object(response, "_pids_for_exe", side_effect=AssertionError("todas las bash")), \
                mock.patch.object(response, "quarantine_file", lambda *a, **k: None):
            out = response._kill_and_quarantine(f)
        self.assertEqual([(p, s) for p, s, _k in self.sent], [(4194409, signal.SIGKILL)])
        self.assertIn("1 proceso", out)
        self.sent.clear()
        out = response._kill_and_quarantine({**f, "target": {"exe": "/usr/bin/bash"}})
        self.assertEqual(self.sent, [])
        self.assertIn("compartido o del sistema", out)

    def test_the_pending_decision_of_a_held_process_carries_its_births(self):
        response._hold_pending({"sev": "high", "detail": "x", "fp": "abc",
                                "revert": {"tool": "sigstop", "exe": "/tmp/x", "pids": [4194409], "births": {"4194409": 55}}})
        self.assertEqual(response._load_pending()[0]["target"]["births"], {"4194409": 55})

    def test_new_processes_of_a_system_program_are_not_added_to_a_suspension(self):
        blk = {"fp": "f", "revert": {"tool": "sigstop", "exe": "/usr/local/bin/tool", "pids": [1]}}
        with mock.patch.object(response, "_pids_for_exe", side_effect=AssertionError("extendido")):
            self.assertEqual(response._extend_containment(blk), 0)


# ── 03-H15 · incoherencias menores ───────────────────────────────────────────────────────────────────────────────
def systemd_unescape(word: str) -> str:
    """Lo que systemd hace con un argumento de una línea Exec*= (systemd.syntax(7)): `\\\\` → `\\`, `\\xNN` → el byte,
    `%%` → `%`. Solo lo que importa aquí."""
    out, i = [], 0
    while i < len(word):
        c = word[i]
        if c == "\\" and word[i + 1] == "\\":
            out.append("\\")
            i += 2
        elif c == "\\" and word[i + 1] == "x":
            out.append(chr(int(word[i + 2:i + 4], 16)))
            i += 4
        elif c == "%" and word[i + 1] == "%":
            out.append("%")
            i += 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


class MinorIncoherences(Isolated):

    def test_the_dropin_keeps_an_escaped_unit_cgroup_as_it_is(self):
        path = "system.slice/system-openvpn\\x2dclient.slice/openvpn-client@mi\\x2dvpn.service"
        d = os.path.join(self.d, "systemd")
        written = {}
        with mock.patch.object(response, "_systemd_nftset", lambda: False), \
                mock.patch.object(response, "_SYSTEMD_DIR", d), \
                mock.patch.object(response.subprocess, "run", lambda *a, **k: None), \
                mock.patch("arx.modules.integrity.register_own", lambda t, text: written.update(text=text)):
            response._pin_confinement("openvpn-client@mi\\x2dvpn.service", path, "confined3")
        line = next(x for x in written["text"].splitlines() if x.startswith("ExecStartPre="))
        arg = line.split("'")[1]                                   # '{ "…" }'
        self.assertEqual(systemd_unescape(arg), f'{{ "{path}" }}')   # nft recibe el cgroup que existe
        self.assertNotEqual(systemd_unescape(f'{{ "{path}" }}'), f'{{ "{path}" }}')   # sin escapar: otro cgroup

    def test_syn_cookies_are_writable_by_the_unit_and_a_failure_is_a_proposal(self):
        text = service.unit_text("/usr/bin/arx")
        self.assertIn("ReadOnlyPaths=-/proc/scsi /proc/sys", text)
        # 0.1.2 · lim-red (revisión, ronda 2): el directorio, no el fichero (SELinux en Fedora 44: 226/NAMESPACE)
        self.assertIn("ReadWritePaths=-/proc/sys/net/ipv4\n", text)
        self.assertNotIn("ReadWritePaths=-/proc/sys/net/ipv4/tcp_syncookies", text)
        ro = os.path.join(self.d, "ro")
        os.makedirs(ro)
        os.chmod(ro, 0o500)
        self.addCleanup(os.chmod, ro, 0o700)
        if os.access(ro, os.W_OK):
            self.skipTest("como root todo se puede escribir")
        with mock.patch.object(response, "SYNCOOKIES", os.path.join(ro, "tcp_syncookies")):
            status, _ = response._flood_response({"kind": "flood"}, {"what": "syn", "syncookies": 0}, {})
        self.assertIn("sysctl -w net.ipv4.tcp_syncookies=1", status)

    def test_the_gate_stops_by_pidfd_and_birth_not_by_pid_number(self):
        sent = []
        with mock.patch.object(procsig, "send", lambda pid, sig, **k: sent.append((pid, sig, k)) or True), \
                mock.patch.object(gate.os, "kill", side_effect=AssertionError("os.kill por número")), \
                mock.patch.object(gate, "_start_of", lambda pid: 555):
            self.assertTrue(gate._sigstop(4194405))
            self.assertTrue(gate._sigstop(4194405, 777))
            gate._sigcont(4194405, 777)
        self.assertEqual(sent, [(4194405, signal.SIGSTOP, {"birth": 555}), (4194405, signal.SIGSTOP, {"birth": 777}),
                                (4194405, signal.SIGCONT, {"birth": 777})])
        with mock.patch.object(gate, "_start_of", lambda pid: None):
            self.assertFalse(gate._sigstop(4194405))                   # ya no existe: nada

    def test_a_pid_reused_after_the_event_is_not_stopped(self):
        """El evento vio al proceso nacido en 555; cuando llega la señal, ese número es de otro (nacido en 900)."""
        with mock.patch.object(procsig, "birth_of", lambda pid: 900), \
                mock.patch.object(gate.os, "kill", side_effect=AssertionError("señal al proceso equivocado")), \
                mock.patch.dict(os.environ, {"ARX_PIDFD": "0"}):
            self.assertFalse(gate._sigstop(4194405, 555))

    def test_expire_blocks_reverts_outside_the_state_lock(self):
        """vulns.rollback puede tardar 1800 s: con el cerrojo tomado, nadie más podía tocar el estado."""
        import fcntl
        response.register_block({"kind": "vuln_fixable", "detail": "pkg"}, {"tool": "pkg_rollback", "versions": {}},
                                ttl_min=1)
        seen = {}

        def revert(rv):
            fd = os.open(config.state_dir() / ".state.lock", os.O_RDONLY | os.O_CREAT, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                seen["free"] = True
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                seen["free"] = False
            finally:
                os.close(fd)
            return "ok"
        with mock.patch.object(response, "_is_linux_root", lambda: True), \
                mock.patch.object(response, "_apply_revert", revert):
            out = response.expire_blocks(now=response._now() + timedelta(minutes=5))
        self.assertEqual(len(out), 1)
        self.assertTrue(seen["free"], "la reversión corrió con el cerrojo del estado tomado")

    def test_expiry_does_not_revert_an_element_another_block_took_meanwhile(self):
        f = {"kind": "port_scan", "detail": "scan", "target": {"ip": "198.51.100.7"}}
        response.register_block(f, {"tool": "nft_ip", "ip": "198.51.100.7"}, ttl_min=1)
        reverted = []
        real_save = response._save_blocks

        def save_then_reblock(blocks):   # entre guardar y revertir, la misma IP vuelve a bloquearse
            real_save(blocks)
            if not blocks:
                real_save([{"fp": "otro", "revert": {"tool": "nft_ip", "ip": "198.51.100.7"},
                            "expires_at": response._iso(response._now() + timedelta(hours=6))}])
        with mock.patch.object(response, "_is_linux_root", lambda: True), \
                mock.patch.object(response, "_save_blocks", save_then_reblock), \
                mock.patch.object(response, "_apply_revert", lambda rv: reverted.append(rv) or "ok"):
            response.expire_blocks(now=response._now() + timedelta(minutes=5))
        self.assertEqual(reverted, [])


class ConfigKeys(unittest.TestCase):
    def test_the_vault_limits_are_config_keys_with_bounds(self):
        from arx.modules import config_cli
        s = config_cli._schema()
        self.assertEqual((s["vault.quota_mb"]["default"], s["vault.max_file_mb"]["default"]), (2048, 64))
        self.assertEqual(response._vault_limits({"vault": {"quota_mb": 1, "max_file_mb": 99999}}),
                         (64 << 20, 1024 << 20))
        self.assertEqual(response._vault_limits({"vault": {"quota_mb": "x"}}), (2048 << 20, 64 << 20))


if __name__ == "__main__":
    unittest.main()
