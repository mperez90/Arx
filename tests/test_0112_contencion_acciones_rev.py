"""Arx 0.1.2 · pista contención-acciones, ronda de revisión (dos revisores independientes sobre dc82a8c).

Cada prueba reproduce lo que encontraron y falla con dc82a8c:

  1  un ENLACE plantado como persistencia (`*.wants/x.service → …`) ya no se quitaba: open_regular lo rechazaba;
  2  el tope por tamaño lógico: `truncate -s 65M` (4 KiB de verdad) dejaba en su sitio una webshell o un dropper;
     lo que de verdad no cabe se neutraliza (sin permisos y de root, reversible); respaldo por bloques;
  3  restaurar un grupo entero convertía en ficheros los enlaces de root intactos (authselect, *.wants);
  4  `shared_exe` por nombre: un dropper /tmp/.x/bash, /dev/shm/sleep, /tmp/.x/node quedaba intocable;
  5  el congelador (zombis, cada pid tras el traslado, celdas propias, vuelta al cgroup de origen): ver también
     test_0112_contencion_acciones.HeldInTheFreezer y FreezerForReal;
  6  la integridad, cegada por una cuenta sin privilegios (`x.wants → /proc`), y la huella siguiendo enlaces de usuario;
  7  un bucle de enlaces de root tumbaba `learn --seal` (RecursionError);
  8  cuota: rotar copias de solo evidencia para retirar lo que hay que retirar; `arx restore --forget`; aviso en doctor;
  9  `_keep_script` seguía un enlace absoluto de un contenedor hasta el / del host;
  10 mensajes y acciones (retenido sin congelador, reverse shell, «sha256 None», «terminar» con los pids del aviso).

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
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.i18n import tr  # noqa: E402
from arx.modules import baseline, integrity, procid, response, safepath  # noqa: E402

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
ROOT = hasattr(os, "geteuid") and os.geteuid() == 0


class Isolated(unittest.TestCase):
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.d, "state"),
                                         "ARX_CONFIG_DIR": os.path.join(self.d, "cfg")})
        p.start()
        self.addCleanup(p.stop)
        self.records = []
        for obj, name, value in ((response, "record", lambda e: self.records.append(e)),
                                 (response, "_sealed_files", lambda: None),
                                 (response, "_arx_own_paths", lambda: set()),
                                 (response, "note_own_write", lambda *a, **k: None)):
            r = mock.patch.object(obj, name, value)
            r.start()
            self.addCleanup(r.stop)
        if hasattr(response, "_usage"):
            response._usage.update(t=None, n=0)
            self.addCleanup(response._usage.update, t=None, n=0)

    def file(self, rel, data=b"x", mode=0o644):
        p = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)
        os.chmod(p, mode)
        if ACCOUNT is not None and not rel.startswith("etc/"):   # como root: lo de una cuenta, de una cuenta
            os.chown(p, ACCOUNT, ACCOUNT)
        return p

    def cfg(self, **vault):
        config.write_json(config.config_path(), {"vault": vault})

    def manifest(self):
        return config.read_json(response._vault_manifest_path(), {})


# ── 1 · un enlace plantado sale él mismo ─────────────────────────────────────────────────────────────────────────
class PlantedLinks(Isolated):

    def test_a_planted_wants_link_is_quarantined_as_a_link_and_restore_brings_it_back(self):
        unit = self.file("lib/debug-shell.service", b"[Service]\nExecStart=/bin/sh\n")
        wants = os.path.join(self.d, "systemd", "multi-user.target.wants")
        os.makedirs(wants)
        evil = os.path.join(wants, "debug-shell.service")
        os.symlink(unit, evil)
        out = response._restore_from_vault("systemd", only=evil)
        self.assertFalse(os.path.lexists(evil), out)                    # la persistencia, fuera
        self.assertEqual(Path(unit).read_bytes(), b"[Service]\nExecStart=/bin/sh\n")   # su destino, ni tocado
        item = response.list_quarantine()[0]
        self.assertEqual((item["origin"], item["link"]), (evil, unit))
        self.assertTrue(response.restore_quarantined(item["id"]).startswith("restaurado"))
        self.assertEqual(os.readlink(evil), unit)                       # vuelve como enlace

    def test_the_link_is_never_followed_to_quarantine_its_target(self):
        os.symlink("/etc/passwd", os.path.join(self.d, "ln"))
        q = response.quarantine_file(os.path.join(self.d, "ln"))
        self.assertEqual(q.how, "link")
        self.assertFalse(any(n.startswith("q-") for n in os.listdir(response._vault_dir())))   # ni una copia


# ── 2 · el tope cuenta lo que ocupa; lo que no cabe se neutraliza ────────────────────────────────────────────────
class RealBlocks(Isolated):
    # 0.1.2 · límites (L4-6): donde se puede, lo que no cabe en el vault ahora se MUEVE sin copiar (mismo sistema de
    # ficheros); estas pruebas son de lo que queda cuando no se puede (otro sistema de ficheros sin reflink, una raíz
    # de montaje que escribe otro): la neutralización en su sitio. Lo movido: test_0112_lim_varios_vault.
    def setUp(self):
        super().setUp()
        p = mock.patch.object(response, "_move_without_copy", lambda *a, **k: None)
        p.start()
        self.addCleanup(p.stop)


    def sparse(self, rel, head: bytes, logical: int, mode=0o755):
        p = self.file(rel, head, mode)
        os.truncate(p, logical)
        return p

    def test_a_webshell_fattened_with_a_hole_is_still_removed(self):
        """`truncate -s 65M` a una webshell con __halt_compiler(): 4 KiB de verdad, 65 MiB lógicos."""
        from arx.modules import webroots
        root = os.path.join(self.d, "www")
        p = self.sparse("www/uploads/s.php", b"<?php system($_GET['c']); __halt_compiler();", 65 << 20, 0o644)
        with mock.patch.object(webroots, "roots", lambda: [root]):
            status, _ = response._quarantine_webshell({"path": p, "root": root})
        self.assertFalse(os.path.exists(p), status)
        q = response.list_quarantine()[0]
        self.assertLess(os.stat(os.path.join(response._vault_dir(), q["id"])).st_blocks * 512, 1 << 20)

    def test_a_fattened_dropper_is_removed_and_ending_it_says_so(self):
        p = self.sparse("tmp/.x/xmrig", b"\x7fELF" + b"A" * 4000, 65 << 20)
        out = response._kill_and_quarantine({"kind": "processes", "target": {"exe": p, "pids": []}})
        self.assertFalse(os.path.exists(p), out)
        self.assertIn("cuarentena", out)

    def test_the_path_of_a_program_that_ended_in_its_container_is_not_the_hosts(self):
        p = self.sparse("opt/app/tool", b"\x7fELF" + b"A" * 400, 4096)
        for f in ({"container": {"name": "web1"}, "target": {"exe": p, "pids": []}},
                  {"target": {"exe": p, "pids": [], "container": {"name": "web1"}}}):
            out = response._kill_and_quarantine({"kind": "executables", **f})
            self.assertTrue(os.path.exists(p), out)
            self.assertIn("dentro del contenedor", out)
            self.assertNotIn("no se pudo", out)
        self.assertEqual(response.list_quarantine(), [])

    def test_what_really_does_not_fit_is_neutralized_reversibly_never_left_alive(self):
        self.cfg(max_file_mb=1)
        p = self.file("tmp/.x/big", b"\x7fELF" + os.urandom(2 << 20), 0o755)
        out = response._kill_and_quarantine({"kind": "processes", "target": {"exe": p, "pids": []}})
        self.assertTrue(os.path.exists(p))
        self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0)           # ni se ejecuta ni se lee
        self.assertIn(p, out)
        self.assertIn("sin permisos", out)
        item = next(i for i in response.list_quarantine() if i.get("neutralized"))
        self.assertTrue(response.restore_quarantined(item["id"]).startswith("restaurado"))
        self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o755)

    def test_a_file_of_the_account_with_other_hard_links_is_still_neutralized(self):
        """Tercera ronda (S-B): un `ln` ya no lo deja vivo (el modo es del inodo; este nombre, fuera)."""
        self.cfg(max_file_mb=1)
        p = self.file("tmp/big", os.urandom(2 << 20), 0o755)
        os.link(p, p + ".otro")
        self.assertEqual(response.quarantine_file(p).how, "neutralized")
        self.assertFalse(os.path.exists(p))
        self.assertEqual(stat.S_IMODE(os.stat(p + ".otro").st_mode), 0)

    def test_backups_are_streamed_and_intact_is_checked_past_64_mib(self):
        """Con `vault.max_file_mb` alto, el respaldo ya no se carga entero en memoria; y «intacto» mira todo el fichero,
        no solo los primeros MAX_HASH bytes."""
        self.cfg(max_file_mb=8)
        data = os.urandom(3 << 20)
        p = self.file("etc/grande.conf", data)
        with mock.patch.object(response, "VAULT_MEM_MAX", 1 << 20), \
                mock.patch.object(integrity, "MAX_HASH", 1 << 20):
            self.assertEqual(response.backup_critical({"grande": [p]}), 1)
            self.assertEqual(response._vault_state(p, self.manifest()[p], self.bak(p)), "intact")
            with open(p, "r+b") as f:                                    # cambia el último byte, pasado MAX_HASH
                f.seek(len(data) - 1)
                f.write(bytes([data[-1] ^ 1]))
            self.assertEqual(response._vault_state(p, self.manifest()[p], self.bak(p)), "changed")
            response._restore_from_vault("grande", only=p)
        self.assertEqual(Path(p).read_bytes(), data)

    def bak(self, p):
        return response._vault_dir() / f"{hashlib.sha1(p.encode()).hexdigest()[:12]}.bak"


# ── 3 · un enlace de root intacto no se convierte en fichero ─────────────────────────────────────────────────────
class IntactLinks(Isolated):

    def test_restoring_a_whole_group_leaves_authselect_links_alone(self):
        real = self.file("authselect/system-auth", b"auth required pam_unix.so\n")
        link = os.path.join(self.d, "pam.d", "system-auth")
        os.makedirs(os.path.dirname(link), mode=0o755)
        os.chmod(os.path.dirname(link), 0o755)    # un enlace solo es «de fiar» en un directorio que nadie más escribe
        os.symlink(real, link)
        sshd = self.file("pam.d/sshd", b"auth include system-auth\n")
        self.assertEqual(response.backup_critical({"pam": [link, sshd]}), 2)
        out = response._restore_from_vault("pam", current_files=[link, sshd])
        self.assertTrue(os.path.islink(link), out)                     # sigue siendo el enlace de authselect
        self.assertIn("coincide", out)

    def test_a_changed_root_link_comes_back_as_that_link(self):
        real = self.file("authselect/system-auth", b"bueno\n")
        other = self.file("authselect/otro", b"malo\n")
        link = os.path.join(self.d, "pam.d", "system-auth")
        os.makedirs(os.path.dirname(link))
        os.chmod(os.path.dirname(link), 0o755)
        os.symlink(real, link)
        response.backup_critical({"pam": [link]})
        os.unlink(link)
        os.symlink(other, link)
        response._restore_from_vault("pam", current_files=[link])
        self.assertEqual(os.readlink(link), real)


# ── 4 · compartido, solo en un directorio del sistema ────────────────────────────────────────────────────────────
class SharedOnlyInSystemDirs(Isolated):

    def setUp(self):
        super().setUp()
        self.sent = []
        for obj, name, value in ((response, "_is_linux_root", lambda: True),
                                 (response, "_can_confine", lambda: False),
                                 (response, "_can_freeze", lambda: False),
                                 (response, "_signal", lambda pid, sig, **k: self.sent.append((pid, sig)) or True),
                                 (response, "end", lambda who: [self.sent.append((p, signal.SIGKILL)) or p for p in who]),
                                 (response, "_pids_for_exe", lambda e, births=None: [4194405]),
                                 (response, "quarantine_file", lambda *a, **k: None),
                                 # fusión con contención-identidad: shared_exe es procid.shared (dueño root)
                                 (procid, "trusted_file", _system_binary_is_trusted)):
            p = mock.patch.object(obj, name, value, create=True)
            p.start()
            self.addCleanup(p.stop)

    def test_a_dropper_named_like_a_shared_program_is_contained(self):
        for exe in ("/tmp/.x/bash", "/dev/shm/sleep", "/tmp/.x/node", "/tmp/.x/java", "/var/tmp/env", "/tmp/cron"):
            self.sent.clear()
            f = {"kind": "executables", "sev": "high", "detail": exe, "set": "executables", "item": exe,
                 "harm": [tr("static analysis flagged it"), tr("runs from a temporary directory")], "target": {"exe": exe}}
            _st, rv = response._execute_tier1(f)
            self.assertEqual(self.sent, [(4194405, signal.SIGSTOP)], exe)
            self.assertIsNotNone(rv, exe)
            self.sent.clear()
            response._kill_and_quarantine({"kind": "processes", "target": {"exe": exe}})
            self.assertEqual(self.sent, [(4194405, signal.SIGKILL)], exe)
        self.assertFalse(response.shared_exe("/tmp/.x/bash"))
        self.assertTrue(response.shared_exe("/usr/bin/bash"))


# ── 6 · integridad sin cegar ─────────────────────────────────────────────────────────────────────────────────────
class IntegrityNotBlinded(Isolated):

    @unittest.skipUnless(LINUX and os.path.isdir("/proc/self"), "/proc")
    def test_a_wants_dir_linked_to_proc_is_not_walked_nor_read(self):
        home = os.path.join(self.d, "home", "u")
        d = os.path.join(home, ".config", "systemd", "user")
        os.makedirs(d)
        os.symlink("/proc", os.path.join(d, "x.wants"))
        with mock.patch.object(integrity, "_account_homes", lambda: [("u", home)]):
            paths = integrity._systemd_user_paths()
        self.assertEqual([p for p in paths if "x.wants/" in p], [])     # nada de /proc/sysrq-trigger, /proc/kmsg
        meta, data = integrity._read_safely(os.path.join(d, "x.wants", "self", "status"))
        self.assertIsNone(data)
        self.assertEqual(meta.get("special"), "virtual")

    def test_a_read_error_in_one_file_does_not_raise(self):
        p = self.file("etc/x.conf", b"a\n")

        class Boom:
            def __init__(self, fd):
                self.fd = fd

            def __enter__(self):
                return self

            def __exit__(self, *a):
                os.close(self.fd)

            def fileno(self):
                return self.fd

            def read(self, n=-1):
                raise OSError(5, "EIO")
        with mock.patch.object(integrity.os, "fdopen", lambda fd, mode="r": Boom(fd)):
            meta, data = integrity._read_safely(p)
        self.assertIsNone(data)
        self.assertTrue(meta.get("unreadable"))

    @unittest.skipUnless(LINUX and os.path.exists("/proc/self/status"), "/proc")
    def test_the_fingerprint_never_opens_proc_through_a_users_link(self):
        """`ln -sf /proc/kmsg ~/.ssh/authorized_keys`: root la abría y consumía el registro del núcleo."""
        ak = os.path.join(self.d, "authorized_keys")
        os.symlink("/proc/self/status", ak)
        self.assertIsNone(baseline._read_watched(ak))
        self.assertIsNone(safepath.open_regular("/proc/self/status", strict=False))


# ── 7 · un bucle de enlaces no tumba el sellado ──────────────────────────────────────────────────────────────────
class LinkLoop(Isolated):

    def test_a_loop_of_trusted_links_returns_none_and_the_seal_goes_on(self):
        os.chmod(self.d, 0o700)
        a, b = os.path.join(self.d, "a"), os.path.join(self.d, "b")
        os.symlink(b, a)
        os.symlink(a, b)
        ok = self.file("etc/ok", b"bien\n")
        self.assertIsNone(safepath.open_regular(a, trusted_link=True))
        self.assertEqual(response.backup_critical({"pam": [a, ok]}), 1)


# ── 8 · la cuota libera lo que sobra para retirar lo que hay que retirar ─────────────────────────────────────────
class Quota(Isolated):

    def test_evidence_only_copies_rotate_out_to_make_room_for_a_removal(self):
        self.cfg(quota_mb=64, max_file_mb=64)
        olds = [self.file(f"mem/{i}", os.urandom(1 << 20)) for i in range(5)]
        for p in olds:   # (tercera ronda: de un mismo incidente, que conserva sus 2 más recientes)
            self.assertEqual(response.quarantine_file(p, remove=False, bfp="intrusion:viejo").how, "copy")
        used = response.vault_usage(fresh=True)
        dropper = self.file("tmp/dropper", b"\x7fELF" + os.urandom(1 << 20), 0o755)
        with mock.patch.object(response, "_vault_limits", lambda cfg=None: ((used + (512 << 10)) * 8 // 7 + 8, 64 << 20)):
            q = response.quarantine_file(dropper)
        self.assertEqual(q.how, "moved")
        self.assertFalse(os.path.exists(dropper))
        rotated = [m for m in self.manifest().values() if m.get("rotated")]
        self.assertTrue(rotated)
        self.assertTrue(all(m.get("sha256") for m in rotated))           # su hash sigue ahí
        self.assertTrue(any(r.get("kind") == "vault_rotated" for r in self.records))

    def test_forget_frees_an_entry(self):
        q = response.quarantine_file(self.file("tmp/x", b"x" * 5000))
        qid = os.path.basename(q)
        self.assertIn("olvidado", response.forget_quarantined(qid))
        self.assertFalse(os.path.exists(q))
        self.assertEqual(response.list_quarantine(), [])
        self.assertIsNone(response.forget_quarantined(qid))

    def test_doctor_warns_from_80_percent_even_without_a_sealed_baseline(self):
        from arx.modules import doctor
        crit = self.file("etc/passwd", b"root:x:0:0\n")
        response.backup_critical({"passwd": [crit]})                   # hay vault, no hay base sellada
        with mock.patch.object(baseline, "load", lambda: None), \
                mock.patch.object(doctor, "_systemd", lambda: False), \
                mock.patch.object(doctor, "_run", lambda *a, **k: None), \
                mock.patch.object(response, "_vault_limits", lambda cfg=None: (100 << 20, 64 << 20)), \
                mock.patch.object(response, "vault_usage", lambda fresh=False: 90 << 20):
            c = doctor.check_host({"now": response._now()})
        self.assertIn("90 de sus 100 MiB", c["detail"])
        self.assertNotEqual(c["status"], doctor.OK)

    def test_the_quota_counts_evidence_not_the_backups_of_watched_files(self):
        crit = self.file("etc/grande", os.urandom(2 << 20))
        response.backup_critical({"x": [crit]})
        self.assertEqual(response.vault_usage(fresh=True), 0)            # el respaldo no cuenta
        response.quarantine_file(self.file("tmp/d", os.urandom(1 << 20)))
        self.assertGreater(response.vault_usage(fresh=True), 1 << 19)


# ── 9 · un enlace absoluto de un contenedor se resuelve en su raíz ───────────────────────────────────────────────
class InTheProcessRoot(Isolated):

    @unittest.skipUnless(LINUX and safepath.openat2_status()["mode"] == "openat2", "openat2 (Linux ≥ 5.6)")
    def test_resolve_in_root_keeps_absolute_links_inside_that_root(self):
        r = os.path.join(self.d, "croot")
        self.file("croot/etc/marca", b"CONTENEDOR\n")
        os.makedirs(os.path.join(r, "tmp"))
        os.symlink("/etc", os.path.join(r, "tmp", "x"))                 # absoluto: dentro de la raíz es SU /etc
        got = safepath.open_in_root(r, "/tmp/x/marca")
        self.assertIsNotNone(got)
        os.close(got[0])
        fd = safepath.open_in_root(r, "/tmp/x/marca")[0]
        self.addCleanup(os.close, fd)   # sin cerrarlo, otra prueba veía este descriptor (ya borrado) por su número
        self.assertEqual(safepath.read_fd(fd, 100), b"CONTENEDOR\n")
        with mock.patch.dict(os.environ, {"ARX_OPENAT2": "0"}), \
                mock.patch.dict(safepath._openat2, {"call": None, "why": None}):
            self.assertIsNone(safepath.open_in_root(r, "/tmp/x/marca"))   # sin openat2, ningún enlace


# ── 10 · mensajes y acciones ─────────────────────────────────────────────────────────────────────────────────────
class Messages(Isolated):

    def setUp(self):
        super().setUp()
        for obj, name, value in ((response, "_is_linux_root", lambda: True),
                                 (response, "_can_confine", lambda: False),
                                 (response, "_can_freeze", lambda: False),
                                 (response, "_nft_available", lambda: False),
                                 (response, "_signal", lambda pid, sig, **k: True)):
            p = mock.patch.object(obj, name, value, create=True)
            p.start()
            self.addCleanup(p.stop)

    def test_held_without_the_freezer_never_promises_an_automatic_sigcont(self):
        f = {"kind": "executables", "sev": "high", "detail": "x", "set": "executables", "item": "/tmp/.x/m",
             "harm": [tr("static analysis flagged it"), tr("runs from a temporary directory")],
             "target": {"exe": "/tmp/.x/m"}}
        with mock.patch.object(response, "_pids_for_exe", lambda e, births=None: [4194405]):
            status, _ = response._execute_tier1(f)
        self.assertIn("hasta que alguien decida", status)
        self.assertNotIn("SIGCONT automático", status)

    def test_a_held_reverse_shell_does_not_say_it_undoes_itself(self):
        f = {"kind": "reverse_shell", "sev": "crit", "detail": "x",
             "target": {"ip": "198.51.100.9", "port": 4444, "exe": "/tmp/.x/sh", "pids": [4194405],
                        "births": {"4194405": 9}}}
        status, _ = response._execute_tier1(f)
        self.assertNotIn("60 min", status)
        self.assertIn("hasta que alguien decida", status)

    def test_restore_lists_no_sha256_none(self):
        os.symlink("/etc/passwd", os.path.join(self.d, "ln"))
        response.quarantine_file(os.path.join(self.d, "ln"))
        from arx import cli
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            cli.cmd_restore(type("A", (), {"qid": None, "forget": False})())
        self.assertNotIn("None", buf.getvalue())
        self.assertIn("enlace a /etc/passwd", buf.getvalue())

    def test_quarantine_is_not_announced_when_the_file_could_not_be_removed(self):
        p = self.file("tmp/.x/d", b"\x7fELF payload", 0o755)
        with mock.patch.object(safepath, "unlink", lambda path, expect=None: False):
            out = response._kill_and_quarantine({"kind": "processes", "target": {"exe": p, "pids": []}})
        self.assertNotIn("recupéralo", out)
        self.assertIn("copia", out)

    def test_ending_a_pending_system_program_ends_the_processes_seen_when_it_was_asked(self):
        def pids(e, births=None):
            births.update({4194409: 55})
            return [4194409]
        f = {"kind": "executables", "sev": "high", "detail": "x", "target": {"exe": "/usr/local/bin/tool"},
             "fp_key": "executables|/usr/local/bin/tool"}
        with mock.patch.object(response, "_pids_for_exe", pids):
            response._add_pending(f, {"action": "x"})
        target = response._load_pending()[0]["target"]
        self.assertEqual((target["pids"], target["births"]), ([4194409], {"4194409": 55}))
        sent = []
        with mock.patch.object(response, "end", lambda who: [sent.append((p, signal.SIGKILL, k)) or p for p, k in who.items()]), \
                mock.patch.object(response, "_pids_for_exe", side_effect=AssertionError("por su nombre")):
            out = response._kill_and_quarantine({**f, "target": target})
        self.assertEqual(sent, [(4194409, signal.SIGKILL, {"exe": "/usr/local/bin/tool", "birth": 55})])
        self.assertIn("1 proceso", out)


@unittest.skipUnless(LINUX and ROOT, "como root: lo que hace un usuario sin privilegios contra root")
class AsRoot(Isolated):
    """Para el lab y el contenedor sin red del integrador: con root, un enlace del usuario sigue sin ser «de fiar»."""

    def test_a_user_owned_link_is_not_trusted_even_by_root(self):
        os.makedirs(os.path.join(self.d, "home"), mode=0o755)
        link = os.path.join(self.d, "home", "ak")
        os.symlink("/etc/shadow", link)
        os.lchown(link, 1000, 1000)
        self.assertIsNone(safepath.open_regular(link, trusted_link=True))
        subprocess.run(["true"])


if __name__ == "__main__":
    unittest.main()
