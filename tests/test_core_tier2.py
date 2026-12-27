"""Arx · núcleo: lo que decide una persona: Tier 2, propuestas y aceptar.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"  # los textos de estas pruebas fijan el catálogo: si cambia uno sin querer, falla

import shutil  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
from unittest import mock  # noqa: E402

from _core_fixture import _isolate, _undo_service_switches, legacy_signals, setUpModule, system_binaries, tearDownModule  # noqa: E402,F401
from arx import runcmd  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)


class Tier2ExecutorTests(unittest.TestCase):
    """F5 — lo autorizado se EJECUTA: restauración desde el vault + cuarentena de evidencia."""

    def setUp(self):
        _isolate(self)
        from arx.modules import response
        self.r = response
        p = mock.patch.object(response, "_is_linux_root", lambda: True)
        p.start()
        self.addCleanup(p.stop)
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _critical_file(self, content="* * * * * root /bin/legit\n"):
        path = os.path.join(self.tmp, "crontab")
        with open(path, "w") as f:
            f.write(content)
        return path

    def test_authorize_integrity_restores_and_quarantines(self):
        good = self._critical_file()
        self.r.backup_critical({"cron": [good]})
        with open(good, "w") as f:  # el atacante lo altera
            f.write("* * * * * root /tmp/evil\n")
        finding = {"kind": "integrity", "sev": "crit",
                   "detail": "cambió cron desde el sellado", "target": {"file": "cron"}}
        from arx.modules import baseline
        p = mock.patch.object(baseline, "integrity_paths", lambda: {"cron": [good]})
        p.start()  # el barrido real del host queda fuera del test
        self.addCleanup(p.stop)
        o = self.r.handle(finding, enforce=True, cfg={})
        item = self.r.authorize_pending(o["pending_id"])
        self.assertIn("restaurado", item["executed"])
        self.assertEqual(open(good).read(), "* * * * * root /bin/legit\n")
        manifest = self.r.config.read_json(self.r._vault_manifest_path(), {})
        quars = [m for m in manifest.values() if m.get("quarantined_from") == good]
        self.assertEqual(len(quars), 1)  # la versión hostil se preserva como evidencia

    def test_restore_without_backup_is_honest(self):
        """Sin copia de esa clave no se restaura ni se quita nada (W9: como root, con los sudoers del host, los ponía
        TODOS en cuarentena). Los ficheros son de la prueba: nunca los del host."""
        from arx.modules import baseline
        sudoers = os.path.join(self.tmp, "sudoers")
        with open(sudoers, "w") as f:
            f.write("root ALL=(ALL) ALL\n")
        finding = {"kind": "integrity", "sev": "crit", "detail": "x",
                   "target": {"file": "sudoers"}}
        with mock.patch.object(baseline, "integrity_paths", lambda: {"sudoers": [sudoers]}):
            item = self.r.authorize_pending(self.r._add_pending(finding, {"action": "a"}))
        self.assertIn("sin respaldo", item["executed"])
        self.assertTrue(os.path.exists(sudoers))

    def test_unknown_kind_registers_plan(self):
        # un tipo sin ejecutor Tier 2 propio queda registrado como plan, sin fingir acción
        finding = {"kind": "network_anomaly", "sev": "high", "detail": "x", "target": {}}
        item = self.r.authorize_pending(self.r._add_pending(finding, {"action": "a"}))
        self.assertIn("sin ejecutor", item["executed"])

    def test_pending_stores_kind_and_target(self):
        f = {"kind": "integrity", "sev": "crit", "detail": "d", "target": {"file": "cron"}}
        self.r._add_pending(f, {"action": "x"})
        self.assertEqual(self.r.list_pending()[0]["target"], {"file": "cron"})

    def test_backup_is_idempotent(self):
        good = self._critical_file("a")
        self.assertEqual(self.r.backup_critical({"cron": [good]}), 1)
        self.assertEqual(self.r.backup_critical({"cron": [good]}), 0)

    def test_intruder_without_backup_is_quarantined(self):
        """B6 (lab L8): un fichero NUEVO bajo una clave sellada no tiene copia buena:
        no hay nada que restaurar, pero sí que cuarentenar como evidencia."""
        good = self._critical_file()
        self.r.backup_critical({"cron": [good]})
        intruder = os.path.join(self.tmp, "arxevil")
        with open(intruder, "w") as f:
            f.write("* * * * * root /tmp/evil\n")
        out = self.r._restore_from_vault("cron", current_files=[good, intruder])
        self.assertIn("cuarentena", out)
        self.assertFalse(os.path.exists(intruder))  # fuera de su sitio
        manifest = self.r.config.read_json(self.r._vault_manifest_path(), {})
        self.assertTrue(any(m.get("quarantined_from") == intruder for m in manifest.values()))
        self.assertEqual(open(good).read(), "* * * * * root /bin/legit\n")  # intacto

    def test_intact_files_are_not_touched(self):
        """Restaurar lo que no cambió sería ruido forense: 0 cuarentenas espurias."""
        good = self._critical_file()
        self.r.backup_critical({"cron": [good]})
        out = self.r._restore_from_vault("cron", current_files=[good])
        self.assertIn("nada que restaurar", out)
        manifest = self.r.config.read_json(self.r._vault_manifest_path(), {})
        self.assertFalse(any(m.get("quarantined_from") for m in manifest.values()))

    def test_deleted_critical_file_is_restored(self):
        """Si el atacante BORRA el fichero crítico, el vault lo repone (now=None)."""
        good = self._critical_file()
        self.r.backup_critical({"cron": [good]})
        os.unlink(good)
        out = self.r._restore_from_vault("cron", current_files=[])
        self.assertIn("restaurado", out)
        self.assertEqual(open(good).read(), "* * * * * root /bin/legit\n")


@_fakeproc.isolated
@legacy_signals
class Tier2ExecutorGapTests(unittest.TestCase):
    """Si una amenaza reaparece y autorizas, algo debe pasar: antes respondía "plan registrado"."""

    def setUp(self):
        self.d = _isolate(self)
        from arx.modules import response
        self.r = response
        self.calls = []

        class R:
            returncode, stderr, stdout = 0, "", ""

        def fake_run(argv, **kw):
            self.calls.append(" ".join(argv))
            return R()
        for obj, name, value in ((response, "_is_linux_root", lambda: True), (response, "ssh_ports", lambda: {22}),
                                 (response, "_never_block_ips", lambda: set()), (response, "_nft_setup", lambda: True),
                                 (runcmd, "tool", lambda c: f"/usr/sbin/{c}" if c != "ufw" else None),
                                 (response.subprocess, "run", fake_run)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def _file(self, name="dropper", data=b"payload"):
        path = os.path.join(self.d, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def _exe(self, exe):
        return {"kind": "executables", "sev": "high", "detail": f"nuevo: {exe}", "target": {"exe": exe}}

    def test_a_port_that_came_back_is_blocked_on_your_word_and_not_asked_again(self):
        f = {"kind": "listen_ports", "sev": "high", "detail": "nuevo: tcp 4444 all",
             "target": {"proto": "tcp", "port": 4444, "exposed": "all"}}
        self.r.handle(f, enforce=True, cfg={})
        later = datetime.now(timezone.utc) + timedelta(minutes=61)
        self.r.expire_blocks(now=later)
        o = self.r.handle(f, enforce=True, cfg={}, now=later)
        self.calls.clear()
        item = self.r.authorize_pending(o["pending_id"])
        self.assertIn("bloqueado", item["executed"])
        self.assertTrue(any("block_tcp" in c for c in self.calls))
        again = self.r.handle(f, enforce=True, cfg={})
        self.assertIn("ya contenido", again["status"])
        self.assertEqual(self.r.list_pending(), [])

    def test_a_reverse_shell_authorized_is_recognized_afterwards(self):
        """Su huella es fp_key: si la pendiente la pierde, se pediría autorización en cada barrido."""
        f = {"kind": "reverse_shell", "sev": "crit", "detail": "shell: /bin/bash → 198.51.100.1:4444 (pid 7)",
             "fp_key": "reverse_shell|/bin/bash|198.51.100.1:4444",
             "target": {"ip": "198.51.100.1", "port": 4444, "exe": "/bin/bash", "pids": []}}
        o = self.r.handle(f, enforce=True, cfg={})
        # un corte con plazo de antes de rc7 (una instalación actualizada): caduca por el reloj, sin que nadie lo
        # revierta, y lo que vuelve escala a una persona (desde rc7 el canal ya no caduca: espera tu decisión)
        blocks = self.r._load_blocks()
        for b in blocks:
            b.pop("decision", None)
            b["expires_at"] = self.r._iso(datetime.now(timezone.utc) + timedelta(minutes=60))
        self.r._save_blocks(blocks)
        later = datetime.now(timezone.utc) + timedelta(minutes=61)
        self.r.expire_blocks(now=later)
        o = self.r.handle(f, enforce=True, cfg={}, now=later)
        self.r.authorize_pending(o["pending_id"])
        moved = {**f, "detail": "shell: /bin/bash → 198.51.100.1:4444 (pid 8)"}
        self.assertIn("ya contenido", self.r.handle(moved, enforce=True, cfg={})["status"])

    def test_protected_target_is_respected_even_on_your_word(self):
        f = {"kind": "listen_ports", "sev": "high", "detail": "ssh", "target": {"proto": "tcp", "port": 22}}
        self.assertIn("protegido", self.r._execute_tier2(f))
        self.assertEqual(self.calls, [])

    def test_a_process_that_came_back_is_killed_and_its_file_kept_as_evidence(self):
        exe = self._file()
        killed = []
        # el 4242 corre ESE fichero (lo que mira la evidencia), no lo que tenga ese número en el host de la prueba: un
        # proceso real con otro programa dejaba el fichero en su sitio (la copia sale de /proc/<pid>/exe)
        with mock.patch.object(self.r, "_pids_for_exe", lambda e, births=None: [4242]), \
             mock.patch.object(self.r, "_running_exe", lambda pid, birth: os.stat(exe) if pid == 4242 else None), \
             mock.patch.object(self.r.os, "kill", lambda pid, sig: killed.append((pid, sig))):
            out = self.r._execute_tier2(self._exe(exe))
        self.assertEqual(killed, [(4242, self.r.signal.SIGSTOP), (4242, self.r.signal.SIGKILL)])
        self.assertFalse(os.path.exists(exe))
        self.assertIn("1 proceso(s) terminado(s)", out)
        self.assertIn("arx restore", out)
        self.assertEqual(self.r.list_quarantine()[0]["origin"], exe)

    def test_a_system_binary_is_never_quarantined(self):
        # 0.1.2: con sus procesos concretos (los del aviso), se terminan esos y su fichero no se toca
        f = self._exe("/usr/bin/curl")
        f["target"] = {**f["target"], "pids": [4242], "births": {"4242": 77}}
        killed = []
        with mock.patch.object(self.r, "_pids_for_exe", side_effect=AssertionError("por su nombre")), \
             mock.patch.object(self.r, "end", lambda who: [killed.append((p, self.r.signal.SIGKILL)) or p for p in who]), \
             mock.patch.object(self.r, "quarantine_file") as q:
            out = self.r._execute_tier2(f)
        q.assert_not_called()
        self.assertEqual(killed, [(4242, self.r.signal.SIGKILL)])
        self.assertIn("directorio del sistema", out)
        # sin procesos concretos, nada por su nombre (03-H12)
        with mock.patch.object(self.r, "quarantine_file") as q:
            out = self.r._execute_tier2(self._exe("/usr/bin/curl"))
        q.assert_not_called()
        self.assertIn("del sistema", out)

    def test_critical_processes_are_never_killed(self):
        system_binaries(self)   # 0.1.2, 03-H1: el sshd del sistema por su identidad, como en un servidor
        with mock.patch.object(self.r.os, "kill") as kill:
            out = self.r._execute_tier2(self._exe("/usr/sbin/sshd"))
        kill.assert_not_called()
        self.assertIn("crítico", out)

    def test_never_by_name(self):
        self.assertIn("no se mata por nombre", self.r._execute_tier2(self._exe("nc")))

    def test_a_self_deleted_dropper_is_kept_from_proc(self):
        src = self._file("copia-en-proc", b"evidencia")
        q = self.r.quarantine_file("/tmp/ya-no-esta", source=src)
        self.assertEqual(open(q, "rb").read(), b"evidencia")
        self.assertEqual(self.r.list_quarantine()[0]["origin"], "/tmp/ya-no-esta")

    def test_a_fifo_in_the_path_does_not_hang(self):
        fifo = os.path.join(self.d, "trampa")
        os.mkfifo(fifo)
        self.assertIsNone(self.r.quarantine_file(fifo))  # terminar ya es la prueba
        self.assertTrue(os.path.exists(fifo))

    def test_restore_puts_it_back_with_its_mode(self):
        exe = self._file()
        os.chmod(exe, 0o755)
        qid = os.path.basename(self.r.quarantine_file(exe))
        self.assertIn("restaurado", self.r.restore_quarantined(qid))
        self.assertEqual(open(exe, "rb").read(), b"payload")
        self.assertEqual(os.stat(exe).st_mode & 0o777, 0o755)
        self.assertEqual(self.r.list_quarantine(), [])

    def test_restore_never_overwrites(self):
        exe = self._file()
        qid = os.path.basename(self.r.quarantine_file(exe))
        open(exe, "w").write("otro")
        self.assertIn("no se pisa", self.r.restore_quarantined(qid))
        self.assertEqual(open(exe).read(), "otro")
        self.assertEqual(len(self.r.list_quarantine()), 1)

    def test_restore_of_unknown_id(self):
        self.assertIsNone(self.r.restore_quarantined("no-existe"))

    def test_suid_bit_is_dropped_and_the_file_stays(self):
        path = self._file("sux")
        os.chmod(path, 0o4755)
        out = self.r._execute_tier2({"kind": "suid_new", "target": {"path": path}})
        self.assertEqual(os.stat(path).st_mode & 0o7777, 0o755)
        self.assertIn("bit SUID retirado", out)

    def test_suid_never_follows_a_link(self):
        path = self._file("real")
        os.chmod(path, 0o4755)
        link = os.path.join(self.d, "enlace")
        os.symlink(path, link)
        self.assertIn("no se pudo", self.r._drop_suid(link))
        self.assertEqual(os.stat(path).st_mode & 0o7777, 0o4755)


class AcceptFlowTests(unittest.TestCase):
    """Si dices que algo es normal, debe dejar de molestar en ese momento y sin reiniciar nada."""

    def setUp(self):
        self.d = _isolate(self)
        from arx import cli
        from arx.modules import baseline, guard, response
        self.cli, self.b, self.g, self.r = cli, baseline, guard, response
        self.calls = []

        class R:
            returncode, stderr, stdout = 0, "", ""

        def fake_run(argv, **kw):
            self.calls.append(" ".join(argv))
            return R()
        for obj, name, value in ((response, "_is_linux_root", lambda: True), (response, "ssh_ports", lambda: {22}),
                                 (response, "_nft_setup", lambda: True),
                                 (runcmd, "tool", lambda c: f"/usr/sbin/{c}" if c != "ufw" else None),
                                 (response.subprocess, "run", fake_run)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def _port(self):
        return {"kind": "listen_ports", "sev": "high", "detail": "nuevo en listen_ports: tcp 80 all",
                "target": {"proto": "tcp", "port": 80, "exposed": "all"}, "set": "listen_ports",
                "item": "tcp 80 all"}

    def test_accepting_lifts_the_block_right_away(self):
        self.b.save({**self.b.new_baseline(), "sets": {"listen_ports": {}}})
        o = self.r.handle(self._port(), enforce=True, cfg={})
        self.assertIn("arx accept", o["status"])
        self.calls.clear()
        with mock.patch("sys.stdout"):
            self.assertEqual(self.cli.main(["accept", o["fp"]]), 0)
        self.assertTrue(any("delete element" in c and "block_tcp" in c for c in self.calls))
        self.assertEqual(self.r._load_blocks(), [])
        self.assertIn("tcp 80 all", self.b.load()["sets"]["listen_ports"])

    def test_accepting_never_lifts_an_account_lock(self):
        self.r._save_blocks([{"fp": "abc", "detail": "d", "expires_at": None,
                              "revert": {"tool": "usermod", "user": "ana", "uid": 1001, "expire": ""}}])
        self.r._save_findings({"abc": {"kind": "login_users", "item": "ana@1.2.3.4", "set": "login_users"}})
        self.r.forget("abc")
        self.assertEqual([a["user"] for a in self.r.locked_accounts()], ["ana"])

    def test_a_legitimate_change_to_a_critical_file_can_be_accepted(self):
        """Tras un `useradd`, la única salida era revertir /etc/passwd."""
        crit = os.path.join(self.d, "passwd")
        open(crit, "w").write("uno:x:1000:1000::/home/uno:/bin/bash\n")
        from arx.modules import integrity
        with mock.patch.object(self.b, "integrity_paths", lambda: {"passwd": [crit]}), \
             mock.patch.object(integrity, "groups", lambda: {"passwd": [crit]}), \
             mock.patch.object(self.b, "suid_fingerprint", lambda: None):
            self.b.save({**self.b.new_baseline(), "integrity": self.b.integrity_fingerprint(),
                         "integrity_files": integrity.snapshot()[0]})
            open(crit, "w").write("uno:x:1000:1000::/home/uno:/bin/bash\ndos:x:1001:1001::/home/dos:/bin/bash\n")
            drift = self.g._integrity_drift(self.b.load(), False)
            self.assertEqual(len(drift), 1)
            self.assertEqual(drift[0]["target"]["path"], crit)
            o = self.r.handle(drift[0], enforce=True, cfg={})
            self.assertEqual(len(self.r.list_pending()), 1)
            with mock.patch("sys.stdout"):
                self.assertEqual(self.cli.main(["accept", o["fp"]]), 0)
            self.assertEqual(self.g._integrity_drift(self.b.load(), False), [])
        self.assertEqual(self.r.list_pending(), [])
        # la copia buena ya es la nueva: restaurar no debe devolver el fichero viejo
        manifest = self.r.config.read_json(self.r._vault_manifest_path(), {})
        import hashlib
        self.assertEqual(manifest[crit]["sha256"], hashlib.sha256(open(crit, "rb").read()).hexdigest())

    def test_a_second_different_change_to_the_same_file_alerts_again(self):
        """B51: la huella sin contenido condenaba al silencio la 2.ª modificación del mismo fichero:
        ni incidente, ni pendiente, ni Telegram (prueba real F2, llave trampa 2 vueltas). La segunda vuelta ocurre FUERA de la
        ventana de ráfaga (rc4: dentro de ella es el mismo incidente, ver test_burst)."""
        import base64
        key = lambda n: "ssh-ed25519 " + base64.b64encode(bytes([n]) * 51).decode() + "\n"  # noqa: E731
        crit = os.path.join(self.d, "authorized_keys")
        open(crit, "w").write(key(1))
        from arx.modules import burst, integrity
        clock = [1_000_000.0]
        with mock.patch.object(self.b, "integrity_paths", lambda: {"authorized_keys_root": [crit]}), \
             mock.patch.object(integrity, "groups", lambda: {"authorized_keys_root": [crit]}), \
             mock.patch.object(burst, "_now", lambda: clock[0]), \
             mock.patch.object(self.b, "suid_fingerprint", lambda: None):
            self.b.save({**self.b.new_baseline(), "integrity": self.b.integrity_fingerprint(),
                         "integrity_files": integrity.snapshot()[0]})
            open(crit, "w").write(key(1) + key(2))
            d1 = self.g._integrity_drift(self.b.load(), False)
            self.assertEqual(len(d1), 1)
            o1 = self.r.handle(d1[0], enforce=True, cfg={})
            self.assertTrue(o1["new"])
            self.assertEqual(len(self.r.list_pending()), 1)
            # segunda vuelta, contenido DISTINTO, fichero aún sin resolver: tiene que sonar otra vez
            clock[0] += burst.WINDOW_S + 1
            open(crit, "w").write(key(1) + key(3))
            d2 = self.g._integrity_drift(self.b.load(), False)
            self.assertEqual(len(d2), 1)
            self.assertNotEqual(self.r.fingerprint(d1[0]), self.r.fingerprint(d2[0]))
            o2 = self.r.handle(d2[0], enforce=True, cfg={})
            self.assertTrue(o2["new"])
            self.assertEqual(len(self.r.list_pending()), 2)
            # y la deduplicación sigue viva: sin cambios nuevos, el mismo drift no suena dos veces
            o3 = self.r.handle(d2[0], enforce=True, cfg={})
            self.assertFalse(o3["new"])
            self.assertEqual(len(self.r.list_pending()), 2)

    def test_guard_notices_an_accept_without_restarting(self):
        base = {**self.b.new_baseline(), "sets": {"login_users": {}}, "meta": {**self.b.new_baseline()["meta"], "sealed": True}}
        self.b.save(base)
        seen, steps = [], []
        reload_, mark = self.g._reload_base, self.r.decided_mark

        def fake_sweep(b, **k):
            seen.append(dict(b["sets"]["login_users"]))
            steps.append(k["looked"])
            if len(seen) == 1:
                self.b.accept("login_users", "ana@1.2.3.4")
            if len(seen) == 2:
                raise KeyboardInterrupt   # el segundo barrido ya vio lo aceptado: fin del guardián
            return [], []
        self.r.config.save_config({"x": 1})
        # `time.sleep` parcheado es el de todo el proceso: antes se contaban sus llamadas (la 2.ª paraba al guardián) y
        # cualquier otro hilo vivo que durmiera se comía una (en la CI, StopIteration). Ahora el guardián no duerme y
        # los demás hilos duermen de verdad
        import threading
        guard_thread, real_sleep = threading.get_ident(), time.sleep

        def fake_sleep(s):
            if threading.get_ident() != guard_thread:
                real_sleep(s)
        _undo_service_switches(self)
        # el guardián, sin ser root: como root arrancaba de verdad los vigilantes del kernel (el conector de procesos
        # admite a un usuario normal en los núcleos de ahora: 6.12, el del runner de la CI) y seguían vivos el resto de
        # la suite. El de exec llamaba a los parse_all/_observe/handle_pid que parchea test_fp_ancestry (intermitencia
        # de TheListenerFeedsTheRing). Lo que se prueba aquí, que `arx accept` vale sin reiniciar, no necesita root.
        with mock.patch.object(self.g, "sweep", fake_sweep), mock.patch.object(self.g.time, "sleep", fake_sleep), \
             mock.patch.object(self.g.lic, "validate", lambda: None), mock.patch("sys.stdout"), \
             mock.patch("arx.modules.vaccines.update_safely", lambda: None), \
             mock.patch.object(self.r, "_is_linux_root", lambda: False), \
             mock.patch.object(self.r, "decided_mark", lambda: steps.append("mark") or mark()), \
             mock.patch.object(self.g, "_reload_base", lambda b: steps.append("base") or reload_(b)), \
             self.assertRaises(KeyboardInterrupt):   # las vacunas: sin salir a internet desde una prueba
            self.g.run(interval=0)
        self.assertEqual(seen[1], {"ana@1.2.3.4": 1})
        self.assertEqual(steps, ["mark", "base", 0] * 2)   # 0.1.3: la marca, antes de leer la base


class ProposalTests(unittest.TestCase):
    """Arx propone, tú apruebas. Nunca se aplica solo y nunca te deja fuera."""

    def setUp(self):
        self.d = _isolate(self)
        from arx.modules import proposals, response
        self.p, self.r = proposals, response
        self.effective = {"passwordauthentication": "yes", "permitrootlogin": "no"}
        self.dropin = os.path.join(self.d, "00-arx.conf")
        test = self
        from arx.modules import bootlock, hardening, imaplan, kdoors, landlock, smbwatch
        for obj, name, value in ((proposals, "_sshd_effective", lambda: dict(test.effective)),
                                 (hardening, "sysctl_proposals", lambda: []),   # no el kernel de quien prueba
                                 (landlock, "proposals", lambda: []),           # ni sus servicios (0.1.2)
                                 (bootlock, "proposals", lambda: []),           # ni su arranque (0.1.2)
                                 (imaplan, "proposals", lambda: []),            # ni lo que apunta su núcleo (0.1.3)
                                 (kdoors, "proposals", lambda: []),             # ni sus módulos a demanda
                                 (smbwatch, "proposals", lambda: []),           # ni su Samba
                                 (proposals, "_includes_dropins", lambda: True),
                                 (proposals, "_reload_sshd", lambda: True),
                                 (proposals, "_admin_with_key", lambda: "ana"),
                                 (proposals, "SSHD_DROPIN", self.dropin)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def _ids(self):
        return [x["id"] for x in self.p.all_proposals()]

    def test_it_proposes_closing_passwords_and_says_why(self):
        self.assertEqual(self._ids(), ["ssh-no-password"])
        self.r.handle({"kind": "auth_bruteforce", "sev": "high", "detail": "fuerza bruta", "target": {"ip": "8.8.8.8"}}, cfg={})
        self.assertIn("1 ataque", self.p.all_proposals()[0]["why"])

    def test_nothing_to_propose_if_it_is_already_closed(self):
        self.effective["passwordauthentication"] = "no"
        self.assertEqual(self._ids(), [])

    def test_nothing_is_applied_by_listing(self):
        with mock.patch("sys.stdout"):
            self.p.run("list")
        self.assertFalse(os.path.exists(self.dropin))

    def test_apply_writes_it_only_if_sshd_confirms_the_effect(self):
        self.effective["passwordauthentication"] = "no"  # lo que dirá sshd -T tras escribirlo
        self.assertTrue(self.p.apply_ssh("ssh-no-password").startswith("hecho"))
        self.assertIn("PasswordAuthentication no", open(self.dropin).read())

    def test_if_sshd_does_not_take_it_everything_is_left_as_it_was(self):
        out = self.p.apply_ssh("ssh-no-password")  # sshd -T sigue diciendo yes
        self.assertIn("dejado como estaba", out)
        self.assertFalse(os.path.exists(self.dropin))

    def test_invalid_config_is_left_as_it_was(self):
        with mock.patch.object(self.p, "_sshd_effective", lambda: None):
            self.assertIn("dejado como estaba", self.p.apply_ssh("ssh-no-password"))
        self.assertFalse(os.path.exists(self.dropin))

    def test_never_if_it_would_leave_you_out(self):
        with mock.patch.object(self.p, "_admin_with_key", lambda: None):
            self.assertIn("te quedarías fuera", self.p.apply_ssh("ssh-no-password"))
        self.assertFalse(os.path.exists(self.dropin))

    def test_never_if_it_would_have_no_effect(self):
        with mock.patch.object(self.p, "_includes_dropins", lambda: False):
            self.assertEqual(self._ids(), [])
            self.assertIn("no tendría efecto", self.p.apply_ssh("ssh-no-password"))

    def test_revert_leaves_the_other_one(self):
        self.effective = {"passwordauthentication": "no", "permitrootlogin": "without-password"}
        self.p.apply_ssh("ssh-no-password")
        self.p.apply_ssh("ssh-root-key-only")
        self.assertTrue(self.p.revert_ssh("ssh-no-password").startswith("deshecho"))
        text = open(self.dropin).read()
        self.assertNotIn("PasswordAuthentication", text)
        self.assertIn("PermitRootLogin", text)
        self.p.revert_ssh("ssh-root-key-only")
        self.assertFalse(os.path.exists(self.dropin))

    def test_revert_of_something_not_applied(self):
        self.assertIn("no está aplicada", self.p.revert_ssh("ssh-no-password"))

    def _old(self, kind="services", sev="med", seen=30, days=5, item="x.service"):
        first = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        # H5 (campo de rc3): cuentan los días distintos en que se vio (aquí, uno por cada día que lleva)
        self.r._save_findings({"abc": {"kind": kind, "sev": sev, "set": kind, "item": item, "seen": seen, "first_seen": first,
                                       "days": days}})

    def test_what_has_been_around_for_days_is_proposed_as_normal(self):
        self._old()
        self.assertIn("abc", self._ids())

    def test_something_recent_or_rare_is_not(self):
        self._old(days=1)
        self.assertNotIn("abc", self._ids())
        self._old(seen=2)
        self.assertNotIn("abc", self._ids())

    def test_who_gets_in_or_gives_root_is_never_normalized_by_tiredness(self):
        for kind in ("login_users", "uid0_account", "suid_new", "integrity", "intel_ip"):
            self._old(kind=kind)
            self.assertNotIn("abc", self._ids(), kind)

    def test_applying_needs_the_word(self):
        from arx import config
        config.save_config({"auth_word": config.hash_word("buena")})
        with mock.patch("arx.config.read_word", lambda p: "mala"), mock.patch("sys.stdout"):
            self.assertEqual(self.p.run("apply", "ssh-no-password"), 1)
        self.assertFalse(os.path.exists(self.dropin))


if __name__ == "__main__":
    unittest.main()
