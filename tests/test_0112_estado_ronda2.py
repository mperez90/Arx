"""0.1.2 · pista «estado» · segunda ronda de la revisión independiente (N1-N11). Cada prueba reproduce lo que vio la
revisión (vm_ufw, vm_nftset, vm_hotstop, poc_bootrestore y los demás); lo único simulado es la frontera con el sistema
(ufw, systemctl, nft, los relojes del kernel).
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import shutil  # noqa: E402
import signal  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import textwrap  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

SRC = os.path.join(os.path.dirname(__file__), "..", "src")
sys.path.insert(0, SRC)

from arx import obstime  # noqa: E402
from arx.modules import response  # noqa: E402

DEAD_PID = 4_194_000 + 778


class Base(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        for k, sub in (("ARX_CONFIG_DIR", "cfg"), ("ARX_STATE_DIR", "state"), ("ARX_RUN_DIR", "run")):
            old = os.environ.get(k)
            os.environ[k] = str(self.d / sub)
            self.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                            else os.environ.pop(k, None))
        os.makedirs(os.environ["ARX_STATE_DIR"])
        obstime.reset_cache()
        self.addCleanup(obstime.reset_cache)
        self.calls = []
        self.patch(response, "_is_linux_root", lambda: True)
        self.patch(response, "_never_block_ips", lambda: set())

    def patch(self, obj, name, value):
        p = mock.patch.object(obj, name, value)
        p.start()
        self.addCleanup(p.stop)


# ── N1: ufw con comentario ──────────────────────────────────────────────────────────────────────────────────────
class FakeUfw:
    """Lo que hace ufw 0.36 con estas órdenes (comprobado en la VM): `delete … comment arx` de una regla que no está
    sale con 0 y «Could not delete non-existent rule»; `delete` sin comentario quita la regla igual SIN comentario."""

    def __init__(self, rules):
        self.rules = list(rules)   # [(spec, comentario)]
        self.calls = []

    def __call__(self, argv, **kw):
        argv = list(argv)
        self.calls.append(argv)
        if argv[:2] == ["ufw", "delete"]:
            spec = tuple(argv[2:argv.index("comment")] if "comment" in argv else argv[2:])
            comment = argv[argv.index("comment") + 1] if "comment" in argv else None
            hit = next((r for r in self.rules if r[0] == spec and r[1] == comment), None)
            if hit is None:
                return subprocess.CompletedProcess(argv, 0, "Could not delete non-existent rule\n", "")
            self.rules.remove(hit)
            return subprocess.CompletedProcess(argv, 0, "Rule deleted\n", "")
        if argv[:2] == ["ufw", "status"]:
            out = "Status: active\n\nTo                         Action      From\n--                         ------      ----\n"
            for spec, comment in self.rules:
                frm = spec[2] if spec[:2] == ("deny", "from") else "Anywhere"
                to = "Anywhere" if spec[:2] == ("deny", "from") else spec[1]
                out += f"{to:27s}DENY        {frm:27s}" + (f"# {comment}" if comment else "") + "\n"
            return subprocess.CompletedProcess(argv, 0, out, "")
        if argv[:2] == ["ufw", "prepend"]:   # lo que contesta ufw al poner una regla nueva
            spec = tuple(argv[2:argv.index("comment")] if "comment" in argv else argv[2:])
            self.rules.insert(0, (spec, argv[argv.index("comment") + 1] if "comment" in argv else None))
            return subprocess.CompletedProcess(argv, 0, "Rule inserted\n", "")
        return subprocess.CompletedProcess(argv, 0, "", "")


class UfwComment(Base):
    def test_a_new_block_is_lifted_only_with_its_comment_and_never_takes_the_admins_rule(self):
        """vm_ufw T4: el administrador ya tenía `deny from IP` sin comentario. Arx bloquea esa IP (con comentario) y,
        al deshacer, antes caía al borrado SIN comentario y se llevaba la regla del administrador."""
        ufw = FakeUfw([(("deny", "from", "203.0.113.8"), None), (("deny", "from", "203.0.113.8"), "arx")])
        self.patch(response.subprocess, "run", ufw)
        done = response._apply_revert({"tool": "ufw_ip", "ip": "203.0.113.8", "comment": "arx"})
        self.assertEqual(ufw.rules, [(("deny", "from", "203.0.113.8"), None)])   # la del administrador sigue
        self.assertIn("comment arx", done)
        # otra vez: ya no está; ufw dice 0 y «non-existent»: eso es «ya no estaba», nunca un borrado sin comentario
        again = response._apply_revert({"tool": "ufw_ip", "ip": "203.0.113.8", "comment": "arx"})
        self.assertIn("ya no estaba", again)
        self.assertEqual(ufw.rules, [(("deny", "from", "203.0.113.8"), None)])
        self.assertFalse([c for c in ufw.calls if c[:2] == ["ufw", "delete"] and "comment" not in c])

    def test_a_block_from_011_without_comment_is_lifted_as_it_was_put(self):
        """Actualización desde 0.1.1: un registro sin comentario (su regla tampoco lo lleva) se quita sin él."""
        ufw = FakeUfw([(("deny", "from", "198.51.100.40"), None)])
        self.patch(response.subprocess, "run", ufw)
        response._save_blocks([{"fp": "viejo", "revert": {"tool": "ufw_ip", "ip": "198.51.100.40"},
                                "applied_at": "2026-12-01T00:00:00+00:00",
                                "expires_at": "2026-12-01T01:00:00+00:00"}])
        response.expire_blocks(response._now())
        self.assertEqual(ufw.rules, [])
        self.assertIn(["ufw", "delete", "deny", "from", "198.51.100.40"], ufw.calls)

    def test_verification_counts_only_its_own_commented_rule(self):
        ufw = FakeUfw([(("deny", "from", "203.0.113.9"), None)])
        self.patch(response.subprocess, "run", ufw)
        self.patch(response.shutil, "which", lambda c: f"/usr/sbin/{c}")
        self.assertFalse(response._ufw_has_rule({"tool": "ufw_ip", "ip": "203.0.113.9", "comment": "arx"}))
        self.assertTrue(response._ufw_has_rule({"tool": "ufw_ip", "ip": "203.0.113.9"}))   # registro antiguo
        ufw.rules.append((("deny", "from", "203.0.113.9"), "arx"))
        self.assertTrue(response._ufw_has_rule({"tool": "ufw_ip", "ip": "203.0.113.9", "comment": "arx"}))

    def test_an_intent_never_adopts_the_admins_rule(self):
        """vm_ufw T7: una intención de ufw de un proceso muerto, con la regla igual del administrador (sin comentario)
        presente: se adoptaba, y al vencer se borraba la del administrador."""
        ufw = FakeUfw([(("deny", "from", "203.0.113.20"), None)])
        self.patch(response.subprocess, "run", ufw)
        self.patch(response.shutil, "which", lambda c: f"/usr/sbin/{c}")
        applied, rv = response._intent_applied({"revert": {"tool": "ufw_ip", "ip": "203.0.113.20"}})
        self.assertIs(applied, False)
        ufw.rules.append((("deny", "from", "203.0.113.20"), "arx"))
        applied, rv = response._intent_applied({"revert": {"tool": "ufw_ip", "ip": "203.0.113.20"}})
        self.assertIs(applied, True)
        self.assertEqual(rv["comment"], "arx")   # y se quitará solo con el comentario

    def test_new_blocks_record_the_comment(self):
        ufw = FakeUfw([])
        self.patch(response.subprocess, "run", ufw)
        self.patch(response, "_nft_available", lambda: False)
        self.patch(response, "_ufw_active", lambda: True)
        self.patch(response.shutil, "which", lambda c: f"/usr/sbin/{c}")
        f = {"kind": "auth_bruteforce", "sev": "high", "target": {"ip": "203.0.113.50"}, "fp_key": "bf", "detail": "x"}
        status, revert = response._execute_tier1(f, {}, ttl_min=60)
        self.assertEqual(revert, {"tool": "ufw_ip", "ip": "203.0.113.50", "comment": "arx"}, status)


# ── N2: NFTSet en un drop-in propio ─────────────────────────────────────────────────────────────────────────────
class NftSetDropin(Base):
    def setUp(self):
        super().setUp()
        self.sysd, self.ctl = self.d / "systemd", self.d / "control"
        self.patch(response, "_SYSTEMD_DIR", str(self.sysd))
        self.patch(response, "_SYSTEMD_CONTROL_DIR", str(self.ctl))
        self.patch(response, "_systemd_nftset", lambda: True)
        self.patch(response.subprocess, "run", lambda argv, **k: self.calls.append(list(argv)) or
                   subprocess.CompletedProcess(argv, 0, "", ""))
        from arx.modules import integrity
        self.patch(integrity, "register_own", lambda p, t: None)
        self.patch(integrity, "forget_own", lambda p: None)
        self.patch(integrity, "retire_own", lambda p: None)

    def test_pin_and_unpin_touch_only_arx_entry(self):
        """vm_nftset: `set-property U NFTSet=` vaciaba también el NFTSet= del administrador."""
        response._pin_confinement("web.service", "system.slice/web.service", "confined2")
        f = self.sysd / "web.service.d" / response._NFTSET_DROPIN
        self.assertIn("NFTSet=cgroup:inet:arx:confined2", f.read_text())
        response._unpin_confinement("web.service")
        self.assertFalse(f.exists())
        self.assertFalse([c for c in self.calls if c[:2] == ["systemctl", "set-property"]])

    def test_an_old_set_property_entry_is_stripped_keeping_the_admins(self):
        (self.ctl / "web.service.d").mkdir(parents=True)
        legacy = self.ctl / "web.service.d" / "50-NFTSet.conf"
        legacy.write_text("# This is a drop-in unit file extension, created via \"systemctl set-property\"\n[Service]\n"
                          "NFTSet=cgroup:inet:arx:confined2\n")
        response._unpin_confinement("web.service")
        self.assertFalse(legacy.exists())   # solo era de Arx: fuera, y vale lo que tenga la unidad del administrador
        legacy.write_text("[Service]\nNFTSet=\nNFTSet=cgroup:inet:adminfw:webset\nNFTSet=cgroup:inet:arx:confined2\n")
        response._unpin_confinement("web.service")
        self.assertEqual(legacy.read_text(), "[Service]\nNFTSet=cgroup:inet:adminfw:webset\n")


# ── N3: lo parado en caliente y adoptado, retenido ──────────────────────────────────────────────────────────────
class HotStopHeld(Base):
    def test_an_adopted_hot_stop_is_held_until_someone_decides(self):
        """vm_hotstop: adoptado como suspensión de 60 min, recibía SIGCONT solo, sin que nadie lo decidiera."""
        tok = response.hot_stop_intent(4310, 80, "/tmp/.x/cifra", "ransomware")
        for d in response._intent_dirs():
            f = d / f"{tok}.json"
            if f.exists():
                rec = json.loads(f.read_text())
                rec["intent_pid"] = DEAD_PID
                f.write_text(json.dumps(rec))
        self.patch(response, "_held_alive", lambda b: [(4310, True)])
        out = response.reconcile_intents()
        self.assertEqual([e["what"] for e in out], ["adopted"])
        b = response._load_blocks()[0]
        self.assertIsNone(b["expires_at"])
        self.assertTrue(b["hold"])
        self.assertEqual(len(response.list_pending()), 1)          # la decisión de terminarlo, pendiente
        sent = []
        self.patch(response, "_signal", lambda *a, **k: sent.append(a) or True)
        response.expire_blocks(response._now() + timedelta(minutes=61))
        self.assertEqual(sent, [])                                   # a los 61 min no se suelta solo


# ── N4: sincronizado, también dentro del sandbox ────────────────────────────────────────────────────────────────
class SyncedInTheSandbox(Base):
    def test_adjtimex_denied_falls_back_to_timesyncd_and_timedated(self):
        """ProtectClock=yes y el seccomp de @clock niegan adjtimex (EPERM): synced() quedaba siempre en False."""
        self.patch(obstime, "_adjtimex", lambda: None)
        flag = self.d / "synchronized"
        self.patch(obstime, "TIMESYNC_FLAG", str(flag))
        out = {"v": "no"}
        self.patch(obstime, "_timedatectl", lambda: {"yes": True, "no": False}.get(out["v"]))
        obstime._synced_cache.clear()
        self.assertFalse(obstime.synced())
        obstime._synced_cache.clear()
        out["v"] = "yes"
        self.assertTrue(obstime.synced())
        obstime._synced_cache.clear()
        out["v"] = "no"
        flag.write_text("")
        self.assertTrue(obstime.synced())                         # systemd-timesyncd lo marca
        obstime._synced_cache.clear()
        self.patch(obstime, "_adjtimex", lambda: False)           # adjtimex sí contesta: manda él
        self.assertFalse(obstime.synced())


# ── N5: el arranque temprano reancla antes de reponer ───────────────────────────────────────────────────────────
class EarlyBootRestore(Base):
    def test_restore_reanchors_first(self):
        """poc_bootrestore: tras 3 días apagada, arx-early reponía con la pared (vencido) y no lo devolvía al kernel."""
        clk = {"wall": time.time(), "boot": 1000.0, "bid": "b1"}
        self.patch(obstime, "_readings", lambda: (clk["wall"], clk["boot"], clk["bid"]))
        self.patch(obstime, "synced", lambda: True)
        self.patch(response, "_now", lambda: datetime.fromtimestamp(clk["wall"], timezone.utc))
        response.note_clock()
        response.register_block({"kind": "auth_bruteforce", "sev": "high", "target": {"ip": "198.51.100.1"},
                                 "fp_key": "bf", "detail": "x"}, {"tool": "nft_ip", "ip": "198.51.100.1"}, ttl_min=60)
        for _ in range(12):
            clk["wall"] += 30
            clk["boot"] += 30
            response.note_clock()
        obstime.save_now()
        clk.update(bid="b2", boot=6.0)
        clk["wall"] += 3 * 86400
        obstime.reset_cache()
        response._clock_noted[0] = None                           # el proceso de arx-early acaba de arrancar
        added = []

        def run(argv, **k):
            if list(argv[:3]) == ["nft", "add", "element"]:
                added.append(argv)
            if list(argv[:3]) == ["nft", "get", "element"]:
                return subprocess.CompletedProcess(argv, 1, "", "Error: No such file or directory")
            return subprocess.CompletedProcess(argv, 0, "", "")
        for obj, name, value in ((response, "_nft_available", lambda: True), (response, "_nft_setup", lambda: True),
                                 (response, "renew_native", lambda now=None: 0),
                                 (response, "upgrade_blocks", lambda now=None: {}),
                                 (response, "ensure_permanent", lambda now=None: 0),
                                 (response.subprocess, "run", run)):
            self.patch(obj, name, value)
        with mock.patch.object(response._NftView, "has", lambda self, n, e: False):
            response.restore_kernel_blocks()
        self.assertEqual(len(added), 1)


# ── N6: exfil, «no está» y «no se sabe» ─────────────────────────────────────────────────────────────────────────
class ExfilThreeStates(Base):
    def test_an_unreadable_chain_keeps_the_record_and_orphan_limits_are_swept(self):
        from arx.modules import exfil
        path = "system.slice/web.service"
        tag = exfil.tag_of(path)
        listing = {"rc": 1, "out": "", "err": "Error: Could not process rule: Operation not permitted"}

        def run(argv, **k):
            argv = list(argv)
            self.calls.append(argv)
            if argv[:3] == ["nft", "-a", "list"]:
                return subprocess.CompletedProcess(argv, listing["rc"], listing["out"], listing["err"])
            return subprocess.CompletedProcess(argv, 0, "", "")
        self.patch(exfil.subprocess, "run", run)
        self.patch(response.subprocess, "run", run)
        rv = {"tool": "nft_exfil", "handle": None, "tag": tag, "path": path}
        self.assertIsNone(exfil.find_handle(tag))
        self.assertIsNone(response._apply_revert(rv))            # no se sabe: sigue en vigor (antes: «ya no estaba»)
        self.assertEqual(response._intent_applied({"revert": rv})[0], None)
        listing.update(rc=0, out="table inet arx {\n chain exfil {\n }\n}\n", err="")
        self.assertIs(exfil.find_handle(tag), False)
        self.assertIn("ya no estaba", response._apply_revert(rv))
        # una regla de límite de Arx sin registro: al barrido de huérfanos
        listing["out"] = (f'table inet arx {{\n chain exfil {{\n  ... drop comment "{tag}" # handle 21\n'
                          f'  ... drop comment "arx-exfil-0123456789ab" # handle 22\n }}\n}}\n')
        response._save_blocks([{"fp": "x", "expires_at": None, "revert": {**rv, "handle": 21}}])
        self.patch(response.shutil, "which", lambda c: None)       # sin ufw
        out = response.sweep_orphans()
        self.assertEqual([o["rule"] for o in out], ["arx-exfil-0123456789ab"])
        self.assertIn(["nft", "delete", "rule", "inet", "arx", "exfil", "handle", "22"], self.calls)
        self.assertNotIn(["nft", "delete", "rule", "inet", "arx", "exfil", "handle", "21"], self.calls)


# ── N7: netlink fallido = no se sabe ────────────────────────────────────────────────────────────────────────────
class NetlinkUnknown(Base):
    def test_a_failed_read_adopts_without_confirming(self):
        from arx.modules import nftnl
        self.patch(nftnl, "set_elements", lambda *a, **k: None)
        self.patch(response, "_nft_available", lambda: True)
        self.patch(response.subprocess, "run", lambda argv, **k: subprocess.CompletedProcess(
            argv, 1, "", "Error: Could not process rule: Device or resource busy"))
        applied, _rv = response._intent_applied({"revert": {"tool": "nft_ip", "ip": "198.51.100.60"}})
        self.assertIsNone(applied)
        self.patch(response, "_cgroup_in_set", lambda s, p: None)
        self.patch(response, "_unit_pinned", lambda u: False)
        applied, _rv = response._intent_applied({"revert": {"tool": "confine", "units": [
            {"unit": "a.service", "path": "system.slice/a.service", "set": "confined2"}], "scopes": []}})
        self.assertIsNone(applied)


# ── N9: titular parado de una franja ────────────────────────────────────────────────────────────────────────────
class StoppedStripeHolder(Base):
    def test_a_stopped_holder_costs_the_full_wait_only_once(self):
        if not os.path.exists("/proc/locks"):
            self.skipTest("sin /proc/locks no se sabe quién tiene el cerrojo")
        fp = "fp-parado"
        n = int(__import__("hashlib").sha1(fp.encode()).hexdigest()[:4], 16) % response.ACT_STRIPES
        lock = Path(os.environ["ARX_RUN_DIR"]) / "act" / f"{n:02x}.lock"
        lock.parent.mkdir(parents=True, exist_ok=True)
        code = textwrap.dedent(f"""
            import fcntl, os, time
            fd = os.open({str(lock)!r}, os.O_RDONLY | os.O_CREAT, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            print("tengo", flush=True)
            time.sleep(60)
        """)
        p = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)
        self.addCleanup(lambda: (p.kill(), p.wait(), p.stdout.close()))
        self.assertEqual(p.stdout.readline().strip(), "tengo")
        os.kill(p.pid, signal.SIGSTOP)
        self.patch(response, "ACT_WAIT_S", 1.0)
        t = time.monotonic()
        with response._reserve_fp(fp):
            pass
        first = time.monotonic() - t
        t = time.monotonic()
        with response._reserve_fp(fp):
            pass
        second = time.monotonic() - t
        self.assertGreaterEqual(first, 0.9)
        self.assertLess(second, 0.6)


# ── N10 y N11: la sucesión por tiempo observado; lo observado sigue desde el arranque del kernel ────────────────
class ObservedOnly(Base):
    def setUp(self):
        super().setUp()
        self.clk = {"wall": time.time(), "boot": 1000.0, "bid": "b1"}
        self.patch(obstime, "_readings", lambda: (self.clk["wall"], self.clk["boot"], self.clk["bid"]))

    def test_a_clock_set_back_a_year_does_not_block_the_succession_forever(self):
        from arx import accounts
        d = accounts.load()
        d.setdefault("accounts", {}).update({"jefe": {"role": "superadmin", "status": "active"},
                                             "ana": {"role": "admin", "status": "active"},
                                             "luis": {"role": "admin", "status": "active"}})
        with mock.patch.object(accounts, "_notify", lambda *a, **k: None), \
                mock.patch.object(accounts, "_record", lambda *a, **k: None):
            accounts._save(d)
            accounts.claim("ana", now=self.clk["wall"])
            accounts.claim("luis", now=self.clk["wall"])
            self.clk["boot"] += 72 * 3600 + 60
            self.clk["wall"] += 72 * 3600 + 60 - 365 * 86400      # el reloj, un año atrás
            self.assertEqual(accounts.process_claims(now=self.clk["wall"]), "ana")

    def test_after_a_reboot_observed_time_counts_from_the_kernel_boot(self):
        o1 = obstime.now()[1]
        obstime.save_now()
        self.clk.update(bid="b2", boot=40.0)                      # Arx mira 40 s después de arrancar el kernel
        obstime.reset_cache()
        self.assertAlmostEqual(obstime.now()[1] - o1, 40.0, 3)


if __name__ == "__main__":
    unittest.main()
