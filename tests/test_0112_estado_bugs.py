"""0.1.2 · pista «estado» · 07-#7 (un «ya bloqueada» no es reincidencia ni gasta freno) y 03-H13 (lo que va a nft,
validado en un solo sitio y sin el ámbito IPv6).
Corre con:  python3 scripts/run_tests.py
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

from arx import config  # noqa: E402
from arx.modules import response  # noqa: E402


class Isolated(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        for k, sub in (("ARX_CONFIG_DIR", "cfg"), ("ARX_STATE_DIR", "state")):
            old = os.environ.get(k)
            os.environ[k] = os.path.join(self.tmp, sub)
            self.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                            else os.environ.pop(k, None))
        self.calls, self.scripts = [], []

        class R:
            returncode, stderr, stdout = 0, "", ""

        class Absent(R):
            returncode = 1

        def fake_run(argv, **kw):
            self.calls.append(list(argv))
            if list(argv[:2]) == ["nft", "-f"]:
                self.scripts.append(kw.get("input") or "")
            if list(argv[:3]) == ["nft", "get", "element"]:
                return Absent()
            return R()
        self.patch(response.subprocess, "run", fake_run)
        self.patch(response, "_is_linux_root", lambda: True)
        self.patch(response, "_nft_available", lambda: True)
        self.patch(response, "_nft_setup", lambda: True)
        self.patch(response, "_never_block_ips", lambda: set())

    def patch(self, obj, name, value):
        p = mock.patch.object(obj, name, value)
        p.start()
        self.addCleanup(p.stop)

    def nft_adds(self):
        return [" ".join(c) for c in self.calls if c[:3] == ["nft", "add", "element"]] + \
            [s for s in self.scripts if "add element" in s]


def brute(ip, fails=8, user="root"):
    return {"sev": "high", "kind": "auth_bruteforce", "target": {"ip": ip, "user": user},
            "detail": f"{fails} fallos de autenticación desde {ip} (usuario más probado: {user})",
            "fp_key": f"auth_bruteforce|{fails} fallos de autenticación desde {ip} (usuario más probado: {user})"}


def strikes(ip):
    return ((config.read_json(response._strikes_path(), {}) or {}).get("ip") or {}).get(ip, {}).get("n", 0)


class AlreadyBlockedIsNotARepeat(Isolated):
    """07-#7: la huella de la fuerza bruta cambia con el número de fallos; una IP que ya está bloqueada y sigue saliendo
    en el registro (líneas que llegan tarde, sesiones ya abiertas con ufw) «caía» en cada barrido: un strike más (la
    escalera 1 h → 6 h → 24 h → 7 d sin que hubiera vuelto) y una acción más del freno (el cupo «net», 20/h)."""

    def test_a_still_blocked_ip_with_a_new_count_neither_strikes_nor_spends_the_brake(self):
        now = datetime.now(timezone.utc)
        ip = "176.53.159.197"
        first = response.handle(brute(ip, 8), enforce=True, cfg={}, now=now)
        self.assertTrue(first.get("revert"), first.get("status"))
        self.assertEqual(strikes(ip), 1)
        self.assertEqual(len(response.recent_actions(now)), 1)
        adds = len(self.nft_adds())
        for i, n in enumerate((13, 21, 34)):   # el mismo ataque, visto con otra cuenta de fallos en cada barrido
            out = response.handle(brute(ip, n), enforce=True, cfg={}, now=now + timedelta(minutes=1 + i))
            self.assertNotIn("bloqueada otra vez", out["status"])
            self.assertIn("ya estaba bloqueada", out["status"])
        self.assertEqual(strikes(ip), 1)
        self.assertEqual(len(response.recent_actions(now)), 1)
        self.assertEqual(len(self.nft_adds()), adds)   # nada nuevo en el kernel: el bloqueo de antes sigue
        self.assertEqual(response.repeat_ttl(ip, now), 360)   # la escalera, donde estaba

    def test_when_the_block_expires_and_it_comes_back_the_ladder_goes_on(self):
        now = datetime.now(timezone.utc)
        ip = "176.53.159.198"
        response.handle(brute(ip, 8), enforce=True, cfg={}, now=now)
        response.handle(brute(ip, 13), enforce=True, cfg={}, now=now + timedelta(minutes=5))
        later = now + timedelta(minutes=61)
        response.expire_blocks(later)
        out = response.handle(brute(ip, 21), enforce=True, cfg={}, now=later)
        self.assertEqual(out.get("repeat_ttl_min"), 360, out.get("status"))
        self.assertEqual(strikes(ip), 2)

    def test_the_origin_of_a_locked_account_already_blocked_does_not_spend_the_brake(self):
        ip = "77.239.124.217"
        response._save_blocks([{"fp": "o", "origin_of": "test", "decision": "pending", "expires_at": None,
                                "revert": {"tool": "nft_ip", "ip": ip}}])
        before = len(response.recent_actions())
        with mock.patch.object(response, "protected_reason", lambda f, cfg: None):
            status = response._block_origin(ip, "backup", {}, indefinite=True)
        self.assertIn("ya estaba bloqueada", status)
        self.assertEqual(len(response.recent_actions()), before)

    def test_a_scan_from_an_ip_already_blocked_does_not_strike(self):
        now = datetime.now(timezone.utc)
        ip = "198.51.100.77"
        response.handle(brute(ip, 8), enforce=True, cfg={}, now=now)
        scan = {"sev": "high", "kind": "port_scan", "target": {"ip": ip, "syn_only": True},
                "detail": f"escaneo desde {ip}", "fp_key": f"port_scan|{ip}"}
        out = response.handle(scan, enforce=True, cfg={}, now=now + timedelta(minutes=2))
        self.assertIn("ya estaba bloqueada", out["status"])
        self.assertEqual(len(response.recent_actions(now)), 1)


class StrictElements(Isolated):
    """03-H13: lo que va a `nft` sale de UNA función estricta (`_element_of`) que comparten la reversión, la reposición
    y la renovación. `ipaddress` acepta desde Python 3.9 el ámbito IPv6 con cualquier texto (`fe80::1%x; flush ruleset`
    es una dirección válida y `str()` lo conserva), y nft acepta `;` entre órdenes: un registro editado bastaba para
    meter una orden en `nft -f` o en los argumentos de `nft delete`."""

    EVIL = ("fe80::1%x; flush ruleset", "fe80::1%x } ; flush ruleset ; add element inet arx b { ::1",
            "2001:db8::1%eth0")

    def test_a_scope_id_is_never_an_element(self):
        for ip in self.EVIL:
            for tool in ("nft_ip", "nft_scan", "nft_tarpit", "nft_ctr_iso"):
                with self.assertRaises(ValueError, msg=(tool, ip)):
                    response._element_of({"tool": tool, "ip": ip})
                self.assertIsNone(response._revert_argv({"tool": tool, "ip": ip}), (tool, ip))
            with self.assertRaises(ValueError):
                response._element_of({"tool": "nft_c2", "ip": ip, "port": 443})
            self.assertIsNone(response._revert_argv({"tool": "nft_c2", "ip": ip, "port": 443}))
            self.assertIsNone(response._revert_argv({"tool": "ufw_ip", "ip": ip}))
        for net in ("fe80::%x;flush ruleset/64", "2001:db8::%a/64"):
            with self.assertRaises(ValueError):
                response._element_of({"tool": "nft_net", "net": net})
            self.assertIsNone(response._revert_argv({"tool": "nft_net", "net": net}))

    def test_the_exceptions_of_a_confinement_are_strict_too(self):
        got = response._valid_allow([["tcp", self.EVIL[0], 443], ["udp", "2001:0db8::0001", 53], ["tcp", "10.0.0.1", True],
                                     ["tcp", "10.0.0.1", 389]])
        self.assertEqual(got, [("udp", "2001:db8::1", 53), ("tcp", "10.0.0.1", 389)])

    def test_ports_protocols_and_sets_are_strict(self):
        for rv in ({"tool": "nft", "port": True, "proto": "tcp"}, {"tool": "nft", "port": "22", "proto": "tcp"},
                   {"tool": "nft", "port": 22, "proto": "tcp;"}, {"tool": "nft_c2", "ip": "198.51.100.9", "port": 0},
                   {"tool": "nft_flood", "ip": "198.51.100.9", "set": "flood_r; flush ruleset"},
                   {"tool": "nft_ip", "ip": 3325256713}, {"tool": "nft_ip", "ip": " 198.51.100.9"}):
            with self.assertRaises(ValueError, msg=rv):
                response._element_of(rv)
            self.assertIsNone(response._revert_argv(rv), rv)

    def test_the_revert_and_the_element_are_the_same_function(self):
        for rv in ({"tool": "nft", "port": 8080, "proto": "udp"}, {"tool": "nft_ip", "ip": "2001:0db8:0000::0001"},
                   {"tool": "nft_scan", "ip": "198.51.100.9"}, {"tool": "nft_c2", "ip": "198.51.100.9", "port": 4444},
                   {"tool": "nft_tarpit", "ip": "198.51.100.9"}, {"tool": "nft_ctr_iso", "ip": "10.1.2.3"},
                   {"tool": "nft_flood", "ip": "198.51.100.9", "set": "flood_c"},
                   {"tool": "nft_net", "net": "77.239.124.0/24"}):
            name, element = response._element_of(rv)
            self.assertEqual(response._revert_argv(rv), ["nft", "delete", "element", "inet", "arx", name,
                                                         f"{{ {element} }}"], rv)
        self.assertEqual(response._element_of({"tool": "nft_ip", "ip": "2001:0db8:0000::0001"}),
                         ("block_ipv6", "2001:db8::1"))   # canónica

    def test_a_tampered_record_never_reaches_nft(self):
        now = datetime.now(timezone.utc)
        bad = {"tool": "nft_c2", "ip": self.EVIL[0], "port": 443}
        response._save_blocks([{"fp": "c", "decision": "pending", "expires_at": None, "revert": bad,
                                "applied_at": response._iso(now)},
                               {"fp": "i", "expires_at": response._iso(now + timedelta(minutes=30)),
                                "revert": {"tool": "nft_ip", "ip": self.EVIL[1]}, "applied_at": response._iso(now)}])
        response.renew_native(now)
        response.restore_kernel_blocks(now)
        response.unblock("c", now=now)
        sent = [" ".join(c) for c in self.calls if c and c[0] == "nft"] + self.scripts
        self.assertFalse([x for x in sent if "flush" in x or "%" in x], sent)


class PutAndPlanFromTheSamePlace(Isolated):
    """Revisión independiente (bajas): «poner» en nft por `_element_of` también (flood, aislamiento de contenedores,
    tarpit, puertos, IP, C2), y el plan de un confinamiento sin lo que ya confina otro bloqueo."""

    def test_a_scope_id_is_never_put_either(self):
        f = {"kind": "flood", "target": {"what": "rate", "ip": "fe80::1%x; flush ruleset"}, "detail": "x"}
        status, revert = response._flood_response(f, f["target"], {})
        self.assertIsNone(revert)
        f = {"kind": "flood", "target": {"what": "http", "ip": "fe80::1%x; flush ruleset", "shaped": True},
             "detail": "x"}
        status, revert = response._flood_response(f, f["target"], {})
        self.assertIsNone(revert)
        sent = [" ".join(c) for c in self.calls if c and c[0] == "nft"] + self.scripts
        self.assertFalse([x for x in sent if "flush" in x or "%" in x], sent)

    def test_every_put_goes_through_element_of(self):
        import ast
        import glob
        pkg = os.path.join(os.path.dirname(__file__), "..", "src", "arx", "modules", "response")
        paths = sorted(glob.glob(os.path.join(pkg, "*.py")))   # 05-B R4: response es un paquete
        self.assertTrue(paths)
        bad = []
        for path in paths:
            with open(path, encoding="utf-8") as fh:
                bad += self._puts_outside(ast.parse(fh.read()), os.path.basename(path))
        self.assertEqual(bad, [])

    @staticmethod
    def _puts_outside(tree, name):
        import ast
        bad = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and getattr(node.func, "id", getattr(node.func, "attr", "")) == "_nft_put":
                fn = next((f for f in ast.walk(tree) if isinstance(f, ast.FunctionDef)
                           and f.lineno <= node.lineno <= f.end_lineno and f.name in ("_nft_put_rv", "upgrade_blocks")),
                          None)
                if fn is None:
                    bad.append(node.lineno)
            if isinstance(node, ast.List) and len(node.elts) >= 3 and all(isinstance(e, ast.Constant)
                                                                          for e in node.elts[:3]) \
                    and [e.value for e in node.elts[:3]] == ["nft", "add", "element"]:
                fn = next((f for f in ast.walk(tree) if isinstance(f, ast.FunctionDef)
                           and f.lineno <= node.lineno <= f.end_lineno), None)
                # reapply: la reposición de un elemento por el registro de herramientas (05-B R1), que lo saca de
                # _element_of como restore_kernel_blocks antes
                if fn is not None and fn.name not in ("_nft_add", "_nft_put", "restore_kernel_blocks", "reapply") \
                        and not fn.name.startswith(("_confine", "_pin", "_restore_conf", "_nft_cgroup")):
                    bad.append((fn.name, node.lineno))
        return [(name, b) for b in bad]

    def test_the_plan_of_a_confinement_leaves_out_what_another_block_confines(self):
        from arx.modules import provenance
        response._save_blocks([{"fp": "otro", "expires_at": None, "revert": {
            "tool": "confine", "exe": "/usr/sbin/a", "units": [{"unit": "a.service", "path": "system.slice/a.service",
                                                               "set": "confined2"}], "scopes": []}}])
        units = {101: ("system.slice/a.service", "a.service"), 102: ("system.slice/b.service", "b.service")}
        with mock.patch.object(provenance, "unit_of", lambda pid: units.get(pid)), \
                mock.patch.object(response, "_in_container", lambda pid: False), \
                mock.patch.object(response, "_already_confined", lambda pid, rv: False):
            plan = response._confine_plan([101, 102])
        self.assertEqual([u["unit"] for u in plan["units"]], ["b.service"])


if __name__ == "__main__":
    unittest.main()
