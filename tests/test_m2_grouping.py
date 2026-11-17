"""Pista Q · M2 — incidentes agrupados por causa común (v0.0.9.1). Spec §M2. Yo implemento (TDD).

El grueso vive en arx.modules.explain (junto a M1). Agrupa (finding, outcome) por: misma transacción de
paquetes (autoría dpkg/apt), misma sesión (auid+ses o login_users), misma unidad o misma ruta. Una alerta por
grupo, severidad = la máxima, nunca esconde un crit ni baja severidad.
"""
import os

os.environ["ARX_LANG"] = "es"

import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import explain  # noqa: E402


def _f(kind="integrity", sev="high", item="/etc/x", by=None, target=None, fp=None):
    finding = {"kind": kind, "sev": sev, "item": item, "set": kind, "detail": f"{item} changed",
               "target": target or {"path": item}}
    if by:
        finding["by"] = by
    outcome = {"fp": fp or (item + sev), "sev": sev, "tier": 2, "detail": finding["detail"]}
    return (finding, outcome)


def _dpkg(exe="/usr/bin/dpkg", auid="0", ses="3"):
    return [{"exe": exe, "pid": 10, "uid": 0, "auid": auid, "ses": ses}]


def _session(auid="1000", ses="7", exe="/usr/bin/sed"):
    return [{"exe": exe, "pid": 20, "uid": 0, "auid": auid, "ses": ses}]


class CauseDetection(unittest.TestCase):

    def test_dpkg_authorship_is_a_package_cause(self):
        c = explain.cause(_f(by=_dpkg())[0])
        self.assertEqual(c[0], "package")

    def test_apt_authorship_is_a_package_cause(self):
        self.assertEqual(explain.cause(_f(by=_dpkg(exe="/usr/bin/apt-get"))[0])[0], "package")

    def test_same_auid_and_ses_is_a_session_cause(self):
        c = explain.cause(_f(by=_session(auid="1000", ses="7"))[0])
        self.assertEqual(c, ("session", "1000:7"))

    def test_a_login_is_a_session_cause(self):
        c = explain.cause(_f(kind="login_users", target={"user": "root@203.0.113.7"}, item="root@203.0.113.7")[0])
        self.assertEqual(c[0], "session")

    def test_unit_then_path_fallback(self):
        self.assertEqual(explain.cause(_f(target={"unit": "web.service"})[0]), ("unit", "web.service"))
        self.assertEqual(explain.cause(_f(target={"path": "/etc/sudoers"})[0]), ("path", "/etc/sudoers"))


class Grouping(unittest.TestCase):

    def test_a_package_transaction_becomes_one_group(self):
        pairs = [_f(item="/etc/apt/x", by=_dpkg(), fp="a"),
                 _f(item="/usr/bin/newbin", kind="executables", by=_dpkg(), fp="b"),
                 _f(item="/lib/x.so", kind="executables", by=_dpkg(), fp="c")]
        groups = explain.group_findings(pairs)
        self.assertEqual(len(groups), 1)
        self.assertEqual(len(groups[0]["members"]), 3)
        self.assertEqual(groups[0]["cause"], "package")

    def test_three_persistences_in_one_session_are_one_group_with_max_severity(self):
        pairs = [_f(item="/etc/cron.d/x", sev="high", by=_session(), fp="a"),
                 _f(item="/etc/sudoers.d/x", sev="crit", by=_session(), fp="b"),
                 _f(item="/root/.ssh/authorized_keys", sev="high", by=_session(), fp="c")]
        groups = explain.group_findings(pairs)
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["sev"], "crit")                 # la máxima
        self.assertEqual([m[0]["sev"] for m in groups[0]["members"]][0], "crit")  # crit primero
        self.assertEqual(len(groups[0]["members"]), 3)

    def test_grouping_never_drops_a_member_or_lowers_severity(self):
        pairs = [_f(sev="crit", by=_session(), fp="a"), _f(sev="low", by=_session(), fp="b"),
                 _f(sev="high", target={"unit": "other.service"}, fp="c")]  # otra causa
        groups = explain.group_findings(pairs)
        allm = [m for g in groups for m in g["members"]]
        self.assertEqual(len(allm), 3)                             # no se pierde ninguno
        self.assertIn("crit", [g["sev"] for g in groups])

    def test_findings_without_a_cause_are_their_own_group(self):
        pairs = [_f(target={}, item="x", fp="a"), _f(target={}, item="y", fp="b")]
        self.assertEqual(len(explain.group_findings(pairs)), 2)


class CauseHardening(unittest.TestCase):
    """HZ#M2-2 (ruta exacta del gestor) y HZ#M2-3 (login por ses fiable)."""

    def test_a_fake_package_manager_path_is_not_a_package_cause(self):
        for exe in ("/tmp/dpkg", "/usr/local/bin/apt", "/home/u/apt-get"):
            c = explain.cause(_f(by=[{"exe": exe, "auid": "1000", "ses": "5", "pid": 1}])[0])
            self.assertNotEqual(c[0], "package", exe)   # cae a sesión, no «paquete»

    def test_the_real_package_manager_path_is_a_package_cause(self):
        self.assertEqual(explain.cause(_f(by=[{"exe": "/usr/bin/dpkg"}])[0])[0], "package")

    def test_a_login_with_a_reliable_ses_joins_that_session(self):
        f = {"kind": "login_users", "target": {"user": "root@1.2.3.4", "auid": "0", "ses": "7"},
             "item": "root@1.2.3.4"}
        self.assertEqual(explain.cause(f), ("session", "0:7"))   # se junta con lo que escribió esa sesión

    def test_a_login_without_ses_stays_separate_by_user(self):
        f = {"kind": "login_users", "target": {"user": "root@1.2.3.4"}, "item": "root@1.2.3.4"}
        self.assertEqual(explain.cause(f), ("session", "login:root@1.2.3.4"))


class BatchAlert(unittest.TestCase):
    """HZ#M2-1: un mensaje por lote con todos los grupos; cabe en 3900."""

    def test_two_causes_in_one_message(self):
        sess = _session()
        dpkg = [{"exe": "/usr/bin/dpkg"}]
        groups = explain.group_findings([_f(item="/etc/a", by=sess, fp="a"),
                                         _f(item="/etc/apt/b", by=dpkg, fp="b")])
        msg = explain.batch_alert(groups, assessment="análisis del motor")
        self.assertTrue(msg.count("\n\n") >= 1)                       # un solo mensaje, varios bloques
        self.assertIn("análisis del motor", msg)                      # el análisis, al final

    def test_many_single_groups_fit_in_3900(self):
        pairs = [_f(item=f"/tmp/x{i}", kind="executables", target={}, sev="high", fp=f"fp{i:03d}")
                 for i in range(60)]
        groups = explain.group_findings(pairs)
        msg = explain.batch_alert(groups, assessment="x" * 500)
        self.assertLessEqual(len(msg), 3900)
        self.assertIn("arx status", msg)                              # cae al modo compacto


class GroupAlert(unittest.TestCase):

    def _session_group(self, n, crit_at=None):
        pairs = []
        for i in range(n):
            sev = "crit" if i == crit_at else "high"
            pairs.append(_f(item=f"/etc/x{i}", sev=sev, by=_session(), fp=f"fp{i:02d}"))
        return explain.group_findings(pairs)[0]

    def test_group_alert_has_title_cause_and_members(self):
        g = self._session_group(3, crit_at=1)
        msg = explain.group_alert(g)
        self.assertIn("3", msg)                       # recuento en el título
        self.assertTrue(any(tok in msg for tok in ("sesión", "session", "1000")))
        self.assertIn("fp01", msg)                    # ids de los miembros

    def test_more_than_ten_members_list_ten_and_a_count(self):
        g = self._session_group(30)
        msg = explain.group_alert(g)
        self.assertIn("30", msg)                      # el recuento total aparece
        self.assertLessEqual(msg.count("fp"), 12)     # no se listan los 30 (≈10 + algún "fp" del texto)

    def test_group_alert_fits_in_4096(self):
        g = self._session_group(30)
        self.assertLessEqual(len(explain.group_alert(g)), 4096)

    def test_a_crit_is_always_first(self):
        g = self._session_group(5, crit_at=4)
        self.assertEqual(g["members"][0][0]["sev"], "crit")


if __name__ == "__main__":
    unittest.main()
