"""0.1.2 · límites · L4-4: los pendientes antiguos con prefijo ambiguo (`fp_unknown`) se reconcilian por su contenido.

Antes de 0.1.2 el id de un pendiente era `fingerprint(finding)[:6]` (o «a» + 5 en los de la IA) y no se guardaba la
huella entera. Con dos hallazgos que empezaban igual, la migración de la tercera ronda (C-10) los dejaba en
`fp_unknown`: ni la IA ni la contención los casaban nunca. Ahora la huella se recupera de lo que el propio pendiente
guarda (es el sha1 de su `fp_key`, o de «kind|detail»: el id tiene que ser su prefijo, una comprobación de 24 bits) y,
si el detalle cambió después (una ráfaga), del registro de incidentes sellado, que llevó la huella entera desde el
principio.

Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import response  # noqa: E402
from unittest import mock  # noqa: E402


def _fp(basis: str) -> str:
    return hashlib.sha1(basis.encode()).hexdigest()[:10]


def _colliding_keys(prefix_len: int = 6, kind: str = "executables") -> tuple[str, str]:
    """Dos fp_key distintos cuyas huellas comparten los primeros `prefix_len` hex (cumpleaños: unos miles de intentos)."""
    seen: dict[str, str] = {}
    i = 0
    while True:
        key = f"{kind}|/tmp/.x/{i}"
        p = _fp(key)[:prefix_len]
        if p in seen:
            return seen[p], key
        seen[p] = key
        i += 1


class _State(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.tmp, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.tmp, "c")
        os.makedirs(os.environ["ARX_STATE_DIR"], exist_ok=True)
        response._findings_cache.update(sig=None, data=None)
        response._migrated.update(sig=None, data=None)

    def write(self, findings: dict, pending: list, incidents: list | None = None):
        config.write_json(response._findings_path(), findings)
        config.write_json(response._pending_path(), pending)
        if incidents is not None:
            with open(response._incidents_path(), "w", encoding="utf-8") as f:
                for e in incidents:
                    f.write(json.dumps(e) + "\n")
        response._findings_cache.update(sig=None, data=None)
        response._migrated.update(sig=None, data=None)


class LegacyPendingsReconciled(_State):
    def test_an_ambiguous_prefix_is_resolved_by_its_own_fp_key(self):
        a, b = _colliding_keys()
        fa, fb = _fp(a), _fp(b)
        self.assertEqual(fa[:6], fb[:6])
        self.write({fa: {"kind": "executables", "detail": "nuevo: /tmp/.x/a"},
                    fb: {"kind": "executables", "detail": "nuevo: /tmp/.x/b"}},
                   [{"id": fb[:6], "kind": "executables", "detail": "nuevo: /tmp/.x/b", "fp_key": b,
                     "remediation": "r", "target": {"exe": "/tmp/.x/b"}}])
        p = response._load_pending()[0]
        self.assertEqual(p.get("fp"), fb, "la huella sale de su propio fp_key")
        self.assertFalse(p.get("fp_unknown"))
        self.assertTrue(response.pending_is(p, fb))
        self.assertFalse(response.pending_is(p, fa))

    def test_without_fp_key_the_kind_and_detail_give_the_print(self):
        detail_a, detail_b = None, None
        seen, i = {}, 0
        while detail_b is None:   # dos «kind|detail» con el mismo prefijo
            d = f"suid nuevo: /home/u/{i}"
            p = _fp(f"suid_new|{d}")[:6]
            if p in seen:
                detail_a, detail_b = seen[p], d
            seen[p] = d
            i += 1
        fa, fb = _fp(f"suid_new|{detail_a}"), _fp(f"suid_new|{detail_b}")
        self.write({fa: {"kind": "suid_new"}, fb: {"kind": "suid_new"}},
                   [{"id": fa[:6], "kind": "suid_new", "detail": detail_a, "fp_key": None, "remediation": "r",
                     "target": {"path": "/home/u/x"}}])
        self.assertEqual(response._load_pending()[0].get("fp"), fa)

    def test_an_old_ai_proposal_without_its_incident_is_resolved_too(self):
        a, b = _colliding_keys(prefix_len=5)
        fa, fb = _fp(a), _fp(b)
        self.write({fa: {"kind": "executables"}, fb: {"kind": "executables"}},
                   [{"id": "a" + fa[:5], "kind": "executables", "detail": "x", "fp_key": a, "remediation": "r",
                     "ai_action": "contain", "target": {}}])
        p = response._load_pending()[0]
        self.assertEqual(p.get("fp"), fa)
        self.assertEqual(p.get("ai_action"), "contain")

    def test_a_burst_that_changed_the_detail_is_resolved_from_the_sealed_incident_log(self):
        """Sin fp_key y con el detalle reescrito por una ráfaga, la huella ya no se puede recalcular; el registro de
        incidentes la llevó entera con el detalle original."""
        seen, i, pair = {}, 0, None
        while pair is None:
            d = f"integridad: /etc/cron.d/{i}"
            p = _fp(f"integrity|{d}")[:6]
            if p in seen:
                pair = (seen[p], d)
            seen[p] = d
            i += 1
        first_a, first_b = pair
        fa, fb = _fp(f"integrity|{first_a}"), _fp(f"integrity|{first_b}")
        incidents = [
            {"at": "2026-12-01T10:00:00+00:00", "fp": fb, "finding_kind": "integrity", "detail": first_b, "tier": 2,
             "target": {"path": "/etc/cron.d/b"}},
            {"at": "2026-12-01T10:00:01+00:00", "fp": fa, "finding_kind": "integrity", "detail": first_a, "tier": 2,
             "target": {"path": "/etc/cron.d/a"}},
        ]
        self.write({fa: {"kind": "integrity", "detail": "revisado"}, fb: {"kind": "integrity", "detail": "otro"}},
                   [{"id": fa[:6], "kind": "integrity", "detail": "integridad: /etc/cron.d/a (3 cambios)",
                     "fp_key": None, "remediation": "r", "target": {"path": "/etc/cron.d/a"}}], incidents)
        p = response._load_pending()[0]
        self.assertEqual(p.get("fp"), fa, "la del incidente con el mismo tipo y el mismo objetivo")
        self.assertFalse(p.get("fp_unknown"))

    def test_two_incidents_that_both_fit_leave_it_unknown(self):
        """Lo que no se puede probar no se adivina: dos huellas que casan igual de bien con el pendiente."""
        seen, i, pair = {}, 0, None
        while pair is None:
            d = f"x{i}"
            p = _fp(f"integrity|{d}")[:6]
            if p in seen:
                pair = (seen[p], d)
            seen[p] = d
            i += 1
        fa, fb = _fp(f"integrity|{pair[0]}"), _fp(f"integrity|{pair[1]}")
        incidents = [{"fp": f, "finding_kind": "integrity", "detail": "d", "target": {"path": "/etc/x"}}
                     for f in (fa, fb)]
        self.write({fa: {"kind": "integrity"}, fb: {"kind": "integrity"}},
                   [{"id": fa[:6], "kind": "integrity", "detail": "cambiado", "fp_key": None, "remediation": "r",
                     "target": {"path": "/etc/x"}}], incidents)
        p = response._load_pending()[0]
        self.assertFalse(p.get("fp"))
        self.assertTrue(p.get("fp_unknown"))

    def test_an_unknown_item_left_by_the_third_round_is_reconciled_again(self):
        """Los que la tercera ronda ya marcó `fp_unknown` (guardados así en disco) también se reconcilian."""
        a, b = _colliding_keys()
        fa, fb = _fp(a), _fp(b)
        self.write({fa: {"kind": "executables"}, fb: {"kind": "executables"}},
                   [{"id": fa[:6], "kind": "executables", "detail": "d", "fp_key": a, "remediation": "r",
                     "fp_unknown": True, "target": {}}])
        p = response._load_pending()[0]
        self.assertEqual(p.get("fp"), fa)
        self.assertNotIn("fp_unknown", p)

    def test_a_forged_fp_key_that_does_not_fit_the_id_is_not_trusted(self):
        """El id tiene que ser prefijo de la huella recalculada: un fp_key que no da ese prefijo no vale."""
        a, b = _colliding_keys()
        fa, fb = _fp(a), _fp(b)
        self.write({fa: {"kind": "executables"}, fb: {"kind": "executables"}},
                   [{"id": fa[:6], "kind": "executables", "detail": "d", "fp_key": "executables|/otra/cosa",
                     "remediation": "r", "target": {}}])
        p = response._load_pending()[0]
        self.assertFalse(p.get("fp"))
        self.assertTrue(p.get("fp_unknown"))


class ReviewL4Pendings(_State):
    """Revisión L4 (M8 y punto 9 de L4-4)."""

    def test_m8_a_unique_prefix_of_another_kind_or_target_is_not_its_finding(self):
        """Un atacante fuerza 24 bits con un hallazgo suyo (otro tipo u otro objetivo): ya no se le asigna el pendiente
        de otro, aunque sea el único con ese prefijo."""
        legit = _fp("executables|/usr/local/bin/good-and-gone")
        forged_kind = legit[:6] + "f" * 4
        for finding in ({"kind": "suid_new", "detail": "x", "target": {"exe": "/tmp/evil"}},
                        {"kind": "executables", "detail": "x", "target": {"exe": "/tmp/evil"}},
                        {"kind": "executables", "detail": "x", "target": {"exe": "/tmp/evil", "pid": 4242}}):
            self.write({forged_kind: finding},
                       [{"id": legit[:6], "kind": "executables", "detail": "nuevo: /usr/local/bin/good-and-gone",
                         "fp_key": "cambiado", "remediation": "r", "target": {"exe": "/usr/local/bin/good-and-gone",
                                                                              "pid": 4242}}])
            p = response._load_pending()[0]
            self.assertIsNone(p.get("fp"), finding)
            self.assertTrue(p.get("fp_unknown"))
        self.assertNotIn("pid", response._TARGET_KEYS)

    def test_m8_same_kind_and_stable_target_is_its_finding(self):
        fp = _fp("executables|/usr/local/bin/tool") + "0"
        self.write({fp: {"kind": "executables", "detail": "y", "target": {"exe": "/usr/local/bin/tool", "pid": 1}}},
                   [{"id": fp[:6], "kind": "executables", "detail": "nuevo: /usr/local/bin/tool", "fp_key": "otro",
                     "remediation": "r", "target": {"exe": "/usr/local/bin/tool", "pid": 999}}])
        self.assertEqual(response._load_pending()[0].get("fp"), fp)

    def test_point9_an_unknown_pending_is_linked_when_its_finding_comes_back(self):
        fp = _fp("executables|/opt/app/run") + "1"
        pend = [{"id": fp[:6], "kind": "executables", "detail": "nuevo: /opt/app/run", "fp_key": "otro",
                 "remediation": "r", "target": {"exe": "/opt/app/run"}}]
        self.write({}, pend)
        migrated = response._load_pending()
        self.assertTrue(migrated[0].get("fp_unknown"))
        response._save_pending(migrated)
        st = response.load_findings()
        st[fp[:6] + "9" * 4] = {"kind": "executables", "detail": "z", "target": {"exe": "/tmp/otro"}}   # no es él
        response._save_findings(st)
        self.assertTrue(config.read_json(response._pending_path(), [])[0].get("fp_unknown"))
        st[fp] = {"kind": "executables", "detail": "nuevo: /opt/app/run", "target": {"exe": "/opt/app/run"}}
        response._save_findings(st)
        p = config.read_json(response._pending_path(), [])[0]
        self.assertEqual(p.get("fp"), fp, "vuelve su hallazgo: enlazado")
        self.assertFalse(p.get("fp_unknown"))
        with open(response._incidents_path(), encoding="utf-8") as f:
            self.assertIn("pending_linked", f.read())


if __name__ == "__main__":
    unittest.main()
