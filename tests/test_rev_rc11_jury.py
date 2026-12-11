"""Revisión de código (pista Q, rc11) de src/arx/jury.py: defectos con su prueba en rojo; el arreglo es del centro.

HZ#1  draw() con un informante sin ASN, país o prefijo (None o ausente) no excluye a nadie por ese atributo: los jurados
      sin atributo se descartan (falla cerrado), pero el informante sin atributo deja pasar a todos (falla abierto).
      «Quedan fuera quien informa y quien comparte con él país, ASN o prefijo» deja de cumplirse.
HZ#2  target_ip() da por global la misma IPv4 escrita como IPv6 mapeada (::ffff:a.b.c.d), compatible (::a.b.c.d) o
      NAT64 (64:ff9b::a.b.c.d): un mismo atacante IPv4 vale como cuatro objetivos distintos y esquiva los topes por
      objetivo (un caso por objetivo y ventana, dos sorteos por objetivo en 30 días); y la regla /128 resultante no
      bloquea el tráfico IPv4 de verdad.

Corre con:  python -m unittest tests.test_rev_rc11_jury
"""
import os

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import jury  # noqa: E402

CID = "ab" * 32
RAND = "cd" * 32
REPORTER_ASN = 64500


def _node(i: int, asn: int) -> dict:
    return {"node": hashlib.sha256(f"juror-{i}".encode()).hexdigest(), "x25519": "00" * 32, "asn": asn,
            "country": ["DE", "FR", "NL", "PL", "SE", "IT", "PT"][i % 7], "prefix_h": f"p{i:03d}"}


class ReporterWithoutAttributes(unittest.TestCase):
    """HZ#1: una piscina diversa (siempre da jurado). Si al informante le falta ASN, país o prefijo, no se puede
    garantizar que ningún jurado lo comparta: no debe haber jurado (como con un jurado sin atributo)."""

    def setUp(self):
        self.pool = [_node(i, 65000 + i) for i in range(60)]   # ASN y prefijo distintos; 7 países

    def _draw(self, **reporter):
        return jury.draw(CID, 1, RAND, self.pool, {"node": "ee" * 32, **reporter}, n=7)

    def test_control_known_attributes_draw_a_jury(self):
        self.assertIsNotNone(self._draw(asn=REPORTER_ASN, country="ES", prefix_h="p-rep"))

    def test_control_a_juror_without_asn_is_left_out(self):
        pool = [dict(p, asn=None) if i % 2 else p for i, p in enumerate(self.pool)]
        panel = jury.draw(CID, 1, RAND, pool, {"node": "ee" * 32, "asn": 1, "country": "ES", "prefix_h": "x"}, n=7)
        self.assertTrue(panel and all(p["asn"] is not None for p in panel))

    def test_unknown_reporter_asn_draws_no_jury(self):
        self.assertIsNone(self._draw(asn=None, country="ES", prefix_h="p-rep"),
                          "con el ASN del informante desconocido no se puede garantizar la exclusión")

    def test_unknown_reporter_country_draws_no_jury(self):
        self.assertIsNone(self._draw(asn=REPORTER_ASN, country=None, prefix_h="p-rep"))

    def test_unknown_reporter_prefix_draws_no_jury(self):
        self.assertIsNone(self._draw(asn=REPORTER_ASN, country="ES", prefix_h=None))

    def test_missing_reporter_fields_draw_no_jury(self):
        self.assertIsNone(self._draw())


class EmbeddedIPv4Targets(unittest.TestCase):
    """HZ#2: una IPv4 disfrazada de IPv6 no es un objetivo válido (ni otro objetivo distinto del de la IPv4)."""

    IPV4 = "185.220.101.5"
    FORMS = ("::ffff:185.220.101.5", "::185.220.101.5", "64:ff9b::185.220.101.5", "::ffff:b9dc:6505",
             "64:ff9b:1::b9dc:6505")

    def test_control_plain_ipv4_is_a_target(self):
        self.assertEqual(jury.target_ip(self.IPV4), self.IPV4)

    def test_embedded_forms_are_not_targets(self):
        for form in self.FORMS:
            with self.subTest(form=form):
                self.assertIsNone(jury.target_ip(form))

    def test_report_with_embedded_target_is_rejected(self):
        for form in self.FORMS:
            ip = jury.target_ip(form) or form
            report = {"ctx": "arx-report-v1", "net": "lab", "node": "aa" * 32, "at": 1_797_000_000,
                      "target": {"type": "ip", "value": ip}, "kind": "c2", "tactics": [], "timeline": [],
                      "samples": [], "ai": {"verdict": "confirm", "confidence": 80}}
            with self.subTest(form=form):
                self.assertEqual(jury.report_problem(report, "lab"), "target")


if __name__ == "__main__":
    unittest.main()
