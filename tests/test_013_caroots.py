"""Arx 0.1.3 · caroots: las autoridades de certificación que acepta el servidor, por lo que son y no por su fichero.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import base64  # noqa: E402
import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from arx.modules import baseline, caroots, pkgdb, pkgtx, provenance, sensors, statsig, workwin  # noqa: E402

SEALED = {"meta": {"sealed": True}}


def tlv(tag, *parts):
    body = b"".join(parts)
    n = len(body)
    size = bytes([n]) if n < 128 else bytes([0x82]) + n.to_bytes(2, "big")
    return bytes([tag]) + size + body


def cert(name, org="Pruebas", ca=True, issuer=None, until=b"20400101000000Z", dns=()):
    """Un certificado mínimo: lo justo para leer de quién es, hasta cuándo vale y si es una autoridad."""
    def dn(cn):
        def at(oid, text):
            return tlv(0x31, tlv(0x30, tlv(6, oid), tlv(12, text.encode())))
        return tlv(0x30, at(b"\x55\x04\x0a", org), at(b"\x55\x04\x03", cn))
    exts = [tlv(0x30, tlv(6, b"\x55\x1d\x13"), tlv(1, b"\xff"), tlv(4, tlv(0x30, *([tlv(1, b"\xff")] if ca else []))))]
    if dns:
        exts.append(tlv(0x30, tlv(6, b"\x55\x1d\x11"), tlv(4, tlv(0x30, *(tlv(0x82, d.encode()) for d in dns)))))
    alg = tlv(0x30, tlv(6, b"\x2a\x86\x48"))
    tbs = tlv(0x30, tlv(0xA0, tlv(2, b"\x02")), tlv(2, b"\x01"), alg, dn(issuer or name),
              tlv(0x30, tlv(23, b"250101000000Z"), tlv(24, until)), dn(name), tlv(0x30, alg, tlv(3, b"\0" * 40)),
              tlv(0xA3, tlv(0x30, *exts)))
    return tlv(0x30, tbs, alg, tlv(3, b"\0" * 40))


def pem(*ders):
    return b"".join(b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(d) + b"-----END CERTIFICATE-----\n" for d in ders)


def jks(*ders):
    out = b"\xfe\xed\xfe\xed" + struct.pack(">II", 2, len(ders))
    for i, d in enumerate(ders):
        alias = f"a{i}".encode()
        out += struct.pack(">IH", 2, len(alias)) + alias + b"\0" * 8 + struct.pack(">H", 5) + b"X.509" + \
            struct.pack(">I", len(d)) + d
    return out + b"\0" * 20


def p12(*ders):
    bag = bytes.fromhex("2a864886f70d010c0a0103")
    data = bytes.fromhex("2a864886f70d010701")
    bags = [tlv(0x30, tlv(6, bag), tlv(0xA0, tlv(0x30, tlv(6, caroots._CERT_BAG), tlv(0xA0, tlv(4, d))))) for d in ders]
    safe = tlv(0x30, tlv(0x30, tlv(6, data), tlv(0xA0, tlv(4, tlv(0x30, *bags)))))
    return tlv(0x30, tlv(2, b"\x03"), tlv(0x30, tlv(6, data), tlv(0xA0, tlv(4, safe))))


class Leer(unittest.TestCase):
    def test_lo_que_dice_un_certificado(self):
        c = caroots.parse(cert("Raiz Uno"))
        self.assertEqual(("Raiz Uno (Pruebas)", True, True), (c["name"], c["ca"], c["self"]))
        self.assertEqual("Raiz Uno (Pruebas), válida hasta 2040-01-01", caroots._label(c))
        hoja = caroots.parse(cert("web", ca=False, dns=("web.example",)))
        self.assertEqual((False, ["web.example"]), (hoja["ca"], hoja["dns"]))
        self.assertIsNone(caroots.parse(b"\x30\x05abc"))

    def test_los_almacenes_de_java(self):
        a, b = cert("Raiz Uno"), cert("Raiz Dos")
        self.assertEqual([a, b], caroots._jks(jks(a, b)))
        self.assertEqual([a, b], caroots._pkcs12(p12(a, b)))
        with self.assertRaises((ValueError, struct.error)):
            caroots._jks(jks(a)[:60])

    def test_el_formato_de_p11_kit(self):
        a = cert("Raiz Uno")
        text = b'[p11-kit-object-v1]\nclass: x-certificate-extension\nvalue: "' + \
            "".join(f"%{c:02x}" for c in a).encode() + b'"\n'
        self.assertEqual([a], caroots._texts(text))


class Juzgar(unittest.TestCase):
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp(prefix="arx-caroots-"))
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.local, self.pkg, self.hashed = (f"{self.d}/{n}" for n in ("local", "pkg", "certs"))
        for d in (self.local, self.pkg, self.hashed):
            os.mkdir(d)
        self.java, self.bundle = f"{self.d}/cacerts", f"{self.hashed}/ca-certificates.crt"
        self.sets, self.owner, self.signed, self.wins, self.authors = {}, {}, True, [], {}
        caroots._state.update(quick=None, full=0.0, seen={}, bad={}, gone={}, verdict={}, wait={}, names={})
        caroots._files.clear()
        for p in (mock.patch.object(caroots, "SOURCES", (self.local,)), mock.patch.object(caroots, "PACKAGED", (self.pkg,)),
                  mock.patch.object(caroots, "BUNDLES", (self.bundle,)), mock.patch.object(caroots, "HASHED", (self.hashed,)),
                  mock.patch.object(caroots, "JAVA", (self.java,)), mock.patch.object(sensors, "_is_root", lambda: True),
                  mock.patch.object(statsig, "RACY_NS", -10**18),
                  mock.patch.object(pkgdb, "owner", lambda p: self.owner.get(p)),
                  mock.patch.object(provenance, "intact", lambda p, k: True),
                  mock.patch.object(pkgtx, "verified_owner", lambda p: self.owner.get(p) if self.signed else None),
                  mock.patch.object(pkgtx, "windows", lambda: {}), mock.patch.object(pkgtx, "open_now", lambda *a: False),
                  mock.patch.object(workwin, "windows", lambda: self.wins),
                  mock.patch.object(sensors, "authors_of", lambda p, since=None: self.authors.get(p, [])),
                  mock.patch.object(baseline, "adopt_items", self._adopt),
                  mock.patch.object(baseline, "update_items", self._update)):
            p.start()
            self.addCleanup(p.stop)
        self.old = cert("Raiz Vieja")
        self.put(f"{self.pkg}/vieja.crt", pem(self.old), owner="ca-certificates")
        self.put(self.bundle, pem(self.old))
        self.assertEqual([], self.sweep())

    def _adopt(self, key, items):
        self.sets.setdefault(key, {str(i): 1 for i in items})

    def _update(self, key, add=(), remove=()):
        for i in remove:
            self.sets[key].pop(i, None)
        self.sets[key].update({str(i): 1 for i in add})

    def put(self, path, data, owner=None):
        with open(path, "wb") as f:
            f.write(data)
        if owner:
            self.owner[path] = owner

    def sweep(self):
        return caroots.sweep(SEALED, self.sets)

    def test_una_autoridad_nueva_se_dice_con_su_nombre_y_se_acepta(self):
        self.put(f"{self.local}/nueva.crt", pem(cert("Raiz Nueva")))
        f, = self.sweep()
        self.assertEqual(("high", "ca_root_new"), (f["sev"], f["kind"]))
        self.assertIn("Raiz Nueva (Pruebas), válida hasta 2040-01-01", f["detail"])
        self.put(self.bundle, pem(self.old, cert("Raiz Nueva")))
        again, = self.sweep()
        self.assertEqual(f["fp_key"], again["fp_key"])
        self._update("ca_roots", add=[f["item"]])
        self.assertEqual([], self.sweep())

    def test_la_del_paquete_no_se_dice(self):
        new = cert("Raiz Nueva")
        self.put(f"{self.pkg}/nueva.crt", pem(new), owner="ca-certificates")
        self.put(self.bundle, pem(self.old, new))
        self.assertEqual([], self.sweep())
        self.assertIn(caroots.parse(new)["fp"], self.sets["ca_roots"])

    def test_la_de_un_paquete_sin_firmar_es_media(self):
        self.signed = False
        self.put(f"{self.local}/empresa.crt", pem(cert("Empresa")), owner="empresa-ca")
        f, = self.sweep()
        self.assertEqual("med", f["sev"])
        self.assertIn("empresa-ca", f["why"])

    def test_la_de_una_ventana_de_trabajo_se_dice_una_vez(self):
        path = f"{self.local}/empresa.crt"
        self.put(path, pem(cert("Empresa")))
        at = os.stat(path).st_ctime
        self.wins = [{"account": "ana", "loginuid": 1000, "ses": 7, "since": at - 60, "until": at + 60}]
        self.assertEqual([], self.sweep())              # el registro de quién escribió aún no ha llegado
        self.authors[path] = [{"auid": "1000", "ses": "7", "at": at}]
        f, = self.sweep()
        self.assertEqual("low", f["sev"])
        self.assertIn("ana", f["why"])
        self.assertEqual([], self.sweep())

    def test_la_de_otra_sesion_no_es_de_la_ventana(self):
        path = f"{self.local}/empresa.crt"
        self.put(path, pem(cert("Empresa")))
        at = os.stat(path).st_ctime
        self.wins = [{"account": "ana", "loginuid": 1000, "ses": 7, "since": at - 60, "until": at + 60}]
        self.authors[path] = [{"auid": "1000", "ses": "8", "at": at}]
        with mock.patch.object(caroots, "WAIT_S", 0):
            self.assertEqual("high", self.sweep()[0]["sev"])

    def test_el_certificado_del_propio_servidor_no_se_dice(self):
        with mock.patch.object(caroots.socket, "gethostname", lambda: "srv1.example"):
            self.put(f"{self.hashed}/snakeoil.pem", pem(cert("srv1", ca=False)))
            os.symlink("snakeoil.pem", f"{self.hashed}/0a1b2c3d.0")
            self.assertEqual([], self.sweep())
            self.put(f"{self.hashed}/otro.pem", pem(cert("otro", ca=False, dns=("deb.example",))))
            os.symlink("otro.pem", f"{self.hashed}/0a1b2c3e.0")
            f, = self.sweep()
        self.assertEqual("med", f["sev"])
        self.assertIn("deb.example", f["why"])

    def test_el_nombre_completo_del_servidor_tambien_es_suyo(self):
        hosts, resolv = f"{self.d}/hosts", f"{self.d}/resolv.conf"
        self.put(hosts, b"127.0.0.1 localhost\n127.0.1.1 srv1.corp.example srv1\n10.0.0.9 deb.example # srv1.nota.example\n")
        self.put(resolv, b"nameserver 10.0.0.1\nsearch lan.example\n")
        with mock.patch.object(caroots.socket, "gethostname", lambda: "srv1"), mock.patch.object(caroots, "HOSTS", hosts), \
                mock.patch.object(caroots, "RESOLV", resolv), \
                mock.patch.object(caroots.socket, "getfqdn", side_effect=AssertionError("sin preguntar a la red")):
            for i, name in enumerate(("srv1.corp.example", "srv1.lan.example")):
                self.put(f"{self.hashed}/{name}.pem", pem(cert(name, ca=False, dns=(name,))))
                os.symlink(f"{name}.pem", f"{self.hashed}/0a1b2c{i}d.0")
            self.assertEqual([], self.sweep())
            for i, dns in enumerate((("deb.example",), ("srv1.nota.example",), ("srv1.corp.example", "deb.example"))):
                self.put(f"{self.hashed}/otro{i}.pem", pem(cert(f"otro{i}", ca=False, dns=dns)))
                os.symlink(f"otro{i}.pem", f"{self.hashed}/0a1b2c{i}e.0")
            self.assertEqual(["med"] * 3, [f["sev"] for f in self.sweep()])

    def test_dos_java_puestos_a_la_vez_se_dicen_una_vez_cada_uno(self):
        other = f"{self.d}/cacerts-app"
        with mock.patch.object(caroots, "JAVA", (self.java, other)):
            self.put(self.java, jks(self.old, cert("Java Uno"), cert("Java Dos")))
            self.put(other, jks(self.old, cert("Java Uno"), cert("Java Dos"), cert("Java Tres")))
            self.assertEqual([("low", self.java), ("low", other)], sorted((f["sev"], f["target"]["path"]) for f in self.sweep()))
            self.assertEqual([], self.sweep())
            # y desde ahí, lo que se añada a cualquiera de los dos se dice por separado
            self.put(other, jks(self.old, cert("Java Uno"), cert("Java Dos"), cert("Java Tres"), cert("Java Cuatro")))
            f, = self.sweep()
        self.assertEqual("high", f["sev"])
        self.assertIn("Java Cuatro", f["detail"])

    def test_un_java_nuevo_no_explica_lo_que_tambien_esta_en_uno_conocido(self):
        other = f"{self.d}/cacerts-app"
        with mock.patch.object(caroots, "JAVA", (self.java, other)):
            self.put(self.java, jks(self.old, cert("Java Uno")))
            self.sweep()
            self.put(self.java, jks(self.old, cert("Java Uno"), cert("Java Dos")))
            self.put(other, jks(self.old, cert("Java Dos"), cert("Java Tres")))
            got = {f["sev"]: f for f in self.sweep()}
        self.assertEqual({"low", "high"}, set(got))
        self.assertIn("Java Dos", got["high"]["detail"])
        self.assertNotIn("Java Dos", got["low"]["detail"])

    def test_un_java_recien_puesto_se_dice_una_vez_y_luego_cada_autoridad(self):
        self.put(self.java, jks(self.old, cert("Java Uno"), cert("Java Dos")))
        f, = self.sweep()
        self.assertEqual("low", f["sev"])
        self.assertIn("2 autoridades", f["detail"])
        self.assertEqual([], self.sweep())
        self.put(self.java, jks(self.old, cert("Java Uno"), cert("Java Dos"), cert("Java Tres")))
        f, = self.sweep()
        self.assertEqual("high", f["sev"])
        self.assertIn("Java Tres", f["detail"])

    def test_un_almacen_que_deja_de_leerse(self):
        self.put(self.java, jks(self.old))
        self.assertEqual([], self.sweep())
        self.put(self.java, b"\xfe\xed\xfe\xedroto")
        self.assertEqual(["med"], [f["sev"] for f in self.sweep()])

    def test_la_retirada_se_dice_una_vez_y_a_la_segunda(self):
        two = cert("Raiz Dos")
        self.put(self.bundle, pem(self.old, two))
        self.put(f"{self.pkg}/dos.crt", pem(two), owner="ca-certificates")
        self.sweep()
        self.put(self.bundle, pem(self.old))
        self.assertEqual([], self.sweep())
        for k in caroots._state["gone"]:
            caroots._state["gone"][k] -= 61
        f, = self.sweep()
        self.assertEqual(("low", "ca_root_gone"), (f["sev"], f["kind"]))
        self.assertIn("Raiz Dos", f["detail"])
        self.assertEqual([], self.sweep())

    def test_en_reposo_no_se_vuelve_a_leer(self):
        self.sweep()
        with mock.patch.object(caroots, "look", side_effect=AssertionError("se releyó")):
            self.sweep()

    def test_lo_que_ya_habia_se_adopta_y_se_nombra(self):
        self.put(f"{self.local}/empresa.crt", pem(cert("Empresa")))
        self.sets.clear()
        f, = self.sweep()
        self.assertEqual("info", f["sev"])
        self.assertIn("Empresa", f["detail"])
        self.assertEqual([], self.sweep())


if __name__ == "__main__":
    unittest.main()
