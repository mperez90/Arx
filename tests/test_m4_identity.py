"""Pista Q · M4 (v0.0.9.1) — identidad del administrador por su clave SSH. Pruebas en ROJO (TDD).

Hoy un acceso de una cuenta conocida desde una IP nueva es high (piloto rc2: el login de gestión del Mac). M4:
una clave CONOCIDA desde otro sitio es lo normal de un admin (low); una clave que nadie aprobó es lo que importa
(high). Spec: DevelopDocs/pistas/s/m4-identidad-spec.md.

Estas pruebas definen la interfaz mínima que `I` implementará en `sensors`. Están en ROJO contra el código
actual (las funciones aún no existen).

## Interfaz mínima esperada (la implementa I)

`sensors.parse_accepted(line: str) -> dict | None`
    Devuelve None salvo que la línea case el formato COMPLETO de sshd (proceso `sshd` de OpenSSH 9.x o
    `sshd-session` de OpenSSH 10): `Accepted <método> for <user> from <ip> port <n> ssh2: …`. Anclado al formato
    entero: una línea recortada, inyectada o un «Invalid user …» NO casan. Al casar, devuelve:
        {
          "user": str, "origin": str, "port": int,
          "method": "publickey" | "password" | "keyboard-interactive",
          "key_type": str | None,       # "ED25519", "RSA", "ECDSA", "ED25519-SK", "ED25519-CERT", …
          "fingerprint": str | None,    # "SHA256:…" (la huella de la clave; None en password/teclado)
          "cert": None | {"id": str, "serial": int, "ca_type": str, "ca_fingerprint": "SHA256:…"},
        }

`sensors.access_severity(access: dict, known_keys: set[str], known_cas: set[str]) -> str`
    Severidad de un acceso desde un ORIGEN NUEVO (los orígenes ya conocidos no pasan por aquí). `known_keys` =
    huellas de las claves del `authorized_keys`/`authorized_keys2` SELLADO de ese usuario (canon de
    `cfgsem.authorized_keys`); `known_cas` = huellas de las CA selladas (`TrustedUserCAKeys` / `cert-authority`).
    Devuelve:
      - "low"  si es `publickey` con un certificado cuya `ca_fingerprint` está en `known_cas`;
      - "low"  si es `publickey` con una clave cuya `fingerprint` está en `known_keys`;
      - "high" si hay huella pero no es conocida (clave añadida tras sellar, o inyectada);
      - "high" si es `password`/`keyboard-interactive` (no hay identidad que reconocer) o no hay huella.

Ejecutar:  python3 -m pytest tests/test_m4_identity.py -q
"""
import os

os.environ["ARX_LANG"] = "es"

import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import sensors  # noqa: E402

# ── líneas REALES de sshd ─────────────────────────────────────────────────────
# Debian 13 (OpenSSH 10, proceso `sshd-session`): capturadas en arx-deb13-rc9 con claves de usar y tirar.
D13_ED25519 = ("Nov 13 10:23:26 lima-arx-deb13-rc9 sshd-session[175069]: Accepted publickey for root from "
               "127.0.0.1 port 51562 ssh2: ED25519 SHA256:MWxFK9KxROPDq/hgywo8+fEgt6+BysR+YCp7pncd5XU")
D13_RSA = ("Nov 13 10:23:27 lima-arx-deb13-rc9 sshd-session[175104]: Accepted publickey for root from "
           "127.0.0.1 port 51576 ssh2: RSA SHA256:ju7LaiScnZr9cbn14Uv6NzgGT32032+SJgaHnUEZPGc")
D13_ECDSA = ("Nov 13 10:23:28 lima-arx-deb13-rc9 sshd-session[175116]: Accepted publickey for root from "
             "127.0.0.1 port 51584 ssh2: ECDSA SHA256:Ev5gT3XVCO2GPFBNKoSrGPbZ83sITJ/zEbV9+MKIMVU")
D13_CERT = ("Nov 15 07:50:01 lima-arx-deb13-rc9 sshd-session[175225]: Accepted publickey for root from "
            "127.0.0.1 port 47338 ssh2: ED25519-CERT SHA256:v5EEN2D3DUMBnIIWa/Y0rVX9ECJVtjJguKfsEY2t9f8 "
            "ID admin-laptop (serial 0) CA ED25519 SHA256:b/xmvdH05MOTLXwmoe3+m3Na+x12DYZ8v3MLEbu8bcU")
D13_INVALID = ("Nov 15 07:49:20 lima-arx-deb13-rc9 sshd-session[175146]: Connection closed by invalid user "
               "noexiste 127.0.0.1 port 51600 [preauth]")

# Ubuntu 24.04 (OpenSSH 9.x, proceso `sshd`): mismo formato tras «Accepted», prefijo `sshd[pid]:`. El archivo
# pre-reinstalación no guardó líneas Accepted y arx-u24 no está entre mis recursos; se reproduce el formato real.
U24_ED25519 = ("2026-11-09T18:40:12.001234+00:00 arx-u24 sshd[2048]: Accepted publickey for ubuntu from "
               "203.0.113.7 port 54022 ssh2: ED25519 SHA256:n0tARealButWellFormedFingerprint0000000000Ab")
U24_SK = ("2026-11-09T18:41:00.100000+00:00 arx-u24 sshd[2061]: Accepted publickey for ubuntu from "
          "203.0.113.7 port 54040 ssh2: ED25519-SK SHA256:SkFidoKeyFingerprintWellFormed0000000000abCd")
U24_PASSWORD = ("2026-11-09T18:42:30.000000+00:00 arx-u24 sshd[2075]: Accepted password for ubuntu from "
                "198.51.100.3 port 51999 ssh2")
U24_KEYBOARD = ("2026-11-09T18:43:10.000000+00:00 arx-u24 sshd[2080]: Accepted keyboard-interactive/pam for "
                "ubuntu from 198.51.100.3 port 52010 ssh2")

# huellas conocidas (como si estuvieran en el authorized_keys sellado)
FP_ED = "SHA256:MWxFK9KxROPDq/hgywo8+fEgt6+BysR+YCp7pncd5XU"
FP_RSA = "SHA256:ju7LaiScnZr9cbn14Uv6NzgGT32032+SJgaHnUEZPGc"
CA_FP = "SHA256:b/xmvdH05MOTLXwmoe3+m3Na+x12DYZ8v3MLEbu8bcU"


class ParsesRealAcceptedLines(unittest.TestCase):

    def test_ed25519_real_debian13(self):
        a = sensors.parse_accepted(D13_ED25519)
        self.assertIsNotNone(a)
        self.assertEqual((a["user"], a["origin"], a["port"]), ("root", "127.0.0.1", 51562))
        self.assertEqual((a["method"], a["key_type"], a["fingerprint"], a["cert"]),
                         ("publickey", "ED25519", FP_ED, None))

    def test_rsa_and_ecdsa_real(self):
        self.assertEqual(sensors.parse_accepted(D13_RSA)["fingerprint"], FP_RSA)
        self.assertEqual(sensors.parse_accepted(D13_RSA)["key_type"], "RSA")
        self.assertEqual(sensors.parse_accepted(D13_ECDSA)["key_type"], "ECDSA")

    def test_certificate_real_with_id_and_ca(self):
        a = sensors.parse_accepted(D13_CERT)
        self.assertEqual(a["method"], "publickey")
        self.assertEqual(a["key_type"], "ED25519-CERT")
        self.assertEqual(a["fingerprint"], "SHA256:v5EEN2D3DUMBnIIWa/Y0rVX9ECJVtjJguKfsEY2t9f8")
        self.assertIsNotNone(a["cert"])
        self.assertEqual(a["cert"]["id"], "admin-laptop")
        self.assertEqual(a["cert"]["serial"], 0)
        self.assertEqual(a["cert"]["ca_type"], "ED25519")
        self.assertEqual(a["cert"]["ca_fingerprint"], CA_FP)

    def test_ubuntu2404_sshd_process_and_sk_key(self):
        a = sensors.parse_accepted(U24_ED25519)
        self.assertEqual((a["user"], a["origin"], a["key_type"]), ("ubuntu", "203.0.113.7", "ED25519"))
        self.assertEqual(sensors.parse_accepted(U24_SK)["key_type"], "ED25519-SK")

    def test_password_and_keyboard_have_no_fingerprint(self):
        p = sensors.parse_accepted(U24_PASSWORD)
        self.assertEqual((p["method"], p["key_type"], p["fingerprint"], p["cert"]),
                         ("password", None, None, None))
        k = sensors.parse_accepted(U24_KEYBOARD)
        self.assertEqual(k["method"], "keyboard-interactive")
        self.assertIsNone(k["fingerprint"])


class LogInjectionCannotForgeAnIdentity(unittest.TestCase):

    def test_an_invalid_user_line_is_not_an_accepted_login(self):
        self.assertIsNone(sensors.parse_accepted(D13_INVALID))

    def test_a_truncated_or_garbage_line_is_rejected(self):
        for bad in ("Accepted publickey for root from 1.2.3.4",            # sin port/ssh2/huella
                    "Accepted publickey for root",                          # recortada
                    "pwned Accepted publickey for root from 1.2.3.4 port 22 ssh2: ED25519",  # sin SHA256
                    "random log line",
                    "Nov 15 00:00:00 h sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2"):
            self.assertIsNone(sensors.parse_accepted(bad), bad)

    def test_a_wellformed_but_injected_line_with_unknown_fingerprint_is_high(self):
        # un atacante que inyecta una línea con formato perfecto pero huella que nadie selló: parsea, pero no es low
        forged = ("Nov 15 00:00:00 h sshd[1]: Accepted publickey for root from 203.0.113.9 port 22 ssh2: "
                  "ED25519 SHA256:ForgedKeyNobodyEverSealedThisOne000000000x")
        a = sensors.parse_accepted(forged)
        self.assertIsNotNone(a)  # el formato es válido; la defensa es que la huella no es conocida
        self.assertEqual(sensors.access_severity(a, known_keys={FP_ED}, known_cas=set()), "high")


class SeverityFromKnownIdentity(unittest.TestCase):

    def test_known_key_from_a_new_ip_is_low(self):
        a = sensors.parse_accepted(D13_ED25519)
        self.assertEqual(sensors.access_severity(a, known_keys={FP_ED}, known_cas=set()), "low")

    def test_a_key_added_after_sealing_is_high(self):
        a = sensors.parse_accepted(D13_RSA)  # su huella NO está en lo sellado
        self.assertEqual(sensors.access_severity(a, known_keys={FP_ED}, known_cas=set()), "high")

    def test_known_ca_certificate_is_low_unknown_ca_is_high(self):
        a = sensors.parse_accepted(D13_CERT)
        self.assertEqual(sensors.access_severity(a, known_keys=set(), known_cas={CA_FP}), "low")
        self.assertEqual(sensors.access_severity(a, known_keys=set(), known_cas=set()), "high")

    def test_password_and_keyboard_are_always_high(self):
        self.assertEqual(sensors.access_severity(sensors.parse_accepted(U24_PASSWORD),
                                                 known_keys=set(), known_cas=set()), "high")
        self.assertEqual(sensors.access_severity(sensors.parse_accepted(U24_KEYBOARD),
                                                 known_keys=set(), known_cas=set()), "high")

    def test_a_retired_key_used_again_is_high(self):
        # una clave que estuvo y se retiró de authorized_keys (ya no está en lo sellado) no debe volver como low
        a = sensors.parse_accepted(D13_ED25519)
        self.assertEqual(sensors.access_severity(a, known_keys=set(), known_cas=set()), "high")


if __name__ == "__main__":
    unittest.main()
