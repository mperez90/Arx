#!/usr/bin/env python3
"""Genera src/arx/attest_aws.py: la llave RSA de AWS de cada región para comprobar la firma base64 (RSA-SHA256) del
documento de identidad de una instancia (nodo verificado, rc12).

Fuente: la página oficial «AWS public certificates» (regions-certs.html), una sección por región con tres pestañas
(DSA, RSA, RSA-2048). Se toma la de RSA y se exige que cada certificado esté firmado por su propia llave
(sha256WithRSA): un certificado mal copiado o manipulado no entra. La página se baja aparte (curl) y se pasa aquí:

    curl -sL -o regions-certs.html https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/regions-certs.html
    python3 tools/network/aws_certs.py regions-certs.html > src/arx/attest_aws.py

Los certificados actuales vencen en 2029: hay que regenerarlo antes (lo dice `NOT_AFTER`).
"""
from __future__ import annotations

import hashlib
import html
import re
import sys

sys.path.insert(0, __import__("os").path.join(__import__("os").path.dirname(__file__), "..", "..", "src"))

from arx import attest  # noqa: E402

PEM = re.compile(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)


def extract(page: str) -> dict[str, str]:
    """{región: PEM de la pestaña RSA}."""
    parts = re.split(r'id="([a-z]+(?:-[a-z]+)+-\d)-cert"', page)
    out = {}
    for i in range(1, len(parts) - 1, 2):
        region, body = parts[i], parts[i + 1]
        m = re.search(r'id="rsa"(.*?)(?:id="rsa-2048"|$)', body, re.S)
        if not m:
            continue
        pems = PEM.findall(html.unescape(re.sub(r"<[^>]+>", "", m.group(1))))
        if pems:
            out[region] = pems[0]
    return out


def not_after(pem: str) -> str:
    """El vencimiento (UTCTime del campo validity), para avisar antes de que caduquen."""
    der = attest.pem_der(pem)
    m = re.findall(rb"\x17\x0d(\d{12}Z)", der)
    return m[1].decode() if len(m) > 1 else "?"


def main(path: str) -> int:
    page = open(path, encoding="utf-8").read()
    certs = extract(page)
    if len(certs) < 30:
        print(f"only {len(certs)} regions found: the page changed?", file=sys.stderr)
        return 1
    rows, ends = [], set()
    for region in sorted(certs):
        n, e = attest.cert_rsa_key(certs[region])          # lanza si la autofirma no cuadra
        fp = hashlib.sha256(attest.pem_der(certs[region])).hexdigest()
        ends.add(not_after(certs[region]))
        rows.append(f'    "{region}": (0x{n:x},\n        {e}),  # sha256 {fp}')
    print('"""Las llaves RSA de AWS por región para la firma base64 del documento de identidad de una instancia.\n\n'
          "Generado por tools/network/aws_certs.py desde la página oficial «AWS public certificates» (pestaña RSA de "
          "cada región);\ncada certificado comprobado con su propia firma (sha256WithRSA; sha1WithRSA en alguna región). No "
          "editar a mano.\n" '"""')
    print(f'NOT_AFTER = "{min(ends)}"  # el primero que vence (UTC, AAMMDDhhmmssZ): regenerar antes')
    print(f"REGIONS = {len(rows)}")
    print("KEYS = {")
    print("\n".join(rows))
    print("}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
