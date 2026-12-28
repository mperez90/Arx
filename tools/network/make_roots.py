#!/usr/bin/env python3
"""Genera tools/network/attest_roots.py y src/arx/tpm_roots.py: las raíces con las que la autoridad juzga la identidad que firman Azure,
Alibaba Cloud y los fabricantes de TPM (0.1.3, B68). Lo que se baja se pasa por aquí, en una carpeta propia:

    # Azure: https://learn.microsoft.com/azure/security/fundamentals/azure-certificate-authority-details (los DER)
    # Alibaba: la página «Use instance identities» de ECS, guardada con curl
    # TPM: https://go.microsoft.com/fwlink/?linkid=2097925 (TrustedTpm.cab), extraído con bsdtar -xf
    python3 tools/network/make_roots.py --azure DIR --alibaba PAGINA.html --tpm DIR

De Azure solo entran las raíces cuya huella está escrita aquí (publicada por Microsoft). Del paquete de los TPM, los
certificados autofirmados de la carpeta RootCA de cada fabricante (attest_x509 exige además que el certificado diga que
es el de la llave de respaldo de un TPM). Oracle no publica las suyas: las baja la autoridad (attest_x509.OCI_ROOTS_PATH).
"""
from __future__ import annotations

import argparse
import base64
import glob
import hashlib
import html
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "src"))

from arx import x509min  # noqa: E402

AZURE = {
    "DigiCert Global Root G2": "cb3ccbb76031e5e0138f8dd39a23f9de47ffc35e43c1144cea27d46a5ab1cb5f",
    "DigiCert Global Root G3": "31ad6648f8104138c738f39ea4320133393e3a18cc02296ef97c2ac9ef6731d0",
    "DigiCert Global Root CA": "4348a0e9444c78cb265e058d5e8944b4d84f9662bd26db257f8934a443c70161",
    "DigiCert TLS RSA4096 Root G5": "371a00dc0533b3721a7eeb40e8419e70799d2b0a0f2c1d80693165f7cec4ad75",
    "Microsoft RSA Root Certificate Authority 2017": "c741f70f4b2a8d88bf2e71c14122ef53ef10eba0cfa5e64cfa20f418853073e0",
}


def ders(path: str) -> list[bytes]:
    with open(path, "rb") as f:
        raw = f.read()
    pems = re.findall(rb"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", raw, re.S)
    return [base64.b64decode(p) for p in pems] if pems else [raw]


def rows(certs: list[tuple[str, bytes]]) -> str:
    out = []
    for name, der in certs:
        b64 = base64.b64encode(der).decode()
        out.append(f"    # {name} · sha256 {hashlib.sha256(der).hexdigest()}")
        lines = [b64[i:i + 108] for i in range(0, len(b64), 108)]
        out += [f'    "{line}"' for line in lines[:-1]] + [f'    "{lines[-1]}",']
    return "(\n" + "\n".join(out) + "\n)"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    for opt in ("--azure", "--alibaba", "--tpm"):
        ap.add_argument(opt, required=True)
    a = ap.parse_args(argv)
    azure = []
    for path in sorted(glob.glob(os.path.join(a.azure, "*"))):
        for der in ders(path):
            cert = x509min.Cert(der)
            if hashlib.sha256(der).hexdigest() == AZURE.get(cert.common_name):
                azure.append((cert.common_name, der))
    if len(azure) != len(AZURE):
        print(f"Azure: {len(azure)} of {len(AZURE)} roots", file=sys.stderr)
        return 1
    with open(a.alibaba, encoding="utf-8") as f:
        page = html.unescape(re.sub(r"<[^>]+>", "", f.read()))
    alibaba = {}
    for pem in re.findall(r"-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+?)-----END CERTIFICATE-----", page):
        try:
            cert = x509min.Cert(base64.b64decode("".join(pem.split()), validate=True))
        except ValueError:
            continue
        if cert.signed_by(cert):                  # entero: un carácter mal copiado de la página no pasa de aquí
            alibaba[cert.der] = (f"Alibaba Cloud ECS, serie {cert.serial:x}", cert.der)
    if not alibaba:
        print("Alibaba: no certificate in the page", file=sys.stderr)
        return 1
    tpm = {}
    for path in sorted(glob.glob(os.path.join(a.tpm, "*", "RootCA", "*"))):
        for der in ders(path):
            cert = x509min.Cert(der)
            organization = (cert.attributes("2.5.4.10") or [""])[0]
            name = f"{path.split(os.sep)[-3]}: {cert.common_name or organization}"
            if cert.issuer_raw == cert.subject_raw and cert.ca is not None and cert.not_after > time.time():
                tpm[der] = (name, der)
    if len(tpm) < 30:
        print(f"TPM: only {len(tpm)} roots: the package changed?", file=sys.stderr)
        return 1
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "attest_roots.py"), "w", encoding="utf-8", newline="\n") as f:
        f.write('"""Las raíces de Azure y de Alibaba Cloud (DER en base64), y las de los fabricantes de TPM, que van con Arx.\n\n'
                "Generado por tools/network/make_roots.py desde las fuentes oficiales que dice su cabecera. No editar a mano.\n"
                '"""\nfrom arx.tpm_roots import TPM  # noqa: F401 - las usa la autoridad\n\n'
                f"AZURE = {rows(azure)}\nALIBABA = {rows(list(alibaba.values()))}\n")
    with open(os.path.join(here, "..", "..", "src", "arx", "tpm_roots.py"), "w", encoding="utf-8", newline="\n") as f:
        f.write('"""Las raíces de los fabricantes de TPM (DER en base64): con ellas comprueba cada servidor su propio chip '
                "(tpmek) y la\nautoridad de la red, el de los demás.\n\nGenerado por tools/network/make_roots.py desde la "
                'fuente oficial que dice su cabecera. No editar a mano.\n"""\n'
                f"TPM = {rows(list(tpm.values()))}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
