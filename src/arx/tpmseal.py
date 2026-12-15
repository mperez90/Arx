"""Arx · tpmseal — un secreto que solo abre ESTA máquina (TPM2 vía systemd-creds), con degradación limpia.

Revisión 0.1.2 de la pista canarios (R5): una copia del disco o un respaldo de /var/lib/arx se llevaba en claro la llave
de los canarios, y con ella quien la tuviera sabía qué ficheros son cebos. Donde hay TPM2 (systemd ≥ 251:
`systemd-creds has-tpm2`) y somos root, el secreto se cifra con una llave que vive en el TPM de esta máquina
(`systemd-creds encrypt --with-key=tpm2 --name=<nombre>`): el sobre copiado a otra máquina no abre, y el nombre va atado
dentro (un credencial no se hace pasar por otro).

Degradación (documentada, nunca un fallo): sin TPM, sin systemd-creds o sin root, `seal` devuelve el secreto tal cual
dentro de un sobre «plain» — queda como estaba antes (un fichero 0600 de root: protegido de los usuarios, no de una copia
del disco) — y `unseal` lo abre igual. El sobre dice cuál de los dos es en su primera línea (`arx-sealed-v1 tpm2|plain`),
así que un fichero sellado con TPM sigue abriendo tras perderlo... solo en su máquina. Contra root VIVO en la máquina no
hay nada que hacer (puede pedir al TPM lo mismo que Arx): esto es para lo que sale del disco.

API (compartida; la pista lim-confianza la amplía con PCR y contador NV): available(), seal(name, data), unseal(name,
blob). Solo la biblioteca estándar.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess

HEADER = b"arx-sealed-v1"
_NAME = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")
_state: dict = {"available": None}
TIMEOUT_S = 30


def _creds() -> str | None:
    return os.environ.get("ARX_SYSTEMD_CREDS") or shutil.which("systemd-creds")   # la variable, solo para pruebas


def available() -> bool:
    """¿Hay TPM2 utilizable por systemd-creds aquí (y somos root)? Un «sí» se recuerda; un «no», nunca (verificación de
    la pista, T1: un fallo pasajero al arrancar no puede dejar el proceso entero sin TPM)."""
    if not _state["available"]:
        ok = False
        tool = _creds()
        if tool and (os.geteuid() == 0 or os.environ.get("ARX_SYSTEMD_CREDS")):
            try:
                ok = subprocess.run([tool, "has-tpm2", "--quiet"], capture_output=True,
                                    timeout=TIMEOUT_S).returncode == 0
            except (OSError, subprocess.SubprocessError):
                ok = False
        _state["available"] = ok
    return _state["available"]


def seal(name: str, data: bytes) -> bytes:
    """El sobre de `data` atado a `name`: con TPM2, el de systemd-creds; sin él, «plain» (degradación limpia)."""
    if not _NAME.fullmatch(name):
        raise ValueError("bad credential name")
    if available():
        try:
            r = subprocess.run([_creds(), "encrypt", "--with-key=tpm2", f"--name={name}", "-", "-"], input=data,
                               capture_output=True, timeout=TIMEOUT_S)
            if r.returncode == 0 and r.stdout:
                return HEADER + b" tpm2\n" + r.stdout
        except (OSError, subprocess.SubprocessError):
            pass
    return HEADER + b" plain\n" + data.hex().encode("ascii")


def unseal(name: str, blob: bytes) -> bytes:
    """El secreto; ValueError si no abre (otra máquina u otro TPM, otro nombre, sobre roto, sin systemd-creds)."""
    head, _, body = bytes(blob).partition(b"\n")
    parts = head.split()
    if len(parts) != 2 or parts[0] != HEADER or not _NAME.fullmatch(name):
        raise ValueError("not a sealed blob")
    if parts[1] == b"plain":
        try:
            return bytes.fromhex(body.decode("ascii").strip())
        except (UnicodeDecodeError, ValueError):
            raise ValueError("broken plain blob") from None
    if parts[1] != b"tpm2" or not _creds():
        raise ValueError("cannot open a TPM2 blob here")
    try:
        r = subprocess.run([_creds(), "decrypt", f"--name={name}", "-", "-"], input=body, capture_output=True,
                           timeout=TIMEOUT_S)
    except (OSError, subprocess.SubprocessError):
        raise ValueError("systemd-creds failed") from None
    if r.returncode != 0:
        raise ValueError("the TPM2 blob does not open on this machine")
    return r.stdout
