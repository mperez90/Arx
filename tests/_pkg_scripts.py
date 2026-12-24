"""The package scripts as build-deb.sh and build-rpm.sh leave them: the placeholders replaced by what they stand for."""
import base64
import os

ROOT = os.path.join(os.path.dirname(__file__), "..")


def _read(name, binary=False):
    path = os.path.join(ROOT, "packaging", name)
    if binary:
        with open(path, "rb") as f:
            return f.read()
    with open(path, encoding="utf-8") as f:
        return f.read()


def inline(text: str) -> str:
    recovery = _read("pkg-recovery.sh").replace("@ARX_TPM_PRECHECK_B64@\n",
                                                base64.encodebytes(_read("tpm-precheck.py", True)).decode())
    return text.replace("@ARX_PKG_STOP@\n", _read("pkg-stop.sh")).replace("@ARX_RECOVERY_CHECK@\n", recovery) \
        .replace("@ARX_GATE_RESCUE@\n", base64.encodebytes(_read("gate-rescue.py", True)).decode())
