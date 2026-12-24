"""Arx (0.1.2): before installing over an Arx that does not seal its gate's state with the TPM yet, would the first gate
of this version find that this TPM already had an NV counter?

The first gate creates Arx's counter after writing its state; the TPM makes a new counter start above the highest one
it ever had (the specification), and a counter born above 1 means this is not a first installation: the gate takes
from the disk only what does not loosen it, and the accounts' codes work again once each account writes its 12
recovery words (arx account recover). The package scripts ask this first so that the owner knows before anything is
replaced. It only reads (GetCapability, NV_ReadPublic): it creates nothing and changes nothing in the TPM.

Standalone (the new package is not on the disk yet): the package scripts run it from base64 with `python3 -I`.
Prints one word and exits 0: «counter» (Arx's own counter, or another written counter, is there), «none» (no counter
the TPM shows) or «sealed» (this machine already sealed the gate's state with the TPM: the upgrade is not a first
time). Exits 2 with «unknown» if the TPM cannot be read.
"""
import os
import struct
import sys

DEVICES = ("/dev/tpmrm0", "/dev/tpm0")
STATE = "/var/lib/arx"
GATE_SEAL_KEY = "arx-gate-auth.tpmkey"      # tpmseal._key_path(selfprotect.GATE_SEAL)
TPM_ST_NO_SESSIONS = 0x8001
CC_GET_CAPABILITY = 0x0000017A
CC_NV_READPUBLIC = 0x00000169
TPM_CAP_HANDLES = 0x00000005
NV_FIRST, NV_COUNT = 0x01000000, 64
TPMA_NV_WRITTEN = 1 << 29
TPM_NT_COUNTER = 1


def _xfer(dev, cc, body):
    cmd = struct.pack(">HII", TPM_ST_NO_SESSIONS, 10 + len(body), cc) + body
    fd = os.open(dev, os.O_RDWR | getattr(os, "O_CLOEXEC", 0))
    try:
        os.write(fd, cmd)
        resp = os.read(fd, 4096)
    finally:
        os.close(fd)
    if len(resp) < 10:
        raise OSError("short answer from the TPM")
    _tag, size, rc = struct.unpack(">HII", resp[:10])
    return rc, resp[10:size]


def nv_indices(dev):
    out, start = [], NV_FIRST
    for _ in range(16):
        rc, data = _xfer(dev, CC_GET_CAPABILITY, struct.pack(">III", TPM_CAP_HANDLES, start, NV_COUNT))
        if rc != 0:
            raise OSError("GetCapability: 0x%x" % rc)
        more = data[0]
        _cap, n = struct.unpack(">II", data[1:9])
        handles = [struct.unpack(">I", data[9 + 4 * i:13 + 4 * i])[0] for i in range(n)]
        out += [h for h in handles if h >> 24 == 0x01]
        if not more or not handles:
            break
        start = handles[-1] + 1
    return out


def written_counter(dev, index):
    rc, data = _xfer(dev, CC_NV_READPUBLIC, struct.pack(">I", index))
    if rc != 0 or len(data) < 12:
        return False
    attrs = struct.unpack(">I", data[8:12])[0]       # TPM2B_NV_PUBLIC: size(2) nvIndex(4) nameAlg(2) attributes(4)
    return (attrs >> 4) & 0xF == TPM_NT_COUNTER and bool(attrs & TPMA_NV_WRITTEN)


def main():
    if os.path.exists(os.path.join(STATE, GATE_SEAL_KEY)):
        print("sealed")
        return 0
    dev = next((d for d in DEVICES if os.path.exists(d)), None)
    if dev is None:
        print("none")
        return 0
    try:
        found = any(written_counter(dev, i) for i in nv_indices(dev))
    except (OSError, ValueError, struct.error, IndexError):
        print("unknown")
        return 2
    print("counter" if found else "none")
    return 0


if __name__ == "__main__":
    sys.exit(main())
