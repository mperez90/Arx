#!/usr/bin/env python3
"""Lab de imposibles/08 (root, dentro de la VM): imapast contra el IMA real del núcleo y la cita de un TPM (swtpm).

  ima_lab.py scen <unidad>...      veredicto de cada unidad de prueba (y de judge) en JSON
  ima_lab.py log                   registro: medidas, coherencia, tiempo de lectura, política, ancla
  ima_lab.py extends <fichero>     los valores sha256 con que se extiende el PCR 10 (uno por línea) y su número
  ima_lab.py verify <dir> <n> [last_reset]   la cita de <dir> (q.msg, q.sig, ak.pub, nonce) contra las n primeras
"""
import hashlib
import json
import os
import subprocess
import sys
import time

os.environ["ARX_LANG"] = "es"
from arx.modules import imapast  # noqa: E402


def main_pid(unit: str) -> int:
    out = subprocess.run(["systemctl", "show", "-p", "MainPID", "--value", unit], capture_output=True, text=True)
    return int(out.stdout.strip() or 0)


def scen(units):
    entries = imapast.read_log()
    rule_list, source = imapast.rules(entries=entries)
    idx = imapast.index(entries)
    out = {"source": source}
    for u in units:
        pid = main_pid(u)
        if not pid:
            out[u] = {"verdict": "no pid"}
            continue
        ex = imapast.explain(pid, idx, rule_list, source)
        j = imapast.judge([{"pid": pid, "exe": "?", "sev": "med"}], log=entries, policy=(rule_list, source))[0]
        out[u] = {"verdict": ex["verdict"], "judged_sev": j["sev"],
                  "chain": [{k: f.get(k) for k in ("pid", "exe", "deleted", "state", "measured", "policy_measures",
                                                    "package", "package_copy", "fsmagic")} for f in ex["chain"]]}
    print(json.dumps(out, indent=1, default=str))


def log():
    t0 = time.monotonic()
    entries = imapast.read_log()
    t1 = time.monotonic()
    ascii_e = imapast.parse_ascii(open(imapast.ASCII).read())
    same = len(ascii_e) >= len(entries) and all(
        a.template_hash == b.template_hash and a.digest == b.digest and a.path == b.path
        for a, b in zip(ascii_e, entries))
    rule_list, source = imapast.rules(entries=entries)
    print(json.dumps({"entries": len(entries), "read_s": round(t1 - t0, 4),
                      "template_hashes_ok": imapast.template_hashes_ok(entries),
                      "ascii_agrees": same, "violations": sum(e.violation for e in entries),
                      "source": source, "rules": len(rule_list or []),
                      "anchor": imapast.anchor(entries),
                      "first": repr(entries[0]) if entries else None}, indent=1))


def extends(path):
    entries = imapast.read_log()
    vals = [imapast._extend_value(e, "sha256", False).hex() for e in entries if e.pcr == imapast.IMA_PCR]
    with open(path, "w") as f:
        f.write("\n".join(vals) + "\n")
    print(len(vals))


def verify(d, n, last_reset=None):
    entries = [e for e in imapast.read_log() if e.pcr == imapast.IMA_PCR][:n]
    rd = lambda name: open(os.path.join(d, name), "rb").read()  # noqa: E731
    msg, sig, pub, nonce = rd("q.msg"), rd("q.sig"), rd("ak.pub"), rd("nonce")
    signer = imapast.ak_signer(rd("ek.pub"), pub)
    pcr = imapast.replay(entries)
    res = {"good": imapast.verify_quote(msg, sig, pub, nonce, {("sha256", 10): pcr}, last_reset, signer)}
    res["other_signer"] = imapast.verify_quote(msg, sig, pub, nonce, {("sha256", 10): pcr}, None,
                                               signer[:-1] + bytes([signer[-1] ^ 1]))
    res["log_truncated"] = imapast.verify_quote(msg, sig, pub, nonce, {("sha256", 10): imapast.replay(entries[:-1])})
    dropped = entries[:5] + entries[6:]
    res["log_entry_removed"] = imapast.verify_quote(msg, sig, pub, nonce, {("sha256", 10): imapast.replay(dropped)})
    swapped = list(entries)
    if len(swapped) > 8:
        swapped[6], swapped[7] = swapped[7], swapped[6]
    res["log_reordered"] = imapast.verify_quote(msg, sig, pub, nonce, {("sha256", 10): imapast.replay(swapped)})
    res["other_nonce"] = imapast.verify_quote(msg, sig, pub, hashlib.sha256(nonce).digest(), {("sha256", 10): pcr})
    bad = bytearray(sig)
    bad[-3] ^= 1
    res["sig_flipped"] = imapast.verify_quote(msg, bytes(bad), pub, nonce, {("sha256", 10): pcr})
    badm = bytearray(msg)
    badm[-40] ^= 1
    res["attest_flipped"] = imapast.verify_quote(bytes(badm), sig, pub, nonce, {("sha256", 10): pcr})
    print(json.dumps({k: {kk: vv for kk, vv in v.items() if kk in ("ok", "why", "reset_count", "rebooted")}
                      for k, v in res.items()}))


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "scen":
        scen(sys.argv[2:])
    elif cmd == "log":
        log()
    elif cmd == "extends":
        extends(sys.argv[2])
    elif cmd == "verify":
        verify(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]) if len(sys.argv) > 4 else None)
