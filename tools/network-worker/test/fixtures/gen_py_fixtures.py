#!/usr/bin/env python3
"""Fixtures de interoperabilidad para las pruebas del Worker: sobres firmados por el Python de Arx.

  python3 tools/network-worker/test/fixtures/gen_py_fixtures.py > tools/network-worker/test/fixtures/py-fixtures.json

Las llaves salen de semillas fijas de PRUEBA (sha256 de una etiqueta pública): no son secretos de nadie.
Cubre lo que el Worker tiene que entender igual que Python:
  · `consensus.seal` + `node` (latido, informe, muestra, voto): la firma se verifica sobre los bytes de `payload`;
  · `jury.case_id` sobre esos mismos bytes;
  · el formato de muestra y envoltura de `sealbox` (blob en base64, envolturas `{eph, key}` en hex);
  · `ed25519.valid_public` en llaves válidas, de orden pequeño, de orden mixto, no canónicas y fuera de la curva.
"""
import base64
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "..", "..", "src"))

from arx import consensus, ed25519, jury, sealbox  # noqa: E402

AT = 1_797_000_000
NET = "lab"


def seed(label: str) -> bytes:
    return hashlib.sha256(f"arx-network-worker-test/{label}".encode()).digest()


def envelope(obj: dict, secret: bytes) -> dict:
    return {"node": ed25519.public_key(secret).hex(), **consensus.seal(obj, secret)}


def public_vectors() -> list[dict]:
    """(hex, válida según ed25519.valid_public, por qué)."""
    out = []

    def add(raw: bytes, why: str):
        out.append({"hex": raw.hex(), "valid": ed25519.valid_public(raw), "why": why})

    for i in range(3):
        add(ed25519.public_key(seed(f"valid-{i}")), "válida")
    # el subgrupo de torsión: Q·P cae en él; se busca un generador de orden 8
    torsion = None
    for y in range(2, 200):
        p = ed25519._decompress(y.to_bytes(32, "little"))
        if p is None:
            continue
        t = ed25519.mul(ed25519._Q, p)
        four = ed25519.mul(4, t)
        if not (four[0] % ed25519._P == 0 and (four[1] - four[2]) % ed25519._P == 0):
            torsion = t
            break
    assert torsion is not None
    for k in range(8):
        add(ed25519.compress(ed25519.mul(k, torsion)), f"orden pequeño (k={k})")
    # orden mixto: una válida más un punto de torsión de orden 8 (Python la acepta: 8·P no es la identidad)
    good = ed25519._decompress(ed25519.public_key(seed("mixed")))
    add(ed25519.compress(ed25519.add(good, torsion)), "orden mixto")
    # no canónica: y ≥ p (solo cabe con y < 19) y el bit de signo con x = 0
    for y in range(0, 19):
        if ed25519._decompress(y.to_bytes(32, "little")) is not None:
            add((y + ed25519._P).to_bytes(32, "little"), f"no canónica (y={y}+p)")
    add(bytes([1] + [0] * 30 + [0x80]), "x = 0 con bit de signo")
    # fuera de la curva: una y sin x
    for y in range(2, 200):
        raw = y.to_bytes(32, "little")
        if ed25519._decompress(raw) is None:
            add(raw, f"fuera de la curva (y={y})")
            break
    return out


def main():
    rep_s, jur_s = seed("reporter"), seed("juror")
    rep_pk, jur_pk = ed25519.public_key(rep_s).hex(), ed25519.public_key(jur_s).hex()
    rep_xpub = sealbox.x25519_keypair(seed("reporter-x25519"))[1].hex()
    jur_xpub = sealbox.x25519_keypair(seed("juror-x25519"))[1].hex()

    beat = envelope({"ctx": "arx-beat-v1", "net": NET, "at": AT, "node": rep_pk, "x25519": rep_xpub, "ai": True,
                     "participate": True, "version": "0.1.0rc11"}, rep_s)

    data = b"\x7fELF" + hashlib.sha256(b"arx-network-worker-test/sample").digest() * 8
    report_obj = {"ctx": "arx-report-v1", "net": NET, "node": rep_pk, "at": AT,
                  "target": {"type": "ip", "value": "185.220.101.5"}, "kind": "c2", "tactics": ["TA0011", "T1071"],
                  "timeline": [{"code": "exec", "n": 1, "dt": 0}],
                  "samples": [{"sha256": hashlib.sha256(data).hexdigest(), "type": "elf", "size": len(data),
                               "verdict": "malicious"}],
                  "ai": {"verdict": "confirm", "confidence": 90}}
    assert jury.report_problem(report_obj, NET) is None
    report = envelope(report_obj, rep_s)
    cid = jury.case_id(base64.b64decode(report["payload"]))

    key, blob, sha = sealbox.encrypt_sample(data, NET, cid)
    assert sha == report_obj["samples"][0]["sha256"]
    wrap = sealbox.wrap_key(key, NET, cid, sha, jur_pk, jur_xpub)
    sample = envelope({"ctx": "arx-samples-v1", "net": NET, "at": AT, "node": rep_pk, "case_id": cid, "sha256": sha,
                       "blob": base64.b64encode(blob).decode(), "wraps": {jur_pk: wrap}}, rep_s)

    target = report_obj["target"]
    root = jury.pool_root([])
    vote_obj = jury.vote_body(NET, cid, 1, root, target, jur_pk, "confirm", ["auth_attempts"], [], "none", AT)
    assert jury.vote_problem(vote_obj, NET, cid, 1, root, target, jur_pk) is None
    vote = envelope(vote_obj, jur_s)

    json.dump({"at": AT, "net": NET, "reporter": rep_pk, "juror": jur_pk, "juror_x25519": jur_xpub,
               "beat": beat, "report": report, "case_id": cid, "sample": sample, "sample_sha256": sha,
               "vote": vote, "public_keys": public_vectors()}, sys.stdout, indent=1, sort_keys=True)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
