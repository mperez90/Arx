"""¿Están selladas las líneas del registro de incidentes escritas desde T0? Uso: sealed.py T0 [fichero]

Sellada es la que lleva su número y su sello, o la que escribió una orden de Arx y ya ató el guardián: la primera línea
sellada que la sigue lleva cuántas ata y su sha256 (lo mismo que comprueba `arx log verify`)."""
import datetime
import hashlib
import json
import sys


def when(e: dict) -> float:
    at = datetime.datetime.fromisoformat(str(e["at"]).replace("Z", "+00:00"))
    return (at if at.tzinfo else at.replace(tzinfo=datetime.timezone.utc)).timestamp()


def check(lines: list, t0: float) -> tuple[int, int, list]:
    """(nuevas, atadas por el guardián, las que no están selladas)."""
    new, bound, bad, waiting = 0, 0, [], []
    for raw in lines:
        e = json.loads(raw)
        chain = e.get("logchain") or {}
        recent = when(e) >= t0
        new += recent
        if "seq" not in chain:
            waiting.append((raw, recent))
            continue
        tie = chain.get("unsealed") or {}
        whole = b"".join(r + b"\n" for r, _ in waiting)
        if waiting and tie.get("n") == len(waiting) and tie.get("sha256") == hashlib.sha256(whole).hexdigest():
            bound += sum(r for _, r in waiting)
        else:
            bad += [r for r, late in waiting if late]
        waiting = []
    return new, bound, bad + [r for r, late in waiting if late]


def main() -> int:
    path = sys.argv[2] if len(sys.argv) > 2 else "/var/lib/arx/incidents.jsonl"
    with open(path, "rb") as f:
        lines = [x for x in f.read().split(b"\n") if x]
    new, bound, bad = check(lines, float(sys.argv[1]))
    print(f"      {new} líneas nuevas, {bound} atadas por el guardián, {len(bad)} sin sellar",
          *(r[:300].decode("utf-8", "replace") for r in bad[:5]), sep="\n      ")
    return 0 if new and not bad else 1


if __name__ == "__main__":
    sys.exit(main())
