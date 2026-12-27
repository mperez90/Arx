"""Vectores de la llave de vida: las mismas marcas y las mismas respuestas para el testigo propio (life.judge) y para el
relevo (tools/network-worker/src/life.js). `python3 tests/life_vectors.py` los vuelve a escribir."""
from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

os.environ.setdefault("ARX_LANG", "es")
if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from arx import ed25519  # noqa: E402
from arx.modules import life  # noqa: E402
from arx.consensus import canonical  # noqa: E402

FILE = Path(__file__).with_name("fixtures") / "life-vectors.json"
T0 = 1_790_000_000
EVERY = 900


def h(text: str, n: int = 64) -> str:
    return hashlib.sha256(f"arx-life-vectors|{text}".encode()).hexdigest()[:n]


class Server:
    """Un servidor de mentira: su disco (número, registro, estado, adioses) y la llave de su proceso."""

    def __init__(self, name: str):
        self.name, self.n, self.byes, self.seq, self.nv, self.lives = name, 0, [], 10, 3, 0
        self.boot = h(name + "|boot|0", 32)
        self.id = h(name + "|chain", 16)
        self.start()

    def start(self, boot: bool = False, oom: bool = False) -> None:
        self.n += 1
        self.lives += 1
        self.seed = hashlib.sha256(f"{self.name}|{self.lives}".encode()).digest()
        self.pub = ed25519.public_key(self.seed).hex()
        self.k, self.oom, self.g = {}, oom, None
        if boot:
            self.boot = h(f"{self.name}|boot|{self.lives}", 32)

    def disk(self) -> dict:
        return {"n": self.n, "byes": list(self.byes), "seq": self.seq, "nv": self.nv, "id": self.id}

    def restore(self, d: dict) -> None:
        self.n, self.byes, self.seq, self.nv, self.id = d["n"], list(d["byes"]), d["seq"], d["nv"], d["id"]

    def log(self) -> dict:
        return {"id": self.id, "seq": self.seq, "head": h(f"{self.id}|{self.seq}")}

    def bye(self, why: str, now: int, until: float | None = None) -> None:
        b = {"v": life.BYE, "pub": self.pub, "n": self.n, "k": dict(self.k), "boot": self.boot, "why": why, "at": now,
             "until": life.until_of(why, until, now), "log": self.log(), "st": {"nv": self.nv, "sum": None}}
        self.byes = [*self.byes, {"bye": b, "sig": ed25519.sign(self.seed, canonical(b)).hex()}][-life.BYES_MAX:]

    def mark(self, nonce: str, at: int, away: dict | None = None) -> dict:
        self.k["relay"] = self.k.get("relay", 0) + 1
        m = {"v": life.MARK, "pub": self.pub, "n": self.n, "k": self.k["relay"], "to": "relay", "nonce": nonce,
             "boot": self.boot, "started": T0, "ver": "0.1.3", "at": at, "log": self.log(),
             "st": {"nv": self.nv, "sum": None}, "oom": self.oom, "g": self.g, "byes": list(self.byes)}
        if away:
            m["away"] = away
        return {"life": m, "lsig": ed25519.sign(self.seed, canonical(m)).hex()}


class Story:
    """Lo que pasa, paso a paso, y lo que el testigo dice en cada uno."""

    def __init__(self, name: str):
        self.name, self.steps, self.rec, self.i, self.now, self.up = name, [], None, 0, T0, T0 - 86400

    def after(self, seconds: int) -> "Story":
        self.now += seconds
        return self

    def nonce(self) -> str:
        self.i += 1
        return h(f"{self.name}|{self.i}", 32)

    def call(self, s: Server, nonce: str | None = None, at: int | None = None, away: dict | None = None,
             retry: bool = True) -> str:
        """Un contacto, y el segundo si el testigo pide otro reto."""
        msg = s.mark((self.rec or {}).get("nonce", "") if nonce is None else nonce, self.now if at is None else at, away)
        fresh = self.nonce()
        m = life.open_mark(msg["life"], msg["lsig"], "relay")
        assert m is not None, self.name
        rec, evs, how = life.judge(self.rec, m, self.now, fresh)
        life.note(rec, evs)
        self.rec = rec
        self.steps.append({"op": "mark", "now": self.now, "fresh": fresh, **msg, "how": how, "ev": evs, "rec": rec})
        return self.call(s, retry=False) if how == "again" and retry else how

    def look(self, others: bool = False) -> dict | None:
        """Una pasada del testigo: ¿calla?"""
        rec = json.loads(json.dumps(self.rec))
        ev = life.quiet(rec, self.now, EVERY, self.up, others)
        life.note(rec, [ev] if ev else [])
        self.rec = rec
        self.steps.append({"op": "quiet", "now": self.now, "up": self.up, "others": others, "ev": [ev] if ev else [],
                           "rec": rec})
        return ev

    def beats(self, s: Server, times: int = 2) -> None:
        for _ in range(times):
            self.call(s)
            s.seq += 1
            self.after(EVERY)

    def said(self) -> list[str]:
        """Lo que ha dicho desde el alta, «suceso:gravedad»."""
        return [f"{e['t']}:{e['sev']}" for st in self.steps for e in st["ev"] if e["t"] != "first"]


def network_cut():
    s, w = Server("net"), Story("an hour without network")
    w.beats(s)
    w.after(1800 - EVERY).look()
    w.after(1800).look()
    w.look()
    s.seq += 4
    w.call(s)
    return w, ["quiet:med", "net:info"]


def reboot():
    s, w = Server("reboot"), Story("reboot")
    w.beats(s)
    s.bye("reboot", w.now)
    s.start(boot=True)
    s.seq += 2
    w.after(90).call(s)
    return w, ["bye:info"]


def reboot_said_late():
    """El adiós llegó antes de cortarse la red: el plazo del reinicio cuenta."""
    s, w = Server("reboot2"), Story("slow reboot, announced")
    w.beats(s)
    s.bye("reboot", w.now)
    w.call(s)
    w.after(EVERY + 600).look()
    s.start(boot=True)
    w.after(300).call(s)
    return w, ["bye:info"]


def power_cut():
    s, w = Server("power"), Story("power cut")
    w.beats(s)
    w.after(EVERY + 300).look()
    s.start(boot=True)
    s.seq += 1
    w.call(s)
    return w, ["quiet:med", "cut:med"]


def update():
    s, w = Server("update"), Story("update")
    w.beats(s)
    s.bye("package", w.now)
    s.start()
    w.after(20).call(s)
    s.bye("package", w.now + 5)
    s.start()
    s.bye("restart", w.now + 9)          # dos vidas entre dos contactos: cada una dejó su adiós
    s.start()
    w.after(20).call(s)
    return w, ["bye:info", "bye:info"]


def snapshot():
    s, w = Server("snap"), Story("restored snapshot")
    w.beats(s)
    was, boot = s.disk(), s.boot
    w.beats(s, 3)
    s.restore(was)
    s.boot = boot
    s.start(boot=True)
    w.after(60).call(s)
    s.seq += 1
    w.after(EVERY).call(s)
    return w, ["back:crit"]


def clone():
    """La copia de una máquina, con el original en marcha."""
    s, w = Server("clone"), Story("cloned machine")
    w.beats(s)
    c = Server("clone")
    c.restore(s.disk())
    c.lives = 50
    c.start(boot=True)
    w.call(c)
    w.after(300).call(s)
    w.after(600).call(c)
    w.after(300).call(s)
    return w, ["cut:med", "twin:high"]


def clone_with_memory():
    """Copia en caliente: las dos llevan la misma llave en la memoria."""
    s, w = Server("hot"), Story("cloned with its memory")
    w.beats(s)
    c = Server("hot")
    c.seed, c.pub, c.k = s.seed, s.pub, dict(s.k)
    c.restore(s.disk())
    nonce = w.rec["nonce"]
    w.call(s)
    c.seq += 5
    w.after(60).call(c, nonce=nonce)
    return w, ["twin:high"]


def clock_jump():
    s, w = Server("clock"), Story("the clock jumps")
    w.beats(s)
    for off in (86400 * 400, -86400 * 30, 0):
        w.call(s, at=w.now + off)
        w.after(EVERY)
    return w, []


def relay_down():
    s, w = Server("relay"), Story("the witness was away")
    w.beats(s)
    w.after(5 * 3600)
    w.up = w.now
    w.look()
    w.after(EVERY + 600).look()
    w.call(s)
    return w, []


def installed():
    s, w = Server("new"), Story("just installed")
    w.call(s)
    w.after(30).call(s)
    s.nv = 4
    w.after(EVERY).call(s)
    return w, []


def powered_off():
    s, w = Server("off"), Story("powered off")
    w.beats(s)
    s.bye("poweroff", w.now)
    w.call(s)
    w.after(5 * 86400).look(others=True)
    s.start(boot=True)
    w.call(s)
    return w, ["bye:info"]


def window():
    """Una cuenta abre una ventana y el guardián se va con el gate en marcha."""
    s, w = Server("window"), Story("account window")
    w.beats(s)
    w.call(s, away={"why": "window", "until": w.now + 3600})
    w.after(3500).look()
    s.g = {"id": "aa", "x": 0, "oom": False}
    w.call(s)
    return w, []


def window_with_another_clock():
    """El plazo de quien lleva el reloj cuarenta días atrasado, o adelantado, es el mismo rato."""
    s, w = Server("window2"), Story("account window, with another clock")
    w.beats(s)
    for off in (-86400 * 40, 86400 * 40):
        at = w.now + off
        w.call(s, at=at, away={"why": "window", "until": at + 3600})
        w.after(3500).look()
        w.call(s, at=w.now + off)
    at = w.after(60).now + 86400 * 40
    w.call(s, at=at, away={"why": "window", "until": at + 600})
    w.after(2 * EVERY + 60).look()
    return w, ["quiet:med"]


def calls_turned_off():
    """Deja de llamar porque así se configuró, y un día vuelve."""
    s, w = Server("optout"), Story("no more calls, by its own option")
    w.beats(s)
    w.call(s, away={"why": "optout", "until": 0})
    w.after(5 * 86400).look(others=True)
    s.start()
    w.call(s)
    return w, ["bye:info"]


def unannounced():
    s, w = Server("unannounced"), Story("new process, nothing announced")
    w.beats(s)
    s.start()
    w.after(120).call(s)
    s.start(oom=True)
    w.after(60).call(s)
    s.g = {"id": "bb", "x": 1, "oom": False}
    w.after(60).call(s)
    return w, ["killed:high", "oom:med", "killed:high"]


def silent():
    s, w = Server("silent"), Story("silent, with and without others")
    w.beats(s)
    w.after(EVERY).look(others=True)
    w.after(3600).look(others=True)
    w.after(3600).look()
    w.look(others=True)
    w.after(86400).look(others=True)
    w.call(s)
    return w, ["quiet:med", "quiet:high", "net:info"]


def lost_answer():
    """La respuesta se pierde: el servidor repite con el reto de antes."""
    s, w = Server("lost"), Story("lost answer")
    w.beats(s)
    nonce = w.rec["nonce"]
    w.call(s)
    w.after(60).call(s, nonce=nonce)
    w.after(60).call(s, nonce=h("other", 32))
    return w, []


def reinstalled_log():
    s, w = Server("relog"), Story("the log starts again")
    w.beats(s)
    s.bye("package", w.now)
    s.start()
    s.id, s.seq = h("another chain", 16), 0
    w.call(s)
    return w, ["bye:info", "relog:med"]


STORIES = (network_cut, reboot, reboot_said_late, power_cut, update, snapshot, clone, clone_with_memory, clock_jump,
           relay_down, installed, powered_off, window, window_with_another_clock, calls_turned_off,
           unannounced, silent, lost_answer, reinstalled_log)


def build() -> dict:
    out = []
    for f in STORIES:
        w, want = f()
        assert w.said() == want, (w.name, w.said(), want)
        out.append({"name": w.name, "every": EVERY, "steps": w.steps, "said": want})
    return {"note": "written by tests/life_vectors.py", "stories": out}


def text() -> str:
    return json.dumps(build(), ensure_ascii=False, sort_keys=True, separators=(",", ":")).replace(
        '{"every"', '\n{"every"') + "\n"


if __name__ == "__main__":
    FILE.write_text(text(), encoding="utf-8", newline="\n")
    print(FILE, FILE.stat().st_size)
