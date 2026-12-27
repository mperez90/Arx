"""Arx · life: la llave de vida y lo que un testigo juzga con ella (0.1.3).

Qué asegura: desde fuera se sabe si el Arx que contesta es el mismo proceso de antes, y si no lo es, si el anterior
dejó dicho que se iba.

  · «vida»: un par Ed25519 que el gate crea al arrancar y que solo está en su memoria. Acaba con el proceso. Lo avala su
    llave de disco (gatesign), que firma cada mensaje que la lleva.
  · «marca»: lo que esa llave firma cada vez: la pública, el número de vida, el arranque del servidor, cuántas marcas lleva
    para ese testigo, el reto que le dio, la cabeza del registro (ya en el disco) y el resumen del estado del gate.
  · «adiós»: lo último que firma quien termina bien: motivo, hasta cuándo se le espera y la cabeza del registro. Queda en
    `life.json` y lo presenta la vida siguiente.
  · judge() y quiet(): lo que el testigo decide. Son puras (sin reloj, sin disco, sin red) y las mismas en el relevo
    (tools/network-worker/src/life.js); tests/fixtures/life-vectors.json las compara.

Sin gate (la protección apagada, un contenedor) la vida es la del guardián, con las llaves de su propio directorio.
"""
from __future__ import annotations

import contextlib
import errno
import hashlib
import os
import re
import threading
import time

from arx import config, ed25519
from arx.i18n import tr

STATE = "life.json"
UNSAID = "life-unsaid.json"     # en /run: el adiós que no llegó al disco, para la vida siguiente y arx doctor
UNSAID_S = 7 * 86400           # cuánto lo dice arx doctor
CTX = "arx-life-v1"
ALERTS_CTX = "arx-alerts-v1"
MARK, BYE = "arx-mark-v1", "arx-bye-v1"
RELAY = "relay"                # el nombre del relevo en las cuentas de marcas
BYES_MAX = 8
DESTS_MAX = 16
EVENTS_MAX = 16
KS_MAX = 6
QUIET_S, QUIET_HIGH_S = 15 * 60, 2 * 3600
TWIN_AGAIN_S = 86400
# hasta cuándo se espera a la vida siguiente, por motivo; None: no se la espera (un apagado, quitar Arx, no llamar más)
GRACE = {"reboot": 1200, "package": 600, "memory": 180, "restart": 180, "poweroff": None, "off": 180, "remove": None,
         "stop": 180, "optout": None}
WHYS = (*GRACE, "window")
_HEX = re.compile(r"[0-9a-f]+\Z")


def _hex(v, n: int) -> bool:
    return isinstance(v, str) and len(v) == n and _HEX.match(v) is not None


def _int(v) -> bool:
    return type(v) is int and -1 <= v < 2 ** 53


def canonical(obj: dict) -> bytes:
    from arx import consensus
    return consensus.canonical(obj)


def boot_print() -> str:
    """El arranque del servidor, en resumen (el boot_id no sale)."""
    from arx.modules import gatesign
    return hashlib.sha256(b"arx-boot|" + (gatesign._boot_id() or "").encode()).hexdigest()[:32]


# ── la vida de este proceso ──────────────────────────────────────────────────
class Life:
    """La llave, su número y sus cuentas. `seal(bytes) -> hex` firma con la llave de disco (los adioses en el disco)."""

    def __init__(self, seal=None, pub_of_disk=None, now: float | None = None):
        self._seed = os.urandom(32)
        self.pub = ed25519.public_key(self._seed).hex()
        self.started = int(time.time() if now is None else now)
        self.boot = boot_print()
        self.k: dict[str, int] = {}
        self.lock = threading.Lock()
        self.saved = False
        self.why_not = ""                      # por qué no se pudo guardar
        self.oom = False
        self._seal, self._disk = seal, pub_of_disk
        self._synced = None
        self.guard: dict | None = None         # el guardián al que sirve (gate): quién es y cuántos se fueron sin decirlo
        self._dev = _dev()
        d = read()
        self.n = (d["n"] if _int(d.get("n")) and d["n"] >= 0 else 0) + 1
        self.byes = [b for b in d.get("byes") or [] if self._mine(b)][-BYES_MAX:]
        self.kills = memory_kills()
        if d.get("boot") == self.boot and not any(b["bye"]["n"] == self.n - 1 for b in self.byes):
            self.oom = _grew(d.get("kills"), self.kills)
        self.unsaid = _unsaid(d.get("unsaid"))
        left = _unsaid(_read_note())
        if left["n"] and left["n"] != self.unsaid["n"]:
            self.unsaid = {**left, "count": self.unsaid["count"] + left["count"]}
        if self.save():
            _drop_note()

    def _here(self) -> bool:
        """¿El directorio de estado sigue siendo el de cuando empezó esta vida (no se desmontó)?"""
        try:
            return not config.places_away() if config.places_known() else _dev() == self._dev is not None
        except OSError:
            return False

    def _mine(self, b) -> bool:
        """Un adiós del disco solo vale si lo guardó este Arx (sellado con su llave de disco)."""
        if not isinstance(b, dict) or clean_bye(b.get("bye")) is None or not _hex(b.get("sig"), 128):
            return False
        if self._disk is None:
            return False
        try:
            return ed25519.verify(bytes.fromhex(self._disk()), canonical({"life": b["bye"], "sig": b["sig"]}),
                                  bytes.fromhex(str(b.get("seal") or "")))
        except (ValueError, TypeError):
            return False

    def save(self, last: bool = False) -> bool:
        """El número de vida, en el disco. False si no cabe: se intenta otra vez con cada marca. Si ya hay otra vida
        después de esta (el gate que toma el relevo del guardián), solo se añade su adiós. `last`: lo último de esta
        vida, que se escribe también con el disco en reposo por un apagado mientras su directorio siga siendo el suyo."""
        if last and not self._here():
            self.saved, self.why_not = False, "ENOENT"
            return False
        out = {"n": self.n, "pid": os.getpid(), "boot": self.boot, "pub": self.pub, "byes": self.byes,
               "kills": self.kills, "started": self.started, "unsaid": self.unsaid}
        d = read()
        if _int(d.get("n")) and d["n"] > self.n:
            mine = [b for b in self.byes if b["bye"]["n"] == self.n]
            rest = [b for b in d.get("byes") or [] if self._mine(b) and b["bye"]["n"] != self.n]
            out = {**d, "byes": sorted([*rest, *mine], key=lambda b: b["bye"]["n"])[-BYES_MAX:]}
        try:
            config.write_json(config.state_dir() / STATE, out, despite_rest=last)
            self.saved = True
        except OSError as err:
            self.saved, self.why_not = False, _name(err)
        return self.saved

    def _log(self) -> dict:
        """La cabeza del registro, ya en el disco: lo que un testigo vio no lo deshace un corte de luz."""
        from arx.modules import logchain, response
        h = logchain.head()
        if not h:
            return {"id": "", "seq": -1, "head": ""}
        if self._synced != h["head"]:
            for p in (response._incidents_path(), logchain._state_path()):
                _fsync(p)
            _fsync(config.state_dir())
            self._synced = h["head"]
        return {"id": str(h["id"]), "seq": int(h["seq"]), "head": str(h["head"])}

    def _sign(self, obj: dict) -> str:
        return ed25519.sign(self._seed, canonical(obj)).hex()

    def note_guard(self, pid: int, started, left: str | None) -> None:
        """El guardián que pide: si no es el de antes y aquel no dijo por qué se iba, se cuenta."""
        who = hashlib.sha256(f"{pid}|{started}|{self.boot}".encode("utf-8", "surrogateescape")).hexdigest()[:16]
        g = self.guard
        if g is None:
            self.guard = {"id": who, "x": 0, "oom": False, "why": None}
        elif g["id"] != who:
            said = left is not None
            self.guard = {"id": who, "x": g["x"] + (0 if said else 1), "why": left,
                          "oom": not said and _grew(self.kills, memory_kills())}
        self._count_kills()

    def _count_kills(self) -> None:
        """Lo que ya se contó no explica la muerte siguiente: la cuenta se pone al día con cada marca."""
        now = memory_kills()
        if now is not None and now != self.kills:
            self.kills = now
            self.saved = False                 # `mark` la guarda

    def mark(self, ask: dict, st: dict | None = None, away: dict | None = None, now: float | None = None) -> dict:
        """{"life": marca, "lsig": firma} para el testigo que preguntó (`ask`: to, nonce, since). `away`: el guardián se
        va, y por qué ({why, until}): hasta cuándo no cuenta su silencio."""
        from arx import __version__
        to = ask.get("to")
        if not isinstance(to, str) or not re.match(r"[0-9a-z]{1,32}\Z", to):
            raise ValueError("to")
        nonce = ask.get("nonce") if _hex(ask.get("nonce"), 32) else ""
        since = ask.get("since") if _int(ask.get("since")) else -1
        with self.lock:
            if to not in self.k and len(self.k) >= DESTS_MAX:
                raise ValueError("to")
            self._count_kills()
            if not self.saved:
                self.save()
            self.k[to] = self.k.get(to, 0) + 1
            if since < self.n and self.n > 1 and not any(b["bye"]["n"] == self.n - 1 for b in self.byes):
                self._late_bye()
            g = self.guard
            m = {"v": MARK, "pub": self.pub, "n": self.n, "k": self.k[to], "to": to, "nonce": nonce, "boot": self.boot,
                 "started": self.started, "ver": str(__version__)[:32],
                 "at": int(time.time() if now is None else now), "log": self._log(), "st": clean_st(st),
                 "oom": self.oom, "g": {"id": g["id"], "x": g["x"], "oom": g["oom"]} if g else None,
                 "byes": [{"bye": b["bye"], "sig": b["sig"]} for b in self.byes      # el suyo, si ya se despide, siempre
                          if b["bye"]["n"] >= since and (since < self.n or b["bye"]["n"] == self.n)]}
            if away is not None:
                m["away"] = {"why": away["why"], "until": until_of(away["why"], away.get("until"), now)}
            return {"life": m, "lsig": self._sign(m)}

    def _late_bye(self) -> None:
        """El adiós de la vida anterior que llegó al disco con esta ya empezada."""
        late = [b for b in read().get("byes") or [] if self._mine(b) and b["bye"]["n"] == self.n - 1]
        if late:
            self.byes = sorted([*self.byes, *late], key=lambda b: b["bye"]["n"])[-BYES_MAX:]
            self.oom = False

    def _bye(self, why: str, until: float | None, st: dict | None, now: float | None) -> dict:
        now = time.time() if now is None else now
        return {"v": BYE, "pub": self.pub, "n": self.n, "k": dict(self.k), "boot": self.boot, "why": why,
                "at": int(now), "until": until_of(why, until, now), "log": self._log(), "st": clean_st(st)}

    def farewell(self, why: str, until: float | None = None, st: dict | None = None, now: float | None = None) -> bool:
        """El adiós de esta vida, firmado y en el disco. Si no llega al disco, queda apuntado (_leave_note)."""
        if why not in WHYS or self._seal is None:
            return False
        with self.lock:
            b = self._bye(why, until, st, now)
            sig = self._sign(b)
            self.byes = [x for x in self.byes if x["bye"]["n"] != self.n]
            self.byes = [*self.byes, {"bye": b, "sig": sig, "seal": self._seal(canonical({"life": b, "sig": sig}))}]
            self.byes = self.byes[-BYES_MAX:]
            done = self.save(last=True)
        if done:
            _drop_note(self.n)
        else:
            self.not_said(why, self.why_not)
        return done

    def not_said(self, why: str | None, err: BaseException | str) -> None:
        """Esta vida se va sin su adiós en el disco: apuntado para la siguiente y para arx doctor."""
        _leave_note({"n": self.n, "count": 1, "why": why or "", "at": int(time.time()),
                     "e": err if isinstance(err, str) else _name(err)})


def until_of(why: str, until: float | None = None, now: float | None = None) -> int:
    """Hasta cuándo se espera a quien viene después (0: no se la espera)."""
    if until is None and GRACE.get(why) is not None:
        until = (time.time() if now is None else now) + GRACE[why]
    return int(until) if until else 0


def _fsync(path) -> None:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _name(err: BaseException) -> str:
    code = None if isinstance(err, config.NotYet) else errno.errorcode.get(getattr(err, "errno", None) or 0)
    return code or type(err).__name__


def _dev() -> int | None:
    d = config.existing_state_dir()
    try:
        return None if d is None else os.stat(d).st_dev
    except OSError:
        return None


def _unsaid(d) -> dict:
    """Los adioses que no llegaron al disco: cuántos, y del último de qué vida, por qué se iba, qué falló y cuándo."""
    d = d if isinstance(d, dict) else {}
    num = {k: d[k] if _int(d.get(k)) and d[k] > 0 else 0 for k in ("n", "count", "at")}
    return {**num, "why": d["why"] if d.get("why") in WHYS else "",
            "e": d["e"] if isinstance(d.get("e"), str) and re.match(r"[A-Za-z]{1,32}\Z", d["e"]) else ""}


def _read_note() -> dict:
    d = config.run_dir()
    got = config.read_json(d / UNSAID, {}) if d is not None else {}
    return got if isinstance(got, dict) else {}


def _leave_note(note: dict) -> None:
    """El adiós que no llegó al disco: al diario y a /run, de donde lo recoge la vida siguiente."""
    from arx.modules import vitals
    print(tr("⚠ life: why Arx stops could not be saved on the disk ({e}): the one that comes next will not be able to say "
             "it", e=note["e"]), flush=True)
    try:
        d = config.run_dir()
        if d is not None:
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
            config.write_json(d / UNSAID, note, despite_rest=True)
    except OSError as err:
        vitals.counted("life._leave_note", err)


def _drop_note(n: int | None = None) -> None:
    """La nota ya no hace falta: su cuenta está en el disco, o el adiós de esa vida (`n`) llegó después."""
    d = config.run_dir()
    if d is None or (n is not None and _read_note().get("n") != n):
        return
    with contextlib.suppress(OSError):
        os.unlink(d / UNSAID)


def unsaid(now: float | None = None) -> dict | None:
    """Para arx doctor: {count, why, e, at} si hace poco un adiós no llegó al disco, o si el Arx de antes acabó sin dejar
    ninguno (e: «»); None si no."""
    now = time.time() if now is None else now
    d = read()
    got, note = _unsaid(d.get("unsaid")), _unsaid(_read_note())
    if note["n"] and note["n"] != got["n"]:
        got = {**note, "count": got["count"] + note["count"]}
    if got["n"] and now - got["at"] < UNSAID_S:
        return got
    n, since = d.get("n"), d.get("started")
    if _int(n) and n > 1 and _int(since) and now - since < UNSAID_S and \
            not any(isinstance(b, dict) and isinstance(b.get("bye"), dict) and b["bye"].get("n") == n - 1
                    for b in d.get("byes") or []):
        return {"n": n - 1, "count": got["count"], "why": "", "e": "", "at": since}
    return None


def read() -> dict:
    d = config.read_json(config.state_dir() / STATE, {})
    return d if isinstance(d, dict) else {}


def memory_kills() -> int | None:
    """Cuántos procesos de Arx mató el núcleo por falta de memoria en este arranque: `oom_kill` del grupo arx.slice (el
    del guardián y el gate; cuenta los de dentro, y sigue al reiniciar sus unidades), sin los del mantenimiento, que
    tiene su propio tope. None si no se puede leer."""
    from arx.modules import selfprotect, vitals

    def count(path: str) -> int | None:
        return vitals._int(vitals._kv(vitals._cg_read(f"{path}/memory.events")).get("oom_kill"))
    total = count(selfprotect.CGROUP)
    if total is None:
        return None
    return max(0, total - (count(f"{selfprotect.CGROUP}/arx-maintenance.slice") or 0))


def _grew(was, now) -> bool:
    """¿Hubo otra desde `was`? Si el grupo se deshizo entre medias, la cuenta empieza en cero."""
    return _int(was) and _int(now) and (now > was or 0 < now < was)


_LOCAL: list = [None]
_GUARD = [0]
LEAVING: list = [None]         # por qué se va este guardián (service.goodbye), para su último latido
_local_lock = threading.Lock()


def guard_here() -> None:
    """Este proceso es el guardián: solo él tiene vida propia cuando no hay gate."""
    _GUARD[0] = os.getpid()


def in_guard() -> bool:
    return _GUARD[0] == os.getpid()


def handover() -> None:
    """Las llaves ya las tiene el gate: la vida que llevaba el guardián acaba aquí, y lo dice."""
    if _LOCAL[0] is not None:
        ended()
        _LOCAL[0] = None


def local() -> Life:
    """La vida de este proceso cuando no hay gate que la tenga."""
    from arx import consensus
    with _local_lock:
        got = _LOCAL[0]
        if got is None or got[0] != os.getpid():
            sec = consensus.node_secret()
            _LOCAL[0] = got = (os.getpid(), Life(lambda b: ed25519.sign(sec, b).hex(),
                                                 lambda: ed25519.public_key(sec).hex()))
        return got[1]


def shutdown_kind() -> str:
    """Lo que systemd está haciendo: «poweroff» (no se espera a nadie) o «reboot»."""
    from arx.modules import selfprotect
    units = {u for u, _t in selfprotect.systemd_jobs() or []}
    return "poweroff" if units & {"poweroff.target", "halt.target"} and "reboot.target" not in units else "reboot"


def dress(obj: dict, leaving: str | None = None) -> dict:
    """El mensaje con la marca de esta vida, cuando la llave es de este proceso (con gate la pone él: gatesign)."""
    away = {"why": "optout", "until": None} if leaving == "optout" else None if leaving is None else say(leaving)
    return {**obj, **local().mark(obj["ask"], away=away)}


def say(leaving: str) -> dict:
    """Por qué se va este proceso, firmado y en el disco: lo primero, antes que ninguna red. Devuelve el motivo y hasta
    cuándo."""
    why = {"shutdown": "", "unlocked": "window"}.get(leaving, leaving) or shutdown_kind()
    if why in ("package", "window", "off") and being_removed():
        why = "remove"
    why = why if why in WHYS else "stop"
    away = {"why": why, "until": time.time() + GRACE["stop"] if why == "window" else None}
    local().farewell(why, away["until"])
    return away


def being_removed() -> bool:
    """¿Se está quitando Arx? Su desinstalación deja la marca de parada prevista; una actualización, además la suya."""
    from arx.modules import selfprotect
    return os.path.exists(selfprotect.PLANNED_STOP) and not os.path.exists(selfprotect.UPGRADE_ACTIVE)


def ended() -> None:
    """El guardián sin gate acaba en orden y nadie lo había dicho: queda dicho."""
    got = _LOCAL[0]
    if got is not None and got[0] == os.getpid() and not any(b["bye"]["n"] == got[1].n for b in got[1].byes):
        got[1].farewell("restart")


# ── lo que llega: forma y firma ──────────────────────────────────────────────
def clean_st(st) -> dict:
    st = st if isinstance(st, dict) else {}
    return {"nv": st["nv"] if _int(st.get("nv")) else None,
            "sum": st["sum"] if isinstance(st.get("sum"), str) and len(st["sum"]) <= 64 else None}


def _log_ok(g) -> bool:
    return isinstance(g, dict) and isinstance(g.get("id"), str) and len(g["id"]) <= 64 and _int(g.get("seq")) and \
        isinstance(g.get("head"), str) and len(g["head"]) <= 64


def clean_bye(b) -> dict | None:
    if not isinstance(b, dict) or b.get("v") != BYE or not _hex(b.get("pub"), 64) or not _int(b.get("n")) or \
            not isinstance(b.get("k"), dict) or b.get("why") not in WHYS or not _int(b.get("until")) or \
            not _int(b.get("at")) or not _log_ok(b.get("log")):
        return None
    return b


def clean_mark(m, to: str) -> dict | None:
    if not isinstance(m, dict) or m.get("v") != MARK or m.get("to") != to or not _hex(m.get("pub"), 64) or \
            not _int(m.get("n")) or not _int(m.get("k")) or not _int(m.get("at")) or \
            not _hex(m.get("boot"), 32) or not _log_ok(m.get("log")) or \
            not isinstance(m.get("st"), dict) or not isinstance(m.get("nonce"), str) or \
            not isinstance(m.get("byes"), list) or len(m["byes"]) > BYES_MAX + 1:
        return None
    if m["st"].get("nv") is not None and not _int(m["st"]["nv"]):
        return None
    g = m.get("g")
    if g is not None and not (isinstance(g, dict) and _int(g.get("x"))):
        return None
    w = m.get("away")
    if w is not None and not (isinstance(w, dict) and w.get("why") in WHYS and _int(w.get("until"))):
        return None
    return m


def _signed(pub: str, obj: dict, sig) -> bool:
    try:
        return _hex(sig, 128) and ed25519.verify(bytes.fromhex(pub), canonical(obj), bytes.fromhex(sig))
    except (ValueError, TypeError):
        return False


def open_mark(m, sig, to: str) -> dict | None:
    """La marca, si tiene su forma y la firma su propia llave; sus adioses, solo los que firma la suya."""
    m = clean_mark(m, to)
    if m is None or not _signed(m["pub"], m, sig):
        return None
    byes = [x["bye"] for x in m["byes"] if isinstance(x, dict) and clean_bye(x.get("bye")) is not None
            and _signed(x["bye"]["pub"], x["bye"], x.get("sig"))]
    return {**m, "byes": byes, "s8": sig[:16]}


# ── lo que decide el testigo ─────────────────────────────────────────────────
def _back(rec: dict, log: dict, nv) -> bool:
    if log["id"] and log["id"] == rec["id"] and (log["seq"] < rec["seq"] or
                                                 (log["seq"] == rec["seq"] and log["head"] != rec["head"])):
        return True
    return nv is not None and rec.get("nv") is not None and nv < rec["nv"]


def _announced(rec: dict, m: dict) -> dict | None:
    """El adiós que enlaza la vida que el testigo conocía con esta: el suyo, y el de cada una de las que hubo en medio."""
    first = rec.get("bye")
    if first is None:
        first = next((b for b in m["byes"] if b["pub"] == rec["pub"] and b["n"] == rec["n"]
                      and b["k"].get(m["to"], -1) >= rec["k"]), None)
    if first is None:
        return None
    last = first
    for n in range(rec["n"] + 1, m["n"]):
        if n - rec["n"] > BYES_MAX:
            return None
        last = next((b for b in m["byes"] if b["n"] == n), None)
        if last is None:
            return None
    return last


def judge(rec: dict | None, m: dict, now: int, nonce: str) -> tuple[dict, list[dict], str]:
    """(lo que el testigo recuerda ahora, sucesos, «ok» | «again» | «late») para una marca ya abierta (open_mark).
    `nonce`: el reto nuevo, por si el de la marca era el vigente. «again»: el reto no es el suyo; no cuenta como
    contacto y se le da el bueno."""
    ev: list[dict] = []

    def say(t: str, sev: str, **more) -> None:
        ev.append({"t": t, "sev": sev, "at": now, "from": rec["seen"] if rec else now, **more})

    pair = [m["k"], m["s8"]]
    if not rec:
        rec = None
        say("first", "info")
        return _take({"old": [], "ks": [], "twin": 0, "quiet": 0, "nonce": "", "prev": ""}, m, now, nonce, pair), ev, "ok"
    rec = {**rec}
    same = m["pub"] == rec["pub"]
    # la misma llave, la misma cuenta y dos textos: dos procesos con la misma memoria
    twin = same and any(k == m["k"] and s != m["s8"] for k, s in rec["ks"])
    cur = m["nonce"] == rec["nonce"]
    prev = bool(rec["prev"]) and m["nonce"] == rec["prev"] and \
        (m["k"] > rec["k"] if same else m["n"] > rec["n"])
    if not cur and not prev:
        if twin and now - rec["twin"] >= TWIN_AGAIN_S:
            say("twin", "high")
            rec["twin"] = now
        late = same and not twin and m["k"] <= rec["k"] and m["nonce"] == rec["prev"]
        return rec, ev, "late" if late else "again"
    log, nv = m["log"], m["st"].get("nv")
    back = _back(rec, log, nv)
    was = rec["quiet"]
    boot = m["boot"] != rec["boot"]
    gx = (m.get("g") or {}).get("x", 0)
    if same:
        if back:
            say("back", "crit")
        elif m["k"] <= rec["k"] or twin:
            if now - rec["twin"] >= TWIN_AGAIN_S:
                say("twin", "high")
                rec["twin"] = now
        elif gx > rec.get("gx", 0):
            if (m.get("g") or {}).get("oom"):
                say("oom", "med", who="guard")
            else:
                say("killed", "high", who="guard")
        elif was:
            say("net", "info")
    elif any(p == m["pub"] for p, _n in rec["old"]):
        if now - rec["twin"] >= TWIN_AGAIN_S:
            say("twin", "high")
            rec["twin"] = now
    else:
        bye = _announced(rec, m)
        if back or (bye is not None and _back({"id": bye["log"]["id"], "seq": bye["log"]["seq"],
                                               "head": bye["log"]["head"], "nv": None}, log, None)):
            say("back", "crit")
        elif m["n"] <= rec["n"]:
            say("back", "high" if log["id"] == rec["id"] and log["seq"] > rec["seq"] else "crit")
        elif bye is not None:
            say("bye", "info", why=bye["why"])
        elif (rec.get("away") or {}).get("why") == "optout":
            say("bye", "info", why="optout")
        elif boot:
            say("cut", "med")
        elif m.get("oom"):
            say("oom", "med", who="gate")
        else:
            say("killed", "high", who="gate")
        if gx > 0 and not any(e["t"] in ("killed", "back") for e in ev):
            say("killed", "high", who="guard")
    if rec["id"] and log["id"] != rec["id"]:
        say("relog", "med")
    if was:
        for e in ev:
            e["was"] = was
        if not ev:
            say("net", "info", was=was)
    if not same:
        rec["old"] = [x for x in [*rec["old"], [rec["pub"], rec["n"]]] if x[0] != m["pub"]][-6:]
        rec["ks"] = []
    if cur:
        rec["prev"], new = rec["nonce"], nonce
    else:
        new = rec["nonce"]
    return _take(rec, m, now, new, pair), ev, "ok"


def _mine(left: dict | None, m: dict, now: int) -> dict | None:
    """El plazo que dice un servidor va con su reloj: se guarda lo que le quedaba, contado desde ahora. 0: sin plazo."""
    return left and {**left, "until": now + max(0, left["until"] - m["at"]) if left["until"] else 0}


def _take(rec: dict, m: dict, now: int, nonce: str, pair: list) -> dict:
    live = next((b for b in m["byes"] if b["pub"] == m["pub"]), None)   # se despide ahora
    return {**rec, "pub": m["pub"], "n": m["n"], "k": m["k"], "ks": [*rec["ks"], pair][-KS_MAX:], "boot": m["boot"],
            "id": m["log"]["id"], "seq": m["log"]["seq"], "head": m["log"]["head"],
            "nv": m["st"].get("nv") if m["st"].get("nv") is not None else rec.get("nv"),
            "gx": (m.get("g") or {}).get("x", 0), "seen": now, "quiet": 0, "nonce": nonce, "prev": rec["prev"],
            "old": rec["old"], "twin": rec["twin"], "bye": _mine(live, m, now),
            "away": _mine(m.get("away"), m, now)}


def deadline(rec: dict, every: int, up: int) -> int | None:
    """Desde cuándo su silencio cuenta, o None si se despidió sin plazo. `up`: desde cuándo escucha el testigo."""
    base = max(rec["seen"], up) + every
    left = rec.get("bye") or rec.get("away")
    if left:
        if not left["until"]:
            return None
        base = max(base, left["until"])
    return base


def quiet(rec: dict, now: int, every: int, up: int, others: bool) -> dict | None:
    """El suceso de un silencio que empieza o que sube, y lo deja apuntado en `rec`. `others`: otros servidores del mismo
    dueño y de la misma red contestan. Nunca crítico: callar no prueba nada por sí solo."""
    base = deadline(rec, every, up)
    if base is None or now - base < QUIET_S:
        return None
    level = 2 if others and now - base >= QUIET_HIGH_S else 1
    if level <= rec["quiet"]:
        return None
    rec["quiet"] = level
    return {"t": "quiet", "sev": "high" if level == 2 else "med", "at": now, "from": rec["seen"], "others": level == 2}


def note(rec: dict, evs: list[dict]) -> None:
    """Los sucesos, numerados, en lo que el testigo recuerda (los últimos)."""
    n = int(rec.get("evn") or 0)
    box = list(rec.get("ev") or [])
    for e in evs:
        n += 1
        box.append({"i": n, **e})
    rec["ev"], rec["evn"] = box[-EVENTS_MAX:], n


# ── en palabras ──────────────────────────────────────────────────────────────
def clock(t) -> str:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(float(t)))


def why_words(why: str) -> str:
    return {"reboot": tr("a reboot"), "poweroff": tr("a shutdown"), "package": tr("an update of Arx"),
            "memory": tr("a restart to free memory"), "restart": tr("a restart of Arx"),
            "window": tr("the window an account opened"), "off": tr("self-protection turned off"),
            "remove": tr("Arx being removed"), "stop": tr("a stop of Arx"),
            "optout": tr("its calls to the relay being turned off")}.get(why, str(why)[:32])


def words(e: dict) -> str:
    """Un suceso, en una frase."""
    a, b = clock(e.get("from") or 0), clock(e.get("at") or 0)
    t = e.get("t")
    if t == "first":
        return tr("seen for the first time ({b})", b=b)
    if t == "bye":
        return tr("a new Arx took over after {why}, as announced ({b})", why=why_words(str(e.get("why"))), b=b)
    if t == "cut":
        return tr("the server started again without a shutdown (a power cut, or a hard reset): last seen {a}, back {b}",
                  a=a, b=b)
    if t == "oom":
        return tr("the kernel ended Arx for lack of memory: last seen {a}, back {b}", a=a, b=b)
    if t == "killed":
        return tr("Arx was stopped without announcing it, with the server still on: last seen {a}, back {b}", a=a, b=b)
    if t == "back":
        return tr("the state of this server went back to an earlier point ({b}): a snapshot or a backup was restored, or "
                  "its files were replaced", b=b)
    if t == "twin":
        return tr("two copies of this server are running at once with the same keys ({b})", b=b)
    if t == "relog":
        return tr("the incident log started again from zero ({b})", b=b)
    if t == "net":
        return tr("the network was cut from {a} to {b}; the same Arx kept running", a=a, b=b)
    if t == "quiet":
        if e.get("others"):
            return tr("silent since {a}, while other servers of yours on the same network answer", a=a)
        return tr("silent since {a}", a=a)
    if t == "otherkey":
        return tr("the same Arx came back with another key on its disk ({b})", b=b)
    return str(t)[:32]


def advice(e: dict) -> str:
    """Qué hacer con ese suceso; "" si nada."""
    return {"cut": tr("if you did not expect it, look at the console of the machine or of your provider"),
            "oom": tr("look at what used up the memory of the server"),
            "killed": tr("if it was not you, someone with administrator rights did it: review what happened in that time "
                         "(arx findings)"),
            "back": tr("if you restored a snapshot or a backup, this is it; if you did not, treat the server as "
                       "compromised"),
            "twin": tr("if you cloned the machine, reinstall Arx on the copy; if you did not, someone has a copy of its "
                       "disk: change its keys and passwords"),
            "relog": tr("if you did not reinstall Arx, review the server"),
            "otherkey": tr("if you did not reinstall Arx, treat the server as compromised"),
            "quiet": tr("it is off, without network or stopped: go and look at it")}.get(str(e.get("t")), "")


def said(e: dict) -> str:
    """El suceso y qué hacer."""
    todo = advice(e)
    return words(e) + (f". {todo[:1].upper()}{todo[1:]}" if todo else "")


# ── al volver: lo que el testigo vio, dicho aquí ─────────────────────────────
KINDS = {"killed": "self_life_gap", "cut": "self_life_gap", "oom": "self_life_gap", "back": "self_life_back",
         "otherkey": "self_life_back", "relog": "self_life_back", "twin": "self_life_twin", "net": "self_life_quiet"}
SAME_S = 1800                 # el testigo propio y el relevo cuentan lo mismo con poca diferencia: se dice una vez
_told: list = []


def tell(evs: list, who: str, record=None, send=None) -> int:
    """Los sucesos que un testigo vio de este servidor, en el registro y, si pesan, en los avisos. Cuántos se dijeron."""
    from arx.modules import response
    done = 0
    for e in evs:
        t, at, since, sev = e.get("t"), e.get("at"), e.get("from"), e.get("sev")
        if t not in KINDS or not _int(at) or not _int(since) or sev not in ("info", "med", "high", "crit"):
            continue
        with _local_lock:
            if any(t == x and abs(at - y) < SAME_S for x, y in _told):
                continue
            _told[:] = [*_told[-31:], (t, at)]
        text = said(e)
        (record or response.record)({"kind": KINDS[t], "sev": sev, "event": t, "from": since, "at": at,
                                     "detail": tr("{who} saw from outside: {what}", who=who, what=text),
                                     "fp_key": f"{KINDS[t]}|{t}|{at // SAME_S}"})
        if sev in ("high", "crit"):
            from arx.modules import service
            service._notify_and_record(KINDS[t], "⚠ " + tr("{who} saw from outside: {what}", who=who, what=text), send)
        done += 1
    return done
