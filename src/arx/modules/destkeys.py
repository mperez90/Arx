"""Arx · destkeys — de dónde saca cada proceso de Arx un secreto de destino (0.1.3).

Las llaves de IA, el token del bot, la llave de AbuseIPDB y las credenciales de los destinos de exportación («entradas»
de selfprotect.dest_entries) están en secrets.json o, con la autoprotección y el conjunto del núcleo en marcha, en el
gate, que las toma cuando una cuenta las avaló. Aquí está el lado de quien las usa:

  · get(entrada): el valor que se puede usar ahora. Primero el de secrets.json, si es el avalado; si no, el que da el
    gate: al guardián, y a una orden con el pase de una cuenta que lo usa. Queda solo en la memoria de este proceso;
  · waiting(entrada): hay uno, pero el gate no lo da ahora (no contesta, o esta orden no tiene cuenta). Quien iba a
    avisar guarda el aviso (notify.keep_waiting) en vez de darlo por enviado;
  · known(entrada): ¿lo hay? Sin pedir el valor, para quien solo enseña el estado;
  · sweep(estado): en cada barrido del guardián: quita de secrets.json los que el gate ya tiene escritos y le devuelve a
    secrets.json los que la protección, apagada, ya no guarda.

En secrets.json queda la lista de los nombres que guarda el gate (MARK): con ella, un gate que aún no contesta no se
confunde con un destino que nadie configuró.
"""
from __future__ import annotations

import os
import sys
import threading
import time

from arx import config
from arx.i18n import tr

MARK = "dest_in_gate"
VALUE_S = 300.0                     # lo que vale en memoria sin volver a pedirlo (y mientras el gate no cambie los suyos)
NONE_S = 10.0                       # lo que vale un «no lo tengo»
SILENT_S = (2.0, 4.0, 8.0, 15.0)    # el gate no contesta: cada cuánto se le vuelve a pedir

_lock = threading.RLock()
_mem: dict[str, str] = {}           # entrada → valor dado por el gate (o el que tenía este proceso al quitarlo del disco)
_said: dict[str, tuple] = {}        # entrada → (cuándo, qué contestó, veces seguidas en silencio)
_gen: list = [None]
_told: set = set()
_drops: list = []                   # lo que quita esta orden: accounts._on_write se lo dice al gate
_unmarked: set = set()              # de esos, los que guardaba el gate: si no pudo oírlo, se vuelven a apuntar (undrop)


def key_name(entry: str) -> str:
    """El nombre de esa entrada en secrets.json."""
    head, _, rest = str(entry).partition(".")
    if head == "export":
        name, _, field = rest.rpartition(".")
        return f"export_{name}_{field}"
    return "abuseipdb_key" if entry == "intel.abuseipdb" else rest


def entry_of(key: str) -> str | None:
    """La entrada de ese nombre de secrets.json; None si no es un secreto de destino."""
    from arx.modules import selfprotect
    return next(iter(selfprotect.dest_entries({key: "x"})), None)


def _gate_here() -> bool:
    """¿Hay un gate a quien pedirlos? (el propio gate no se los pide)"""

    from arx.modules import gate, selfprotect
    return not selfprotect._unit_cache["on"] and os.path.exists(gate.UNIT_PATH)


def _marked(sec: dict) -> list:
    got = sec.get(MARK) if isinstance(sec, dict) else None
    return [e for e in got if isinstance(e, str)] if isinstance(got, list) else []


def _keep(entry: str, value: str) -> None:
    from arx import redact
    with _lock:
        _mem[entry] = value
    redact.remember(value)


def _forget(entry: str) -> None:
    with _lock:
        _mem.pop(entry, None)


def forget_all() -> None:
    """Olvida lo que tenía en memoria (las pruebas; una orden que cambió de cuenta)."""
    with _lock:
        _mem.clear()
        _said.clear()
        _told.clear()
        _drops.clear()
        _unmarked.clear()
        _gen[0] = None


def _ask(entry: str) -> str:
    """Pide esa entrada al gate, si toca: «value», «none», «lost», «grant» (a esta orden no se la da) o «silent»."""
    from arx import accounts
    from arx.modules import gate, selfprotect
    now = time.monotonic()
    grant = accounts._GATE.get("grant")
    with _lock:
        at, said, times, had = _said.get(entry, (float("-inf"), "", 0, None))
    ttl = VALUE_S if said == "value" else SILENT_S[min(times, len(SILENT_S)) - 1] if said == "silent" else NONE_S
    if said and had == grant and 0 <= now - at < ttl:
        return said
    r = selfprotect.ask_gate({"op": "dest_get", "entries": [entry], **({"grant": grant} if grant else {})},
                             timeout=selfprotect.DEST_ASK_S)
    if not isinstance(r, dict) or r.get("why") in ("wait", "busy"):
        got = "silent"
    elif r.get("ok"):
        value = (r.get("secrets") or {}).get(entry)
        if isinstance(value, str) and value:
            if not selfprotect.in_own_unit("arx.service"):
                gate._no_core_dumps()       # una orden que tiene uno en memoria no deja volcado de ella
            _keep(entry, value)
            got = "value"
        elif entry in (*(r.get("lost") or ()), *(r.get("unvouched") or ())):
            got = "lost"                    # se guardaba y su fichero ya no lo tiene, o tiene otro que ninguna cuenta
            #                                 avaló: vale el que haya en memoria
        else:
            got = "none"
            _forget(entry)
    elif r.get("why") in ("grant", "root"):
        got = "grant"
    else:
        got = "none"                        # un gate de antes de 0.1.3 no los guarda
    with _lock:
        _said[entry] = (time.monotonic(), got, times + 1 if got == said == "silent" else 1, grant)
    return got


def on_disk(entry: str, sec: dict | None = None) -> str | None:
    """El de secrets.json, si es el que avaló una cuenta."""
    from arx.modules import selfprotect
    sec = config.load_secrets() if sec is None else sec
    v = sec.get(key_name(entry))
    return v if isinstance(v, str) and v and selfprotect.dest_secret_ok(entry, v) else None


def get(entry: str, sec: dict | None = None) -> str | None:
    """El valor de esa entrada que se puede usar ahora; None si no lo hay o si el gate no lo da ahora (waiting)."""
    v = on_disk(entry, sec)
    if v or not _gate_here():
        return v
    said = _ask(entry)
    with _lock:
        v = _mem.get(entry)
    if v is None and said == "silent" and waiting(entry):
        _say(entry)
    elif v is not None:
        _told.discard(entry)
    return v


def wait_for(entries, timeout: float) -> None:
    """Un proceso que vive poco (el aviso de que el guardián cayó): le da al gate un momento para comprobar quién es."""
    end = time.monotonic() + timeout
    left = [e for e in entries if _gate_here() and not on_disk(e)]
    while left:
        left = [e for e in left if _ask(e) == "silent"]
        if not left or time.monotonic() >= end:
            return
        time.sleep(0.5)
        with _lock:
            for e in left:
                _said.pop(e, None)


def waiting(entry: str, configured: bool = False) -> bool:
    """¿Lo hay y el gate no lo da ahora? `configured`: el resto de su configuración está puesta (el chat del bot)."""
    if not _gate_here():
        return False
    with _lock:
        said = _said.get(entry, (0, ""))[1]
        if entry in _mem:
            return False
    if not said and entry in _marked(config.load_secrets()):
        said = _ask(entry)                  # aún no se le ha preguntado, o el gate cambió los suyos
        if said == "value":
            return False
    if said == "lost":
        return True
    if said == "none":                      # el gate no sabe de él, pero aquí consta que lo guardaba (missing lo dice)
        sec = config.load_secrets()
        return entry in _marked(sec) and not sec.get(key_name(entry))
    if said not in ("silent", "grant"):
        return False
    if entry in _marked(config.load_secrets()):
        return True
    if said == "grant":
        return entry in _held()
    from arx import accounts
    return configured and bool(accounts.governs_mark())


def _held() -> list:
    from arx.modules import selfprotect
    st = selfprotect.gate_status()
    return list(st.get("dest_held") or []) if isinstance(st, dict) else []


def known(entry: str, sec: dict | None = None) -> bool:
    """¿Hay un secreto para esa entrada, en secrets.json o en el gate? Sin pedir el valor."""
    sec = config.load_secrets() if sec is None else sec
    if isinstance(sec.get(key_name(entry)), str) and sec[key_name(entry)]:
        return True
    if not _gate_here():
        return False
    from arx.modules import selfprotect
    with _lock:
        if entry in _mem:
            return True
    st = selfprotect.gate_status()
    if isinstance(st, dict) and "dest_held" in st:
        return entry in st["dest_held"] or (bool(st.get("dest_waits")) and entry in _marked(sec))
    return entry in _marked(sec)


def keeper(sec: dict | None = None) -> list:
    """Los nombres de los que guarda el gate (los que dice él; si no contesta, o aún espera a su fichero, los apuntados en
    secrets.json)."""
    if not _gate_here():
        return []
    from arx.modules import selfprotect
    st = selfprotect.gate_status()
    held = list(st.get("dest_held") or []) if isinstance(st, dict) else []
    if isinstance(st, dict) and not st.get("dest_waits"):
        return sorted(held)
    return sorted({*held, *_marked(config.load_secrets() if sec is None else sec)})


def missing(st: dict | None, sec: dict | None = None) -> list:
    """Los que se guardaban y ya no tiene nadie: los que echa en falta el gate y los apuntados en secrets.json de los que
    él no sabe nada (mientras espera a su fichero, no se sabe). Los que están en secrets.json no faltan."""
    from arx.modules import selfprotect
    if not isinstance(st, dict) or "dest_held" not in st:
        return []
    sec = config.load_secrets() if sec is None else sec
    here = selfprotect.dest_entries(sec)
    out = {e for e in st.get("dest_lost") or () if isinstance(e, str)}
    if not st.get("dest_waits"):
        seen = {*st["dest_held"], *(st.get("dest_aside") or ()), *(st.get("dest_return") or ())}
        out |= {e for e in _marked(sec) if e not in seen}
    out -= set(st.get("dest_gone") or ())   # los quitó una cuenta (una copia de antes de /etc los apunta)
    return sorted(e for e in out if e not in here)


def where(st: dict | None) -> tuple[str, list, list] | None:
    """Para `arx protect status` y doctor: (quién los guarda, los suyos, los que siguen en secrets.json). Quién: «gate»,
    «silent» (los guarda él y ahora no puede darlos) o «file». None: no hay ninguno. `st`: lo que dijo el gate, o vacío."""
    from arx.modules import selfprotect
    sec = config.load_secrets()
    here = sorted(selfprotect.dest_entries(sec))
    st, who = st or {}, "gate"
    held = sorted(e for e in st.get("dest_held") or () if isinstance(e, str))
    if not held and _gate_here():           # no contesta, o aún espera a su fichero
        who, held = "silent", sorted(set(_marked(sec)) - set(here) - set(missing(st, sec)))
    here = [e for e in here if e not in held]
    if not (held or here):
        return None
    return who if held else "file", held, here


def ai_entries(cfg: dict | None) -> list:
    """Las entradas de los proveedores de IA configurados cuya llave no viene del entorno."""
    cfg = cfg or {}
    provs = list(dict.fromkeys([*(cfg.get("fallback_order") or []), *(cfg.get("providers") or {})]))
    return ["ai." + p for p in provs if isinstance(p, str) and not os.environ.get(f"ARX_{p.upper()}_API_KEY")]


def none_usable(cfg: dict | None) -> bool:
    """¿Guarda el gate la llave de todos los proveedores de IA configurados y esta orden no tiene ninguna?"""
    cfg = cfg or {}
    provs = {*(cfg.get("fallback_order") or []), *(cfg.get("providers") or {})}
    mine = ai_entries(cfg)
    if not mine or "local" in provs or len(mine) < len(provs):
        return False
    held = keeper()
    return all(e in held and not get(e) and _said.get(e, (0, ""))[1] == "grant" for e in mine)


def account_for(perm: str, action: str, entries, optional: bool = False) -> bool:
    """¿Puede esta orden usar esas entradas? Las que no guarda el gate, como siempre. Si guarda alguna, la pide con el pase
    que ya tenga la orden o, si no, el de una cuenta con ese permiso (se pregunta aquí), y la deja en memoria. `optional`:
    la orden también sirve sin ellas; se pregunta solo en una terminal, y con Enter sigue sin ellas."""
    from arx import accounts
    want = [e for e in entries if _gate_here() and e in keeper() and not on_disk(e)]
    if not want or all([get(e) for e in want]):
        return True
    if optional:
        name = os.environ.get("ARX_ACCOUNT")
        if not name:
            if not (sys.stdin.isatty() and sys.stdout.isatty()):
                print(tr("Arx's gate keeps {n} and this order has no Arx account: it goes on without it",
                         n=", ".join(want[:6])), file=sys.stderr, flush=True)
                return False
            print(tr("Arx's gate keeps {n}: with an Arx account this order uses it; Enter goes on without it.",
                     n=", ".join(want[:6])))
            name = accounts._input(tr("Arx account: ")).strip()
        if not name or accounts.authorize(perm, action, name=name) is None:
            return False
    elif accounts.authorize(perm, action) is None:
        return False
    if any([get(e) for e in want]):         # todas: el pase dura poco y la orden puede tardar en usarlas
        return True
    print(tr("⛔ Arx's gate keeps {n} and did not give it to this order. Repeat it in a moment; the guardian goes on "
             "using it", n=", ".join(want[:6])))
    return False


def _say(entry: str) -> None:
    with _lock:
        if entry in _told:
            return
        _told.add(entry)
    print(tr("⚠ {entry} is kept by Arx's gate and the gate is not answering: what needs it waits and is sent when it "
             "is back. Arx tries again every few seconds", entry=entry), file=sys.stderr, flush=True)


# ── quitar ───────────────────────────────────────────────────────────────────
def drop(sec: dict, key: str) -> bool:
    """Quita ese secreto de `sec` (secrets.json, que la orden guarda después) y del gate, si lo guarda él. ¿Lo había?"""
    entry = entry_of(key)
    had = isinstance(sec.pop(key, None), str)
    if entry is None:
        return had
    marked, disk = entry in _marked(sec), had
    had = had or marked or known(entry, sec)
    left = [e for e in _marked(sec) if e != entry]
    sec.pop(MARK, None)
    if left:
        sec[MARK] = left
    with _lock:
        _mem.pop(entry, None)
        _said.pop(entry, None)
        if had and _gate_here():
            _drops.append(entry)
            if marked or not disk:
                _unmarked.add(entry)
    return had


def save(sec: dict) -> None:
    """Guarda secrets.json tras uno o más drop(). Si en el disco no cambia nada (los tenía solo el gate) nadie se entera por
    la escritura: se le dice al gate aquí."""
    from arx import accounts
    config.save_secrets(sec)
    with _lock:
        left = bool(_drops)
    if left:
        accounts.tell_dest()


def take_drops() -> list:
    """Lo que quitó esta orden desde la última vez (accounts._on_write se lo dice al gate con su pase)."""
    with _lock:
        out = list(dict.fromkeys(_drops))
        _drops.clear()
    return out


def undrop(gone) -> list:
    """El gate no pudo oír que esta orden los quitó: los que guardaba él se vuelven a apuntar, y repetir la orden los
    quita. Devuelve cuáles."""
    from arx import accounts
    with _lock:
        back = sorted(set(gone) & _unmarked)
        _unmarked.difference_update(gone)
    if not back:
        return []

    def change(sec):
        sec[MARK] = sorted({*_marked(sec), *back})
        return True
    was = accounts._GATE.get("quiet")
    accounts._GATE["quiet"] = True          # solo nombres: no hay nada que anunciar
    try:
        _rewrite(change)
    finally:
        accounts._GATE["quiet"] = was
    return back


# ── el barrido del guardián ──────────────────────────────────────────────────
def _rewrite(change) -> bool:
    """secrets.json con `change(copia)` aplicado (False: nada que cambiar). Si otro lo escribió entretanto, no se toca:
    el barrido siguiente lo repite."""
    from arx.modules import selfprotect
    with config.locked("secrets"):
        try:
            sec = selfprotect.read_capped(config.secrets_path())
        except (ValueError, RecursionError, OSError):
            return False                    # ilegible: no se escribe encima de lo que no se pudo leer
        new = dict(sec)
        if not change(new) or new == sec:
            return False
        try:
            ready = config.prepare_json(config.secrets_path(), new)
        except OSError:
            return False
        try:
            if selfprotect.read_capped(config.secrets_path()) != sec:
                ready.discard()
                return False
            ready.commit()
        except (ValueError, RecursionError, OSError):
            ready.discard()
            return False
    from arx import redact
    redact.invalidate_known()
    return True


def scrub(held) -> list:
    """Quita de secrets.json los que el gate dice tener escritos y guardados, preguntando por el valor de cada uno
    (dest_check): lo que no coincide se deja. Antes de quitarlo, este proceso ya lo tiene en memoria."""
    from arx.modules import selfprotect
    if not held:
        return []
    ours = {e: v for e, v in selfprotect.dest_entries(config.load_secrets()).items() if e in held}
    safe = {}
    for e, v in ours.items():
        r = selfprotect.ask_gate({"op": "dest_check", "entry": e, "value": v}, timeout=selfprotect.DEST_ASK_S)
        if isinstance(r, dict) and r.get("ok") and r.get("match") is True and r.get("held") is True:
            safe[e] = v
    if not safe:
        return []
    for e, v in safe.items():
        _keep(e, v)
    gone: list = []

    def change(sec):
        now = selfprotect.dest_entries(sec)
        gone[:] = [e for e, v in safe.items() if now.get(e) == v]
        for e in gone:
            sec.pop(key_name(e), None)
        sec[MARK] = sorted(set(_marked(sec)) | set(gone))
        return bool(gone)
    return gone if _rewrite(change) else []


def put_back(values: dict) -> bool:
    """Devuelve esos valores a secrets.json ({entrada: secreto}); si allí había otro puesto a mano, lo dice. ¿Están allí
    ahora?"""
    from arx.modules import selfprotect
    values = {e: v for e, v in (values or {}).items() if isinstance(v, str) and v}
    if not values:
        return True
    over: list = []

    def change(sec):
        over[:] = sorted(e for e, v in values.items() if sec.get(key_name(e)) not in (None, "", v))
        for e, v in values.items():
            sec[key_name(e)] = v
        left = [e for e in _marked(sec) if e not in values]
        sec.pop(MARK, None)
        if left:
            sec[MARK] = left
        return True
    if _rewrite(change) and over:
        print(tr("⚠ secrets.json had another value for {n} that no account set: the one an account set is back in its "
                 "place", n=", ".join(over[:6])), file=sys.stderr, flush=True)
    try:
        now = selfprotect.dest_entries(selfprotect.read_capped(config.secrets_path()))
    except (ValueError, RecursionError, OSError):
        return False
    return all(now.get(e) == v for e, v in values.items())


def sweep(st: dict | None) -> list[dict]:
    """En cada barrido del guardián, con el estado del gate."""
    from arx.modules import selfprotect
    if not isinstance(st, dict) or "dest_held" not in st:
        return []
    if st.get("dest_gen") != _gen[0]:
        with _lock:                         # el gate cambió los suyos: lo de memoria se vuelve a pedir
            _said.clear()
            _gen[0] = st.get("dest_gen")
    back = st.get("dest_return")
    if isinstance(back, list) and back:
        r = selfprotect.ask_gate({"op": "dest_get", "entries": back[:64]}, timeout=selfprotect.DEST_ASK_S)
        if isinstance(r, dict) and r.get("ok"):
            put_back(r.get("secrets") or {})
        return []
    scrub(st["dest_held"])
    gone = set(st.get("dest_gone") or ()) & set(_marked(config.load_secrets()))
    if gone:                                # una copia de antes de /etc apunta los que ya quitó una cuenta
        def unmark(sec):
            left = [e for e in _marked(sec) if e not in gone]
            sec.pop(MARK, None)
            if left:
                sec[MARK] = left
            return True
        _rewrite(unmark)
    lost = missing(st)
    if not lost:
        return []
    with _lock:
        again = {e: _mem[e] for e in lost if e in _mem}
    if again:                               # este proceso aún los tiene: el gate los vuelve a tomar de secrets.json
        put_back(again)
        lost = missing(st)
    if not lost:
        return []
    return [{"sev": "high", "kind": "self_tamper",
             "detail": tr("Arx's gate no longer has {n}: its file is missing or cannot be read",
                          n=", ".join(lost[:6])),
             "why": tr("what uses it is stopped: alerts wait in Arx until it is set again. Set it with the usual command "
                       "(arx setup, arx ai key set, arx export add) or, if you did not change anything, look at who "
                       "removed the file"),
             "fp_key": "self_tamper|dest_lost|" + ",".join(lost)[:200]}]
