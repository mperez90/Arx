"""Arx · vbudget: el presupuesto que aprende cada árbol valioso sin `budget` propio (kernel.valuable).

Un árbol nuevo aprende durante LEARN_S de vigilancia: el tiempo que Arx estuvo mirándolo, por el reloj monotónico (un
reinicio sigue donde iba; ni un apagado ni cambiar la hora del sistema lo alargan ni lo acortan). Mientras, cada cuenta
tiene un techo (CEILING). El núcleo cuenta por cuenta y por árbol en cada ventana, y también lo de todas a la vez; aquí
se leen las ventanas que acaban y se guardan las más altas de cada cuenta.

Al terminar, cada cuenta que se vio queda en 2 × su pico, entre el presupuesto general y lo que queda por debajo de
SUSPECT del techo (cerca del techo solo se fija con la orden de una cuenta); la que no se vio, el general. Después no
sube solo: si una carga legítima pasa de lo aprendido, el aviso del freno dice cuánto llegó a hacer y la orden para fijar
el del árbol.

No se aprende de una ventana (y se avisa: puede ser un cifrador) de una cuenta que pasa de HIGH_X veces el presupuesto
general (alto, con la orden para aceptarla), ni de una que llega a SUSPECT del techo, la de una cuenta o la de todas a la
vez, ni de una que multiplica por más de JUMP lo que esa cuenta ya hacía (medio).

Los árboles que ya estaban la primera vez que corre el aprendiz (al actualizar a esta versión) no aprenden: se quedan con
el presupuesto general, como antes.

Un árbol que se añade dentro o encima de uno ya fijado (o el mismo, por otra ruta o con su carpeta sustituida) no vuelve
a empezar con el techo: aprende con el presupuesto de ese como techo.

Lo proyectado con escritura que sigue vivo (ktrees-map) se aprende aparte, con su propio periodo de LEARN_S: también en un
árbol ya fijado, con `budget` propio o de antes de que se contara. Mientras, el freno avisa de lo vivo y no lo niega; en un
árbol que aún aprende sus ventanas vale su techo, y los dos se fijan a la vez. Las muestras son las pasadas de
/proc/*/maps, y de cada cuenta vale lo que mantuvo LIVE_SHORT_S seguidos (hasta HIGH_X veces el general) o LIVE_LONG_S (lo
que sea): una ráfaga no se aprende. La cuenta de un contenedor es su identidad estable, nunca su hueco.

El estado va sellado a valuable-budget.json y, cada vez que cambia lo que decide (y como mucho cada SEAL_EVERY_S mientras
aprende), al registro encadenado (`valuable_budget_sealed`). Al arrancar vale lo más prudente de los dos: un fichero
cambiado o borrado no sube un presupuesto ni vuelve a empezar el aprendizaje.
"""
from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import time

LEARN_S = 7 * 86400
CEILING = 5000
SUSPECT = 0.8
JUMP = 4
HIGH_X = 5               # una ventana de una cuenta por encima de HIGH_X × el general, aprendiendo: alto
JUMP_MIN = 25            # lo que una cuenta tiene que haber hecho antes para que un salto se mire
JUMP_AFTER_S = 86400     # y desde cuándo (el primer día, todo es nuevo)
TICK_MAX_S = 120.0       # lo que cuenta como vigilado entre dos lecturas, como mucho (un gate parado no aprende)
SEAL_EVERY_S = 3600.0
TOPS = 8                 # las ventanas más altas que se guardan de cada cuenta
ACTORS_MAX = 64          # las cuentas que se recuerdan por árbol (las de más pico)
LIVE_SHORT_S = 240.0     # lo vivo: lo que una cuenta tuvo entre dos pasadas (kshield.LIVE_LEARN_S) seguidas
LIVE_LONG_S = 3600.0     # y lo que tiene que durar para aprenderse por encima de HIGH_X × el general
LIVE_GAP_S = 1200.0      # más entre dos muestras: no se sabe qué hubo en medio, se empieza de nuevo
LIVE_WITH = 0.9          # al fijarse las ventanas de un árbol, lo vivo también, si lleva esto de su periodo
STATE = "valuable-budget.json"
SEAL = "arx-valuable-budget"
KIND = "valuable_budget_sealed"


def _now_boot() -> str:
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii", newline="\n") as f:
            return f.read().strip()[:36]
    except OSError:
        return "?"


def _clean(state) -> dict:
    """Lo que vale de un estado leído (de un fichero o del registro): nada que no sea de la forma esperada."""
    out: dict = {"v": 1, "trees": {}, "roots": {}}
    if isinstance(state, dict) and state.get("started") is True:
        out["started"] = True
    roots = (state or {}).get("roots") if isinstance(state, dict) else None
    for name, keys in (roots or {}).items() if isinstance(roots, dict) else ():
        if isinstance(name, str) and name.startswith("/") and isinstance(keys, list):
            good = _keys(keys)
            if good:
                out["roots"][name] = good
    trees = (state or {}).get("trees") if isinstance(state, dict) else None
    for path, t in (trees or {}).items() if isinstance(trees, dict) else ():
        if not isinstance(path, str) or not path.startswith("/") or not isinstance(t, dict):
            continue
        phase = t.get("phase") if t.get("phase") in ("learning", "fixed") else None
        if phase is None:
            continue
        try:
            st = {"phase": phase, "watched_s": max(0.0, float(t.get("watched_s") or 0)),
                  **({"legacy": True} if t.get("legacy") is True and phase == "fixed" else {}),
                  "ceiling": max(1, min(CEILING, int(t.get("ceiling") or CEILING))),
                  "keys": sorted({str(k) for k in (t.get("keys") or []) if isinstance(k, str)})[:8],
                  "tops": {}, "total": [], "budgets": {}}
            for uid, tops in (t.get("tops") or {}).items():
                vals = sorted((_top(x) for x in tops or [] if _top(x)), key=lambda x: -x[0])[:TOPS]
                if vals:
                    st["tops"][str(int(uid))] = vals
            st["total"] = sorted((_top(x) for x in t.get("total") or [] if _top(x)), key=lambda x: -x[0])[:TOPS]
            for uid, n in (t.get("budgets") or {}).items():
                st["budgets"][str(int(uid))] = max(1, min(CEILING, int(n)))
        except (TypeError, ValueError):
            continue
        out["trees"][path] = st
    live = (state or {}).get("live") if isinstance(state, dict) else None
    for path, t in (live or {}).items() if isinstance(live, dict) else ():
        if isinstance(path, str) and path.startswith("/") and isinstance(t, dict) and t.get("phase") in ("learning", "fixed"):
            try:
                st = {"phase": t["phase"], "watched_s": max(0.0, float(t.get("watched_s") or 0)),
                      "peaks": {str(int(a)): max(0, int(n)) for a, n in (t.get("peaks") or {}).items()},
                      "budgets": {str(int(a)): max(1, min(CEILING, int(n))) for a, n in (t.get("budgets") or {}).items()}}
            except (TypeError, ValueError, AttributeError):
                continue
            out.setdefault("live", {})[path] = st   # (sin lo vivo, como los estados de antes: su raíz no cambia)
    return out


def _keys(keys) -> list:
    """Las claves de las carpetas de un árbol en hex: (ino, s_dev) y su subvolumen de btrfs (24 bytes; las de 16, de
    antes, solo si no está la misma con su subvolumen)."""
    good = {k for k in keys if isinstance(k, str) and len(k) in (32, 48) and all(c in "0123456789abcdef" for c in k)}
    full = {k[:32] for k in good if len(k) == 48}
    return sorted(k for k in good if len(k) == 48 or k not in full)[:8]


def _top(x):
    """[cuenta de la ventana, su inicio (ns, monotónico), arranque] o None."""
    try:
        n, start, boot = int(x[0]), int(x[1]), str(x[2])[:36]
    except (TypeError, ValueError, IndexError, KeyError):
        return None
    return [n, start, boot] if n >= 0 else None


def peak(tops) -> int:
    return max((t[0] for t in tops or []), default=0)


def root(state: dict) -> str:
    return hashlib.sha256(json.dumps(state, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def merge(a: dict | None, b: dict | None) -> dict:
    """Lo más prudente de dos estados (el del fichero y el del registro): fijado antes que aprendiendo; aprendiendo, lo más
    vigilado, el techo más bajo y, de cada cuenta, lo menos aprendido (una cuenta que solo trae uno no cuenta: se le
    queda el general); fijado, lo más bajo de cada cuenta."""
    a, b = _clean(a), _clean(b)
    out = {"v": 1, "trees": {}, "roots": {}, **({"started": True} if a.get("started") or b.get("started") else {})}
    for name in sorted(set(a["roots"]) | set(b["roots"])):   # las carpetas de cada árbol: las de los dos
        out["roots"][name] = _keys(set(a["roots"].get(name, [])) | set(b["roots"].get(name, [])))
    for path in sorted(set(a["trees"]) | set(b["trees"])):
        x, y = a["trees"].get(path), b["trees"].get(path)
        if x is None or y is None:
            out["trees"][path] = copy.deepcopy(x or y)
            continue
        if x["phase"] != y["phase"]:
            out["trees"][path] = copy.deepcopy(x if x["phase"] == "fixed" else y)
            continue
        m = {"phase": x["phase"], "watched_s": max(x["watched_s"], y["watched_s"]),
             "ceiling": min(x["ceiling"], y["ceiling"]), "keys": sorted(set(x["keys"]) | set(y["keys"]))[:8],
             "tops": {}, "total": [], "budgets": {}}
        for uid in set(x["tops"]) & set(y["tops"]):
            m["tops"][uid] = copy.deepcopy(min(x["tops"][uid], y["tops"][uid], key=peak))
        m["total"] = copy.deepcopy(min(x["total"], y["total"], key=peak))
        for uid in set(x["budgets"]) & set(y["budgets"]):
            m["budgets"][uid] = min(x["budgets"][uid], y["budgets"][uid])
        if x.get("legacy") or y.get("legacy"):
            m["legacy"] = True
        out["trees"][path] = m
    for path in sorted(set(a.get("live") or {}) | set(b.get("live") or {})):
        x, y = (a.get("live") or {}).get(path), (b.get("live") or {}).get(path)
        if x is None or y is None or x["phase"] != y["phase"]:
            m = copy.deepcopy(next((z for z in (x, y) if z and z["phase"] == "fixed"), None) or x or y)
        else:
            m = {"phase": x["phase"], "watched_s": max(x["watched_s"], y["watched_s"]),
                 **{k: {acct: min(x[k][acct], y[k][acct]) for acct in sorted(set(x[k]) & set(y[k]))}
                    for k in ("peaks", "budgets")}}
        out.setdefault("live", {})[path] = m
    return out


class Learner:
    """El estado de lo aprendido de cada árbol y lo que se le pasa al freno. Sin E/S: quien lo usa lo guarda y lo sella."""

    def __init__(self, state: dict | None = None, boot: str | None = None):
        self.state = _clean(state)
        self.boot = boot or _now_boot()
        self.flagged_totals: list[tuple[str, int, int]] = []   # (árbol, inicio, ventana ns) de lo de todas a la vez
        self._live_at: float | None = None      # lo vivo: la última muestra, y las de LIVE_LONG_S
        self._live_samples: list[tuple[float, dict]] = []
        self._live_told: set = set()
        self.dirty = False
        self.decisive = False   # cambió lo que decide (fijado, un techo, un árbol nuevo): sellar ya

    # ── lo que se pasa al freno ───────────────────────────────────────────────
    def plan(self, trees, explicit: dict, floor: int, keys: dict | None = None) -> tuple[dict, dict]:
        """(presupuesto propio de cada árbol para vtbudget, {(árbol, cuenta): presupuesto aprendido} para vabudget). Un
        árbol con `budget` propio manda ese; aprendiendo, su techo; fijado, lo de cada cuenta (las demás, el general)."""
        budgets, actors = {}, {}
        keys = keys or {}
        if not self.state.get("started"):   # la primera vez: lo que ya estaba sigue con el general
            for t in trees:
                if t not in explicit and t not in self.state["trees"]:
                    self.state["trees"][t] = {"phase": "fixed", "watched_s": 0.0, "ceiling": max(1, int(floor)),
                                              "keys": sorted(set(keys.get(t) or []))[:8], "tops": {}, "total": [],
                                              "budgets": {}, "legacy": True}
            self.state["started"] = True
            self.dirty = self.decisive = True
        for t in trees:
            if t in explicit:
                budgets[t] = int(explicit[t])
                continue
            st = self.state["trees"].get(t) or self._new(t, keys.get(t) or [], explicit, floor)
            if keys.get(t):
                new = sorted(set(st["keys"]) | set(keys[t]))[:8]
                if new != st["keys"]:
                    st["keys"], self.dirty = new, True
            if st["phase"] == "learning":
                budgets[t] = st["ceiling"]
            else:
                for uid, n in st["budgets"].items():
                    actors[(t, int(uid))] = n
        return budgets, actors

    def pool_caps(self, trees, explicit: dict, floor: int) -> dict:
        """ktrees-map: {árbol: proyecciones vivas que caben, juntas, de las cuentas sin presupuesto aprendido}: con el suyo
        propio, 2 × ese; aprendiendo, el techo; aprendido o el general (de antes), 2 × el general."""
        out = {}
        for t in trees:
            st = self.state["trees"].get(t) or {}
            out[t] = 2 * int(explicit[t]) if t in explicit else \
                int(st.get("ceiling") or CEILING) if st.get("phase") == "learning" else 2 * max(1, int(floor))
        return out

    def live_plan(self, trees, explicit: dict, keys: dict | None = None) -> tuple[dict, set, bool]:
        """Lo vivo, para el freno: ({(árbol, cuenta): lo aprendido}, los árboles que lo aprenden sin negar, si hacen falta
        muestras). Después de `plan`. Un árbol que aún aprende sus ventanas no está entre los que no niegan: su techo."""
        live, keys = self.state.setdefault("live", {}) if trees else {}, keys or {}
        roots = self.state.get("roots") or {}
        budgets, learning, watch = {}, set(), False
        for t in trees:
            if t not in live:   # la misma carpeta por otra ruta no vuelve a empezar
                mine = set(keys.get(t) or []) | set(roots.get(t) or [])
                same = next((live[p] for p in sorted(live) if mine & set(roots.get(p) or [])), None)
                live[t] = copy.deepcopy(same) or {"phase": "learning", "watched_s": 0.0, "peaks": {}, "budgets": {}}
                self.dirty = self.decisive = True
            if live[t]["phase"] == "fixed":
                budgets.update({(t, int(acct)): n for acct, n in live[t]["budgets"].items()})
                continue
            watch = True
            if t in explicit or (self.state["trees"].get(t) or {}).get("phase") != "learning":
                learning.add(t)
        return budgets, learning, watch

    def live_learning(self, trees) -> bool:
        return any(((self.state.get("live") or {}).get(t) or {}).get("phase") == "learning" for t in trees)

    def _new(self, path: str, keys, explicit: dict, floor: int) -> dict:
        """Un árbol que no estaba: aprende con el techo, salvo si es la misma carpeta que uno ya conocido (otra ruta,
        o su carpeta sustituida: se queda lo de ese) o está dentro o encima de uno fijado o con presupuesto propio (su
        techo es el de ese)."""
        same = next((st for p, st in self.state["trees"].items() if set(keys) & set(st["keys"])), None)
        if same is not None:
            st = copy.deepcopy(same)
        else:
            ceiling = CEILING
            for p, other in self.state["trees"].items():
                if _related(p, path):
                    ceiling = min(ceiling, other["ceiling"] if other["phase"] == "learning"
                                  else max([floor, *other["budgets"].values()]))
            for p, n in explicit.items():
                if _related(p, path):
                    ceiling = min(ceiling, int(n))
            st = {"phase": "learning", "watched_s": 0.0, "ceiling": max(1, ceiling), "keys": [], "tops": {},
                  "total": [], "budgets": {}}
        st["keys"] = sorted(set(st["keys"]) | set(keys))[:8]
        self.state["trees"][path] = st
        self.dirty = self.decisive = True
        return st

    def set_roots(self, roots: dict) -> None:
        """Las carpetas que el freno protege por cada árbol ({nombre: [clave en hex]}), para un gate que empiece."""
        clean = _clean({"roots": roots})["roots"]
        if clean != self.state.get("roots"):
            self.state["roots"] = clean
            self.dirty = self.decisive = True

    # ── lo que se aprende ─────────────────────────────────────────────────────
    def observe(self, done: dict, dt_s: float, trees, explicit: dict, floor: int, window_ns: int) -> list[dict]:
        """Las ventanas acabadas (KernelCover.valuable_windows_done) y lo vigilado desde la última vez. Devuelve los
        avisos: una ventana que no se aprende («valuable_learning_peak») y un árbol que termina («valuable_budget_fixed»)."""
        out: list[dict] = []
        dt = max(0.0, min(float(dt_s), TICK_MAX_S))
        learning = {t for t in trees if t not in explicit
                    and (self.state["trees"].get(t) or {}).get("phase") == "learning"}
        for t in learning:
            self.state["trees"][t]["watched_s"] += dt
            self.dirty = True
        for t, n, start in done.get("total") or []:
            st = self.state["trees"].get(t)
            if t not in learning or st is None:
                continue
            if n >= SUSPECT * st["ceiling"]:
                self.flagged_totals = (self.flagged_totals + [(t, int(start), int(window_ns))])[-32:]
                for uid in list(st["tops"]):   # lo de cada cuenta en esa ventana tampoco
                    st["tops"][uid] = [x for x in st["tops"][uid] if not self._overlaps(t, x, window_ns)]
                out.append({"action": "valuable_learning_peak", "tree": t, "uid": None, "n": int(n),
                            "ceiling": st["ceiling"], "why": "near"})
                self.dirty = True
                continue
            st["total"] = sorted(st["total"] + [[int(n), int(start), self.boot]], key=lambda x: -x[0])[:TOPS]
            self.dirty = True
        for t, uid, n, start in done.get("actor") or []:
            st = self.state["trees"].get(t)
            if t not in learning or st is None:
                continue
            key = str(int(uid))
            prev = peak(st["tops"].get(key))
            top = [int(n), int(start), self.boot]
            if self._overlaps(t, top, window_ns):   # (lo de todas a la vez ya no se aprende; lo alto se dice igual)
                if n > HIGH_X * int(floor):
                    out.append({"action": "valuable_learning_peak", "tree": t, "uid": int(uid), "n": int(n),
                                "ceiling": st["ceiling"], "why": "high", "peak": prev, "floor": int(floor)})
                continue
            why = "high" if n > HIGH_X * int(floor) else "near" if n >= SUSPECT * st["ceiling"] else \
                "jump" if st["watched_s"] >= JUMP_AFTER_S and prev >= JUMP_MIN and n > JUMP * prev else None
            if why:
                out.append({"action": "valuable_learning_peak", "tree": t, "uid": int(uid), "n": int(n),
                            "ceiling": st["ceiling"], "why": why, "peak": prev, "floor": int(floor)})
                continue
            st["tops"][key] = sorted(st["tops"].get(key, []) + [top], key=lambda x: -x[0])[:TOPS]
            if len(st["tops"]) > ACTORS_MAX:   # las que más hicieron
                for drop in sorted(st["tops"], key=lambda u: peak(st["tops"][u]))[:len(st["tops"]) - ACTORS_MAX]:
                    st["tops"].pop(drop, None)
            self.dirty = True
        for t in sorted(learning):
            st = self.state["trees"][t]
            if st["watched_s"] >= LEARN_S:
                out.append(self._fix(t, st, floor))
                live = (self.state.get("live") or {}).get(t) or {}
                if live.get("phase") == "learning" and live["watched_s"] >= LIVE_WITH * LEARN_S:
                    out.append(self._fix_live(t, live, floor, st["ceiling"]))
        return out

    def observe_live(self, at: float, counts: dict, trees, explicit: dict, floor: int) -> list[dict]:
        """Una muestra de lo vivo ({(árbol, cuenta): proyecciones a la vez}) tomada en `at` (monotónico). Los avisos:
        en un árbol que aprende sus ventanas, una cuenta por encima de HIGH_X veces el general, una vez mientras dure (en
        los demás ya lo dice el freno: valuable_live_over); y un árbol que termina."""
        out: list[dict] = []
        last = self._live_at
        if last is not None and at <= last:
            return out
        self._live_at = at
        gap = last is None or at - last > LIVE_GAP_S
        if gap:
            self._live_samples = []
        self._live_samples.append((at, dict(counts)))
        short = self._live_since(at - LIVE_SHORT_S)
        long = self._live_since(at - LIVE_LONG_S)
        if long:   # de antes de la más nueva que ya cubre la hora, nada hace falta
            self._live_samples = long
        high, told = HIGH_X * max(1, int(floor)), set()
        for t in trees:
            st = (self.state.get("live") or {}).get(t)
            if st is None or st["phase"] != "learning":
                continue
            window = self.state["trees"].get(t) or {}
            ceiling = window["ceiling"] if t not in explicit and window.get("phase") == "learning" else CEILING
            if not gap:
                st["watched_s"] += at - last
                self.dirty = True
            for (tree, acct), n in sorted(counts.items()):
                if tree != t:
                    continue
                kept = max([min(high, _kept(short, t, acct)), _kept(long, t, acct)])
                if kept > st["peaks"].get(str(acct), 0):
                    st["peaks"][str(acct)] = kept
                if n > high and t not in explicit and window.get("phase") == "learning":
                    told.add((t, acct))
                    if (t, acct) not in self._live_told:
                        out.append({"action": "valuable_learning_peak", "tree": t, "uid": int(acct), "n": int(n),
                                    "ceiling": ceiling, "why": "high", "floor": int(floor), "live": True,
                                    "peak": st["peaks"].get(str(acct), 0)})
            for drop in sorted(st["peaks"], key=lambda a: st["peaks"][a])[:max(0, len(st["peaks"]) - ACTORS_MAX)]:
                st["peaks"].pop(drop)
            if st["watched_s"] >= LEARN_S:
                out.append(self._fix_live(t, st, floor, ceiling))
        self._live_told = told
        return out

    def _live_since(self, start: float) -> list:
        """Las muestras desde `start`, con la última de antes: lo que cubre todo ese tiempo. Vacía si aún no lo cubren."""
        i = next((i for i in range(len(self._live_samples) - 1, -1, -1) if self._live_samples[i][0] <= start), None)
        return self._live_samples[i:] if i is not None else []

    def _fix_live(self, tree: str, st: dict, floor: int, ceiling: int) -> dict:
        """Como _fix, con lo que cada cuenta mantuvo proyectado a la vez."""
        lo = max(1, int(floor))
        hi = max(lo, min(ceiling, math.ceil(SUSPECT * ceiling) - 1))
        want = {acct: 2 * n for acct, n in st["peaks"].items() if n}
        st["budgets"] = {acct: max(lo, min(hi, n)) for acct, n in want.items()}
        st["phase"], st["peaks"] = "fixed", {}
        self.dirty = self.decisive = True
        capped = {acct: n for acct, n in want.items() if n > hi}
        return {"action": "valuable_budget_fixed", "tree": tree, "budgets": dict(st["budgets"]), "floor": lo, "live": True,
                **({"capped": capped, "cap": hi} if capped else {})}

    def _overlaps(self, tree: str, top, window_ns: int) -> bool:
        return any(t == tree and top[2] == self.boot and abs(top[1] - s) < max(w, window_ns)
                   for t, s, w in self.flagged_totals)

    def _fix(self, tree: str, st: dict, floor: int) -> dict:
        """2 × el pico de cada cuenta, entre el general y lo que queda por debajo de SUSPECT del techo: lo que pasaría
        de ahí se queda en eso y el aviso da la orden para fijar más."""
        lo = max(1, int(floor))
        hi = max(lo, min(st["ceiling"], math.ceil(SUSPECT * st["ceiling"]) - 1))
        want = {uid: 2 * peak(tops) for uid, tops in st["tops"].items()}
        st["budgets"] = {uid: max(lo, min(hi, n)) for uid, n in want.items()}
        st["phase"] = "fixed"
        self.dirty = self.decisive = True
        capped = {uid: n for uid, n in want.items() if n > hi}
        return {"action": "valuable_budget_fixed", "tree": tree, "budgets": dict(st["budgets"]), "floor": lo,
                "total": peak(st["total"]), **({"capped": capped, "cap": hi} if capped else {})}

    # ── lo que se enseña ──────────────────────────────────────────────────────
    def status(self, trees, explicit: dict, floor: int) -> list[dict]:
        """Para doctor: [{tree, mode: explicit|learning|fixed|new, day, of, budget, actors}]."""
        out = []
        for t in trees:
            st = self.state["trees"].get(t)
            live = (self.state.get("live") or {}).get(t) or {}
            if t in explicit:
                out.append({"tree": t, "mode": "explicit", "budget": int(explicit[t])})
            elif st is None:
                out.append({"tree": t, "mode": "new"})
            elif st.get("legacy") and not st["budgets"]:
                out.append({"tree": t, "mode": "general", "budget": int(floor)})
            elif st["phase"] == "learning":
                out.append({"tree": t, "mode": "learning", "day": min(7, int(st["watched_s"] // 86400) + 1),
                            "of": int(LEARN_S // 86400), "ceiling": st["ceiling"]})
            else:
                vals = sorted(st["budgets"].values())
                out.append({"tree": t, "mode": "fixed", "budget": max(vals) if vals else int(floor),
                            "actors": len(vals), "floor": int(floor)})
            if live.get("phase") == "learning" and out[-1]["mode"] not in ("learning", "new"):
                out[-1]["live_day"] = min(7, int(live["watched_s"] // 86400) + 1)
        return out


def _kept(samples: list, tree: str, acct) -> int:
    """Lo que esa cuenta tuvo durante todas esas muestras."""
    return min((int(counts.get((tree, acct), 0)) for _at, counts in samples), default=0)


def _related(a: str, b: str) -> bool:
    a, b = a.rstrip("/") or "/", b.rstrip("/") or "/"
    return a == b or b.startswith(a + "/") or a.startswith(b + "/") or a == "/" or b == "/"


def status_from_disk(cfg: dict | None = None) -> list[dict]:
    """Lo que dice doctor (otro proceso): el estado del fichero, tal cual, con la configuración."""
    from arx import config
    from arx.modules import kshield
    v = kshield.valuable_settings(cfg if cfg is not None else config.load_config())
    st = config.read_json(config.state_dir() / STATE, {})
    body = {k: x for k, x in (st or {}).items() if k != "tpm"} if isinstance(st, dict) else {}
    return Learner(body).status(v["trees"], v.get("budgets") or {}, v["budget"])


def btrfs_blind(trees) -> list[str]:
    """Los árboles en btrfs, si el núcleo no describe btrfs (sin su BTF): el freno no distingue su subvolumen."""
    from arx.modules import kshield
    on = [t for t in trees if kshield.subvol_dev(t)]
    return on if on and not kshield._vt_subvol_ready(kshield.btrfs_offsets()) else []


def save(learner: Learner) -> dict:
    """Escribe el estado sellado; devuelve lo que va al registro (el estado y su raíz)."""
    from arx import config, tpmseal
    body = copy.deepcopy(learner.state)
    try:
        sealed = tpmseal.state_seal(SEAL, body, nv=None)
    except Exception as _err:  # noqa: BLE001 - sin el sello, el fichero va sin él (el registro sigue mandando)
        from arx.modules import vitals
        vitals.swallowed("vbudget.save", _err)
        sealed = dict(body)
    config.write_json(config.state_dir() / STATE, sealed)
    if isinstance(sealed.get("tpm"), dict):
        tpmseal.state_key_commit(SEAL)
    learner.dirty = learner.decisive = False
    return {"state": body, "root": root(body)}


def load(last_logged: dict | None) -> tuple[Learner, str]:
    """El estado al arrancar: lo más prudente del fichero y del último sellado en el registro. (aprendiz, veredicto del
    fichero: ok, plain, forged, missing…)."""
    from arx import config, tpmseal
    raw = config.read_json(config.state_dir() / STATE, None)
    verdict, body = ("missing", {}) if not isinstance(raw, dict) or not raw else tpmseal.state_open(SEAL, raw)
    if verdict in ("forged", "rolled_back", "key_lost"):
        body = {}
    logged = (last_logged or {}).get("state") if isinstance(last_logged, dict) else None
    if isinstance(logged, dict) and (last_logged or {}).get("root") != root(_clean(logged)):
        logged = None
    learner = Learner(merge(body, logged) if logged else body)
    learner.dirty = learner.dirty or tpmseal.key_pending(SEAL)      # su llave aún sin su nombre: la vuelta siguiente se lo da
    return learner, verdict


def last_logged() -> dict | None:
    """El último `valuable_budget_sealed` del registro encadenado (con su MAC), o None."""
    try:
        from arx.modules import logchain, response
        obj = logchain.last_record(response._incidents_path(), KIND, 64 * 1024 * 1024)
    except Exception as _err:  # noqa: BLE001 - sin registro legible, solo el fichero
        from arx.modules import vitals
        vitals.swallowed("vbudget.last_logged", _err)
        return None
    return obj if isinstance(obj, dict) else None


def monotonic() -> float:
    return time.monotonic()


def path_of_state():
    from arx import config
    return os.fspath(config.state_dir() / STATE)
