"""Arx · gatebreak — cuando algo general rompe varios servicios a la vez (0.1.2).

Una actualización o un ajuste de todo el sistema puede hacer que servicios que nunca lo hacían empiecen a ejecutar algo
desde un sitio escribible, y el gate se lo negaría a todos. Eso se reconoce así:

  · en WINDOW_S se le ha negado a UNITS servicios distintos del sistema, y FROM_PACKAGE de ellos son, tal cual, los de su
    paquete (la unidad intacta, sin añadidos de nadie más). Lo dice el guardián, que es quien puede preguntarlo;
  · solo cuenta lo que ejecuta root o una cuenta del sistema, de un fichero de root o de esa misma cuenta. Con root, cada
    servicio es uno (las instancias de una plantilla, uno; lo de `systemd-run`, uno); una cuenta del sistema es una, lleve
    los servicios que lleve. Las cuentas de personas, los contenedores y lo que no se sabe de quién es no cuentan.

Entonces esos servicios, y los que cumplan lo mismo después, corren mirados y no parados durante EASE_S desde que empezó; el
resto del servidor sigue igual. Uno que alguien creó o cambió en la última hora, y no su paquete, sigue negado. Al acabar
el gate vuelve a impedir solo, y lo dice. Un hash maligno no corre nunca.

Si lo acaba una persona (`arx gate prevent`), esos servicios no se vuelven a mirar solos ni cuentan para otra vez mientras se
les siga negando, y hasta SHUT_S después de la última: lo que decidió una persona no lo cambia el gate. Lo que necesiten se
permite con `arx gate allow`.

Un gate que se reinicia a mitad empieza impidiendo. Lo que guardó el de antes en su estado sellado, y es de este arranque del
sistema, solo dice por quién volver a preguntar: cada unidad sigue mirada cuando el guardián contesta por ella.

El gate (`Breaks`) lleva la cuenta y no lanza procesos; el guardián (`answer`) contesta de quién es cada unidad.
"""
from __future__ import annotations

import os
import threading
import time

from arx import obstime
from arx.i18n import tr
from arx.modules import actorkey, unitpath, vitals

WINDOW_S = 600
UNITS = 4
FROM_PACKAGE = 3
EASE_S = 3600
ASK_AGAIN_S = 30          # sin respuesta, se vuelve a preguntar
ASK_MAX = 32              # unidades por pregunta
GROUPS_MAX = 64           # de cuántos se lleva la cuenta a la vez
EACH_MAX = 16             # unidades que se recuerdan de cada uno
RAN_MAX = 40              # lo que corrió estando mirado, para decirlo al acabar
TOUCHED_S = 3600          # una unidad creada o cambiada hace menos
TX_BEFORE_S = 3600        # la transacción de paquetes que pudo provocarlo
ACCOUNT_UID_MIN = 1000
SHUT_S = 7 * 86400.0      # cuánto sin que se le niegue nada para volver a contar con lo que una persona mandó impedir
SHUT_MAX = 256
DAY_S = 86400.0


def group_of(unit: str | None, uid, owner) -> str | None:
    """Con quién cuenta lo negado a esa unidad; None si no cuenta. `uid`: el real de quien ejecuta; `owner`: el dueño del
    fichero."""
    if not unit or type(uid) is not int or type(owner) is not int or not unitpath.on_host(unit):
        return None
    name = unitpath.label(unit)
    if not 0 <= uid < ACCOUNT_UID_MIN or owner not in (0, uid) or not unitpath.service(f"system.slice/{name}"):
        return None
    return f"uid:{uid}" if uid else f"unit:{actorkey.unit_name(name)}"


class Breaks:
    """La cuenta del gate. `note` y `lets` los llama el hilo que contesta a cada exec (nada espera ahí); `told`, el que
    atiende el socket; `settle`, el bucle, entre exec y exec."""

    def __init__(self, st: dict | None = None, asked=None):
        self.seen: dict[str, dict] = {}          # con quién cuenta → {at, n, units: {unidad: cuándo}}
        self._eased: dict[str, dict] = {}        # unidad → lo que dijo de ella el guardián
        self._from: float | None = None          # (monotónico) cuándo empezó…
        self.at = 0.0                            # …y a qué hora
        self.ran: dict[tuple[str, str], int] = {}
        self._lock = threading.Lock()
        self._inbox: dict | None = None
        self._want, self._asked = False, -ASK_AGAIN_S
        self._back: list[str] = []               # las que miraba el gate de antes, hasta que el guardián conteste por ellas
        self._closed = False                     # lo acabó una persona
        d = st if isinstance(st, dict) else {}
        self._shut = self._still_shut(d.get("shut"))     # unidad → (monotónico) la última vez que se le negó algo
        units = d.get("units")
        at = d.get("at") if isinstance(d.get("at"), (int, float)) else 0.0
        if isinstance(units, list) and units:
            known = [float(x) for x in (d.get("done"), obstime.elapsed(d.get("mark")))
                     if isinstance(x, (int, float)) and not isinstance(x, bool) and x >= 0]
            self._from, self.at = time.monotonic() - max(known, default=EASE_S), at
            self._back = [str(u) for u in units[:ASK_MAX * 4]]
            self.ran = {(str(r[0]), str(r[1])): int(r[2]) for r in (d.get("ran") or [])[:RAN_MAX]
                        if isinstance(r, list) and len(r) == 3 and type(r[2]) is int}
            if isinstance(asked, (int, float)):
                self.close(asked)

    @staticmethod
    def _still_shut(rows) -> dict[str, float]:
        """Lo que una persona mandó impedir, de donde lo dejó el gate de antes: [unidad, segundos desde la última vez, marca]. Lo
        que ha pasado es lo que más diga; si no lo dice nada, no ha pasado nada."""
        now, out = time.monotonic(), {}
        for row in (rows if isinstance(rows, list) else [])[:SHUT_MAX]:
            if isinstance(row, list) and len(row) == 3:
                known = [float(x) for x in (row[1], obstime.elapsed(row[2]))
                         if isinstance(x, (int, float)) and not isinstance(x, bool) and x >= 0]
                out[str(row[0])] = now - max(known, default=0.0)
        return out

    # ── lo que lee quien decide: fanotify (`lets`) y el mapa del núcleo (`units`) ──
    def units(self) -> frozenset[str]:
        """Los servicios que ahora corren mirados y no parados. La única lista: la leen fanotify y el núcleo."""
        return frozenset(self._eased) if self._from is not None and time.monotonic() - self._from < EASE_S else frozenset()

    def lets(self, unit: str | None, uid, owner) -> bool:
        return bool(unit) and unitpath.label(unit) in self.units() and group_of(unit, uid, owner) is not None

    # ── lo que se niega ──
    def note(self, now: float, unit: str | None, uid, owner, n: int = 1) -> bool:
        """Se le ha negado algo. ¿Cuenta?"""
        group = group_of(unit, uid, owner)
        if group is None:
            return False
        name = unitpath.label(unit)
        if (last := self._shut.get(name)) is not None:
            if now - last < SHUT_S:
                self._shut[name] = now           # sigue haciendo falta, y sigue siendo lo que decidió una persona
                return False
            self._shut = {u: at for u, at in self._shut.items() if u != name}
        row = self.seen.pop(group, None) or {"n": 0, "units": {}}
        row["at"], row["n"] = now, row["n"] + n
        row["units"].pop(name, None)
        row["units"][name] = now
        while len(row["units"]) > EACH_MAX:
            row["units"].pop(next(iter(row["units"])))
        self.seen[group] = row                   # el último, al final
        while len(self.seen) > GROUPS_MAX:
            self.seen.pop(next(iter(self.seen)))
        self._want = True
        return True

    def note_ran(self, unit: str, sh: str) -> None:
        key = (unitpath.label(unit), sh)
        if key in self.ran or len(self.ran) < RAN_MAX:
            self.ran[key] = self.ran.get(key, 0) + 1

    def _window(self, now: float) -> dict[str, list[str]]:
        for g in [g for g, r in self.seen.items() if now - r["at"] > WINDOW_S]:
            del self.seen[g]
        return {g: [u for u, at in r["units"].items() if now - at <= WINDOW_S] for g, r in self.seen.items()}

    def told(self, units, packages=()) -> None:
        """Lo que dice el guardián de las unidades por las que se le preguntó; None, de la que no sabe."""
        if not isinstance(units, dict):
            return
        rows = [(str(u)[:256], v) for u, v in list(units.items())[:ASK_MAX]]
        said = {u: {"clean": v.get("clean") is True, "touched": v.get("touched") is not False} for u, v in rows if isinstance(v, dict)}
        names = [str(p)[:100] for p in (packages if isinstance(packages, list) else [])[:50]]
        with self._lock:
            self._inbox = {"units": said, "about": {u for u, _ in rows}, "packages": names}

    # ── el bucle ──
    def settle(self, now: float | None = None) -> list[dict]:
        """Lo que hay que dejar en el registro: una pregunta para el guardián, lo que empieza, quién se suma y lo que acaba."""
        now = time.monotonic() if now is None else now
        with self._lock:
            said, self._inbox = self._inbox, None
        out = []
        if self._from is not None and now - self._from >= EASE_S:
            out.append({"action": "break_over", "units": self._all(), "ran": self._ran(), **({"asked": True} if self._closed else {})})
            if self._closed:
                self._shut = dict([*self._shut.items(), *((u, now) for u in self._all())][-SHUT_MAX:])
            self._from, self._eased, self._back, self.ran, self._closed = None, {}, [], {}, False
            self.seen.clear()
            self._want = False
            return out
        if said is not None:
            out += self._return(now, said) + self._judge(now, said)
        if (self._want or self._back) and now - self._asked >= ASK_AGAIN_S:
            groups = self._window(now) if self._want else {}
            ask = [u for us in reversed(list(groups.values())) for u in us if u not in self._eased and u not in self._back]
            if not ask or (self._from is None and len(groups) < UNITS):
                ask, self._want = [], False      # la próxima negativa lo vuelve a mirar
            if ask := [*self._back, *ask][:ASK_MAX]:
                self._asked = now
                out.append({"action": "break_ask", "units": ask})
        return out

    def _return(self, now: float, said: dict) -> list[dict]:
        """Lo que contesta el guardián de las que miraba el gate de antes: siguen miradas las que hoy también lo estarían."""
        verdicts, mine = said["units"], [u for u in self._back if u in said["about"]]
        if not mine:
            return []
        self._back = [u for u in self._back if u not in mine]
        if self._back:
            self._asked = now - ASK_AGAIN_S      # las que no cabían en la pregunta, ya
        let = {u: verdicts[u] for u in mine if u in verdicts and (verdicts[u]["clean"] or not verdicts[u]["touched"])}
        self._eased = {**self._eased, **let}
        return [{"action": "break_back", "units": sorted(let), "held": sorted(set(mine) - set(let)),
                 "touched": sorted(u for u in mine if verdicts.get(u, {}).get("touched")), "until": round(self.until(now))}]

    def _judge(self, now: float, said: dict) -> list[dict]:
        verdicts, self._want = said["units"], False
        groups = {g: us for g, us in self._window(now).items() if us and all(u in verdicts for u in us)}
        clean = [g for g, us in groups.items() if all(verdicts[u]["clean"] for u in us)]
        mine = {u: verdicts[u] for us in groups.values() for u in us if u not in self._eased}
        if self._from is None:
            if len(groups) < UNITS or len(clean) < FROM_PACKAGE:
                return []
            self._from, self.at, self.ran = now, time.time(), {}
            let = {u: v for u, v in mine.items() if v["clean"] or not v["touched"]}
            what = "break_open"
        else:                                    # ya empezó: se suma el que es tal cual el de su paquete
            let = {u: v for u, v in mine.items() if v["clean"]}
            what = "break_join"
            if not let:
                return []
        self._eased = {**self._eased, **let}
        touched = sorted(u for u, v in mine.items() if v["touched"])
        return [{"action": what, "units": sorted(let), "held": sorted(set(mine) - set(let)), "touched": touched,
                 "clean": len(clean), "count": sum(self.seen[g]["n"] for g in groups), "packages": said["packages"],
                 "until": round(self.until(now))}]

    def close(self, asked: float) -> None:
        """A esa hora una persona pidió impedir: si fue después de empezar, se acaba ya, y esos servicios no se vuelven a mirar
        solos."""
        if self._from is not None and asked > self.at:
            self._from, self._closed = time.monotonic() - EASE_S, True

    def until(self, now: float | None = None) -> float:
        return time.time() + max(0.0, EASE_S - (self._age(now) or 0.0))

    def _ran(self) -> list[list]:
        return [[u, sh, n] for (u, sh), n in sorted(self.ran.items(), key=lambda kv: -kv[1])]

    def _all(self) -> list[str]:
        return sorted({*self._eased, *self._back})

    def stamp(self) -> tuple:
        """Cuándo hay algo que guardar (lo que va de la hora lo mide el reloj del estado del gate; de lo que una persona mandó
        impedir, la última vez que se negó, como mucho una vez al día)."""
        return self._from is not None, tuple(self._all()), tuple(sorted(self.units())), len(self.ran), \
            tuple(sorted((u, at // DAY_S) for u, at in self._shut.items()))

    def _age(self, now: float | None = None) -> float | None:
        return None if self._from is None else (time.monotonic() if now is None else now) - self._from

    def dump(self) -> dict:
        """Para el estado sellado del gate: uno que se reinicia a mitad sabe por quién volver a preguntar, y lo que una persona
        mandó impedir."""
        age, now = self._age(), time.monotonic()
        shut = {"shut": [[u, round(now - at), obstime.mark(at - now)] for u, at in self._shut.items()]} if self._shut else {}
        if age is None:
            return shut
        return {"units": self._all(), "at": self.at, "done": round(age), "mark": obstime.mark(-age), "ran": self._ran(), **shut}

    def shown(self) -> dict:
        """Para `arx gate status`: a quién mira ahora y hasta cuándo. De aquí no se vuelve a leer para decidir."""
        units = sorted(self.units())
        return {"units": units, "until": round(self.until())} if units else {}


# ── el guardián: de quién es cada unidad ─────────────────────────────────────
def judge(units: list[str], now: float | None = None) -> dict[str, dict]:
    """{unidad: {clean, touched}}. `clean`: su fichero es el de un paquete firmado, intacto, y no hay añadidos que no sean del
    paquete o de Arx. `touched`: alguien creó o cambió alguno de sus ficheros hace menos de TOUCHED_S, y no fue la transacción
    de su paquete dejándolo como viene en él. De la que no se sabe, nada."""
    from arx.modules import pkgtx
    now, checker, out = time.time() if now is None else now, pkgtx.Checker(), {}
    for unit in list(units)[:ASK_MAX]:
        try:
            if (said := _judge_one(str(unit), checker, now)) is not None:
                out[str(unit)] = said
        except Exception as err:  # noqa: BLE001 - de la que no se sabe no se dice nada, y sigue negada
            vitals.swallowed("gatebreak.judge", err)
    return out


def _judge_one(unit: str, checker, now: float) -> dict | None:
    from arx.modules import provenance
    if not unitpath.service(f"system.slice/{unit}"):
        return None
    frag, drops = provenance._unit_files(unit)
    if not frag:
        return None
    drops = [d for d in drops if not _ours(d)]
    files = {p: _from_package(p, checker) for p in (frag, *drops)}
    return {"clean": all(files.values()), "touched": any(_touched(p, pkg, now) for p, pkg in files.items())}


def _from_package(path: str, checker) -> str | None:
    """El paquete firmado del que es ese fichero, si está como viene en él."""
    from arx.modules import provenance
    pkg = checker.owner(path)
    return pkg if pkg and provenance.intact(path, pkg) is True else None


def _ours(path: str) -> bool:
    """¿Es un añadido de Arx? Por su contenido. Lo de `systemctl set-property` no cambia qué se ejecuta."""
    from arx.modules import provenance
    if "/system.control/" in path:
        return True
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            return provenance._is_arx_dropin(path, f.read(65536))
    except OSError:
        return False


def _touched(path: str, pkg: str | None, now: float) -> bool:
    from arx.modules import pkgtx
    try:
        at = max(os.lstat(path).st_ctime, os.stat(path).st_ctime)
    except OSError:
        return True
    return now - at < TOUCHED_S and not (pkg and pkgtx.transaction(pkg, at))


def recent_packages(now: float | None = None) -> list[str]:
    """Los paquetes que se instalaron o actualizaron en TX_BEFORE_S, lo último primero."""
    from arx.modules import pkgtx
    now, at = time.time() if now is None else now, {}
    for name, windows in pkgtx.windows().items():
        for w in windows:
            end = w.get("t1") or now
            if now - TX_BEFORE_S <= end <= now + 60:
                at[name] = max(at.get(name, 0.0), float(end))
    return sorted(at, key=lambda n: (-at[n], n))


def answer(events: list[dict]) -> bool:
    """Lo que el gate pregunta en su registro, contestado por su socket. ¿Había algo que contestar?"""
    asks = [e for e in events if e.get("action") == "break_ask" and isinstance(e.get("units"), list)]
    if not asks:
        return False
    from arx.modules import selfprotect
    units, packages = list(dict.fromkeys(str(u) for e in reversed(asks) for u in e["units"]))[:ASK_MAX], []
    try:
        packages = recent_packages()
    except Exception as err:  # noqa: BLE001 - sin el registro de paquetes, se contesta igual
        vitals.swallowed("gatebreak.answer", err)
    try:
        said = judge(units)
        selfprotect.ask_gate({"op": "units_told", "units": {u: said.get(u) for u in units}, "packages": packages[:50]}, timeout=2.0)
    except Exception as err:  # noqa: BLE001 - sin respuesta, esas unidades siguen negadas y el gate vuelve a preguntar
        vitals.swallowed("gatebreak.answer", err)
    return True


# ── los avisos ───────────────────────────────────────────────────────────────
def _some(names: list, most: int = 6) -> str:
    from arx.redact import printable
    names = [printable(str(n)) for n in names]
    return ", ".join(names[:most]) + (tr(" and {n} more", n=len(names) - most) if len(names) > most else "")


def finding(e: dict) -> dict | None:
    """El aviso de algo general que empieza, de quien se suma, de que sigue tras reiniciarse el gate o de que ya acabó."""
    units = [str(u) for u in e.get("units") or []]
    out = {"kind": "gate_avalanche", "target": {"units": units[:50]}}
    if e.get("action") == "break_over":
        ran = [r for r in e.get("ran") or [] if isinstance(r, list) and len(r) == 3]
        what = _some([f"{r[0]} → {r[1]}" for r in ran], 4)
        detail = tr("the gate prevents again for {units}: from now on it denies what they ran meanwhile ({what})",
                    units=_some(units), what=what) if ran else \
            tr("the gate prevents again for {units}: they ran nothing from writable places meanwhile", units=_some(units))
        if e.get("asked") is True:
            detail += tr(" · you asked for it, so it will not go back to only watching them by itself")
        return {**out, "sev": "high" if ran else "low", "fp_key": "gate|break|over|" + ",".join(units)[:300], "detail": detail,
                "why": tr("if they need it, allow it: arx gate allow <path> --unit <unit>")}
    at = time.strftime("%H:%M", time.gmtime(float(e.get("until") or time.time())))
    touched, held = [str(u) for u in e.get("touched") or []], [str(u) for u in e.get("held") or []]
    packages = [str(p) for p in e.get("packages") or []]
    out["target"].update(packages=packages[:20], touched=touched[:20], held=held[:20], count=e.get("count"))
    joined, back = e.get("action") == "break_join", e.get("action") == "break_back"
    if back:
        detail = tr("the gate restarted: until {at} UTC it goes on watching {units} instead of stopping them", units=_some(units),
                    at=at) if units else tr("the gate restarted, and prevents again for what it was watching")
    else:
        detail = tr("{units} needed it too: until {at} UTC the gate watches them instead of stopping them", units=_some(units),
                    at=at) if joined else \
            tr("several services of the system started to run programs from writable places at once: until {at} UTC the "
               "gate watches {units} instead of stopping them", units=_some(units), at=at)
    if packages and not joined and not back:
        detail += tr(" · right after a change of packages: {names}", names=_some(packages, 5))
    if touched:
        detail += tr(" · changed less than an hour ago, and not by their package: {names}", names=_some(touched))
    if held:
        detail += tr(" · still stopped: {names}", names=_some(held))
    return {**out, "sev": "crit" if touched else "high",
            "fp_key": ("gate|break|join|" if joined else "gate|break|back|" if back else "gate|break|") +
            ",".join(units or held)[:300], "detail": detail,
            "why": tr("something general (an update, a setting) broke them. Everything else stays as it was, and at that time the "
                      "gate prevents again by itself. What they need for good: arx gate allow <path> --unit <unit>; to prevent "
                      "already: arx gate prevent")}
