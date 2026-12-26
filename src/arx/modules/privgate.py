"""Arx · privgate — lo que da poderes, comparado antes de que corra (0.1.2, modo «prevent» del gate).

El gate retiene el exec de cada set-uid, set-gid o programa con capacidades cuyo contenido comprobó el guardián
(privcontent.refs) y lo deja aquí: un hilo aparte lo resume y contesta. El bucle de permisos, del que esperan todas las
demás ejecuciones y aperturas del servidor, no lee ninguno.

  · Las ejecuciones del mismo fichero que llegan mientras se resume otro comparten el resumen siguiente, que empieza
    después de todas ellas.
  · Vale para todas las cuentas, también root y quien administra. Lo que no casa se saca de la caché del núcleo y se
    lee otra vez: si ya casa, corre (y se avisa); si no, no lo ejecuta nadie hasta que case.
  · Cada cuenta tiene un cupo de lo que se resume por ella (privcontent.Budget). Con él agotado sus ejecuciones esperan
    a que le quepa; root no tiene. A los DEADLINE_S se contesta siempre: a quien agotó su cupo, que no; si ya se sabe que
    el contenido es otro, que no a nadie; a los demás, que sí, y se cuenta cuántas y de qué cuentas (el servidor no dio
    para comprobarlas a tiempo, y el guardián las compara igual al ejecutarse).
"""
from __future__ import annotations

import collections
import os
import threading
import time

from arx.modules import privcontent, statsig, vitals

DEADLINE_S = 1.0           # lo que espera como mucho un exec por esto
WAITING_MAX = 512          # ejecuciones esperando a la vez (cada una es un descriptor del gate)…
WAITING_EACH = 128         # …y de cada cuenta
MAX_BYTES = 32 << 20       # más grande, lo comprueba solo el guardián (en paralelo): aquí se espera
TELL_S = 600.0             # lo que se dejó correr o se negó por cupo se cuenta junto, como mucho cada tanto
EPISODES_S = 86400.0


class Checker:
    """`respond(efd, allow)`: contesta al núcleo. `tell(row)`: a la cola del escritor del gate."""
    def __init__(self, respond, tell, budget: privcontent.Budget | None = None):
        self.respond, self.tell = respond, tell
        self.budget = budget or privcontent.Budget()
        self.cond = threading.Condition()
        self.jobs: collections.OrderedDict = collections.OrderedDict()   # (dev, ino) → {ref, st, waiting}
        self.current: dict | None = None
        self.thread: threading.Thread | None = None
        self.closed = False
        self.counts = collections.Counter()
        self.bad: dict[tuple[int, int], tuple[str, str]] = {}   # (dev, ino) → (firma, ruta): sigue con otro contenido
        self.unsaid: dict[str, collections.Counter] = {"load": collections.Counter(), "quota": collections.Counter()}
        self.told_at: float | None = None
        self.episodes: collections.deque = collections.deque(maxlen=64)   # cuándo hubo carga: (instante, cuántas)
        self.accounts: collections.Counter = collections.Counter()

    # lo que pide el bucle
    def submit(self, efd: int, pid: int, uid: int | None, account: int | None, ref: tuple, st: os.stat_result) -> None:
        """Se queda con `efd` (su número es lo que el núcleo reconoce en la respuesta: no se suelta antes de darla)."""
        w = {"efd": efd, "pid": pid, "uid": uid, "account": account, "at": time.monotonic()}
        key = (st.st_dev, st.st_ino)
        with self.cond:
            full = self.closed or self._waiting() >= WAITING_MAX or (
                account != 0 and self._waiting(account) >= WAITING_EACH)
            if not full:
                job = self.jobs.get(key)
                if job is None:
                    job = self.jobs[key] = {"ref": ref, "st": st, "waiting": []}
                job["waiting"].append(w)
                self.cond.notify()
        if full or not self._alive():
            self._late(w, st, taken=not full)

    def _waiting(self, account=...) -> int:
        jobs = [*self.jobs.values(), *([self.current] if self.current else [])]
        return sum(1 for j in jobs for w in j["waiting"] if account is ... or w["account"] == account)

    def _alive(self) -> bool:
        t = self.thread
        if t is not None and t.is_alive():
            return True
        t = threading.Thread(target=self._loop, name="arx-gate-content", daemon=True)
        try:
            t.start()
        except RuntimeError as err:   # sin sitio para un hilo
            vitals.swallowed("privgate.Checker._alive", err)
            return False
        self.thread = t
        return True

    # las respuestas
    def _answer(self, w: dict, allow: bool) -> None:
        try:
            self.respond(w["efd"], allow)
        finally:
            try:
                os.close(w["efd"])
            except OSError:
                pass

    def _take(self, job: dict | None, w: dict) -> bool:
        """Suya la respuesta: solo la da quien la saca de la lista."""
        with self.cond:
            for j in ([job] if job is not None else [*self.jobs.values(), *([self.current] if self.current else [])]):
                if w in j["waiting"]:
                    j["waiting"].remove(w)
                    return True
        return False

    def _late(self, w: dict, st: os.stat_result, taken: bool, paid: bool = False) -> None:
        """No se comprobó a tiempo: que no a quien agotó su cupo, ni a nadie si la última vez no casó; que sí a los
        demás."""
        if taken and not self._take(None, w):
            return
        bad = not self.closed and self.bad.get((st.st_dev, st.st_ino), (None,))[0] == statsig.stamp(st) is not None
        over = not paid and not self.closed and self.budget.wait(w["account"], st.st_size, time.monotonic()) > 0
        self._answer(w, not (over or bad))
        if bad:
            with self.cond:
                self.counts["denied"] += 1
                if self.current is not None and self.current["st"] is st:
                    self.current["late"] = self.current.get("late", 0) + 1
            return
        why = "quota" if over else "load"
        with self.cond:
            self.counts[why] += 1
            self.unsaid[why][w["account"]] += 1

    def overdue(self, now: float | None = None) -> int:
        """Lo que ya no puede esperar más. Lo mira el hilo entre trozo y trozo, y el vigía del gate por si está parado en
        una lectura."""
        now = time.monotonic() if now is None else now
        with self.cond:
            late = [(j, w) for j in (*self.jobs.values(), *([self.current] if self.current else []))
                    for w in j["waiting"] if now - w["at"] >= DEADLINE_S]
            for key in [k for k, j in self.jobs.items() if all(now - w["at"] >= DEADLINE_S for w in j["waiting"])]:
                self.jobs.pop(key)
            mine = []
            for j, w in late:
                j["waiting"].remove(w)
                mine.append((w, j["st"], j is self.current))
        for w, st, paid in mine:
            self._late(w, st, taken=False, paid=paid)
        return len(mine)

    # el hilo
    def _loop(self) -> None:
        while not self.closed:
            try:
                self._turn()
            except Exception as err:  # noqa: BLE001 - uno que falle no deja sin contestar a los demás
                vitals.swallowed("privgate.Checker._loop", err)

    def _turn(self, wait: float | None = None) -> bool:
        """Un fichero: el que lleva más tiempo esperando de los que caben en el cupo de alguien. False: ninguno."""
        with self.cond:
            now = time.monotonic()
            job = self._next(now)
            if job is None:
                due = [w["at"] + DEADLINE_S for j in self.jobs.values() for w in j["waiting"]]
                due += [now + self._wait(j, now) for j in self.jobs.values()]
                if wait is None:
                    wait = max(0.0, min(due) - now) if due else None
                self.cond.wait(wait)
            else:
                self.current = job
        if job is None:
            self.overdue()
            return False
        try:
            self._check(job)
        finally:
            with self.cond:
                rest, job["waiting"] = job["waiting"], []
                self.current = None
            for w in rest:   # la comprobación falló: como lo que no se puede leer
                self._answer(w, True)
        return True

    def _wait(self, job: dict, now: float) -> float:
        return min((self.budget.wait(w["account"], job["st"].st_size, now) for w in job["waiting"]), default=0.0)

    def _next(self, now: float) -> dict | None:
        for key, job in self.jobs.items():
            ready = {w["account"] for w in job["waiting"]
                     if not self.budget.wait(w["account"], job["st"].st_size, now)}
            if ready:
                self.jobs.pop(key)
                if 0 not in ready:
                    self.budget.share(ready, job["st"].st_size, now)
                return job
        return None

    def _check(self, job: dict) -> None:
        path, stamp, sha = job["ref"]
        key = (job["st"].st_dev, job["st"].st_ino)
        with self.cond:
            first = job["waiting"][0] if job["waiting"] else {}
            fd = os.dup(first["efd"]) if first else -1
        if fd < 0:
            return
        try:
            self.counts["checked"] += 1
            # otra versión del fichero: la comprueba el guardián
            how, found = privcontent.compare(fd, job["st"], sha, MAX_BYTES, tick=self.overdue,
                                             differs=lambda: self.bad.__setitem__(key, (stamp, path))) \
                if statsig.stamp(os.fstat(fd)) == stamp else ("other", None)
        finally:
            os.close(fd)
        with self.cond:
            rest, job["waiting"] = job["waiting"], []
            if how == "memory":
                self.bad[key] = (stamp, path)
            else:
                self.bad.pop(key, None)
        for w in rest:
            self._answer(w, how != "memory")
        if how in ("clean", "memory"):
            self.counts["denied"] += len(rest) if how == "memory" else 0
            denied = len(rest) + job.get("late", 0) if how == "memory" else 0
            w = rest[0] if rest else first
            self.tell({"at": time.time(), "action": "content_changed", "path": path, "pid": w.get("pid"),
                       "uid": w.get("uid"), "sha256": found, "expected": sha, "clean": how == "clean", "denied": denied})

    # lo que se cuenta
    def flush(self, now: float | None = None) -> bool:
        """Desde el bucle: lo que pasó sin comprobar o se negó por cupo, junto y como mucho cada TELL_S."""
        now = time.monotonic() if now is None else now
        with self.cond:
            if not any(self.unsaid.values()) or (self.told_at is not None and now - self.told_at < TELL_S):
                return False
            said = {k: dict(v) for k, v in self.unsaid.items()}
            for v in self.unsaid.values():
                v.clear()
            self.told_at = now
            if said["load"]:
                self.episodes.append((time.time(), sum(said["load"].values())))
                self.accounts.update(said["load"])
        for why, by in said.items():
            if by:
                self.tell({"at": time.time(), "action": "content_unchecked", "why": why,
                           "accounts": sorted(([a, n] for a, n in by.items()), key=lambda r: -r[1])})
        return True

    def status(self) -> dict:
        with self.cond:
            recent = [n for at, n in self.episodes if time.time() - at < EPISODES_S]
            return {**self.counts, "load_episodes": len(recent), "load_recent": sum(recent),
                    "load_accounts": self.accounts.most_common(5) if recent else [],
                    **({"stuck": sorted(p for _, p in self.bad.values())} if self.bad else {})}

    def close(self) -> None:
        """Al soltar el gate: lo que espera corre, como lo que el núcleo aún no le había dado."""
        with self.cond:
            self.closed = True
            rest = [w for j in (*self.jobs.values(), *([self.current] if self.current else [])) for w in j["waiting"]]
            for j in (*self.jobs.values(), *([self.current] if self.current else [])):
                j["waiting"] = []
            self.jobs.clear()
            self.cond.notify_all()
        for w in rest:
            self._answer(w, True)
