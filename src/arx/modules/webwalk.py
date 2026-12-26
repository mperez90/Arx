"""Arx · webwalk — el recorrido de una raíz web, por partes y siempre hasta el final (0.1.2).

Una vuelta pasa por todos los directorios de la raíz, tenga los que tenga. Lo que no cabe en un barrido sigue en el
siguiente por donde iba: el orden es fijo (por nombre) y se guarda el último directorio que se miró, así que da igual que
entre medias aparezcan o desaparezcan otros, o que Arx se reinicie.

  · De un directorio que no cambió desde la vuelta anterior (`statsig.stamp`, con su ctime) no se lista nada: bastan los
    subdirectorios que ya se le conocen. Las firmas que se guardan tienen tope: el directorio que no cabe se lista en cada
    vuelta, y su padre también (si no, no se sabría que está ahí).
  · Los directorios de primer nivel se turnan: cada uno avanza SLICE y deja paso. Uno enorme no retrasa a los demás.
  · Un directorio se olvida cuando ya no está, no cuando no se puede mirar. La raíz que falta o está vacía, y el directorio
    que está vacío en otro dispositivo (un montaje que no está puesto), conservan AWAY_S lo que se sabía de ellos.
  · El gasto se cuenta en miradas: una por directorio, LIST_COST más si se lista y una por script.
"""
from __future__ import annotations

import os
import stat
import time

from arx.modules import statsig

SLICE = 4000        # lo que gasta seguido un directorio de primer nivel antes de dejar paso al siguiente
LIST_COST = 4       # listar un directorio cuesta como mirar otros tantos
AWAY_S = 7 * 86400  # lo que se conserva de una raíz o de un montaje que no está


def _bare(d: str) -> bool:
    try:
        with os.scandir(d) as it:
            return next(iter(it), None) is None
    except OSError:
        return False    # no se pudo mirar: no se sabe


class Walk:
    """La vuelta de una raíz. `dirs` {directorio: firma} y `lap` {top, late, …} son del estado y se cambian aquí; `room`,
    cuántas firmas más se pueden guardar; `deep`, listar también lo que no cambió."""

    def __init__(self, root: str, dirs: dict, lap: dict, room: int, wanted, deep: bool = False):
        self.root, self.dirs, self.lap, self.room = root, dirs, lap, room
        self.wanted, self.deep = wanted, deep
        self.changed = False          # ¿hay firmas que guardar?
        self.gone: list[str] = []     # directorios que ya no están
        self._kids: dict[str, set] | None = None
        self._stacks: dict[str, list] = {}

    # ── lo que se sabe de cada uno ───────────────────────────────────────────
    def _known_kids(self, d: str) -> set:
        if self._kids is None:
            self._kids = {}
            for x in self.dirs:
                if x != self.root:
                    self._kids.setdefault(x.rpartition("/")[0], set()).add(x)
        return self._kids.get(d) or set()

    def _keep(self, d: str, sig) -> bool:
        """Guarda la firma de un directorio. Si no cabe, su padre se lista en cada vuelta."""
        if d not in self.dirs:
            self._known_kids(d)
            up = d.rpartition("/")[0]
            if self.room <= 0:
                if d != self.root and self.dirs.get(up) is not None:
                    self.dirs[up], self.changed = None, True
                return False
            self.room -= 1
            if d != self.root:
                self._kids.setdefault(up, set()).add(d)
        elif self.dirs[d] == sig:
            return True
        self.dirs[d], self.changed = sig, True
        return True

    def _drop(self, d: str) -> None:
        todo = [d]
        while todo:
            x = todo.pop()
            todo += self._known_kids(x)
            self._kids.pop(x, None)
            self.lap.get("gone", {}).pop(x, None)
            self.gone.append(x)
            if x in self.dirs:
                del self.dirs[x]
                self.room += 1
                self.changed = True
        if (near := self._kids.get(d.rpartition("/")[0])):
            near.discard(d)

    def _away(self, d: str, st) -> bool:
        """¿Lo que había en `d` falta solo de momento? `st`, lo que es ahora (None: no está). La raíz, si no está o se quedó
        vacía; otro directorio, si está vacío y en otro dispositivo que cuando se firmó."""
        gone = self.lap.setdefault("gone", {})
        there = st is not None and stat.S_ISDIR(st.st_mode)
        if d == self.root:
            held = d in self.dirs and (not there or _bare(d))
        else:
            sig = self.dirs.get(d)
            held = there and bool(sig) and sig.partition(":")[0] != str(st.st_dev) and _bare(d)
        if not held:
            gone.pop(d, None)
            return False
        now = time.time()
        if now < gone.setdefault(d, now):
            gone[d] = now       # el reloj se atrasó
        if now - gone[d] >= AWAY_S:
            return False
        self.room = max(self.room, 1)       # y que nadie suelte sus ficheros por no haber sitio
        return True

    def _emptied(self, d: str) -> bool:
        """¿Falta `d` porque lo que hay por encima falta o está vacío? Entonces lo decide la mirada a ese directorio."""
        while d != self.root and d.startswith(self.root):
            d = d.rpartition("/")[0]
            try:
                return stat.S_ISDIR(os.lstat(d).st_mode) and _bare(d)
            except (FileNotFoundError, NotADirectoryError):
                continue
            except OSError:
                return True
        return True

    def _list(self, d: str) -> tuple[list[str], list] | None:
        """(subdirectorios por nombre, entradas que interesan) de un directorio, o None si no se puede leer."""
        subs, entries = [], []
        try:
            with os.scandir(d) as it:
                for e in it:
                    if e.is_dir(follow_symlinks=False):
                        subs.append(e.path)
                    elif self.wanted(e.name):
                        entries.append(e)
        except OSError:
            return None
        return sorted(subs), entries

    # ── la vuelta ────────────────────────────────────────────────────────────
    def _visit(self, d: str, budget: list):
        """Mira un directorio: (subdirectorios, entradas de dentro si hay que mirarlas, o None)."""
        budget[0] -= 1
        try:
            st = os.lstat(d)
        except (FileNotFoundError, NotADirectoryError):
            st = None
        except OSError:
            self.room = max(self.room, 1)
            return sorted(self._known_kids(d)), None    # sigue ahí, pero no se puede mirar
        if st is None and d != self.root and self._emptied(d):
            return [], None
        cur = statsig.stamp(st) if st is not None else None
        same = cur is not None and self.dirs.get(d) == cur
        if same:
            self.lap.get("gone", {}).pop(d, None)   # volvió tal como estaba: si vuelve a faltar, se cuenta desde entonces
        if not same and self._away(d, st):
            return [], None
        if st is None or not stat.S_ISDIR(st.st_mode):
            self._drop(d)
            return [], None
        if same and not self.deep:
            return sorted(self._known_kids(d)), None
        budget[0] -= LIST_COST
        got = self._list(d)
        if got is None:
            return sorted(self._known_kids(d)), None
        subs, entries = got
        budget[0] -= len(entries)
        self._keep(d, cur)   # None mientras sea reciente: la vuelta siguiente lo vuelve a listar
        for x in self._known_kids(d) - set(subs):
            self._drop(x)
        return subs, entries

    def _resume(self, top: str, last: str) -> list[str]:
        """Lo que queda de `top` después de `last`: los hijos de este y, de cada uno por encima, los que van detrás."""
        out: list[str] = []
        d, chain = last, []
        while d != top and d.startswith(top + "/"):
            chain.append(d)
            d = d.rpartition("/")[0]
        for x in reversed(chain):
            subs = (self._list(x.rpartition("/")[0]) or ([], None))[0]
            out += [s for s in reversed(subs) if s > x]
        return out + list(reversed((self._list(last) or ([], None))[0]))

    def _some(self, top: str, budget: list):
        """Avanza en un directorio de primer nivel hasta SLICE; lo que quede, a `late` con su último directorio."""
        late = self.lap["late"]
        stack = self._stacks.pop(top, None)
        if stack is None:
            stack = self._resume(top, late[top]) if late.get(top) else [top]
        last, stop = late.pop(top, ""), max(0, budget[0] - SLICE)
        while stack and budget[0] > stop:
            last = stack.pop()
            fresh = last not in self.dirs
            subs, entries = self._visit(last, budget)
            stack += reversed(subs)
            if entries is not None:
                yield last, entries, fresh
        if stack:
            late[top], self._stacks[top] = last, stack

    def run(self, budget: list):
        """Avanza la vuelta con ese presupuesto; da (directorio, entradas, ¿es la primera vez que se guarda?) de lo que hay
        que mirar. Al terminarla, `lap["top"]` vuelve a None."""
        lap = self.lap
        lap.setdefault("late", {})
        if lap.get("top") is not None:
            try:
                st = os.lstat(self.root)
            except (FileNotFoundError, NotADirectoryError):
                st = None
            except OSError:
                return self._put_off()
            if self._away(self.root, st):
                return self._put_off()
        if lap.get("top") is None:
            fresh = self.root not in self.dirs
            tops, entries = self._visit(self.root, budget)
            lap["top"] = ""
            if entries is not None:
                yield self.root, entries, fresh
        else:
            tops = (self._list(self.root) or ([], None))[0]
            budget[0] -= LIST_COST
        for t in tops:
            if t <= lap["top"]:
                continue
            if budget[0] <= 0:
                break
            lap["top"] = t
            yield from self._some(t, budget)
        else:
            while lap["late"] and budget[0] > 0:
                yield from self._some(next(iter(lap["late"])), budget)
            if not lap["late"]:
                lap["top"] = None
                self._orphans()
        if lap["top"] is not None:
            self._unfinished(tops)

    def _put_off(self) -> None:
        """La raíz falta a media vuelta: esta se deja, y lo que no se llegó a ver se listará en la siguiente."""
        self.room = max(self.room, 1)
        self._unfinished([])
        self.lap["late"].clear()
        self._stacks.clear()
        self.lap["top"] = None

    def _unfinished(self, tops: list[str]) -> None:
        """Lo que queda por ver cuelga de directorios ya firmados: sin su firma, si se perdiera por dónde se iba se volverían
        a listar."""
        waiting = [x for s in self._stacks.values() for x in s] + [t for t in tops if t > self.lap["top"]]
        for up in {x.rpartition("/")[0] for x in waiting if x not in self.dirs}:
            if self.dirs.get(up) is not None:
                self.dirs[up], self.changed = None, True

    def _orphans(self) -> None:
        for d in [d for d in self.dirs if d != self.root and d.rpartition("/")[0] not in self.dirs]:
            if d in self.dirs and not os.path.isdir(d):
                self._drop(d)
