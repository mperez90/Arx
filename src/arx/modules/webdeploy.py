"""What tells an update of a site from a loose change: what changed on the disk, when, and next to what.

No list of package managers: an update, whoever runs it, leaves the same trace. Nearly every file of the package is new and
they arrived one after another, or a good part of the site changed at once, or the repository it is deployed from moved.
Everything is asked of the disk when there is something to explain, so it does not matter how much of the update had been seen.
"""
from __future__ import annotations

import os
import re
import stat

from arx import fswalk
from arx.modules import fusefence, webroots

GAP_NS = 600 * 10**9          # two files of the same update are never further apart
SPAN_NS = 3600 * 10**9        # and none lasts longer
FILES_MAX = 5000              # files of a package looked at
RENEWED_MAX = 256             # updates remembered per root
RENEWED_NS = 2 * 86400 * 10**9
BULK = 20                     # existing files of the site rewritten together
_REPO = ("index", "HEAD", "FETCH_HEAD", "ORIG_HEAD")
_PIECE = re.compile(r"[0-9A-Za-z]{8,}")
_HEX = re.compile(r"[0-9a-f]{8,}", re.I)
_LONG = re.compile(r"[\w-]{20,}")


def chain(times, at: int) -> tuple[int, int]:
    """Desde cuándo hasta cuándo dura, sin huecos, la tanda de cambios que incluye `at` (nanosegundos)."""
    lo = hi = at
    around = sorted(t for t in times if abs(t - at) <= SPAN_NS)
    for t in reversed([t for t in around if t < at]):
        if lo - t > GAP_NS:
            break
        lo = t
    for t in (t for t in around if t > at):
        if t - hi > GAP_NS or t - lo > SPAN_NS:
            break
        hi = t
    return lo, hi


def built_name(name: str) -> bool:
    """¿Lleva el nombre la huella del contenido, como los que escribe un empaquetador o un agregador?"""
    base = name.rsplit(".", 1)[0]
    return any(sum(c.isdigit() for c in p) >= 2 for p in _PIECE.findall(base)) or \
        any(any(c.isdigit() for c in p) for p in _HEX.findall(base)) or \
        any(any(c.isdigit() for c in p) and any(c.isalpha() for c in p) for p in _LONG.findall(base))


class Disk:
    """Lo que dice el disco de una web en un barrido; cada cosa se mira una vez y solo si hace falta."""

    def __init__(self, root: str, state: dict, looks: list, package, text):
        self.root, self.top, self.s, self.looks = root, root.rstrip("/"), state, looks
        self.package, self.text = package, text
        self._files: dict = {}
        self._moved: dict | None = None
        self._repo: list | None = None

    def files(self, pkg: str) -> list[tuple[str, int]]:
        """(ruta, ctime) de los ficheros normales de ese paquete."""
        if pkg in self._files:
            return self._files[pkg]
        out: list = []
        for d, subs, names in fswalk.tree(self.top + pkg, 1000):
            at = d[len(self.top):]
            subs[:] = [x for x in subs if self.package(f"{at}/{x}/x") == pkg and x != ".git"]
            self.looks[0] -= 1 + len(names) // 2
            for n in names:
                try:
                    st = os.lstat(f"{d}/{n}")
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and self.package(f"{at}/{n}") == pkg:
                    out.append((f"{at}/{n}", st.st_ctime_ns))
            if len(out) >= FILES_MAX:
                break
        self._files[pkg] = out
        return out

    def moved(self, done: dict) -> dict[str, int]:
        """{ruta: ctime} de las páginas conocidas que ya no son las que eran, vistas o no por la vuelta."""
        if self._moved is None:
            self._moved = {}
            self.looks[0] -= len(self.s["pages"]) // 4
            for rel, e in self.s["pages"].items():
                try:
                    st = os.lstat(self.top + rel)
                except OSError:
                    continue
                if (st.st_ino, st.st_ctime_ns) != (e[0], e[1]):
                    self._moved[rel] = st.st_ctime_ns
            self._moved.update(self.s.setdefault("moved", {}))
        for rel, x in done.items():
            if x["old"]:
                self._moved[rel] = x["st"].st_ctime_ns
        return self._moved

    def near(self, done: dict, at: int) -> list[str]:
        """Las páginas conocidas que cambiaron en la misma tanda que `at`."""
        got = self.moved(done)
        lo, hi = chain(got.values(), at)
        return [r for r, t in got.items() if lo <= t <= hi]

    def renewed(self, pkg: str, done: dict, at: int) -> dict | None:
        """Si el paquete es otro entero: {"from": lo último que se sabía de él, "others": si también lo son sus ficheros que
        no son texto}. Lo que llega después, dentro de la misma tanda, es del mismo cambio."""
        if not pkg:
            return None
        mem = self.s.setdefault("renewed", {})
        for k in [k for k, v in mem.items() if v[1] < at - RENEWED_NS]:
            mem.pop(k)
        was = mem.get(pkg)
        if was and was[0] < at <= was[1] + GAP_NS:
            since = was[0]
        else:
            since = max((e[1] for r, e in self.s["pages"].items() if r.startswith(pkg + "/") and self.package(r) == pkg),
                        default=0)
        files = self.files(pkg)
        fresh = [(r, t) for r, t in files if t > since]
        lo, hi = chain([t for _r, t in fresh], at)
        fresh = [r for r, t in fresh if lo <= t <= hi]
        if len(fresh) < 3 or len(fresh) < 0.8 * len(files):
            return None
        if len(mem) >= RENEWED_MAX:
            mem.pop(min(mem, key=lambda k: mem[k][1]))
        mem[pkg] = [since, hi]
        return {"from": since, "others": any(not self.text(r) for r in fresh)}

    def repo_moved(self, at: int) -> bool:
        """¿Se movió a la vez el repositorio del que sale la web (o el de una carpeta por encima)?"""
        if self._repo is None:
            self._repo, d = [], self.top
            for _i in range(4):
                if d in ("", "/"):
                    break
                got = [fusefence.safe_stat(f"{d}/.git/{n}", follow=False) for n in _REPO]
                self._repo += [st.st_ctime_ns for st in got if st is not None]
                d = os.path.dirname(d)
        return any(abs(t - at) <= GAP_NS for t in self._repo)


def explained(disk: Disk, pkg: str, done: dict, rels: list[str], with_it: int) -> bool:
    """¿Es ese cambio parte de una actualización de la web? `rels`, los ficheros que traen lo nuevo; `with_it`, cuántos de
    toda la web lo traen a la vez. Un cambio que mete lo mismo en todas partes no es una versión nueva de nada."""
    at = max(done[r]["st"].st_ctime_ns for r in rels)
    by_web = any(done[r]["who"] == "web" for r in rels)
    kept = [r for r in rels if done[r]["old"]]
    new = disk.renewed(pkg, done, at)
    if new and not any(r[1] > new["from"] for r in (done[r]["old"] for r in kept)):
        changed = sum(1 for x in done.values() if x["old"] and x["said"] is not None)
        if new["others"] or not by_web or len(kept) < 3 or len(kept) * 2 < changed:
            return True
    if disk.repo_moved(at):
        return True
    near = disk.near(done, at)
    if by_web:
        return len(near) >= BULK and sum(1 for r in near if webroots.SCRIPT_EXT.search(r)) >= 5 and \
            with_it <= max(2, len(near) // 10)
    together = set(near) | {r for r, x in done.items() if x["who"] != "web"}
    return len(together) >= 3 and with_it * 2 < len(together)
