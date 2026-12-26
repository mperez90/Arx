"""What tells an update of a site from a loose change: how much of its package changed since the package began to change.

No list of package managers: an update, whoever runs it, leaves the same trace. Nearly every file of the package is another
one, or the application declares another version while many files of its own folders change, or the repository the site is
deployed from is at another commit and the file is the one of that commit.

A package that starts to change keeps its starting point until it is whole or an hour goes by, however many times it is looked
at meanwhile. Each file is judged by its own package. Only another content, another modification time or another inode count.
"""
from __future__ import annotations

import os
import re
import stat
import time

from arx import fswalk
from arx.modules import fusefence, webroots

GAP_NS = 600 * 10**9          # a commit and the files it brings are never further apart
SPAN_NS = 3600 * 10**9        # a package that stops changing for this long is not being updated any more
LONG_NS = 24 * SPAN_NS
AFTER_NS = 120 * 10**9        # and an application goes on for this long after declaring its version
FILES_MAX = 5000              # files of a package looked at
BASES_MAX = 128               # packages under way remembered per root
DID_MAX = 8000                # files remembered of each
HOSTS_MAX = 512
BULK = 20                     # existing files of the site rewritten together
WHOLE = 0.8
INDEX_MAX = 32 << 20          # .git/index
INO, CTIME, MTIME = 0, 1, 5   # of what webpages keeps of each page
CORE = "*"                    # the files of the application itself, outside its plugins and themes
_VERSION = re.compile(r"/(?:version|drupal|release)\.php$", re.I)
_PACKAGE = re.compile(r"^(.*?/(?:plugins|themes|modules|extensions|components|webapps)/[^/]+)/")
_REF = re.compile(r"ref:\s*(refs/(?!.*\.\.)[\w./+@-]{1,200})\s*$")
_SHA = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?$")
_PIECE = re.compile(r"[0-9A-Za-z]{8,}")
_HEX = re.compile(r"[0-9a-f]{8,}", re.I)
_LONG = re.compile(r"[\w-]{20,}")


def package(rel: str) -> str:
    """La parte de la web que se actualiza de una vez: un plugin, un tema, una aplicación o una carpeta."""
    m = _PACKAGE.match(rel)
    return m.group(1) if m else "/".join(rel.split("/")[:-1][:3])


def built_name(name: str) -> bool:
    """¿Lleva el nombre la huella del contenido, como los que escribe un empaquetador o un agregador?"""
    base = name.rsplit(".", 1)[0]
    return any(sum(c.isdigit() for c in p) >= 2 for p in _PIECE.findall(base)) or \
        any(any(c.isdigit() for c in p) for p in _HEX.findall(base)) or \
        any(any(c.isdigit() for c in p) and any(c.isalpha() for c in p) for p in _LONG.findall(base))


def changed(e: list, st: os.stat_result) -> bool:
    """¿Es otro fichero que el que se conocía? Un cambio de permisos o de dueño no cuenta."""
    return e[INO] != st.st_ino or (e[MTIME] != st.st_mtime_ns if e[MTIME] else e[CTIME] != st.st_ctime_ns)


def loaded(got) -> dict:
    """Los paquetes en curso que había en el estado guardado, solo los que se entienden."""
    out = {}
    for pkg, b in (got.items() if isinstance(got, dict) else ()):
        if isinstance(b, dict) and all(isinstance(b.get(k), int) for k in ("at", "last", "of", "from", "full", "ver")) and \
                isinstance(b.get("did"), dict) and isinstance(b.get("rest"), list) and isinstance(b.get("new"), dict) and \
                all(isinstance(v, int) for v in b["did"].values()) and all(isinstance(r, str) for r in b["rest"]) and \
                all(isinstance(v, list) and list(map(type, v)) == [int, int, str] for v in b["new"].values()):
            out[pkg] = b
    return out


def left(s: dict, rels) -> None:
    """Esas páginas ya no están: si su paquete estaba cambiando, es parte del cambio."""
    for rel in rels if s["base"] else ():
        b = s["base"].get(package(rel))
        if b and not b["full"]:
            b["did"][rel] = 1


def _small(path: str, most: int) -> tuple[os.stat_result, bytes] | None:
    fd = fusefence.safe_open(path, os.O_RDONLY, follow=False)
    if fd is None:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > most:
            return None
        data = b""
        while len(data) < st.st_size and (part := os.pread(fd, st.st_size - len(data), len(data))):
            data += part
        return st, data
    except OSError:
        return None
    finally:
        os.close(fd)


def head(root: str, s: dict) -> list | None:
    """[carpeta del repositorio, commit, cuándo cambió]: en qué commit está el repositorio del que sale la web. Traer novedades
    sin aplicarlas o mirar su estado no cambia el commit."""
    d = root.rstrip("/")
    for _i in range(5):
        if d in ("", "/"):
            break
        got = _small(f"{d}/.git/HEAD", 4096)
        if got is None:
            d = os.path.dirname(d)
            continue
        st, data = got
        said, at = data.decode("utf-8", "replace").strip(), st.st_ctime_ns
        ref = _REF.match(said)
        if ref:
            said, one = "", _small(f"{d}/.git/{ref.group(1)}", 4096)
            if one:
                said, at = one[1].decode("utf-8", "replace").strip(), max(at, one[0].st_ctime_ns)
            elif (pack := _small(f"{d}/.git/packed-refs", 8 << 20)) is not None:
                m = re.search(rb"^([0-9a-f]{40,64}) " + re.escape(ref.group(1).encode()) + rb"$", pack[1], re.M)
                said, at = m.group(1).decode() if m else "", max(at, pack[0].st_ctime_ns)
        if not _SHA.match(said):
            break
        was = s.get("repo")
        if not was or was[0] != d:
            s["repo"] = [d, said, 0]       # la primera vez no se sabe si se movió
        elif was[1] != said:
            s["repo"] = [d, said, at]
        return s["repo"]
    s.pop("repo", None)
    return None


def _index(data: bytes, n: int) -> dict[bytes, bytes]:
    """{ruta: resumen del contenido} del índice de git, versiones 2, 3 y 4."""
    out: dict[bytes, bytes] = {}
    if data[:4] != b"DIRC":
        return out
    version, count, i, was = int.from_bytes(data[4:8], "big"), int.from_bytes(data[8:12], "big"), 12, b""
    for _k in range(count if version in (2, 3, 4) else 0):
        start, i = i, i + 40 + n
        sha = data[i - n:i]
        if len(sha) != n or i + 2 > len(data):
            break
        i += 4 if data[i] & 0x40 else 2
        if version == 4:
            drop = data[i] & 0x7F
            while data[i] & 0x80:
                i += 1
                drop = ((drop + 1) << 7) | (data[i] & 0x7F)
            i += 1
        end = data.find(b"\0", i)
        if end < 0:
            break
        if version == 4:
            was = was[:len(was) - drop] + data[i:end]
            i = end + 1
        else:
            was = data[i:end]
            i = start + ((end - start) // 8 + 1) * 8
        out[was] = sha
    return out


class Disk:
    """Lo que dice el disco de una web en un barrido; cada cosa se mira una vez y solo si hace falta."""

    def __init__(self, root: str, state: dict, looks: list, text):
        self.top, self.s, self.looks, self.text = root.rstrip("/"), state, looks, text
        self.repo = head(root, state)
        self._by: dict | None = None
        self._app: tuple | None = None
        self._tracked: dict | None = None

    def known(self, pkg: str) -> list[str]:
        if self._by is None:
            self._by = {}
            for rel in self.s["pages"]:
                self._by.setdefault(package(rel), []).append(rel)
        return self._by.get(pkg, [])

    def files(self, pkg: str) -> list[tuple[str, os.stat_result]]:
        """Los ficheros normales que tiene ahora ese paquete."""
        out: list = []
        for d, subs, names in fswalk.tree(self.top + pkg, 1000):
            at = d[len(self.top):]
            subs[:] = [x for x in subs if package(f"{at}/{x}/x") == pkg and x != ".git"]
            self.looks[0] -= 1 + len(names) // 2
            for n in names:
                try:
                    st = os.lstat(f"{d}/{n}")
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and package(f"{at}/{n}") == pkg:
                    out.append((f"{at}/{n}", st))
            if len(out) >= FILES_MAX:
                break
        return out

    # ── el punto de partida ──
    def _base(self, key: str, lo: int, hi: int, of: int, since: int) -> dict:
        """El de ese paquete; empieza uno si no lo había o ya venció."""
        bases = self.s["base"]
        b = bases.get(key)
        if b is None or not b["at"] - SPAN_NS <= hi <= min(b["last"] + SPAN_NS, b["at"] + LONG_NS):
            bases.pop(key, None)
            if len(bases) >= BASES_MAX:
                bases.pop(min(bases, key=lambda k: (any(e[1] == 2 for e in bases[k]["new"].values()), bases[k]["last"])))
            b = bases[key] = {"at": lo, "last": hi, "of": of, "from": min(since, lo - 1), "full": 0, "ver": 0, "did": {},
                              "rest": [], "new": {}}
        b["last"] = max(b["last"], hi)
        return b

    def track(self, pkg: str, done: dict) -> dict:
        """Suma esa tanda a lo que ya había cambiado de su paquete. Hay que llamarla con todas las tandas del barrido antes de
        juzgar ninguna, y una sola vez con cada una."""
        up = {"base": None, "full": False, "changed": 0, "others": False, "own": _PACKAGE.match(pkg + "/") is not None}
        did = {r: int(bool(x["old"])) for r, x in done.items() if not x["old"] or changed(x["old"], x["st"])}
        if not did or webroots.UPLOAD_DIRS.search(pkg + "/x"):
            return up
        times = [done[r]["st"].st_ctime_ns for r in did]
        lo, hi = min(times), max(times)
        if not up["own"]:
            core = self._base(CORE, lo, hi, 0, 0)
            core["did"].update((r, 1) for r, old in did.items() if old and len(core["did"]) < DID_MAX)
            core["ver"] = max([core["ver"], *(done[r]["st"].st_ctime_ns for r, old in did.items() if old and _VERSION.search(r))])
        if not pkg:
            return up       # los de la propia raíz son de la aplicación, pero entre ellos no forman un paquete
        b = self.s["base"].get(pkg)
        if b and (b["full"] == 2 and hi > b["last"] and not (set(did) <= set(b["rest"]) and hi <= b["last"] + GAP_NS) or
                  b["full"] == 1 and lo > b["last"] + AFTER_NS):
            self.s["base"].pop(pkg)         # aquel cambio terminó: esto es otra cosa
        known = self.known(pkg)
        b = self._base(pkg, lo, hi, len(known), max((self.s["pages"][r][CTIME] for r in known), default=lo - GAP_NS))
        b["did"].update((r, old) for r, old in did.items() if r not in b["did"] and len(b["did"]) < DID_MAX)
        up["base"] = b
        now, new_inode, last = dict(b["did"]), 0, hi
        self.looks[0] -= len(known) // 2
        for r in known:
            e = self.s["pages"][r]
            try:
                st = os.lstat(self.top + r)
            except OSError:
                now[r] = 1
                continue
            if changed(e, st):
                now.setdefault(r, 1)
                last = max(last, st.st_ctime_ns)
            new_inode += e[INO] != st.st_ino
        up["changed"] = sum(now.values())
        if b["full"]:
            up["full"] = True
        elif up["changed"] < WHOLE * b["of"]:
            return up
        files = self.files(pkg)
        fresh = {r for r, st in files if (r in now if r in self.s["pages"] else st.st_ctime_ns > b["from"])}
        if len(fresh) >= 3 and len(fresh) >= WHOLE * len(files):
            up["full"] = True
        media = [st for r, st in files if not self.text(r)]
        swapped = new_inode * 2 > len(known) > 0
        up["others"] = bool(media) and 2 * sum(1 for st in media if st.st_ctime_ns > b["from"] and (
            swapped or st.st_mtime_ns > b["from"])) > len(media)
        if up["full"] and not b["full"]:
            # lo que ya había cambiado es suyo aunque se lea después; lo que se escriba luego, no
            b.update(full=1, last=max([b["last"], last, *(st.st_ctime_ns for r, st in files if r in fresh)]))
        up["rest"] = [r for r in known if r not in now]
        return up

    def unread(self, pkg: str) -> bool:
        """¿Ha cambiado ya en el disco casi todo ese paquete, y queda parte por leer?"""
        b, known = self.s["base"][pkg], self.known(pkg)
        did, left = {r for r, old in b["did"].items() if old}, 0
        self.looks[0] -= len(known) // 2
        for r in known:
            try:
                if not changed(self.s["pages"][r], os.lstat(self.top + r)):
                    continue
                left += 1
            except OSError:
                pass
            did.add(r)
        return left > 0 and len(did) >= WHOLE * b["of"]

    def settle(self, pkg: str, up: dict, quiet: bool) -> None:
        """Tras el juicio: un paquete entero que ya no se mueve queda cerrado, y lo que llegue después se juzga aparte."""
        b = up["base"]
        if b and b["full"] and quiet and self.s["base"].get(pkg) is b:
            b.update(full=2, did={}, new={}, rest=[r for r in up.get("rest", ()) if r not in b["did"]])

    # ── lo que explica un cambio ──
    def _of_commit(self, rels: list[str], done: dict) -> bool:
        """¿Son esos ficheros los del commit al que se acaba de mover el repositorio?"""
        if not self.repo or not self.repo[2] or any(
                not done[r].get("blob") or abs(done[r]["st"].st_ctime_ns - self.repo[2]) > GAP_NS for r in rels):
            return False
        top, sha, _at = self.repo
        if self._tracked is None:
            got = _small(f"{top}/.git/index", INDEX_MAX)
            try:
                self._tracked = _index(got[1], len(sha) // 2) if got else {}
            except IndexError:
                self._tracked = {}
            self.looks[0] -= len(self._tracked) // 20
        at = self.top[len(top):].lstrip("/")
        return all(self._tracked.get(os.fsencode(f"{at}{r}" if at else r[1:])) == done[r]["blob"] for r in rels)

    def core(self) -> tuple[int, set[str]]:
        """(cuándo declaró otra versión la aplicación, sus ficheros que cambiaron). Si el disco ya declara otra, cuenta lo que
        cambió en él aunque quede por leer: una actualización grande no cabe en un barrido."""
        if self._app is None:
            b = self.s["base"].get(CORE) or {"ver": 0, "did": {}}
            ver, did = b["ver"], set(b["did"])
            self.known("")
            own = [r for k, rels in self._by.items() if not _PACKAGE.match(k + "/") and not webroots.UPLOAD_DIRS.search(k + "/x")
                   for r in rels]
            now: dict[str, os.stat_result] = {}
            for rels in ([r for r in own if _VERSION.search(r)], own):
                if rels is own and not now:
                    break
                self.looks[0] -= len(rels) // 2
                for r in rels:
                    try:
                        st = os.lstat(self.top + r)
                    except OSError:
                        continue
                    if changed(self.s["pages"][r], st):
                        now[r] = st
            self._app = max([ver, *(st.st_ctime_ns for r, st in now.items() if _VERSION.search(r))]), did | set(now)
        return self._app

    def _of_core(self, rels: list[str], done: dict) -> bool:
        """¿Declaró a la vez otra versión la aplicación, y cambió con ella una buena parte, también en esa carpeta?"""
        ver, did = self.core()
        if not ver or len(did) < BULK:
            return False
        tops: dict[str, int] = {}
        for r in did:
            tops[r.split("/", 2)[1]] = tops.get(r.split("/", 2)[1], 0) + 1
        return sum(1 for r in did if webroots.SCRIPT_EXT.search(r)) >= 5 and all(
            tops.get(r.split("/", 2)[1], 0) >= 3 and ver - GAP_NS <= done[r]["st"].st_ctime_ns <= ver + AFTER_NS
            for r in rels)

    def explained(self, up: dict, done: dict, rels: list[str], same: int) -> bool:
        """¿Es ese cambio parte de una actualización? `rels`, ficheros de un mismo paquete que traen lo nuevo; `same`, cuántos
        de los que ya había lo traen (0 si no traen nada en común)."""
        by_web = any(done[r]["who"] == "web" for r in rels)
        if up["full"] and (not by_web or ((up["base"]["of"] or up["own"]) and (up["others"] or alone(up, same)))):
            return True
        return self._of_commit(rels, done) or (not up["own"] and up["base"] is not None and alone(
            {"changed": len(self.core()[1])}, same) and self._of_core(rels, done))


def alone(up: dict, same: int) -> bool:
    """¿Lo traen pocos de los que cambiaron? Lo que mete lo mismo en todas partes no es una versión nueva de nada."""
    return same < 3 or same * 2 < up["changed"]


def under_way(up: dict, same: int) -> bool:
    """¿Está a medio cambiar el paquete, y esto es solo una parte de lo que cambia?"""
    return not up["full"] and up["changed"] >= 3 and alone(up, same)


def _told_halfway(b: dict) -> list[tuple]:
    return [] if b["full"] else [(w, e) for w, e in b["new"].items() if e[1] == 2]


def unfinished(s: dict, now: float, waiting, unread):
    """(qué, su entrada) de lo que se avisó como parte de un paquete a medias que no llegó a completarse. Mientras quede por
    leer no se sabe: `waiting(paquete)`, si tiene ficheros esperando; `unread(paquete)`, si en el disco ya está casi entero."""
    at = int(now * 10**9)
    for pkg, b in list(s["base"].items()):
        long = at - b["at"] > SPAN_NS
        if not (at - b["last"] > GAP_NS or long) or not (told := _told_halfway(b)):
            continue
        if not long and waiting(pkg) or at - b["at"] <= LONG_NS and unread(pkg):
            continue
        yield from told


def prune(s: dict, now: float | None = None) -> bool:
    """Los paquetes que dejaron de cambiar hace rato ya no hacen falta, salvo que quede por decir cómo acabó uno."""
    at = time.time_ns() if now is None else int(now * 10**9)
    old = [k for k, b in s["base"].items() if abs(at - b["last"]) > (LONG_NS if _told_halfway(b) else SPAN_NS)]
    for k in old:
        s["base"].pop(k)
    return bool(old)
