"""0.1.3 (M2): qué se hace con una cuenta que no se puede comprobar ahora (su directorio —LDAP, sssd— no contesta, o el
guardián calla). Lo usa el gate, con kguard.Accounts:

  · `Asker`: con cuentas que no son solo de ficheros, a NSS se le pregunta desde un hilo aparte y se le espera un momento
    (ASK_WAIT_S). Un directorio que tarda no para al gate, que es quien contesta a cada apertura de una sesión que entra;
  · `Past`: lo último que se supo de cada cuenta, guardado entre arranques, y lo que se sabe sin preguntar a nadie: los
    ficheros locales y los grupos que de verdad llevan los procesos de su sesión. Lo que decide, en este orden:
      1. los grupos de su sesión (los puso el login, y no cambian porque el directorio se caiga): si uno administra, ella
         administra. También cuando el directorio contesta a medias (la cuenta sí, sus grupos no) y saldría que no;
      2. lo último que se supo: administraba (hace menos de YES_S), administra; no administraba (hace menos de NO_S), no
         administra. Una cuenta local que administraba y de la que ahora no se sabe se queda como desconocida, sin negar;
      3. pasado WAIT_S sin saberse: «sin comprobar» (`unproven`). A ella el núcleo le niega solo lo que no hace ninguna
         cuenta que no administra (kguard.UNPROVEN_HOOKS). Una que administró hace mucho nunca llega aquí: desconocida.
    Sin que se conozca a nadie que administre, nadie está «sin comprobar»;
  · `Names`: el nombre de cada cuenta, para lo que apunta el gate, con las mismas reglas: quien apunta no espera al
    directorio."""
from __future__ import annotations

import os
import re
import threading
import time

from arx import config
from arx.modules import vitals
from arx.textio import textlines

STATE = "kcover-accounts.json"
WAIT_S = 60.0               # lo que se espera a saber de una cuenta nueva antes de darla por «sin comprobar»
AGAIN_S = 30.0              # y cada cuánto se vuelve a mirar una que no se sabe
YES_S = 30 * 86400
NO_S = 3600
SAVE_S = 1800.0             # lo guardado se renueva cada tanto aunque diga lo mismo
ASK_WAIT_S = 0.15           # lo que espera una vuelta a que conteste NSS (entre todas las cuentas)
MAX = 4096
PIDS_MAX = 256


def _read(path: str, limit: int = 1 << 20) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            return f.read(limit)
    except OSError:
        return ""


class Local:
    """/etc/passwd y /etc/group leídos sin NSS: quién es local y quién está en un grupo que administra."""

    def __init__(self, passwd: str = "/etc/passwd", group: str = "/etc/group"):
        self.passwd, self.group = passwd, group
        self.names: dict[int, tuple[str, int]] = {}
        self.gids: set[int] = set()          # los gid locales de los grupos que administran
        self.members: set[str] = set()

    def read(self) -> None:
        from arx.modules import admins
        names, gids, members = {}, set(), set()
        for line in textlines(_read(self.passwd)):
            f = line.split(":")
            if len(f) >= 4 and f[2].isdigit() and f[3].isdigit():
                names.setdefault(int(f[2]), (f[0], int(f[3])))
        wanted = {*admins.ADMIN_GROUPS, *admins.pam_wheel_groups()}
        for line in textlines(_read(self.group)):
            f = line.split(":")
            if len(f) >= 4 and f[0] in wanted and f[2].isdigit():
                gids.add(int(f[2]))
                members |= {n for n in f[3].split(",") if n}
        self.names, self.gids, self.members = names, gids, members

    def administers(self, uid: int) -> bool:
        acc = self.names.get(uid)
        return acc is not None and (acc[1] in self.gids or acc[0] in self.members)

    def groups_of(self) -> list[tuple[str, set[str]]]:
        """Cada grupo local y las cuentas que nombra."""
        rows = (line.split(":") for line in textlines(_read(self.group)))
        return [(f[0], {n for n in f[3].split(",") if n}) for f in rows if len(f) >= 4]


class Asker:
    """El hilo que pregunta a NSS por una cuenta. `value` da lo que contestó, o None si aún no lo ha hecho."""

    def __init__(self, judge, gids=None):
        self.judge = judge                   # judge(uid, sig) -> True | False | None
        self.gids = gids                     # y de paso, los gid de los grupos que administran según el directorio
        self.cv = threading.Condition()
        self.queue: list[tuple[int, object]] = []
        self.answers: dict[int, tuple[object, bool | None]] = {}
        self.fresh: set[int] = set()         # contestadas y sin recoger
        self.found: set[int] = set()
        self.busy: int | None = None
        self.thread: threading.Thread | None = None

    def ready(self, uid: int, sig) -> bool:
        """¿Hay una respuesta sin recoger, de cuando los ficheros eran los de ahora?"""
        with self.cv:
            return uid in self.fresh and self.answers.get(uid, (None,))[0] == sig

    def ask(self, uid: int, sig) -> None:
        with self.cv:
            if self.busy != uid and all(u != uid for u, _s in self.queue) and len(self.queue) < MAX:
                self.queue.append((uid, sig))
            self.answers.pop(uid, None)
            self.fresh.discard(uid)
            if self.thread is None or not self.thread.is_alive():
                self.thread = threading.Thread(target=vitals.keep, args=(self._run,), name="arx-nss", daemon=True)
                self.thread.start()
            self.cv.notify_all()

    def value(self, uid: int, wait: float) -> tuple[bool, bool | None]:
        """(¿ha contestado?, qué)."""
        end = time.monotonic() + max(0.0, wait)
        with self.cv:
            while uid not in self.answers:
                left = end - time.monotonic()
                if left <= 0 or not self.cv.wait(left):
                    if uid in self.answers:
                        break
                    return False, None
            self.fresh.discard(uid)
            return True, self.answers[uid][1]

    def _run(self) -> None:
        from arx.modules import admins
        admins.let_others_run()              # las llamadas de este hilo no paran a los demás mientras esperan
        while True:
            with self.cv:
                while not self.queue:
                    if not self.cv.wait(60.0) and not self.queue:
                        self.thread = None   # sin trabajo, sin hilo
                        return
                uid, sig = self.queue.pop(0)
                self.busy = uid
            value, found = None, None
            try:
                value = self.judge(uid, sig)
                found = self.gids() if self.gids is not None and value is not None else None
            except Exception:  # noqa: BLE001 - sin respuesta: no se sabe
                pass
            with self.cv:
                self.busy = None
                self.answers[uid] = (sig, value)
                self.fresh.add(uid)
                while len(self.answers) > MAX:
                    self.answers.pop(next(iter(self.answers)))
                if found:
                    self.found = set(found)
                self.cv.notify_all()


class First:
    """A39: ¿administra esa cuenta, según lo que hay en los ficheros de aquí? Para el gate de una instalación nueva, mientras
    el guardián no le haya dicho quién administra. Lo llama quien contesta a cada apertura: con cuentas de un directorio no
    se pregunta nada, y lo demás se pregunta en el hilo de Asker, con un plazo. None es que no se sabe: también lo que
    depende de una regla de sudo."""

    WAIT_S = 1.0

    def __init__(self, local: Local | None = None, judge=None):
        self.local = local or Local()
        self.asker = Asker(judge or self._judge)

    def _judge(self, uid: int, sig) -> bool | None:
        from arx.modules import admins
        self.local.read()
        acc = self.local.names.get(uid)
        return None if acc is None else admins.account_is_admin(acc[0], uid, sig=sig, use_sudo=False)

    def __call__(self, uid: int) -> bool | None:
        from arx.modules import admins
        if uid == 0:
            return True
        if admins.network_sources():
            return None
        sig = admins.signature()
        with self.asker.cv:
            hit = self.asker.answers.get(uid)
        if hit is not None and hit[0] == sig:
            return hit[1]
        self.asker.ask(uid, sig)
        return self.asker.value(uid, self.WAIT_S)[1]


def session_gids(uid: int, proc: str = "/proc", root: str | None = None) -> set[int]:
    """Los grupos que llevan los procesos de la sesión de esa cuenta (su user-<uid>.slice, con su loginuid y su cuenta):
    los puso el login. Vacío si no hay ninguno."""
    from arx.modules import bpflsm, selfprotect
    top = os.path.join(root or bpflsm.CGROUP_ROOT, "user.slice", f"user-{uid}.slice")
    out: set[int] = set()
    todo, seen = [(top, 0)], 0
    while todo and seen < PIDS_MAX:
        path, depth = todo.pop(0)
        try:
            entries = selfprotect._cg_entries(path)
            pids = selfprotect._cg_text(os.path.join(path, "cgroup.procs"), 65536).split()
        except (OSError, ValueError):
            continue
        if depth < 4:
            todo += [(os.path.join(path, name), depth + 1) for name, isdir, _ino in entries if isdir]
        for pid in pids:
            if not pid.isdigit() or seen >= PIDS_MAX:
                continue
            seen += 1
            text = _read(f"{proc}/{pid}/status", 8192)
            who = re.search(r"^Uid:\t(\d+)\t", text, re.M)
            mine = re.search(r"^Groups:\t?([\d ]*)$", text, re.M)
            gid = re.search(r"^Gid:\t(\d+)\t", text, re.M)
            if who and int(who.group(1)) == uid and _read(f"{proc}/{pid}/loginuid", 32).strip() == str(uid):
                out |= {int(g) for g in (mine.group(1).split() if mine else ())}
                out |= {int(gid.group(1))} if gid else set()
    return out


class Past:
    """Lo último que se supo de cada cuenta (ver el módulo). `settle` completa lo que contestó cada una."""

    def __init__(self, path=None, local: Local | None = None, groups=session_gids, clock=time.time, tick=time.monotonic):
        self.path = path
        self.local, self.groups, self.clock, self.tick = local or Local(), groups, clock, tick
        self.last: dict[int, list] = {}      # uid → [administra, cuándo, ¿local?]
        self.gids: set[int] = set()          # los gid de los grupos que administran la última vez que contestó
        self.ending: dict[int, float] = {}   # desde cuándo el directorio dice que no y su sesión conserva el grupo
        self.first: dict[int, float] = {}    # desde cuándo no se sabe de una cuenta con sesión
        self.asked: dict[int, float] = {}
        self.names: dict[int, str] = {}      # el nombre que dio el directorio (Names)
        self.seen: dict[int, tuple[float, bool | None]] = {}     # lo que dicen los grupos de su sesión, y cuándo se miró
        self.unproven: set[int] = set()
        self.due = False
        self._load()

    def _load(self) -> None:
        try:
            data = config.read_json(self.path, None) if self.path is not None else None
        except (OSError, ValueError):
            data = None
        if not isinstance(data, dict) or data.get("v") != 1:
            return
        rows = data.get("last")
        for uid, row in list(rows.items())[:MAX] if isinstance(rows, dict) else ():
            if str(uid).isdigit() and isinstance(row, list) and len(row) == 3 and isinstance(row[0], bool) \
                    and isinstance(row[1], (int, float)) and isinstance(row[2], bool):
                self.last[int(uid)] = row
        names = data.get("names")
        for uid, name in list(names.items())[:MAX] if isinstance(names, dict) else ():
            if str(uid).isdigit() and isinstance(name, str) and name:
                self.names[int(uid)] = name[:256]
        self.gids = {g for g in data.get("gids") or () if isinstance(g, int) and not isinstance(g, bool)} \
            if isinstance(data.get("gids"), list) else set()

    def save(self) -> None:
        """Guarda lo aprendido si cambió; lo que no se pueda escribir ahora se vuelve a intentar en la vuelta siguiente."""
        if not self.due or self.path is None:
            return
        try:
            config.write_json(self.path, {"v": 1, "gids": sorted(self.gids)[:256],
                                          "last": {str(u): r for u, r in list(self.last.items())},
                                          "names": {str(u): n for u, n in list(self.names.items())}})
            self.due = False
        except config.NotYet:
            pass
        except OSError:
            self.due = False

    def learn(self, uid: int, value: bool, now: float) -> None:
        local = uid in self.local.names
        row = self.last.get(uid)
        if row is None or row[0] is not value or row[2] != local or not 0 <= now - row[1] < SAVE_S:
            self.last.pop(uid, None)
            self.last[uid] = [value, now, local]
            self.due = True
            while len(self.last) > MAX:
                self.last.pop(next(iter(self.last)))

    def note_name(self, uid: int, name: str) -> None:
        if self.names.get(uid) != name:
            self.names[uid], self.due = name, True
            while len(self.names) > MAX:
                self.names.pop(next(iter(self.names)), None)

    def note_gids(self, gids) -> None:
        if gids and set(gids) != self.gids:
            self.gids, self.due = set(gids), True

    def again(self, uid: int) -> bool:
        """¿Toca volver a mirar una cuenta con sesión de la que no se sabe?"""
        return self.tick() - self.asked.get(uid, -1e9) >= AGAIN_S

    def _recent(self, uid: int, now: float) -> bool | None:
        """Lo último que se supo, si aún vale: True, False o None."""
        row = self.last.get(uid)
        if row is None or (row[2] and uid not in self.local.names):
            return None                      # era local y ya no está: aquel número era de otra cuenta
        age = now - row[1]
        if row[0]:
            return True if 0 <= age < YES_S else None
        return False if 0 <= age < NO_S else None

    def by_session(self, uid: int) -> bool | None:
        """¿Lleva su sesión un grupo que administra? None si aún no tiene procesos que mirar."""
        mono, kept = self.tick(), self.seen.get(uid)
        if kept is not None and 0 <= mono - kept[0] < (AGAIN_S if kept[1] is not None else 1.0):
            return kept[1]
        gids = self.groups(uid)
        got = bool(gids & (self.local.gids | self.gids)) if gids else None
        self.seen[uid] = (mono, got)
        return got

    def settle(self, known: dict[int, bool | None], slices) -> dict[int, bool | None]:
        """`known` con lo que falta resuelto por lo último que se supo; deja en `unproven` las que siguen sin saberse."""
        now, mono = self.clock(), self.tick()
        out, lost = dict(known), []
        for uid in [u for u in (*self.seen, *self.asked) if u not in slices]:
            self.seen.pop(uid, None)         # la sesión siguiente se mira de nuevo
            self.asked.pop(uid, None)
        for uid in [u for u in self.ending if u not in slices or known.get(u)]:
            del self.ending[uid]
        for uid, value in known.items():
            here, row = uid in slices, self.last.get(uid)
            if value is None:
                lost += [uid] if here and uid != 0 else []
            elif value is False and here and uid not in self.local.names and (row is None or row[0]):
                yes = self.by_session(uid)
                if yes:                      # la sesión que ya tenía abierta lo conserva un rato, no mientras dure
                    yes = mono - self.ending.setdefault(uid, mono) < NO_S
                if yes:
                    out[uid] = True
                elif yes is False:
                    self.learn(uid, False, now)
            elif uid != 0 or here:
                self.learn(uid, value, now)
        for uid in set(self.first) - set(lost):
            self.first.pop(uid, None)
        self.unproven = set()
        if not lost:
            return out
        someone = any(v and (u != 0 or u in slices) for u, v in out.items()) or \
            any(self._recent(u, now) for u in self.last)
        for uid in lost:
            self.first.setdefault(uid, mono)
            if self.again(uid):
                self.asked[uid] = mono
            if self.local.administers(uid) or \
                    mono - self.ending.get(uid, mono) < NO_S and self.by_session(uid):
                self.learn(uid, True, now)
                out[uid], someone = True, True
        for uid in [u for u in lost if out[u] is None]:
            row, was = self.last.get(uid), self._recent(uid, now)
            directory = uid not in self.local.names
            if was and directory:
                out[uid] = True
            elif was is False and directory and someone:
                out[uid] = False
            elif row is not None and row[0] and (directory or was):
                continue                     # administró alguna vez y ahora no se sabe: desconocida, sin negarle nada
            elif someone and (was is False or mono - self.first[uid] >= WAIT_S):
                self.unproven.add(uid)
        return out


def _by_uid(uid: int) -> str | None:
    import pwd
    try:
        return pwd.getpwuid(uid).pw_name
    except (KeyError, ValueError, OverflowError):
        return None


class Names:
    """El nombre de una cuenta. Con cuentas solo de aquí, lo de siempre. Con un directorio: el fichero local, lo último que
    dijo el directorio, y si nunca dijo nada se le pregunta desde el hilo de `Asker` y se le espera un momento, una vez cada
    AGAIN_S y solo si no hay ya otra pregunta sin contestar. None: aún no se sabe (se apunta su número)."""

    def __init__(self, past: Past, lookup=_by_uid, tick=time.monotonic):
        self.past, self.lookup, self.tick = past, lookup, tick
        self.asker = Asker(lambda uid, _sig: self.lookup(uid))
        self.at: dict[int, float] = {}       # cuándo se preguntó por cada una

    def _answer(self, uid: int, wait: float) -> str | None:
        name = self.asker.value(uid, wait)[1]
        if name:
            self.past.note_name(uid, name)
        return name or self.past.names.get(uid)

    def get(self, uid: int) -> str | None:
        from arx.modules import admins
        if not admins.network_sources():
            return self.lookup(uid)
        if not self.past.local.names:
            self.past.local.read()
        here = self.past.local.names.get(uid)
        if here is not None:
            return here[0]
        name, mono = self._answer(uid, 0.0), self.tick()
        if mono - self.at.get(uid, -1e9) < (AGAIN_S if name is None else NO_S):
            return name
        if len(self.at) >= MAX:
            self.at.clear()
        self.at[uid] = mono
        stuck = self.asker.busy is not None
        self.asker.ask(uid, None)
        return name if name is not None or stuck else self._answer(uid, ASK_WAIT_S)
