"""Arx · gapcheck: lo que hace el gate cuando los programas de Arx en el núcleo vuelven a contestar (ftguard.Runs).

En cuanto uno no contesta, y antes de reponer los interruptores, credforge deja de juzgar (Lineage.pause). Cuando vuelven a
contestar:
  · se cierran las ventanas abiertas: la cuenta que la necesite la abre otra vez;
  · la identidad legítima de cada hilo pasa a ser la que tiene (Lineage.reconcile), se anota qué procesos pasaron a root
    mientras tanto, y credforge sigue;
  · se mira qué procesos que no son de Arx tienen abierto un objeto BPF suyo;
  · el gate arranca otra vez, con mapas nuevos, como mucho una vez cada RESTART_EVERY_S.
El repaso va en un hilo: el bucle del gate sigue contestando. En el guardián, `noted` pide que el barrido siguiente sea
entero, y durante HOLD_S lo nuevo se avisa en vez de entrar en la base que madura.
"""
from __future__ import annotations

import os
import re
import threading
import time

from arx.i18n import tr
from arx.modules import vitals

HOLD_S = 86400.0
RESTART_EVERY_S = 3600.0
UP_S = 60.0                       # con menos tiempo en marcha no arranca otra vez
TELL_S = 6.0                      # lo que se le da al bucle para entregar los eventos antes de arrancar otra vez
LISTED = 20
STAMP = "gate-gap-restart"
_IDS = re.compile(r"^(prog|map|link)_id:[ \t]*(\d+)$", re.M)


def holders(ids: dict[str, set[int]], arx, proc: str = "/proc") -> list[dict]:
    """Los procesos que no están en `arx` y tienen abierto un objeto BPF de `ids` ({«prog», «map», «link»: sus ids}):
    [{pid, exe, holds}]."""
    out = []
    for pid in sorted(int(p) for p in os.listdir(proc) if p.isdigit()):
        if pid in arx:
            continue
        found = set()
        try:
            names = os.listdir(f"{proc}/{pid}/fdinfo")
        except OSError:
            continue                  # ya terminó, o un hilo del núcleo
        for n in names:
            try:
                with open(f"{proc}/{pid}/fdinfo/{n}", encoding="ascii", errors="replace", newline="\n") as f:
                    text = f.read(4096)
            except OSError:
                continue
            found |= {kind for kind, i in _IDS.findall(text) if int(i) in ids.get(kind, ())}
        if found:
            out.append({"pid": pid, "exe": _exe(pid, proc), "holds": sorted(found)})
    return out


def _exe(pid: int, proc: str) -> str | None:
    try:
        return os.readlink(f"{proc}/{pid}/exe").removesuffix(" (deleted)")
    except OSError:
        return None


class GapCheck:
    """El del gate (Keeper.gap). `before` y `after` los llama Runs desde el bucle; `restart` dice cuándo toca arrancar otra
    vez."""

    def __init__(self, keeper):
        self.keeper = keeper
        self.born = time.monotonic()
        self.paused = False                   # credforge estaba armado, y espera a que acabe el repaso
        self._thread: threading.Thread | None = None
        self._looking = self._again = False   # hay un repaso, y hubo otro tramo mientras tanto
        self._lock = threading.Lock()         # `_again` con el fin del repaso, y `paused` con el estado de credforge
        self._done: float | None = None

    def before(self) -> None:
        lin = getattr(self.keeper, "lin", None)
        if lin is None:
            return
        with self._lock:
            if self.paused:
                return
            try:
                self.paused = lin.pause()
            except OSError as e:
                vitals.swallowed("gapcheck.GapCheck.before", e)

    def after(self) -> None:
        with self._lock:
            if self._looking and self._thread is not None and self._thread.is_alive():
                self._again = True
                return
            self._again, self._looking = False, True
            self._thread = threading.Thread(target=self._look, name="arx-gapcheck", daemon=True)
            self._thread.start()

    def _once_more(self, last: bool = False) -> bool:
        """¿Hubo otro tramo desde que se miró? Con `last`, si no lo hubo, el siguiente arranca su propio hilo."""
        with self._lock:
            again, self._again = self._again, False
            if last and not again:
                self._looking = False
            return again

    def _look(self) -> None:
        while True:
            try:
                if not self._pass():
                    return
            except Exception as e:  # noqa: BLE001 - el siguiente tramo empieza otro hilo
                vitals.swallowed("gapcheck.GapCheck._look", e)
                self._looking = False
                return

    def _pass(self) -> bool:
        """Un repaso; ¿hay que dar otro?"""
        out: dict = {"at": time.time(), "what": "checked"}
        for name, step in (("windows", self._windows), ("raised", self._identities), ("holders", self._holders)):
            try:
                out[name] = step()
            except Exception as e:  # noqa: BLE001 - lo que un paso no pueda mirar no quita los demás
                vitals.swallowed("gapcheck.GapCheck._look", e)
                out[name] = None
        if self._once_more():
            return True
        try:
            out["restart"] = self._may_restart()
            self.keeper._event("kernel_switch", **out)
            self._done = time.monotonic() if out["restart"] else None
        except Exception as e:  # noqa: BLE001 - un tramo de mientras tanto se repasa igual
            vitals.swallowed("gapcheck.GapCheck._look", e)
        return self._once_more(last=True)

    def _windows(self) -> list[str]:
        k, now, closed = self.keeper, time.time(), []
        if k.unlocked_until > now:
            k._unlock_until(0.0, None, "lock")
            closed.append("protect")
        if k.mod_unlocked_until > now:
            k.mod_unlocked_until = 0.0
            k.mod_window = k._mod_unlocked_by = None
            k._sync_modules()
            closed.append("modules")
        return closed

    def _identities(self) -> list[dict]:
        from arx.modules import kshield
        k = self.keeper
        with k.kc_sync_lock:                  # mientras se mira, nadie rehace la cobertura (que arma y desarma credforge)
            lin, kc = getattr(k, "lin", None), getattr(k, "kc", None)
            if not self.paused or lin is None:
                return []
            if not getattr(kc, "armed", False) or kc.lineage is not lin:
                self.paused = False
                return []                     # ya no hay quien lo lleve; quien lo ponga, empieza de nuevo
            try:
                found = {r["pid"]: r for r in lin.reconcile()}
            finally:                          # lo que no se pudo repasar no lo deja en pausa
                with self._lock:
                    lin.arm()
                    self.paused = False
        for r in kshield.unexplained_root(journal=lambda pid: False):   # el journal lo mira el guardián (finding)
            found.setdefault(r["pid"], {key: r[key] for key in ("pid", "exe", "uids")})
        return list(found.values())

    def _holders(self) -> list[dict]:
        from arx.modules import modguard, selfprotect
        mg = self.keeper.mg
        if mg is None:
            return []
        kinds = {modguard.OBJ_PROG: "prog", modguard.OBJ_MAP: "map", modguard.OBJ_LINK: "link"}
        ids: dict[str, set[int]] = {}
        for cls, i in set(mg.ids):
            ids.setdefault(kinds.get(cls, "?"), set()).add(i)
        return holders(ids, {os.getpid(), *selfprotect.arx_procs()})

    def _may_restart(self) -> bool:
        return time.monotonic() - self.born >= UP_S and self.keeper._restart_turn(STAMP, RESTART_EVERY_S)

    def restart(self) -> bool:
        """¿Toca ya? Cuando el bucle ha podido entregar los eventos, y solo si los programas contestan."""
        return self._done is not None and time.monotonic() - self._done >= TELL_S and self.keeper.runs.ok is True


# ── el guardián ──────────────────────────────────────────────────────────────
_noted: list[float | None] = [None]


_whole: set[str] = set()              # lo que el barrido siguiente tiene que mirar aunque no le toque


def noted(findings) -> bool:
    """¿Hay entre esos hallazgos uno de un tramo sin contestar? Entonces el barrido siguiente es entero (`take`) y, desde
    ahora, lo nuevo se avisa en vez de aprenderse (`holding`)."""
    if any(f.get("kind") == "kernel_switch" and f.get("item") == "runs" for f in findings):
        _noted[0] = time.monotonic()
        _whole.update(("files", "suid"))
    return holding()


def holding() -> bool:
    return _noted[0] is not None and time.monotonic() - _noted[0] < HOLD_S


def take(what: str) -> bool:
    """¿Hay que mirar eso en este barrido aunque no le toque? Una vez por tramo."""
    if what not in _whole:
        return False
    _whole.discard(what)
    return True


def _unlogged(raised: list[dict]) -> list[dict]:
    """De esos procesos que ahora son root, los que ni el journal explica (pkexec, doas, sudo) ni la persona aceptó."""
    from arx.modules import baseline, kshield
    known = ((baseline.load() or {}).get("sets") or {}).get("root_unexplained") or {} if raised else {}
    return [r for r in raised if r.get("exe") not in known and not kshield._journal_elevation(r["pid"])]


def finding(e: dict) -> dict:
    """El hallazgo del repaso (evento «checked»), en el guardián: crítico si alguien más tiene un objeto de Arx o si un
    proceso pasó a root sin que nada lo explique; si no, informativo."""
    held, raised = e.get("holders") or [], e.get("raised") or []
    odd = _unlogged(raised)
    parts = []
    if held:
        parts.append(tr("{n} process(es) that are not Arx's have its kernel objects open: {list}", n=len(held),
                        list=_listed(held)))
    if odd:
        parts.append(tr("{n} process(es) became root meanwhile and nothing explains it: {list}", n=len(odd),
                        list=_listed(odd)))
    if None in (e.get("holders"), e.get("raised")):
        parts.append(tr("part of the check could not finish (sudo journalctl -u arx-gate)"))
    if e.get("windows"):
        parts.append(tr("the open window was closed"))
    if e.get("restart"):
        parts.append(tr("the gate starts again with new maps"))
    bad = bool(held or odd)
    return {"kind": "kernel_switch", "sev": "crit" if bad else "info", "item": "runs",
            "target": {"holders": held[:LISTED], "raised": odd[:LISTED], "windows": e.get("windows"),
                       "restart": bool(e.get("restart"))},
            "detail": tr("Arx's kernel programs answer again, and Arx checked the server: {parts}",
                         parts="; ".join(parts) or tr("nothing else changed")),
            "why": tr("look at those processes; if you do not recognize one, restart the server, renew each account's "
                      "second factor (sudo arx account recover <name>) and change the passwords and keys this server keeps") if bad else
            tr("for a day, what is new on the server is notified instead of learned"),
            "fp_key": f"kernel_switch|runs|checked|{bad}|{int(float(e.get('at') or 0)) // 3600}"}


def _listed(items: list[dict]) -> str:
    out = ", ".join(f"{i.get('exe') or '?'} (pid {i.get('pid')})" for i in items[:LISTED])
    return out + (f" +{len(items) - LISTED}" if len(items) > LISTED else "")
