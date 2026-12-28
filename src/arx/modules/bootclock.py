"""Arx · bootclock — qué arranque es este y quién responde por él

El gate guarda, sellado con su estado, lo que el servidor era al arrancar la última vez: el arranque (boot_id), cuántas
veces se ha iniciado el TPM (resetCount, que solo sube), el arranque medido (PCR 7) y las opciones del núcleo. Con eso
sabe, sin salir del servidor y sin gastar nada en reposo:

  · si el servidor arrancó alguna vez sin Arx entre su último arranque y este: el TPM cuenta más inicios de los que Arx vio.
    Se dice una vez. El equipo cuyo firmware lo inicia siempre dos veces se conoce al segundo arranque;
  · si el TPM se reinició con el servidor en marcha: la mitad que guarda se vuelve a cerrar y se cambia por otra;
  · si durmió: lo mismo, sin aviso crítico (un TPM que vuelve de hibernar puede dejar otra vez legible lo cerrado);
  · si las opciones del núcleo o el arranque medido son otros: una línea, una vez, y nada se bloquea.

Y quién responde por el arranque: el TPM (el estado sellado abre y su cuenta de inicios casa), un testigo de fuera (el
relevo de la red o uno propio, que comparan lo que dice este servidor con lo último que dijo) o una cuenta (clave y segundo
factor). Mientras no responda nadie, el servidor está protegido como siempre y lo que queda en espera es lo que se dejó
abierto por un rato antes de reiniciar (HELD): vuelve solo en cuanto alguien responde.
"""
from __future__ import annotations

import hashlib
import time

from arx.i18n import tr
from arx.modules import vitals

LOOK_S = 600.0              # cada cuánto se pregunta al TPM con el servidor en marcha (~1 ms)
RETRY_S = 60.0              # si no contestó
SLEPT_S = 1.0               # lo que hay que haber dormido para mirarlo ya, al volver
STEADY = 3                  # el firmware que inicia el TPM más de una vez por arranque: hasta cuántas se aprenden
SAY_AFTER_S = 900.0         # lo que se espera a un testigo antes de decir que algo queda en espera
HELD = ("pause",)           # lo que se dejó abierto por un rato y no sigue sin que alguien responda por el arranque
PROC_CMDLINE = "/proc/cmdline"
WORDS, WORD = 128, 200
# lo que cambia con cada núcleo o en cada arranque, y no dice nada
PASSING = ("BOOT_IMAGE", "initrd", "BOOTIF", "ip", "systemd.machine_id", "systemd.boot_id", "random.trust_cpu", "kexec_jump")
# lo que cambia quién manda al arrancar o qué protege el núcleo
WEIGHTY = ("init", "rdinit", "rd.break", "break", "single", "emergency", "rescue", "S", "s", "1", "systemd.unit",
           "rd.systemd.unit", "systemd.mask", "systemd.debug-shell", "systemd.debug_shell", "lsm", "security", "selinux",
           "enforcing", "apparmor", "lockdown", "module.sig_enforce", "audit", "mitigations", "nokaslr", "nosmep", "nosmap",
           "nopti", "iommu", "intel_iommu", "amd_iommu", "ima_policy", "ima_appraise", "evm", "efi", "tpm", "tpm_tis.force")
SECRETS = ("pass", "secret", "token", "key=", "auth")


def words(text: str) -> list[str]:
    """Las opciones del núcleo que dicen algo, sin repetir y sin lo que pueda ser una clave."""
    out: dict[str, None] = {}
    for w in str(text or "").split()[:WORDS]:
        name, eq, _value = w.partition("=")
        if name in PASSING:
            continue
        if eq and any(s in f"{name.lower()}=" for s in SECRETS):
            w = f"{name}=#{hashlib.sha256(w.encode('utf-8', 'surrogateescape')).hexdigest()[:8]}"
        out[w[:WORD].encode("utf-8", "replace").decode()] = None
    return sorted(out)


def _cmdline() -> list[str] | None:
    try:
        with open(PROC_CMDLINE, encoding="utf-8", errors="surrogateescape", newline="\n") as f:
            return words(f.read(1 << 16))
    except OSError:
        return None


def _boot() -> str | None:
    from arx.modules import selfprotect
    return selfprotect._boot_id()


def _slept() -> float:
    from arx.modules import selfprotect
    return selfprotect._suspended()


def see() -> dict | None:
    """Lo de ahora: {"boot", "reset", "restart", "pcr7", "cmd"}; sin TPM, solo el arranque y las opciones. None si el TPM
    está y no contestó."""
    from arx import tpmseal
    now = {"boot": _boot(), "cmd": _cmdline(), "slept": int(max(0.0, _slept()))}
    try:
        if tpmseal.available():
            if tpmseal.by_program():           # la cuenta la lleva un programa de este servidor: no responde por nada
                now["soft"] = True
            else:
                now.update(tpmseal.boot_look())
    except (OSError, ValueError, tpmseal.TPMError) as e:
        vitals.swallowed("bootclock.see", e)
        return None
    return now


def _int(v) -> bool:
    return type(v) is int and v >= 0


def clean(rec) -> dict | None:
    """Lo guardado, con su forma (viene de un estado que se comprobó)."""
    if not isinstance(rec, dict) or not isinstance(rec.get("boot"), str):
        return None
    out: dict = {"boot": rec["boot"][:64], "step": min(rec["step"], STEADY) if _int(rec.get("step")) else 1}
    out.update({k: rec[k] for k in ("reset", "restart", "slept") if _int(rec.get(k))})
    if isinstance(rec.get("pcr7"), str):
        out["pcr7"] = rec["pcr7"][:64]
    if rec.get("soft") is True:
        out["soft"] = True
    if isinstance(rec.get("cmd"), list):
        out["cmd"] = [str(w)[:WORD] for w in rec["cmd"]][:WORDS]
    return out


def _starts(had: dict, now: dict) -> int | None:
    """Cuántas veces se inició el TPM entre lo guardado y ahora. Dos cuentas: la de los inicios (resetCount) y la de los
    que siguieron a un apagado que guardó su estado (restartCount, que cada inicio de los primeros pone a 0)."""
    if not all(_int(d.get(n)) for d in (had, now) for n in ("reset", "restart")):
        return None
    more = now["reset"] - had["reset"]
    return more + now["restart"] if more > 0 else now["restart"] - had["restart"] if more == 0 else -1


def judge(had: dict | None, now: dict) -> tuple[list[dict], dict]:
    """(sucesos, lo que se guarda) de lo que había y lo que hay. Sin nada guardado, lo de ahora, sin más."""
    keep = {k: v for k, v in now.items() if v is not None}
    evs = [{"action": "self_tpm_program"}] if now.get("soft") and not (had or {}).get("soft") else []
    if had is None:
        return evs, {**keep, "step": 1}
    keep = {**{k: v for k, v in had.items() if k != "soft"}, **keep}
    same = had["boot"] == now.get("boot")
    more = _starts(had, now)
    if same:
        slept = (now.get("slept") or 0) - (had.get("slept") or 0) > SLEPT_S
        if more is not None and more > 0:         # al dormir, el núcleo guarda el estado del TPM: el inicio es de los segundos
            evs.append({"action": "self_tpm_woke"} if slept and now["reset"] == had["reset"] else
                       {"action": "self_tpm_reset", "times": more, "slept": slept})
        return evs, keep
    if more is not None and more >= 0:
        if more > max(1, had["step"]):
            evs.append({"action": "self_boots_unseen", "times": more - 1})
        keep["step"] = max(1, min(more, STEADY))
    if "cmd" in had and now.get("cmd") is not None and now["cmd"] != had["cmd"]:
        new, gone = sorted(set(now["cmd"]) - set(had["cmd"])), sorted(set(had["cmd"]) - set(now["cmd"]))
        evs.append({"action": "self_boot_options", "new": new[:16], "gone": gone[:16],
                    "weighty": any(w.partition("=")[0] in WEIGHTY for w in (*new, *gone))})
    if had.get("pcr7") and now.get("pcr7") and now["pcr7"] != had["pcr7"]:
        evs.append({"action": "self_boot_measured"})
    return evs, keep


# ── en el gate (k: el Keeper) ──
def start(k, early: list, state: dict | None, trusted: bool, sealed: bool) -> None:
    """Al cargar el estado del gate, y otra vez cuando se comprueba el que no se pudo comprobar al arrancar. `trusted`: se
    comprobó; `sealed`: con el TPM. De uno que no se comprueba no se toma nada, ni se guarda lo de ahora."""
    k._boot_ready, k._boot_sealed = trusted, sealed
    k._boot_since = time.monotonic()
    if not trusted:
        return
    d = state if isinstance(state, dict) else {}
    if (rec := clean(d.get("boot_seen"))) is not None:
        k.auth["boot_seen"] = rec
    by = d.get("boot_by")
    if isinstance(by, dict) and isinstance(by.get("boot"), str) and "boot_by" not in k.auth:
        k.auth["boot_by"] = {"boot": by["boot"][:64], "by": str(by["by"])[:40] if by.get("by") else None}
    look(k, early)


def look(k, out: list) -> bool:
    """Compara lo de ahora con lo guardado y lo guarda. False si el TPM no contestó: otra vez en RETRY_S."""
    k._boot_look_at = time.monotonic() + LOOK_S
    k._boot_slept = _slept()
    now = see()
    if now is None or now["boot"] is None:
        k._boot_look_at = time.monotonic() + RETRY_S
        return False
    had = clean(k.auth.get("boot_seen"))
    evs, keep = judge(had, now)
    keep = clean(keep) or keep          # con la forma con la que se leerá: lo mismo no se guarda dos veces
    changed = keep != k.auth.get("boot_seen")
    k.auth["boot_seen"] = keep
    kinds = {e["action"] for e in evs}
    if kinds & {"self_tpm_reset", "self_tpm_woke"}:
        _close_half(k)
    by = k.auth.get("boot_by")
    if not isinstance(by, dict) or by.get("boot") != now["boot"]:
        who = None
        if had is None and by is None:
            who = "first"                      # la primera vez de Arx aquí, o de un Arx que aún no lo apuntaba
        elif getattr(k, "_boot_sealed", False) and "reset" in now and "self_boots_unseen" not in kinds and \
                not getattr(k, "_state_unverified", False):
            who = "tpm"
        k.auth["boot_by"], changed = {"boot": now["boot"], "by": who}, True
    elif "self_tpm_reset" in kinds:
        k.auth["boot_by"], changed = {"boot": now["boot"], "by": None}, True
        k._boot_since = time.monotonic()
    at = time.time()
    out.extend({"at": at, **e} for e in evs)
    k._boot_dirty = getattr(k, "_boot_dirty", False) or changed
    return True


def _close_half(k) -> None:
    """La mitad que guarda el TPM, cerrada otra vez y, si estuvo legible, cambiada por otra en cuanto se pueda."""
    from arx import tpmseal
    from arx.modules import tpmlock
    try:
        if not tpmseal.half_record_path().exists():
            return
        if getattr(k, "half_state", None) in tpmlock.GATE_PENDING:
            k._half_rotate_due = 0.0        # este gate aún no la ha leído: primero la lee (y la cierra), y luego la cambia
            return
        was = tpmseal.half_lock_state()
        tpmseal.half_lock()
        if was != "open":
            return
    except (OSError, ValueError, tpmseal.TPMError) as e:
        vitals.swallowed("bootclock._close_half", e)      # no se sabe si estuvo legible: otra
    k._half_rotate_due = 0.0


def tick(k) -> None:
    """En la vuelta del gate: al volver de dormir y cada LOOK_S. Entre medias, dos relojes del núcleo y nada más."""
    if not getattr(k, "_boot_ready", False):
        return
    now = time.monotonic()
    if now >= getattr(k, "_boot_look_at", 0.0) or _slept() - (getattr(k, "_boot_slept", None) or 0.0) > SLEPT_S:
        evs: list = []
        look(k, evs)
        if evs:
            with k.lock:
                k.events.extend(evs)
    if getattr(k, "_boot_dirty", False):
        k._boot_dirty = False
        k._persist_auth()
    if not getattr(k, "_boot_said", False) and now - getattr(k, "_boot_since", now) > SAY_AFTER_S and (names := held(k)):
        k._boot_said = True
        k._event("self_boot_held", what=names)


def vouched(k) -> str | None:
    """Quién respondió por este arranque: «tpm», «first», «witness», «relay», «account» o None."""
    by = k.auth.get("boot_by") if isinstance(getattr(k, "auth", None), dict) else None
    return by.get("by") if isinstance(by, dict) and by.get("boot") == _boot() else None


def waits(k, key: str) -> bool:
    """¿Queda eso en espera? Solo lo de HELD, y solo donde hay cuentas que puedan responder."""
    return key in HELD and bool((getattr(k, "accts", None) or {}).get("accounts")) and vouched(k) is None


def held(k) -> list[str]:
    """Lo que está en espera ahora mismo."""
    from arx.modules import pause
    return ["pause"] if waits(k, "pause") and pause.standing() else []


def _answered(k, by: str) -> None:
    k.auth["boot_by"] = {"boot": _boot(), "by": by}
    k._boot_said = False


def account(k, sealed_again: bool = False) -> None:
    """Una cuenta firmó con su clave y su segundo factor. Con un estado que no se puede creer, sus cuentas tampoco: solo
    vale cuando rehace lo que el gate guarda (`sealed_again`)."""
    if not isinstance(getattr(k, "auth", None), dict) or \
            not sealed_again and (getattr(k, "_state_unverified", False) or not getattr(k, "_boot_ready", False)):
        return
    if vouched(k) in (None, "relay", "witness") or sealed_again:
        _answered(k, "account")
    if sealed_again and not getattr(k, "_boot_ready", False):
        k._boot_ready, k._boot_look_at = True, 0.0      # lo de este arranque, desde ahora, lo de siempre


def heard(k, by: str, back: bool) -> dict:
    """Lo que un testigo de fuera contestó al guardián en este arranque: lo que dice el servidor casa con lo último que
    dijo (`back` False), o es de antes: entonces solo responde una cuenta."""
    if by not in ("relay", "witness"):
        return {"ok": False, "why": "by"}
    who = vouched(k)
    if back and who != "account":
        k.auth["boot_by"] = {"boot": _boot(), "by": None, "back": True}
        k._boot_since = time.monotonic()
        k._persist_auth()
    elif not back and who is None and not (k.auth.get("boot_by") or {}).get("back") and \
            getattr(k, "_boot_ready", False) and not getattr(k, "_state_unverified", False):
        _answered(k, by)
        k._persist_auth()
    return {"ok": bool(getattr(k, "_boot_ready", False)), "by": vouched(k)}


def said(k) -> dict:
    """Para `arx doctor`."""
    rec = k.auth.get("boot_seen") if isinstance(getattr(k, "auth", None), dict) else None
    return {"by": vouched(k), "held": held(k), "back": bool((k.auth.get("boot_by") or {}).get("back")),
            "clock": isinstance(rec, dict) and "reset" in rec}


def body(auth: dict) -> dict:
    """Lo que se sella con el estado del gate."""
    return {name: auth[name] for name in ("boot_seen", "boot_by") if isinstance(auth.get(name), dict)}


# ── en el guardián ──
_told: dict = {}


def outside(by: str, saw: list) -> None:
    """Un testigo contestó a un latido firmado de esta vida: al gate, una vez por arranque (o si cambia lo que dice)."""
    from arx.modules import life, selfprotect
    if not life.in_guard():
        return
    back = any(isinstance(e, dict) and e.get("t") == "back" for e in saw)
    if _told.get(by) is back or _told.get(by) is True:
        return
    got = selfprotect.ask_gate({"op": "boot_heard", "by": by, "back": back}, timeout=2.0)
    if isinstance(got, dict) and got.get("ok"):
        _told[by] = back


# ── lo que se lee ──
EVENTS = ("self_boots_unseen", "self_tpm_reset", "self_tpm_woke", "self_boot_options", "self_boot_measured", "self_boot_held",
          "self_tpm_program")
ADOPT = "sudo arx protect adopt"


def finding(e: dict) -> dict | None:
    """El hallazgo de cada suceso de los de arriba."""
    a, at = e.get("action"), int(float(e.get("at") or 0))
    if a == "self_boots_unseen":
        sev, detail = "high", tr("this server started {n} time(s) without Arx since its last boot: the TPM counts more "
                                 "starts than Arx saw", n=int(e.get("times") or 1))
        why = tr("another system (a USB stick, a rescue disk) or a start without Arx could have changed the disk. If it was you "
                 "(the firmware setup, a rescue, a start that did not finish), there is nothing to do. If not, look at who had "
                 "access to the machine or its console, and compare the server with a backup")
    elif a == "self_tpm_reset":
        sev = "high" if e.get("slept") else "crit"
        detail = tr("the TPM was reset while the server was asleep") if e.get("slept") else \
            tr("the TPM was reset while the server was running")
        why = tr("a reset opens again what the TPM keeps closed until the next boot. Arx closed its part again and is changing it "
                 "for a new one. If nobody was working on the hardware, look at who has access to the machine; an account "
                 "answers for this boot with:  {cmd}", cmd=ADOPT)
    elif a == "self_tpm_woke":
        sev, detail = "info", tr("the server woke up and Arx closed its part of the TPM again")
        why = tr("a TPM that comes back from hibernation can leave it open: nothing to do")
    elif a == "self_boot_options":
        new, gone = (" ".join(str(w) for w in e.get(n) or ()) or "-" for n in ("new", "gone"))
        sev = "med" if e.get("weighty") else "info"
        detail = tr("this boot has other kernel options: new: {new}; gone: {gone}", new=new[:400], gone=gone[:400])
        why = tr("they decide what starts and what the kernel protects. If you did not change them, look at the boot "
                 "loader's configuration (/etc/default/grub, /boot/loader/entries) and at who has the console")
    elif a == "self_boot_measured":
        sev, detail = "info", tr("the measured boot changed (PCR 7): Secure Boot, its keys or its revocation list are others")
        why = tr("a firmware update or an update of the revocation list does this. If there was none, look at the Secure "
                 "Boot settings in the firmware")
    elif a == "self_boot_held":
        sev, detail = "med", tr("the maintenance pause from before the restart is on hold: nobody has answered for this boot "
                                "yet, and Arx keeps acting")
        why = tr("neither the TPM nor an outside witness answered. An account makes it go on with:  {cmd}. So that it goes "
                 "on by itself after a restart, turn on log.public_anchor or pair a witness (arx witness add)", cmd=ADOPT)
    elif a == "self_tpm_program":
        sev, detail = "med", tr("a program on this server answers as its TPM")
        why = tr("what such a TPM keeps is on this same disk, so Arx does not let it answer for a restart; everything else "
                 "goes on as before. If you set up an emulator (swtpm), nothing to do; if not, look at which program has "
                 "/dev/vtpmx open")
    else:
        return None
    return {"sev": sev, "kind": "self_tamper", "item": "boot", "detail": detail, "why": why,
            "fp_key": f"self_tamper|{a}|{at if a != 'self_boot_options' else at // 86400}"}
