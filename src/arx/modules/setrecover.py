"""0.1.3: recuperar sin reiniciar el conjunto del núcleo que nadie vivo sujeta (`arx protect recover-set`).

El gate pone en su conjunto un valor de salida de un solo uso y lo deja en disco cifrado para las 12 palabras de cada
cuenta (setexit). Si el gate y quien le guarda el conjunto terminan a la vez, el gate siguiente comprueba las palabras de
una cuenta como en `arx account recover` (misma espera entre intentos), abre su sobre y presenta el valor al núcleo, que
lo admite como gate; desde ahí, la adopción de siempre con sus comprobaciones. Las palabras no se gastan ni se guardan.
"""
from __future__ import annotations

import contextlib
import errno
import os
import secrets
import time

from arx import config, setexit
from arx.i18n import tr
from arx.modules import vitals

RETRY_S = 30.0                 # tras no poder escribir el fichero o el mapa
START_S = 3.0                  # recién arrancado, primero lo suyo: los sobres (unos 5 ms por cuenta), en una vuelta posterior
CLOSED_WAIT_S = 5.0            # los árboles del gate anterior aún cerrados: lo que espera la orden antes de repetir
CLOSED_MAX_S = 180.0
ACTION = "protect recover-set"


def _path():
    return config.state_dir() / setexit.FILE


def _read() -> dict:
    got = config.read_json(_path(), {})
    return got if isinstance(got, dict) else {}


def _sig():
    try:
        st = os.stat(_path())
    except OSError:
        return None
    return st.st_ino, st.st_mtime_ns, st.st_size


def _back(doc: dict) -> None:
    """El núcleo no cogió el valor nuevo: el fichero, como estaba, para que intentos repetidos no desplacen al que vale."""
    with contextlib.suppress(OSError):
        config.write_json(_path(), doc)


def _boot() -> str | None:
    from arx.modules import selfprotect
    return selfprotect._boot_id()


# ── el gate, con su conjunto ─────────────────────────────────────────────────
def sync(keeper) -> None:
    """En cada vuelta del gate registrado: un valor en su conjunto y un sobre por cuenta. Otro valor al adoptarlo, al
    cambiar las cuentas o si el fichero ya no es el que dejó. El fichero se escribe antes que el mapa."""
    sec = getattr(keeper, "sec", None)
    ready = getattr(sec, "exit_ready", None)
    if not callable(ready) or not getattr(sec, "pinned", False) or getattr(keeper, "_adopt_unverified", False):
        return
    boot, state, now = _boot(), keeper.__dict__, time.monotonic()
    if not boot or not ready():
        return
    # en gatecalm.WAITING: recién arrancado las vueltas siguen enteras, y en la primera pasado START_S se pone
    early = state["_exit_wait"] = now < state.get("started_mono", float("-inf")) + START_S
    if early or now < state.get("_exit_next", 0.0):
        return
    have, _without = setexit.keys(getattr(keeper, "accts", None))
    mark = (sec.path, tuple(sorted(have.items())))
    if state.get("_exit_mark") == (mark, _sig()) or not keeper._registered():
        return
    name = os.path.basename(sec.path)
    try:
        if have:
            value, doc = secrets.token_bytes(setexit.VALUE_LEN), _read()
            config.write_json(_path(), setexit.document(boot, name, setexit.seal(value, have, boot, name),
                                                        setexit.gens(doc, boot, name)))
            try:
                sec.exit_put([value])
            except OSError:
                _back(doc)
                raise
        else:
            sec.exit_put(())
        state["_exit_mark"] = (mark, _sig())
    except OSError as e:                       # el valor de antes, si lo hay, sigue valiendo con su sobre
        state["_exit_next"] = time.monotonic() + RETRY_S
        if not isinstance(e, config.NotYet):
            vitals.counted("setrecover.sync", e)


def status(keeper) -> dict | None:
    """Para el estado del gate: qué cuentas pueden recuperar cada conjunto sin nadie; con el suyo, cuáles tienen sobre y
    cuáles aún no tienen llave. None si aquí no aplica."""
    have, without = setexit.keys(getattr(keeper, "accts", None))
    sec, boot = getattr(keeper, "sec", None), _boot()
    if sec is None:
        paths = keeper._orphans_told() or []
        if not paths:
            return None
        doc = _read()
        return {"sets": {os.path.basename(p): [a for a in setexit.can(doc, boot, os.path.basename(p)) if a in have]
                         for p in paths}, "without": without}
    ready = getattr(sec, "exit_ready", None)
    if not callable(ready) or not getattr(sec, "pinned", False):
        return None
    return {"ready": bool(ready()), "accounts": sorted(have) if keeper.__dict__.get("_exit_mark") else [],
            "without": without}


# ── el gate, esperando uno sin nadie ─────────────────────────────────────────
def _ids(guard) -> dict:
    from arx.modules import bpflsm
    return {n: bpflsm.map_info(guard.fds[n])["id"] for n in bpflsm.SEC_MAPS + bpflsm.SEC_OPTIONAL if n in guard.fds}


def _write(doc: dict) -> dict | None:
    """El fichero de los sobres. None si quedó escrito; si no, la respuesta de la orden."""
    try:
        config.write_json(_path(), doc)
    except PermissionError:
        return {"ok": False, "why": "trees", "wait": CLOSED_WAIT_S}
    except OSError as e:
        vitals.counted("setrecover.recover", e)
        return {"ok": False, "why": "disk"}
    return None


def recover(keeper, req: dict, pid) -> dict:
    """La orden del gate. {"ok", "why", "wait"}: las palabras se comprueban con la foto del gate y sus esperas; el valor,
    en el núcleo."""
    from arx import accounts
    account = str(req.get("account") or "")[:32]
    waiting = keeper._orphans_told() if keeper.sec is None else None
    if not waiting:
        return {"ok": False, "why": "not waiting"}
    if keeper._trees_shut():      # hasta que se abran no se puede guardar el siguiente: ni se miran las palabras
        return {"ok": False, "why": "trees", "wait": CLOSED_WAIT_S}
    with keeper.state_lock:       # y se comprueba escribiendo lo mismo que hay, antes de autorizar
        doc = _read()
        no = _write(doc) if doc else None
    if no:
        return no
    said = keeper._authorize({"account": account, "perm": "self", "seed": str(req.get("seed") or ""), "action": ACTION,
                              **({"channel": req["channel"]} if "channel" in req else {})}, pid)
    if not said.get("ok"):
        return {"ok": False, "why": said.get("why"), "wait": said.get("wait") or 0}
    with keeper.state_lock:
        keeper.grants.pop(said.get("grant"), None)      # el pase no hace falta: esto no cambia ninguna cuenta
        a = (keeper.accts.get("accounts") or {}).get(account)
    key, ent, boot = setexit.key_of(a), accounts.seed_entropy(str(req.get("seed") or "")), _boot()
    if key is None or ent is None:
        return {"ok": False, "why": "no key"}
    secret = setexit.words_secret(ent, key[1])
    with keeper.state_lock:       # el fichero y el valor que abre, de una vez: otra orden a la par lo cambia
        doc = _read()
        found = [(p, v) for p in waiting if (v := setexit.open_values(doc, boot, os.path.basename(p), account, secret))]
        if not found:
            return {"ok": False, "why": "no value"}
        path, values = found[0]
        got = _take(keeper, path, values, doc, boot)
    if got.get("ok"):
        keeper._event("self_set_recovered", peer=pid, account=account, path=os.path.basename(path)[:60])
    elif got.get("why") not in ("trees", "disk", "not waiting"):
        keeper._event("self_set_recover_refused", peer=pid, account=account, path=os.path.basename(path)[:60],
                      why=str(got.get("why"))[:80])
    return got


def _take(keeper, path: str, values: list, doc: dict, boot: str) -> dict:
    from arx.modules import bpflsm, selfprotect
    name, following = os.path.basename(path), secrets.token_bytes(setexit.VALUE_LEN)
    with keeper.state_lock:
        if keeper.sec is not None:
            return {"ok": False, "why": "not waiting"}
        # las mismas pruebas que el relevo, antes de presentar nada: anotado por el gate de este arranque y de Arx
        why = keeper._relay_set_why(path)
        if why:
            return {"ok": False, "why": why}
        probe = keeper._probe_set({"path": path, "contract": selfprotect.RELAY_CONTRACT})
        if not probe.get("ok"):
            return {"ok": False, "why": probe.get("why")}
        have, _without = setexit.keys(keeper.accts)
        # antes que el núcleo: si este gate termina a mitad, el fichero abre el que haya quedado
        no = _write(setexit.document(boot, name, setexit.seal(following, have, boot, name), setexit.gens(doc, boot, name)))
        if no:
            _back(doc)                                   # puede haber quedado escrito sin confirmarse en el disco
            return no
        code, guard, why = errno.EPERM, None, None
        try:
            for value in values:
                code, guard = keeper._claim_set(path, value, following)
                if code != errno.EPERM:
                    break
        except OSError as e:                             # anterior a presentarlo (SecretGuard.claim)
            vitals.counted("setrecover.recover", e)
            why = f"{type(e).__name__}: {str(e)[:80]}"
        if guard is None:
            if why is None and code == bpflsm.EXIT_DONE:   # admitido: el que vale ya es el siguiente, y está en el fichero
                return {"ok": False, "why": "admitted, not adopted"}
            _back(doc)
            return {"ok": False, "why": why or ("held" if code == errno.EBUSY else "value" if code == errno.EPERM else
                                                f"kernel ({errno.errorcode.get(code, code)})")}
        try:
            return _adopt(keeper, path, guard)
        finally:
            if keeper.sec is None or keeper.sec.path != path:      # sin tomarlo: que este gate no quede registrado en él
                keeper._handover = None
                try:
                    guard.withdraw(keeper._me())
                except OSError as e:
                    vitals.counted("setrecover.recover", e)
            with contextlib.suppress(OSError):
                guard.close()


def _adopt(keeper, path: str, guard) -> dict:
    """Con este gate ya registrado en el conjunto: la prueba del relevo y la adopción de siempre."""
    try:
        ids = _ids(guard)
    except OSError as e:
        vitals.counted("setrecover.recover", e)
        return {"ok": False, "why": f"{type(e).__name__}: {str(e)[:80]}"}
    why = keeper._handover_proof({"path": path})
    if why:
        return {"ok": False, "why": why}
    keeper._handover = {"path": path, "ids": ids}
    keeper._establish_secrets()
    if getattr(keeper, "_adopt_unverified", False):
        keeper._check_adopted()                          # con lo que anotó el gate anterior; si no casa, lo suelta
    if keeper.sec is None or keeper.sec.path != path:
        return {"ok": False, "why": str(keeper.sec_state)[:120]}
    if keeper.totp_wait:
        keeper._load_held()
    return {"ok": True, "state": keeper.sec_state, "codes": not keeper.totp_wait}


# ── la salida que hay, para doctor, protect status y los avisos ──────────────
def _names(gst: dict) -> list[str]:
    box = gst.get("set_exit") if isinstance(gst, dict) else None
    sets = box.get("sets") if isinstance(box, dict) else None
    return sorted({str(a) for v in (sets.values() if isinstance(sets, dict) else ()) if isinstance(v, list) for a in v})


def way_out(gst: dict) -> str:
    """Cómo se sale de un conjunto sin nadie en ESTE servidor: con las palabras de una cuenta, si el gate tiene su sobre;
    si no (un conjunto de antes, o ninguna cuenta con llave), reiniciar."""
    names = _names(gst)
    if names:
        return tr("way out, without restarting: sudo arx protect recover-set  with the 12 recovery words of one of these "
                  "accounts: {names} (every code keeps working, and the words too)", names=", ".join(names))
    return tr("way out: restart the server (keeps every code), or each account makes its code again with its 12 "
              "recovery words:  sudo arx account recover <name>")


def refused_text(got: dict) -> str:
    why = str(got.get("why") or "?")
    return {
        "not waiting": tr("the gate is not waiting for a set that nobody holds: there is nothing to recover "
                          "(sudo arx protect status)"),
        "denied": tr("the recovery words do not match"),
        "account": tr("the recovery words do not match"), "seed": tr("the recovery words do not match"),
        "locked": tr("too many failed attempts: wait {n} s and try again", n=int(got.get("wait") or 0)),
        "closed": tr("too many failed attempts: wait {n} s and try again", n=int(got.get("wait") or 0)),
        "no key": tr("that account has no key for this yet (it gets one the next time it renews its words): use another "
                     "account, or restart the server, which keeps every code"),
        "no value": tr("this set has nothing saved for that account (it is from an earlier version, or the account came "
                       "later): use another account, or restart the server, which keeps every code"),
        "held": tr("somebody of Arx alive still holds that set: it hands it over by itself (sudo arx protect status)"),
        "value": tr("the kernel did not take the saved value: restart the server, which keeps every code"),
        "disk": tr("the gate could not write its state to the disk: make room and try again"),
    }.get(why, tr("the gate did not recover the set ({why}): run the order again; if it fails again, "
                    "restart the server, which keeps every code", why=why))


def _ask(prompt: str) -> str:
    """El nombre de la cuenta, con eco (no es un secreto)."""
    import sys
    print(prompt, end="", flush=True)
    try:
        return (sys.stdin.readline() if sys.stdin is not None else "").strip()
    except (OSError, ValueError, KeyboardInterrupt):
        return ""


def command(args) -> int:
    """`sudo arx protect recover-set`: la cuenta y sus palabras, por el terminal."""
    import sys
    from arx import accounts
    from arx.modules import selfprotect
    if os.geteuid() != 0:
        print(tr("arx: run it as root:  {cmd}", cmd="sudo arx protect recover-set"), file=sys.stderr)
        return 1
    st = selfprotect.ask_gate({"op": "status"}) or {}
    if not st:
        print("⚠ " + accounts.gate_silent_text(), file=sys.stderr)
        return 1
    names = _names(st)
    if not names:
        print(way_out(st) if str(st.get("secrets") or "").startswith("waiting") and selfprotect.orphaned_seen(st) else
              refused_text({"why": "not waiting"}))
        return 1
    print(tr("Accounts that can recover it: {names}", names=", ".join(names)))
    account = names[0] if len(names) == 1 else _ask(tr("Account: "))
    words = config.read_word(tr("Its 12 recovery words, separated by spaces: "))
    until, told = time.monotonic() + CLOSED_MAX_S, False
    while True:
        got = selfprotect.ask_gate({"op": "recover_set", "account": account, "seed": words}, timeout=60.0) or \
            {"ok": False, "why": "silent"}
        if got.get("why") != "trees" or time.monotonic() >= until:
            break
        if not told:
            told = True
            print(tr("the previous gate left Arx's files closed for two minutes: waiting for them…"), flush=True)
        time.sleep(CLOSED_WAIT_S)
    if not got.get("ok"):
        print("⚠ " + refused_text(got), file=sys.stderr)
        return 1
    if got.get("codes"):
        print(tr("✓ Recovered: the gate holds the set again and the codes of every account work. Your words stay the "
                 "same."))
    else:
        print(tr("✓ Recovered: the gate holds the set again; it is still opening the codes (sudo arx protect status)."))
    return 0
