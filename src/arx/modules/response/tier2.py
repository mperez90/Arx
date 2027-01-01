"""Arx · response · tier2: lo que decide una persona: Tier 2, pendientes, autorizar, aceptar y olvidar (revisión 0.1.2, 05-B R4)."""
from __future__ import annotations

import json
import os
import time

from arx import config, obstime, statefile
from arx.i18n import tr
from arx.modules import vitals
from arx.modules.response import _base, accounts_lock, actuators, blocking, findings_store, identity, intents, policy, quarantine, tier1, vault
from arx.textio import textlines


def restore_pending(item: dict) -> bool:
    """Vuelve a poner un pendiente de nivel 2 que se había cerrado (deshacer «cerrarlo»)."""
    if not isinstance(item, dict) or not item.get("id"):
        return False
    with config.locked():
        pend = _load_pending()
        if not any(p.get("id") == item["id"] for p in pend):
            pend.append(item)
            _save_pending(pend)
    return True


def _execute_tier2(finding: dict, accept_lockout: bool = False) -> str:
    """Ejecuta una remediación Tier 2 ya autorizada por el humano. Nunca antes. `accept_lockout`: esa persona aceptó
    bloquear una cuenta aunque pueda ser la última que puede entrar (rc4, puertas)."""
    kind, target = finding.get("kind"), finding.get("target") or {}
    if not _base._is_linux_root():
        return tr("ready to run on the target (requires Linux + root)")
    if kind == "integrity" and target.get("path"):
        return vault._restore_from_vault(str(target.get("file") or ""), only=str(target["path"]), kind=kind)
    if kind == "integrity" and target.get("file"):
        return vault._restore_from_vault(str(target["file"]), kind=kind)
    if kind == "login_users" and target.get("user"):
        by = tr("you, with your authorization word")
        reason = accounts_lock._session_only_reason(str(target["user"]).partition("@")[0])
        if accept_lockout and reason == "last_admin":
            return identity.contain_identity(finding, by, accept_lockout=True)["summary"]
        if reason:  # root, de sistema o la última de administración: origen + esa sesión, la cuenta no se toca
            return identity.contain_session(finding, by, reason, config.load_config())["summary"]
        return identity.contain_identity(finding, by)["summary"]
    if kind in ("listen_ports", "port_scan", "auth_bruteforce", "reverse_shell", "intel_ip", "credential_guessed",
                "flood"):
        # reapareció tras expirar y decidiste tú: la misma contención, otra hora
        cfg = config.load_config()
        reason = policy.protected_reason({**finding, "decided": True}, cfg)   # C1: lo decidiste tú
        return tr("protected ({reason}): no action taken", reason=reason) if reason \
            else tier1._execute_tier1({**finding, "by_person": True}, cfg)[0]
    if kind in ("executables", "processes"):
        return quarantine._kill_and_quarantine(finding)
    if kind == "web_script_modified" and target.get("path"):   # 0.1.2 · cobertura-red: lo autorizaste tú
        return actuators._quarantine_webshell({**target, "bfp": blocking._bfp(finding), "finding_kind": finding.get("kind")})[0]
    if kind == "vuln_fixable":   # C1: actualizar el paquete vulnerable (lo autorizaste tú)
        from arx.modules import vulns
        # revisión b: la vuelta atrás, anotada antes de tocar el gestor de paquetes (write-ahead); el registro lo hace
        # el contexto cuando la actualización quedó hecha y comprobada
        status, _revert = vulns.upgrade(target, guard=lambda plan: intents._write_ahead(finding, plan, None))
        return status
    if kind == "ransomware":   # W6: la atribución era dudosa y lo confirmaste tú; un demonio crítico, nunca
        base = policy.protected_daemon(target.get("exe"), target.get("pid"))
        if base:
            return tr("protected ({reason}): no action taken", reason=tr("critical process ({base})", base=base))
        return actuators._contain_process(target, {**finding, "harm": True})[0]
    if kind == "suid_new" and target.get("path"):
        return quarantine._drop_suid(str(target["path"]))
    if kind == "sgid_new" and target.get("path"):
        return quarantine._drop_suid(str(target["path"]))  # quita SUID y SGID: lo mismo
    if kind == "file_caps_new" and target.get("path"):
        return quarantine._drop_caps(str(target["path"]))
    if kind == "uid0_account" and target.get("user"):
        locked, msg = accounts_lock._lock_account(str(target["user"]), finding, allow_uid0=True,
                                                  **({"accept_lockout": True} if accept_lockout else {}))
        # comparte uid con root: cerrar por uid mataría todo lo de root
        return msg + (tr(". Its open sessions are NOT closed: they share a uid with root. Find "
                         "them with `who` and close them by hand") if locked else "")
    return tr("plan logged: no Tier 2 executor yet for this type")


# ── cola de acciones Tier 2 pendientes de autorización humana ─────────────────
PENDING_FILE = statefile.lookup("pending_tier2.json")   # 05-B R2b: por su entrada del registro


def _pending_path():
    return PENDING_FILE.path()


_migrated: dict = {"sig": None, "data": None}   # lo migrado, por la firma del fichero de pendientes


_unknown_pending = {"v": False}   # ¿hay pendientes antiguos sin huella probada? (los enlaza `link_unknown_pendings`)


def _load_pending() -> list[dict]:
    pend = PENDING_FILE.read([])
    if isinstance(pend, list) and any(isinstance(p, dict) and p.get("fp_unknown") for p in pend):
        _unknown_pending["v"] = True
    if isinstance(pend, list) and any(isinstance(p, dict) and not p.get("fp")
                                      and (not p.get("fp_unknown") or p.get("fp_checked") != FP_CHECK)
                                      for p in pend):
        # tercera ronda (C-10): cargar no escribe (lo hace sin el candado de estado); lo migrado se guarda con el
        # siguiente `_save_pending`, que va bajo el candado. Mientras el fichero no cambie, no se migra otra vez (ni se
        # relee `findings`)
        from arx.modules import statsig
        try:
            sig = statsig.sig(os.stat(_pending_path()))
        except OSError:
            sig = None
        if sig is not None and _migrated["sig"] == sig:
            return [dict(p) for p in _migrated["data"]]
        pend = _migrate_pending(pend)
        _migrated.update(sig=sig, data=[dict(p) for p in pend])
    return pend


def _migrate_pending(pend: list[dict]) -> list[dict]:
    """0.1.2 (02-H9, revisor de corrección): los pendientes de antes no llevan la huella completa. Se les pone (la
    propuesta de la IA la tenía en `ai_incident`; uno determinista, por su prefijo si solo casa con UN hallazgo) y un
    id repetido (las propuestas «a» + 5 hex podían duplicarse) se cambia por uno único. No escribe: lo devuelve
    (tercera ronda, C-10).

    0.1.2 · límites (L4-4): con un prefijo ambiguo ya no se rinde. La huella se recalcula de lo que guarda el propio
    pendiente (`_legacy_fp_by_content`) o se toma del registro de incidentes (`_legacy_fp_from_log`). Solo lo que de
    verdad no se puede probar (sin fp_key, con el detalle cambiado, el hallazgo olvidado y el registro rotado, o dos
    huellas que casan igual) queda en `fp_unknown`: nunca casa con una huella por su id y sigue ahí para ti
    (`arx authorize` con su id)."""
    keys = None
    log: list | None = None
    out, used = [], set()
    for p in pend:
        if not isinstance(p, dict):
            continue
        p = dict(p)
        if not p.get("fp"):
            if p.get("ai_action") and isinstance(p.get("ai_incident"), str) and p["ai_incident"]:
                p["fp"] = p["ai_incident"]
            else:
                # 0.1.2 · límites (L4-4): primero por su contenido, que no se adivina (la huella es el sha1 de lo que
                # el pendiente guarda y el id tiene que ser su prefijo); después, por el prefijo si es de UN hallazgo;
                # y si no, por el registro de incidentes, que llevó la huella entera desde el principio
                p["fp"] = _legacy_fp_by_content(p)
                if not p["fp"] and isinstance(p.get("id"), str) and len(p["id"]) >= 6 and not p.get("ai_action"):
                    # revisión L4 (M8): 24 bits de prefijo se fuerzan; además, el MISMO tipo y el mismo objetivo
                    # estable (ruta, IP, cuenta, unidad, puerto: nunca un pid, que se reutiliza)
                    keys = findings_store.load_findings() if keys is None else keys
                    hits = [k for k, f in keys.items() if k.startswith(p["id"]) and _same_finding(p, f)]
                    p["fp"] = hits[0] if len(hits) == 1 else None
                if not p["fp"]:
                    log = _legacy_incidents() if log is None else log
                    p["fp"] = _legacy_fp_from_log(p, log)
            if p.get("fp"):
                p.pop("fp_unknown", None)
                p.pop("fp_checked", None)
            else:
                p.pop("fp", None)
                p.update(fp_unknown=True, fp_checked=FP_CHECK)   # lo que no se pudo probar no se vuelve a buscar
                _unknown_pending["v"] = True
        if str(p.get("id")) in used and p.get("fp"):
            p["id"] = pending_id_for(p["fp"], out, prefix="ai" if p.get("ai_action") else "")
        used.add(str(p.get("id")))
        out.append(p)
    return out


# 0.1.2 · límites (L4-4): la versión de la reconciliación por contenido; un `fp_unknown` de la tercera ronda (sin esta
# marca) se vuelve a intentar una vez, y lo que tampoco así se prueba ya no se busca más
FP_CHECK = "content-1"
LEGACY_LOG_MAX = 64 << 20   # lo más que se lee del registro de incidentes para reconciliar (una vez por migración)
_HEX = frozenset("0123456789abcdef")


def _legacy_prefix(p: dict) -> str | None:
    """El trozo de huella que lleva el id de un pendiente de antes de 0.1.2: `fp[:6]`, o «a» + `fp[:5]` en una propuesta
    de la IA. None si el id no tiene esa forma (un id nuevo, más largo, ya lleva su huella)."""
    pid = p.get("id")
    if not isinstance(pid, str):
        return None
    if p.get("ai_action"):
        return pid[1:] if len(pid) == 6 and pid[0] == "a" and set(pid[1:]) <= _HEX else None
    return pid if len(pid) == 6 and set(pid) <= _HEX else None


def _legacy_fp_by_content(p: dict) -> str | None:
    """La huella de un pendiente antiguo recalculada de lo que él mismo guarda: `fingerprint` es el sha1 de su `fp_key` o
    de «kind|detail», y su id es el prefijo de esa huella. Si el prefijo cuadra, es ESA (24 o 20 bits de comprobación
    sobre un contenido que escribió Arx, no una búsqueda por parecido); si no cuadra (el detalle cambió con una ráfaga,
    o el fp_key no es el de entonces), None."""
    prefix = _legacy_prefix(p)
    if prefix is None:
        return None
    basis = {"kind": p.get("kind"), "detail": p.get("detail", ""), "fp_key": p.get("fp_key")}
    cand = policy.fingerprint(basis)
    return cand if cand.startswith(prefix) else None


def _legacy_incidents() -> list[dict]:
    """Lo que el registro de incidentes dice de cada huella con un pendiente (tier 2): huella, tipo, detalle y objetivo.
    Del fichero actual y de sus apartados, hasta LEGACY_LOG_MAX; solo se analizan las líneas que llevan una huella."""
    from arx.modules import logchain
    path = _base._incidents_path()
    try:
        files = [path, *reversed(logchain.rotated_files(path))]
    except Exception:  # noqa: BLE001 - sin apartados legibles, el actual
        files = [path]
    out, budget = [], LEGACY_LOG_MAX
    for f in files:
        try:
            with open(f, "rb") as fh:
                raw = fh.read(budget)
        except OSError:
            continue
        budget -= len(raw)
        for line in textlines(raw):
            if b'"fp"' not in line or b'"finding_kind"' not in line:
                continue
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if isinstance(e, dict) and isinstance(e.get("fp"), str):
                out.append({"fp": e["fp"], "kind": e.get("finding_kind"), "detail": e.get("detail"),
                            "target": e.get("target") if isinstance(e.get("target"), dict) else {}})
        if budget <= 0:
            break
    return out


_TARGET_KEYS = ("path", "file", "exe", "ip", "user", "unit", "port")   # revisión L4 (M8): sin pid (se reutiliza)


def _same_finding(p: dict, f) -> bool:
    """¿Es este hallazgo el de ese pendiente? El mismo tipo y el mismo objetivo estable (todas las claves que el
    pendiente tiene), o el mismo detalle exacto. Sin objetivo ni detalle, no se puede decir: no."""
    if not isinstance(f, dict):
        return False
    if (f.get("kind") if f.get("kind") is not None else f.get("set")) != p.get("kind"):
        return False
    target = p.get("target") if isinstance(p.get("target"), dict) else {}
    wanted = {k: target.get(k) for k in _TARGET_KEYS if target.get(k) not in (None, "", [])}
    if wanted:
        ft = f.get("target") if isinstance(f.get("target"), dict) else {}
        if ft and all(ft.get(k) == v for k, v in wanted.items()):
            return True
        # en findings.json el objetivo de un hallazgo es su «item» (ruta, cuenta, unidad…) o su IP
        ids = {str(f.get(k)) for k in ("item", "ip") if f.get(k) not in (None, "")}
        if ids & {str(v) for v in wanted.values()}:
            return True
    return bool(p.get("detail")) and f.get("detail") == p.get("detail")


def link_unknown_pendings(st: dict) -> int:
    """Punto 9 de la revisión (L4-4): un pendiente antiguo sin huella probada se enlaza SOLO cuando su hallazgo vuelve:
    uno (y solo uno) con el prefijo de su id, el mismo tipo y el mismo objetivo estable. Lo llama quien guarda los
    hallazgos; no hace nada si no hay pendientes así. Devuelve cuántos enlazó. Leer y escribir, bajo el candado de
    estado (reentrante: quien guarda los hallazgos suele tenerlo ya)."""
    linked = 0
    with config.locked():
        pend = PENDING_FILE.read([])
        if not isinstance(pend, list) or not any(isinstance(p, dict) and p.get("fp_unknown") for p in pend):
            _unknown_pending["v"] = False
            return 0
        for p in pend:
            if not (isinstance(p, dict) and p.get("fp_unknown") and not p.get("fp")):
                continue
            prefix = _legacy_prefix(p)
            if prefix is None:
                continue
            hits = [k for k, f in st.items() if isinstance(k, str) and k.startswith(prefix) and _same_finding(p, f)]
            if len(hits) == 1:
                p["fp"] = hits[0]
                p.pop("fp_unknown", None)
                p.pop("fp_checked", None)
                linked += 1
        if linked:
            _save_pending(pend)
    if linked:
        _base.record({"kind": "pending_linked", "detail": tr("{n} pending action(s) from before 0.1.2 found their finding "
                                                      "again and were linked to it", n=linked)})
    return linked


def _legacy_fp_from_log(p: dict, log: list[dict]) -> str | None:
    """La huella de un pendiente antiguo por el registro de incidentes: la de un incidente con el prefijo de su id, el
    mismo tipo y el mismo objetivo (o el mismo detalle). Solo si es UNA: con dos que casan igual de bien no se elige."""
    prefix = _legacy_prefix(p)
    if prefix is None:
        return None
    target = p.get("target") if isinstance(p.get("target"), dict) else {}
    wanted = {k: target.get(k) for k in _TARGET_KEYS if target.get(k) not in (None, "", [])}
    found = set()
    for e in log:
        if not e["fp"].startswith(prefix) or e.get("kind") != p.get("kind"):
            continue
        same_target = bool(wanted) and all(e["target"].get(k) == v for k, v in wanted.items())
        if same_target or (e.get("detail") and e.get("detail") == p.get("detail")):
            found.add(e["fp"])
    return next(iter(found)) if len(found) == 1 else None


def _save_pending(pend: list[dict]) -> None:
    with config.locked():   # 03-H7
        PENDING_FILE.write(pend, soft=True)


def pending_id_for(fp: str, pend: list[dict], prefix: str = "") -> str:
    """Revisión 0.1.2, 02-H9 (CWE-694): el id corto de un pendiente, ÚNICO entre los que hay. Antes era `fp[:6]` (y el
    del operador IA, «a» + 5 hex: también hex), y dos huellas con el mismo prefijo se pisaban: un pendiente humano
    desaparecía y `arx authorize` ejecutaba otra cosa. Se alarga hasta no chocar; la huella completa va en `fp`."""
    used = {str(p.get("id")) for p in pend if isinstance(p, dict)}
    for n in range(6, len(fp) + 1):
        pid = prefix + fp[:n]
        if pid not in used:
            return pid
    return prefix + fp + "-" + str(len(pend))


def pending_is(p: dict, fp: str) -> bool:
    """¿Este pendiente es el de esa huella? Solo por igualdad con la huella completa. Los de antes de 0.1.2 la reciben
    al cargarse (`_migrate_pending`) si su prefijo es de UN hallazgo; con un prefijo ambiguo, nunca casan por su id
    (tercera ronda, C-10: `id == fp[:6]` casaba con otro hallazgo que empezara igual)."""
    if not isinstance(p, dict) or not fp:
        return False
    return bool(p.get("fp")) and p.get("fp") == fp


def pending_id_of(fp: str) -> str:
    """El id con el que se autoriza el pendiente de esa huella (02-H9: puede ser más largo que 6)."""
    return next((str(p["id"]) for p in _load_pending() if pending_is(p, fp) and not p.get("ai_action")), fp[:6])


def _add_pending(finding: dict, plan: dict) -> str:
    fp = policy.fingerprint(finding)   # estable por amenaza → dedup natural (por la huella completa, 02-H9)
    finding = _with_seen_pids(finding)   # los pids de cuando se pidió (contención-acciones): «terminar» termina esos
    with config.locked():   # 03-H7: leer y escribir dentro (dos procesos añadiendo a la vez perdían la mitad)
        pend = _load_pending()
        mine = next((p for p in pend if pending_is(p, fp) and not p.get("ai_action")), None)
        if mine is not None:
            if finding.get("burst"):  # una ráfaga del mismo fichero: el pendiente cuenta el último estado (el mismo incidente)
                mine.update(sev=finding.get("sev"), detail=finding.get("detail", ""), target=finding.get("target"))
                mine.setdefault("fp", fp)
                _save_pending(pend)
            return mine["id"]
        pid = pending_id_for(fp, pend)
        pend.append(
            {
                "id": pid,
                "fp": fp,
                "sev": finding.get("sev"),
                "kind": finding.get("kind"),
                "detail": finding.get("detail", ""),
                "target": finding.get("target"),  # el ejecutor Tier 2 lo necesita
                "fp_key": finding.get("fp_key"),  # sin ella, lo contenido no se reconocería después
                "remediation": plan["action"],
                "at": _base._iso(_base._now()),
            }
        )
        _save_pending(pend)
    return pid


def _with_seen_pids(finding: dict) -> dict:
    """Un `executables`/`processes` que espera tu palabra lleva los procesos que había al decidir (pid + nacimiento):
    «terminarlo» termina ESOS, también los de un programa del sistema o compartido, que nunca se terminan por su nombre
    (revisión de la pista: sin esto, autorizarlo no hacía nada)."""
    t = finding.get("target")
    exe = str((t or {}).get("exe") or (t or {}).get("process") or "") if isinstance(t, dict) else ""
    if finding.get("kind") not in ("executables", "processes") or not exe.startswith("/") or t.get("pids") \
            or not _base._is_linux_root():
        return finding
    births: dict = {}
    pids = [p for p in actuators._pids_for_exe(exe, births) if p > 1 and p != os.getpid() and not actuators._spared(p)][:64]
    if not pids:
        return finding
    return {**finding, "target": {**t, "pids": pids, "births": actuators._births_json(births, pids)}}


def list_pending() -> list[dict]:
    return _load_pending()


_stale_at = [0.0]
STALE_EVERY_S = 600


def retire_stale_pending(now: float | None = None, exists=os.path.exists, running: set | None = None) -> list[str]:
    """Lo pendiente que ya no tiene objeto (señuelo, rc9: 10 pendientes, 6 sin nada detrás): un programa que ya no
    está ni en disco ni corriendo, o un acceso de una cuenta que Arx ya contuvo entera. Se retira y queda registrado."""
    now = time.monotonic() if now is None else now
    if 0 <= now - _stale_at[0] < STALE_EVERY_S:
        return []
    _stale_at[0] = now
    locked = {b["revert"].get("user") for b in blocking._load_blocks() if blocking._is_account_lock(b)}

    running = _running_exes() if running is None else running

    def program_gone(p: dict) -> bool:
        t = p.get("target") or {}
        exe = str(t.get("exe") or t.get("path") or "")
        if p.get("kind") not in ("executables", "processes") or not exe.startswith("/") or exists(exe):
            return False
        if exe.endswith(" (deleted)") or exe in running or f"{exe} (deleted)" in running:
            return False     # borrado de disco y aún corriendo: lo típico de un malware, no se retira
        return not any(isinstance(pid, int) and exists(f"/proc/{pid}") for pid in t.get("pids") or [])

    def account_contained(p: dict) -> bool:
        t = p.get("target") or {}
        user = str(t.get("user") or "").partition("@")[0]
        return p.get("kind") in ("login_users", "credential_guessed") and bool(user) and user in locked

    out = drop_pending(program_gone, tr("the program is gone: neither on disk nor running"))
    out += drop_pending(account_contained, tr("Arx already contained that account"))
    return out


def _running_exes(proc: str = "/proc") -> set[str]:
    out = set()
    try:
        pids = [p for p in os.listdir(proc) if p.isdigit()]
    except OSError:
        return out
    for p in pids:
        try:
            out.add(os.readlink(f"{proc}/{p}/exe"))
        except OSError:
            continue
    return out


def drop_pending(pred, reason: str) -> list[str]:
    """Retira los pendientes que ya no tienen sentido (y lo deja registrado). Devuelve sus ids."""
    with config.locked():
        pend = _load_pending()
        gone = [p for p in pend if pred(p)]
        if gone:
            _save_pending([p for p in pend if not pred(p)])
    for p in gone:
        _base.record({"kind": "tier2_superseded", "detail": p.get("detail"), "id": p.get("id"), "reason": reason})
    return [p.get("id") for p in gone]


def _arx_own_paths() -> set[str]:
    """Ficheros de Arx en el sistema (sus unidades, sus drop-ins): una restauración jamás los toca."""
    from arx.modules import integrity, service  # perezoso: ambos importan este módulo
    own = set((config.read_json(config.state_dir() / "self.json", {}) or {}).keys())
    own.update(integrity.own_artifacts())
    own.update(service._units())
    own.update(service.own_dropins_now())   # sus drop-ins (también los del gate): por lo que dicen, no por dónde están
    return own


def authorize_pending(pid: str, fp: str | None = None, accept_lockout: bool = False) -> dict | None:
    """Quita el pendiente de la cola, lo registra como autorizado y lo EJECUTA.

    La autorización la verifica el llamador (CLI pide la palabra; Telegram pedirá TOTP).
    La ejecución es siempre reversible o restauradora, y queda auditada. Con `fp` (la IA, que decidió sobre UN hallazgo),
    solo si el pendiente con ese id es el de esa huella (02-H9, revisor de seguridad).
    """
    with config.locked():
        pend = _load_pending()
        item = next((p for p in pend if p["id"] == pid), None)
        if item is None:
            return None
        if fp and item.get("fp") != fp:   # sin huella (prefijo ambiguo), tampoco: solo tú, por su id (C-10)
            return None
        # revisión b: el pendiente se marca «ejecutándose» (quién, en qué arranque) en vez de borrarse antes: si Arx
        # muere a mitad, sigue en la lista; y si otro proceso vivo ya lo ejecuta, no se ejecuta dos veces
        ex = item.get("executing") if isinstance(item.get("executing"), dict) else None
        if ex and intents._intent_writer_alive({"intent_pid": ex.get("pid"), "intent_birth": ex.get("birth"),
                                        "intent_boot": ex.get("boot")}):
            return None
        item["executing"] = {"at": _base._iso(_base._now()), "pid": os.getpid(), "birth": intents._own_birth(),
                             "boot": obstime._readings()[2]}
        _save_pending(pend)
    try:
        return _authorized_run(pid, item, accept_lockout)
    except BaseException:
        with config.locked():   # falló a mitad: vuelve a la cola sin la marca (se puede autorizar otra vez)
            pend = _load_pending()
            for p in pend:
                if p.get("id") == pid:
                    p.pop("executing", None)
            _save_pending(pend)
        raise


def _authorized_run(pid: str, item: dict, accept_lockout: bool = False) -> dict:
    _base.record({"kind": "tier2_authorized", "detail": item["detail"], "remediation": item["remediation"]})
    finding = {"kind": item.get("kind"), "target": item.get("target"), "fp_key": item.get("fp_key"),
               "detail": item.get("detail"), "sev": item.get("sev")}
    if item.get("ai_action"):  # lo que propuso el operador IA y autorizaste: su acción, no la del tipo
        from arx.ai import corpus, operator
        j = {"execute": True, "decided": item["ai_action"], "verdict": item.get("ai_verdict") or "threat",
             "certainty": item.get("ai_certainty"), "reason": item.get("ai_reason") or "", "bfp": item.get("bfp"),
             "model": item.get("ai_model")}
        item["executed"] = operator.execute(j, finding, {"fp": policy.fingerprint(finding)}, config.load_config(),
                                            authorized=True)[1]
        if item.get("ai_incident"):
            corpus.label(item["ai_incident"], "tp", by="authorize")
    else:
        item["executed"] = _execute_tier2(finding, accept_lockout)
    with config.locked():   # ejecutado: fuera de la cola
        _save_pending([p for p in _load_pending() if p.get("id") != pid])
    item.pop("executing", None)
    _base.record({"kind": "tier2_executed", "detail": item["detail"], "result": item["executed"]})
    return item


def accept(fp: str, scope: str | None = None, by: str = "human") -> str | None:
    """Incorpora a la base un cambio legítimo y levanta lo que lo contenía. Devuelve qué pasó, o
    None si no hay un hallazgo aceptable con ese id. La autorización, si hace falta, es del llamador. `by`: quién
    acepta; si es la IA («ai»), el paso sigue en la historia de ataque de su autor (revisión de pista D, HZ#15)."""
    from arx.modules import baseline, vaccines  # perezoso: ambos importan este módulo

    from arx.modules import profile

    e = findings_store.load_findings().get(fp)
    if not e or not e.get("set"):
        return None
    if e["set"] in ("gate_habit", "past_root", "risk_story", "unit_powers", "unit_scripts") and by == "ai":   # lo que ejecuta un servicio desde un sitio escribible, y
        # lo que ya corría como root, lo acepta una persona
        return None
    from arx.modules import gate, riskbook, trust, unitpowers
    accepted = (profile.accept(e["item"]) if e["set"] == "egress_profile"
                else gate.accept_habit(e["item"]) if e["set"] == "gate_habit"
                else profile.accept_exec(e["item"], scope) if e["set"] == "unexpected_exec"
                else profile.accept_domain(e["item"]) if e["set"] == "dns_profile"
                else profile.accept_library(e["item"]) if e["set"] == "library_profile"
                else profile.accept_read(e["item"]) if e["set"] == "read_profile"
                else profile.accept_writable_script(e["item"]) if e["set"] == "writable_script"
                else trust.accept(e["item"]) if e["set"] == "untrusted_update"
                else riskbook.accept_story(e["item"], by) if e["set"] == "risk_story"
                else unitpowers.accept(e["item"]) if e["set"] in ("unit_powers", "unit_scripts")
                else baseline.accept(e["set"], e["item"]))
    if not accepted:
        return tr("Could not update the baseline (does it exist and contain that set?).")
    contained = blocking._active_block(fp)
    parts = (e.get("engine_update") or {}).get("parts") or {}
    if parts:   # 0.1.3 (B57): the programs that came with that version of the engine are part of the same alert
        from arx.modules import engineup, rootpast
        theirs = {other: oe for other, oe in findings_store.load_findings().items()
                  if oe.get("set") == e["set"] and oe.get("item") in parts}
        # one with signs of its own, or that is no longer the file that came with it, keeps its alert and what contains it
        own = {oe["item"] for oe in theirs.values() if oe.get("harm") or engineup.ident_of(oe["item"]) != parts[oe["item"]]}
        rootpast.accept_with_engine({p: ident for p, ident in parts.items() if p not in own})
        for other, oe in theirs.items():
            if oe["item"] not in own:
                forget(other)
    if e["set"] == "login_users":
        accounts_lock._mark_cleared(fp)  # una persona lo decidió: si vuelve, nace decidido, y el modelo no lo contradice (como `unlock`)
    gone = forget(fp)
    mine = bool(gone and not gone.get("orphan"))   # dos aceptaciones a la vez del mismo: su tipo se cuenta una sola vez
    if by != "ai":   # rc14 (señuelo): lo que acepta una persona deja de contar en la historia de ataque de su autor
        try:
            from arx.modules import intrusion
            who = intrusion.forget_signal(fp)
        except Exception:  # noqa: BLE001 - la historia no impide aceptar
            who = None
        try:   # 0.1.3 (B48): nor in the book of 90 days, also when the window of 24 h already forgot it
            riskbook.forget(fp, by)
        except Exception as err:  # noqa: BLE001 - same
            vitals.swallowed("response.accept", err)
        if who:   # nunca en silencio: el paso que deja de contar, y en qué cuenta (pista D, HZ#14b)
            _base.record({"kind": "story_step_accepted", "sev": "info", "fp": fp, "account": who, "by": by,
                    "detail": tr("{fp} accepted by {by}: it no longer counts in the attack story of {user}",
                                 fp=fp, by=by, user=who)})
    if e["set"] in ("untrusted_update", "unit_images"):  # el preventivo y el veredicto de esa versión, o todo lo que trajo
        for other, oe in list(findings_store.load_findings().items()):    # el snap de ese editor: se levanta junto
            if oe.get("set") == e["set"] and oe.get("item") == e["item"]:
                contained = blocking._active_block(other) or contained
                forget(other)
    if e["set"] == "secret_readers":   # los recordatorios de ese programa, uno por semana: todos aceptados
        for other, oe in list(findings_store.load_findings().items()):
            if oe.get("set") == e["set"] and oe.get("item") == e["item"]:
                forget(other)
    _base.record({"kind": "accepted", "detail": e.get("detail"), "by": by, **({"finding_kind": e.get("kind")} if mine else {})})
    out = [tr("✓ Accepted as normal: {item}", item=e['item']) + (tr("  ·  its block has been lifted") if contained else "")]
    if e.get("vaccine") and vaccines.note_false_positive(e["vaccine"]):  # a la tercera se retira sola
        out.append(tr("⚠ Vaccine {vaccine} removed: you have refuted it several times.",
                      vaccine=e['vaccine']))
    if str(e["item"]).partition("@")[0] in {a["user"] for a in accounts_lock.locked_accounts()}:
        out.append(tr("⚠ That account stays locked: accepting does not unlock it. Use:  arx unlock"))
    return "\n".join(out)


def untrusted_causes(path: str, versions: dict) -> list[dict]:
    """Lo que confina al servicio `path` por una actualización no fiable de alguno de los paquetes de `versions`
    ({paquete: versión instalada o None}), de cualquier versión: [{"fp", "package", "version", "applied_at"}].
    La causa sale del propio bloqueo; los de antes de 0.0.9.1, de su hallazgo y, si ya no está (findings.json vacío o
    perdido), de su huella, que es la de `untrusted_update|path|paquete=versión` (o `…|verdict`) con la versión
    instalada. Lo de otro paquete, otro servicio u otra causa no entra. Un fichero de cada, una vez."""
    blocks = [b for b in blocking._load_blocks() if isinstance(b.get("revert"), dict) and b["revert"].get("tool") == "confine"
              and any(u.get("path") == path for u in b["revert"].get("units") or [])]
    findings, out = None, []
    for b in blocks:
        cause = b.get("cause")
        if not isinstance(cause, dict):
            if findings is None:
                findings = findings_store.load_findings()
            cause = findings.get(b.get("fp")) or {}
        name, _, version = str(cause.get("item", "")).partition("=")
        if cause:
            if cause.get("set") == "untrusted_update" and name in versions:
                out.append({"fp": b["fp"], "package": name, "version": version, "applied_at": b.get("applied_at")})
            continue
        for pkg, ver in versions.items():
            key = f"untrusted_update|{path}|{pkg}={ver}"
            if ver is not None and b.get("fp") in (policy.fingerprint({"fp_key": key}),
                                                   policy.fingerprint({"fp_key": f"{key}|verdict"})):
                out.append({"fp": b["fp"], "package": pkg, "version": ver, "applied_at": b.get("applied_at")})
                break
    return out


def untrusted_confinements(path: str, pkg: str, version: str | None = None) -> list[dict]:
    """`untrusted_causes` de un solo paquete: [{"fp", "version", "applied_at"}]."""
    return [{k: c[k] for k in ("fp", "version", "applied_at")} for c in untrusted_causes(path, {pkg: version})]


def forget(fp: str) -> dict | None:
    """Olvida un hallazgo aceptado, su pendiente Tier 2 y lo que lo contenía: si dices que es
    normal, tu servicio no puede seguir caído una hora más. Devuelve la entrada; si ya no estaba pero contenía algo,
    una mínima con "orphan"; si no, None.
    Un bloqueo de cuenta no se levanta por aquí: eso es `arx unlock`, con tu palabra."""
    with config.locked():
        st = findings_store.load_findings()
        entry = st.pop(fp, None)
        if entry is not None:
            findings_store._save_findings(st)
            _save_pending([p for p in _load_pending() if not pending_is(p, fp)])
        # lo que contiene se levanta aunque el hallazgo ya no esté (findings.json vacío o perdido): un bloqueo sin su
        # hallazgo no tenía otra salida y dejaba el servicio sin red para siempre (piloto B, u24, 39 h)
        blocks = blocking._load_blocks()
        lifted = [b for b in blocks if b.get("fp") == fp and not blocking._is_account_lock(b)]
        if entry is not None or lifted:
            findings_store.note_decided(fp)   # 0.1.3: a sweep that had already looked does not contain it again
        for b in lifted:
            if _base._is_linux_root():
                actuators._apply_revert(b.get("revert"))
        if lifted:
            blocking._save_blocks([b for b in blocks if b not in lifted])
    if entry is None and lifted:
        return {"fp": fp, "detail": lifted[0].get("detail"), "orphan": True}
    return entry
