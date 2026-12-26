"""Arx · response · actors: quién provoca lo que Arx contiene y, cuando ha agotado su cupo, una sola contención para él.

El cupo de acciones automáticas es de cada actor: la cuenta, el servicio o el contenedor. Lo que gasta uno no lo pagan
los demás, y ninguno puede gastar solo el techo total del servidor (`_base.ACTOR_TOTAL`). Quien agota el suyo sigue
contenido: lo siguiente que haga va a UNA contención suya, que crece con él y se deshace de una vez (`arx undo`).

Quién es el actor lo dice el núcleo: su porción de cgroups, su contenedor, la cuenta con la que se entró, la del proceso o su
unidad, por el orden de `actorkey` (el mismo que usa el gate). Un proceso que se hizo root sin razón sigue siendo de su cuenta
(privwatch).

La contención del actor nunca corta nada que ese actor no pudiera cortar por su cuenta:
  · una cuenta de usuario con señales inequívocas: sus sesiones, su gestor de usuario y sus tareas de cron, congelados una
    hora; lo que abra después entra en el barrido siguiente;
  · un contenedor de Docker, Podman o nerdctl, si quien actúa es root dentro o la cuenta de su primer proceso: congelado;
  · un servicio, una cuenta de servicio, quien administra, root: sus procesos señalados, uno a uno, nunca el servicio ni
    sus sesiones.
Nunca se congela entera a quien administra (ni si no se sabe), una cuenta con una sesión de administración abierta,
la sesión desde la que corre Arx, ni lo marcado fuera de límites. Lo que sueltas entero se recuerda un día, cosa a cosa y
con sus procesos: algo nuevo de ese actor se contiene otra vez.
"""
from __future__ import annotations

import ipaddress
import os
import pwd
import signal

from arx import config, fswalk
from arx.i18n import tr
from arx.modules import actorkey, procsig, vitals
from arx.modules.response import _base, actuators, blocking, confinement, freezer, intents, policy, tier1

ACTOR_UNKNOWN = "?"        # y lo que empieza por ella: lo que sí se sabe de algo cuyo autor no se sabe
ACTOR_UID_MIN = 1000      # por debajo, cuentas del sistema: nunca se congelan enteras
ACTOR_PIDS_MAX = 64       # procesos de un hallazgo que se miran para saber de quién es
MEMBERS_MAX = 128         # comportamientos que recuerda una contención: soltarla es soltarlos todos
_USER_SLICE_RE = actorkey.USER_SLICE
# lo que ya actúa sobre el fichero o la unidad concretos: al agotarse el cupo sigue igual (una vez por unidad)
_FILE_KINDS = frozenset({"webshell_file", "webshell_invoked"})
_UNIT_KINDS = frozenset({"exfiltration", "injected_library", "sensitive_read", "untrusted_update"})


# ── quién es ─────────────────────────────────────────────────────────────────
def actor_of(finding: dict | None) -> dict:
    """{key, type, name, uid, cgroup, proven, pids} del actor de un hallazgo; `key` empieza por «?» si no se puede saber.
    Se calcula una vez por decisión: al contener un proceso cambia de cgroup."""
    f = finding if isinstance(finding, dict) else {}
    hit = f.get("_actor")
    if isinstance(hit, dict) and hit.get("key"):
        return hit
    try:
        a = _actor_resolve(f)
    except Exception as _err:  # noqa: BLE001 - sin saber quién, cuenta en el cupo de lo desconocido
        vitals.swallowed("response.actors.of", _err)
        a = _actor_unknown(f)
    if finding is not None:
        finding["_actor"] = a
    return a


def actor_key(finding: dict | None) -> str:
    return actor_of(finding)["key"]


def unknown(key: str | None) -> bool:
    return str(key or ACTOR_UNKNOWN).startswith(ACTOR_UNKNOWN)


def actor_spender(finding: dict) -> str:
    """A la cuenta de quién va lo que cuesta juzgar este hallazgo: su actor o, si lo que hay es un origen de red, la red de
    su dirección (/24; en IPv6, /48): las direcciones de un mismo sitio son un solo origen."""
    ip = (finding.get("target") or {}).get("ip") if isinstance(finding.get("target"), dict) else None
    k = ACTOR_UNKNOWN if ip and finding.get("kind") in _base.NET_ORIGIN_KINDS else actor_key(finding)
    if unknown(k):   # lo desconocido, junto: nadie reparte su gasto entre muchos nombres
        return f"ip:{_origin_net(ip)}" if ip else ACTOR_UNKNOWN
    return k


def _origin_net(ip) -> str:
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return str(ip)
    a = getattr(a, "ipv4_mapped", None) or a
    return str(ipaddress.ip_network(f"{a}/{24 if a.version == 4 else 48}", strict=False))


def _actor_unknown(f: dict) -> dict:
    """Sin autor: cada cosa lleva su cuenta por lo que sí se sabe de ella (quien lanzó el proceso, si vive; el fichero, por
    su inodo; si no, su clase), para que unas no dejen sin respuesta a otras."""
    t = f.get("target") if isinstance(f.get("target"), dict) else {}
    for pid in (t.get("ppid"), t.get("parent")):
        a = _actor_parent(pid, t) if isinstance(pid, int) and not isinstance(pid, bool) and pid > 1 else None
        if a and (a["type"] == "container" or a.get("uid")):   # no un servicio de root: cron lanza lo de todos
            return {**a, "proven": False, "pids": []}
    key = f"{ACTOR_UNKNOWN}kind:{f.get('kind') or ''}"
    for path in (t.get("exe"), t.get("path"), t.get("file")):
        try:
            st = os.lstat(path) if isinstance(path, str) and path.startswith("/") else None
        except OSError:
            continue
        if st:
            key = f"{ACTOR_UNKNOWN}file:{st.st_dev:x}:{st.st_ino}"
            break
    return {"key": key, "type": "unknown", "name": ACTOR_UNKNOWN, "proven": False, "pids": []}


def _actor_parent(pid: int, t: dict) -> dict | None:
    """El actor del proceso que lanzó lo del hallazgo, si el que hoy tiene ese número ya estaba cuando nació lo que lanzó."""
    births = t["births"].values() if isinstance(t.get("births"), dict) else ()
    child = min((b for b in (t.get("start"), *births) if isinstance(b, int)), default=None)
    born = procsig.birth_of(pid)
    if child is None or born is None or born > child:
        return None
    a = actor_of_pid(pid)
    return a if procsig.birth_of(pid) == born else None


def _actor_account(uid=None, name: str | None = None, cgroup: str | None = None, proven: bool = False,
                   login: bool = False) -> dict:
    if name is None:
        try:
            name = pwd.getpwuid(int(uid)).pw_name
        except (KeyError, ValueError, OverflowError):
            name = f"uid {uid}"
    elif uid is None:
        try:
            uid = pwd.getpwnam(name).pw_uid
        except KeyError:
            uid = None
    return {"key": f"user:{name}", "type": "account" if login else "service_account", "name": name, "uid": uid,
            "cgroup": cgroup, "proven": proven, "pids": []}


def _actor_unit(name: str, cgroup: str | None = None, proven: bool = False) -> dict:
    short = actorkey.unit_name(name)
    return {"key": f"unit:{short}", "type": "unit", "name": short, "cgroup": cgroup, "proven": proven, "pids": []}


def _actor_container(box: dict, proven: bool = False) -> dict:
    cid = str(box.get("id") or box.get("cgroup") or "?")
    return {"key": f"container:{cid[:12]}", "type": "container", "name": cid[:12], "box": box,
            "cgroup": str(box.get("cgroup") or ""), "proven": proven, "pids": []}


def _cg_rel(cgroup: str | None) -> str:
    """La ruta de cgroup relativa a la raíz de este sistema (Arx en un contenedor que ve el árbol del host)."""
    from arx.modules import provenance
    path, root = str(cgroup or "").strip("/"), provenance.system_root()
    return path[len(root) + 1:] if root and path.startswith(root + "/") else path


_status_uid, _loginuid = actorkey.status_uid, actorkey.loginuid


def actor_of_pid(pid: int) -> dict | None:
    from arx.modules import containers, privwatch, provenance
    uid = _status_uid(pid)
    if uid is None:
        return None
    full = confinement._cgroup_of(pid) or ""
    cg, lu, box, unit = _cg_rel(full), _loginuid(pid), containers.of_process(pid), provenance.unit_from_cgroup(full)
    kind, who = actorkey.whose(uid, cg, lu, privwatch.origin_of(pid) if uid == 0 else None,
                               str(box.get("id") or box.get("cgroup") or "?") if box else None, unit[1] if unit else None)
    if kind == actorkey.BOX:
        return _actor_container(box, proven=True)
    if kind == actorkey.UNIT:
        return _actor_unit(unit[1], unit[0], proven=True)
    if isinstance(who, str):   # la cuenta desde la que se hizo root
        return _actor_account(name=who, proven=True)
    if who and who in (actorkey.slice_uid(cg), lu):
        return _actor_account(uid=who, cgroup=f"user.slice/user-{who}.slice", proven=True, login=True)
    return _actor_account(uid=who, cgroup=cg, proven=True) if who else _actor_account(uid=0, name="root", proven=True)


def _actor_live(finding: dict) -> list[tuple[int, int]]:
    """[(pid, nacimiento)] de los procesos del hallazgo que siguen siendo los suyos."""
    t = finding.get("target") if isinstance(finding.get("target"), dict) else {}
    exe = str(t.get("exe") or t.get("process") or "")
    known = {str(k): v for k, v in t["births"].items()} if isinstance(t.get("births"), dict) else {}
    pids = [p for p in [*(t.get("pids") or []), t.get("pid")] if isinstance(p, int) and not isinstance(p, bool)]
    listed = finding.get("kind") == "listen_ports" and not pids
    if listed:   # el barrido acaba de verlos escuchando en ese puerto
        pids = [p for p in (finding.get("provenance") or {}).get("pids") or [] if isinstance(p, int)]
    if not pids and finding.get("kind") in ("executables", "processes") and exe.startswith("/"):
        births: dict = {}
        return [(p, births[p]) for p in actuators._pids_for_exe(exe, births)[:ACTOR_PIDS_MAX] if p in births]
    out = []
    for pid in dict.fromkeys(p for p in pids if p > 1):
        want = known.get(str(pid), t.get("start") if pid == t.get("pid") else None)
        now = procsig.birth_of(pid)
        if now is None or (isinstance(want, int) and want != now):
            continue
        if not isinstance(want, int) and not listed and procsig.exe_of(pid) != exe:
            continue   # sin nacimiento que comparar, al menos el mismo programa
        out.append((pid, now))
    return out[:ACTOR_PIDS_MAX]


def _actor_resolve(f: dict) -> dict:
    t = f.get("target") if isinstance(f.get("target"), dict) else {}
    live = _actor_live(f)
    found: dict[str, dict] = {}
    for pid, birth in live:
        a = actor_of_pid(pid)
        if a and procsig.birth_of(pid) == birth:
            found.setdefault(a["key"], a)["pids"].append([pid, birth])
    if found:
        if len(found) == 1:
            return next(iter(found.values()))
        # un programa que corren varias cuentas: ninguna responde sola por él, y el gasto es de quien lo puso ahí
        try:
            owner = os.lstat(str(t.get("exe") or "")).st_uid
        except OSError:
            owner = None
        return {**next((a for a in found.values() if a.get("uid") == owner), next(iter(found.values()))),
                "proven": False}
    return _actor_from_text(t) or _actor_unknown(f)


def _actor_from_text(t: dict) -> dict | None:
    """Sin proceso vivo: lo que el sensor apuntó. Vale para llevar la cuenta, nunca para congelar a nadie."""
    from arx.modules import containers, provenance
    box = t.get("container") if isinstance(t.get("container"), dict) else None
    cg = str((box or {}).get("cgroup") or t.get("cgroup") or "")
    if (m := _USER_SLICE_RE.match(_cg_rel(cg))):
        return _actor_account(uid=int(m.group(1)), login=True)
    if box or (box := containers.identify(cg)):
        return _actor_container(box)
    uid = t.get("uid")
    if isinstance(uid, (int, str)) and not isinstance(uid, bool) and str(uid).isdigit() and int(uid):
        return _actor_account(uid=int(uid))
    user = str(t.get("user") or "").partition("@")[0]
    if user and user != "root":
        return _actor_account(name=user)
    if t.get("unit") or (unit := provenance.unit_from_cgroup(cg)):
        return _actor_unit(str(t.get("unit") or unit[1]))
    for path in (t.get("path"), t.get("exe"), t.get("file")):
        if isinstance(path, str) and path.startswith("/"):
            try:
                owner = os.lstat(path).st_uid
            except OSError:
                continue
            if owner:
                return _actor_account(uid=owner)
    return _actor_account(uid=0, name="root") if user == "root" else None


def actor_text(a: dict) -> str:
    """Cómo se nombra en un aviso."""
    if a["type"] == "container":
        return tr("container {name}", name=a["name"])
    if a["type"] == "unit":
        return tr("the service {name}", name=a["name"])
    if a["type"] == "unknown":
        return tr("an unknown origin")
    return tr("account {name}", name=a["name"])


def actor_key_text(k: str) -> str:
    kind, _, name = str(k or ACTOR_UNKNOWN).partition(":")
    return actor_text({"type": {"user": "account", "unit": "unit", "container": "container"}.get(kind, "unknown"),
                       "name": name or ACTOR_UNKNOWN})


# ── la contención de un actor que agotó su cupo ──────────────────────────────
def clear_harm(finding: dict) -> bool:
    """¿Señales inequívocas de ataque (no solo «corre desde /tmp»)? Solo con ellas se congela al actor entero."""
    return policy._hold_worthy(finding, {"tool": "sigstop"}) or \
        (policy.unequivocal(finding) and finding.get("sev") in ("high", "crit"))


def _actor_fp(a: dict, net: bool = False) -> str:
    return policy.fingerprint({"fp_key": f"actor{'_net' if net else ''}|{a['key']}"})


def actor_covering(finding: dict, now=None) -> dict | None:
    """La contención de actor que ya tiene TODOS los procesos vivos de este hallazgo, o None."""
    recs = [b for b in blocking._blocks_for_reading() if b.get("actor") and not b.get("intent")]
    if not recs:
        return None
    live = _actor_live(finding)
    if not live:
        return None
    now = now or _base._now()
    recs = [b for b in recs if not ((exp := _base._parse_dt(b.get("expires_at"))) and exp <= now)]
    a = actor_of(finding)
    for b in recs:
        rv = b.get("revert") or {}
        if rv.get("tool") == "ctr_freeze" and a["type"] == "container" and rv.get("cgroup") == a.get("cgroup"):
            return b
    held = _held_pids(recs)
    # con señales claras de daño, estar en una sesión congelada (que se suelta a su hora) no basta: se retiene él mismo
    scopes = {} if policy._hold_worthy(finding, {"tool": "sigstop"}) else {
        s: b for b in recs for s in _scope_paths(b.get("revert") or {})}
    hits = [held.get(x) or scopes.get(confinement._cgroup_of(x[0])) for x in live]
    return hits[0] if all(hits) else None


def _held_pids(recs: list[dict]) -> dict[tuple, dict]:
    """{(pid, nacimiento): su contención} de lo que está parado."""
    return {(p, (rv.get("births") or {}).get(str(p))): b for b in recs
            if isinstance(rv := b.get("revert"), dict) and rv.get("tool") == "sigstop" for p in rv.get("pids") or []}


def _scope_paths(rv: dict) -> list[str]:
    """Los scopes de una reversión: rutas (`acct_freeze`) o entradas con la suya (`confine`)."""
    paths = [s.get("path") if isinstance(s, dict) else s for s in rv.get("scopes") or []]
    return [p for p in paths if isinstance(p, str) and p]


def _held_alone(finding: dict) -> dict | None:
    """La contención propia (no la del actor) que ya tiene parados TODOS los procesos vivos de este hallazgo."""
    live = _actor_live(finding)
    held = _held_pids([b for b in blocking._load_blocks() if not b.get("actor") and not b.get("intent")])
    hits = [held.get(x) for x in live]
    return hits[0] if hits and all(hits) else None


def _member(finding: dict, rv: dict | None = None, a: dict | None = None) -> dict:
    """Lo que una contención recuerda de cada hallazgo que reúne: su comportamiento, la huella de su aviso, de quién es,
    sus procesos y, de lo que va sin red, su parte (`rv`: lo que acaba de registrar el respondedor)."""
    a, rv = a or actor_of(finding), rv or {}
    births = rv.get("births") if isinstance(rv.get("births"), dict) else {}
    procs = [[p, births[str(p)]] for p in rv.get("pids") or [] if str(p) in births] or _procs_of(finding, a)
    part = {"scopes": _scope_paths(rv), "units": [u.get("path") for u in rv.get("units") or [] if isinstance(u, dict)],
            "stopped": list(rv.get("stopped") or []), "frozen_cgroups": list(rv.get("frozen_cgroups") or [])} \
        if rv.get("tool") == "confine" else None
    return {k: v for k, v in (("bfp", blocking._bfp(finding)), ("fp", policy.fingerprint(finding)), ("who", a["key"]),
                              ("kind", finding.get("kind")), ("sev", finding.get("sev")), ("procs", procs),
                              ("part", part), ("detail", str(finding.get("detail") or "")[:200])) if v}


def _procs_of(finding: dict, a: dict) -> list[list[int]]:
    return [list(x) for x in a.get("pids") or _actor_live(finding)]


def _add_member(b: dict, m: dict) -> bool:
    """Añade `m`, o junta sus procesos con los que ya tenía. False si no cambia nada."""
    also = b.get("also") or []
    if not m.get("bfp"):
        return False
    old = next((x for x in also if (x.get("bfp"), x.get("fp")) == (m["bfp"], m.get("fp"))), None)
    if old is None:
        if len(also) >= MEMBERS_MAX:
            return False
        b["also"] = [*also, m]
        return True
    new = dict(old)
    if m.get("cause"):
        new["cause"] = True
    new["procs"] = [list(p) for p in dict.fromkeys(tuple(p) for p in [*(old.get("procs") or []), *(m.get("procs") or [])])
                    ][-4 * ACTOR_PIDS_MAX:]
    if m.get("part"):
        new["part"] = {k: list(dict.fromkeys([*((old.get("part") or {}).get(k) or []), *v])) for k, v in m["part"].items()}
    if new == {"procs": [], **old}:
        return False
    b["also"] = [new if x is old else x for x in also]
    return True


def released_by_you(finding: dict, a: dict | None = None) -> dict | None:
    """¿Soltaste hoy la contención de su actor con esto mismo dentro? Con señales inequívocas de ataque, solo si son los
    mismos procesos."""
    from arx.ai import decisions
    a = a or actor_of(finding)
    try:
        return decisions.released(a["key"], blocking._bfp(finding), finding.get("sev"), _procs_of(finding, a),
                                  exact=clear_harm(finding))
    except Exception as _err:  # noqa: BLE001 - sin memoria legible se actúa como siempre
        vitals.swallowed("response.released_by_you", _err)
        return None


def join_covering(blk: dict, finding: dict) -> None:
    """Un hallazgo cuyos procesos ya están en `blk` pasa a ser parte de ella: quien la suelte suelta también este
    comportamiento, y si trae señales claras de daño lo parado ya no se suelta por el reloj."""
    m, hold = _member(finding), policy._hold_worthy(finding, blk.get("revert") or {})
    if not _add_member(dict(blk), m) and (blk.get("hold") or not hold):
        return   # ya está: en cada barrido se vuelve a ver
    with config.locked():
        blocks = blocking._load_blocks()
        done = False
        for b in blocks:
            if b.get("fp") == blk.get("fp") and b.get("revert") == blk.get("revert") and not b.get("intent"):
                done |= _add_member(b, m)
                if hold and not b.get("hold"):
                    b["hold"] = done = True
        if done:
            blocking._save_blocks(blocks)


def _unit_confined(unit: str) -> bool:
    return bool(unit) and any(
        isinstance(b.get("revert"), dict) and b["revert"].get("tool") == "confine" and not b.get("intent")
        and any(isinstance(u, dict) and u.get("unit") == unit for u in b["revert"].get("units") or [])
        for b in blocking._load_blocks())


def contain_actor(finding: dict, cfg: dict | None = None, now=None) -> tuple[str, dict | None] | None:
    """Lo que toca hacer con un hallazgo de un actor que ya agotó su cupo: (estado, reversión), o None si solo se
    observa (no se sabe quién es, o es un puerto nuevo sin señales de daño). Lo que se contiene por el fichero o la unidad
    no necesita saber de quién es. Con el techo del servidor lleno, quien la llama pide antes señales inequívocas."""
    a = actor_of(finding)
    kind = finding.get("kind")
    t = finding.get("target") if isinstance(finding.get("target"), dict) else {}
    if kind in _UNIT_KINDS and _unit_confined(str(t.get("unit") or "")):
        return tr("already contained: {who} has no outbound network", who=tr("the service {name}", name=t["unit"])), None
    if kind in _FILE_KINDS or kind in _UNIT_KINDS or kind == "canary":
        return tier1._execute_tier1(finding, cfg)
    if a["type"] == "unknown":
        return None
    if (own := _held_alone(finding)):   # no se mete dos veces: soltar lo del actor no lo toca, y soltar lo suyo lo suelta
        join_covering(own, finding)
        status, revert, work = tr("already contained by itself (arx undo {fp})", fp=own.get("fp")), None, None
    else:
        work = _actor_work(finding, a, kind)
        if work is None:
            return None
        status, revert = tier1._execute_tier1(work, cfg)
    if revert:
        _actor_fold(work, finding, a, now)
        status = tr("{who}: added to one single containment of its own (arx undo {fp}; only this: arx undo {own}) · {done}",
                    who=actor_text(a), fp=_actor_fp(a, revert.get("tool") == "confine"), own=policy.fingerprint(finding),
                    done=status)
    whole = _freeze_actor(a, [finding], cfg, now) if clear_harm(finding) else None
    return (f"{status} · {whole}" if whole else status), revert


def _actor_work(finding: dict, a: dict, kind) -> dict | None:
    """El mismo hallazgo, para el mismo respondedor de siempre (con sus comprobaciones y su evidencia), con huella propia
    para juntar después lo que registre."""
    work = {k: v for k, v in finding.items() if k not in ("set", "item")}
    work["fp_key"] = f"actor|{a['key']}|{policy.fingerprint(finding)}"
    if kind == "listen_ports":
        pid, birth = (a["pids"] or [[None, None]])[0]
        exe = procsig.exe_of(pid) if pid else None
        harm = _port_harm(finding, a, exe, pid, birth) if exe else []
        if not harm:
            return None   # un servicio que abre muchos (FTP pasivo, medios): se avisa, y los demás siguen con su cupo
        work.update(kind="processes", harm=harm, target={"exe": exe, "pids": [pid], "births": {str(pid): birth}})
    elif kind in ("executables", "processes") and not _has_pids(finding) and a["pids"]:
        # los procesos concretos que se atribuyeron, no «todos los de ese programa»
        work["target"] = {**(finding.get("target") or {}), "pids": [p for p, _b in a["pids"]],
                          "births": {str(p): b for p, b in a["pids"]}}
    return work


def _port_harm(finding: dict, a: dict, exe: str, pid: int, birth: int) -> list[str]:
    """Por qué parar a quien escucha, cuando su actor ya abrió más puertos de los que caben en su cupo."""
    from arx.modules import admins, provenance
    harm = list(finding.get("harm") or []) or provenance.harm_signals(exe, [pid], finding, {pid: birth})
    if not harm and a["type"] == "account" and admins.account_is_admin(a["name"], a.get("uid")) is False:
        harm = [tr("an ordinary account opening one port after another")]
    return harm


def _has_pids(finding: dict) -> bool:
    t = finding.get("target") or {}
    return bool(t.get("pids")) or isinstance(t.get("pid"), int)


def _same_alive(pid, birth) -> bool:
    now = procsig.birth_of(pid) if isinstance(pid, int) else None
    return now is not None and (birth is None or now == birth)


def _actor_fold(work: dict, finding: dict, a: dict, now=None, rest: bool = False) -> None:
    """Junta en la contención del actor lo que el respondedor acaba de registrar: una sola entrada con sus procesos
    parados y otra con los que siguen sin red. Lo que no es de sus procesos (el corte de un canal) queda como estaba.
    `rest`: lo demás de una cuenta congelada entera, aparte: se suelta a su hora aunque lo señalado siga retenido."""
    wfp, own = policy.fingerprint(work), policy.fingerprint(finding)
    with config.locked():
        blocks = blocking._load_blocks()
        keep = [b for b in blocks if b.get("fp") != wfp or b.get("intent")]
        for b in [b for b in blocks if b.get("fp") == wfp and not b.get("intent")]:
            rv = b.get("revert") if isinstance(b.get("revert"), dict) else {}
            tool = rv.get("tool")
            if tool == "sigstop" and not rv.get("births"):   # un contenedor: con el nacimiento que se vio al atribuirlo
                rv["births"] = {str(p): n for p, n in a["pids"] if p in (rv.get("pids") or [])}
            if tool not in ("sigstop", "confine") or (tool == "sigstop" and not all(
                    str(p) in (rv.get("births") or {}) for p in rv.get("pids") or [])):
                b.update(fp=own, detail=finding.get("detail"))
                keep.append(b)
                continue
            net = tool == "confine"
            base = next((x for x in keep if x.get("actor") == a["key"] and x.get("fp") == _actor_fp(a, net)
                         and (x.get("revert") or {}).get("tool") == tool and bool(x.get("rest")) == rest), None)
            n = len(rv.get("pids") or []) or len(set(rv.get("stopped") or []) | {s.get("pid") for s in rv.get("scopes") or []})
            if base is None:
                b.update(fp=_actor_fp(a, net), actor=a["key"], n=n, fp_key=f"actor{'_net' if net else ''}|{a['key']}",
                         **({"rest": True} if rest else {}))
                base = b
                keep.append(b)
            else:
                base["revert"] = _join_confine(base["revert"], rv) if net else _join_stopped(base["revert"], rv)
                base["n"] = int(base.get("n") or 0) + n
                if b.get("hold"):
                    base["hold"] = True
                if base.get("expires_at") and b.get("expires_at") and not rest:
                    for k in ("expires_at", "exp_o"):
                        if b.get(k) is not None:
                            base[k] = b[k]
            if not rest:
                _add_member(base, _member(finding, rv, a))
            base["detail"] = tr("{who}: {n} process(es) contained together", who=actor_text(a), n=base["n"])
        blocking._save_blocks(keep)


def _join_stopped(old: dict, new: dict) -> dict:
    births = {**(old.get("births") or {}), **(new.get("births") or {})}
    pids = [p for p in dict.fromkeys([*(old.get("pids") or []), *(new.get("pids") or [])])
            if _same_alive(p, births.get(str(p)))]
    births = {str(p): births[str(p)] for p in pids if str(p) in births}
    cells = []
    for c in dict.fromkeys([*(old.get("frozen") or []), *(new.get("frozen") or [])]):
        if freezer._cell_procs(c):
            cells.append(c)
        else:
            freezer._drop_cell(c)   # terminó lo que tenía dentro
    origins = {k: v for k, v in {**(old.get("origins") or {}), **(new.get("origins") or {})}.items() if k in births}
    out = {**old, "pids": pids, "births": births, "pid_only": True}
    for k, v in (("frozen", cells), ("origins", origins)):
        out.pop(k, None)
        if v:
            out[k] = v
    return out


def _join_confine(old: dict, new: dict) -> dict:
    out = {**old, "pid_only": True}
    exes: dict = {}
    for rv in (old, new):
        exes.update({str(p): rv.get("exe") for p in rv.get("stopped") or [] if rv.get("exe")})
        exes.update({str(k): v for k, v in (rv.get("stopped_exes") or {}).items()})
    for k in ("units", "scopes"):
        seen = {repr(e.get("path")): e for rv in (old, new) for e in rv.get(k) or [] if isinstance(e, dict)}
        out[k] = [e for e in seen.values() if k == "units" or _same_alive(e.get("pid"), None)]
    out["stopped"] = [p for p in dict.fromkeys([*(old.get("stopped") or []), *(new.get("stopped") or [])])
                      if _same_alive(p, None)]
    out["stopped_exes"] = {str(p): exes[str(p)] for p in out["stopped"] if str(p) in exes}
    out["frozen_cgroups"] = [c for c in dict.fromkeys([*(old.get("frozen_cgroups") or []),
                                                       *(new.get("frozen_cgroups") or [])])
                             if os.path.isdir(f"{freezer._cgfs()}/{c}")]
    return out


# ── el actor entero ──────────────────────────────────────────────────────────
def _freeze_finding(a: dict) -> dict:
    target = {"container": a["box"]} if a["type"] == "container" else {"user": a["name"], "uid": a.get("uid")}
    return {"kind": "actor_frozen", "sev": "high", "target": target, "fp_key": f"actor|{a['key']}",
            "detail": tr("{who} frozen whole: clear signs of an attack", who=actor_text(a))}


def _actor_mark(fp: str, a: dict, causes: list[dict]) -> None:
    members = [{**_member(c, a=a), "cause": True} for c in causes]
    with config.locked():
        blocks, changed = blocking._load_blocks(), False
        for b in blocks:
            if b.get("fp") == fp and not b.get("intent"):
                changed |= b.get("actor") != a["key"]
                b["actor"] = a["key"]
                if (b.get("revert") or {}).get("tool") in _WHOLE:
                    changed |= any([_add_member(b, m) for m in members])
        if changed:
            blocking._save_blocks(blocks)


def _actor_oob(a: dict, cfg: dict | None) -> bool:
    names = {str(a.get("name") or ""), str(a.get("uid") or "")}
    if a["type"] == "container":
        from arx.modules import containers
        box = {**(containers._summary(str(a["box"].get("id") or "")) or {}), **a["box"]}
        names |= {str(box.get(k) or "").lstrip("/") for k in ("name", "image", "id")}
    return any(t in names for t in policy._out_of_bounds(cfg if cfg is not None else config.load_config()))


def why_not_whole(a: dict, cfg: dict | None = None) -> str | None:
    """Por qué a este actor no se le congela entero (None: se puede)."""
    from arx.modules import admins
    if not a.get("proven"):
        return tr("its processes are not all from one single origin")
    if _actor_oob(a, cfg):
        return tr("marked out-of-bounds")
    if a["type"] == "container":
        if a["box"].get("runtime") not in ("docker", "podman", "nerdctl"):
            return tr("whoever runs this container would restart it frozen")
        return None if _runs_the_container(a) else tr("it is not the account that runs the container")
    uid = a.get("uid")
    if a["type"] != "account" or not isinstance(uid, int) or uid < ACTOR_UID_MIN:
        return tr("a service keeps running: only its flagged processes are stopped")
    if admins.account_is_admin(a["name"], uid) is not False:
        return tr("it administers this server")
    mine = _USER_SLICE_RE.match(_cg_rel(confinement._cgroup_of(os.getpid())))
    if mine and int(mine.group(1)) == uid:
        return tr("Arx itself runs in one of its sessions")
    if _operator_inside(uid):
        return tr("someone who administers this server has a session open in it")
    return None


def _runs_the_container(a: dict) -> bool:
    procs = [(procsig.birth_of(p), p) for p in freezer._cgroup_procs(a["cgroup"])]
    first = min((x for x in procs if x[0] is not None), default=None)
    init = _status_uid(first[1]) if first else None
    uids = {_status_uid(p) for p, b in a["pids"] if _same_alive(p, b)}
    return bool(uids) and init is not None and all(u in (0, init) for u in uids)


def _slice_pids(uid: int) -> list[int]:
    out: list[int] = []
    tree = freezer._cgfs()
    base = f"{tree}/{_slice_path(uid)}"
    for d, _dirs, files in fswalk.tree(base):      # por niveles: sus sesiones, antes que lo que cuelgue de ellas
        if "cgroup.procs" in files:
            out += freezer._cgroup_procs(d[len(tree) + 1:])
    return out


def _slice_path(uid: int) -> str:
    from arx.modules import provenance
    root = provenance.system_root()
    return f"{root + '/' if root else ''}user.slice/user-{int(uid)}.slice"


def _operator_inside(uid: int) -> bool:
    """¿Hay en su porción alguien que administra? Una sesión que se hizo root autenticándose, o un proceso de otra
    cuenta que administra (o de la que no se sabe)."""
    from arx.modules import admins, privwatch
    for pid in _slice_pids(uid):
        lu = _loginuid(pid)
        if privwatch.admin_session(pid):
            return True
        if lu is not None and lu != uid:
            if admins.account_is_admin(_actor_account(uid=lu)["name"], lu) is not False:   # root, siempre
                return True
    return False


_WHOLE = ("acct_freeze", "ctr_freeze")


def _freeze_actor(a: dict, causes: list[dict], cfg: dict | None, now=None) -> str | None:
    """Congela al actor entero si se puede; la frase para el estado. `causes`: los hallazgos por los que se hace, que
    quedan apuntados con ella (si la sueltas, solo algo distinto lo vuelve a congelar ese día)."""
    if not _base._is_linux_root():
        return None
    f = _freeze_finding(a)
    fp = policy.fingerprint(f)
    if any(b.get("fp") == fp and not b.get("intent") and (b.get("revert") or {}).get("tool") in _WHOLE
           for b in blocking._load_blocks()):
        _actor_mark(fp, a, causes)
        return None
    if causes and all(released_by_you(c, a) for c in causes):
        return tr("you already released {who} whole today, with this in it: only its flagged processes", who=actor_text(a))
    if (why := why_not_whole(a, cfg)):
        return tr("{who} is not frozen whole: {why}", who=actor_text(a), why=why)
    if a["type"] == "container":
        done = actuators._freeze_whole(f, a["cgroup"], a["box"])
    else:
        done = _freeze_account(f, a, now)
    if not done:
        return tr("{who} could not be frozen whole", who=actor_text(a))
    _actor_mark(fp, a, causes)
    _base.record({"kind": "actor_frozen", "sev": "high", "detail": f["detail"], "actor": a["key"], "fp": fp})
    return tr("{who} frozen whole for {m} min (arx undo {fp} releases it)", who=actor_text(a), m=_base.DEFAULT_TTL_MIN, fp=fp)


def _freeze_account(f: dict, a: dict, now=None) -> bool:
    """Las sesiones abiertas de la cuenta (su scope congelado: no lo deshace una señal suya) y todo lo demás que corre con
    su sesión de entrada: su gestor de usuario, una tarea de cron (a una celda congelada de Arx)."""
    uid = a["uid"]
    scopes, done = freezer._session_scopes(_slice_path(uid)), []
    if scopes:
        with intents._write_ahead(f, {"tool": "acct_freeze", "user": a["name"], "uid": uid, "scopes": scopes}) as w:
            done = [p for p in scopes if w.ok and freezer._freeze_scope(p, uid, True)]
            if done:
                w.commit({**w.revert, "scopes": done})
    return _hold_rest(f, a, now) or bool(done)


def _hold_rest(f: dict, a: dict, now=None) -> bool:
    """Lo de la cuenta que no está en una sesión congelada, a la contención del actor. True si había algo."""
    known = {(p, (b["revert"].get("births") or {}).get(str(p))) for b in blocking._load_blocks()
             if b.get("actor") == a["key"] and b.get("rest") for p in b["revert"].get("pids") or []}
    # lo que ya se paró sigue parado (sin congelador, por su estado); si alguien lo reanudó, otra vez
    rest = [x for x in _rest_of(a["uid"]) if x not in known or actuators._proc_state(x[0]) in ("R", "S", "D")]
    if not rest:
        return False
    births = {str(p): b for p, b in rest}
    rv = {"tool": "sigstop", "exe": procsig.exe_of(rest[0][0]) or "/", "pids": [p for p, _b in rest], "births": births,
          "pid_only": True}
    work = {**f, "kind": "processes", "fp_key": f"actor|{a['key']}|rest"}
    with intents._write_ahead(work, rv) as w:
        stopped = [p for p, b in rest if w.ok and _base._signal(p, signal.SIGSTOP, birth=b)]
        if not stopped:
            return False
        rv = {**rv, "pids": stopped, "births": {str(p): births[str(p)] for p in stopped}}
        freezer._freeze_held(rv)
        w.commit(rv)
    _actor_fold(work, f, a, now, rest=True)
    return True


def _rest_of(uid: int) -> list[tuple[int, int]]:
    """Los procesos con la sesión de entrada de esa cuenta y su uid que no están ya en una sesión congelada ni en una celda
    de Arx (su `systemd --user` y lo que lance, sus tareas de cron). Aquí no se espera a saber si algo es un servicio de Arx
    (actuators._spared): ninguno lleva la cuenta ni la sesión de entrada de nadie."""
    from arx.modules import proctable
    out = []
    for pid in proctable.pids():
        if _loginuid(pid) != uid or _status_uid(pid) != uid:
            continue
        cg, birth = confinement._cgroup_of(pid) or "", procsig.birth_of(pid)
        if birth is None or f"{confinement._CONFINE_SLICE}/" in f"/{cg}/" or freezer._cgroup_frozen(cg) \
                or actuators._is_own_process(pid) or policy.protected_daemon(None, pid):
            continue
        out.append((pid, birth))
        if len(out) >= 512:
            break
    return out


def extend_frozen_accounts(now=None) -> int:
    """En cada vuelta del guardián: lo que una cuenta congelada haya abierto después (otra sesión, otra tarea) entra en la
    misma contención. Devuelve cuántas cuentas crecieron."""
    if not _base._is_linux_root():
        return 0
    n = 0
    for b in [b for b in blocking._load_blocks() if not b.get("intent") and b.get("actor")
              and (b.get("revert") or {}).get("tool") == "acct_freeze"]:
        rv, uid = b["revert"], b["revert"].get("uid")
        exp = _base._parse_dt(b.get("expires_at"))
        if not isinstance(uid, int) or (exp and exp <= (now or _base._now())) or _operator_inside(uid):
            continue
        new = [p for p in freezer._session_scopes(_slice_path(uid))
               if p not in (rv.get("scopes") or []) and freezer._freeze_scope(p, uid, True)]
        if new:
            with config.locked():
                blocks = blocking._load_blocks()
                for x in blocks:
                    if x.get("fp") == b.get("fp") and (x.get("revert") or {}).get("tool") == "acct_freeze":
                        x["revert"]["scopes"] = list(dict.fromkeys([*(x["revert"].get("scopes") or []), *new]))
                blocking._save_blocks(blocks)
        a = {**_actor_account(uid=uid, name=str(rv.get("user")), login=True), "proven": True}
        grew = _hold_rest(_freeze_finding(a), a, now)
        n += bool(new or grew)
    return n


def thaw_account(user: str) -> str | None:
    """Suelta las sesiones congeladas de una cuenta y lo demás suyo que se paró con ellas (al desbloquearla): sus procesos
    señalados siguen retenidos."""
    from arx.ai import decisions
    with config.locked():
        blocks = blocking._load_blocks()
        mine = [b for b in blocks if not b.get("intent") and (
            (b.get("revert") or {}).get("tool") == "acct_freeze" and b["revert"].get("user") == user
            or b.get("rest") and b.get("actor") == f"user:{user}")]
        done = [(b, d) for b in mine if (d := actuators._apply_revert(b["revert"]))]
        if done:
            gone = [b for b, _d in done]
            blocking._save_blocks([b for b in blocks if b not in gone])
            decisions.record_released([m for b in gone for m in b.get("also") or []], "unlock")
    return next((d for b, d in done if not b.get("rest")), None)


# ── soltar solo una cosa de las que reúne ────────────────────────────────────
def release_member(ref: str) -> tuple[bool, str] | None:
    """Suelta lo de UN aviso (por su huella) de la contención de su actor: sus procesos, y la congelación entera si era lo
    único que la causaba; lo demás sigue contenido. None si ninguna contención de actor lo reúne. Lo que nombras tú se
    recuerda como cualquier otra cosa que deshaces."""
    if len(ref) < 6:
        return None
    with config.locked():
        blocks = blocking._load_blocks()
        named = {m["fp"]: m for b in blocks if b.get("actor") and not b.get("intent") for m in b.get("also") or []
                 if str(m.get("fp") or "").startswith(ref)}
        if not named:
            return None
        if len(named) > 1:
            return False, tr("several actions match {q}: be more specific", q=ref)
        (fp, m), = named.items()
        keep, done, failed, whole = [], [], 0, None
        for b in blocks:
            mine = [x for x in b.get("also") or [] if x.get("fp") == fp] if b.get("actor") and not b.get("intent") else []
            if not mine:
                keep.append(b)
                continue
            others = [x for x in b["also"] if x.get("fp") != fp]
            rv = b["revert"]
            if rv.get("tool") in _WHOLE and not (mine[0].get("cause") and not any(x.get("cause") for x in others)):
                whole, go = b, None                                        # congelado entero por otra cosa
            elif not others or rv.get("tool") in _WHOLE:
                go = rv
            else:
                go = _part_of(rv, mine[0], others)
            if go and not (d := actuators._apply_revert(go)):
                failed += 1
                keep.append(b)
                continue
            if go:
                done.append(d)
            if go is not rv:
                keep.append({**b, "also": others, "revert": _without(rv, go) if go else rv})
        if rests := [b for b in keep if b.get("rest") and b.get("actor") == m.get("who")]:
            if not any(b.get("actor") == m.get("who") and (b.get("revert") or {}).get("tool") in _WHOLE for b in keep):
                for b in rests:   # se paró al congelar la cuenta entera, que ya no lo está
                    if d := actuators._apply_revert(b["revert"]):
                        keep.remove(b)
                        done.append(d)
        blocking._save_blocks(keep)
        blocking._note_reverted([{k: v for k, v in m.items() if k != "who"}], "undo")
    if failed and not done:
        return False, tr("the revert of that block is not valid: it stays in force")
    _base.record({"kind": "block_lifted", "detail": m.get("detail"), "by": "operator", "reverted": done,
                  **blocking.reverted_kinds([m])})
    msg = tr("released: {detail}", detail=m.get("detail")) if done else \
        tr("noted: {detail}. Its processes are also part of something else, and stay contained", detail=m.get("detail"))
    if whole:
        msg += tr(" · {who} stays frozen whole because of something else: arx undo {fp} releases it",
                  who=actor_key_text(whole.get("actor")), fp=str(whole.get("fp"))[:10])
    return True, msg


def _part_of(rv: dict, m: dict, others: list[dict]) -> dict | None:
    """La parte de la reversión que es solo de `m` (lo que también sea de otro sigue), o None si no hay."""
    if rv.get("tool") == "confine":
        part = m.get("part") or {}
        shared = {k: {x for o in others for x in (o.get("part") or {}).get(k) or []} for k in part}
        mine = {k: [x for x in v if x not in shared[k]] for k, v in part.items()}
        out = {**{k: v for k, v in rv.items() if k != "templates"}, "units": [u for u in rv.get("units") or [] if u.get("path") in mine.get("units", ())],
               "scopes": [s for s in rv.get("scopes") or [] if s.get("path") in mine.get("scopes", ())],
               "stopped": [p for p in rv.get("stopped") or [] if p in mine.get("stopped", ())],
               "frozen_cgroups": [c for c in rv.get("frozen_cgroups") or [] if c in mine.get("frozen_cgroups", ())]}
        return out if any(out[k] for k in part) else None
    kept = {tuple(p) for o in others for p in o.get("procs") or []}
    births = rv.get("births") or {}
    go = [p for p, b in m.get("procs") or [] if p in (rv.get("pids") or []) and births.get(str(p)) == b and (p, b) not in kept]
    if not go:
        return None
    cells = [c for c in rv.get("frozen") or [] if set(freezer._cell_procs(c)) & set(go)]
    return {**rv, "pids": go, "births": {str(p): births[str(p)] for p in go},
            "origins": {k: v for k, v in (rv.get("origins") or {}).items() if int(k) in go}, "frozen": cells,
            "shared": [c for c in cells if set(freezer._cell_procs(c)) - set(go)]}


def _without(rv: dict, go: dict) -> dict:
    if rv.get("tool") == "confine":
        out = {**rv, **{k: [x for x in rv.get(k) or [] if x not in (go.get(k) or [])]
                        for k in ("units", "scopes", "stopped", "frozen_cgroups")}}
        return {**out, "stopped_exes": {k: v for k, v in (rv.get("stopped_exes") or {}).items() if int(k) in out["stopped"]}}
    return _join_stopped({**rv, "pids": [p for p in rv.get("pids") or [] if p not in go["pids"]]}, {})


def lifted_text(blocks: list[dict]) -> str:
    """Lo más grave que reunían las contenciones de actor que acabas de soltar, para que lo sepas."""
    rank = {"crit": 0, "high": 1}
    seen = {m.get("detail"): m for b in blocks if b.get("actor") for m in b.get("also") or [] if m.get("detail")}
    worst = sorted(seen.values(), key=lambda m: rank.get(m.get("sev"), 2))
    if not worst:
        return ""
    more = tr(" and {n} more", n=len(worst) - 4) if len(worst) > 4 else ""
    return tr(" · it held: {what}. If any of it comes back, new, it is contained again",
              what="; ".join(str(m["detail"]) for m in worst[:4]) + more)


def sweep_frozen_accounts() -> list[dict]:
    """Las sesiones que congeló Arx (su marca en el cgroup) y que ningún bloqueo ni intención nombra: se sueltan."""
    out = []
    base = _slice_path(0).rsplit("/", 1)[0]
    try:
        names = sorted(os.listdir(f"{freezer._cgfs()}/{base}"))
    except OSError:
        return out
    for name in names:
        m = _USER_SLICE_RE.match(f"user.slice/{name}")
        for path in freezer._session_scopes(f"{base}/{name}") if m else ():
            if not freezer._frozen_by_arx(path):
                continue
            with config.locked():
                named = {p for b in blocking._load_blocks() + intents._load_intents()
                         if isinstance(b, dict) and isinstance(b.get("revert"), dict)
                         for p in b["revert"].get("scopes") or [] if isinstance(p, str)}
                if path not in named and freezer._freeze_scope(path, int(m.group(1)), False):
                    out.append({"what": "account", "unit": path.rsplit("/", 1)[-1]})
    return out


def hold_account(user: str, findings: list[dict], cfg: dict | None = None, now=None) -> str:
    """Una intrusión confirmada cuando ya no caben más contenciones de cuentas en la hora: la contención reversible del
    actor (sus procesos señalados y, si se puede, la cuenta entera), en vez de solo esperar. Devuelve lo hecho."""
    a = _actor_account(name=user)
    if a.get("uid") is None:
        return ""
    if isinstance(a["uid"], int) and a["uid"] >= ACTOR_UID_MIN:
        a = {**a, "type": "account", "cgroup": f"user.slice/user-{a['uid']}.slice", "proven": True}
    done = []
    for f in findings[:16]:
        f = dict(f)
        if f.get("kind") not in _base.BRAKE_CLASS and f.get("kind") not in policy.KERNEL_COVER_CONTAIN:
            continue
        f.pop("_actor", None)
        if actor_key(f) != a["key"] or actor_covering(f, now) or policy.protected_reason(f, cfg):
            continue
        if (got := contain_actor(f, cfg, now)) and got[1]:
            done.append(got[0])
    causes = [f for f in findings[:16] if f.get("kind")] or [
        {"kind": "intrusion", "sev": "crit", "detail": tr("intrusion confirmed on {user}", user=user),
         "fp_key": f"intrusion|{user}", "target": {"user": user}}]
    if (w := _freeze_actor(a, causes, cfg, now)):
        done.append(w)
    return " · ".join(dict.fromkeys(done))[:1200]

