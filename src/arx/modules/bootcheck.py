"""0.1.3 (A06) · Lo que arranca el servidor, sellado y vigilado: cuándo se mira, qué se guarda y qué se dice.

`bootscan` abre el initrd, el núcleo, GRUB y la partición EFI y dice de quién es cada fichero; lo hace en un proceso
aparte, dentro del slice de mantenimiento (con su tope de memoria), y solo tras un cambio: entre medias, `stat`.

La primera vez se aprende todo lo que hay. Después, cada cambio se juzga por lo que trae y por su historia: una
transacción de paquetes, o una persona que ejecutó la herramienta que rehace el arranque. Lo que es de un paquete o lo
escribe la herramienta no se dice nunca. Lo nuevo que no lo es pide `arx accept`, y sin historia es grave: se dice antes
del reinicio, con qué fichero es y qué orden lo rehace.

El resumen de cada imagen queda en el registro encadenado (`boot_sealed`) antes que en el estado, y viaja al testigo con
él: el estado solo vale si su raíz es la del registro."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import sys
import threading
import time

from arx import config
from arx.i18n import tr
from arx.modules import bootscan

STATE = "bootcheck.json"
KIND = "boot_sealed"
SET = "boot_content"
CHECK_EVERY_S = 15.0        # entre mirada y mirada (solo stat)
SETTLE_S = 10.0             # una imagen que se acaba de escribir se deja terminar
RETRY_S = 600.0
SCAN_TIMEOUT_S = 1200.0
AUTOMOUNT_EVERY_S = 6 * 3600.0
KNOWN_MAX = 4096
KNOWN_KEEP_S = 400 * 86400.0
SEAL_SCAN_MAX = 64 * 1024 * 1024
SHOWN = 6
TOOLS = ("zstd", "lz4", "grub-mkimage", "grub2-mkimage")
_BOOT = "import sys; sys.path.insert(0, sys.argv[1]); from arx.modules import bootscan; bootscan._serve()"
_MODULE = re.compile(r"\.ko(\.(xz|zst|gz))?$")
_SEV = {1: "info", 2: "med", 3: "high", 4: "crit"}

_lock = threading.RLock()
_run_lock = threading.Lock()
_mem: dict = {"path": None, "st": None, "file": None}
_look: dict = {"at": None, "sigs": None, "wall": None, "retry": 0.0, "mounts": None, "accepted": False, "tries": {}}
_STARTED = time.time()


# ---- el estado y su sello ----------------------------------------------------------------------------------------------

def _path():
    return config.state_dir() / STATE


def _file_sig() -> tuple | None:
    try:
        st = os.stat(_path())
    except OSError:
        return None
    return st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def root_of(st: dict) -> str:
    body = {k: v for k, v in st.items() if k not in ("root", "prev", "sealed_at")}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _empty() -> dict:
    return {"v": 1, "images": {}, "known": {}, "names": [], "open": {}}


def _sane(obj) -> dict | None:
    if not isinstance(obj, dict) or not all(isinstance(obj.get(k), t) for k, t in
                                            (("images", dict), ("known", dict), ("names", list), ("open", dict))):
        return None
    return obj


def _load() -> dict:
    """El estado, o uno vacío la primera vez. El del disco vale si su raíz es la que nombra el registro (la última, o la
    anterior si un corte cayó entre los dos). Si no, `relearn` dice qué resumen tenía cada imagen al sellarla: lo que
    sigue igual se vuelve a aprender, y lo demás se juzga sin nada conocido."""
    from arx.modules import logchain, response
    with _lock:
        if _mem["path"] == str(_path()) and _mem["st"] is not None:
            now = _file_sig()
            if now == _mem["file"]:
                return _mem["st"]
            disk = _sane(config.read_json(_path(), None))
            if disk is None or root_of(disk) != _mem["st"].get("root"):
                _mem["st"] = {**_mem["st"], "tampered": {"at": int(time.time()), "found": (disk or {}).get("root")}}
                _look["accepted"] = True      # que la próxima pasada lo vuelva a escribir, ya
            _mem["file"] = now
            return _mem["st"]
        disk = _sane(config.read_json(_path(), None))
        seal = logchain.last_record(response._incidents_path(), KIND, SEAL_SCAN_MAX)
        if seal is None and disk is None:
            st = _empty()
        elif seal is not None and disk is not None and disk.get("root") in (seal.get("root"), seal.get("prev")) \
                and root_of(disk) == disk["root"]:
            st = disk
        else:
            images = (seal or {}).get("images")
            st = {**_empty(), "relearn": images if isinstance(images, dict) else {},
                  "tampered": {"at": int(time.time()), "found": (disk or {}).get("root")}}
        _mem.update(path=str(_path()), st=st, file=_file_sig())
        return st


def _seal(st: dict, now: float, note: str = "") -> None:
    """Primero el registro, después el fichero: un corte entre los dos deja la raíz anterior, que el registro nombra."""
    from arx.modules import response
    prev = st.get("root")
    st["root"], st["prev"], st["sealed_at"] = root_of(st), prev, int(now)
    images = {p: i["sha256"] for p, i in sorted(st["images"].items())}
    response.record({"kind": KIND, "sev": "info", "root": st["root"], "prev": prev, "images": images, "fp_key": KIND,
                     "detail": tr("what starts this server, sealed: {n} images", n=len(images)) + note})
    with _lock:
        _mem.update(path=str(_path()), st=st)
        config.write_json(_path(), st)
        _mem["file"] = _file_sig()


# ---- cuándo --------------------------------------------------------------------------------------------------------------

def _automounts() -> set[str]:
    """Las carpetas de la partición EFI que systemd monta al entrar en ellas y que ahora no están montadas: mirarlas cada
    pocos segundos las tendría siempre montadas."""
    top: dict[str, str] = {}
    try:
        with open("/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape", newline="\n") as fh:
            for line in fh.read().split("\n"):
                left, _sep, right = line.partition(" - ")
                f = left.split(" ")
                if len(f) > 4 and f[4] in ("/boot", *bootscan.ESP_DIRS):
                    top[f[4]] = right.split(" ", 1)[0]
    except OSError:
        return set()
    return {d for d, kind in top.items() if kind == "autofs"}


def _current(now_m: float) -> tuple[dict, set[str]]:
    """Lo que hay ahora, y las carpetas que esta vez no se miran."""
    away = _automounts()
    if away and (_look["mounts"] is None or now_m - _look["mounts"] >= AUTOMOUNT_EVERY_S):
        _look["mounts"], away = now_m, set()
    return bootscan.boot_set(bootscan.Tree(), tuple(away)), away


def _under(path: str, folders) -> bool:
    return any(path.startswith(d + "/") for d in folders)


def due() -> bool:
    """¿Toca pasada? Una mirada cada CHECK_EVERY_S, y solo si algo cambió, ya se dejó de escribir y nadie sigue con ello
    (un gestor de paquetes o la herramienta que rehace el arranque)."""
    now_m, now = time.monotonic(), time.time()
    if _look["at"] is not None and now_m - _look["at"] < CHECK_EVERY_S:
        return False
    _look["at"] = now_m
    if now_m < _look["retry"]:
        return False
    from arx.modules import bootlock
    if _run_lock.locked() or bootlock._in_container():
        return False
    st = _load()
    what, away = _current(now_m)
    if not what and not st["images"]:
        return False
    sigs = {p: w["sig"] for p, w in what.items()}
    same = sigs == {p: i["sig"] for p, i in st["images"].items() if not _under(p, away)}
    if same and not _look["accepted"] and "relearn" not in st:
        _look["wall"] = now
        return False
    changed = [w["at"] for p, w in what.items() if (st["images"].get(p) or {}).get("sig") != w["sig"]]
    if any(0 <= now - at < SETTLE_S for at in changed):
        return False
    from arx.modules import pkgtx, sessexec
    return not (pkgtx.open_now(now) or any(r["exit"] is None for r in sessexec.boot_runs(now)))


# ---- la historia de un cambio ---------------------------------------------------------------------------------------------

def _pkg_window(t0: float, t1: float) -> bool:
    from arx.modules import pkgdb, pkgtx
    slack = 180.0 if pkgdb.backend() == "rpm" else 5.0
    for ws in pkgtx.windows().values():
        for w in ws:
            end = pkgtx._end(w)
            if w["t0"] - 2 <= t1 and (end is None or t0 <= end + slack):
                return True
    return False


def history(t0: float, t1: float) -> tuple[str, str] | None:
    """Quién explica un cambio hecho entre `t0` y `t1`: («pkg», "") una transacción de paquetes, («tool», quién) una
    persona que ejecutó la herramienta que rehace el arranque, o None."""
    if _pkg_window(t0, t1):
        return "pkg", ""
    from arx.modules import sessexec
    for run in sessexec.boot_runs():
        if run["t"] - 2 <= t1 and (run["exit"] is None or t0 <= run["exit"] + 2):
            return "tool", tr("{tool}, run by uid {uid}", tool=run["exe"].rsplit("/", 1)[-1], uid=run["loginuid"])
    return None


def _watching(at: float) -> bool:
    """¿Estaba Arx mirando qué ejecutan las sesiones cuando cambió?"""
    from arx.modules import execfanwatch, sessexec
    return at > _STARTED + 5 and bool(sessexec.ENABLED[0]) and bool(execfanwatch._state.get("running"))


# ---- el juicio --------------------------------------------------------------------------------------------------------------

def _level(item: dict, how: str | None, watched: bool, names: set[str]) -> int:
    """0 o 1: nada que decir. 2 medio, 3 alto, 4 crítico."""
    v, live = item["v"], item.get("live")
    if how is None:
        level = {"alien": 4, "tampered": 4, "data": 1 if live else 2}.get(v, 3)
        return level if watched else level - 1
    if v == "tampered":
        return 3
    if v == "alien":
        return 2
    if v == "old":
        return 1 if item.get("late") else 2
    if v == "own":
        if how == "pkg" and (live and _pkg_window(live[1], live[1])
                             or _MODULE.search(item["p"]) and bootscan.norm(item["p"]) in names):
            return 1        # lo que hace la propia transacción: un módulo de DKMS, las claves de dropbear
        return 2
    return 1


def _distrusted(img: dict) -> list[dict]:
    """De los paquetes que explican la imagen, los que Arx no da por buenos: lo suyo cuenta como de nadie."""
    if not img["pkgs"]:
        return []
    from arx.modules import pkgdb, pkgseal, rpmtrust
    rpm = pkgdb.backend() == "rpm"
    out = []
    for pkg, seen in img["pkgs"].items():
        if rpm:
            ok = rpmtrust.signed_origin(pkg, installed_only=True)[0]
        else:
            ok = pkgseal.manifest_ok(pkg, f"/var/lib/dpkg/info/{pkg}.md5sums") is not False
        if not ok:
            out.append({"p": seen["p"][0], "id": bootscan.ident(f"<{pkg}>", seen["id"]), "v": "own", "pkg": pkg,
                        "sha": "", "n": 0})
    return out


def says(item: dict) -> str:
    name, pkg = _shown(item["p"]), item.get("pkg")
    v = item["v"]
    if v == "tampered":
        return tr("{file} (not the one from package {pkg})", file=name, pkg=pkg)
    if v == "old":
        return tr("{file} (from another version of its package)", file=name)
    if v == "renamed":
        return tr("{file} (a file of {pkg} under another name)", file=name, pkg=pkg)
    if v == "own" and pkg:
        return tr("{file} (from package {pkg}, which no repository signs)", file=name, pkg=pkg)
    if v == "opaque":
        return tr("{file} (made on this server, and it is not the one its recipe gives)", file=name)
    return tr("{file} (of no package)", file=name)


def _shown(path: str) -> str:
    from arx import fsname
    return fsname.shown(path)


def remake(path: str, kind: str, pkg: str | None = None) -> str:
    """La orden que rehace limpia esa imagen en este servidor."""
    from arx import runcmd
    from arx.modules import pkgdb
    base = path.rsplit("/", 1)[-1]
    ver = shlex.quote(_shown(re.sub(r"\.img$", "", base.partition("-")[2]))).replace("''", "")   # es una orden: se copia
    rpm = pkgdb.backend() == "rpm"
    if kind == "initrd":
        if runcmd.tool("update-initramfs"):
            return f"update-initramfs -u -k {ver or 'all'}"
        return f"dracut -f --kver {ver}" if ver else "dracut -f --regenerate-all"
    if kind == "grubcfg":
        return "update-grub" if runcmd.tool("update-grub") else f"grub2-mkconfig -o {shlex.quote(_shown(path))}"
    if kind == "kernel":
        name = pkg or ("kernel-core-" if rpm else "linux-image-") + ver
    elif rpm:
        name = pkg or "'grub2-efi*' 'shim*'"
    elif not pkg:
        return "grub-install && update-grub"
    else:
        name = pkg
    if rpm:
        return f"dnf reinstall {name}"
    return f"apt-get install --reinstall {name}" + ("" if kind == "kernel" else " && grub-install")


def judge(path: str, img: dict, how: tuple[str, str] | None, watched: bool, st: dict, links: bool) -> dict | None:
    """El hallazgo de una imagen que cambió, con lo que hay que aceptar dentro (`ids`), o None."""
    known, names = st["known"], set(st["names"])
    before = (st["open"].get(path) or {}).get("levels") or {}
    who = how[0] if how else None
    levels, fresh = {}, []
    if img["error"]:
        ident = bootscan.ident(path, img["sha256"])
        if ident not in known and (who is None or ident in before):
            levels[ident] = max(before.get(ident, 0), 3 if watched else 2)
    for item in [*img["items"], *_distrusted(img)]:
        if item["id"] in known:
            continue
        level = max(_level(item, who, watched, names), before.get(item["id"], 0))
        if level >= 2:
            levels[item["id"]] = level
            fresh.append((level, item))
    if links and who is None and watched and not levels and not img["error"]:
        ident = "links " + img["links"][:24]
        if ident not in known:
            levels[ident] = 2
    if not levels:
        return None
    fresh.sort(key=lambda x: (-x[0], x[1]["p"]))
    what = ", ".join(says(i) for _l, i in fresh[:SHOWN]) + (
        " " + tr("and {n} more", n=len(fresh) - SHOWN) if len(fresh) > SHOWN else "")
    fix = remake(path, img["t"], next((i["pkg"] for _l, i in fresh if i.get("pkg") and i["v"] == "tampered"), None))
    kind = "boot_content_foreign" if any(i["v"] in ("alien", "tampered") for _l, i in fresh) else \
        "boot_content_new" if fresh or not img["error"] else "boot_unreadable"
    if kind == "boot_unreadable":
        text = tr("{path} changed and cannot be read inside ({why}): no package update and nobody's rebuild explains "
                  "it", path=_shown(path), why=img["error"])
    elif not fresh:
        text = tr("the links inside {path} changed, and no package update and nobody's rebuild explains it",
                  path=_shown(path))
    elif how is None:
        text = tr("{path}, which starts this server, changed without a package update or anyone rebuilding it: {what}",
                  path=_shown(path), what=what)
    elif who == "first":
        text = tr("{path}, which starts this server, has files that are not the ones of their packages: {what}",
                  path=_shown(path), what=what)
    elif who == "pkg":
        text = tr("{path}, which starts this server, was rebuilt in a package update and has something new: {what}",
                  path=_shown(path), what=what)
    else:
        text = tr("{path}, which starts this server, was rebuilt ({who}) and has something new: {what}",
                  path=_shown(path), who=how[1], what=what)
    # lo mismo en varias imágenes (un gancho, en cada núcleo instalado) es una sola cosa que aceptar
    item = "boot|" + hashlib.sha256(os.fsencode("\n".join([kind, str(max(levels.values())), *sorted(levels)]))
                                    ).hexdigest()[:16]
    return {"levels": levels, "finding": {
        "sev": _SEV[max(levels.values())], "kind": kind, "set": SET, "item": item,
        "detail": text + ". " + tr("To make it clean, before rebooting: {cmd}", cmd=fix),
        "why": tr("it runs before anything else, Arx included. If it is yours (a hook, a module you built), accept it"),
        "target": {"file": path, "inside": [i["p"] for _l, i in fresh[:32]], "fix": fix},
        "fp_key": f"{kind}|{item}"}}


# ---- la pasada ----------------------------------------------------------------------------------------------------------------

def tools(ours: bool = True) -> dict[str, str]:
    """Las herramientas del sistema que ayudan a leer, si son las que puso su paquete (`ours`: el sistema que se mira
    es este mismo; el de rescate se da por bueno)."""
    from arx import runcmd
    from arx.modules import provenance
    out = {}
    for name in TOOLS:
        path = runcmd.tool(name)
        if path and (not ours or provenance.verify_file(path).get("verified") is True):
            out[name] = path
    return out


def _scan(skip: dict[str, str]) -> dict:
    """Una pasada de `bootscan` en su proceso, dentro del slice de mantenimiento."""
    import arx
    from arx import runcmd
    root = os.path.dirname(os.path.dirname(os.path.abspath(arx.__file__)))
    env = {k: v for k, v in os.environ.items() if k in ("ARX_LANG", "PATH", "ARX_STATE_DIR")}
    got = runcmd.run([sys.executable, "-I", "-S", "-c", _BOOT, root], timeout=SCAN_TIMEOUT_S, via="maintenance",
                     heavy=True, cwd="/", env=env, capture_output=True,
                     input=json.dumps({"tools": tools(), "skip": skip}).encode("ascii"))
    if got.returncode:
        raise BootScanFailed(got.stderr[-400:].decode("utf-8", "replace"))
    return json.loads(got.stdout)


class BootScanFailed(RuntimeError):
    """El proceso que mira las imágenes acabó mal."""


def _adopt(st: dict, img: dict, now: float) -> None:
    for item in [*img["items"], *_distrusted(img)]:
        st["known"][item["id"]] = int(now)
        if item["v"] == "own" and (name := bootscan.norm(item["p"])) not in st["names"]:
            st["names"].append(name)
    if img["error"]:
        st["known"][bootscan.ident(img["path"], img["sha256"])] = int(now)


def _accepted_items() -> set[str]:
    from arx.modules import baseline
    return set((((baseline.load() or {}).get("sets") or {}).get(SET)) or {})


def update(now: float | None = None) -> dict:
    """Mira lo que cambió, lo juzga y lo sella. Devuelve {ruta: hallazgo} de lo que queda por aceptar."""
    now = time.time() if now is None else now
    old = _load()
    st = json.loads(json.dumps(old))
    accepted = _accepted_items()
    _look["accepted"] = False
    for path, o in list(st["open"].items()):
        if o["finding"]["item"] in accepted:
            for ident in o["levels"]:
                st["known"][ident] = int(now)
            st["names"] += [n for n in map(bootscan.norm, o["finding"]["target"]["inside"]) if n not in st["names"]]
            del st["open"][path]
    st["open"] = {p: o for p, o in st["open"].items() if not all(i in st["known"] for i in o["levels"])}
    if (st.get("tampered") or {}).get("at") and _tampered_item(st["tampered"]) in accepted:
        del st["tampered"]
    relearn = st.pop("relearn", None)
    first = relearn is None and not old["images"]
    started = time.time()
    res = _scan({p: i["sig"] for p, i in st["images"].items()})
    away = _automounts()
    images, note = {p: i for p, i in st["images"].items() if p in res["set"] or _under(p, away)}, ""
    strange, closed, wait = 0, [], False
    for path, img in res["images"].items():
        was = old["images"].get(path)
        if not img["sha256"]:                 # se movió mientras se leía, o el disco falla: otra vez dentro de un rato
            _look["tries"][path] = tries = _look["tries"].get(path, 0) + 1
            wait = True
            if tries < 3:
                continue
            img["sha256"], img["error"] = "unread " + img["sig"], img["error"] or tr("it cannot be read")
        _look["tries"].pop(path, None)
        images[path] = {k: img[k] for k in ("t", "sig", "sha256", "at", "error", "links")}
        if 0 <= started - img["at"] < SETTLE_S:   # recién escrita: otra escritura igual de grande podría caer en la
            images[path]["sig"] += "~"            # misma marca de tiempo, así que esta firma no vale para saltársela
        img["path"] = path
        if was is not None and was["sha256"] == img["sha256"]:
            continue                                     # la misma: solo cambió su fecha
        if img["error"]:
            closed.append(path)
        if first or relearn is not None and relearn.get(path) == img["sha256"]:
            bad = [i for i in img["items"] if i["v"] == "tampered"]
            strange += sum(i["v"] in ("own", "alien") for i in img["items"])
            _adopt(st, {**img, "items": [i for i in img["items"] if i["v"] != "tampered"]}, now)
            got = judge(path, {**img, "items": bad, "pkgs": {}}, ("first", ""), True, st, False) if bad else None
        else:
            since = _look["wall"] or old.get("sealed_at") or 0
            t0, t1 = (img["at"], img["at"]) if since - 5 <= img["at"] <= now else (min(since, now), now)
            how = history(t0, t1)
            got = judge(path, img, how, _watching(t0), st, was is not None and was["links"] != img["links"])
            if got is None:
                _adopt(st, img, now)
            else:
                opened = got["levels"]
                _adopt(st, {**img, "items": [i for i in img["items"] if i["id"] not in opened], "pkgs": {},
                            "error": ""}, now)
        if got is None:
            st["open"].pop(path, None)
        else:
            st["open"][path] = got
    st["images"] = images
    st["open"] = {p: o for p, o in st["open"].items() if p in images}
    st["known"] = dict(sorted(((k, t) for k, t in st["known"].items() if now - t < KNOWN_KEEP_S),
                              key=lambda kv: -kv[1])[:KNOWN_MAX])
    if strange:
        note += "; " + tr("{n} files inside are of no package and were learned", n=strange)
    if closed:
        note += "; " + tr("compared whole, because they cannot be read inside: {paths}",
                          paths=", ".join(map(_shown, closed[:SHOWN])))
    if root_of(st) != old.get("root") or _mem["file"] is None:
        _seal(st, now, note)
    else:
        config.write_json(_path(), st)
        with _lock:
            _mem.update(st=st, file=_file_sig())
    if wait:
        raise BootScanFailed("an image could not be read")
    _look["wall"] = now
    return {p: o["finding"] for p, o in st["open"].items()}


def update_safely(wake=None) -> None:
    """La pasada, desde el guardián. `wake`: lo que queda por aceptar se avisa ya, no en el barrido de respaldo."""
    if not _run_lock.acquire(blocking=False):
        return
    try:
        before = {o["finding"]["fp_key"] for o in _load()["open"].values()}
        if {f["fp_key"] for f in update().values()} - before and wake is not None:
            wake("boot")
        _look["retry"] = 0.0
    except Exception as err:  # noqa: BLE001 - un fallo aquí no tumba al guardián: se cuenta y se vuelve a intentar
        from arx.modules import vitals
        vitals.swallowed("bootcheck.update", err)
        _look["retry"] = time.monotonic() + RETRY_S
    finally:
        _run_lock.release()


def _tampered_item(t: dict) -> str:
    return f"boot_seal|{t.get('at')}"


def findings(known=()) -> list[dict]:
    """Lo que sigue sin explicar, en cada barrido, mientras dure. `known`: lo aceptado (sets.boot_content)."""
    with _lock:
        st = _mem["st"] if _mem["path"] == str(_path()) else None
    if st is None:
        if not _path().exists():
            return []
        st = _load()
    out = []
    known = set(known or ())
    if (t := st.get("tampered")) and _tampered_item(t) not in known:
        out.append({"sev": "crit", "kind": "boot_seal_tampered", "set": SET, "item": _tampered_item(t),
                    "detail": tr("the record of what starts this server is not the one in the chained log (rewritten "
                                 "or deleted): Arx compares every image again with what its packages brought"),
                    "why": tr("only root can rewrite Arx's state, and only Arx writes it"),
                    "target": {"file": str(_path())}, "fp_key": "boot_seal_tampered"})
    same: dict[str, list[dict]] = {}
    for o in st["open"].values():
        if o["finding"]["item"] in known:
            _look["accepted"] = True         # la próxima pasada lo toma por conocido y lo sella
        else:
            same.setdefault(o["finding"]["item"], []).append(o["finding"])
    for first, *more in same.values():
        if more:
            first = {**first, "target": {**first["target"], "also": [f["target"]["file"] for f in more]},
                     "detail": first["detail"] + ". " + tr(
                         "The same in {paths}: {cmd}", paths=", ".join(_shown(f["target"]["file"]) for f in more),
                         cmd="; ".join(dict.fromkeys(f["target"]["fix"] for f in more)))}
        out.append(dict(first))
    return out
