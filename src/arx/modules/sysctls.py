"""Arx · sysctls: los parámetros del núcleo que Arx necesita para ver, y lo que valdrán en el próximo arranque (0.1.2)

  · FLOORS: con menos que su mínimo, un sensor no abre o pierde avisos. No se aprenden con la base: un valor bajo al sellar tampoco es
    lo normal. Los de fanotify e inotify los repone Arx (el gate y el guardián, al arrancar y en cada barrido); los que limitan a todo
    el servidor solo se dicen.
  · Lo que valdrán al arrancar: los ficheros de sysctl.d y /etc/sysctl.conf, leídos como los lee systemd-sysctl, y los `sysctl.…` de la
    línea del núcleo. Cuenta lo que quede más débil que ahora en una clave de `tamper.SYSCTLS`, de FLOORS o de BOOT_ONLY; las demás no
    son cosa de Arx.

En reposo son nueve lecturas de /proc/sys por barrido."""
from __future__ import annotations

import fnmatch
import glob
import os
import re
import time

from arx import config
from arx.i18n import tr
from arx.modules import procsys, tamper
from arx.textio import textlines, textread

# clave → (mínimo, a cuánto se repone o None, qué limita)
FLOORS = {
    "fs.fanotify.max_user_groups": (32, 128, "how many programs can be told of the files that are opened"),
    "fs.fanotify.max_user_marks": (1024, 8192, "how many places can be watched for files that are opened"),
    "fs.fanotify.max_queued_events": (4096, 16384, "how many notices of opened files can wait"),
    "fs.inotify.max_user_instances": (64, 128, "how many programs can be told of the files that change"),
    "fs.inotify.max_user_watches": (4096, 8192, "how many files can be watched for changes"),
    "fs.inotify.max_queued_events": (4096, 16384, "how many notices of changed files can wait"),
    "kernel.threads-max": (512, None, "how many threads the whole server can have"),
    "kernel.pid_max": (32768, None, "how many processes the whole server can have"),
    "fs.file-max": (8192, None, "how many files the whole server can have open"),
}
# lo que ya cuida otro mientras Arx corre (ftguard), y también cuenta en un fichero de arranque
BOOT_ONLY = {"kernel.ftrace_enabled": ("ge", "high", "what Arx's programs in the kernel need to see"),
             "net.core.bpf_jit_enable": ("ge", "med", "what Arx's programs in the kernel need to run at full speed")}
STATE = "sysctl_floors.json"
KEEP = 32
# en orden: con el mismo nombre de fichero gana el primer directorio; entre nombres, el último en orden alfabético
CONF_DIRS = ("/etc/sysctl.d", "/run/sysctl.d", "/usr/local/lib/sysctl.d", "/usr/lib/sysctl.d", "/lib/sysctl.d")
CONF_LAST = "/etc/sysctl.conf"         # el de `sysctl --system`, después de los demás
CONF_MAX = 1 << 20
CMDLINE = "/proc/cmdline"


def current(key: str, proc_sys: str | None = None) -> str | None:
    """Lo que vale ahora, o None si este núcleo no la tiene (o no se puede leer)."""
    try:
        with open(os.path.join(proc_sys or tamper.PROC_SYS, *key.split(".")), encoding="utf-8", errors="replace", newline="\n") as f:
            return f.read(4096).strip()
    except (OSError, ValueError):
        return None


# ── los mínimos ──────────────────────────────────────────────────────────────
def keep() -> list[dict]:
    """Repone los que Arx necesita y están por debajo. Lo que hizo queda apuntado para el guardián, que lo cuenta."""
    done = []
    for key, (least, to, _what) in FLOORS.items():
        if to is None or (cur := tamper._num(current(key) or "")) is None or cur >= least:
            continue
        r = procsys.write(key, to)
        done.append({"at": time.time(), "key": key, "was": cur, "ok": r.ok, "why": r.why})
    if done:
        with config.locked("sysctl_floors", soft=True):
            before = _noted()
            again = {(d["key"], d["was"], d["ok"]) for d in done}
            config.write_json(config.state_dir() / STATE, {"done": [d for d in before if (d["key"], d["was"], d["ok"]) not in again][-KEEP:] + done},
                              soft=True)
    return done


def _noted() -> list[dict]:
    st = config.read_json(config.state_dir() / STATE, {})
    rows = st.get("done") if isinstance(st, dict) else None
    return [d for d in rows or () if isinstance(d, dict) and d.get("key") in FLOORS and isinstance(d.get("was"), int)]


def _told() -> list[dict]:
    """Lo apuntado, aquí o en el gate, desde la última vez."""
    if not os.path.exists(config.state_dir() / STATE):
        return []
    with config.locked("sysctl_floors", soft=True):
        rows = _noted()
        if rows and not config.write_json(config.state_dir() / STATE, {"done": []}, soft=True):
            return []                          # se contará cuando se pueda quitar: si no, saldría en cada barrido
    return rows


def findings(known=()) -> list[dict]:
    """Los que estaban por debajo de su mínimo. `known`: los valores que una persona ya aceptó («clave=valor»)."""
    keep()
    known, out = set(known or ()), []
    for d in _told():
        least, to, what = FLOORS[d["key"]]
        put = tr("it is back at {to}", to=to) if d.get("ok") else tr("Arx could not put it back ({why})", why=d.get("why") or "?")
        out.append(_finding("high", d["key"], d["was"], least, what, put,
                            tr("no system brings it that low, and with it Arx stops seeing: someone with root lowered it. If it comes back, "
                               "look at who writes it:  grep -r {key} /etc/sysctl.conf /etc/sysctl.d", key=d["key"])))
    for key, (least, to, what) in FLOORS.items():
        cur = tamper._num(current(key) or "") if to is None else None
        if cur is None or cur >= least or f"{key}={cur}" in known:
            continue
        f = _finding("med", key, cur, least, what, tr("Arx leaves it as it is"),
                     tr("with so little the server refuses new work, and Arx with it. To put it back:  sysctl -w {key}=N, with the value it had",
                        key=key))
        out.append({**f, "set": "sysctl", "item": f"{key}={cur}"})
    return out


def _finding(sev: str, key: str, cur: int, least: int, what: str, end: str, why: str) -> dict:
    return {"sev": sev, "kind": "sysctl_weakened", "why": why, "target": {"item": f"{key}={cur}", "key": key},
            "detail": tr("{key} was at {cur}, below {least} ({what}): {end}", key=key, cur=cur, least=least, what=tr(what), end=end),
            "fp_key": f"sysctl_weakened|{key}={cur}"}


# ── lo que valdrán en el próximo arranque ────────────────────────────────────
def watched() -> tuple[str, ...]:
    return (*tamper.SYSCTLS, *FLOORS, *BOOT_ONLY)


def norm(name: str) -> str:
    """La clave con puntos. Como sysctl.d(5): si el primer separador es «/», los puntos que lleve son de un nombre."""
    name = name.strip()
    first = re.search(r"[./]", name)
    return name.replace("/", ".") if first and first.group() == "/" else name


def entries(text: str) -> list[tuple[str, str | None]]:
    """(clave o patrón, valor) de cada línea; (clave, None) si es una excepción (`-clave`)."""
    out: list[tuple[str, str | None]] = []
    for line in textlines(text):
        line = line.strip()
        if not line or line[0] in "#;":
            continue
        name, eq, value = line.partition("=")
        if eq:
            out.append((norm(name.strip().lstrip("-")), " ".join(value.split())))
        elif name.startswith("-"):
            out.append((norm(name[1:]), None))
    return out


def _is_pattern(name: str) -> bool:
    return re.search(r"[*?\[]", name) is not None


def _match(pattern: str) -> list[str]:
    """Las claves que cuentan de un patrón: `*` no pasa de un nivel."""
    parts = pattern.split(".")
    return [k for k in watched() if len(ks := k.split(".")) == len(parts) and all(map(fnmatch.fnmatchcase, ks, parts))]


def _effective(said: dict) -> dict:
    """{clave que cuenta: lo suyo} de {clave o patrón: lo suyo, o None si es una excepción}, en orden: el último patrón gana, y lo
    escrito con su nombre (también una excepción), a cualquiera de ellos."""
    keys = watched()
    out = {k: v for name, v in said.items() if _is_pattern(name) and v is not None for k in _match(name) if k not in said}
    return {**out, **{k: v for k, v in said.items() if k in keys and v is not None}}


def values(text: str) -> list[tuple[str, str]]:
    """(clave, valor) de lo que ese texto pone en las claves que cuentan."""
    said: dict = {}
    for name, value in entries(text):
        said.pop(name, None)
        said[name] = value
    return sorted(_effective(said).items())


def conf_files() -> list[str]:
    """Todos, en el orden en que se leen."""
    chosen: dict[str, str] = {}
    for d in CONF_DIRS:
        for p in glob.glob(f"{d}/*.conf"):
            chosen.setdefault(os.path.basename(p), p)
    return [*(chosen[n] for n in sorted(chosen)), CONF_LAST]


def at_boot() -> dict[str, tuple[str, str]]:
    """{clave: (valor, fichero que lo pone)} con todos leídos."""
    said: dict = {}
    for path in conf_files():
        try:
            text = textread(path, errors="replace") if os.stat(path).st_size <= CONF_MAX else ""
        except OSError:
            continue
        for name, value in entries(text):
            said.pop(name, None)
            said[name] = None if value is None else (value, path)
    return _effective(said)


def weaker(key: str, value: str) -> tuple[str, str, str] | None:
    """(gravedad, lo que vale ahora, qué protege) si con ese valor queda más débil que ahora; None si no, o si este núcleo no la tiene."""
    now = current(key)
    if now is None or value == now:
        return None
    n, c = tamper._num(value), tamper._num(now)
    if key in FLOORS:
        least, to, what = FLOORS[key]
        return ("high" if to else "med", now, what) if n is not None and n < least and (c is None or n < c) else None
    way, sev, what = tamper.SYSCTLS.get(key) or BOOT_ONLY[key]
    if way == "same":
        program = key != "kernel.core_pattern" or value.startswith("|")
        return ("high" if tamper._program_risk(value) else "med") if program else "low", now, what
    if n is None or c is None:
        return None
    n, c = tamper.enough(key, n), tamper.enough(key, c)
    return (sev, now, what) if (n < c if way == "ge" else n > c) else None


def boot_change(added, removed=()) -> tuple[str, str] | None:
    """(gravedad, texto) si lo que cambió en un fichero («clave=valor») deja algo más débil en el próximo arranque: vale lo que quede
    después de leer todos los ficheros."""
    final, bad = at_boot(), []
    was = {k: v for k, _eq, v in (str(i).partition("=") for i in removed)}
    for key in dict.fromkeys([*(str(i).partition("=")[0] for i in added), *was]):
        if key in final and (got := weaker(key, final[key][0])):
            bad.append((*got, key, final[key][0]))
    if bad:
        bad.sort(key=lambda b: ("crit", "high", "med", "low").index(b[0]))
        said = "; ".join(tr("{key} would be {value} (now {now}): {what}", key=key, value=value[:80], now=now[:80], what=tr(what))
                         for _sev, now, what, key, value in bad[:3])
        return bad[0][0], tr("the next time the server starts, {items}", items=said) + ("…" if len(bad) > 3 else "")
    if gone := [f"{k}={v}" for k, v in was.items() if k not in final and current(k) == v]:
        return "low", tr("nothing sets {items} any more when the server starts", items=", ".join(gone[:3]))
    return None


_ON_CMDLINE = re.compile(r"(?:^|[\s\"'=])sysctl[./]([\w./*-]+)=([^\s\"']*)")


def cmdline_value(key: str) -> str | None:
    """Lo que la línea con la que arrancó el núcleo le pone a esa clave (el último cuenta), o None."""
    try:
        with open(CMDLINE, encoding="utf-8", errors="replace", newline="\n") as f:
            line = f.read(1 << 16)
    except OSError:
        return None
    return next((v for name, v in reversed(_ON_CMDLINE.findall(line)) if norm(name) == key), None)


def on_cmdline(line: str) -> list[str]:
    """Los «clave=valor» de la línea del núcleo que dejan una clave más débil que ahora."""
    return [f"{key}={value}" for name, value in _ON_CMDLINE.findall(line) if (key := norm(name)) in watched() and weaker(key, value)]
