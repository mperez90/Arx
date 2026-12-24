"""Arx · auditmute — las reglas de auditoría de otros que callan registros (0.1.2).

De cada lista, el núcleo aplica la primera regla que casa. Lo que casa con un `never` que va antes que las reglas de Arx, o con
cualquiera de la lista `exclude`, no llega al registro de auditd, aunque las de Arx sigan cargadas. Se leen por netlink (sin
`auditctl`) cuando se comprueban las de Arx, y de cada una se mira si calla algo que Arx lee:

  · task,never: los procesos nuevos no se auditan. Alto.
  · exit,never: solo si va antes que una regla de Arx con la que comparte alguna llamada (adjtimex de chrony no calla nada). Con
    un directorio o un fichero, solo cuenta donde Arx mira.
  · filesystem,never: calla las rutas de ese sistema de ficheros. debugfs y tracefs, no: ahí Arx no mira.
  · exclude: según los tipos de registro que quite.

Lo que había la primera vez se apunta en la base y se dice una vez; lo nuevo avisa. Las que Arx tiene apartadas mientras prueba
Landlock (`auditnl.hold`) cuentan como si estuvieran."""
from __future__ import annotations

import hashlib
import os

from arx.i18n import tr
from arx.modules import auditnl
from arx.redact import printable

SET = "audit_mutes"
SEP = " + "
LISTS = {0: "user", 1: "task", 4: "exit", 5: "exclude", 6: "filesystem", 7: "io_uring"}
TASK, EXIT, EXCLUDE, FILESYSTEM = 1, 4, 5, 6
ACTIONS = {0: "never", 1: "possible", 2: "always"}
F_ARCH, F_MSGTYPE, F_FSTYPE, F_WATCH, F_PERM, F_DIR, F_KEY = 11, 12, 26, 105, 106, 107, 210
FIELDS = {0: "pid", 1: "uid", 2: "euid", 3: "suid", 4: "fsuid", 5: "gid", 6: "egid", 7: "sgid", 8: "fsgid", 9: "auid", 10: "pers",
          F_ARCH: "arch", F_MSGTYPE: "msgtype", 13: "subj_user", 14: "subj_role", 15: "subj_type", 16: "subj_sen", 17: "subj_clr", 18: "ppid",
          19: "obj_user", 20: "obj_role", 21: "obj_type", 22: "obj_lev_low", 23: "obj_lev_high", 24: "loginuid_set", 25: "sessionid",
          F_FSTYPE: "fstype", 100: "devmajor", 101: "devminor", 102: "inode", 103: "exit", 104: "success", F_WATCH: "path", F_PERM: "perm",
          F_DIR: "dir", 108: "filetype", 109: "obj_uid", 110: "obj_gid", 111: "field_compare", 112: "exe", 113: "saddr_fam",
          200: "a0", 201: "a1", 202: "a2", 203: "a3", F_KEY: "key"}
OPS = {0x40000000: "=", 0x30000000: "!=", 0x10000000: "<", 0x20000000: ">", 0x50000000: "<=", 0x60000000: ">=", 0x08000000: "&", 0x48000000: "&="}
OP_MASK = 0x78000000
# los tipos de registro que Arx lee: sin los primeros no hay aviso; sin los otros, sale con menos datos
NEEDED = {1300: "SYSCALL", 1302: "PATH", 1305: "CONFIG_CHANGE"}
USEFUL = {1307: "CWD", 1309: "EXECVE", 1325: "NETFILTER_CFG", 1327: "PROCTITLE"}
QUIET_FS = frozenset({0x64626720, 0x74726163})     # debugfs, tracefs
X86_64, I386, ARM64, ARM = 0xC000003E, 0x40000003, 0xC00000B7, 0x40000028
# las llamadas que abren, cambian, renombran o borran ficheros: con las que casa una regla de las que llevan `perm`
_FILE_CALLS = {
    X86_64: (2, 59, 76, 77, 82, 83, 84, 85, 86, 87, 88, 90, 91, 92, 93, 94, 188, 189, 190, 257, 258, 260, 263, 264, 265, 266, 268, 316, 322, 437, 452),
    ARM64: (5, 6, 7, 34, 35, 36, 37, 38, 45, 46, 52, 53, 54, 55, 56, 221, 276, 281, 437, 452),
    I386: (5, 8, 9, 10, 11, 15, 16, 38, 39, 40, 83, 92, 93, 94, 95, 182, 193, 194, 198, 207, 212, 226, 227, 228, 295, 296, 298, 301, 302, 303, 304,
           306, 353, 358, 437, 452),
    ARM: (5, 8, 9, 10, 11, 15, 16, 38, 39, 40, 83, 92, 93, 94, 95, 182, 193, 194, 198, 207, 212, 226, 227, 228, 322, 323, 325, 328, 329, 330, 331,
          333, 382, 387, 437, 452),
}
FILE_CALLS = {arch: sum(1 << n for n in calls) for arch, calls in _FILE_CALLS.items()}
ALL_CALLS = (1 << 32 * auditnl.AUDIT_BITMASK_SIZE) - 1
SHOWN = 4

_now: list[dict | None] = [None]     # {regla escrita: gravedad} de la última vez que se miró


def _first(rule: dict, field: int):
    """El valor de un campo (el texto, si lo lleva), o None."""
    return next((t if t is not None else v for f, v, t in zip(rule["fields"], rule["values"], rule["texts"]) if f == field), None)


def _calls(rule: dict, arch: int) -> int:
    """Las llamadas con las que puede casar, como máscara."""
    return rule["mask"] & FILE_CALLS.get(arch, ALL_CALLS) if F_PERM in rule["fields"] else rule["mask"]


def _under(path: str, top: str) -> bool:
    return path == top or path.startswith(top.rstrip("/") + "/")


def _hushes(never: dict, mine: dict, host: int) -> str | None:
    """Qué parte de esa regla de Arx calla un `never` que va antes: «high» toda, «med» la de un sitio, None nada."""
    a, b = _first(never, F_ARCH), _first(mine, F_ARCH)
    if a and b and a != b or not _calls(never, a or b or host) & _calls(mine, a or b or host):
        return None
    place = _first(never, F_DIR) or _first(never, F_WATCH)
    if not place:
        return "high"
    path = _first(mine, F_WATCH) or _first(mine, F_DIR)
    if path and not _under(path, place) and not (_first(mine, F_DIR) and _under(place, path)):
        return None
    return "high" if path and _under(path, place) else "med"


def _types(rule: dict) -> set[int]:
    """Los tipos de registro que quita una regla de `exclude`, de los que Arx lee."""
    def fits(n: int) -> bool:
        return all({"=": n == v, "!=": n != v, "<": n < v, ">": n > v, "<=": n <= v, ">=": n >= v}.get(OPS.get(op & OP_MASK, ""), True)
                   for f, v, op in zip(rule["fields"], rule["values"], rule["ops"]) if f == F_MSGTYPE)
    return {n for n in (*NEEDED, *USEFUL) if fits(n)}


def weigh(rules: list[dict], host: int | None = None) -> dict[str, str]:
    """{regla escrita: «high», «med» o «low» (no calla nada que Arx lea)} de las que callan, sin las de Arx."""
    host = host or auditnl.ARCH.get(os.uname().machine, 0)
    out: dict[str, str] = {}
    for i, rule in enumerate(rules):
        which, never = rule["flags"] & 0x0F, rule["action"] == auditnl.AUDIT_NEVER
        if not (never or which == EXCLUDE) or str(rule["key"] or "").startswith("arx"):
            continue
        sev = "low"
        if which == TASK:
            sev = "high"
        elif which == EXCLUDE:
            gone = _types(rule)
            sev = "high" if gone & set(NEEDED) else "med" if gone else "low"
        elif which == FILESYSTEM:
            sev = "low" if _first(rule, F_FSTYPE) in QUIET_FS else "high"
        elif which == EXIT:
            got = {_hushes(rule, r, host) for r in rules[i + 1:] if r["flags"] & 0x0F == EXIT and str(r["key"] or "").startswith("arx")}
            sev = "high" if "high" in got else "med" if "med" in got else "low"
        text = describe(rule)
        if out.get(text) != "high":
            out[text] = sev
    return out


def _ranges(mask: int) -> str:
    nums, out = [n for n in range(mask.bit_length()) if mask >> n & 1], []
    for n in nums:
        if out and out[-1][1] == n - 1:
            out[-1][1] = n
        else:
            out.append([n, n])
    return ",".join(str(a) if a == b else f"{a}-{b}" for a, b in out)


def describe(rule: dict) -> str:
    """Como la escribiría auditctl (las llamadas, por su número)."""
    which = rule["flags"] & 0x0F
    out = [f"-a {ACTIONS.get(rule['action'], rule['action'])},{LISTS.get(which, which)}"]
    head, tail = [], []
    for f, v, op, text in zip(rule["fields"], rule["values"], rule["ops"], rule["texts"]):
        if f == F_ARCH:
            shown = {X86_64: "b64", ARM64: "b64", I386: "b32", ARM: "b32"}.get(v, hex(v))
        elif text is not None:
            shown = text
        elif f == F_MSGTYPE:
            shown = NEEDED.get(v) or USEFUL.get(v) or str(v)
        elif f == F_FSTYPE:
            shown = hex(v)
        elif f == F_PERM:
            shown = "".join(c for bit, c in ((4, "r"), (2, "w"), (1, "x"), (8, "a")) if v & bit)
        else:
            shown = "-1" if v == 0xFFFFFFFF else str(v - (1 << 32) if f == 103 and v >> 31 else v)
        (head if f == F_ARCH else tail).append(f"-F {FIELDS.get(f, f)}{OPS.get(op & OP_MASK, '=')}{shown}")
    out += head
    if which == EXIT and rule["mask"] != ALL_CALLS and rule["mask"]:
        out.append(f"-S {_ranges(rule['mask'])}")
    return printable(" ".join(out + tail))


def look() -> None:
    """Lee las reglas que hay ahora. Lo llama quien comprueba las de Arx, con ellas ya puestas."""
    rules = auditnl.list_rules()
    if rules is not None:
        _now[0] = weigh([*auditnl.held_rules(), *rules])


def _finding(sev: str, rules: list[str]) -> dict:
    said = "; ".join(rules[:SHOWN]) + (tr(" and {n} more", n=len(rules) - SHOWN) if len(rules) > SHOWN else "")
    return {"sev": sev, "kind": "audit_blind", "target": {"rules": rules[:32]},
            "fp_key": "audit_blind|mutes|" + hashlib.sha256("\n".join(rules).encode()).hexdigest()[:12],
            "detail": tr("audit rules that are not Arx's keep records out of the log Arx reads: {rules}", rules=said)}


def findings(known, learning: bool = False) -> list[dict]:
    """Lo nuevo que calla algo. `known`: el conjunto de la base, o None si aún no lo tiene (lo de ahora se apunta y se dice)."""
    from arx.modules import baseline
    now = _now[0]
    if now is None:
        return []
    loud = {t: s for t, s in now.items() if s != "low" and t not in (known or ())}
    if known is None or learning:
        if known is None:
            baseline.adopt_items(SET, loud)
        else:
            baseline.update_items(SET, loud)
        return [{**_finding("info", sorted(loud)), "why": tr("they were already there: Arx takes them as normal. What matches them leaves no "
                                                             "record, so Arx cannot say who did it")}] if loud else []
    if not loud:
        return []
    rules = sorted(loud)
    return [{**_finding("high" if "high" in loud.values() else "med", rules), "set": SET, "item": SEP.join(rules),
             "why": tr("the kernel applies them before Arx's rules: what matches leaves no record of who did it. Tuning the audit rules does it "
                       "too; if it is yours: arx accept. To see them all:  auditctl -l")}]
