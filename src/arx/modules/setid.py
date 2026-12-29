"""Arx · setid: which audit records put a set-uid or set-gid bit on a file (0.1.3).

The kernel writes one key per event, that of a single matching rule. A `chmod u+s` in a folder that another rule watches
(one of Arx, or one of the administrator) carries the key of that rule. So a record counts by what it says, the call and
its mode, and not by its key. The mode is in a different argument of each call, and the number of a call depends on the
architecture. It may bring the type of the file too (`os.chmod(p, os.stat(p).st_mode | S_ISUID)`): the kernel only uses
the permission bits, and so does this.
"""
from __future__ import annotations

import re

BITS = 0o6000
O_CREAT, O_TMPFILE = 0o100, 0o20000000   # the same on every architecture of the table
MAKES = O_CREAT | O_TMPFILE

# The rules: call, the argument of its mode, and the argument of its flags (only the calls that may create a file).
SYSCALLS = (("chmod", "a1", None), ("fchmod", "a1", None), ("fchmodat", "a2", None), ("fchmodat2", "a2", None),
            ("open", "a2", "a1"), ("openat", "a3", "a2"), ("creat", "a1", None), ("mknod", "a1", None),
            ("mknodat", "a2", None))
CREATES = ("open", "openat", "creat", "mknod", "mknodat")

# {architecture of the record: {number: call}}
_NUMBERS = {
    "c000003e": {90: "chmod", 91: "fchmod", 268: "fchmodat", 452: "fchmodat2", 2: "open", 257: "openat", 85: "creat",
                 133: "mknod", 259: "mknodat"},
    "c00000b7": {52: "fchmod", 53: "fchmodat", 452: "fchmodat2", 56: "openat", 33: "mknodat"},
    "40000003": {15: "chmod", 94: "fchmod", 306: "fchmodat", 452: "fchmodat2", 5: "open", 295: "openat", 8: "creat",
                 14: "mknod", 297: "mknodat"},
    "40000028": {15: "chmod", 94: "fchmod", 333: "fchmodat", 452: "fchmodat2", 5: "open", 322: "openat", 8: "creat",
                 14: "mknod", 324: "mknodat"},
}
_ARGS = {name: (mode, flags) for name, mode, flags in SYSCALLS}


def _pattern() -> str:
    """The records that may be one, in a single pass over the text of the log. A hexadecimal number has one of the two
    bits when its third digit from the right is 4 or more."""
    has, any_ = r"[0-9a-f]*[4-9a-f][0-9a-f]{2}", r"[0-9a-f]+"
    out = []
    for arch, table in _NUMBERS.items():
        by_arg: dict[int, list[int]] = {}
        for number, name in table.items():
            by_arg.setdefault(int(_ARGS[name][0][1]), []).append(number)
        for arg, numbers in sorted(by_arg.items()):
            args = "".join(f" a{i}={has if i == arg else any_}" for i in range(arg + 1))
            out.append(rf"arch={arch} syscall=(?:{'|'.join(map(str, sorted(numbers)))}) success=yes exit=\S+{args} ")
    return r"type=SYSCALL msg=audit\([\d.:]+\): (?:" + "|".join(out) + ")"


MAY_BE = re.compile(_pattern())
MAY_BE_RAW = re.compile(_pattern().encode())


def rules(arch: str, key: str) -> list[list[str]]:
    """What goes after `auditctl`."""
    return [["-a", "always,exit", "-F", f"arch={arch}", "-S", name, "-F", f"{mode}&0xc00",
             *(("-F", f"{flags}&{MAKES:#x}") if flags else ()), "-F", "success=1", "-k", key]
            for name, mode, flags in SYSCALLS]


def _hex(sc: dict, name: str) -> int:
    try:
        return int(sc.get(name) or "0", 16)
    except ValueError:
        return 0


def mode_of(sc: dict, records: list[str]) -> int:
    """The permission bits that this event put on its file, or 0 if it put none. `sc`: the fields of its SYSCALL."""
    number = str(sc.get("syscall") or "")
    table = _NUMBERS.get(str(sc.get("arch") or ""))
    if table is None or not number.isdigit():
        # An architecture that is not in the table: a mode fits in 16 bits and the pointer to a path does not.
        a1 = _hex(sc, "a1")
        return (a1 if a1 <= 0xffff else _hex(sc, "a2")) & 0o7777
    name = table.get(int(number))
    if name is None:
        return 0
    arg, flags = _ARGS[name]
    if name in CREATES:   # with a file that was already there, the mode of the call is not used
        asked = _hex(sc, flags) if flags else O_CREAT
        made = any(line.startswith("type=PATH") and " nametype=CREATE" in line for line in records)
        if not (asked & MAKES and (made or asked & O_TMPFILE == O_TMPFILE)):
            return 0
    return _hex(sc, arg) & 0o7777


def unnamed(sc: dict, records: list[str]) -> str | None:
    """For a file made without a name (O_TMPFILE), whose record carries the name of the folder: how the kernel calls it
    inside that folder, `#inode`. None for any other."""
    name = _NUMBERS.get(str(sc.get("arch") or ""), {}).get(int(sc["syscall"]) if str(sc.get("syscall")).isdigit() else -1)
    flags = _ARGS[name][1] if name else None
    if not flags or _hex(sc, flags) & O_TMPFILE != O_TMPFILE:
        return None
    return next((f"#{m.group(1)}" for line in records if line.startswith("type=PATH")
                 and (m := re.search(r" inode=(\d+)", line))), "#?")


def puts(records: list[str]) -> bool:
    """Is there a call in this event that may have put one of the two bits?"""
    return any(MAY_BE.match(line) for line in records)
