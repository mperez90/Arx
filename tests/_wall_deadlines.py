"""Test helper (C2): where a wall-clock reading (time.time(), or a name bound to it in the same function) is compared
with a deadline or a "when it happened" value (until, exp, *_at, last*, at, t, fired, beat...). Such a comparison is
moved by anyone who moves the wall clock. The valid forms are a clock the wall does not move (obstime, the monotonic
clock, CLOCK_BOOTTIME) or the bounded `0 <= now - t < X`."""
import ast
import os
import re

SRC = os.path.join(os.path.dirname(__file__), "..", "src", "arx")
DEADLINE = re.compile(r"(?:^|_)(?:until|exp|expires|deadline)(?:$|_)|_at$|^at$|^last|^fired$|^beat$|_since$", re.I)


def _is_wall_call(n) -> bool:
    return (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "time"
            and isinstance(n.func.value, ast.Name) and n.func.value.id == "time")


def _wall_names(fn) -> set[str]:
    """Names a function binds to a wall reading: `now = time.time()`, `now = time.time() if now is None else now`."""
    out = set()
    for n in ast.walk(fn):
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
            v = n.value
            if _is_wall_call(v) or (isinstance(v, ast.IfExp) and (_is_wall_call(v.body) or _is_wall_call(v.orelse))):
                out.add(n.targets[0].id)
    return out


def _mentions(n, pred) -> bool:
    return any(pred(x) for x in ast.walk(n))


# las ventanas del gate: propiedades del Keeper medidas con CLOCK_BOOTTIME, y en su estado la hora de pared calculada al
# contestar desde lo que les queda (C2-1); compararlas con la pared de ahora no las mueve
BOOT_BACKED = {"unlocked_until", "mod_unlocked_until"}


def _deadline_like(x) -> bool:
    if isinstance(x, ast.Constant) and isinstance(x.value, str):
        return x.value not in BOOT_BACKED and bool(DEADLINE.search(x.value))
    if isinstance(x, ast.Attribute):
        return x.attr not in BOOT_BACKED and bool(DEADLINE.search(x.attr))
    if isinstance(x, ast.Name):
        return x.id not in BOOT_BACKED and bool(DEADLINE.search(x.id))
    return False


def _bounded(c: ast.Compare) -> bool:
    """`0 <= now - t < X` (or `<=`): a wall reading behind `t` does not count as recent."""
    return (len(c.ops) == 2 and isinstance(c.ops[0], ast.LtE) and isinstance(c.left, ast.Constant)
            and c.left.value == 0)


def hits(modules) -> list[tuple[str, int, str]]:
    out = []
    for rel in modules:
        path = os.path.join(SRC, rel)
        with open(path, encoding="utf-8", newline="\n") as f:
            src = f.read()
        tree = ast.parse(src)
        lines = src.split("\n")
        funcs = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))]
        seen = set()
        for fn in funcs:
            wall = _wall_names(fn) if not isinstance(fn, ast.Lambda) else set()
            for c in ast.walk(fn):
                if not isinstance(c, ast.Compare) or id(c) in seen or _bounded(c):
                    continue
                parts = [c.left, *c.comparators]
                is_wall = (lambda x: _is_wall_call(x) or (isinstance(x, ast.Name) and x.id in wall))
                if not any(_mentions(p, is_wall) for p in parts):
                    continue
                if not any(_mentions(p, _deadline_like) for p in parts):
                    continue
                seen.add(id(c))
                out.append((rel, c.lineno, lines[c.lineno - 1].strip()))
    return out
