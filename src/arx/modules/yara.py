"""Arx · yara — reglas YARA en `arx scan` (W11, 0.1.0).

`arx yara import reglas.yar|carpeta` valida y guarda las reglas; `arx scan` las aplica además de las suyas. Si el
programa `yara` está instalado, se usa él (todo YARA); si no, un motor propio con el subconjunto que usan la mayoría
de las reglas de ficheros:

  cadenas    "texto" con nocase, wide, ascii, fullword · { hex con ?? y ?A, saltos [n-m] acotados, (A|B) }
             · /regex/ con i y s
  condición  and, or, not, paréntesis · any/all/N of them · N of ($a, $b*) · $a · #a > N · $a at N ·
             filesize < 100KB · uint8/16/32(be)(off) == 0x… · true/false

Lo demás (módulos `import "pe"`, `for … of`, `entrypoint`, `in (a..b)`) se rechaza al importar y se dice por qué: una
regla a medias que nunca casa daría una falsa tranquilidad. Nada de esto ejecuta el fichero analizado; el motor corre
con el mismo presupuesto de CPU que el resto del análisis (sandbox), y cada patrón y cada salto están acotados.
"""
from __future__ import annotations

import os
import re
import resource
import struct
import subprocess

from arx import config, runcmd
from arx.i18n import tr
from arx.modules import statsig
from arx.textio import textlines

MAX_RULES_BYTES = 2 * 1024 * 1024
MAX_HEX_JUMP = 1024
MAX_MATCHES = 1000
MAX_PATTERN = 4096
YARA_TIMEOUT_S = 30             # un solo plazo para todas las reglas (rev-caza-012c, Y1)
YARA_CPU_S = 25
YARA_MEM_MB = 1024
NOBODY = 65534
_last: dict = {"engine": None, "why": None}


class YaraError(ValueError):
    pass


# ── el texto de las reglas ───────────────────────────────────────────────────
def _strip_comments(text: str) -> str:
    out, i, n = [], 0, len(text)
    while i < n:
        ch = text[i]
        if ch == '"':                                   # cadena: tal cual, con sus escapes
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i = j + 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


_RULE_RE = re.compile(r"(?:\b(?:private|global)\s+)*rule\s+([A-Za-z_]\w{0,127})\s*(?::\s*([\w\s]+?))?\s*\{", re.S)


def _blocks(text: str) -> list[tuple[str, list[str], str]]:
    """(nombre, etiquetas, cuerpo) de cada regla, respetando llaves dentro de cadenas y de patrones hex."""
    out, pos = [], 0
    if re.search(r"^\s*import\s+\"", text, re.M):
        raise YaraError(tr("YARA modules (import \"pe\", \"elf\"…) are not supported by Arx's engine"))
    while True:
        m = _RULE_RE.search(text, pos)
        if not m:
            break
        depth, i, q = 1, m.end(), False
        while i < len(text) and depth:
            ch = text[i]
            if q:
                if ch == "\\":
                    i += 1
                elif ch == '"':
                    q = False
            elif ch == '"':
                q = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            i += 1
        if depth:
            raise YaraError(tr("rule {n}: its braces do not close", n=m.group(1)))
        out.append((m.group(1), (m.group(2) or "").split(), text[m.end():i - 1]))
        pos = i
    return out


def _sections(body: str) -> dict[str, str]:
    parts = re.split(r"(?:^|\s)(meta|strings|condition)\s*:", body)   # también en una sola línea
    out = {}
    for k in range(1, len(parts) - 1, 2):
        out[parts[k]] = parts[k + 1]
    return out


def _unescape(s: str) -> bytes:
    out, i = bytearray(), 0
    while i < len(s):
        ch = s[i]
        if ch == "\\" and i + 1 < len(s):
            nx = s[i + 1]
            if nx == "x" and i + 3 < len(s):
                out.append(int(s[i + 2:i + 4], 16))
                i += 4
                continue
            out += {"n": b"\n", "t": b"\t", "r": b"\r", "\\": b"\\", '"': b'"', "0": b"\x00"}.get(nx, nx.encode())
            i += 2
            continue
        out += ch.encode("utf-8")
        i += 1
    return bytes(out)


def _hex_regex(body: str) -> bytes:
    toks = re.findall(r"\[\s*\d*\s*-?\s*\d*\s*\]|\(|\)|\||[0-9A-Fa-f?]{2}", body)
    if re.sub(r"\[\s*\d*\s*-?\s*\d*\s*\]|\(|\)|\||[0-9A-Fa-f?]{2}|\s", "", body):
        raise YaraError(tr("hex string with something Arx cannot read: {{{b}}}", b=body.strip()[:60]))
    out = []
    for t in toks:
        if t.startswith("["):
            m = re.fullmatch(r"\[\s*(\d*)\s*(-?)\s*(\d*)\s*\]", t)
            lo, dash, hi = m.group(1), m.group(2), m.group(3)
            lo_n = int(lo or 0)
            hi_n = (int(hi) if hi else MAX_HEX_JUMP) if dash else lo_n
            if hi_n > MAX_HEX_JUMP or lo_n > hi_n:
                raise YaraError(tr("hex jump {j} is too wide (at most {m})", j=t, m=MAX_HEX_JUMP))
            out.append(b".{%d,%d}" % (lo_n, hi_n))
        elif t in ("(", ")", "|"):
            out.append({"(": b"(?:", ")": b")", "|": b"|"}[t])
        elif t == "??":
            out.append(b".")
        elif "?" in t:
            hi_c, lo_c = t[0], t[1]
            if hi_c == "?":
                lo_v = int(lo_c, 16)
                out.append(b"[" + b"".join(re.escape(bytes([h << 4 | lo_v])) for h in range(16)) + b"]")
            else:
                hi_v = int(hi_c, 16)
                out.append(b"[" + re.escape(bytes([hi_v << 4])) + b"-" + re.escape(bytes([hi_v << 4 | 15])) + b"]")
        else:
            out.append(re.escape(bytes([int(t, 16)])))
    return b"".join(out)


def _text_regex(lit: bytes, mods: set[str]) -> bytes:
    def wide(b: bytes) -> bytes:
        return b"".join(re.escape(bytes([c])) + b"\\x00" for c in b)
    forms = []
    if "wide" in mods:
        forms.append(wide(lit))
    if "ascii" in mods or "wide" not in mods:
        forms.append(re.escape(lit))
    pat = b"(?:" + b"|".join(forms) + b")" if len(forms) > 1 else forms[0]
    if "fullword" in mods:
        pat = rb"(?<![A-Za-z0-9_])" + pat + rb"(?![A-Za-z0-9_])"
    return pat


_STR_RE = re.compile(r'^\s*(\$\w*)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|\{([^}]*)\}|/((?:[^/\\]|\\.)*)/([is]*))\s*([\w\s]*)$')


class String:
    def __init__(self, name: str, regex: bytes, flags: int):
        if len(regex) > MAX_PATTERN:
            raise YaraError(tr("string {n} is too long", n=name))
        try:
            self.re = re.compile(regex, flags | re.S)
        except re.error as e:
            raise YaraError(tr("string {n}: {e}", n=name, e=e)) from e
        self.name = name

    def find(self, data: bytes) -> list[int]:
        out = []
        for m in self.re.finditer(data):
            out.append(m.start())
            if len(out) >= MAX_MATCHES:
                break
        return out


def _parse_strings(sec: str, rule: str) -> dict[str, String]:
    out: dict[str, String] = {}
    anon = 0
    # una cadena por línea; en una regla de una sola línea, cada «$nombre =» empieza otra
    pieces = [p for line in textlines(sec) for p in re.split(r"\s(?=\$\w*\s*=)", line)]
    for line in pieces:
        if not line.strip():
            continue
        m = _STR_RE.match(line)
        if not m:
            raise YaraError(tr("rule {r}: cannot read the string «{s}»", r=rule, s=line.strip()[:60]))
        name, text, hexb, rx, rflags, mods = m.groups()
        mods_set = set((mods or "").split())
        bad = mods_set - {"nocase", "wide", "ascii", "fullword", "private"}
        if bad:
            raise YaraError(tr("rule {r}: string modifier «{m}» is not supported", r=rule, m=sorted(bad)[0]))
        if name == "$":
            anon += 1
            name = f"$_anon{anon}"
        flags = re.I if "nocase" in mods_set else 0
        if text is not None:
            out[name] = String(name, _text_regex(_unescape(text), mods_set), flags)
        elif hexb is not None:
            out[name] = String(name, _hex_regex(hexb), 0)
        else:
            out[name] = String(name, rx.encode("utf-8"), flags | (re.I if "i" in (rflags or "") else 0))
    return out


# ── la condición ─────────────────────────────────────────────────────────────
_CTOK = re.compile(r"\s*(0x[0-9A-Fa-f]+|\d+(?:KB|MB)?|\$\w*\*?|#\w+|@\w+|[A-Za-z_]\w*|==|!=|<=|>=|<|>|\(|\)|,|\.\.)")
_UNSUPPORTED = ("for", "in", "entrypoint", "matches", "contains", "icontains", "startswith", "endswith", "defined")


def _ctokens(cond: str) -> list[str]:
    out, pos = [], 0
    cond = cond.strip()
    for word in re.findall(r"(?<![$#@\w])[A-Za-z_]\w*", cond):   # lo no admitido, por su nombre (antes que «no se lee»)
        if word in _UNSUPPORTED:
            raise YaraError(tr("«{t}» in a condition is not supported by Arx's engine", t=word))
    while pos < len(cond):
        m = _CTOK.match(cond, pos)
        if not m or m.end() == pos:
            raise YaraError(tr("cannot read the condition at «{s}»", s=cond[pos:pos + 20]))
        out.append(m.group(1))
        pos = m.end()
    for t in out:
        if t in _UNSUPPORTED or t == "..":
            raise YaraError(tr("«{t}» in a condition is not supported by Arx's engine", t=t))
    return out


def _num(tok: str) -> int:
    if tok.startswith("0x"):
        return int(tok, 16)
    if tok.endswith("KB"):
        return int(tok[:-2]) * 1024
    if tok.endswith("MB"):
        return int(tok[:-2]) * 1024 * 1024
    return int(tok)


def compile_condition(cond: str, names: list[str]):
    toks = _ctokens(cond)
    pos = [0]

    def peek():
        return toks[pos[0]] if pos[0] < len(toks) else None

    def take(expected=None):
        t = peek()
        if t is None or (expected and t != expected):
            raise YaraError(tr("the condition ends badly near «{t}»", t=t or "end"))
        pos[0] += 1
        return t

    def strset():
        t = peek()
        if t == "them":
            take()
            return list(names)
        take("(")
        sel = []
        while True:
            pat = take()
            if not pat.startswith("$"):
                raise YaraError(tr("«{t}» is not a string name", t=pat))
            hit = [n for n in names if n == pat or (pat.endswith("*") and n.startswith(pat[:-1]))]
            if not hit:
                raise YaraError(tr("«{t}» names no string of the rule", t=pat))
            sel += hit
            if peek() == ",":
                take()
                continue
            take(")")
            return sel

    def value():
        t = take()
        if re.fullmatch(r"0x[0-9A-Fa-f]+|\d+(?:KB|MB)?", t):
            n = _num(t)
            return lambda ctx: n
        if t == "filesize":
            return lambda ctx: ctx["size"]
        if t.startswith("#"):
            name = "$" + t[1:]
            if name not in names:
                raise YaraError(tr("«{t}» names no string of the rule", t=t))
            return lambda ctx: len(ctx["hits"][name])
        m = re.fullmatch(r"uint(8|16|32)(be)?", t)
        if m:
            width, be = int(m.group(1)) // 8, bool(m.group(2))
            take("(")
            off = value()
            take(")")
            fmt = {1: "B", 2: "H", 4: "I"}[width]
            fmt = (">" if be else "<") + fmt

            def read(ctx, off=off, width=width, fmt=fmt):
                o = off(ctx)
                data = ctx["data"]
                return struct.unpack_from(fmt, data, o)[0] if 0 <= o <= len(data) - width else -1
            return read
        raise YaraError(tr("«{t}» is not supported in a condition", t=t))

    def comparison():
        left = value()
        op = take()
        if op not in ("==", "!=", "<", ">", "<=", ">="):
            raise YaraError(tr("expected a comparison, got «{t}»", t=op))
        right = value()
        f = {"==": lambda a, b: a == b, "!=": lambda a, b: a != b, "<": lambda a, b: a < b, ">": lambda a, b: a > b,
             "<=": lambda a, b: a <= b, ">=": lambda a, b: a >= b}[op]
        return lambda ctx: f(left(ctx), right(ctx))

    def primary():
        t = peek()
        if t is None:
            raise YaraError(tr("the condition ends too soon"))
        if t == "(":
            take()
            f = expr()
            take(")")
            return f
        if t == "not":
            take()
            g = primary()
            return lambda ctx: not g(ctx)
        if t in ("true", "false"):
            take()
            return (lambda ctx: True) if t == "true" else (lambda ctx: False)
        if t in ("any", "all") or re.fullmatch(r"\d+", t):
            nxt = toks[pos[0] + 1] if pos[0] + 1 < len(toks) else None
            if nxt == "of":
                take()
                take("of")
                sel = strset()
                if t == "any":
                    return lambda ctx: any(ctx["hits"][n] for n in sel)
                if t == "all":
                    return lambda ctx: all(ctx["hits"][n] for n in sel)
                k = int(t)
                return lambda ctx: sum(1 for n in sel if ctx["hits"][n]) >= k
        if t.startswith("$") and not t.endswith("*"):
            if t not in names:
                raise YaraError(tr("«{t}» names no string of the rule", t=t))
            take()
            if peek() == "at":
                take()
                off = value()
                return lambda ctx: off(ctx) in ctx["hits"][t]
            return lambda ctx: bool(ctx["hits"][t])
        return comparison()

    def conj():
        f = primary()
        while peek() == "and":
            take()
            g, a = primary(), f
            f = (lambda x, y: lambda ctx: x(ctx) and y(ctx))(a, g)
        return f

    def expr():
        f = conj()
        while peek() == "or":
            take()
            g, a = conj(), f
            f = (lambda x, y: lambda ctx: x(ctx) or y(ctx))(a, g)
        return f

    f = expr()
    if pos[0] != len(toks):
        raise YaraError(tr("unexpected «{t}» in the condition", t=toks[pos[0]]))
    return f


class Rule:
    def __init__(self, name: str, tags: list[str], body: str):
        self.name, self.tags = name, tags
        sec = _sections(body)
        if "condition" not in sec:
            raise YaraError(tr("rule {r}: no condition", r=name))
        meta = dict(re.findall(r'^\s*(\w+)\s*=\s*"((?:[^"\\]|\\.)*)"', sec.get("meta", ""), re.M))
        self.description = meta.get("description", "")
        sev = (meta.get("severity") or meta.get("threat_level") or "").lower()
        self.sev = "suspicious" if sev in ("low", "medium", "suspicious", "1", "2", "3") else "malicious"
        self.strings = _parse_strings(sec.get("strings", ""), name)
        self.condition = compile_condition(" ".join(sec["condition"].split()), list(self.strings))

    def matches(self, data: bytes, size: int) -> bool:
        hits = {n: s.find(data) for n, s in self.strings.items()}
        return bool(self.condition({"data": data, "size": size, "hits": hits}))


def parse(text: str) -> list[Rule]:
    if len(text) > MAX_RULES_BYTES:
        raise YaraError(tr("the rules file is too big"))
    blocks = _blocks(_strip_comments(text))
    if not blocks:
        raise YaraError(tr("no rule in it"))
    return [Rule(n, t, b) for n, t, b in blocks]


# ── almacén ──────────────────────────────────────────────────────────────────
def rules_dir():
    return config.config_dir() / "yara"


def import_path(path: str) -> list[tuple[str, str | None, int]]:
    """[(fichero, motivo si se rechazó o None, nº de reglas)]."""
    files = [path] if os.path.isfile(path) else sorted(
        os.path.join(r, f) for r, _d, fs in os.walk(path) for f in fs if f.endswith((".yar", ".yara")))
    d = rules_dir()
    d.mkdir(parents=True, exist_ok=True)
    out = []
    for f in files:
        try:
            with open(f, encoding="utf-8", errors="replace", newline="\n") as fh:
                text = fh.read()
            rules = parse(text)
        except (OSError, YaraError) as e:
            out.append((f, str(e), 0))
            continue
        name = re.sub(r"[^A-Za-z0-9_.-]", "_", os.path.basename(f))[:64]
        dest = d / (name if name.endswith((".yar", ".yara")) else name + ".yar")
        with open(dest, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(dest, 0o600)
        out.append((f, None, len(rules)))
    return out


def files() -> list[str]:
    try:
        return sorted(str(rules_dir() / e.name) for e in os.scandir(rules_dir())
                      if e.name.endswith((".yar", ".yara")) and e.is_file(follow_symlinks=False))
    except OSError:
        return []


_cache: dict = {"sig": None, "rules": []}


def load_rules() -> list[Rule]:
    fs = files()
    sig = [(f, statsig.settling_at(f)) for f in fs]
    if sig != _cache["sig"]:
        out = []
        for f in fs:
            try:
                with open(f, encoding="utf-8", errors="replace", newline="\n") as fh:
                    out += parse(fh.read())
            except (OSError, YaraError):
                continue
        _cache.update(sig=sig, rules=out)
    return _cache["rules"]


def remove(name: str) -> bool:
    for f in files():
        if os.path.basename(f) == name:
            os.unlink(f)
            return True
    return False


# ── en el análisis ───────────────────────────────────────────────────────────
def _memfd(name: str, data: bytes) -> int:
    """Un fichero en memoria con esos bytes (heredable: el hijo lo abre por /proc/self/fd/N)."""
    fd = os.memfd_create(name, 0)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.lseek(fd, 0, os.SEEK_SET)
    except OSError:
        os.close(fd)
        raise
    return fd


_LIBC: list = []   # la libc, cargada en el padre: el hijo, entre fork y exec, solo llama


def _libc():
    if not _LIBC:
        import ctypes
        _LIBC.append(ctypes.CDLL(None, use_errno=True))
    return _LIBC[0]


def _unprivileged() -> None:
    """El hijo, antes de ejecutar yara: sin red (un espacio de red propio, vacío), con límites de CPU, memoria y
    ficheros, sin poder ganar privilegios, y como nobody. Si algo de esto falla, el hijo no ejecuta nada. Entre fork y
    exec no carga nada (la libc y `resource` ya están en el padre). Los procesos que pueda crear los acota el cgroup de
    quien lo lanza (TasksMax): un tope por uid (RLIMIT_NPROC) cuenta todos los procesos de nobody del sistema, y con
    uno solo de otro servicio el exec fallaría."""
    libc = _LIBC[0] if _LIBC else None
    if libc is None or libc.unshare(0x40000000) != 0:   # CLONE_NEWNET
        os._exit(97)
    for lim, val in ((resource.RLIMIT_CPU, YARA_CPU_S), (resource.RLIMIT_AS, YARA_MEM_MB * 1024 * 1024),
                     (resource.RLIMIT_FSIZE, 0), (resource.RLIMIT_CORE, 0)):
        resource.setrlimit(lim, (val, val))
    if libc.prctl(38, 1, 0, 0, 0) != 0:   # PR_SET_NO_NEW_PRIVS
        os._exit(97)
    os.setgroups([])
    os.setresgid(NOBODY, NOBODY, NOBODY)
    os.setresuid(NOBODY, NOBODY, NOBODY)
    if os.geteuid() == 0 or os.getuid() == 0:
        os._exit(97)


def _system_yara(data: bytes) -> list[dict] | None:
    """Con el programa yara instalado, él decide (todo YARA), sobre los MISMOS bytes que leyó y comprobó Arx
    (rev-caza-012c, Y1): en un fichero en memoria que el hijo hereda (/proc/self/fd/N); las reglas también así (nobody
    no lee el estado de Arx); un solo proceso y un solo plazo para todas; y sin privilegios (_unprivileged). None si
    no está, si no se puede bajar de privilegios o si falla: entonces juzga el motor propio, y se dice (last())."""
    exe = runcmd.tool("yara")   # el del sistema (SYSTEM_PATH), nunca el primero del PATH del proceso
    fs = files()
    _last.update(engine="own", why=None)
    if not exe or not fs:
        return None
    if not hasattr(os, "memfd_create") or not hasattr(os, "setresuid") or os.geteuid() != 0:
        _last["why"] = "unprivileged"   # sin root no se puede pasar a nobody (ni dejar la red): el motor propio
        return None
    fds: list[int] = []
    try:
        _libc()   # en el padre, antes del fork
        for f in fs:
            with open(f, "rb") as fh:
                fds.append(_memfd("arx-yara-rules", fh.read(MAX_RULES_BYTES + 1)[:MAX_RULES_BYTES]))
        target = _memfd("arx-yara-target", data)
        fds.append(target)
        # cada fichero de reglas en su espacio de nombres (n0, n1…): dos reglas con el mismo nombre no chocan, y la
        # salida dice de qué fichero es cada una
        argv = [exe, "--no-warnings", "--print-namespace", *(f"n{i}:/proc/self/fd/{fd}" for i, fd in enumerate(fds[:-1])),
                f"/proc/self/fd/{target}"]
        r = runcmd.run(argv, capture_output=True, text=True, timeout=YARA_TIMEOUT_S, pass_fds=tuple(fds),
                       preexec_fn=_unprivileged, env={"PATH": runcmd.SYSTEM_PATH, "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError) as e:
        _last["why"] = "failed" if not isinstance(e, subprocess.TimeoutExpired) else "timeout"
        return None
    finally:
        for fd in fds:
            try:
                os.close(fd)
            except OSError:
                pass
    if r.returncode == 97:
        _last["why"] = "unprivileged"
        return None
    if r.returncode != 0:
        _last["why"] = "failed"
        return None
    hits = []
    for line in textlines(r.stdout):
        ns, _, name = line.split(" ", 1)[0].partition(":")
        idx = int(ns[1:]) if ns[:1] == "n" and ns[1:].isdigit() else -1
        if name and 0 <= idx < len(fs):
            hits.append({"rule": f"yara:{name}", "sev": "malicious",
                         "why": tr("YARA rule {n} ({f})", n=name, f=os.path.basename(fs[idx]))})
    _last.update(engine="system", why=None)
    return hits


def last() -> dict:
    """Qué juzgó las reglas YARA la última vez: el programa yara sin privilegios o el motor propio, y por qué."""
    return dict(_last)


def last_text() -> str | None:
    if _last.get("engine") == "system":
        return tr("the yara program, without privileges or network, on the bytes Arx read")
    if _last.get("engine") == "own":
        why = {"unprivileged": tr("the yara program could not run without privileges"),
               "failed": tr("the yara program failed"),
               "timeout": tr("the yara program ran out of time")}.get(_last.get("why") or "")
        return tr("Arx's own engine ({why})", why=why) if why else tr("Arx's own engine")
    return None


def hits(data: bytes, size: int, path: str | None = None) -> list[dict]:
    """Las reglas YARA importadas que casan (el programa yara si está; si no, el motor propio)."""
    if path:   # solo en `arx scan` (con ruta); lo que se le da es lo leído, nunca la ruta
        sys_hits = _system_yara(data)
        if sys_hits is not None:
            return sys_hits
    out = []
    for r in load_rules():
        if r.matches(data, size):
            out.append({"rule": f"yara:{r.name}", "sev": r.sev,
                        "why": tr("YARA rule {n}{d}", n=r.name, d=f": {r.description}" if r.description else "")})
    return out
