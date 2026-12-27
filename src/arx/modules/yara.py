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

from arx import config, fswalk, runcmd
from arx.i18n import tr
from arx.modules import statsig
from arx.textio import textlines
from arx.modules import treeops

MAX_RULES_BYTES = 2 * 1024 * 1024
MAX_HEX_JUMP = 1024
MAX_MATCHES = 1000
MAX_PATTERN = 4096
YARA_TIMEOUT_S = 30             # un solo plazo para todas las reglas (rev-caza-012c, Y1)
YARA_CPU_S = 25
YARA_MEM_MB = 1024
YARA_NPROC = 16                 # con un uid propio, el tope de procesos (e hilos) es solo de este análisis
YARA_OUT_MAX = 1 << 20
NOBODY = 65534
# rev-cierre (B2): un uid propio por análisis, de un rango que no reparte nadie: por encima de los de systemd-nspawn
# (524288-1879048191) y por debajo de 2^31 (hay programas que leen el uid con signo)
UID_LO, UID_HI = 1879048192, 2147483646
CLONE_NEWNET, CLONE_NEWIPC, CLONE_NEWNS, CLONE_THREAD = 0x40000000, 0x08000000, 0x00020000, 0x00010000
MS_RDONLY, MS_NOSUID, MS_NODEV, MS_REMOUNT, MS_BIND, MS_REC, MS_PRIVATE = 1, 2, 4, 32, 4096, 16384, 1 << 18
# rev-cierre (B7): la raíz del hijo. Los programas del sistema (para ejecutar yara y cargar sus bibliotecas), de solo
# lectura; de /etc, solo lo que lee el cargador
SYSTEM_DIRS = ("usr", "bin", "sbin", "lib", "lib32", "lib64", "libx32")
LOADER_FILES = ("/etc/ld.so.cache", "/etc/ld.so.preload")
LOADER_MAX = 16 * 1024 * 1024
PR_SET_PDEATHSIG, PR_SET_NO_NEW_PRIVS, PR_SET_SECCOMP, SECCOMP_MODE_FILTER = 1, 38, 22, 2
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
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":   # un comentario separa como un espacio («rule/**/x»)
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            out.append(" ")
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


INCLUDE_RE = re.compile(r'^[ \t]*include[ \t]+"((?:[^"\\\n]|\\.)*)"[ \t]*$', re.M)
INCLUDE_DEPTH = 8


def includes(text: str) -> list[str]:
    """Los ficheros que incluye (include "…"), fuera de comentarios."""
    return INCLUDE_RE.findall(_strip_comments(text))


def stored_includes() -> list[str]:
    """Los ficheros de reglas guardados que aún usan include (los guardó una versión de antes): ni el hijo de yara ni
    el motor propio tienen lo incluido."""
    out = []
    for f in files():
        try:
            with open(f, encoding="utf-8", errors="replace", newline="\n") as fh:
                if includes(fh.read(MAX_RULES_BYTES)):
                    out.append(f)
        except OSError:
            continue
    return out


def _inline(path: str, text: str, seen: tuple = (), depth: int = 0) -> str:
    """rev-cierre (yara, remate 2): cada `include "…"` sustituido por su fichero (relativo al que lo incluye), con su
    propio contenido incluido también: lo guardado no depende de otros ficheros (el hijo de yara solo ve sus reglas, y
    el motor propio, lo que se guarda). YaraError si no se puede leer, si se repite en círculo o si crece de más."""
    if depth > INCLUDE_DEPTH:
        raise YaraError(tr("too many nested includes"))
    real = os.path.realpath(path)
    seen = (*seen, real)

    def one(m: re.Match) -> str:
        target = os.path.join(os.path.dirname(real), m.group(1).replace('\\"', '"'))
        if os.path.realpath(target) in seen:
            raise YaraError(tr("include \"{f}\" includes itself again", f=m.group(1)))
        try:
            with open(target, encoding="utf-8", errors="replace", newline="\n") as fh:
                inner = fh.read(MAX_RULES_BYTES + 1)
        except OSError as e:
            raise YaraError(tr("include \"{f}\" cannot be read ({e})", f=m.group(1),
                               e=e.strerror or type(e).__name__)) from None
        return f"// include \"{m.group(1)}\" (Arx: inlined)\n" + _inline(target, inner, seen, depth + 1) + "\n"
    out = INCLUDE_RE.sub(one, text) if includes(text) else text
    if len(out) > MAX_RULES_BYTES:
        raise YaraError(tr("the rules file is too big"))
    return out


def import_path(path: str) -> list[tuple[str, str | None, int]]:
    """[(fichero, motivo si se rechazó o None, nº de reglas)]. Sus `include "…"` van dentro del fichero guardado."""
    files = [path] if os.path.isfile(path) else sorted(
        os.path.join(r, f) for r, _d, fs in fswalk.tree(path) for f in fs if f.endswith((".yar", ".yara")))
    d = rules_dir()
    d.mkdir(parents=True, exist_ok=True)
    out = []
    for f in files:
        try:
            with open(f, encoding="utf-8", errors="replace", newline="\n") as fh:
                text = _inline(f, fh.read())
            rules = parse(text)
        except (OSError, YaraError) as e:
            out.append((f, str(e), 0))
            continue
        name = re.sub(r"[^A-Za-z0-9_.-]", "_", os.path.basename(f))[:64]
        dest = d / (name if name.endswith((".yar", ".yara")) else name + ".yar")
        config.write_file(dest, text)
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
            treeops.remove(f, missing_ok=False)
            return True
    return False


# ── en el análisis ───────────────────────────────────────────────────────────
def _mountpoint() -> str | None:
    """Donde el hijo monta su raíz, en SU espacio de montajes (fuera de él, una carpeta vacía de root): None si no se
    puede tener tal cual (otro dueño, un enlace)."""
    import stat as _stat
    from pathlib import Path
    path = (config.run_dir() or Path("/run/arx")) / "yara-root"
    try:
        os.makedirs(path, 0o700, exist_ok=True)
        st = os.lstat(path)
    except OSError:
        return None
    if not _stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o022:
        return None
    return str(path)


def root_plan(exe: str, rules: list[bytes], data: bytes) -> dict:
    """rev-cierre (B7): lo que verá el hijo como su raíz, preparado en el padre: una tmpfs que acaba de solo lectura con
    /usr y las bibliotecas montados de solo lectura (y la carpeta de yara si vive fuera), lo que lee el cargador de
    /etc, las reglas (/rN.yar) y el fichero que analiza (/target). Nada más: ni /etc, ni /home, ni /proc, ni /tmp."""
    import stat as _stat
    entries: list[tuple[str, str, object]] = []
    for name in SYSTEM_DIRS:
        p = "/" + name
        try:
            st = os.lstat(p)
            if _stat.S_ISLNK(st.st_mode):
                entries.append(("link", p, os.readlink(p)))
            elif _stat.S_ISDIR(st.st_mode):
                entries.append(("dir", p, None))
        except OSError:
            continue
    real = os.path.realpath(exe)
    if not any(k == "dir" and real.startswith(p + "/") for k, p, _x in entries):
        prefix = os.path.dirname(os.path.dirname(real))     # /opt/yara/bin/yara → /opt/yara (con su lib)
        if prefix not in ("", "/"):
            entries.append(("dir", prefix, None))
    for f in LOADER_FILES:
        try:
            with open(f, "rb") as fh:
                entries.append(("file", f, fh.read(LOADER_MAX)))
        except OSError:
            continue
    names = []
    for i, text in enumerate(rules):
        entries.append(("file", f"/r{i}.yar", text))
        names.append(f"/r{i}.yar")
    entries.append(("file", "/target", data))
    size = sum(len(x) for k, _p, x in entries if k == "file") + (1 << 20)
    return {"entries": entries, "size": size, "rules": names, "target": "/target"}


def _build_root(plan: dict, libc, mnt: str) -> None:
    """En el hijo (aún root, ya en su espacio de montajes privado): monta y llena su raíz, la deja de solo lectura y
    entra en ella. OSError si algo falla."""
    def mount(src, dst, fstype, flags, data=None):
        if libc.mount(src, os.fsencode(dst), fstype, flags, data) != 0:
            raise OSError(f"mount {dst}")
    mount(b"arx-yara", mnt, b"tmpfs", MS_NOSUID | MS_NODEV,
          f"size={plan['size']},nr_inodes=4096,mode=0755".encode())
    for kind, path, extra in plan["entries"]:
        dst = mnt + path
        if kind == "link":
            os.symlink(extra, dst)
        elif kind == "dir":
            os.makedirs(dst, 0o755, exist_ok=True)
            mount(os.fsencode(path), dst, None, MS_BIND | MS_REC)
            mount(None, dst, None, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV)
        else:
            os.makedirs(os.path.dirname(dst), 0o755, exist_ok=True)
            fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o444)
            try:
                view = memoryview(extra)
                while view:
                    view = view[os.write(fd, view):]
            finally:
                os.close(fd)
    mount(None, mnt, None, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV)
    os.chroot(mnt)
    os.chdir("/")


_LIBC: list = []   # la libc, cargada en el padre: el hijo, entre fork y exec, solo llama


def _libc():
    if not _LIBC:
        import ctypes
        _LIBC.append(ctypes.CDLL(None, use_errno=True))
    return _LIBC[0]


def _ranges(path: str) -> list[tuple[int, int]]:
    """Los rangos de /etc/subuid o /etc/subgid («cuenta:inicio:cuántos»)."""
    out = []
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            for line in textlines(f.read(1 << 20)):
                part = line.split(":")
                if len(part) == 3 and part[1].isdigit() and part[2].isdigit():
                    out.append((int(part[1]), int(part[1]) + int(part[2])))
    except OSError:
        pass
    return out


def _uids_in_use(proc: str = "/proc") -> set[int]:
    """Los uid y gid (real, efectivo, guardado y de ficheros) de todo proceso: /proc los da como los ve el núcleo,
    también los de un contenedor con otro espacio de nombres de usuario."""
    out: set[int] = set()
    try:
        pids = [p for p in os.listdir(proc) if p.isdigit()]
    except OSError:
        return out
    for p in pids:
        try:
            with open(f"{proc}/{p}/status", encoding="ascii", errors="replace", newline="\n") as f:
                text = f.read(8192)
        except OSError:
            continue
        for line in textlines(text):
            if line.startswith(("Uid:", "Gid:")):
                out.update(int(x) for x in line.split()[1:5] if x.isdigit())
    return out


def free_uid(proc: str = "/proc", tries: int = 64) -> int | None:
    """rev-cierre (B2): un uid (y el mismo gid) para este análisis que no tenga nadie: al azar en [UID_LO, UID_HI],
    sin entrada en passwd ni en group, fuera de /etc/subuid y /etc/subgid y sin ningún proceso que lo use. None si no
    se encuentra (entonces juzga el motor propio)."""
    import grp
    import pwd
    import secrets
    busy = _uids_in_use(proc)
    ranges = _ranges("/etc/subuid") + _ranges("/etc/subgid")
    for _ in range(tries):
        u = UID_LO + secrets.randbelow(UID_HI - UID_LO + 1)
        if u in busy or any(lo <= u < hi for lo, hi in ranges):
            continue
        try:
            pwd.getpwuid(u)
            continue
        except KeyError:
            pass
        try:
            grp.getgrgid(u)
            continue
        except KeyError:
            pass
        return u
    return None


# ── el filtro de llamadas del hijo (rev-cierre, B4) ───────────────────────────────────────────────────────────────
AUDIT_ARCH = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7, "ppc64le": 0xC0000015, "s390x": 0x80000016,
              "riscv64": 0xC00000F3}
# lo que yara no necesita y abre camino fuera del encierro: sockets (D-Bus, el varlink de resolved), la IPC SysV, ptrace
# y process_vm_*, crear procesos (fork, vfork, clone sin CLONE_THREAD), espacios de nombres, io_uring (hace E/S sin
# pasar por el filtro) y bpf. En ppc64le y s390x, además, ipc y socketcall (y spu_create), que son varias de esas en una
DENY = {"x86_64": (41, 53, 101, 310, 311, 57, 58, 29, 30, 31, 67, 64, 65, 66, 220, 68, 69, 70, 71, 272, 308,
                   425, 426, 427, 321),
        "aarch64": (198, 199, 117, 270, 271, 194, 195, 196, 197, 190, 191, 192, 193, 186, 187, 188, 189, 97, 268,
                    425, 426, 427, 280),
        "ppc64le": (326, 333, 26, 351, 352, 2, 189, 395, 397, 396, 398, 393, 394, 392, 399, 400, 401, 402, 282, 350,
                    425, 426, 427, 361, 117, 102, 279),
        "s390x": (359, 360, 26, 340, 341, 2, 190, 395, 397, 396, 398, 393, 394, 392, 399, 400, 401, 402, 303, 339, 425,
                  426, 427, 351, 117, 102),
        "riscv64": (198, 199, 117, 270, 271, 194, 195, 196, 197, 190, 191, 192, 193, 186, 187, 188, 189, 97, 268, 425,
                    426, 427, 280)}
# rev-cierre (B7): nada que cree, borre, renombre o cambie un fichero por su ruta, en ninguna parte (también si una
# carpeta montada quedase escribible): crear, enlazar, borrar, renombrar, truncar, permisos, dueño, fechas y atributos
WRITE_DENY = {"x86_64": (85, 83, 258, 133, 259, 84, 86, 265, 88, 266, 87, 263, 82, 264, 316, 76, 77, 285, 90, 91,
                         268, 452, 92, 93, 94, 260, 132, 235, 261, 280, 188, 189, 190, 197, 198, 199, 463, 466, 303,
                         304, 161, 165, 166, 155),
              "aarch64": (34, 33, 35, 36, 37, 38, 276, 45, 46, 47, 52, 53, 452, 54, 55, 88, 5, 6, 7, 14, 15, 16, 463,
                          466, 264, 265, 51, 40, 39, 41),
              "ppc64le": (8, 39, 287, 14, 288, 40, 9, 294, 83, 295, 10, 292, 38, 293, 357, 92, 93, 309, 15, 94, 297,
                          452, 181, 95, 16, 289, 30, 251, 290, 304, 209, 210, 211, 218, 219, 220, 463, 466, 345, 346,
                          61, 21, 22, 52, 203),
              "s390x": (8, 39, 289, 14, 290, 40, 9, 296, 83, 297, 10, 294, 38, 295, 347, 92, 93, 314, 15, 94, 299, 452,
                        212, 207, 198, 291, 30, 313, 292, 315, 224, 225, 226, 233, 234, 235, 463, 466, 335, 336, 61,
                        21, 22, 52, 217),
              "riscv64": (34, 33, 35, 36, 37, 38, 276, 45, 46, 47, 52, 53, 452, 54, 55, 88, 5, 6, 7, 14, 15, 16, 463,
                          466, 264, 265, 51, 40, 39, 41)}
# abrir: solo para leer (open lleva las banderas en el segundo argumento; openat, en el tercero)
OPEN_FLAGS_ARG = {"x86_64": {2: 1, 257: 2}, "aarch64": {56: 2}, "ppc64le": {5: 1, 286: 2}, "s390x": {5: 1, 288: 2},
                  "riscv64": {56: 2}}
OPEN_WRITE_FLAGS = 0o1 | 0o2 | 0o100 | 0o1000      # O_WRONLY, O_RDWR, O_CREAT, O_TRUNC (O_TMPFILE lleva una de las dos)
OPENAT2_NR = 437                                  # sus banderas van en una estructura: ENOSYS, y glibc usa openat
CLONE_NR = {"x86_64": 56, "aarch64": 220, "ppc64le": 120, "s390x": 120, "riscv64": 220}
CLONE3_NR = 435
SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO = 0x7FFF0000, 0x00050000
EPERM, ENOSYS = 1, 38


def seccomp_filter() -> bytes:
    """El filtro (BPF clásico) para el hijo: por arquitectura (las de AUDIT_ARCH; x32 y cualquier otra, todo negado con
    EPERM), lo de DENY y WRITE_DENY con EPERM, abrir solo para leer, clone solo con CLONE_THREAD (los hilos de yara) y
    clone3 y openat2 con ENOSYS (glibc vuelve a clone y a openat, cuyas banderas mira el filtro). Lo demás se deja."""
    from arx.modules import gate
    prog: list = []

    def ins(code, k, jt=None, jf=None):
        prog.append([code, jt, jf, k])
    LD, JEQ, JGE, JSET, RET = 0x20, 0x15, 0x35, 0x45, 0x06
    ins(LD, 4)                                                       # seccomp_data.arch
    for arch, number in AUDIT_ARCH.items():                          # cada una con sus finales: un salto llega a 255
        def at(label, arch=arch):
            return f"{arch} {label}"

        def low(n, arch=arch):                                       # args[n], la parte baja
            return 16 + 8 * n + (4 if arch in gate.BIG_ENDIAN_ABIS else 0)
        ins(JEQ, number, None, at("next"))
        ins(LD, 0)                                                   # seccomp_data.nr
        if arch == "x86_64":
            ins(JGE, 0x40000000, at("eperm"), None)                  # x32
        for nr in DENY[arch] + WRITE_DENY[arch]:
            ins(JEQ, nr, at("eperm"), None)
        ins(JEQ, CLONE3_NR, at("enosys"), None)
        ins(JEQ, OPENAT2_NR, at("enosys"), None)
        ins(JEQ, CLONE_NR[arch], at("clone"), None)
        for nr, arg in OPEN_FLAGS_ARG[arch].items():
            ins(JEQ, nr, at(f"open{arg}"), None)
        ins(RET, SECCOMP_RET_ALLOW)
        prog.append(at("clone"))
        ins(LD, low(gate.CLONE_FLAGS_ARG.get(arch, 0)))
        ins(JSET, CLONE_THREAD, at("allow"), at("eperm"))
        for arg in sorted(set(OPEN_FLAGS_ARG[arch].values())):
            prog.append(at(f"open{arg}"))
            ins(LD, low(arg))
            ins(JSET, OPEN_WRITE_FLAGS, at("eperm"), at("allow"))
        prog.append(at("allow"))
        ins(RET, SECCOMP_RET_ALLOW)
        prog.append(at("eperm"))
        ins(RET, SECCOMP_RET_ERRNO | EPERM)
        prog.append(at("enosys"))
        ins(RET, SECCOMP_RET_ERRNO | ENOSYS)
        prog.append(at("next"))
    ins(RET, SECCOMP_RET_ERRNO | EPERM)
    labels, pos = {}, 0
    for p in prog:
        if isinstance(p, str):
            labels[p] = pos
        else:
            pos += 1
    out, pos = bytearray(), 0
    for p in prog:
        if isinstance(p, str):
            continue
        code, jt, jf, k = p

        def rel(lbl):
            if lbl is None:
                return 0
            d = labels[lbl] - pos - 1
            if not 0 <= d <= 255:
                raise ValueError("seccomp: jump too far")
            return d
        out += struct.pack("=HBBI", code, rel(jt), rel(jf), k & 0xFFFFFFFF)      # en el orden de esta máquina
        pos += 1
    return bytes(out)


def _child(uid: int, parent: int, fprog: int, plan: dict | None = None, mnt: str | None = None):
    """El hijo, antes de ejecutar yara, como función para preexec_fn (todo preparado en el padre; aquí solo llamadas):
    sin red ni IPC (espacios propios, vacíos); en su propio espacio de montajes, con su raíz (B7: _build_root, de solo
    lectura: los programas del sistema, las reglas y el fichero que analiza); límites de CPU, memoria, ficheros y
    procesos; sin poder ganar privilegios; con el uid y el gid propios de este análisis (los tres de cada uno,
    comprobados); que muera si muere Arx (PR_SET_PDEATHSIG, después de cambiar de credenciales, que lo borra, y
    comprobando que Arx sigue siendo el padre); y el filtro de llamadas. Si algo de esto falla, el hijo sale con 97 y
    no ejecuta nada."""
    import ctypes
    filt = ctypes.c_void_p(fprog)   # un puntero entero (64 bits): sin el tipo, ctypes lo pasaría como int y lo cortaría

    def fail(step: str) -> None:
        """Sale con 97 diciendo en qué paso (y su errno) por la salida de errores: lo lee _launch (last_text)."""
        try:
            err = ctypes.get_errno()
            os.write(2, f"arx-yara-child: {step} ({os.strerror(err) if err else '-'})\n".encode())
        finally:
            os._exit(97)

    def run() -> None:
        libc = _LIBC[0] if _LIBC else None
        if libc is None or plan is None or mnt is None:
            fail("prepare")
        if libc.unshare(CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWNS) != 0:
            fail("unshare")
        # que nada de lo que se monta aquí se propague fuera (systemd deja / compartido)
        if libc.mount(None, b"/", None, MS_REC | MS_PRIVATE, None) != 0:
            fail("mount private")
        try:
            _build_root(plan, libc, mnt)
        except OSError as e:
            fail(str(e)[:80])
        for lim, val in ((resource.RLIMIT_CPU, YARA_CPU_S), (resource.RLIMIT_AS, YARA_MEM_MB * 1024 * 1024),
                         (resource.RLIMIT_FSIZE, 0), (resource.RLIMIT_CORE, 0), (resource.RLIMIT_NPROC, YARA_NPROC)):
            resource.setrlimit(lim, (val, val))
        if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            fail("no_new_privs")
        os.setgroups([])
        os.setresgid(uid, uid, uid)
        os.setresuid(uid, uid, uid)
        if os.getresuid() != (uid, uid, uid) or os.getresgid() != (uid, uid, uid):
            fail("credentials")
        if libc.prctl(PR_SET_PDEATHSIG, 9, 0, 0, 0) != 0 or os.getppid() != parent:
            fail("pdeathsig")
        if libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, filt, 0, 0) != 0:
            fail("seccomp")
    return run


_child_said: list = []   # el paso en que el hijo no pudo encerrarse (lo que escribió antes de salir con 97)


def _launch(argv: list, pass_fds: tuple, preexec) -> tuple[int | None, str]:
    """yara, sin la terminal del operador (rev-cierre, B1: la entrada es /dev/null y va en una sesión propia, sin
    terminal de control) y con un solo plazo. Al acabar (bien, mal o por el plazo) se mata su grupo entero ANTES de
    recoger al proceso: mientras no se recoge, su número no puede ser de otro. (código, salida); código None si venció
    el plazo."""
    import selectors
    import signal
    import time
    exe, env = runcmd.prepare(argv, {"PATH": runcmd.SYSTEM_PATH, "LC_ALL": "C"})
    proc = subprocess.Popen(argv, executable=exe, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, pass_fds=pass_fds, preexec_fn=preexec, start_new_session=True)
    end = time.monotonic() + YARA_TIMEOUT_S
    out, err = bytearray(), bytearray()
    timed_out = False
    sel = selectors.DefaultSelector()
    try:
        for f in (proc.stdout, proc.stderr):
            sel.register(f, selectors.EVENT_READ)
        while sel.get_map():
            left = end - time.monotonic()
            if left <= 0:
                timed_out = True
                break
            for key, _ev in sel.select(left):
                chunk = os.read(key.fd, 65536)
                if not chunk:
                    sel.unregister(key.fileobj)
                elif key.fileobj is proc.stdout and len(out) < YARA_OUT_MAX:
                    out += chunk[:YARA_OUT_MAX - len(out)]
                elif key.fileobj is proc.stderr and len(err) < 4096:
                    err += chunk[:4096 - len(err)]
        while not timed_out:   # cerró su salida: que termine, sin recogerlo aún
            if os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None:
                break
            if time.monotonic() >= end:
                timed_out = True
                break
            time.sleep(0.01)
    finally:
        sel.close()
        try:
            os.killpg(proc.pid, signal.SIGKILL)   # B3: el grupo entero, también si acabó bien
        except (ProcessLookupError, PermissionError):
            pass
        rc = proc.wait()
        for f in (proc.stdout, proc.stderr):
            f.close()
    _child_said[:] = [line[len("arx-yara-child: "):][:120] for line in textlines(err.decode("utf-8", "replace"))
                      if line.startswith("arx-yara-child: ")][:1]
    return (None if timed_out else rc), out.decode("utf-8", "replace")


def rule_names(text: bytes) -> set[str]:
    """Los nombres de las reglas de un fichero, sin sus comentarios (lo que yara puede decir que casó)."""
    return {m.group(1) for m in _RULE_RE.finditer(_strip_comments(text.decode("utf-8", "replace")))}


def _system_yara(data: bytes) -> list[dict] | None:
    """Con el programa yara instalado, él decide (todo YARA), sobre los MISMOS bytes que leyó y comprobó Arx
    (rev-caza-012c, Y1): copiados a la raíz propia del hijo (B7), con las reglas (nobody no lee el estado de Arx), y lo
    único que ve de este sistema son sus programas; un solo proceso y un solo plazo para todas; y sin privilegios. De
    lo que dice, solo cuenta una regla que esté en su fichero. None si no está, si no se puede bajar de privilegios o
    si falla: entonces juzga el motor propio, y se dice (last())."""
    exe = runcmd.tool("yara")   # el del sistema (SYSTEM_PATH), nunca el primero del PATH del proceso
    fs = files()
    _last.update(engine="own", why=None, step=None)
    _child_said.clear()
    if not exe or not fs:
        return None
    arch = os.uname().machine
    if not hasattr(os, "setresuid") or os.geteuid() != 0 or arch not in AUDIT_ARCH:
        _last["why"] = "unprivileged"   # sin root no se puede pasar a otro uid (ni dejar la red): el motor propio
        return None
    uid, mnt = free_uid(), _mountpoint()
    if uid is None or mnt is None:
        _last["why"] = "unprivileged"
        return None
    import ctypes
    flt = seccomp_filter()
    fbuf = ctypes.create_string_buffer(flt, len(flt))
    fprog = ctypes.create_string_buffer(struct.pack("<HxxxxxxQ", len(flt) // 8, ctypes.addressof(fbuf)), 16)
    try:
        _libc()   # en el padre, antes del fork
        texts = []
        for f in fs:
            with open(f, "rb") as fh:
                texts.append(fh.read(MAX_RULES_BYTES + 1)[:MAX_RULES_BYTES])
        names = [rule_names(t) for t in texts]
        if any(includes(t.decode("utf-8", "replace")) for t in texts):
            # guardado por una versión de antes, sin sus include dentro: en la raíz del hijo no están, y el motor
            # propio no tiene sus reglas: sin veredicto («include»), nunca «limpio» (arx yara import lo arregla)
            _last["why"] = "include"
            return None
        plan = root_plan(exe, texts, data)
        # cada fichero de reglas en su espacio de nombres (n0, n1…): dos reglas con el mismo nombre no chocan, y la
        # salida dice de qué fichero es cada una
        argv = [exe, "--no-warnings", "--print-namespace", *(f"n{i}:{p}" for i, p in enumerate(plan["rules"])),
                plan["target"]]
        rc, out = _launch(argv, (), _child(uid, os.getpid(), ctypes.addressof(fprog), plan, mnt))
    except (OSError, subprocess.SubprocessError):
        _last["why"] = "failed"
        return None
    if rc is None:
        _last["why"] = "timeout"     # rev-cierre (B5): el fichero lo colgó: sin veredicto, salvo coincidencias propias
        return None
    if rc == 97:
        _last.update(why="unprivileged", step=_child_said[0] if _child_said else None)
        return None
    if rc < 0:
        _last["why"] = "killed"      # B5: muerto por una señal (también la de su tope de CPU o de memoria)
        return None
    if rc != 0:
        _last["why"] = "failed"
        return None
    hits = []
    for line in textlines(out):
        ns, _, name = line.split(" ", 1)[0].partition(":")
        idx = int(ns[1:]) if ns[:1] == "n" and ns[1:].isdigit() else -1
        if not (name and 0 <= idx < len(fs)):
            continue
        if name not in names[idx]:   # una regla que yara dice y Arx no ve en su fichero: no se tira en silencio
            _last["why"] = "unmatched"
            return None
        hits.append({"rule": f"yara:{name}", "sev": "malicious",
                     "why": tr("YARA rule {n} ({f})", n=name, f=os.path.basename(fs[idx]))})
    _last.update(engine="system", why=None)
    return hits


def confinement_problem() -> str | None:
    """Por qué el programa yara no podría correr encerrado aquí (lo que comprueba _system_yara antes de lanzarlo, y que
    este contexto deje crear los espacios de nombres y montar), o None. Para doctor: con qué motor se juzga."""
    if not hasattr(os, "setresuid") or os.geteuid() != 0:
        return tr("it needs root")
    if os.uname().machine not in AUDIT_ARCH:
        return tr("this architecture has no call filter for it ({arch})", arch=os.uname().machine)
    if free_uid() is None:
        return tr("no free uid for the analysis")
    mnt = _mountpoint()
    if mnt is None:
        return tr("its mount point is not a folder of root only")
    unshare = runcmd.tool("unshare")
    if unshare:
        try:
            r = runcmd.run([unshare, "--mount", "--net", "--ipc", "--propagation", "private", "mount", "-t", "tmpfs",
                            "-o", "size=4k", "arx-yara-probe", mnt], capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.SubprocessError) as e:
            return tr("its namespaces could not be tried ({e})", e=type(e).__name__)
        if r.returncode != 0:
            return tr("this context does not let it create its namespaces or mount ({err})",
                      err=str(r.stderr or "").strip()[:120] or r.returncode)
    return None


def last() -> dict:
    """Qué juzgó las reglas YARA la última vez: el programa yara sin privilegios o el motor propio, y por qué."""
    return dict(_last)


def last_text() -> str | None:
    if _last.get("engine") == "system":
        return tr("the yara program, without privileges or network, on the bytes Arx read")
    if _last.get("engine") == "own":
        why = {"unprivileged": tr("the yara program could not run without privileges"),
               "failed": tr("the yara program failed"),
               "unmatched": tr("the yara program named a rule Arx does not find in its file"),
               "include": tr("a rules file still uses include: import it again with  arx yara import"),
               "timeout": tr("the yara program ran out of time"),
               "killed": tr("the yara program was killed by a signal")}.get(_last.get("why") or "")
        if why and _last.get("step"):   # en qué paso del encierro no pudo
            why = f"{why}: {_last['step']}"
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
