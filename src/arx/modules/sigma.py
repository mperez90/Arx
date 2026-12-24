"""Arx · sigma — reglas Sigma importadas, sobre lo que Arx ya ve (W11, 0.1.0).

`arx sigma import regla.yml|carpeta` valida y copia cada regla a la configuración; el guardián las evalúa sobre los
eventos de `process_creation` que captura: lo que ejecutan los servicios y los contenedores (Image, CommandLine,
ParentImage, ParentCommandLine, User, ProcessId, ParentProcessId). Las sesiones interactivas no: Arx no captura cada
comando de cada persona (coste y privacidad). Las conexiones de red las decide el kernel (nftables) sin pasar por
aquí: las reglas `network_connection` se rechazan al importar, y se dice.

El subconjunto de Sigma que se entiende: mapas (Y entre campos), listas (O), valores con comodines `*` y `?`, sin
distinguir mayúsculas; modificadores `contains`, `startswith`, `endswith`, `all`, `re`, `cidr` (y `windash`, que en
Linux no cambia nada); condiciones con `and`, `or`, `not`, paréntesis, `1 of x*`, `all of x*`, `1 of them`,
`all of them`. Lo que no (agregaciones `| count()`, `near`, otras categorías) se rechaza al importar y se dice por qué.

Una regla importada es un dato, no un actuador: solo AVISA (nivel 0), nunca contiene, y su nivel se respeta hasta
alto (una regla «critical» no puede hacer que Arx actúe solo). Las técnicas de ATT&CK de sus etiquetas viajan con el
aviso.

El YAML lo lee un analizador mínimo propio (sin dependencias): mapas, listas, cadenas con y sin comillas, bloques `|`
y `>`, y listas `[a, b]`; nada que ejecute código.
"""
from __future__ import annotations

import fnmatch
import hashlib
import ipaddress
import os
import re

from arx import config
from arx.i18n import tr
from arx.modules import statsig
from arx.textio import textlines
from arx.modules import treeops

CATEGORIES = ("process_creation",)
MODIFIERS = {"contains", "startswith", "endswith", "all", "re", "cidr", "windash"}
LEVEL_SEV = {"informational": "info", "low": "low", "medium": "med", "high": "high", "critical": "high"}
MAX_RULES = 500
MAX_RULE_BYTES = 256 * 1024
MAX_RE = 512
MAX_VALUE = 4096
_TECH = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.I)


class YamlError(ValueError):
    pass


# ── YAML mínimo ──────────────────────────────────────────────────────────────
def _strip_comment(line: str) -> str:
    out, q = [], None
    for i, ch in enumerate(line):
        if q:
            if ch == q and not (q == '"' and i and line[i - 1] == "\\"):
                q = None
        elif ch in "'\"":
            q = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out).rstrip()


def _scalar(text: str):
    t = text.strip()
    if t == "" or t in ("~", "null", "Null", "NULL"):
        return None
    if len(t) >= 2 and t[0] == t[-1] == "'":
        return t[1:-1].replace("''", "'")
    if len(t) >= 2 and t[0] == t[-1] == '"':
        return re.sub(r'\\(["\\nt/])', lambda m: {"n": "\n", "t": "\t"}.get(m.group(1), m.group(1)), t[1:-1])
    if t.startswith("[") and t.endswith("]"):
        inner = t[1:-1].strip()
        return [_scalar(x) for x in _split_flow(inner)] if inner else []
    if t.startswith("{") and t.endswith("}"):   # mapa en flujo: {category: process_creation, product: linux}
        out = {}
        for part in _split_flow(t[1:-1].strip()):
            if not part:
                continue
            kv = _split_key(part)
            if kv is None:
                raise YamlError(f"cannot read «{part}» in a {{…}} map")
            out[kv[0]] = _scalar(kv[1])
        return out
    if t in ("true", "True"):
        return True
    if t in ("false", "False"):
        return False
    if re.fullmatch(r"-?\d+", t):
        return int(t)
    return t


def _split_flow(text: str) -> list[str]:
    out, cur, q, depth = [], [], None, 0
    for ch in text:
        if q:
            cur.append(ch)
            if ch == q:
                q = None
        elif ch in "'\"":
            q = ch
            cur.append(ch)
        elif ch in "[{":
            depth += 1
            cur.append(ch)
        elif ch in "]}":
            depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    out.append("".join(cur))
    return [x.strip() for x in out]


def _split_key(text: str) -> tuple[str, str] | None:
    """`clave: valor` (la clave puede llevar |modificadores). None si la línea no es una clave."""
    q = None
    for i, ch in enumerate(text):
        if q:
            if ch == q:
                q = None
        elif ch in "'\"":
            q = ch
        elif ch == ":" and (i + 1 == len(text) or text[i + 1] in " \t"):
            key = text[:i].strip()
            if key.startswith(("'", '"')):
                key = _scalar(key)
            return str(key), text[i + 1:].strip()
    return None


def load_yaml(text: str):
    lines = []
    raw = textlines(text.replace("\t", "    "))
    i = 0
    while i < len(raw):
        line = raw[i]
        if line.strip() in ("---", "..."):
            i += 1
            continue
        stripped = _strip_comment(line)
        if stripped.strip():
            lines.append((len(stripped) - len(stripped.lstrip(" ")), stripped.strip(), i))
        i += 1
    pos = [0]

    def block(indent: int):
        if pos[0] >= len(lines):
            return None
        ind, text, _n = lines[pos[0]]
        if text.startswith("- ") or text == "-":
            return seq(ind)
        return mapping(ind)

    def block_scalar(parent_indent: int, folded: bool, start_line: int) -> str:
        out = []
        j = start_line + 1
        while j < len(raw) and (not raw[j].strip() or len(raw[j]) - len(raw[j].lstrip(" ")) > parent_indent):
            out.append(raw[j].strip())
            j += 1
        while pos[0] < len(lines) and lines[pos[0]][2] < j:
            pos[0] += 1
        return (" " if folded else "\n").join(out).strip()

    def value_after(rest: str, ind: int, lineno: int):
        if rest in ("|", "|-", ">", ">-"):
            return block_scalar(ind, rest.startswith(">"), lineno)
        if rest:
            return _scalar(rest)
        if pos[0] < len(lines) and lines[pos[0]][0] > ind:
            return block(lines[pos[0]][0])
        if pos[0] < len(lines) and lines[pos[0]][0] == ind and lines[pos[0]][1].startswith("- "):
            return seq(ind)   # una lista al mismo nivel que su clave (estilo habitual de Sigma)
        return None

    def mapping(ind: int) -> dict:
        out = {}
        while pos[0] < len(lines):
            i2, text, lineno = lines[pos[0]]
            if i2 < ind or (i2 == ind and text.startswith("- ")):
                break
            if i2 > ind:
                raise YamlError(f"line {lineno + 1}: unexpected indentation")
            kv = _split_key(text)
            if kv is None:
                raise YamlError(f"line {lineno + 1}: expected «key: value»")
            pos[0] += 1
            out[kv[0]] = value_after(kv[1], ind, lineno)
        return out

    def seq(ind: int) -> list:
        out = []
        while pos[0] < len(lines):
            i2, text, lineno = lines[pos[0]]
            if i2 != ind or not (text.startswith("- ") or text == "-"):
                break
            item = text[1:].strip()
            if not item:
                pos[0] += 1
                out.append(block(lines[pos[0]][0]) if pos[0] < len(lines) and lines[pos[0]][0] > ind else None)
                continue
            kv = _split_key(item) if not item.startswith(("'", '"', "[")) else None
            if kv is not None:
                # un mapa dentro de la lista: su primera clave va en la línea del guion
                sub_ind = ind + (len(text) - len(item))
                lines[pos[0]] = (sub_ind, item, lineno)
                out.append(mapping(sub_ind))
            else:
                pos[0] += 1
                out.append(_scalar(item))
        return out

    if not lines:
        return {}
    data = block(lines[0][0])
    if pos[0] != len(lines):
        raise YamlError(f"line {lines[pos[0]][2] + 1}: could not be read")
    return data


# ── coincidencia ─────────────────────────────────────────────────────────────
def _wild(value: str, mode: str | None) -> str:
    """El patrón fnmatch de un valor de Sigma (con * y ? y su escape \\)."""
    v = str(value)
    pat, i = [], 0
    while i < len(v):
        ch = v[i]
        if ch == "\\" and i + 1 < len(v) and v[i + 1] in "*?\\":
            pat.append("[" + v[i + 1] + "]")
            i += 2
            continue
        pat.append({"*": "*", "?": "?", "[": "[[]", "]": "[]]"}.get(ch, ch))
        i += 1
    p = "".join(pat)
    if mode == "contains":
        p = f"*{p}*"
    elif mode == "startswith":
        p = f"{p}*"
    elif mode == "endswith":
        p = f"*{p}"
    return p


def _match_one(field_value, value, mods: list[str]) -> bool:
    if value is None:
        return field_value in (None, "")
    if field_value is None:
        return False
    fv = str(field_value)[:MAX_VALUE]
    if "re" in mods:
        try:
            return re.search(str(value)[:MAX_RE], fv) is not None
        except re.error:
            return False
    if "cidr" in mods:
        try:
            return ipaddress.ip_address(fv) in ipaddress.ip_network(str(value), strict=False)
        except ValueError:
            return False
    mode = next((m for m in ("contains", "startswith", "endswith") if m in mods), None)
    return fnmatch.fnmatchcase(fv.lower(), _wild(str(value).lower(), mode))


def _match_field(event: dict, key: str, expected) -> bool:
    name, *mods = key.split("|")
    values = expected if isinstance(expected, list) else [expected]
    fv = event.get(name)
    if "all" in mods:
        return all(_match_one(fv, v, mods) for v in values)
    return any(_match_one(fv, v, mods) for v in values)


def _match_selection(event: dict, sel) -> bool:
    if isinstance(sel, dict):
        return all(_match_field(event, k, v) for k, v in sel.items())
    if isinstance(sel, list):
        if all(isinstance(x, dict) for x in sel):
            return any(_match_selection(event, x) for x in sel)
        text = " ".join(str(event.get(k) or "") for k in ("CommandLine", "Image")).lower()
        return any(fnmatch.fnmatchcase(text, _wild(str(x).lower(), "contains")) for x in sel)   # palabras clave
    return False


# ── condiciones ──────────────────────────────────────────────────────────────
_TOKEN = re.compile(r"\s*(\(|\)|\band\b|\bor\b|\bnot\b|\b1 of\b|\ball of\b|[A-Za-z0-9_*]+)", re.I)


def _tokens(cond: str) -> list[str]:
    out, pos = [], 0
    cond = cond.strip()
    while pos < len(cond):
        m = _TOKEN.match(cond, pos)
        if not m or m.end() == pos:
            raise ValueError(f"cannot read the condition at «{cond[pos:pos + 20]}»")
        out.append(m.group(1).lower() if m.group(1).lower() in ("and", "or", "not", "1 of", "all of")
                   else m.group(1))
        pos = m.end()
    return out


def compile_condition(cond: str, names: list[str]):
    """La condición como función (resultados por selección → bool). ValueError si no se entiende."""
    if "|" in cond:
        raise ValueError("aggregations (| count() …) are not supported")
    toks = _tokens(cond)
    pos = [0]

    def group(pattern: str) -> list[str]:
        sel = names if pattern == "them" else [n for n in names if fnmatch.fnmatchcase(n, pattern)]
        if not sel:
            raise ValueError(f"«{pattern}» names no selection")
        return sel

    def primary():
        if pos[0] >= len(toks):
            raise ValueError("the condition ends too soon")
        t = toks[pos[0]]
        pos[0] += 1
        if t == "(":
            f = expr()
            if pos[0] >= len(toks) or toks[pos[0]] != ")":
                raise ValueError("a parenthesis is not closed")
            pos[0] += 1
            return f
        if t == "not":
            f = primary()
            return lambda r: not f(r)
        if t in ("1 of", "all of"):
            if pos[0] >= len(toks):
                raise ValueError(f"«{t}» of what?")
            sel = group(toks[pos[0]])
            pos[0] += 1
            return (lambda r: any(r[n] for n in sel)) if t == "1 of" else (lambda r: all(r[n] for n in sel))
        if t in names:
            return lambda r: r[t]
        raise ValueError(f"«{t}» is not a selection of this rule")

    def conj():
        f = primary()
        while pos[0] < len(toks) and toks[pos[0]] == "and":
            pos[0] += 1
            g, left = primary(), f
            f = (lambda a, b: lambda r: a(r) and b(r))(left, g)
        return f

    def expr():
        f = conj()
        while pos[0] < len(toks) and toks[pos[0]] == "or":
            pos[0] += 1
            g, left = conj(), f
            f = (lambda a, b: lambda r: a(r) or b(r))(left, g)
        return f

    f = expr()
    if pos[0] != len(toks):
        raise ValueError(f"unexpected «{toks[pos[0]]}» in the condition")
    return f


# ── reglas ───────────────────────────────────────────────────────────────────
class Rule:
    def __init__(self, data: dict, source: str = ""):
        if not isinstance(data, dict):
            raise ValueError("not a Sigma rule (a map at the top)")
        self.title = str(data.get("title") or "").strip()
        if not self.title:
            raise ValueError("no title")
        self.id = str(data.get("id") or hashlib.sha256(self.title.encode()).hexdigest()[:16])
        ls = data.get("logsource") if isinstance(data.get("logsource"), dict) else {}
        self.category = ls.get("category")
        if self.category not in CATEGORIES:
            raise ValueError(f"logsource category «{self.category}» is not one Arx sees ({', '.join(CATEGORIES)})")
        if ls.get("product") not in (None, "linux"):
            raise ValueError(f"logsource product «{ls.get('product')}» is not linux")
        det = data.get("detection") if isinstance(data.get("detection"), dict) else None
        if not det or not isinstance(det.get("condition"), (str, list)):
            raise ValueError("no detection or condition")
        cond = det["condition"]
        if isinstance(cond, list):   # varias condiciones: cualquiera
            cond = " or ".join(f"({c})" for c in cond)
        self.selections = {k: v for k, v in det.items() if k != "condition"}
        for name, sel in self.selections.items():
            for key in (k for m in (sel if isinstance(sel, list) else [sel]) if isinstance(m, dict) for k in m):
                bad = [m for m in str(key).split("|")[1:] if m not in MODIFIERS]
                if bad:
                    raise ValueError(f"selection «{name}»: modifier «{bad[0]}» is not supported")
        self.condition = compile_condition(str(cond), list(self.selections))
        self.level = LEVEL_SEV.get(str(data.get("level") or "medium").lower(), "med")
        self.description = str(data.get("description") or "").strip()
        self.techniques = sorted({m.group(1).upper() for t in (data.get("tags") or [])
                                  if isinstance(t, str) and (m := _TECH.match(t))})
        self.source = source

    def matches(self, event: dict) -> bool:
        results = {n: _match_selection(event, s) for n, s in self.selections.items()}
        return bool(self.condition(results))


def rules_dir():
    return config.config_dir() / "sigma"


_cache: dict = {"sig": None, "rules": []}


def load_rules() -> list[Rule]:
    """Las reglas importadas (en memoria mientras no cambie la carpeta)."""
    d = rules_dir()
    try:
        entries = sorted((e.name, statsig.settling(e.stat())) for e in os.scandir(d)
                         if e.name.endswith((".yml", ".yaml")) and e.is_file(follow_symlinks=False))
    except OSError:
        entries = []
    if entries != _cache["sig"]:
        out = []
        for name, sig in entries[:MAX_RULES]:
            if sig[2] > MAX_RULE_BYTES:   # el tamaño
                continue
            try:
                with open(d / name, encoding="utf-8", errors="replace", newline="\n") as f:
                    out.append(Rule(load_yaml(f.read()), name))
            except (OSError, ValueError):
                continue
        _cache.update(sig=entries, rules=out)
    return _cache["rules"]


def import_path(path: str) -> list[tuple[str, str | None]]:
    """Valida y copia: [(fichero, None si entró o el motivo si no)]."""
    files = [path] if os.path.isfile(path) else sorted(
        os.path.join(r, f) for r, _d, fs in os.walk(path) for f in fs if f.endswith((".yml", ".yaml")))
    out = []
    d = rules_dir()
    d.mkdir(parents=True, exist_ok=True)
    for f in files:
        try:
            if os.path.getsize(f) > MAX_RULE_BYTES:
                raise ValueError("too big")
            with open(f, encoding="utf-8", errors="replace", newline="\n") as fh:
                text = fh.read()
            rule = Rule(load_yaml(text), f)
        except (OSError, ValueError) as e:
            out.append((f, str(e)))
            continue
        name = re.sub(r"[^A-Za-z0-9_.-]", "_", rule.id)[:64] + ".yml"
        with open(d / name, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(d / name, 0o600)
        out.append((f, None))
    return out


def remove(rule_id: str) -> bool:
    for r in load_rules():
        if r.id == rule_id or r.source == rule_id:
            try:
                treeops.remove(rules_dir() / r.source, missing_ok=False)
                return True
            except OSError:
                return False
    return False


def remove_all() -> None:
    treeops.rmtree(rules_dir(), ignore_errors=True)


# ── eventos de Arx → campos de Sigma ─────────────────────────────────────────
def process_event(ev: dict) -> dict:
    argv = [a for a in (ev.get("argv") or []) if a]
    return {"Image": ev.get("exe"), "CommandLine": " ".join(argv) or ev.get("exe"),
            "ParentImage": ev.get("parent_exe"), "ParentCommandLine": ev.get("parent_title"),
            "User": ev.get("user"), "ProcessId": ev.get("pid"), "ParentProcessId": ev.get("ppid")}


def evaluate(category: str, events: list[dict], to_fields=None) -> list[dict]:
    """Los hallazgos de las reglas importadas sobre esos eventos (nunca más de uno por regla y programa)."""
    rules = [r for r in load_rules() if r.category == category]
    if not rules or not events:
        return []
    to_fields = to_fields or process_event
    out, seen = [], set()
    for ev in events:
        fields = to_fields(ev)
        for r in rules:
            key = (r.id, fields.get("Image"))
            if key in seen:
                continue
            try:
                hit = r.matches(fields)
            except Exception:  # noqa: BLE001 - una regla rara no para a las demás
                hit = False
            if hit:
                seen.add(key)
                out.append(finding_of(r, fields, ev))
    return out


def finding_of(rule: Rule, fields: dict, ev: dict) -> dict:
    what = fields.get("CommandLine") or fields.get("Image") or ""
    return {"kind": "sigma", "sev": rule.level,
            "detail": tr("Sigma «{title}»: {what}", title=rule.title, what=str(what)[:300]),
            "why": tr("a rule you imported matched (it only warns; Arx never acts on it alone)") +
                   (f": {rule.description[:300]}" if rule.description else ""),
            "target": {k: v for k, v in {"exe": fields.get("Image"), "pid": ev.get("pid"), "unit": ev.get("unit"),
                                         "user": fields.get("User"), "rule": rule.id,
                                         "techniques": rule.techniques}.items() if v not in (None, "", [])},
            "fp_key": f"sigma|{rule.id}|{fields.get('Image')}"}
