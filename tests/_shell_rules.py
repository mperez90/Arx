"""Las cuatro reglas de las comprobaciones de los labs y de la CI (las vigila test_0112_lab_falsos_verdes):

  1. Con `set -e` (y en los `run:` de la CI, que van con `bash -e`) no hay listas `a && b` sueltas: si falla `a`, el
     guion sigue como si nada. Vale una orden por línea, un `|| exit`/`|| return`/`|| { …; }` al final, o que lo de
     antes de cada `&&` sea una pregunta ([ ], [[ ]], test, grep…) o que la lista acabe en return, break, continue,
     exit o una asignación.
  2. Una comprobación que pasa por ausencia (`!`, `test -z`, `-eq 0`, `-le`, `= 0`, `$(… || true)` comparado) lleva un
     testigo positivo de que lo de antes corrió, y lo dice con un comentario `# testigo: …` en ella o justo encima.
  3. Todo journalctl lleva --since, una invocación (_SYSTEMD_INVOCATION_ID, INVOCATION_ID) o un cursor; en un lab que
     reinicia la máquina vale también un arranque (-b N, _BOOT_ID): sin eso lee lo de pasadas anteriores.
  4. Nada de `tr -d` sobre una marca de tiempo: lo que quita puede dejar algo que no es un instante, y lo que se
     compara con eso pasa sin haber mirado nada.
"""
from __future__ import annotations

import glob
import os
import re

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def rel(path: str) -> str:
    return os.path.relpath(path, ROOT)


def shell_files() -> list[str]:
    pats = ("lab/**/*.sh", "scripts/*.sh", "packaging/*.sh")
    return sorted({p for pat in pats for p in glob.glob(os.path.join(ROOT, pat), recursive=True)})


def python_labs() -> list[str]:
    return sorted(glob.glob(os.path.join(ROOT, "lab/**/*.py"), recursive=True))


def read(path: str) -> str:
    with open(path, encoding="utf-8") as f:
        return f.read()


def set_e(text: str) -> bool:
    return bool(re.search(r"(?m)^\s*set\s+(-[a-zA-Z]*e[a-zA-Z]*\b|-o\s+errexit\b)", text))


# ── los `run:` de un workflow ────────────────────────────────────────────────
def run_blocks(yml: str) -> list[tuple[int, str]]:
    """[(línea del primer renglón, texto)] de cada `run:`, sin la sangría."""
    out, lines, i = [], yml.split("\n"), 0
    while i < len(lines):
        m = re.match(r"^(\s*)(?:- )?run: ?(\|)?(.*)$", lines[i])
        if not m:
            i += 1
            continue
        if not m.group(2):
            out.append((i + 1, m.group(3)))
            i += 1
            continue
        body, j, ind = [], i + 1, None
        while j < len(lines):
            ln = lines[j]
            if ln.strip():
                lead = re.match(r"^\s*", ln).group(0)
                if ind is None:
                    if len(lead) <= len(m.group(1)):
                        break
                    ind = lead
                elif not ln.startswith(ind):
                    break
                body.append(ln[len(ind):])
            else:
                body.append("")
            j += 1
        out.append((i + 2, "\n".join(body).rstrip("\n")))
        i = j
    return out


def inner_scripts(text: str) -> list[tuple[int, str]]:
    """Los guiones `bash -c '…'` de varias líneas de un bloque (el de test-el), para mirarlos como guiones aparte."""
    out = []
    for m in re.finditer(r"bash -c '\n", text):
        end = text.find("'", m.end())
        if end > 0:
            out.append((text.count("\n", 0, m.end()) + 1, text[m.end():end]))
    return out


# ── un lector de shell, lo justo ─────────────────────────────────────────────
_HEREDOC = re.compile(r"<<(-?)\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\2")
_KEYWORD = re.compile(r"(then|do|else|elif|fi|done|esac|\{|\})(?=[\s;)]|$)")
CONDITION_STARTS = ("if", "elif", "while", "until")


def _no_heredocs(text: str) -> str:
    lines, out, i = text.split("\n"), [], 0
    while i < len(lines):
        ln = lines[i]
        out.append(ln)
        m = None
        for mm in _HEREDOC.finditer(ln):
            if ln[max(0, mm.start() - 1):mm.start()] != "<" and not ln[mm.start():].startswith("<<<"):
                m = mm
        i += 1
        if m:
            end = m.group(3)
            while i < len(lines) and (lines[i].strip() if m.group(1) else lines[i]) != end:
                out.append("")
                i += 1
            if i < len(lines):
                out.append("")
                i += 1
    return "\n".join(out)


def _skip_quoted(s: str, i: int) -> int:
    q = s[i]
    i += 1
    if q == "'":
        j = s.find("'", i)
        return len(s) if j < 0 else j + 1
    while i < len(s):
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if c == q:
            return i + 1
        if q == '"' and s.startswith("$(", i):
            i = _skip_nested(s, i + 2, "(", ")")
            continue
        if q == '"' and c == "`":
            i = _skip_quoted(s, i)
            continue
        i += 1
    return i


def _skip_nested(s: str, i: int, open_: str, close: str) -> int:
    depth = 1
    while i < len(s) and depth:
        c = s[i]
        if c in "'\"`":
            i = _skip_quoted(s, i)
            continue
        if c == "\\":
            i += 2
            continue
        if s.startswith(open_, i):
            depth += 1
            i += len(open_)
            continue
        if s.startswith(close, i):
            depth -= 1
            i += len(close)
            continue
        i += 1
    return i


def statements(text: str) -> list[tuple[int, list[tuple[str, str | None]], bool]]:
    """[(línea, [(elemento, operador que le sigue)…], es la condición de un if/while)] de las listas con && o ||.
    Lo de dentro de comillas, $( ), ` `, ${ }, [[ ]] y (( )) no se mira (cuenta como una palabra)."""
    s = _no_heredocs(text)
    res: list = []
    cur: list[str] = []
    elems: list[tuple[str, str | None]] = []
    state = {"line": 1, "start": 1, "cond": False}

    def flush_elem(op):
        elems.append(("".join(cur).strip(), op))
        cur.clear()

    def flush_stmt():
        flush_elem(None)
        es = [(e, op) for e, op in elems if e or op]
        if es and any(op for _e, op in es):
            first = es[0][0].split()[0] if es[0][0].split() else ""
            res.append((state["start"], es, state["cond"] or first in CONDITION_STARTS))
        elems.clear()
        state["start"] = state["line"]
        state["cond"] = False

    i, word_start = 0, True
    while i < len(s):
        c = s[i]
        if c == "\n":
            state["line"] += 1
            pending = not "".join(cur).strip() and elems and elems[-1][1] in ("&&", "||")
            piped = "".join(cur).rstrip().endswith("|") and not "".join(cur).rstrip().endswith("||")
            if not (pending or piped):
                flush_stmt()
                state["start"] = state["line"]
            i, word_start = i + 1, True
            continue
        if c == "#" and word_start:
            j = s.find("\n", i)
            i = len(s) if j < 0 else j
            continue
        if c in "'\"`":
            j = _skip_quoted(s, i)
            state["line"] += s.count("\n", i, j)
            cur.append("Q")
            i, word_start = j, False
            continue
        if c == "\\":
            if s[i + 1:i + 2] == "\n":          # sigue en la línea de abajo: un espacio, y la cuenta de líneas
                state["line"] += 1
                cur.append(" ")
            else:
                cur.append(s[i:i + 2])
            i += 2
            continue
        if s.startswith("$((", i) or (word_start and s.startswith("((", i)):
            j = _skip_nested(s, i + (3 if c == "$" else 2), "((", "))")
            state["line"] += s.count("\n", i, j)
            cur.append("A" if c == "$" else "((A))")
            i, word_start = j, False
            continue
        if s.startswith(("$(", "<(", ">("), i):
            j = _skip_nested(s, i + 2, "(", ")")
            state["line"] += s.count("\n", i, j)
            cur.append("S")
            i, word_start = j, False
            continue
        if s.startswith("${", i):
            j = _skip_nested(s, i + 2, "{", "}")
            cur.append("V")
            i, word_start = j, False
            continue
        if word_start and s.startswith("[[", i):
            j = s.find("]]", i)
            j = len(s) if j < 0 else j + 2
            state["line"] += s.count("\n", i, j)
            cur.append("[[T]]")
            i, word_start = j, False
            continue
        if s.startswith("&&", i) or s.startswith("||", i):
            flush_elem(s[i:i + 2])
            i, word_start = i + 2, True
            continue
        if c == "&" and (s[i - 1:i] in (">", "<", "|") or s.startswith("&>", i)):
            cur.append(c)                       # 2>&1, >&2, |&, &>: no separan
            i += 1
            continue
        if c in ";&()":
            if c == "(" and word_start and not "".join(cur).strip():
                pass
            flush_stmt()
            i, word_start = i + (2 if s.startswith((";;", ";&"), i) else 1), True
            continue
        if c in " \t":
            cur.append(c)
            i, word_start = i + 1, True
            continue
        if word_start and not "".join(cur).strip():
            m = _KEYWORD.match(s, i)
            if m:
                was = m.group(1)
                flush_stmt()
                if was in ("elif",):
                    state["cond"] = True
                i += m.end() - m.start()
                continue
            m = re.match(r"(if|while|until)(?=\s)", s[i:])
            if m:
                state["cond"] = True
        cur.append(c)
        i += 1
        word_start = False
    flush_stmt()
    return res


_QUESTIONS = {"[", "[[T]]", "test", "((A))", "!", "true", "false", ":", "command", "type", "hash", "getent", "id",
              "pgrep", "which", "cmp", "grep", "mountpoint"}
_ENDINGS = ("return", "break", "continue", "exit")


def _words(e: str) -> list[str]:
    w = e.split()
    while w and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=\S*$", w[0]) and len(w) > 1:
        w = w[1:]
    return w


def _is_question(e: str, functions: frozenset = frozenset()) -> bool:
    """¿Es una pregunta (lo de antes de un && que decide si se hace lo de después)? Las órdenes de prueba, grep, y las
    funciones del propio guion (sus predicados: «attempted && quiet …»)."""
    w = _words(e)
    if not w:
        return False
    if w[0] in _QUESTIONS or w[0] in functions:
        return True
    if w[0] == "systemctl" and len(w) > 1 and w[1] in ("is-active", "is-enabled", "is-failed"):
        return True
    last = e.split("|")[-1].split()
    return bool(last) and last[0] == "grep"


def _ends_softly(e: str) -> bool:
    w = e.split()
    if not w:
        return False
    if w[0] in _ENDINGS:
        return True
    return all(re.match(r"^[A-Za-z_][A-Za-z0-9_]*(\[[^]]*\])?\+?=", x) for x in w)


_ONE_LINE_FN = re.compile(r"^\s*(?:function\s+)?[A-Za-z_][\w-]*\s*\(\)\s*\{.*\}\s*$")
_GUARDED_GROUP = re.compile(r"\{[^{}]*\}\s*(?:\d*[<>]+&?\S*\s*)*\|\|")


def loose_lists(text: str) -> list[tuple[int, str]]:
    """Regla 1: [(línea, la lista)] de las listas con && sueltas. No lo son: la última orden de una función (es lo que
    devuelve, y quien la llama lo mira), la que va dentro de un `{ …; } || …`, y `a && { …; }` / `a && if …` (un «si»)."""
    lines = _no_heredocs(text).split("\n")
    found = statements(text)
    functions = frozenset(re.findall(r"(?m)^\s*(?:function\s+)?([A-Za-z_][\w-]*)\s*\(\)", text))
    out = []
    for n, (line, es, cond) in enumerate(found):
        if cond:
            continue
        ops = [op for _e, op in es]
        if _ends_softly(es[-1][0]):
            continue
        if es[-1][1] == "&&" and all(_is_question(e, functions) for e, _op in es):
            continue                        # pregunta && { …; } / pregunta && if …: un «si»
        src, k = (lines[line - 1] if 0 < line <= len(lines) else ""), line
        while src.endswith("\\") and k < len(lines):      # la línea lógica entera (lo que sigue con «\»)
            src, k = src[:-1] + " " + lines[k], k + 1
        later_same_line = any(f[0] == line for f in found[n + 1:])
        if n == len(found) - 1 and not any(ln.strip() and not ln.lstrip().startswith("#") for ln in lines[line:]):
            continue                        # lo último del guion: lo que sale es lo que devuelve
        if _ONE_LINE_FN.match(src) and not later_same_line:
            continue
        nxt = next((ln.strip() for ln in lines[line:] if ln.strip()), "")
        if nxt == "}" and not later_same_line:
            continue
        if _GUARDED_GROUP.search(src):
            continue
        for k, (e, op) in enumerate(es):
            if op != "&&" or "||" in ops[k + 1:] or _is_question(e, functions):
                continue
            out.append((line, " ".join(f"{x} {o or ''}".strip() for x, o in es)))
            break
    return out


# ── regla 2: lo que pasa por ausencia ────────────────────────────────────────
_ABSENCE = re.compile(r"""(?:^|[\s'"(;&|{])!\s|\btest\s+(?:!\s+-[a-z]|-z)\b|\[\[?\s+(?:!\s+-[a-z]|-z)\b|\|\|\s*true\s*\)""")
# una cuenta comparada con 0 o con un tope por arriba («ninguno», «como mucho N»); un código de salida igual a 0 es lo
# contrario (la orden terminó bien), y no cuenta
_FEW = re.compile(r"""(\S+)\s+(?:-eq\s+0\b|-le\s|-lt\s|=\s*0\s*\])""")
_EXIT = re.compile(r"""^["']?\$\{?(?:rc|ret|code|status|exit)\w*\}?["']?$""", re.I)


def _absent(body: str) -> bool:
    if _ABSENCE.search(body):
        return True
    return any(not _EXIT.match(m.group(1)) for m in _FEW.finditer(body))
_CHECK = re.compile(r"^\s*(?:check|assert|expect)\b|(?:\bthen|&&)\s+(?:pass|ok)\b")
WITNESS = "# testigo:"


def _open_quote(text: str) -> bool:
    """¿Acaba `text` dentro de unas comillas (simples o dobles) sin cerrar?"""
    q, i = None, 0
    while i < len(text):
        c = text[i]
        if q is None:
            if c == "\\":
                i += 2
                continue
            if c == "#" and (i == 0 or text[i - 1] in " \t\n;"):
                j = text.find("\n", i)
                if j < 0:
                    return False
                i = j
                continue
            if c in "'\"":
                q = c
        elif q == "'":
            if c == "'":
                q = None
        elif c == "\\":
            i += 2
            continue
        elif c == '"':
            q = None
        i += 1
    return q is not None


def _logical(lines: list[str], i: int) -> tuple[str, int]:
    """La línea i con las que la siguen (unas comillas abiertas, o «\\» al final)."""
    body, j = lines[i], i
    while j + 1 < len(lines) and (body.endswith("\\") or _open_quote(body)):
        j += 1
        body += "\n" + lines[j]
    return body, j


def unwitnessed(text: str) -> list[tuple[int, str]]:
    """Regla 2: [(línea, la comprobación)] de lo que pasa por ausencia sin «# testigo:» en ella ni justo encima."""
    lines, out, i = text.split("\n"), [], 0
    while i < len(lines):                  # línea lógica a línea lógica, desde arriba: las comillas, en su sitio
        if lines[i].lstrip().startswith("#"):
            i += 1
            continue
        body, j = _logical(lines, i)
        if _CHECK.search(body) and _absent(body) and WITNESS not in body:
            above, k = [], i - 1
            while k >= 0 and lines[k].lstrip().startswith("#"):
                above.append(lines[k])
                k -= 1
            if not any(WITNESS in a for a in above):
                out.append((i + 1, lines[i].strip()))
        i = j + 1
    return out


# un «!» delante de lo que habla con otra máquina (un contenedor, una VM, ssh): si el canal falla, la negación pasa.
# Vale en cualquier sitio (también en las funciones de ayuda de las comprobaciones), no solo en una línea de check
_REMOTE_NOT = re.compile(r"""(?:^|[\s'"(;&|{])!\s+(?:docker\s+exec|podman\s+exec|limactl\s+shell|ssh\s|lxc\s+exec|"""
                         r"""incus\s+exec|nsenter\s|machinectl\s+shell)""")


def remote_negations(text: str) -> list[tuple[int, str]]:
    """Regla 2, sobre el canal: [(línea, …)] de cada «! docker exec / limactl shell / ssh …» sin «# testigo:» en su
    línea lógica o en las tres de encima."""
    lines, out, i = text.split("\n"), [], 0
    while i < len(lines):
        if lines[i].lstrip().startswith("#"):
            i += 1
            continue
        body, j = lines[i], i
        while body.endswith("\\") and j + 1 < len(lines):      # solo lo que sigue con «\»: sin seguir comillas
            j += 1
            body += "\n" + lines[j]
        # «if ! … then» lleva al lado del fallo cuando el canal falla: eso no da nada por bueno (salvo «then pass»)
        guard = re.match(r"^\s*(?:if|elif|while|until)\s+!", body) and not re.search(r"\bthen\s+(?:pass|ok)\b", body)
        if not guard and _REMOTE_NOT.search(body) and WITNESS not in body and \
                not any(WITNESS in ln for ln in lines[max(0, i - 3):i]):
            out.append((i + 1, lines[i].strip()))
        i = j + 1
    return out


# ── regla 3: el journal de esta pasada ───────────────────────────────────────
_BOUND = re.compile(r"--since\b|\s-S\s|_SYSTEMD_INVOCATION_ID=|\bINVOCATION_ID=|--cursor\b|--after-cursor\b|"
                    r"--cursor-file\b|-n\s*0\b.*--show-cursor|--show-cursor.*-n\s*0\b")
# un arranque concreto acota la pasada en un lab que reinicia la máquina (lo del arranque no tiene otra marca)
_BOOT = re.compile(r"\s-b(?:\s+-?\d+)?(?=\s|$)|_BOOT_ID=")
# lo que un guion le dice a una persona (echo "…  journalctl -u arx") no lee nada; con $(…) o `…` dentro, sí
_SAID = re.compile(r'\becho\s+"(?:[^"$`\\]|\\[^`]|\$(?!\())*"')
_REBOOTS = re.compile(r"\breboot\b|limactl\s+stop|soft-reboot|systemctl\s+kexec")


def unbounded_journals(text: str) -> list[tuple[int, str]]:
    """Regla 3: [(línea, …)] de cada journalctl sin --since, invocación ni cursor (o un arranque, en un lab que reinicia)."""
    lines, out, i = text.split("\n"), [], 0
    reboots = bool(_REBOOTS.search(text))
    while i < len(lines):
        if lines[i].lstrip().startswith("#"):
            i += 1
            continue
        body, j = _logical(lines, i)
        for part in _SAID.sub('echo ""', body).split("journalctl")[1:]:
            seg = " " + re.split(r"\||;|&&|\)|\n(?!\s)", part, maxsplit=1)[0] + " "
            if not _BOUND.search(seg) and not (reboots and _BOOT.search(seg)):
                out.append((i + 1, lines[i].strip()))
                break
        i = j + 1
    return out


# ── regla 4: tr -d sobre una marca de tiempo ─────────────────────────────────
def trimmed_times(text: str) -> list[tuple[int, str]]:
    out = []
    lines = text.split("\n")
    for i, ln in enumerate(lines):
        if "tr -d" in ln and not ln.lstrip().startswith("#") and re.search(r"\bdate\b", ln):
            out.append((i + 1, ln.strip()))
    return out
