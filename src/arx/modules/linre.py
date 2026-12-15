"""Arx · linre: ¿casa esta expresión en algún sitio del texto? En tiempo LINEAL, sin retroceso (0.1.2 · límites, L4-3).

Por qué existe. Las reglas de las vacunas son expresiones que escribe la maestra (o un señuelo con su llave delegada) y
corren sobre ficheros que escribe el atacante. El motor `re` de Python retrocede: con cotas en las repeticiones (02-H10,
coste ≤ 1024) lo peor es polinómico, pero sobre los 6 MiB que mira el análisis sigue siendo minutos, y un atacante que
conoce las reglas (se publican firmadas) puede llevar su fichero a «sin veredicto» haciendo trabajar a una de ellas.
RE2, Hyperscan o el `regex` de Rust lo resuelven con autómatas (Russ Cox, «Regular Expression Matching Can Be Simple
And Fast», 2007), pero Arx solo usa la biblioteca estándar y nadie lo ha hecho en Python puro: esto es eso.

Cómo. El árbol de `re` (re._parser; sre_parse en 3.10) se convierte en un NFA de Thompson y se recorre como un DFA
perezoso (los estados del DFA son conjuntos de estados del NFA, construidos al pasar y guardados): un paso por byte,
sin volver atrás nunca. Lo que el retroceso hace exponencial aquí es una búsqueda en una tabla. Las anclas y \\b se
resuelven sabiendo el carácter anterior (parte del estado) y el siguiente (el que se va a leer); las repeticiones
posesivas (`a{2,5}+`), con la misma idea: solo se puede parar antes si lo siguiente no es de su clase. Los bytes se
agrupan en clases equivalentes para que las tablas sean pequeñas, y el texto se traduce a clases en C (`bytes.translate`).

Límites honestos. Un DFA puede tener muchos estados (`.{0,1}a.{14}` sobre texto con muchas «a» recorre miles). Como RE2,
la caché tiene un tope; al llenarse se vacía y se sigue, y si se vacía demasiadas veces sin avanzar, o se agota el tiempo
dado, la respuesta es None: «no se sabe», nunca «no casa». Sin referencias hacia atrás ni aserciones (no son regulares:
las vacunas ya las rechazan), ni IGNORECASE, MULTILINE o LOCALE (las vacunas no admiten opciones): Unsupported.

Mismo significado que `re.search(patrón, texto_latin1)` sobre los bytes del texto decodificados en latin-1 (como los mira
el análisis): las clases \\w, \\d, \\s y \\b se calculan con el propio `re` para cada uno de los 256 caracteres.

No importa nada de Arx: lo carga también el subproceso que prueba las reglas (`_child`).
"""
from __future__ import annotations

import functools
import operator
import re
import time

try:   # el analizador de `re` (3.11+: re._parser; 3.10: sre_parse)
    from re import _constants as _c
    from re import _parser as _p
except ImportError:   # pragma: no cover - Python 3.10
    import sre_constants as _c
    import sre_parse as _p

MAX_STATES = 4096        # estados del DFA en caché antes de vaciarla
MAX_RESETS = 8           # vaciados SEGUIDOS sin apenas avanzar entre uno y otro: el texto hace crecer el autómata sin fin
MIN_BYTES_PER_STATE = 8  # «apenas se avanza»: menos bytes leídos que esto por estado construido
CHUNK = 1 << 16          # cada cuánto se mira el reloj
# Revisión L4 (M1): presupuesto DETERMINISTA por unidades de trabajo. Construir un estado del DFA cuesta lo que su
# clausura (estados del NFA visitados); el total permitido depende solo del patrón y del tamaño del texto, no de la
# máquina: «no se sabe» por trabajo es igual en cualquier equipo (`why` = «states»). El reloj queda como red («time»).
WORK_BASE = 1_500_000
WORK_PER_BYTE = 0.25
COUNT_DISABLED = False   # solo pruebas: forzar el DFA

_CHAR, _SPLIT, _COND, _MATCH = 0, 1, 2, 3
_BEG, _END_STR, _END, _BOUND, _NBOUND, _NOTIN = range(6)
_POSSESSIVE = getattr(_c, "POSSESSIVE_REPEAT", None)
_REPEATS = {_c.MAX_REPEAT, _c.MIN_REPEAT} | ({_POSSESSIVE} if _POSSESSIVE is not None else set())
_CHARS = [chr(i) for i in range(256)]
_UNKNOWN, _MATCHED = -1, -2
# Python < 3.14: \B no casa nunca con el texto vacío (3.14 lo cambió); se reproduce el del intérprete que corre
_NB_EMPTY = re.search(r"\B", "") is not None


class Unsupported(ValueError):
    """La expresión no es regular en el sentido de un autómata (referencias, aserciones) o usa opciones que esto no
    reproduce: quien llama la trata como «no se sabe»."""


def _cat_sets(flags: int) -> dict:
    """Los 256 caracteres de cada categoría, con el propio `re` (mismo significado que el motor de verdad)."""
    out = {}
    for cat, rx in ((_c.CATEGORY_DIGIT, r"\d"), (_c.CATEGORY_NOT_DIGIT, r"\D"), (_c.CATEGORY_SPACE, r"\s"),
                    (_c.CATEGORY_NOT_SPACE, r"\S"), (_c.CATEGORY_WORD, r"\w"), (_c.CATEGORY_NOT_WORD, r"\W")):
        p = re.compile(rx, flags & re.ASCII)
        out[cat] = frozenset(i for i, ch in enumerate(_CHARS) if p.fullmatch(ch))
    return out


class Matcher:
    """Una expresión compilada a NFA, con su DFA perezoso. `search(bytes)` → True, False o None (no se sabe)."""

    def __init__(self, pattern: str):
        try:
            tree = _p.parse(pattern)
        except (re.error, RecursionError, OverflowError) as e:
            raise Unsupported(str(e)) from None
        flags = tree.state.flags if hasattr(tree, "state") else 0
        if flags & (re.IGNORECASE | re.MULTILINE | re.LOCALE):
            raise Unsupported("flags")
        self.dotall = bool(flags & re.DOTALL)
        self.cats = _cat_sets(flags)
        self.word = self.cats[_c.CATEGORY_WORD]
        self.why = None
        self.counting = self._counting_items(list(tree))
        if self.counting is not None:
            return   # revisión L4 (M1, punto 9): autómata con contadores; sin NFA ni DFA (ver `_count_search`)
        self.kind: list[int] = []
        self.arg: list = []
        self.out: list[list[int]] = []
        self.sets: list[frozenset] = []
        self._set_ids: dict[frozenset, int] = {}
        self.has_dollar = False
        match = self._state(_MATCH, None, [])
        try:
            self.start = self._build(list(tree), match)
        except RecursionError:
            raise Unsupported("too deep") from None
        self._classes()
        self._reset()

    # ── autómata con contadores (revisión L4, M1 y punto 9 de L4-3) ───────────────────────────────────────────────
    # Una repetición acotada (`a.{0,200}b`, `a.{1000}b.{1000}c`) hace al DFA recordar en qué posición de la cuenta va
    # cada comienzo posible: hasta 2^n estados, y con texto escrito para ello la caché se vacía sin fin. Los autómatas
    # con contadores (Turoňová, Holík, Lengál et al., «Counting in Regexes Considered Harmful», OOPSLA 2020; Holík et
    # al., «Effective Matching of Regular Expressions with Lookarounds and Counting», USENIX Security 2023) guardan, en
    # vez de un estado por cuenta, un CONJUNTO de cuentas por contador, que avanzan todas a la vez: como todas suben de
    # uno en uno, basta guardar dónde empezó cada una (una cola) y la cuenta es «posición actual − comienzo». Aquí, para
    # la forma más común en reglas de firmas, una secuencia de elementos de un carácter con su repetición (C{m,n},
    # literales, clases, `.`, `\s+`… con ^ y $ opcionales), sin ramas: cada elemento i tiene la cola de los sitios
    # donde terminó lo anterior; un carácter fuera de su clase la vacía; se quitan del frente los que pasan de n; y el
    # elemento termina aquí si el más antiguo que queda lleva ≥ m. Lineal en el texto y en memoria acotada por las cotas,
    # con salto en C (re) cuando no hay nada en curso. Exacto: misma respuesta que `re`.
    def _counting_items(self, seq: list):
        """El árbol para el motor de bits, o None si tiene algo que ese motor no hace en tiempo lineal (una repetición
        de un grupo, una posesiva): entonces, el DFA."""
        if COUNT_DISABLED:
            return None
        out = []
        for op, av in seq:
            unit = self._unit_set(op, av)
            if unit is not None:
                out.append(("rep", unit, 1, 1))
            elif op == _c.SUBPATTERN:
                if len(av) >= 3 and (av[1] or av[2]):
                    return None
                sub = self._counting_items(list(av[-1]))
                if sub is None:
                    return None
                out += sub
            elif op == _c.BRANCH:
                alts = [self._counting_items(list(alt)) for alt in av[1]]
                if any(x is None for x in alts):
                    return None
                out.append(("alt", alts))
            elif op in (_c.MAX_REPEAT, _c.MIN_REPEAT):
                lo, hi, sub = av
                sub = list(sub)
                unit = self._unit_set(*sub[0]) if len(sub) == 1 else None
                if unit is None:
                    return None
                out.append(("rep", unit, lo, None if hi == _c.MAXREPEAT else hi))
            elif op == _c.AT:
                code = {_c.AT_BEGINNING: "beg", _c.AT_BEGINNING_STRING: "beg", _c.AT_END: "end", _c.AT_END_STRING:
                        "endZ", _c.AT_BOUNDARY: "b", _c.AT_NON_BOUNDARY: "B"}.get(av)
                if code is None:
                    return None
                out.append(("at", code))
            else:
                return None
        return out

    def _count_search(self, data: bytes, budget_s: float | None) -> bool | None:
        """Los conjuntos de cuentas como conjuntos de BITS (un entero de Python por conjunto: el bit t es la frontera t
        del texto) y todas las cuentas avanzando a la vez con un desplazamiento: un paso de la cuenta para todos los
        comienzos es `(S & K) << 1`, con K = «el byte que sigue es de la clase». Para recorrer de m a n pasos se dobla
        (1, 2, 4… pasos, con K_2d = K_d & (K_d >> d)): O(log n) operaciones sobre el texto entero, cada una en C. Una
        rama es la unión de lo que deja cada alternativa; un ancla o \\b, una máscara de fronteras. Exacto y sin
        estados: lo que hace explotar al DFA (n grande, texto escrito para ello) aquí cuesta lo mismo que nada."""
        n = len(data)
        full = (1 << (n + 1)) - 1
        deadline = None if budget_s is None else time.process_time() + budget_s
        masks: dict = {}
        runs_cache: dict = {}

        def mask(u) -> int:   # bit q: el byte q es de la clase
            got = masks.get(u)
            if got is None:
                tbl = bytes(49 if c in u else 48 for c in range(256))
                got = masks[u] = int(data.translate(tbl)[::-1] or b"0", 2)
            return got

        def runs(u, steps: int) -> int:   # bit q: los `steps` bytes desde q son de la clase
            key = (u, steps)
            got = runs_cache.get(key)
            if got is None:
                if steps == 1:
                    got = mask(u)
                else:
                    half = steps // 2
                    got = runs(u, half) & (runs(u, steps - half) >> half)
                runs_cache[key] = got
            return got

        def anchor(code: str) -> int:
            got = masks.get(code)
            if got is None:
                if code == "beg":
                    got = 1
                elif code == "endZ":
                    got = 1 << n
                elif code == "end":
                    got = (1 << n) | ((1 << (n - 1)) if data.endswith(b"\n") else 0)
                else:
                    w = mask(self.word)
                    bound = ((w << 1) ^ w) & full   # la frontera t separa una letra de lo que no lo es
                    if code == "b":
                        got = bound
                    else:
                        got = (~bound & full) if (n or _NB_EMPTY) else 0
                masks[code] = got
            return got

        def apply(nodes, cur: int) -> int:
            for node in nodes:
                if not cur:
                    return 0
                if node[0] == "at":
                    cur &= anchor(node[1])
                    continue
                if node[0] == "alt":
                    cur = functools.reduce(operator.or_, (apply(alt, cur) for alt in node[1]), 0)
                    continue
                _k, u, m, hi = node
                step, left = 1, m
                while left and cur:   # exactamente m pasos (por potencias de dos)
                    if left & 1:
                        cur = (cur & runs(u, step)) << step
                    left >>= 1
                    step <<= 1
                span = n if hi is None else hi - m
                done, p = 0, 1
                while done < span and cur:   # y de 0 a (hi − m) más: Y ∪ avanza_P(Y), P = 1, 2, 4… (cubre [0, D+P])
                    p = min(p, span - done, done + 1)
                    nxt = cur | ((cur & runs(u, p)) << p)
                    done += p
                    p <<= 1
                    if nxt == cur:
                        break   # ya no crece: lo que queda tampoco lo hará
                    cur = nxt
                cur &= full
                if deadline is not None and time.process_time() > deadline:
                    raise _Expired
            return cur

        try:
            return bool(apply(self.counting, full))
        except _Expired:
            self.why = "time"
            return None

    # ── el NFA (Thompson, de derecha a izquierda: cada trozo sabe ya a dónde sigue) ────────────────────────────
    def _state(self, kind: int, arg, out: list[int]) -> int:
        self.kind.append(kind)
        self.arg.append(arg)
        self.out.append(out)
        return len(self.kind) - 1

    def _set(self, chars: frozenset) -> int:
        sid = self._set_ids.get(chars)
        if sid is None:
            sid = self._set_ids[chars] = len(self.sets)
            self.sets.append(chars)
        return sid

    def _unit_set(self, op, av) -> frozenset | None:
        """Los caracteres que casa un elemento de un solo carácter; None si no lo es."""
        if op == _c.LITERAL:
            return frozenset({av}) if av < 256 else frozenset()
        if op == _c.NOT_LITERAL:
            return frozenset(i for i in range(256) if i != av)
        if op == _c.ANY:
            return frozenset(range(256)) if self.dotall else frozenset(i for i in range(256) if i != 10)
        if op == _c.IN:
            neg, acc = False, set()
            for iop, iav in av:
                if iop == _c.NEGATE:
                    neg = True
                elif iop == _c.LITERAL:
                    if iav < 256:
                        acc.add(iav)
                elif iop == _c.RANGE:
                    acc.update(range(iav[0], min(iav[1], 255) + 1))
                elif iop == _c.CATEGORY:
                    if iav not in self.cats:
                        raise Unsupported(f"category {iav}")
                    acc |= self.cats[iav]
                else:
                    raise Unsupported(f"set item {iop}")
            return frozenset(i for i in range(256) if (i in acc) != neg)
        return None

    def _build(self, seq: list, nxt: int) -> int:
        for op, av in reversed(seq):
            nxt = self._one(op, av, nxt)
        return nxt

    def _one(self, op, av, nxt: int) -> int:
        chars = self._unit_set(op, av)
        if chars is not None:
            return self._state(_CHAR, self._set(chars), [nxt])
        if op == _c.SUBPATTERN:
            if len(av) >= 3 and (av[1] or av[2]):
                raise Unsupported("scoped flags")
            return self._build(list(av[-1]), nxt)
        if op == _c.BRANCH:
            return self._state(_SPLIT, None, [self._build(list(alt), nxt) for alt in av[1]])
        if op in _REPEATS:
            lo, hi, sub = av
            sub = list(sub)
            possessive = op == _POSSESSIVE
            unit = self._unit_set(*sub[0]) if len(sub) == 1 else None
            if possessive and unit is None:
                raise Unsupported("possessive group")
            stop_cond = (_NOTIN, self._set(unit)) if possessive else None
            if hi == _c.MAXREPEAT:
                loop = self._state(_SPLIT, None, [])
                body = self._build(sub, loop)
                stop = self._state(_COND, stop_cond, [nxt]) if possessive else nxt
                self.out[loop] = [body, stop]
                cur = loop
            else:
                if hi - lo > 4096 or lo > 4096:
                    raise Unsupported("repeat too large")
                cur = nxt
                for _ in range(hi - lo):
                    stop = self._state(_COND, stop_cond, [nxt]) if possessive else nxt
                    cur = self._state(_SPLIT, None, [self._build(sub, cur), stop])
            for _ in range(lo):
                cur = self._build(sub, cur)
            return cur
        if op == _c.AT:
            code = {_c.AT_BEGINNING: _BEG, _c.AT_BEGINNING_STRING: _BEG, _c.AT_END_STRING: _END_STR,
                    _c.AT_END: _END, _c.AT_BOUNDARY: _BOUND, _c.AT_NON_BOUNDARY: _NBOUND}.get(av)
            if code is None:
                raise Unsupported(f"anchor {av}")
            if code == _END:
                self.has_dollar = True
            return self._state(_COND, (code, None), [nxt])
        raise Unsupported(f"construct {op}")

    # ── clases de bytes ───────────────────────────────────────────────────────────────────────────────────────
    def _classes(self) -> None:
        sig: dict[tuple, int] = {}
        table = bytearray(256)
        self.cls_word, self.cls_members, self.cls_nl = [], [], []
        for b in range(256):
            key = (b in self.word, b == 10) + tuple(b in s for s in self.sets)
            cid = sig.get(key)
            if cid is None:
                cid = sig[key] = len(sig)
                self.cls_word.append(b in self.word)
                self.cls_nl.append(b == 10)
                self.cls_members.append(frozenset(i for i, s in enumerate(self.sets) if b in s))
            table[b] = cid
        self.table = bytes(table)
        self.ncls = len(sig)

    # ── el DFA perezoso ──────────────────────────────────────────────────────────────────────────────────────
    def _reset(self) -> None:
        self.ids: dict[tuple, int] = {}
        self.keys: list[tuple] = []
        self.trans: list[list[int]] = []

    def _id(self, key: tuple) -> int:
        sid = self.ids.get(key)
        if sid is None:
            sid = self.ids[key] = len(self.keys)
            self.keys.append(key)
            self.trans.append([_UNKNOWN] * self.ncls)
        return sid

    def _closure(self, states, wp: bool, at_start: bool, cls: int | None, dollar_ok: bool):
        """(estados CHAR alcanzables, ¿se llega a MATCH?) antes de leer un carácter de la clase `cls` (None: el
        final del texto)."""
        wn = self.cls_word[cls] if cls is not None else False
        members = self.cls_members[cls] if cls is not None else frozenset()
        seen, stack, chars, matched = set(), list(states), [], False
        kind, arg, out = self.kind, self.arg, self.out
        while stack:
            s = stack.pop()
            if s in seen:
                continue
            seen.add(s)
            k = kind[s]
            if k == _CHAR:
                chars.append(s)
            elif k == _SPLIT:
                stack.extend(out[s])
            elif k == _MATCH:
                matched = True
            else:   # _COND
                code, sid = arg[s]
                if code == _BEG:
                    ok = at_start
                elif code == _END_STR:
                    ok = cls is None
                elif code == _END:
                    ok = cls is None or dollar_ok
                elif code == _BOUND:
                    ok = wp != wn
                elif code == _NBOUND:
                    ok = wp == wn and (_NB_EMPTY or not (at_start and cls is None))
                else:   # _NOTIN: una posesiva solo para antes si lo que viene no es de su clase
                    ok = cls is None or sid not in members
                if ok:
                    stack.extend(out[s])
        return chars, matched

    def _step(self, key: tuple, cls: int, dollar_ok: bool = False):
        """El estado siguiente tras leer un carácter de la clase `cls`, o _MATCHED si ya hay coincidencia."""
        states, wp, at_start = key
        chars, matched = self._closure(states, wp, at_start, cls, dollar_ok)
        if matched:
            return _MATCHED
        members = self.cls_members[cls]
        nxt = {self.out[s][0] for s in chars if self.arg[s] in members}
        nxt.add(self.start)   # sin ancla: una coincidencia puede empezar en cada posición
        return (frozenset(nxt), self.cls_word[cls], False)

    def search(self, data: bytes, budget_s: float | None = None) -> bool | None:
        """¿Casa en algún sitio? None si se acabó el tiempo o la caché no deja avanzar (no se sabe). `why` dice cuál:
        «states» (este texto hace crecer el autómata sin fin: algo de la entrada, igual en cualquier máquina) o «time»
        (no le dio tiempo: depende de la máquina, y con más tiempo acabaría)."""
        self.why = None
        if self.counting is not None:
            return self._count_search(data, budget_s)
        deadline = None if budget_s is None else time.process_time() + budget_s
        work, work_max = 0, WORK_BASE + WORK_PER_BYTE * len(data)
        last_nl = self.has_dollar and data.endswith(b"\n")
        body = data[:-1] if last_nl else data
        classes = memoryview(body.translate(self.table))
        key0 = (frozenset({self.start}), False, True)
        self._reset()
        s = self._id(key0)
        trans, n, resets, read_at_reset = self.trans, len(classes), 0, 0
        pos = 0
        while pos < n:
            end = min(n, pos + CHUNK)
            for at, c in enumerate(classes[pos:end], pos):
                t = trans[s][c]
                if t < 0:
                    if t == _MATCHED:
                        return True
                    key = self.keys[s]
                    nxt = self._step(key, c)
                    if nxt == _MATCHED:
                        trans[s][c] = _MATCHED
                        return True
                    # revisión L4 (M1): el trabajo de construir el estado (su clausura) cuenta contra un presupuesto que
                    # solo depende del patrón y del texto: «crece sin fin» es lo mismo en cualquier máquina
                    work += len(key[0]) + len(nxt[0])
                    if work > work_max:
                        self.why = "states"
                        return None
                    if len(self.keys) >= MAX_STATES:
                        # RE2: la caché llena se vacía y se sigue desde donde se está; si se vacía una y otra vez sin
                        # avanzar (medido en la posición REAL, no en el inicio del trozo), este texto hace crecer el
                        # autómata sin fin: «no se sabe»
                        resets = resets + 1 if (at - read_at_reset) < MIN_BYTES_PER_STATE * MAX_STATES else 0
                        if resets >= MAX_RESETS:
                            self.why = "states"
                            return None
                        read_at_reset = at
                        cur = self.keys[s]
                        self._reset()
                        trans = self.trans
                        s = self._id(cur)
                    t = self._id(nxt)
                    trans[s][c] = t
                s = t
            pos = end
            if deadline is not None and time.process_time() > deadline:
                self.why = "time"
                return None
        key = self.keys[s]
        if last_nl:   # `$` también vale justo antes del salto de línea final
            nl = self.table[10]
            nxt = self._step(key, nl, dollar_ok=True)
            if nxt == _MATCHED:
                return True
            key = nxt
        _chars, matched = self._closure(key[0], key[1], key[2], None, True)
        return matched


_cache: dict[str, Matcher] = {}


def compile(pattern: str) -> Matcher:  # noqa: A001 - el nombre de siempre
    m = _cache.get(pattern)
    if m is None:
        if len(_cache) > 256:
            _cache.clear()
        m = _cache[pattern] = Matcher(pattern)
    return m


def search(pattern: str, data: bytes, budget_s: float | None = None) -> bool | None:
    try:
        return compile(pattern).search(data, budget_s)
    except Unsupported:
        return None


def search_why(pattern: str, data: bytes, budget_s: float | None = None) -> tuple[bool | None, str | None]:
    """(respuesta, por qué no se sabe: «states», «time» o «unsupported»)."""
    try:
        m = compile(pattern)
    except Unsupported:
        return None, "unsupported"
    got = m.search(data, budget_s)
    return got, (m.why if got is None else None)


def _repeats(nodes) -> bool:
    """¿Hay en el árbol del motor de bits alguna repetición (algo que haría retroceder a `re`)?"""
    if not nodes:
        return False
    for node in nodes:
        if node[0] == "rep" and (node[2], node[3]) != (1, 1):
            return True
        if node[0] == "alt" and any(_repeats(a) for a in node[1]):
            return True
    return False


# ── el subproceso que prueba las reglas (lo lanza vaccines.match_rules) ──────────────────────────────────────────
class _Expired(Exception):
    pass


def _child(cpu_s: float, mem: int, re_s: float, dfa_s: float, plan: str = "") -> None:
    """Primero los límites; después leer. Cada regla, con el motor `re` y su presupuesto de CPU (ITIMER_VIRTUAL: solo
    cuenta lo que trabaja este proceso); si lo agota, con el autómata lineal y el suyo. Escribe una línea JSON por regla
    en cuanto termina (si el núcleo lo mata por el tope total, lo hecho ya salió): {"i", "hits", "slow", "unresolved"
    (el autómata crece sin fin con ese texto), "timeout" (al autómata le faltó tiempo), "cpu"}."""
    import json
    import resource
    import signal
    import sys
    soft = max(1, int(-(-cpu_s // 1)))   # el tope total, en segundos enteros por arriba (RLIMIT_CPU no tiene más)
    for lim, val in ((resource.RLIMIT_CPU, (soft, soft + 1)),
                     (getattr(resource, "RLIMIT_AS", None), (mem, mem)),
                     (resource.RLIMIT_FSIZE, (0, 0)), (resource.RLIMIT_NOFILE, (16, 16)), (resource.RLIMIT_CORE, (0, 0))):
        if lim is None:
            continue
        try:
            resource.setrlimit(lim, val)
        except (ValueError, OSError):
            pass

    def expired(*_a):
        raise _Expired
    signal.signal(signal.SIGVTALRM, expired)
    data = sys.stdin.buffer.read()
    head, _, body = data.partition(b"\n")
    h = json.loads(head)
    texts, off = [], 0
    for n in h["sizes"]:
        texts.append(body[off:off + n])
        off += n
    decoded = [t.decode("latin-1") for t in texts]
    # El motor `re` atiende las señales a mitad de una búsqueda solo desde Python 3.11 (comprobado: en 3.10 la señal se
    # atiende al terminar, y una búsqueda que retrocede dura lo que dure). Revisión L4 (M2): en 3.10, el padre vigila
    # regla a regla (`plan` = {"watch": true, "force": [...]}): antes de cada regla se dice «S i»; si `re` no termina a
    # tiempo, el padre mata este proceso y lanza otro desde esa regla, que va ya por el autómata («force»).
    # Revisión L4 (M1): una regla con repeticiones que el motor de bits resuelve (casi todas las de las vacunas) va
    # DIRECTAMENTE por él: exacto, lineal, sin retroceso que medir ni evadir. `re` queda para las literales (más rápido
    # en C) y para lo que el motor de bits no hace (el DFA detrás).
    opts = json.loads(plan) if plan else {}
    watch, force = bool(opts.get("watch")), set(opts.get("force") or ())
    if opts.get("nocount"):
        globals()["COUNT_DISABLED"] = True
    use_re = sys.version_info >= (3, 11) or watch
    for i, rx in enumerate(h["rules"]):
        t0 = time.process_time()
        hits, slow, unresolved, timeout = [], [], [], []
        if watch:
            sys.stdout.write(f"S {i}\n")
            sys.stdout.flush()
        try:
            bits = _repeats(compile(rx).counting)
        except Unsupported:
            bits = False
        try:
            p = re.compile(rx) if use_re and i not in force and not bits else None
        except re.error:
            p = None
        if i in force:
            slow = list(range(len(decoded)))   # el padre ya vio que `re` no acababa con ella
        for k, text in enumerate(decoded):
            found = None
            if p is not None:
                try:
                    if not watch:
                        signal.setitimer(signal.ITIMER_VIRTUAL, re_s)
                    found = p.search(text) is not None
                except _Expired:
                    found = None
                finally:
                    if not watch:
                        signal.setitimer(signal.ITIMER_VIRTUAL, 0)
            if found is None:
                if use_re and i not in force and not bits:
                    slow.append(k)
                found, why = search_why(rx, texts[k], dfa_s)
                if found is None:
                    # «states»: el texto hace crecer el autómata sin fin (estructural); «time»: faltó tiempo (la máquina)
                    (timeout if why == "time" else unresolved).append(k)
            if found:
                hits.append(k)
        sys.stdout.write(json.dumps({"i": i, "hits": hits, "slow": slow, "unresolved": unresolved, "timeout": timeout,
                                     "cpu": round(time.process_time() - t0, 4)}) + "\n")
        sys.stdout.flush()
