"""Arx · vaccines — canal de vacunas firmado y validado en cada receptor (F17, promesa Core).

Lo que un ataque enseña a un Arx debe proteger a todos, también a los gratuitos (§12.3). Y una
vacuna que llega de fuera es potencialmente hostil hasta demostrar lo contrario (§12.4), porque un
canal así es exactamente lo que un atacante querría controlar:

  · Firma Ed25519 de ASL, clave offline. Sin firma válida, el paquete se descarta SIN ABRIRLO.
  · Serial creciente: repetir un paquete antiguo no deshace una retirada.
  · Validación local: cada Arx la comprueba por sí mismo antes de aplicarla. En Core nada se ejecuta
    (D7): una vacuna son DATOS, y su prueba es declarativa. Una regla debe detectar sus muestras, no
    disparar con sus negativos, aportar algo que hoy no se detecta y no casar con binarios del host.
    Resultado: válida, insuficiente u hostil, con la razón.
  · Despliegue escalonado, retirada firmada y retirada automática si el operador la desmiente.

Sin red, sin clave o sin canal, la defensa local sigue igual. Del host no sale nada: es
una descarga y nada más. Lo que se comparte, solo a mano (`arx forensics --indicators`).
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

from arx import __version__, config, consensus, runcmd
from arx.i18n import tr
from arx.modules import recon, response, sandbox, sensors, statsig
from arx.redact import printable

# D2 (decisión de Mauricio, 2026-12-09): los paquetes se sirven desde el recolector de ASL, por el túnel que ya existe
FEED_URL = "https://telemetry.adsyslabs.com/vaccines/feed.signed.json"
# Clave pública de ASL (hex). La privada vive en el Llavero de Mauricio (arx-vaccines/master), generada el 2026-12-09
# con `tools/vaccines/feed.py keygen --keychain`; nunca sale del Mac ni se muestra.
ASL_PUBKEY = "27f571fdc377b08b6291f42997ce42f31c3686cfbff2aa17a44c9a812f1d4e03"

UPDATE_EVERY_S = 86400
MAX_FEED_BYTES = 2 * 1024 * 1024
MAX_NEW_PER_UPDATE = 20      # anti-abuso: un canal comprometido no reescribe el host de golpe
MAX_IPS = 5000
MAX_HASHES = 20000
MAX_RULES = 50
MAX_SAMPLE = 4096
FP_ROLLBACK = 3              # desmentida tantas veces por el operador, se retira sola
# Canal «red» (rc11): lo que un jurado sorteado de Arx de otros países, proveedores y redes confirmó con sus propias
# pruebas. Lo firma la autoridad de la red (hoy el NAS) con una llave que la maestra delega por poco tiempo; cada Arx
# vuelve a contar los votos firmados (jury.verify_item) y pone sus límites: solo IPs sueltas, caducidad ≤ 7 días, y
# nunca una IP que este host tiene por legítima. DevelopDocs/diseno-red-pares-rc11.md.
NETWORK_FEED_URL = "https://telemetry.adsyslabs.com/vaccines/network.json"
NETWORK_EVERY_S = 1800
NETWORK_MAX_DELEGATION_DAYS = 30
NETWORK_MAX_ITEMS = 200               # por página
NETWORK_MAX_PAGES = 256
NETWORK_PAGE_FAILS = 3                # páginas seguidas que no llegan antes de dejar el resto para la próxima vuelta
NETWORK_MAX_TTL_S = 7 * 86400
_NETWORK_ATTACK = {"c2": ["TA0011", "T1071"], "origin": ["TA0001", "T1110", "T1078"], "repeat": ["TA0001", "T1110"]}
# Canal de los señuelos (D2, «B»): lo que confirma un señuelo de ASL llega a todos en minutos. Lo firma el NAS con una
# llave que la maestra delega por poco tiempo; cada Arx comprueba las dos firmas y pone sus propios límites: solo IPs
# sueltas y hashes (nada de reglas ni redes), caducidad corta, pocos por paquete, y NUNCA una IP que este host tiene
# por legítima (las suyas, una sesión SSH abierta, un origen de inicio de sesión aprendido).
DECOY_FEED_URL = "https://telemetry.adsyslabs.com/vaccines/decoy.json"
# 0.1.2 · lim-confianza (L3-3): la segunda vía de las revocaciones, independiente del NAS. La maestra (el Mac de ASL)
# publica su lista firmada en el relevo de la red (Worker); cada Arx la baja de aquí además de recibirla dentro de los
# paquetes del NAS, y se queda con la de serial más alto. Un NAS comprometido ya no puede retener una revocación.
REVOCATIONS_URL = "https://telemetry.adsyslabs.com/vaccines/network-revocations.json"
# Y su frescura (el rol «timestamp» de TUF): una lista que trae `expires` deja de valer al vencer. Desde que un host ve
# la primera con `expires` (trinquete), los canales DELEGADOS (señuelos y red) solo se aplican con una lista vigente: quien
# retuviera la lista nueva (NAS y relevo a la vez) solo gana hasta que vence la última, no los 30 días de una delegación.
REVOCATIONS_GRACE_S = 6 * 3600
DECOY_EVERY_S = 900
DECOY_MAX_DELEGATION_DAYS = 30
DECOY_MAX_TTL_S = 72 * 3600
DECOY_MAX_IPS = 50
DECOY_MAX_HASHES = 200
# Revisión 0.1.2, 02-H6 (NIST SP 800-57: limitar lo que puede hacer una llave delegada mientras su revocación viaja):
# con la llave del NAS en malas manos, 20 vacunas × 50 IP cada 15 min se acumulaban hasta que llegara la retirada (24 h
# por el canal revisado). Ahora: como mucho DECOY_MAX_PER_PACKAGE vacunas por paquete y DECOY_MAX_LIVE_IPS IP vivas del
# canal en este host; y las revocaciones de la maestra viajan DENTRO de los paquetes delegados (`revocations`), con su
# cadencia (15 min los señuelos, 30 la red), además de en el paquete revisado.
DECOY_MAX_PER_PACKAGE = 5
DECOY_MAX_LIVE_IPS = 500
# 02-H7 (CWE-284): una vacuna no cubre una red mayor que esto (antes /16 y /32: un error o un compromiso de la maestra
# bloqueaba de golpe a la red del administrador o a clientes enteros)
MAX_PREFIX_V4 = 24
MAX_PREFIX_V6 = 48
# 02-H10 (CWE-1333): coste máximo de una regla (producto de las repeticiones posibles y de las alternativas: el
# retroceso por posición de arranque en el peor caso) y como mucho dos cuantificadores grandes por regla. Tercera ronda
# (revisor de seguridad): con 65 536, `\w{0,15}` cuatro veces seguido de `Q` tardaba 6 s sobre 20 KB; con 1024, lo
# peor que pasa (dos `\w{0,31}`, diez `(?:a|a)`) son décimas sobre 20 KB, y el presupuesto de CPU frena el resto
RULE_COST_MAX = 1 << 10
RULE_BIG_QUANT = 16
RULE_MAX_BIG = 2
RULES_CPU_S = 20          # la comprobación de las reglas, en un subproceso con este CPU como mucho
RULES_HIT_CPU_S = 5       # y las de un análisis fuera del hilo principal (donde `_time_budget` no actúa)
RULES_MEM_MB = 512
HOST_SWEEP_BUDGET_S = 5.0
HOST_SWEEP_FILES = 200
HOST_SWEEP_READ = 128 * 1024
HOST_BIN_DIRS = ("/usr/bin", "/usr/sbin")

_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
_SHA_RE = re.compile(r"[0-9a-f]{64}")


def _path():
    return config.state_dir() / "vaccines.json"


def _load() -> dict:
    return config.read_json(_path(), {}) or {}


def _save(st: dict) -> None:
    config.write_json(_path(), st)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.isoformat(timespec="seconds")


def _parse(s) -> datetime | None:
    """07-#10: una fecha sin zona es UTC. Antes, un `expires` sin zona hacía TypeError al compararlo con la hora de
    ahora (con zona) en cada barrido, y TODAS las vacunas quedaban inertes en silencio."""
    try:
        dt = datetime.fromisoformat(str(s))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


# ── abrir el paquete: primero la firma, después todo lo demás ─────────────────
def open_feed(raw: bytes, pubkey: str) -> dict | None:
    """El contenido del paquete si la firma es válida; si no, None y no se interpreta nada."""
    return consensus.unseal(raw, pubkey)


try:   # el analizador de `re` (3.11+: re._parser; 3.10: sre_parse)
    from re import _constants as _sre_c
    from re import _parser as _sre_parse
except ImportError:   # pragma: no cover - Python 3.10
    import sre_constants as _sre_c  # noqa: F401
    import sre_parse as _sre_parse

# lo que se puede repetir: UN carácter (literal, clase, «.»); repetir un grupo, una alternativa o otra repetición es lo
# que da retroceso exponencial (`(a|ab){,30}`, `(?:a|a){,1024}`)
_UNIT = {_sre_c.LITERAL, _sre_c.NOT_LITERAL, _sre_c.ANY, _sre_c.IN}
_REPEATS = {_sre_c.MAX_REPEAT, _sre_c.MIN_REPEAT} | ({getattr(_sre_c, "POSSESSIVE_REPEAT")}
                                                    if hasattr(_sre_c, "POSSESSIVE_REPEAT") else set())
_FORBIDDEN = {_sre_c.GROUPREF, _sre_c.GROUPREF_EXISTS, _sre_c.ASSERT, _sre_c.ASSERT_NOT} | \
    ({getattr(_sre_c, "ATOMIC_GROUP")} if hasattr(_sre_c, "ATOMIC_GROUP") else set())


class _Unsafe(Exception):
    pass


def _walk(seq) -> tuple[int, int]:
    """(coste, cuantificadores grandes) de un trozo del árbol: el producto de las repeticiones posibles de cada
    repetición (de un solo carácter) y de las alternativas de cada rama. _Unsafe si algo no se puede acotar."""
    cost, big = 1, 0
    for op, av in seq:
        if op in _REPEATS:
            lo, hi, sub = av
            if hi == _sre_c.MAXREPEAT:
                raise _Unsafe(tr("unbounded quantifier"))
            if hi > 1024:
                raise _Unsafe(tr("quantifier too large"))
            if not (len(sub) == 1 and sub[0][0] in _UNIT):
                raise _Unsafe(tr("quantifier over a group"))
            cost *= max(1, hi - lo + 1)
            big += hi >= RULE_BIG_QUANT
        elif op == _sre_c.SUBPATTERN:
            c, b = _walk(av[-1])
            cost, big = cost * c, big + b
        elif op == _sre_c.BRANCH:
            parts = [_walk(branch) for branch in av[1]]
            cost, big = cost * sum(c for c, _b in parts), big + sum(b for _c, b in parts)
        elif op in _FORBIDDEN:
            raise _Unsafe(tr("construct not allowed"))
        cost = min(cost, 1 << 62)
    return cost, big


def rule_cost(pattern: str) -> tuple[int, int]:
    """(coste, cuantificadores grandes) de una regex sobre su ÁRBOL (el de `re`), no sobre su texto: así `{,n}` y
    `{,}` son lo que son (revisor de seguridad: el escáner de texto los tomaba por literales). El coste es la cota del
    retroceso por posición de arranque: `.{0,1024}` dos veces seguidas son 1 050 625 caminos, el ReDoS polinómico de
    02-H10. _Unsafe si no se puede acotar (repetición sin tope, repetición de un grupo, referencias, aserciones)."""
    return _walk(_sre_parse.parse(pattern))


def _unsafe_regex(pattern: str) -> str | None:
    """Por qué esta regex podría colgar a Arx. Estas reglas corren en el bucle de guardia sobre ficheros que controla el
    atacante: solo repeticiones acotadas de un solo carácter, sin referencias ni aserciones ni construcciones `(?…)`
    (salvo `(?:`), y con un coste de retroceso acotado (`rule_cost`, sobre el árbol de `re`; 0.1.2, 02-H10)."""
    if len(pattern) > 500:
        return tr("too long")
    i, in_class = 0, False
    while i < len(pattern):
        c = pattern[i]
        if c == "\\":
            if pattern[i + 1:i + 2].isdigit():
                return tr("backreference")
            i += 2
            continue
        if in_class:
            in_class = c != "]"
            i += 1
            continue
        if c == "[":
            in_class = True
            i += 2 if pattern[i + 1:i + 2] in ("]", "^") else 1
            continue
        if c == "(" and pattern[i + 1:i + 2] == "?" and pattern[i + 2:i + 3] != ":":
            return tr("construct not allowed")
        i += 1
    try:
        re.compile(pattern)
        cost, big = rule_cost(pattern)
    except re.error as e:
        return tr("does not compile: {e}", e=e)
    except _Unsafe as e:
        return str(e)
    except (RecursionError, OverflowError):
        return tr("too long")
    if big > RULE_MAX_BIG:
        return tr("more than {n} large quantifiers (polynomial backtracking)", n=RULE_MAX_BIG)
    if cost > RULE_COST_MAX:
        return tr("too much backtracking (cost {cost} > {max})", cost=cost, max=RULE_COST_MAX)
    return None


# ── las reglas, con un presupuesto de verdad (02-H10) ────────────────────────
# El motor `re` atiende señales, pero `sandbox._time_budget` (SIGALRM) solo actúa en el hilo principal: la validación
# de las vacunas corre en su hilo y el análisis que pide el operador IA en el del modelo, y ahí una regla lenta sobre un
# fichero del atacante no tenía freno. Las reglas se prueban en un subproceso mínimo que se pone sus límites ANTES de
# leer nada: CPU, memoria, ficheros y descriptores.
#
# 0.1.2 · límites (L4-3): una regla lenta dejaba el fichero entero «sin veredicto», y con él las demás reglas. Ahora:
#   · cada regla tiene su presupuesto (ITIMER_VIRTUAL en el subproceso) y su resultado sale en cuanto termina: una regla
#     lenta solo responde por sí misma;
#   · si `re` agota el suyo, la misma regla se resuelve con un autómata LINEAL (`linre`: DFA perezoso, sin retroceso):
#     la respuesta exacta en una pasada, también para lo que hace retroceder a `re`;
#   · lo que tampoco el autómata resuelve (un DFA que crece sin fin sobre ese texto) es «sospechoso por evasión» si la
#     regla está medida como rápida sobre los binarios del host (un corpus que el atacante no escribe sin ser root):
#     con ese tamaño, sobre texto normal, habría terminado en la cuarta parte de su presupuesto. Si la regla también es
#     lenta sobre el corpus normal, la culpa es de la regla: queda en cuarentena (deja de aplicarse, aviso medio);
#   · lo que no llegó a comprobarse porque el presupuesto total se gastó en otras reglas sigue «sin veredicto», pero el
#     siguiente barrido continúa por donde se quedó (`_progress`): unos barridos después, todas están comprobadas.
_RULES_CHILD = ("import sys; sys.path.insert(0, sys.argv[1]); from arx.modules import linre; "
                "linre._child(float(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4]), float(sys.argv[5]), "
                "sys.argv[6] if len(sys.argv) > 6 else '')")
RULE_RE_S = 0.5          # cada regla y texto, con `re`, como mucho esto de CPU antes de pasar al autómata
RULE_DFA_S = 2.0         # y el autómata, como mucho esto (pasa unos 6 MiB en ~0,2 s)
EVASION_RATIO = 4        # «evasión»: sobre texto normal de ese tamaño habría tardado ≤ 1/4 de su presupuesto
BENCH_TTL_S = 7 * 86400  # una medida de una regla sobre el host vale una semana
BENCH_BYTES = 2 << 20    # lo que se usa del corpus del host para medir una regla (si no se midió al validarla)
PROGRESS_MAX = 128       # ficheros cuyo análisis de reglas a medias se recuerda (de un barrido al siguiente)
RETRY_MAX = 3            # barridos con casi todo el presupuesto para el autómata antes de dar una regla por imposible aquí

BUDGET = "budget"   # lo que devuelve `match_isolated` cuando no todas las reglas se pudieron resolver


class RulesUnchecked(Exception):
    """Las reglas de las vacunas no se pudieron comprobar sobre este fichero (su presupuesto se agotó, o el subproceso
    no terminó): el análisis queda sin veredicto. Tercera ronda (S-H10, C-7): una regla de la maestra mal hecha que se
    come el presupuesto no puede marcar «posible fichero trampa» a un fichero legítimo; ni puede salir «limpio».
    `pending` (L4-3): el barrido siguiente seguirá por donde se quedó; si no, es definitivo."""

    def __init__(self, msg: str = "", pending: bool = True):
        super().__init__(msg)
        self.pending = pending


class Hits(list):
    """Lo que devuelve `static_hits`: las coincidencias y, revisión L4 (A2), si quedan reglas sin comprobar aunque ya
    haya coincidencias (`pending`: el barrido siguiente sigue; `incomplete`: alguna no se podrá comprobar aquí). Una
    coincidencia «sospechosa» no puede tapar una regla «maliciosa» que no llegó a mirarse."""

    def __init__(self, items=(), pending: bool = False, incomplete: bool = False):
        super().__init__(items)
        self.pending = pending
        self.incomplete = incomplete


class RuleRun:
    """Lo que dijo el subproceso, regla a regla: `hits`, `slow` (agotó `re`), `unresolved` (tampoco el autómata) y
    `cpu` por regla; `done[i]` es False si la regla no llegó a terminar (el tope total se gastó antes)."""

    def __init__(self, n: int):
        self.hits = [[] for _ in range(n)]
        self.slow = [[] for _ in range(n)]
        self.unresolved = [[] for _ in range(n)]
        self.timeout = [[] for _ in range(n)]   # al autómata le faltó tiempo (la máquina, no la entrada)
        self.cpu: list = [None] * n
        self.done = [False] * n
        self.budget_hit = False


def match_rules(patterns: list[str], texts: list[bytes], cpu_s: float = RULES_CPU_S, re_s: float | None = None,
                dfa_s: float | None = None) -> RuleRun | None:
    """Cada regla sobre cada texto, en un subproceso con límites (L4-3: por regla, con el autómata lineal detrás). None
    si el subproceso no pudo arrancar o terminó de una forma rara (memoria, un SIGKILL): «sin veredicto».

    Revisión L4 (M3): cada regla tiene su propio presupuesto (`RULE_RE_S`), no una parte del total: con muchas reglas,
    repartir dejaba a todas sin tiempo, todas al autómata y el fichero pendiente para siempre.

    Coste (revisión L4, B9): un subproceso por análisis, ~25 ms de arranque de Python (medido), solo cuando hay reglas
    de vacunas activas y el análisis no está en la caché (por inodo, tamaño y fechas): unas decenas por barrido como
    mucho. Es el precio de que una regla del atacante no pueda colgar ni agotar la memoria de Arx."""
    run = RuleRun(len(patterns))
    if not patterns:
        return run
    if re_s is None:
        re_s = RULE_RE_S
    if dfa_s is None:   # el autómata pasa ~35 ns por byte; decidir que crece sin fin le lleva ~0,5 s: hasta RULE_DFA_S
        biggest = max((len(t) for t in texts), default=0)
        dfa_s = max(1.0, min(RULE_DFA_S, 1.5e-7 * biggest + 0.5))
    if WATCH_PARENT:
        return _match_watched(patterns, texts, cpu_s, re_s, dfa_s, run)
    head = json.dumps({"rules": list(patterns), "sizes": [len(t) for t in texts]}).encode()
    try:
        r = runcmd.run(_child_argv(cpu_s, re_s, dfa_s), input=head + b"\n" + b"".join(texts), capture_output=True,
                           timeout=cpu_s * 5 + 10, cwd="/", env={}, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if not _parse_lines(r.stdout, run, list(range(len(patterns))), len(texts)):
        return None
    # revisión L4 ronda 2 (N9): una muerte del subproceso (el tope de CPU, la memoria, un SIGKILL) es como el tope: lo
    # que terminó vale, y la regla que estaba en marcha gasta un intento (con tope y final definitivo)
    run.budget_hit = r.returncode != 0
    if not run.budget_hit and not all(run.done):
        return None   # salió bien pero no contó todas: no se fía
    return run


_CHILD_PLAN: dict = {}   # solo pruebas: opciones para el subproceso (p. ej. {"nocount": True}, forzar el DFA)
WATCH_PARENT = sys.version_info < (3, 11)   # revisión L4 (M2): en 3.10 el padre vigila cada regla


def _child_argv(cpu_s: float, re_s: float, dfa_s: float, plan: str = "") -> list[str]:
    if _CHILD_PLAN:
        plan = json.dumps({**(json.loads(plan) if plan else {}), **_CHILD_PLAN})
    import arx
    root = os.path.dirname(os.path.dirname(os.path.abspath(arx.__file__)))
    return [sys.executable, "-I", "-S", "-c", _RULES_CHILD, root, str(float(cpu_s)), str(RULES_MEM_MB * 1024 * 1024),
            str(float(re_s)), str(float(dfa_s)), *([plan] if plan else [])]


def _parse_lines(out: bytes, run: RuleRun, index: list[int], ntexts: int) -> bool:
    """Las líneas JSON del subproceso, a `run` (índice local → global). Revisión L4 (B7): una ÚLTIMA línea cortada (el
    tope total llegó a mitad de escribirla) es una regla que no terminó, no un subproceso que miente; cualquier otra
    línea rota, sí."""
    lines = out[:1 << 22].split(b"\n")
    tail_cut = not out.endswith(b"\n")
    for n, line in enumerate(lines):
        if not line or line.startswith(b"S "):
            continue
        try:
            got = json.loads(line)
            j = got["i"]
            if not (type(j) is int and 0 <= j < len(index)):
                return False
            i = index[j]
            for key in ("hits", "slow", "unresolved", "timeout"):
                vals = got.get(key, [])
                if not (isinstance(vals, list) and all(type(k) is int and 0 <= k < ntexts for k in vals)):
                    return False
                getattr(run, key)[i] = vals
            run.cpu[i] = float(got["cpu"])
            run.done[i] = True
        except (ValueError, KeyError, TypeError):
            if tail_cut and n == len(lines) - 1:
                continue
            return False
    return True


def _match_watched(patterns, texts, cpu_s, re_s, dfa_s, run: RuleRun) -> RuleRun | None:
    """Revisión L4 (M2), Python 3.10: `re` no atiende señales a mitad de una búsqueda, así que el presupuesto de cada
    regla lo vigila el padre: el hijo dice «S i» al empezar cada regla; si no acaba en su plazo, el padre lo mata y
    lanza otro desde esa regla, que va por el autómata. El autómata solo corre para las lentas."""
    import select
    head = json.dumps({"rules": list(patterns), "sizes": [len(t) for t in texts]}).encode()
    body = b"".join(texts)
    force: set[int] = set()
    start = 0
    t_end = time.monotonic() + cpu_s * 2 + 5
    while start < len(patterns):
        index = list(range(start, len(patterns)))
        sub = [patterns[i] for i in index]
        plan = json.dumps({"watch": True, "force": [j for j, i in enumerate(index) if i in force]})
        try:
            proc = subprocess.Popen(_child_argv(cpu_s, re_s, dfa_s, plan), stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, cwd="/", env={})
        except OSError:
            return None
        hsub = json.dumps({"rules": sub, "sizes": [len(t) for t in texts]}).encode() if start else head

        def feed(p=proc, data=hsub + b"\n" + body):
            try:
                p.stdin.write(data)
                p.stdin.close()
            except OSError:
                pass
        threading.Thread(target=feed, daemon=True).start()
        buf, current, deadline, restart = b"", None, None, False
        fd = proc.stdout.fileno()
        while True:
            now = time.monotonic()
            limit = min(t_end, deadline) if deadline else t_end
            ready = select.select([fd], [], [], max(0.0, limit - now))[0]
            if not ready:
                if current is not None and time.monotonic() < t_end and current not in force:
                    force.add(current)        # `re` no acabó a tiempo: esta regla, por el autómata
                    start, restart = current, True
                elif current is not None and time.monotonic() < t_end:
                    run.timeout[current] = list(range(len(texts)))   # ni el autómata: le faltó tiempo
                    run.done[current] = True
                    start, restart = current + 1, True
                else:
                    run.budget_hit = True
                proc.kill()
                break
            chunk = os.read(fd, 1 << 16)
            if not chunk:
                break
            buf += chunk
            *lines, buf = buf.split(b"\n")
            for line in lines:
                if line.startswith(b"S "):
                    current = index[int(line[2:])]
                    # el plazo de `re` es el de su presupuesto de CPU, en reloj (el reloj nunca va por detrás de la
                    # CPU: con la máquina ocupada, más reglas pasan al autómata, que da la misma respuesta)
                    deadline = time.monotonic() + (dfa_s * 2 + 1 if current in force else re_s * len(texts) + 0.1)
                elif line:
                    if not _parse_lines(line + b"\n", run, index, len(texts)):
                        proc.kill()
                        proc.wait()
                        return None
                    current, deadline = None, None
        rc = proc.wait()
        proc.stdout.close()
        if run.budget_hit:
            return run
        if not restart and rc == -signal.SIGXCPU and current is not None and current not in force \
                and time.monotonic() < t_end:
            force.add(current)   # el tope de CPU del hijo llegó antes que el plazo del padre: la misma regla lenta
            start, restart = current, True
            continue
        if not restart:
            run.budget_hit = rc != 0   # N9: cualquier muerte, como el tope
            if not run.budget_hit and not all(run.done):
                return None
            return run
    return run


def match_isolated(patterns: list[str], texts: list[bytes], cpu_s: int = RULES_CPU_S):
    """Para cada regla, los índices de los textos donde casa. BUDGET si alguna regla no se pudo resolver (ni con `re` ni
    con el autómata, o el tope total llegó antes). None si el subproceso no terminó bien: «sin veredicto», nunca «no
    casa»."""
    if not patterns:
        return []
    run = match_rules(patterns, texts, cpu_s)
    if run is None:
        return None
    if run.budget_hit or not all(run.done) or any(run.unresolved) or any(run.timeout):
        return BUDGET
    return run.hits


# ── la salud de cada regla sobre lo normal del host (L4-3) ───────────────────
def _bench_path():
    return config.state_dir() / "vaccine-rules.json"


def _rule_key(regex: str) -> str:
    return hashlib.sha256(regex.encode("utf-8", "surrogatepass")).hexdigest()[:24]


def _note_bench(regex: str, nbytes: int, cpu: float | None, unresolved: bool) -> None:
    """Lo que tardó una regla sobre un corpus que el atacante no escribe (sus muestras y los binarios del host)."""
    with config.locked("vaccine-rules"):
        st = config.read_json(_bench_path(), {}) or {}
        bench = st.setdefault("bench", {})
        bench[_rule_key(regex)] = {"bytes": int(nbytes), "cpu": None if cpu is None else round(float(cpu), 4),
                                   "unresolved": bool(unresolved), "at": int(time.time())}
        while len(bench) > 4096:
            bench.pop(next(iter(bench)))
        config.write_json(_bench_path(), st, soft=True)


def _bench(regex: str) -> dict | None:
    b = ((config.read_json(_bench_path(), {}) or {}).get("bench") or {}).get(_rule_key(regex))
    if not isinstance(b, dict) or not isinstance(b.get("at"), int) or time.time() - b["at"] > BENCH_TTL_S:
        return None
    return b


def _measure(regex: str) -> dict | None:
    """Mide la regla ahora sobre el corpus del host (hasta BENCH_BYTES), si no hay una medida reciente."""
    corpus, total = [], 0
    for _p, data, _s in _host_samples():
        corpus.append(data)
        total += len(data)
        if total >= BENCH_BYTES:
            break
    if not corpus:
        return None
    # con la cuarta parte del presupuesto para `re`: sobre lo normal tiene que ir holgada; si no, el autómata, y si
    # tampoco el autómata la resuelve sobre lo normal, la regla no sirve aquí (cuarentena)
    run = match_rules([regex], corpus, cpu_s=RULES_HIT_CPU_S, re_s=RULE_RE_S / EVASION_RATIO)
    if run is None or not run.done[0]:
        return None
    _note_bench(regex, total, run.cpu[0], bool(run.unresolved[0]))
    return _bench(regex)


def _health(regex: str, size: int, re_s: float) -> str:
    """«fast»: sobre texto normal de este tamaño habría acabado con holgura (≤ 1/EVASION_RATIO de su presupuesto);
    «slow»: también es lenta sobre lo normal (la culpa es de la regla); «unknown»: no se pudo medir."""
    b = _bench(regex) or _measure(regex)
    if not b:
        return "unknown"
    if b.get("unresolved"):
        return "slow"
    cpu, nbytes = b.get("cpu"), b.get("bytes") or 0
    if cpu is None or nbytes <= 0:
        return "unknown"
    predicted = max(cpu, 1e-4) * size / nbytes
    return "fast" if predicted <= re_s / EVASION_RATIO else "unknown"


def _quarantined() -> dict:
    return (config.read_json(_bench_path(), {}) or {}).get("quarantine") or {}


def _quarantine(vid: str, rule: dict, why: str) -> None:
    """La regla sale del índice (en este host) y se avisa una vez. Una versión nueva de la vacuna es otra regla."""
    key = f"{vid}:{rule.get('id')}:{_rule_key(rule.get('regex') or '')}"
    with config.locked("vaccine-rules"):
        st = config.read_json(_bench_path(), {}) or {}
        q = st.setdefault("quarantine", {})
        if key in q:
            return
        q[key] = {"vaccine": vid, "rule": str(rule.get("id")), "why": why, "at": int(time.time())}
        # revisión L4 (A3): escritura blanda. Con el disco lleno la cuarentena vale igual en este proceso (read_json
        # devuelve lo que quedó en memoria) y se guarda en cuanto quepa: nunca una excepción que deje el fichero «limpio»
        config.write_json(_bench_path(), st, soft=True)
    _reset_index()
    try:
        response.record({"kind": "vaccine_rule_quarantined", "sev": "med", "vaccine": vid, "rule": str(rule.get("id")),
                         "detail": tr("rule {id} of vaccine {vid} is also slow on this server's ordinary files: it "
                                      "stopped applying here ({why})", id=printable(str(rule.get("id"))), vid=vid,
                                      why=why)})
    except Exception:  # noqa: BLE001 - avisar nunca rompe el análisis
        pass


_samples_cache: dict[str, tuple] = {}


def _host_samples() -> list[tuple[str, bytes, str]]:
    """Binarios reales del host: (ruta, inicio del fichero, sha256), con presupuesto de tiempo. Lo que no cambió (firma
    de statsig: con ctime y sin fiarse de lo recién escrito) no se vuelve a leer ni a resumir: el canal de los señuelos
    trae un paquete cada pocos minutos y releer 200 binarios cada vez costaba ~0,3 s (0,03 % de CPU en reposo)."""
    out, seen = [], set()
    deadline = time.monotonic() + HOST_SWEEP_BUDGET_S
    for d in HOST_BIN_DIRS:
        try:
            names = sorted(os.listdir(d))
        except OSError:
            continue
        for name in names[:HOST_SWEEP_FILES // len(HOST_BIN_DIRS)]:
            if time.monotonic() > deadline:
                return out
            path = os.path.join(d, name)
            try:
                st = os.stat(path)
            except OSError:
                continue
            if not os.path.isfile(path) or st.st_size > 16 * 1024 * 1024:
                continue
            sig = statsig.sig(st)
            seen.add(path)
            hit = _samples_cache.get(path)
            if hit is not None and hit[0] == sig:
                out.append((path, hit[1], hit[2]))
                continue
            try:
                with open(path, "rb") as f:
                    data = f.read()
            except OSError:
                continue
            sample = (path, data[:HOST_SWEEP_READ], hashlib.sha256(data).hexdigest())
            _samples_cache[path] = (sig, sample[1], sample[2])
            out.append(sample)
    for gone in set(_samples_cache) - seen:
        _samples_cache.pop(gone, None)
    return out


def _already_detected(sample: str) -> bool:
    data = sample.encode("latin-1", "replace")
    return bool(sandbox._rule_hits(data, sample, sandbox.file_type(data), 0.0))


# Los prefijos IPv6 que llevan una dirección IPv4 dentro (NAT64 64:ff9b::/96 y su uso local 64:ff9b:1::/48, IPv4
# mapeada ::ffff:0:0/96): una /96 de ellos es TODO IPv4 en un host solo-IPv6 (revisor de seguridad). Ahí el límite es el
# de IPv4: /24 de la dirección de dentro, es decir /120.
_EMBEDS_V4 = tuple(ipaddress.ip_network(n) for n in ("64:ff9b::/96", "64:ff9b:1::/48", "::ffff:0:0/96"))


def _too_broad(net) -> bool:
    if net.version == 4:
        return net.prefixlen < MAX_PREFIX_V4
    if any(net.overlaps(e) for e in _EMBEDS_V4):
        return net.prefixlen < 96 + MAX_PREFIX_V4
    return net.prefixlen < MAX_PREFIX_V6


def validate(v: dict, samples: list | None = None) -> tuple[str, str]:
    """(válida|insuficiente|hostil, razón). Nada de lo que dice la vacuna se ejecuta ni se obedece."""
    if not isinstance(v, dict) or not _ID_RE.fullmatch(str(v.get("id", ""))):
        return "hostile", tr("no valid identifier")
    if type(v.get("version")) is not int or v["version"] < 1:
        return "hostile", tr("no valid version")
    if not isinstance(v.get("description"), str) or len(v["description"]) > 2000:
        return "hostile", tr("description missing or oversized")
    iocs = v.get("iocs") or {}
    rules = v.get("rules") or []
    if not isinstance(iocs, dict) or not isinstance(rules, list):
        return "hostile", tr("unexpected structure")
    ips, hashes = iocs.get("ips") or [], iocs.get("sha256") or []
    if not isinstance(ips, list) or not isinstance(hashes, list):
        return "hostile", tr("unexpected structure")
    if len(ips) > MAX_IPS or len(hashes) > MAX_HASHES or len(rules) > MAX_RULES:
        return "hostile", tr("more indicators than a vaccine allows")
    if not (ips or hashes or rules):
        return "insufficient", tr("provides no indicator or rule")
    for ip in ips:
        try:
            net = ipaddress.ip_network(str(ip), strict=False)
        except ValueError:
            return "hostile", tr("invalid IP: {ip}", ip=printable(ip))
        if not net.is_global:
            return "hostile", tr("points to a non-public network: {net}", net=net)
        if _too_broad(net):
            return "hostile", tr("network too broad: {net}", net=net)
    if not all(isinstance(h, str) and _SHA_RE.fullmatch(h) for h in hashes):
        return "hostile", tr("invalid sha256")
    if v.get("expires") is not None and (not isinstance(v["expires"], str) or _parse(v["expires"]) is None):
        return "hostile", tr("invalid expiry date")   # 07-#10: nunca una fecha que no se pueda comparar
    seen_new = False
    for rule in rules:
        if not (isinstance(rule, dict) and _ID_RE.fullmatch(str(rule.get("id", "")))
                and rule.get("verdict") in ("suspicious", "malicious") and isinstance(rule.get("regex"), str)):
            return "hostile", tr("malformed rule")
        problem = _unsafe_regex(rule["regex"])
        if problem:
            return "hostile", tr("rule {id}: {problem}", id=rule['id'], problem=problem)
        good, bad = rule.get("must_match"), rule.get("must_not_match")
        if not (isinstance(good, list) and good and isinstance(bad, list) and bad
                and all(isinstance(s, str) and len(s) <= MAX_SAMPLE for s in good + bad)):
            return "insufficient", tr("rule {id}: no proof (samples and negatives are missing)",
                                      id=rule['id'])
    if samples is None and (rules or hashes):
        samples = _host_samples()
    known = {sha for _, _, sha in samples or []}
    if rules:
        # 02-H10: las reglas se prueban contra sus muestras, sus negativos y los binarios del host en un subproceso
        # con límites: aquí no hay `_time_budget` (hilo de las vacunas) y el host tiene 25 MB de binarios
        texts = [x.encode("latin-1", "replace") for r in rules for x in r["must_match"] + r["must_not_match"]]
        texts += [data for _p, data, _s in samples or []]
        run = match_rules([r["regex"] for r in rules], texts, re_s=RULE_RE_S)
        if run is None:
            return "insufficient", tr("its rules could not be checked on this host")
        if run.budget_hit or not all(run.done) or any(run.unresolved) or any(run.slow) or any(run.timeout):
            return "insufficient", tr("its rules ran out of their time budget on this host")
        hits = run.hits
        # L4-3: lo que tardó cada regla sobre un corpus que no escribe el atacante, para juzgar después si un fichero
        # que la hace trabajar de más la está evadiendo
        if samples:
            nbytes = sum(len(t) for t in texts)
            for rule, cpu in zip(rules, run.cpu):
                _note_bench(rule["regex"], nbytes, cpu, False)
        off = 0
        for rule, got in zip(rules, hits):
            got = set(got)
            ng, nb = len(rule["must_match"]), len(rule["must_not_match"])
            if not all(off + k in got for k in range(ng)):
                return "insufficient", tr("rule {id}: does not detect its own samples", id=rule['id'])
            if any(off + ng + k in got for k in range(nb)):
                return "insufficient", tr("rule {id}: fires on its negatives", id=rule['id'])
            off += ng + nb
            seen_new = seen_new or not all(_already_detected(s) for s in rule["must_match"])
        if not seen_new and not (ips or hashes):
            return "insufficient", tr("adds nothing: what it proves was already detected without it")
    if known.intersection(hashes):
        return "hostile", tr("flags a binary on this host as malicious")
    if rules:
        base = sum(len(r["must_match"]) + len(r["must_not_match"]) for r in rules)
        for rule, got in zip(rules, hits):
            host = sorted(i - base for i in got if i >= base)
            if host:
                return "insufficient", tr("rule {id}: matches {path} on this host",
                                          id=rule['id'], path=printable(samples[host[0]][0]))
    return "valid", tr("passed local validation")


def _host_bucket(vid: str) -> int:
    try:
        with open("/etc/machine-id", encoding="ascii", newline="\n") as f:
            host = f.read().strip()
    except OSError:
        host = socket.gethostname()
    return int(hashlib.sha256(f"{host}|{vid}".encode()).hexdigest(), 16) % 100


# ── actualizar ───────────────────────────────────────────────────────────────
def _fetch(url: str, timeout: int = 15) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": f"arx/{__version__}"})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (la firma es lo que manda)
        data = r.read(MAX_FEED_BYTES + 1)
    if len(data) > MAX_FEED_BYTES:
        raise ValueError(tr("vaccine package too large"))
    return data


def update(fetch=None, pubkey: str | None = None, cfg: dict | None = None, now: datetime | None = None) -> dict:
    """Descarga, verifica y aplica lo que valide este host. Nunca lanza."""
    fetch = fetch or _fetch   # al llamar, no al definir: se puede sustituir (y probar sin red)
    cfg = cfg if cfg is not None else config.load_config()
    now = now or _now()
    key = ASL_PUBKEY if pubkey is None else pubkey
    if cfg.get("vaccines_enabled") is False:
        return {"ok": False, "reason": tr("disabled in the configuration (vaccines_enabled)")}
    if not key:
        return {"ok": False, "unavailable": True,
                "reason": tr("the channel is not open yet: the ASL key is missing")}
    with config.locked("vaccines"):
        st = _load()
        st["last_check"] = _iso(now)
        _save(st)
    try:
        raw = fetch(cfg.get("vaccine_feed_url") or FEED_URL)
    except (urllib.error.URLError, OSError, ValueError, TimeoutError) as e:
        return {"ok": False, "unavailable": True, "reason": tr("no channel right now ({name}); defense carries on the "
                                          "same", name=type(e).__name__)}
    feed = open_feed(raw, key)
    if feed is not None and feed.get("kind") != "feed":
        # rc11: la maestra firma también delegaciones; una servida aquí no es un paquete (subiría el serial y dejaría
        # fuera los paquetes buenos)
        response.record({"kind": "vaccine_rejected", "sev": "high",
                         "detail": tr("signed object that is not a vaccine package: discarded")})
        return {"ok": False, "reason": tr("not a vaccine package")}
    if feed is None:
        response.record({"kind": "vaccine_rejected", "sev": "high",
                         "detail": tr("vaccine package with an invalid signature: discarded "
                                      "unopened")})
        return {"ok": False, "reason": tr("invalid signature: discarded unopened")}
    with config.locked("vaccines"):
        st = _load()
        serial = feed.get("serial")
        if type(serial) is not int:
            return {"ok": False, "reason": tr("package without a valid serial")}
        if serial < st.get("serial", 0):
            response.record({"kind": "vaccine_rejected", "sev": "high",
                             "detail": tr("old package (serial {serial} < {serial2}): possible "
                                          "replay", serial=serial, serial2=st.get('serial'))})
            return {"ok": False, "reason": tr("package older than the one applied: possible replay "
                                              "attack")}
        applied, disabled = st.setdefault("applied", {}), st.setdefault("disabled", {})
        rejected = st.setdefault("rejected", {})
        out = {"ok": True, "serial": serial, "applied": [], "rejected": [], "revoked": [], "waiting": []}
        out["revoked"] += apply_revocations(feed.get("revocations"), key, st, now)   # 02-H6: la misma lista firmada
        listed = [v for v in feed.get("revoked") or [] if isinstance(v, str) and _ID_RE.fullmatch(v)]
        st["revoked_ids"] = sorted(set(st.get("revoked_ids") or []) | set(listed))   # también para los delegados
        for vid in feed.get("revoked") or []:
            if isinstance(vid, str) and applied.pop(vid, None) is not None:
                out["revoked"].append(vid)
                response.record({"kind": "vaccine_revoked", "detail": tr("vaccine {vid} withdrawn by ASL",
                                                                         vid=printable(vid))})
        decoy_revoked = [k for k in feed.get("decoy_revoked") or [] if isinstance(k, str)]
        if decoy_revoked:   # una llave del NAS en malas manos: la maestra la retira, y con ella lo que trajo
            st["decoy_revoked"] = sorted(set(st.get("decoy_revoked") or []) | set(decoy_revoked))
            for vid in [vid for vid, a in applied.items() if a.get("channel") == "decoy" and a.get("key") in decoy_revoked]:
                del applied[vid]
                out["revoked"].append(vid)
        revoked_keys = [k for k in feed.get("network_revoked") or [] if isinstance(k, str)]
        if revoked_keys:   # la llave de la autoridad de la red en malas manos: fuera ella y lo que trajo
            st["network_revoked"] = sorted(set(st.get("network_revoked") or []) | set(revoked_keys))
            for vid in [vid for vid, a in applied.items() if a.get("key") in revoked_keys]:
                del applied[vid]
                out["revoked"].append(vid)
                response.record({"kind": "vaccine_revoked", "detail": tr("vaccine {vid} withdrawn by ASL",
                                                                         vid=printable(vid))})
        samples = None
        vaccines = feed.get("vaccines") if isinstance(feed.get("vaccines"), list) else []
        for v in vaccines:
            vid = str(v.get("id", "")) if isinstance(v, dict) else ""
            known = applied.get(vid) or {}
            version = v.get("version") if isinstance(v, dict) and type(v.get("version")) is int else 0
            if vid in disabled or vid in (st.get("revoked_ids") or []) or (known and known.get("version", 0) >= version):
                continue
            if isinstance(v, dict) and type(v.get("rollout", 100)) is int and _host_bucket(vid) >= v.get("rollout", 100):
                out["waiting"].append(vid)
                continue
            if len(out["applied"]) >= MAX_NEW_PER_UPDATE:
                out["waiting"].append(vid)
                continue
            if samples is None:
                samples = _host_samples()
            status, why = validate(v, samples)
            if status != "valid":
                rejected[printable(vid) or "?"] = {"status": status, "reason": why, "at": _iso(now)}
                out["rejected"].append({"id": printable(vid), "status": status, "reason": why})
                response.record({"kind": "vaccine_rejected", "sev": "high" if status == "hostile" else "low",
                                 "detail": tr("vaccine {vid} {status} on this host",
                                              vid=printable(vid), status=status), "result": why})
                continue
            applied[vid] = {"version": v["version"], "description": v["description"], "attack": v.get("attack") or [],
                            "iocs": v.get("iocs") or {}, "rules": v.get("rules") or [], "expires": v.get("expires"),
                            "applied_at": _iso(now)}
            rejected.pop(vid, None)
            out["applied"].append(vid)
            response.record({"kind": "vaccine_applied", "detail": tr("vaccine {vid} v{version} validated "
                                                                     "and applied",
                                                                     vid=vid, version=v['version'])})
        st["serial"], st["issued"] = serial, feed.get("issued")
        _save(st)
    _reset_index()
    return out


def revocations_stale(st: dict, now: datetime) -> str | None:
    """L3-3: por qué la última lista de revocaciones de la maestra ya no vale (vencida), o None. Solo desde que este host
    vio una lista con `expires`."""
    exp = consensus._parse(st.get("revocations_expires"))
    try:   # L3-4: con la hora de confianza (un reloj atrasado a propósito no alarga una lista vencida)
        from arx.modules import trusttime
        now = max(now, datetime.fromtimestamp(trusttime.mark(), timezone.utc))
    except Exception:  # noqa: BLE001
        pass
    if exp is not None and now > exp + timedelta(seconds=REVOCATIONS_GRACE_S):
        return tr("the master's revocation list expired on {date}: delegated channels wait for a fresh one",
                  date=exp.strftime("%Y-%m-%d %H:%M UTC"))
    return None


def _stale_noted(st: dict, why: str) -> bool:
    """Una lista vencida se dice una vez por vencimiento (no en cada pasada de cada canal)."""
    if st.get("revocations_stale_noted") == st.get("revocations_expires"):
        return True
    st["revocations_stale_noted"] = st.get("revocations_expires")
    _save(st)
    response.record({"kind": "vaccine_rejected", "sev": "high", "detail": why,
                     "fp_key": f"vaccine_revocations_stale|{st.get('revocations_expires')}"})
    return False


def update_revocations(fetch=None, pubkey: str | None = None, cfg: dict | None = None,
                       now: datetime | None = None) -> dict:
    """L3-3: la lista de la maestra por la segunda vía (el relevo), sin pasar por el NAS. Nunca lanza."""
    fetch = fetch or _fetch
    cfg = cfg if cfg is not None else config.load_config()
    now = now or _now()
    master = (network_settings(cfg)["lab_master"] or ASL_PUBKEY) if pubkey is None else pubkey
    if cfg.get("vaccines_enabled") is False or not master:
        return {"ok": False}
    try:
        sealed = json.loads(fetch(cfg.get("vaccine_revocations_url") or REVOCATIONS_URL))
    except (urllib.error.URLError, OSError, ValueError, TimeoutError) as e:
        return {"ok": False, "unavailable": True, "reason": type(e).__name__}
    with config.locked("vaccines"):
        st = _load()
        before = st.get("revocations_serial")
        gone = apply_revocations(sealed, master, st, now)
        st["revocations_checked"] = _iso(now)
        _save(st)
        if st.get("revocations_serial") != before:
            _reset_index()
    return {"ok": True, "serial": st.get("revocations_serial"), "revoked": gone}


def _delegated(outer: dict, master: str, st: dict, now: datetime, kind: str, key_field: str, revoked: str,
               serial_key: str, max_days: int, revoked_msg: str) -> tuple[dict | None, str]:
    """La llave delegada vigente de un canal (señuelos, red), si la maestra la firmó para ESO (kind propio), por poco
    tiempo, sin retirar y no más vieja que la que ya estaba en vigor. L3-3: y solo con la palabra de la maestra vigente
    (una lista de revocaciones sin vencer, desde que se vio la primera con fecha de caducidad)."""
    stale = revocations_stale(st, now)
    if stale:
        return None, stale
    d = consensus.unseal(outer.get("delegation") or {}, master)
    if d is None or d.get("kind") != kind:   # nunca otro paquete leído como este
        return None, tr("invalid delegation signature")
    key, serial = d.get(key_field), d.get("serial")
    start, end = consensus._parse(d.get("not_before")), consensus._parse(d.get("not_after"))
    if not (isinstance(key, str) and _SHA_RE.fullmatch(key) and type(serial) is int and start and end):
        return None, tr("malformed delegation")
    if end - start > timedelta(days=max_days):
        return None, tr("delegation longer than {days} days", days=max_days)
    if not start <= now <= end:
        return None, tr("delegation not in force")
    if key in (st.get(revoked) or []):
        return None, revoked_msg
    if serial < st.get(serial_key, 0):
        return None, tr("delegation older than the one in force: possible replay")
    return d, ""


# 0.1.2, tercera ronda (02-H6): estos topes solo acotan la memoria. El productor compacta la lista (lo que ya no puede
# volver a valer sale de ella, tools/vaccines/feed.py) y nunca firma más de 64 llaves o 2000 ids; aquí se admite mucho
# más, para que una lista algo más larga nunca deje sin aplicar una revocación nueva (rechazarla entera las dejaría todas)
REVOCATIONS_MAX_KEYS = 1024
REVOCATIONS_MAX_IDS = 20000


def apply_revocations(sealed, master: str, st: dict, now: datetime) -> list[str]:
    """02-H6: las revocaciones vigentes que firmó la MAESTRA, vengan en el paquete que vengan (señuelos, red o el
    revisado). {kind: "revocations", serial, issued, decoy_revoked: [llaves], network_revoked: [llaves], revoked:
    [ids de vacuna]}: la lista entera de lo retirado (es acumulativa: una llave retirada no vuelve). Serial creciente
    (repetir una vieja no hace nada) y nunca del futuro. Quita lo aplicado con esas llaves o ids y devuelve sus ids.
    Sin cambios en el estado si no hay nada nuevo. La firma de la maestra es la única que vale aquí: una llave
    delegada no puede retirar ni des-retirar nada."""
    if not sealed or not master:
        return []
    r = consensus.unseal(sealed, master)
    if r is None or r.get("kind") != "revocations" or type(r.get("serial")) is not int:
        return []
    issued = consensus._parse(r.get("issued"))
    if issued is None or issued > now + timedelta(seconds=consensus.CLOCK_SKEW_S) \
            or r["serial"] <= st.get("revocations_serial", 0):
        return []
    try:   # L3-4: la emisión firmada por la maestra sube la hora de confianza
        from arx.modules import trusttime
        trusttime.observe(issued.timestamp(), "master revocations")
    except Exception:  # noqa: BLE001
        pass

    def items(field, rx, cap):
        """La lista entera, o None si no tiene forma o pasa del tope: nunca se corta (revisor de seguridad: cortar
        por orden alfabético dejaba fuera justo lo que el atacante ordenara al final)."""
        v = r.get(field, [])
        if not isinstance(v, list) or len(v) > cap or not all(isinstance(x, str) and rx.fullmatch(x) for x in v):
            return None
        return v
    decoy, network = items("decoy_revoked", _SHA_RE, REVOCATIONS_MAX_KEYS), items("network_revoked", _SHA_RE,
                                                                                  REVOCATIONS_MAX_KEYS)
    ids = items("revoked", _ID_RE, REVOCATIONS_MAX_IDS)
    relay = items("relay_revoked", _SHA_RE, REVOCATIONS_MAX_KEYS)   # 0.1.3: las del relevo, que cofirma la red
    if decoy is None or network is None or ids is None or relay is None:
        response.record({"kind": "vaccine_rejected", "sev": "high",
                         "detail": tr("revocation list rejected: malformed or larger than allowed")})
        return []
    # lo retirado se guarda (llaves e ids): quien llama guarda el estado ANTES de cualquier otra comprobación, para que
    # un paquete rechazado después no la deje sin efecto (revisor de corrección)
    st["revocations_serial"] = r["serial"]
    expires = consensus._parse(r.get("expires"))   # L3-3: la frescura de la palabra de la maestra
    if expires is not None:   # una lista sin `expires` después de haber visto una con él no alarga nada (trinquete)
        st["revocations_expires"] = _iso(expires)
    st["decoy_revoked"] = sorted(set(st.get("decoy_revoked") or []) | set(decoy))
    st["network_revoked"] = sorted(set(st.get("network_revoked") or []) | set(network))
    st["revoked_ids"] = sorted(set(st.get("revoked_ids") or []) | set(ids))
    if relay:
        st["relay_revoked"] = sorted(set(st.get("relay_revoked") or []) | set(relay))
    since = [d for d in (consensus._parse(v) for v in (r.get("relay_from"), st.get("relay_from")) if v) if d]
    if since:   # desde cuándo hace falta la segunda firma de la red (relaylog): solo se adelanta
        st["relay_from"] = _iso(min(since))
    applied = st.setdefault("applied", {})
    gone = [vid for vid, a in applied.items()
            if vid in ids or (a.get("channel") == "decoy" and a.get("key") in decoy)
            or (a.get("channel") == "network" and a.get("key") in network)]
    for vid in gone:
        del applied[vid]
        response.record({"kind": "vaccine_revoked", "detail": tr("vaccine {vid} withdrawn by ASL", vid=printable(vid))})
    return gone


def network_settings(cfg: dict | None) -> dict:
    n = (cfg or {}).get("network") if isinstance((cfg or {}).get("network"), dict) else {}
    net = n.get("net") if n.get("net") in ("prod", "lab") else "prod"
    lab_master = n.get("lab_master") if net == "lab" and isinstance(n.get("lab_master"), str) \
        and _SHA_RE.fullmatch(n.get("lab_master")) else None   # una maestra de laboratorio, nunca en prod
    return {"enabled": n.get("feed", True) is not False and (cfg or {}).get("vaccines_enabled") is not False,
            "url": str(n.get("feed_url") or NETWORK_FEED_URL), "net": net, "lab_master": lab_master}


def _network_vaccine(item: dict, ip: str, issued: datetime, key: str, now: datetime,
                     vconf: int = 0) -> tuple[str, dict]:
    kind = item["kind"]
    exp = min(datetime.fromtimestamp(item["expires"], timezone.utc), issued + timedelta(seconds=NETWORK_MAX_TTL_S))
    confirms = sum(1 for v in item["votes"] if isinstance(v, dict))
    vid = f"net.{item['case_id'][:16]}"
    text = tr("Arx network: {kind} confirmed by a jury of {n} peers ({k} signed votes)", kind=kind,
              n=len(item["panel"]), k=confirms)
    if vconf:   # rc12: de ellas, cuántas de nodos verificados (solo se muestra; no cuenta más)
        text += tr(" · {v} from verified nodes", v=vconf)
    return vid, {"version": 1, "description": text,
                 "attack": _NETWORK_ATTACK.get(kind, []), "iocs": {"ips": [ip]}, "rules": [], "expires": _iso(exp),
                 "applied_at": _iso(now), "channel": "network", "key": key, "case": item["case_id"]}


def update_network(fetch=None, pubkey: str | None = None, cfg: dict | None = None,
                   now: datetime | None = None) -> dict:
    """El canal «red»: lo que aprobó un jurado de pares, vuelto a contar aquí y con los límites de este host. Lo que
    deja de venir en el paquete deja de aplicarse (la autoridad retiró el caso). 0.1.3: si no cabe en un paquete, el
    primero anuncia los demás (`pages`, el serial de cada uno) y solo se bajan los que cambiaron; lo aplicado de uno que
    no llegó se conserva hasta que caduca. Nunca lanza."""
    from arx import jury, relaylog
    fetch = fetch or _fetch
    cfg = cfg if cfg is not None else config.load_config()
    now = now or _now()
    s = network_settings(cfg)
    master = (s["lab_master"] or ASL_PUBKEY) if pubkey is None else pubkey
    if not s["enabled"]:
        return {"ok": False, "reason": tr("disabled in the configuration (network.feed)")}
    if not master:
        return {"ok": False, "unavailable": True, "reason": tr("the network channel is not open yet")}
    with config.locked("vaccines"):
        st = _load()
        st["network_last_check"] = _iso(now)
        _save(st)
    try:
        outer = json.loads(fetch(s["url"]))
    except (urllib.error.URLError, OSError, ValueError, TimeoutError) as e:
        return {"ok": False, "unavailable": True, "reason": tr("no channel right now ({name}); defense carries on the "
                                                               "same", name=type(e).__name__)}
    with config.locked("vaccines"):
        st = _load()
        outer = outer if isinstance(outer, dict) else {}
        before = st.get("revocations_serial")
        apply_revocations(outer.get("revocations"), master, st, now)   # 02-H6: antes que nada
        if st.get("revocations_serial") != before:
            _save(st)
            _reset_index()
        stale = revocations_stale(st, now)   # L3-3: sin la palabra vigente de la maestra, el canal delegado espera
        if stale:
            _stale_noted(st, stale)
            return {"ok": False, "reason": stale}
        d, why = _delegated(outer, master, st, now, "network-delegation",
                            "network_key", "network_revoked", "network_delegation_serial",
                            NETWORK_MAX_DELEGATION_DAYS, tr("network key revoked by ASL"))
        if d and d.get("net") != s["net"]:   # una delegación de laboratorio nunca vale en prod (ni al revés)
            d, why = None, tr("invalid delegation signature")
        feed = consensus.unseal(outer.get("feed") or {}, d["network_key"]) if d else None
        if d and (feed is None or feed.get("kind") != "network-feed" or feed.get("net") != s["net"]):
            why = tr("invalid signature: discarded unopened")
        if not d or feed is None or feed.get("kind") != "network-feed" or feed.get("net") != s["net"]:
            response.record({"kind": "vaccine_rejected", "sev": "high",
                             "detail": tr("network channel package rejected: {why}", why=why)})
            return {"ok": False, "reason": why}
        serial, issued = feed.get("serial"), consensus._parse(feed.get("issued"))
        if type(serial) is not int or serial < st.get("network_serial", 0) or issued is None \
                or issued > now + timedelta(seconds=jury.CLOCK_SKEW_S):
            response.record({"kind": "vaccine_rejected", "sev": "high",
                             "detail": tr("old package (serial {serial} < {serial2}): possible "
                                          "replay", serial=serial, serial2=st.get("network_serial"))})
            return {"ok": False, "reason": tr("package older than the one applied: possible replay attack")}
        # 0.1.3: la segunda firma (el relevo) y el registro público, desde la fecha que diga la maestra
        second = relaylog.check(outer, "network.json", "feed", d, master, s["net"], st, now)
        if not second.ok:
            if st.get("network_second_noted") != second.why:   # mientras siga por lo mismo, se dice una vez
                st["network_second_noted"] = second.why
                _save(st)
                response.record({"kind": "vaccine_rejected", "sev": "high",
                                 "fp_key": f"network_second_signature|{second.why}",
                                 "detail": tr("network channel package rejected: {why}", why=second.why)})
            return {"ok": False, "reason": second.why}
        if st.pop("network_second_noted", None):
            _save(st)
    out = {"ok": True, "serial": serial, "applied": [], "rejected": [], "skipped_ips": [], "withdrawn": []}
    unbacked, known = _unbacked(second), _network_pages(st)
    same = serial == st.get("network_serial") and st.get("network_delegation_serial") == d["serial"]
    read: dict[int, dict] = {}   # página → lo leído de ella en esta vuelta
    if not same or unbacked != (st.get("network_unbacked") or []):
        cache = st.get("network_verified") if isinstance(st.get("network_verified"), dict) else {}
        read[1] = {"serial": serial, "unbacked": unbacked,
                   **_network_read(feed, issued, second, s["net"], d["network_key"], now, cache, out)}
    wanted = _announced(feed.get("pages"))
    noted, failed = {}, 0
    for k, at in enumerate(wanted, 2):
        had = known.get(k) or {}
        if had.get("serial", 0) >= at and had.get("delegation") == d["serial"] and not had.get("unbacked"):
            continue
        if failed >= NETWORK_PAGE_FAILS:   # el relevo no contesta: el resto, a la próxima
            out.setdefault("pending", []).append(k)
            continue
        got, why = _network_page(fetch, s, k, max(at, had.get("serial", 0)), d, master, st, now, had, out)
        if got:
            read[k], failed = got, 0
            continue
        out.setdefault("pending", []).append(k)
        failed += why is None
        if why and had.get("noted") != why:
            response.record({"kind": "vaccine_rejected", "sev": "high", "fp_key": f"network_page|{k}|{why}",
                             "detail": tr("network channel package rejected: {why}", why=why)})
        noted[k] = why or had.get("noted")
    gone = [k for k in known if k > len(wanted) + 1]
    pending = out.get("pending") or []
    if not read and not gone and pending == (st.get("network_pending") or []) \
            and all(n == (known.get(k) or {}).get("noted") for k, n in noted.items()):
        return out
    with config.locked("vaccines"):
        st = _load()   # leer y comprobar las páginas fue sin el cerrojo: lo que otro proceso retiró entretanto manda
        if d["network_key"] in (st.get("network_revoked") or []):
            return {"ok": False, "reason": tr("network key revoked by ASL")}
        if serial < st.get("network_serial", 0) or d["serial"] < st.get("network_delegation_serial", 0):
            return {"ok": False, "reason": tr("package older than the one applied: possible replay attack")}
        applied = _network_apply(st, read, len(wanted) + 1, now, out)
        fresh = _tell_applied(st, out, now, applied, tr("network channel"))
        if fresh or out["withdrawn"]:
            response.record({"kind": "vaccine_applied", "detail": tr("network channel: {n} applied, {w} withdrawn",
                                                                     n=len(fresh), w=len(out["withdrawn"]))})
        if 1 in read:
            st["network_verified"] = read[1]["verified"]
            st["network_serial"], st["network_delegation_serial"] = serial, d["serial"]
            st["network_issued"] = _iso(issued)
            if unbacked or st.get("network_unbacked"):
                st["network_unbacked"] = unbacked
        pages = {k: p for k, p in _network_pages(st).items() if k <= len(wanted) + 1}
        for k, why in noted.items():
            pages[k] = {**pages.get(k, {}), "noted": why}
        for k, p in read.items():
            if k > 1:
                pages[k] = {"serial": p["serial"], "delegation": d["serial"], "unbacked": p["unbacked"],
                            "verified": p["verified"]}
        if pages or st.get("network_pages"):
            st["network_pages"] = {str(k): p for k, p in sorted(pages.items())}
        if pending or st.get("network_pending"):
            st["network_pending"] = pending
        _save(st)
    _reset_index()
    return out


def _unbacked(second) -> list:
    """Lo que la firma del relevo deja fuera, para saber si cambió."""
    return sorted(second.out) + ([] if second.only is None else ["only", *sorted(second.only)])


def _announced(pages) -> list[int]:
    """El serial de cada página siguiente del canal «red» (la 2, la 3…), tal como lo anuncia la primera."""
    if not isinstance(pages, list) or not all(type(n) is int and n > 0 for n in pages):
        return []
    return pages[:NETWORK_MAX_PAGES - 1]


def _network_pages(st: dict) -> dict[int, dict]:
    """Lo que se sabe de cada página del canal «red» a partir de la segunda."""
    pages = st.get("network_pages") if isinstance(st.get("network_pages"), dict) else {}
    return {int(k): p for k, p in pages.items() if str(k).isdecimal() and isinstance(p, dict)}


def _network_page(fetch, s: dict, k: int, at: int, d: dict, master: str, st: dict, now: datetime, had: dict,
                  out: dict) -> tuple[dict | None, str | None]:
    """La página `k` del canal «red», con las mismas comprobaciones que la primera: (lo leído, "") o (None, por qué).
    Sin por qué: no llegó, o es anterior a la anunciada, y se vuelve a pedir en la próxima vuelta."""
    from arx import jury, relaylog
    name = relaylog.feed_name(k)
    try:
        outer = json.loads(fetch(relaylog.feed_url(s["url"], k)))
    except (urllib.error.URLError, OSError, ValueError, TimeoutError):
        return None, None
    outer = outer if isinstance(outer, dict) else {}
    theirs = consensus.unseal(outer.get("delegation") or {}, master)
    if theirs is not None and theirs.get("serial") != d["serial"]:   # de antes o de después de un cambio de delegación
        return None, None
    feed = consensus.unseal(outer.get("feed") or {}, d["network_key"])
    if feed is None or feed.get("kind") != "network-feed-page" or feed.get("net") != s["net"] or feed.get("page") != k:
        return None, tr("invalid signature: discarded unopened")
    serial, issued = feed.get("serial"), consensus._parse(feed.get("issued"))
    if type(serial) is not int or issued is None or issued > now + timedelta(seconds=jury.CLOCK_SKEW_S):
        return None, tr("invalid signature: discarded unopened")
    if serial < at:
        return None, None
    second = relaylog.check(outer, name, "feed", d, master, s["net"], st, now)
    if not second.ok:
        return None, second.why
    cache = had.get("verified") if isinstance(had.get("verified"), dict) else {}
    return {"serial": serial, "unbacked": _unbacked(second),
            **_network_read(feed, issued, second, s["net"], d["network_key"], now, cache, out)}, ""


def _network_read(feed: dict, issued: datetime, second, net: str, key: str, now: datetime, cache: dict,
                  out: dict) -> dict:
    """Los resultados de una página que pasan el recuento de este host: `vaccines`, [(id, ip, vacuna)], y `verified`,
    lo ya comprobado, para no repetirlo mientras el resultado no cambie."""
    from arx import jury
    verified, found = {}, []
    items = feed.get("items") if isinstance(feed.get("items"), list) else []
    for item in items[:NETWORK_MAX_ITEMS]:
        if isinstance(item, dict) and second.leaves_out(item.get("case_id")):   # sus datos no están en el relevo
            out["rejected"].append({"id": printable(str(item["case_id"]))[:16], "status": "unbacked",
                                    "reason": tr("the relay's own data does not back it")})
            continue
        ih = hashlib.sha256(jury.canonical(item)).hexdigest() if isinstance(item, dict) else ""
        vconf = 0
        if ih and ih in cache:
            hit = cache[ih]   # rc12: [ip, confirmaciones de verificados]; antes, solo la ip
            ip, why = (hit[0], "") if isinstance(hit, list) and hit else (hit, "")
            vconf = int(hit[1]) if isinstance(hit, list) and len(hit) > 1 and type(hit[1]) is int else 0
        else:
            bodies: dict = {}
            ip, why = jury.verify_item(item, net, int(issued.timestamp()), consensus.unseal, bodies=bodies)
            vconf = jury.verified_confirms(item, bodies) if ip else 0
        if not ip:
            out["rejected"].append({"id": printable(str((item or {}).get("case_id", "?")))[:16] if
                                    isinstance(item, dict) else "?", "status": "hostile", "reason": why})
            response.record({"kind": "vaccine_rejected", "sev": "high",
                             "detail": tr("network channel item rejected: {why}", why=why)})
            continue
        verified[ih] = [ip, vconf]
        vid, v = _network_vaccine(item, ip, issued, key, now, vconf)
        found.append((vid, ip, v))
    return {"vaccines": found, "verified": verified}


def _network_apply(st: dict, read: dict[int, dict], last: int, now: datetime, out: dict) -> dict:
    """Aplica lo leído y retira lo del canal «red» que ya no viene: lo de una página leída que no está en ninguna de
    las leídas, y lo de las páginas que ya no existen. Cada vacuna sabe su página (sin ella, la primera)."""
    applied, disabled = st.setdefault("applied", {}), st.setdefault("disabled", {})
    legit_ips, legit_nets = _legit_sources()
    keep = set()
    for k, page in read.items():
        for vid, ip, v in page["vaccines"]:
            keep.add(vid)
            addr = ipaddress.ip_address(ip)
            if ip in legit_ips or any(addr.version == n.version and addr in n for n in legit_nets):
                out["skipped_ips"].append(ip)   # legítima AQUÍ: la red no la bloquea en este host
                if applied.pop(vid, None) is not None:   # y si ya estaba (pasó a legítima después), se retira
                    out["withdrawn"].append(vid)
                keep.discard(vid)
                continue
            if vid in applied and applied[vid].get("page", 1) != k:   # el mismo resultado, ahora en otra página
                applied[vid] = {**applied[vid], "page": k}
            if vid in disabled or vid in (st.get("revoked_ids") or []) or \
                    (vid in applied and applied[vid].get("expires") == v["expires"]):
                continue
            if consensus._parse(v["expires"]) <= now:
                continue
            status, reason = validate({**v, "id": vid}, [])
            if status != "valid":
                out["rejected"].append({"id": vid, "status": status, "reason": reason})
                continue
            if vid in applied:
                out.setdefault("renewed", []).append(vid)
            applied[vid] = {**v, "page": k} if k > 1 else v
            out["applied"].append(vid)
    for vid in [i for i, a in applied.items() if a.get("channel") == "network" and i not in keep
                and (a.get("page", 1) in read or a.get("page", 1) > last)]:
        del applied[vid]
        out["withdrawn"].append(vid)
    return applied


def network_due(now: datetime | None = None) -> bool:
    if not ASL_PUBKEY and not network_settings(config.load_config())["lab_master"]:
        return False
    last = _parse(_load().get("network_last_check"))
    return last is None or ((now or _now()) - last).total_seconds() >= NETWORK_EVERY_S


# ── el canal de los señuelos ─────────────────────────────────────────────────
def _decoy_delegation(outer: dict, master: str, st: dict, now: datetime) -> tuple[dict | None, str]:
    """La llave del NAS vigente para el canal de los señuelos."""
    return _delegated(outer, master, st, now, "decoy-delegation", "decoy_key", "decoy_revoked",
                      "decoy_delegation_serial", DECOY_MAX_DELEGATION_DAYS, tr("decoy key revoked by ASL"))


def _legit_sources() -> tuple[set[str], list]:
    """Lo que este host tiene por legítimo: sus IP, las sesiones SSH abiertas, quien inició sesión (lo aprendido)."""
    from arx.modules import baseline, response
    ips: set[str] = set(recon.local_ips())
    try:
        ips |= response.ssh_session_peers()
    except Exception:  # noqa: BLE001
        pass
    ips |= recon.default_gateways()
    nets = []
    sets = (baseline.load() or {}).get("sets") or {}
    for item in sets.get("login_users") or {}:
        ips.add(str(item).rsplit("@", 1)[-1])
    for item in sets.get("service_logins") or {}:
        try:
            nets.append(ipaddress.ip_network(str(item).rsplit("@", 1)[-1], strict=False))
        except ValueError:
            continue
    return ips, nets


def _is_legit(ip: str, legit: tuple[set[str], list]) -> bool:
    try:
        addr = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    ips, nets = legit
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return str(addr) in ips or any(addr.version == n.version and addr in n for n in nets)


def _decoy_problem(v: dict) -> str | None:
    if not isinstance(v, dict) or not str(v.get("id", "")).startswith("decoy."):
        return tr("unexpected structure")
    if v.get("rules"):
        return tr("the decoy channel carries addresses and hashes only")
    iocs = v.get("iocs") if isinstance(v.get("iocs"), dict) else {}
    ips, hashes = iocs.get("ips") or [], iocs.get("sha256") or []
    if not isinstance(ips, list) or not isinstance(hashes, list):
        return tr("unexpected structure")
    if len(ips) > DECOY_MAX_IPS or len(hashes) > DECOY_MAX_HASHES:
        return tr("more indicators than the decoy channel allows")
    for ip in ips:
        try:
            net = ipaddress.ip_network(str(ip), strict=False)
        except ValueError:
            return tr("invalid IP: {ip}", ip=printable(ip))
        if net.num_addresses != 1:
            return tr("the decoy channel carries single addresses, not networks: {net}", net=net)
    return None


def update_decoy(fetch=None, pubkey: str | None = None, cfg: dict | None = None,
                 now: datetime | None = None) -> dict:
    """El canal de los señuelos, con los límites de este host. Nunca lanza."""
    fetch = fetch or _fetch   # al llamar, no al definir: se puede sustituir (y probar sin red)
    cfg = cfg if cfg is not None else config.load_config()
    now = now or _now()
    master = ASL_PUBKEY if pubkey is None else pubkey
    url = cfg.get("vaccine_decoy_url") or DECOY_FEED_URL
    if cfg.get("vaccines_enabled") is False or cfg.get("vaccines_decoy") is False:
        return {"ok": False, "reason": tr("disabled in the configuration (vaccines_enabled)")}
    if not master or not url:
        return {"ok": False, "unavailable": True, "reason": tr("the decoy channel is not open yet")}
    with config.locked("vaccines"):
        st = _load()
        st["decoy_last_check"] = _iso(now)
        _save(st)
    try:
        outer = json.loads(fetch(url))
    except (urllib.error.URLError, OSError, ValueError, TimeoutError) as e:
        return {"ok": False, "unavailable": True, "reason": tr("no channel right now ({name}); defense carries on the "
                                                               "same", name=type(e).__name__)}
    with config.locked("vaccines"):
        st = _load()
        outer = outer if isinstance(outer, dict) else {}
        before = st.get("revocations_serial")
        apply_revocations(outer.get("revocations"), master, st, now)   # 02-H6: antes que nada
        if st.get("revocations_serial") != before:   # se guarda YA: un rechazo después no la deshace
            _save(st)
            _reset_index()
        stale = revocations_stale(st, now)   # L3-3: sin la palabra vigente de la maestra, el canal delegado espera
        if stale:
            _stale_noted(st, stale)
            return {"ok": False, "reason": stale}
        d, why = _decoy_delegation(outer, master, st, now)
        feed = consensus.unseal(outer.get("feed") or {}, d["decoy_key"]) if d else None
        if d and (feed is None or feed.get("kind") != "decoy-feed"):
            why = tr("invalid signature: discarded unopened")
        if not d or feed is None or feed.get("kind") != "decoy-feed":
            response.record({"kind": "vaccine_rejected", "sev": "high",
                             "detail": tr("decoy channel package rejected: {why}", why=why)})
            return {"ok": False, "reason": why}
        serial, issued = feed.get("serial"), consensus._parse(feed.get("issued"))
        if issued is not None and issued > now + timedelta(seconds=consensus.CLOCK_SKEW_S):
            # 02-H6 (revisor de seguridad): un paquete «del futuro» alargaba la cota de 72 h tanto como quisiera la llave
            response.record({"kind": "vaccine_rejected", "sev": "high",
                             "detail": tr("decoy channel package issued in the future: rejected")})
            return {"ok": False, "reason": tr("decoy channel package issued in the future: rejected")}
        if type(serial) is not int or serial < st.get("decoy_serial", 0) or issued is None:
            response.record({"kind": "vaccine_rejected", "sev": "high",
                             "detail": tr("old package (serial {serial} < {serial2}): possible "
                                          "replay", serial=serial, serial2=st.get("decoy_serial"))})
            return {"ok": False, "reason": tr("package older than the one applied: possible replay attack")}
        out = {"ok": True, "serial": serial, "applied": [], "rejected": [], "skipped_ips": []}
        if serial == st.get("decoy_serial") or (now - issued).total_seconds() > DECOY_MAX_TTL_S:
            return out   # el mismo de antes, o uno viejo que nadie renovó: nada nuevo
        applied, disabled = st.setdefault("applied", {}), st.setdefault("disabled", {})
        legit_ips, legit_nets = _legit_sources()
        limit = min(issued, now) + timedelta(seconds=DECOY_MAX_TTL_S)
        samples = None
        offered = feed.get("vaccines") if isinstance(feed.get("vaccines"), list) else []
        if len(offered) > DECOY_MAX_PER_PACKAGE:   # 02-H6: un paquete trae como mucho 5; lo demás, ni se mira
            response.record({"kind": "vaccine_rejected", "sev": "high",
                             "detail": tr("decoy channel package with {n} vaccines: only the first {m} are read",
                                          n=len(offered), m=DECOY_MAX_PER_PACKAGE)})
        for v in offered[:DECOY_MAX_PER_PACKAGE]:
            problem = _decoy_problem(v)
            vid = printable(str((v or {}).get("id", "?")))[:64] if isinstance(v, dict) else "?"
            if not problem and (vid in disabled or vid in (st.get("revoked_ids") or [])):
                continue   # retirada por la maestra: el mismo paquete no la vuelve a aplicar
            if not problem:
                iocs = dict(v.get("iocs") or {})
                keep = []
                room = DECOY_MAX_LIVE_IPS - _live_decoy_ips(applied, now, but=vid)
                for ip in iocs.get("ips") or []:
                    addr = ipaddress.ip_address(str(ipaddress.ip_network(str(ip), strict=False).network_address))
                    if str(addr) in legit_ips or any(addr.version == n.version and addr in n for n in legit_nets):
                        out["skipped_ips"].append(str(addr))   # legítima AQUÍ: un señuelo no la bloquea en este host
                        continue
                    if len(keep) >= room:   # 02-H6: el canal no pasa de DECOY_MAX_LIVE_IPS IP vivas en este host
                        out.setdefault("over_cap", []).append(str(addr))
                        continue
                    keep.append(str(addr))
                v = {**v, "iocs": {**iocs, "ips": keep}}
                if samples is None:
                    samples = _host_samples()
                status, reason = validate(v, samples)
            else:
                status, reason = "hostile", problem
            if status != "valid":
                out["rejected"].append({"id": vid, "status": status, "reason": reason})
                if status == "hostile":
                    response.record({"kind": "vaccine_rejected", "sev": "high",
                                     "detail": tr("vaccine {vid} {status} on this host", vid=vid, status=status),
                                     "result": reason})
                continue
            exp = consensus._parse(v.get("expires"))
            if vid in applied:
                out.setdefault("renewed", []).append(vid)
            applied[vid] = {"version": v.get("version") if type(v.get("version")) is int else 0,
                            "description": str(v.get("description") or "")[:500], "attack": v.get("attack") or [],
                            "iocs": v["iocs"], "rules": [], "expires": _iso(min(exp, limit) if exp else limit),
                            "applied_at": _iso(now), "channel": "decoy", "key": d["decoy_key"]}
            out["applied"].append(vid)
        if out.get("over_cap"):
            response.record({"kind": "vaccine_rejected", "sev": "high",
                             "detail": tr("decoy channel: {n} address(es) left out, the channel already has {m} live "
                                          "on this host", n=len(out["over_cap"]), m=DECOY_MAX_LIVE_IPS)})
        fresh = _tell_applied(st, out, now, applied, tr("decoy channel"))
        if fresh:
            response.record({"kind": "vaccine_applied", "detail": tr("decoy channel: {n} vaccine(s) applied ({ids})",
                                                                     n=len(fresh), ids=", ".join(fresh)[:200])})
        st["decoy_serial"], st["decoy_delegation_serial"] = serial, d["serial"]
        _save(st)
    _reset_index()
    return out


def _tell_applied(st: dict, out: dict, now: datetime, applied: dict, channel: str) -> list[str]:
    """H19 (campo rc3): una línea por vacuna y día. Lo nuevo lo dice quien llama (devuelve sus ids); la misma vacuna
    renovada (el canal de los señuelos se vuelve a firmar cada hora: 28 líneas al día con el mismo id) solo la primera
    vez de cada día, con las renovaciones que lleva desde la línea anterior («actualizada (+N)»)."""
    renewed = set(out.get("renewed") or ())
    fresh = [v for v in out.get("applied") or [] if v not in renewed]
    told = st.setdefault("told", {})
    today = now.astimezone(timezone.utc).date().isoformat()
    say = []
    for vid in sorted(renewed):
        t = told.get(vid) if isinstance(told.get(vid), dict) else {}
        if t.get("day") == today:
            told[vid] = {"day": today, "n": int(t.get("n") or 0) + 1}
        else:
            say.append(tr("{vid} updated (+{n})", vid=vid, n=int(t.get("n") or 0) + 1))
            told[vid] = {"day": today, "n": 0}
    for vid in fresh:
        told[vid] = {"day": today, "n": 0}
    for vid in [k for k in told if k not in applied]:
        del told[vid]
    if say:
        response.record({"kind": "vaccine_applied", "detail": tr("{channel}: {what}", channel=channel,
                                                                 what=", ".join(say)[:300])})
    return fresh


def _live_decoy_ips(applied: dict, now: datetime, but: str | None = None) -> int:
    """IP vivas (sin caducar) del canal de los señuelos en este host, sin contar la vacuna `but` (la que se renueva)."""
    n = 0
    for vid, a in applied.items():
        if vid == but or not isinstance(a, dict) or a.get("channel") != "decoy":
            continue
        exp = _parse(a.get("expires")) if a.get("expires") else None
        if exp is not None and exp <= now:
            continue
        n += len((a.get("iocs") or {}).get("ips") or [])
    return n


def decoy_due(now: datetime | None = None) -> bool:
    if not ASL_PUBKEY:   # canal cerrado: ni un hilo por barrido para nada
        return False
    last = _parse(_load().get("decoy_last_check"))
    return last is None or ((now or _now()) - last).total_seconds() >= DECOY_EVERY_S


_running = threading.Event()
_run_lock = threading.Lock()   # la guarda de verdad: tomar el cerrojo es atómico; comprobar y marcar el Event, no


def update_safely() -> None:
    """Para el hilo de guardia: nada de esto puede tumbar la defensa local. Revisión 0.1.2, 04-M10: nunca dos a la vez
    (el guardián lanza un hilo por barrido mientras toque, y una red lenta los solapaba: descargas y escrituras
    concurrentes del mismo estado), y lo que falla queda marcado como comprobado (si no, se reintentaba cada barrido)."""
    if not _run_lock.acquire(blocking=False):
        return
    _running.set()
    try:
        steps = [(update, "last_check")] if due() else []
        if network_due() or decoy_due():
            # L3-3: antes que los canales delegados, la lista de la maestra por la vía que no pasa por el NAS
            steps.append((update_revocations, "revocations_checked"))
        if network_due():
            steps += [(update_network, "network_last_check"), (_catch_up_log, "network_last_check")]
        if decoy_due():
            steps.append((update_decoy, "decoy_last_check"))
        for step, key in steps:
            try:
                step()
            except Exception as e:
                _mark_checked(key)
                response.record({"kind": "vaccine_error", "detail": tr("vaccine update failed ({name})",
                                                                       name=type(e).__name__)})
    finally:
        _running.clear()
        _run_lock.release()


def _catch_up_log() -> None:
    """0.1.3: lo que pasó en el registro de la red con este host apagado (solo pide algo si le falta un tramo)."""
    from arx import relaylog
    s = network_settings(config.load_config())
    if s["enabled"]:
        relaylog.catch_up(s["url"], s["net"], _fetch)


def _mark_checked(key: str) -> None:
    try:
        with config.locked("vaccines"):
            st = _load()
            st[key] = _iso(_now())
            _save(st)
    except Exception:  # noqa: BLE001 - sin poder anotarlo, se reintenta: nunca tumba el hilo
        pass


def running() -> bool:
    return _running.is_set()


def due(now: datetime | None = None) -> bool:
    if not ASL_PUBKEY:   # canal cerrado: ni un hilo por barrido para nada
        return False
    last = _parse(_load().get("last_check"))
    return last is None or ((now or _now()) - last).total_seconds() >= UPDATE_EVERY_S


# ── lo que aplica ────────────────────────────────────────────────────────────
_index: dict = {"mtime": None}


def _reset_index() -> None:
    _index["mtime"] = None


def _active() -> dict:
    """Vacunas vigentes, con sus indicadores listos para buscar. Se reconstruye si cambió el fichero (o la cuarentena
    de reglas, L4-3)."""
    try:
        mtime = statsig.sig(os.stat(_path()))
    except OSError:
        return {"ips": {}, "nets": [], "sha": {}, "rules": []}
    try:
        mtime = (mtime, statsig.sig(os.stat(_bench_path())))
    except OSError:
        mtime = (mtime, None)
    if _index["mtime"] == mtime:
        return _index["data"]
    ips, nets, sha, rules = {}, [], {}, []
    now = _now()
    st = _load()
    quarantined = _quarantined()
    retired = set(st.get("revoked_ids") or [])
    for vid, v in (st.get("applied") or {}).items():
        if vid in retired:
            continue
        try:   # 07-#10: una vacuna dañada se salta; no deja inertes a las demás
            exp = _parse(v.get("expires")) if v.get("expires") else None
            if exp and exp <= now:
                continue
            iocs = v.get("iocs") or {}
            v_ips, v_nets, v_rules = {}, [], []
            for raw in iocs.get("ips") or []:
                net = ipaddress.ip_network(str(raw), strict=False)
                if _too_broad(net):
                    continue   # aplicada con la versión de antes (/16, /32): al actualizar, ya no cuenta
                if net.num_addresses == 1:
                    v_ips[str(net.network_address)] = vid
                else:
                    v_nets.append((net, vid))
            for r in v.get("rules") or []:
                if _unsafe_regex(r["regex"]):
                    continue   # aplicada con la cota de antes (65 536): al actualizar, esa regla ya no cuenta
                if f"{vid}:{r.get('id')}:{_rule_key(r['regex'])}" in quarantined:
                    continue   # L4-3: lenta también sobre lo normal del host: en cuarentena
                v_rules.append((re.compile(r["regex"]), r, vid))
        except (TypeError, ValueError, AttributeError, KeyError, re.error):
            continue
        ips.update(v_ips)
        nets += v_nets
        rules += v_rules
        for h in iocs.get("sha256") or []:
            sha[h] = vid
    data = {"ips": ips, "nets": nets, "sha": sha, "rules": rules}
    _index.update(mtime=mtime, data=data)
    return data


def _vaccine_for_ip(ip: str, active: dict) -> str | None:
    if ip in active["ips"]:
        return active["ips"][ip]
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    return next((vid for net, vid in active["nets"] if addr.version == net.version and addr in net), None)


_progress: dict = {}   # (sha256 del texto, reglas) → {índice de regla: «hit»|«miss»|«evasion»} de barridos anteriores


def static_hits(text: str, sha256: str) -> list[dict]:
    """Coincidencias para el análisis estático, con la misma forma que las reglas propias.

    0.1.2 · límites (L4-3): las reglas se prueban siempre en el subproceso, cada una con su presupuesto y el autómata
    lineal detrás (`match_rules`); una regla que ni así se resuelve es «evasión» si está medida como rápida sobre lo
    normal del host, o va a cuarentena si también es lenta ahí. Lo que no llegó a comprobarse (el tope total se gastó)
    se continúa en el barrido siguiente: solo entonces, si no hay nada más, el fichero queda sin veredicto."""
    active = _active()
    hits = Hits()
    if sha256 in active["sha"]:
        vid = active["sha"][sha256]
        hits.append({"rule": f"vaccine-{vid}", "sev": "malicious", "vaccine": vid,
                     "why": tr("its sha256 is that of a known sample (vaccine {vid})", vid=vid)})
    if not active["rules"]:
        return hits
    rules = active["rules"]
    pkey = (sha256, tuple(_rule_key(r["regex"]) + str(r.get("id")) + vid for _p, r, vid in rules))
    known = _progress.get(pkey) or {}
    tries = known.setdefault("__tries", {})   # revisión L4 (M3): intentos de CADA regla, con tope y final definitivo
    # nuevas antes que continuaciones: una regla que ya se intentó no puede comerse, barrido tras barrido, el
    # presupuesto de las que aún no se miraron
    todo = sorted((i for i in range(len(rules)) if i not in known), key=lambda i: (tries.get(i, 0), i))
    data = text.encode("latin-1", "replace")
    unchecked: list[int] = []
    t0 = time.monotonic()
    fresh = [i for i in todo if not tries.get(i)]
    again = [i for i in todo if tries.get(i)]
    for group in (fresh, again):
        if not group:
            continue
        left = RULES_HIT_CPU_S - (time.monotonic() - t0)
        if group is again and fresh and left < RULES_HIT_CPU_S / 4:
            unchecked += group   # sin presupuesto para continuar: el barrido siguiente, con las nuevas ya miradas
            continue
        # a una regla que ya se intentó (le faltó tiempo, o al autómata) se le da casi todo el presupuesto del autómata:
        # es lineal y con tiempo acaba; si tras RETRY_MAX intentos no, su resultado es definitivo («no se sabe aquí»)
        dfa_s = max(0.25, RULES_HIT_CPU_S * 0.8) if group is again else None
        run = match_rules([rules[i][1]["regex"] for i in group], [data], cpu_s=RULES_HIT_CPU_S, dfa_s=dfa_s)
        if run is None:
            raise RulesUnchecked(tr("the vaccine rules could not be checked on this file"))
        first_open = next((j for j in range(len(group)) if not run.done[j]), None)
        for j, i in enumerate(group):
            _pattern, rule, vid = rules[i]
            state = None
            if not run.done[j]:
                state = "tried" if j == first_open else "wait"   # la que estaba en marcha gasta un intento
            elif run.hits[j]:
                known[i] = "hit"
            elif run.timeout[j]:
                state = "tried"
            elif not run.unresolved[j]:
                known[i] = "miss"
            else:
                health = _health(rule["regex"], len(data), RULE_RE_S)
                if health == "fast":
                    known[i] = "evasion"
                elif health == "slow":
                    _quarantine(vid, rule, tr("it did not finish on ordinary files either"))
                    known[i] = "miss"
                else:
                    state = "tried"
            if state == "tried":
                tries[i] = tries.get(i, 0) + 1
                if tries[i] >= RETRY_MAX:
                    known[i] = "unknown"   # definitivo: esta máquina no llega con esta regla y este fichero
                    continue
            if state is not None:
                unchecked.append(i)
    if todo:
        if len(_progress) >= PROGRESS_MAX and pkey not in _progress:
            _progress.pop(next(iter(_progress)))
        _progress[pkey] = known
    for i, state in sorted((k, v) for k, v in known.items() if isinstance(k, int)):
        _pattern, rule, vid = rules[i]
        if state == "hit":
            hits.append({"rule": f"vaccine-{vid}-{rule['id']}", "sev": rule["verdict"], "vaccine": vid,
                         "why": tr("rule of vaccine {vid}: {v}", vid=vid, v=printable(rule['id']))})
        elif state == "evasion":
            hits.append({"rule": f"vaccine-{vid}-{rule['id']}-evasion", "sev": "suspicious", "vaccine": vid,
                         "why": tr("the file makes rule {v} of vaccine {vid} work pathologically, far beyond what it "
                                   "takes on ordinary files: crafted to evade it", vid=vid, v=printable(rule['id']))})
    final_unknown = any(v == "unknown" for v in known.values())
    if (unchecked or final_unknown) and not hits:
        raise RulesUnchecked(tr("the vaccine rules ran out of their time budget on this file"), pending=bool(unchecked))
    if not unchecked:
        _progress.pop(pkey, None)   # completo: lo recuerda la caché del análisis, no esto
    # revisión L4 (A2): con coincidencias y reglas aún sin mirar, el análisis tampoco está completo
    hits.pending, hits.incomplete = bool(unchecked), bool(unchecked or final_unknown)
    return hits


def findings(known=()) -> list[dict]:
    """IPs de las vacunas conectadas ahora mismo, o tocando puertos de este host."""
    active = _active()
    if not (active["ips"] or active["nets"]):
        return []
    established = {c.get("remote_ip") for c in recon.collect_connections() if c.get("state") == "ESTABLISHED"}
    seen = established | set(sensors._scan_from_nft() or {})
    own = recon.local_ips()
    out, legit = [], None
    for ip in sorted(i for i in seen if i and i not in own and i not in known):
        vid = _vaccine_for_ip(ip, active)
        if vid and legit is None:
            legit = _legit_sources()
        if vid and _is_legit(ip, legit):
            continue   # 02-H7: nunca contra lo que este host tiene por legítimo, venga del canal que venga
        if vid:
            # 0.1.2 (contención-identidad, revisión S7): visto solo en la pista de SYN (falsificable): lo trata la
            # respuesta como un escaneo (solo conexiones nuevas) y no sale de este host
            out.append({"sev": "high", "kind": "intel_ip", "detail": tr("IP flagged by vaccine {vid}: {ip}",
                                                                        vid=vid, ip=ip),
                        "why": tr("another Arx saw it attack and ASL reviewed it"),
                        # 02-H3: la prueba que el operador puede citar; S7: visto solo por SYN, falsificable
                        "target": {"ip": ip, "rule": "vaccine", **({"syn_only": True} if ip not in established else {})},
                        "set": "intel_allow", "item": ip, "vaccine": vid, "fp_key": f"intel_ip|{ip}"})
    return out


def note_false_positive(vid: str | None) -> bool:
    """El operador desmintió algo de esta vacuna. A la tercera se retira sola (§12.4.5)."""
    if not vid:
        return False
    with config.locked("vaccines"):
        st = _load()
        applied = st.get("applied") or {}
        if vid not in applied:
            return False
        applied[vid]["false_positives"] = applied[vid].get("false_positives", 0) + 1
        gone = applied[vid]["false_positives"] >= FP_ROLLBACK
        if gone:
            st.setdefault("disabled", {})[vid] = {"at": _iso(_now()), "reason": tr("refuted {FP_ROLLBACK} times",
                                                                                   FP_ROLLBACK=FP_ROLLBACK)}
            del applied[vid]
        _save(st)
    _reset_index()
    if gone:
        response.record({"kind": "vaccine_rolled_back", "sev": "high",
                         "detail": tr("vaccine {vid} removed: the operator refuted it "
                                      "{FP_ROLLBACK} times", vid=vid, FP_ROLLBACK=FP_ROLLBACK)})
    return gone


def remove(vid: str) -> bool:
    with config.locked("vaccines"):
        st = _load()
        if vid not in (st.get("applied") or {}):
            return False
        del st["applied"][vid]
        st.setdefault("disabled", {})[vid] = {"at": _iso(_now()), "reason": tr("removed by the operator")}
        _save(st)
    _reset_index()
    response.record({"kind": "vaccine_removed", "detail": tr("vaccine {vid} removed by the operator",
                                                             vid=vid)})
    return True


# ── consola ──────────────────────────────────────────────────────────────────
def run(action: str = "list", vid: str | None = None) -> int:
    if action == "update":
        r = update()
        if not r.get("ok"):
            print(tr("No changes: {reason}", reason=r.get('reason')))
            # sin canal no es un fallo: la defensa local no depende de él
            return 0 if r.get("unavailable") else 1
        print(tr("✓ Package {serial}: {n} applied · {n2} rejected · {n3} removed · {n4} waiting",
                 serial=r['serial'], n=len(r['applied']), n2=len(r['rejected']), n3=len(r['revoked']),
                 n4=len(r['waiting'])))
        for x in r["rejected"]:
            print(f"  ✗ {x['id']}: {x['status']} — {x['reason']}")
        return 0
    if action == "remove":
        if remove(str(vid)):
            print(tr("✓ Vaccine {vid} removed. It will not apply again on its own.", vid=vid))
            return 0
        print(tr("No applied vaccine with id '{vid}'.", vid=printable(vid)))
        return 1
    st = _load()
    applied = st.get("applied") or {}
    print(tr("\n▸ Arx: vaccines"))
    if not ASL_PUBKEY and not applied:
        print(tr("  The channel is not open yet: the ASL public key is missing. Local defense does "
                 "not depend on it.\n"))
        return 0
    print(tr("  package        {serial}  ·  issued {v}  ·  last check {v2}",
             serial=st.get('serial', '—'), v=str(st.get('issued') or '—')[:16],
             v2=str(st.get('last_check') or '—')[:16]))
    if st.get("network_serial") or st.get("network_last_check"):
        print(tr("  Arx network    package {serial}  ·  last check {v}", serial=st.get("network_serial", "—"),
                 v=str(st.get("network_last_check") or "—")[:16]))
        if st.get("network_pending"):
            print(tr("                 still to arrive: page(s) {pages} (what they brought before stays in force)",
                     pages=", ".join(str(k) for k in st["network_pending"])))
    if st.get("decoy_serial") or st.get("decoy_last_check"):
        print(tr("  decoys         package {serial}  ·  last check {v}", serial=st.get("decoy_serial", "—"),
                 v=str(st.get("decoy_last_check") or "—")[:16]))
    print(tr("  applied        {n}", n=len(applied)))
    for k, v in applied.items():
        iocs = v.get("iocs") or {}
        print(tr("    {k} v{version}: {n} IPs · {n2} hashes · {n3} rules · {v}",
                 k=k + (tr(" (decoys, until {t})", t=str(v.get("expires") or "")[:16]) if v.get("channel") == "decoy"
                        else tr(" (Arx network, until {t})", t=str(v.get("expires") or "")[:16])
                        if v.get("channel") == "network" else ""), version=v.get('version'), n=len(iocs.get('ips') or []),
                 n2=len(iocs.get('sha256') or []), n3=len(v.get('rules') or []),
                 v=printable(v.get('description', ''))[:60]))
    for k, v in (st.get("rejected") or {}).items():
        print(tr("  rejected       {k}: {status}: {reason}",
                 k=k, status=v.get('status'), reason=v.get('reason')))
    for k, v in (st.get("disabled") or {}).items():
        print(tr("  removed        {k}: {reason}", k=k, reason=v.get('reason')))
    print()
    return 0
