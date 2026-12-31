"""Arx · sandbox — análisis estático de ficheros sospechosos (¿es malicioso?).

ESTÁTICO (promesa Core, SIEMPRE): nunca ejecuta el fichero. Lee bytes y decide por
  · tipo (magic bytes / shebang), sha256, tamaño, entropía de Shannon,
  · strings imprimibles (acotadas),
  · reglas propias versionadas (estilo YARA, formato stdlib): substring / regex /
    umbral de entropía / tipo de fichero → severidad.
Veredicto: limpio | sospechoso | malicioso, con las razones (qué reglas casaron).

El análisis DINÁMICO (detonación en un entorno aislado con namespaces/seccomp, sin
docker.sock) es una promesa Pro y vivirá aparte. Aquí no se ejecuta nada JAMÁS.

Corre sobre ficheros que controla el atacante, DENTRO del bucle de guardia: nunca puede
colgarse ni tumbar a Arx. Por eso solo abre ficheros regulares (un FIFO bloquearía la
lectura para siempre), todas las regex tienen cuantificadores acotados y hay un presupuesto
de tiempo real. Lo que no se puede analizar se dice ("unknown"), nunca es "clean".
"""
from __future__ import annotations

import collections
import contextlib
import hashlib
import math
import os
import re
import signal
import stat
import sys
import threading
import time

from arx import runcmd
from arx.i18n import N_, tr
from arx.modules import statsig
from arx.redact import printable

MAX_READ = 5 * 1024 * 1024   # primeros 5 MiB: tipo, entropía, strings y reglas
TAIL_READ = 1024 * 1024      # último MiB: un payload tras un relleno también se ve
SCAN_BUDGET_S = 60.0         # `arx scan`: el operador está mirando
ENRICH_BUDGET_S = 2.0        # dentro del bucle de guardia: la capa rápida no espera
_SHELL = r"(?:/(?:usr/)?bin/)?(?:ba|z|da)?sh\b"
_STRING_RE = re.compile(rb"[\x20-\x7e]{4,}")

# ── reglas propias versionadas (estilo YARA, formato stdlib) ──────────────────
# Cada regla: name · sev (malicioso|sospechoso) · why · un matcher:
#   substr  (needle: bytes)              · regex (pattern sobre el texto latin-1)
#   entropy (min_entropy + only_types)   · filetype (types)
# NOTA EICAR: se casa solo la FIRMA, no la cadena funcional completa, y partida en dos para
# que este propio fichero no se marque a sí mismo.
RULES_VERSION = "2"
RULES: list[dict] = [
    {"name": "eicar-test", "sev": "malicious", "type": "substr",
     "needle": b"EICAR-STANDARD-" + b"ANTIVIRUS-TEST-FILE",  # partida: este fichero no se autodelata
     "why": N_("EICAR test file (antivirus standard)")},
    {"name": "revshell-devtcp", "sev": "malicious", "type": "regex",
     "pattern": r"/dev/(?:tcp|udp)/[\w.${}\-]{1,64}/[\w${}\-]{1,16}",
     "why": N_("reverse shell via bash /dev/tcp")},
    {"name": "revshell-nc-exec", "sev": "malicious", "type": "regex",
     "pattern": r"\bn(?:et)?c(?:at)?\b[^\n]{0,80}?\s(?:-\w{0,8}[ec]\w{0,8}|--(?:sh-)?exec)\b"
                r"[^\n]{0,40}?(?:/bin/|\b(?:ba)?sh\b)",
     "why": N_("netcat that runs a shell on connect")},
    {"name": "revshell-fifo", "sev": "malicious", "type": "regex",
     "pattern": r"mkfifo\b[^\n]{0,200}?\|\s{0,4}(?:nc|ncat|netcat|telnet)\b",
     "why": N_("reverse shell with FIFO and netcat")},
    {"name": "revshell-python", "sev": "malicious", "type": "regex",
     "pattern": r"socket\.socket[\s\S]{0,300}?(?:os\.dup2|subprocess\.\w{1,12}\([^\n]{0,40}(?:/bin/|\bsh\b))"
                r"|pty\.spawn\(\s{0,4}[\"'](?:/bin/)?(?:ba|z|da)?sh",
     "why": N_("Python reverse shell (socket with dup2 or a shell, or pty.spawn)")},
    {"name": "revshell-perl", "sev": "malicious", "type": "regex",
     "pattern": r"use\s{1,4}Socket\b[\s\S]{0,300}?exec\s{0,4}\(?\s{0,4}[\"'](?:/bin/)?(?:ba|z|da)?sh",
     "why": N_("Perl reverse shell (socket with exec of a shell)")},
    {"name": "revshell-php", "sev": "malicious", "type": "regex",
     "pattern": r"fsockopen\s{0,4}\([\s\S]{0,200}?(?:exec|shell_exec|system|passthru|proc_open)"
                r"\s{0,4}\(\s{0,4}[\"'](?:/bin/)?(?:ba|z|da)?sh",
     "why": N_("PHP reverse shell (fsockopen running a shell)")},
    {"name": "download-pipe-shell", "sev": "suspicious", "type": "regex",
     "pattern": r"(?:curl|wget)\b[^\n|]{0,120}\|\s{0,4}(?:sudo\s{1,4})?" + _SHELL,
     "why": N_("download piped straight into a shell (curl|sh)")},
    {"name": "base64-pipe-shell", "sev": "suspicious", "type": "regex",
     "pattern": r"base64\s{1,4}(?:--decode|-d\w{0,2})\b[^\n|]{0,80}\|\s{0,4}" + _SHELL,
     "why": N_("base64 payload run by a shell")},
    {"name": "crypto-miner", "sev": "suspicious", "type": "regex",
     "pattern": r"stratum\+tcp://|\bxmrig\b|\bminerd\b|\bcryptonight\b",
     "why": N_("cryptocurrency miner indicators")},
    {"name": "high-entropy-exec", "sev": "suspicious", "type": "entropy",
     "min_entropy": 7.2, "only_types": {"elf", "pe"},
     "why": N_("executable with very high entropy (packed/encrypted)")},
]

_SEV_RANK = {"malicious": 2, "suspicious": 1}


def validate() -> list[str]:
    """Integridad del set de reglas (lo vigila un test). [] = todo correcto."""
    errors, seen = [], set()
    for r in RULES:
        rid = r.get("name")
        if not rid or rid in seen:
            errors.append(tr("unnamed or duplicate rule: {rid}", rid=rid))
        seen.add(rid)
        if r.get("sev") not in _SEV_RANK:
            errors.append(tr("{rid}: invalid severity {sev}", rid=rid, sev=r.get('sev')))
        t = r.get("type")
        if t == "substr" and not isinstance(r.get("needle"), bytes):
            errors.append(tr("{rid}: substr needs 'needle' as bytes", rid=rid))
        elif t == "regex":
            try:
                re.compile(r["pattern"])
            except (re.error, KeyError):
                errors.append(tr("{rid}: invalid regex", rid=rid))
        elif t == "entropy" and not isinstance(r.get("min_entropy"), (int, float)):
            errors.append(tr("{rid}: entropy needs a numeric 'min_entropy'", rid=rid))
        elif t not in ("substr", "regex", "entropy", "filetype"):
            errors.append(tr("{rid}: unknown matcher type {t}", rid=rid, t=t))
    return errors


# ── primitivas de análisis (sin ejecutar nada) ───────────────────────────────
def file_type(data: bytes) -> str:
    """Tipo por magic bytes / shebang. Nunca ejecuta ni confía en la extensión."""
    if data[:4] == b"\x7fELF":
        return "elf"
    if data[:2] == b"MZ":
        return "pe"
    if data[:2] == b"#!":
        return "script"
    if data[:2] == b"\x1f\x8b":
        return "gzip"
    if data[:4] == b"PK\x03\x04":
        return "zip"
    if not data:
        return tr("empty")
    sample = data[:4096]
    printable = sum(1 for b in sample if 0x20 <= b <= 0x7e or b in (9, 10, 13))
    return tr("text") if printable / len(sample) > 0.85 else tr("data")


def shannon_entropy(data: bytes) -> float:
    """Entropía de Shannon (0..8 bits/byte). Alta = empaquetado/cifrado/comprimido."""
    if not data:
        return 0.0
    n = len(data)
    ent = 0.0
    for c in collections.Counter(data).values():  # Counter sobre bytes: bucle en C
        p = c / n
        ent -= p * math.log2(p)
    return round(ent, 3)


def extract_strings(data: bytes, limit: int = 40) -> list[str]:
    """Secuencias imprimibles (≥4) — acotadas: una muestra, no un volcado."""
    out = []
    for m in _STRING_RE.finditer(data):
        out.append(m.group().decode("ascii", "replace"))
        if len(out) >= limit:
            break
    return out


def _shebang(data: bytes) -> str | None:
    if data[:2] != b"#!":
        return None
    return data[:data.find(b"\n") if b"\n" in data[:256] else 256].decode("latin-1", "replace")[2:].strip()


def _rule_hits(data: bytes, text: str, ftype: str, entropy: float) -> list[dict]:
    hits = []
    for r in RULES:
        t = r["type"]
        ok = False
        if t == "substr":
            ok = r["needle"] in data
        elif t == "regex":
            ok = re.search(r["pattern"], text, re.IGNORECASE) is not None
        elif t == "entropy":
            ok = ftype in r["only_types"] and entropy >= r["min_entropy"]
        elif t == "filetype":
            ok = ftype in r["types"]
        if ok:
            hits.append({"rule": r["name"], "sev": r["sev"], "why": tr(r["why"])})
    return hits


def _verdict(hits: list[dict]) -> str:
    if any(h["sev"] == "malicious" for h in hits):
        return "malicious"
    if any(h["sev"] == "suspicious" for h in hits):
        return "suspicious"
    return "clean"


class _BudgetExceeded(Exception):
    pass


class _TooBusy(Exception):
    pass


WALL_FACTOR = 10  # sin CPU para trabajar (CPUQuota, host ocupado), hasta 10× el presupuesto de reloj


@contextlib.contextmanager
def _time_budget(seconds: float):
    """Límite de CPU del análisis, también dentro de una regex (el motor de `re` atiende señales): una trampa
    que lo hace trabajar lo agota. Un host ocupado o el CPUQuota de Arx, no: se cuenta el CPU de este hilo, no
    el reloj (lab: un python copiado salía «sospechoso» y se suspendía). Con un tope de reloj más amplio."""
    if threading.current_thread() is not threading.main_thread() or not hasattr(signal, "SIGALRM"):
        yield
        return
    if signal.getsignal(signal.SIGALRM) in (signal.SIG_DFL, None) and signal.getitimer(signal.ITIMER_REAL)[0] > 0:
        yield   # 0.1.2 · apagado: ese reloj ya es el plazo de una salida (selfprotect._exit_deadline): no se toca
        return
    cpu0, wall0 = time.thread_time(), time.monotonic()

    def _expired(*_):
        used = time.thread_time() - cpu0
        if used >= seconds:
            raise _BudgetExceeded  # trabajó todo su presupuesto: una trampa
        if time.monotonic() - wall0 >= seconds * WALL_FACTOR:
            raise _TooBusy  # el host no le dejó trabajar: sin veredicto, nunca «sospechoso» por eso
        signal.setitimer(signal.ITIMER_REAL, max(0.05, seconds - used))
    previous = signal.signal(signal.SIGALRM, _expired)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


class _Hex:
    """Un resumen ya calculado (por el trabajador) con la forma de hashlib: `hexdigest()`."""

    def __init__(self, value: str):
        self.value = value

    def hexdigest(self) -> str:
        return self.value


def _unknown(path: str, reason: str) -> dict:
    return {"path": path, "ok": False, "verdict": "unknown", "reasons": [reason],
            "rules_version": RULES_VERSION}


def _analyze(path: str, with_yara: bool = False) -> dict:
    from arx.modules import custody, fusefence
    if fusefence.risky(path) is not None:
        # 0.1.2 · límites (L4-7): lo sirve el FUSE de un usuario: abrirlo es preguntarle (puede no contestar nunca) y lo
        # que conteste lo elige él. Ni se lee ni se declara limpio
        return _unknown(path, tr("served by a user's FUSE filesystem: not read"))
    if custody.covers(path):
        return _unknown(path, tr("in custody: not read"))
    # Revisión L4 (A1): el fichero lo elige el atacante (también por un enlace hacia su FUSE): se lee en el trabajador
    # desechable con plazo, nunca en un hilo de Arx, y dentro sin llegar al demonio de un FUSE de usuario. Solo un
    # fichero regular (un FIFO o un dispositivo no se abren); cabeza, cola y el sha256 del fichero ENTERO
    from arx.modules import fsworker
    st = fsworker.stat(path, follow=True)
    if st is None:
        raise OSError(2, "not readable")
    if not stat.S_ISREG(st["mode"]):
        return _unknown(path, tr("not a regular file: not read"))
    got = fsworker.sample(path, MAX_READ, TAIL_READ)
    if got is None:
        return _unknown(path, tr("it could not be read in time (its filesystem did not answer)"))
    meta, raw = got
    head, tail, total = raw[:meta["head"]], raw[meta["head"]:], int(meta["size"])
    digest = _Hex(meta.get("sha256") or "")   # sin huella entera (más de HASH_CAP): parcial, nunca «limpio»
    # rev-cierre (B6): leído entero (la cola empieza donde acaba la cabeza), los mismos bytes del fichero, sin nada en
    # medio; con un hueco entre cabeza y cola, un separador (un patrón no cruza lo que no se leyó)
    data = head + tail if total == len(head) + len(tail) else head + b"\n" + tail
    ftype = file_type(head)
    entropy = shannon_entropy(head)
    text = data.decode("latin-1")  # 1 byte ↔ 1 char: regex/substr sobre binario también
    hits = _rule_hits(data, text, ftype, entropy)
    unchecked, pending = None, False
    try:
        from arx.modules import vaccines  # perezoso: vaccines importa este módulo
        # sin huella entera, las reglas se recuerdan por la de lo leído (y nunca casa con la de una muestra conocida)
        vkey = digest.hexdigest() or "partial-" + hashlib.sha256(raw + str(total).encode()).hexdigest()
        vh = vaccines.static_hits(text, vkey)
        hits += vh
        if getattr(vh, "incomplete", False):   # revisión L4 (A2): hay coincidencias, pero no se miraron todas
            unchecked = tr("the vaccine rules ran out of their time budget on this file")
            pending = bool(getattr(vh, "pending", False))
    except (_BudgetExceeded, _TooBusy):
        raise
    except Exception as e:  # una vacuna rota no puede dejar a Arx sin análisis
        # 0.1.2 (tercera ronda, S-H10, C-7): las reglas de las vacunas no se pudieron comprobar (su presupuesto se agotó
        # en ellas, o su subproceso no terminó): sin veredicto, ni «trampa» ni «limpio». Revisión L4 (A3): CUALQUIER
        # fallo al comprobarlas (un disco lleno, un error inesperado) es «sin veredicto» y se reintenta; nunca «limpio»
        if type(e).__name__ == "RulesUnchecked":
            unchecked = str(e)
            pending = bool(getattr(e, "pending", True))
        else:
            unchecked = tr("the vaccine rules could not be checked on this file")
            pending = True
    yara_text = None
    if with_yara:   # W11: tus reglas YARA (solo en `arx scan`: el guardián no espera a un yara externo)
        from arx.modules import yara
        try:
            yh = yara.hits(data, total, path)
            hits += yh
        except yara.YaraError:
            yh = []
        yara_text = yara.last_text() if yara.files() else None
        if (yara.last().get("why") in ("killed", "timeout")) and not yh:
            # rev-cierre (B5): un fichero que tumba o cuelga al programa yara es en sí una señal: sin veredicto
            unchecked = unchecked or tr("the yara program died or ran out of time on this file: without its verdict, "
                                        "this file is not declared clean")
        elif not yh and (yara.last().get("why") == "include" or yara.stored_includes()):
            # remate 2: reglas guardadas con include (de antes): ni el programa ni el motor propio las tienen todas
            unchecked = unchecked or tr("a YARA rules file still uses include and its rules could not be checked: "
                                        "import it again with  arx yara import")
    partial = total > len(head) + len(tail)
    verdict = _verdict(hits)
    reasons = [h["why"] for h in hits]
    if unchecked and verdict == "clean":
        verdict, reasons = "unknown", [unchecked]
    if partial and verdict == "clean":  # lo no analizado no se puede declarar limpio
        verdict = "unknown"
        reasons = [tr("no indicators, but only {v} of {total} B were analyzed",
                      v=len(head) + len(tail), total=total)]
    return {
        "path": path, "ok": True, "sha256": digest.hexdigest() or None,
        "size": total, "truncated": partial,
        "type": ftype, "shebang": _shebang(head), "entropy": entropy,
        "strings": extract_strings(data),
        "hits": hits, "reasons": reasons, "verdict": verdict, "rules_version": RULES_VERSION,
        # L4-3: quedan reglas de vacunas por comprobar; el barrido siguiente sigue por donde se quedó (no se guarda).
        # Revisión L4 (A2): también cuando ya hay coincidencias; `rules_incomplete`: alguna no se pudo comprobar aquí
        **({"rules_pending": True} if unchecked and pending else {}),
        **({"rules_incomplete": True} if unchecked else {}),
        **({"yara": yara_text} if yara_text else {}),   # rev-caza-012c (Y1): quién juzgó tus reglas YARA
    }


def analyze(path: str, budget: float = SCAN_BUDGET_S, with_yara: bool = False) -> dict:
    """Análisis estático de un fichero. Nunca lo ejecuta. Degrada con honestidad."""
    try:
        with _time_budget(budget):
            return _analyze(path, with_yara=True) if with_yara else _analyze(path)
    except OSError as e:
        return _unknown(path, tr("unreadable: {e}", e=e))
    except _TooBusy:
        return _unknown(path, tr("the host was too busy to finish the analysis"))
    except _BudgetExceeded:
        why = tr("the analysis ran out of its {budget:g} s budget (possible trap file)",
                 budget=budget)
        return {"path": path, "ok": True, "sha256": None, "size": None, "truncated": True,
                "type": tr("unknown"), "shebang": None, "entropy": None, "strings": [],
                "hits": [{"rule": "analysis-budget", "sev": "suspicious", "why": why}],
                "reasons": [why], "verdict": "suspicious", "rules_version": RULES_VERSION}


# ── bytes que no son de este host (rc11: la muestra de un caso de la red de Arx) ──────────────────────────────
# Un jurado analiza el binario de un intruso que le llegó por la red: nunca toca el disco (no dispara el antivirus ni
# el propio Arx del jurado), nunca pasa por el programa `yara` del sistema (un analizador en C con datos de la red es
# una puerta para exploits de parser: solo el motor propio sobre bytes) y corre en un subproceso que se pone sus
# límites ANTES de leer nada: CPU, memoria, escribir ficheros y descriptores. `_time_budget` no vale aquí: la revisión
# corre en un hilo, y la alarma solo funciona en el principal.
ISOLATED_CPU_S = 10
ISOLATED_MEM_MB = 512
ISOLATED_TIMEOUT_S = 60
MAX_BYTES_SAMPLE = 1024 * 1024
_CHILD = ("import sys; sys.path.insert(0, sys.argv[1]); "
          "from arx.modules import sandbox; sandbox._isolated_child(int(sys.argv[2]), int(sys.argv[3]))")


def analyze_bytes(data: bytes) -> dict:
    """Análisis estático de unos bytes en memoria (sin ruta, sin disco). Nunca los ejecuta."""
    head = data[:MAX_READ]
    tail = data[len(head):][-TAIL_READ:] if len(data) > len(head) else b""
    sample = head + tail if len(head) + len(tail) == len(data) else head + b"\n" + tail   # B6: contiguo, sin nada
    ftype, entropy = file_type(head), shannon_entropy(head)
    text = sample.decode("latin-1")
    sha = hashlib.sha256(data).hexdigest()
    hits = _rule_hits(sample, text, ftype, entropy)
    unchecked = False
    try:
        from arx.modules import vaccines
        vh = vaccines.static_hits(text, sha)
        hits += vh
        unchecked = bool(getattr(vh, "incomplete", False))
    except Exception:  # noqa: BLE001 - una vacuna rota no deja sin análisis, pero tampoco lo da por limpio (A3)
        unchecked = True
    try:
        from arx.modules import yara
        hits += yara.hits(sample, len(data))      # sin ruta: el motor propio, nunca el programa del sistema
    except Exception:  # noqa: BLE001
        pass
    verdict = _verdict(hits)
    if verdict == "clean" and (unchecked or len(data) > len(head) + len(tail)):
        verdict = "unknown"
    return {"ok": True, "sha256": sha, "size": len(data), "type": ftype, "entropy": round(entropy, 3),
            "verdict": verdict, "rules": sorted({str(h.get("rule")) for h in hits})[:20],
            "rules_version": RULES_VERSION}


def _isolated_child(cpu_s: int, mem_mb: int) -> None:
    """El subproceso: primero los límites, después leer. Solo escribe un JSON en stdout."""
    import json
    import resource
    for lim, val in ((resource.RLIMIT_CPU, cpu_s), (getattr(resource, "RLIMIT_AS", None), mem_mb * 1024 * 1024),
                     (resource.RLIMIT_FSIZE, 0), (resource.RLIMIT_NOFILE, 32), (resource.RLIMIT_CORE, 0)):
        if lim is None:
            continue
        try:
            resource.setrlimit(lim, (val, val))
        except (ValueError, OSError):   # macOS no limita RLIMIT_AS: lo demás sigue valiendo
            pass
    data = sys.stdin.buffer.read(MAX_BYTES_SAMPLE + 1)
    if len(data) > MAX_BYTES_SAMPLE:
        out = {"ok": False, "verdict": "unknown", "why": "too large"}
    else:
        out = analyze_bytes(data)
    sys.stdout.write(json.dumps(out))


def _clean_isolated(out) -> dict | None:
    """Lo que vuelve del subproceso, solo si tiene la forma esperada (es otro proceso: no se fía a ciegas)."""
    if not isinstance(out, dict) or out.get("verdict") not in ("malicious", "suspicious", "clean", "unknown"):
        return None
    sha = out.get("sha256")
    if out.get("ok") and not (isinstance(sha, str) and len(sha) == 64):
        return None
    rules = out.get("rules") if isinstance(out.get("rules"), list) else []
    return {"ok": bool(out.get("ok")), "sha256": sha, "size": out.get("size") if type(out.get("size")) is int else None,
            "type": str(out.get("type") or "")[:40], "verdict": out["verdict"],
            "rules": [printable(str(r))[:80] for r in rules[:20]], "rules_version": str(out.get("rules_version") or "")}


def analyze_isolated(data: bytes, cpu_s: int = ISOLATED_CPU_S, mem_mb: int = ISOLATED_MEM_MB,
                     timeout_s: int = ISOLATED_TIMEOUT_S) -> dict:
    """`analyze_bytes` en un subproceso con límites. Si se agota o falla: «unknown», nunca «clean»."""
    import json
    import subprocess
    import arx
    if len(data) > MAX_BYTES_SAMPLE:
        return {"ok": False, "verdict": "unknown", "why": tr("sample too large")}
    root = os.path.dirname(os.path.dirname(os.path.abspath(arx.__file__)))   # el directorio o el .pyz de arx
    env = {k: v for k, v in os.environ.items() if k in ("ARX_LANG", "ARX_CONFIG_DIR", "ARX_STATE_DIR", "LANG")}
    try:
        r = runcmd.run([sys.executable, "-I", "-c", _CHILD, root, str(int(cpu_s)), str(int(mem_mb))],
                           input=data, capture_output=True, timeout=timeout_s, env=env, cwd="/", check=False)
    except (OSError, subprocess.TimeoutExpired):
        return {"ok": False, "verdict": "unknown", "why": tr("the isolated analysis did not finish")}
    try:
        out = _clean_isolated(json.loads(r.stdout[:65536] or b"{}"))
    except ValueError:
        out = None
    if r.returncode != 0 or out is None:
        return {"ok": False, "verdict": "unknown", "why": tr("the isolated analysis did not finish")}
    return out


_CACHE: dict[tuple, dict] = {}  # el hallazgo se repite cada barrido: no re-analizar lo igual


def _analyze_cached(exe: str) -> dict:
    from arx.modules import fusefence
    if fusefence.risky(exe) is not None:   # L4-7: ni el stat de la clave de la caché
        return _unknown(exe, tr("served by a user's FUSE filesystem: not read"))
    from arx.modules import fsworker
    st = fsworker.stat(exe)   # revisión L4 (A1): tampoco el stat de la clave en un hilo de Arx
    if st is None:
        raise OSError(2, "not readable")
    racy = st["ctime_ns"] >= statsig._clock() - statsig.RACY_NS
    key = (exe, statsig._Racy() if racy else (st["dev"], st["ino"], st["size"], st["mtime_ns"], st["ctime_ns"]),
           RULES_VERSION)  # con ctime: el mtime devuelto no hereda el análisis
    if statsig.racy(key):
        return analyze(exe, budget=ENRICH_BUDGET_S)
    if key not in _CACHE:
        rep = analyze(exe, budget=ENRICH_BUDGET_S)
        if rep.get("rules_pending"):
            return rep   # L4-3: a medias; el próximo barrido lo completa (vaccines._progress)
        if len(_CACHE) >= 256:
            _CACHE.clear()
        _CACHE[key] = rep
    return _CACHE[key]


def enrich_finding(finding: dict) -> dict:
    """Si el hallazgo apunta a un ejecutable en disco, le adjunta el veredicto estático.

    El "estático siempre" del plan: cuando `guard` ve un ejecutable nuevo (p. ej. un
    dropper en /tmp), Arx no solo lo suspende — dice QUÉ es. No mete ruido si el fichero
    sale limpio. Un veredicto malicioso sube la severidad, y eso habilita suspenderlo aunque
    esté en un directorio de sistema. La huella NO cambia con el veredicto: cambiar el
    contenido del fichero no debe convertirlo en una amenaza "nueva".
    """
    if finding.get("kind") not in ("executables", "processes"):
        return finding
    exe = str((finding.get("target") or {}).get("exe") or "")
    if not exe.startswith("/"):
        return finding
    try:
        rep = _analyze_cached(exe)
    except OSError:
        return finding  # ya no está en disco (p. ej. se borró a sí mismo)
    if rep["verdict"] not in ("malicious", "suspicious"):
        return finding
    if [h["rule"] for h in rep["hits"]] == ["analysis-budget"]:
        from arx.modules import snapwrote
        if snapwrote.program(exe):       # no dio tiempo a leerlo entero: de un snap firmado no dice nada
            return finding
    f = dict(finding)
    tag = ", ".join(h["rule"] for h in rep["hits"][:3])
    f["fp_key"] = finding.get("fp_key") or f"{finding.get('kind', '')}|{finding.get('detail', '')}"
    f["detail"] = f"{finding.get('detail', '')} · sandbox: {tr(rep['verdict'])} ({tag})"
    f["why"] = tr("{why} · static analysis: {verdict}",
                  why=finding.get('why', ''), verdict=tr(rep['verdict']))
    f["sandbox"] = {k: v for k, v in rep.items() if k != "strings"}  # sale a la consola de flota
    if rep["verdict"] == "malicious":
        f["sev"] = "high"
    vaccine = next((h["vaccine"] for h in rep["hits"] if h.get("vaccine")), None)
    if vaccine:  # si el operador lo desmiente, cuenta contra esa vacuna
        f["vaccine"] = vaccine
    return f


# ── salida de consola (arx scan <fichero>) ────────────────────────────────────
_COLOR = {"malicious": "91;1", "suspicious": "93", "clean": "92", "unknown": "90"}


def _c(text: str, verdict: str) -> str:
    import sys
    if sys.stdout.isatty() and verdict in _COLOR:
        return f"\033[{_COLOR[verdict]}m{text}\033[0m"
    return text


def render(rep: dict) -> None:
    print(tr("\n▸ Static analysis · {v}", v=printable(rep['path'])))
    if not rep.get("ok"):
        print(f"  {'; '.join(rep.get('reasons', ['ilegible']))}")
        return
    shebang = f"  · shebang: {printable(rep['shebang'])}" if rep.get("shebang") else ""
    print(tr("  type       {type}{shebang}", type=rep['type'], shebang=shebang))
    print(f"  sha256     {rep['sha256'] or tr('not computed')}")
    print(tr("  size       {v} B", v=rep['size'] if rep['size'] is not None else '?')
          + (tr("  (partial analysis)") if rep["truncated"] else ""))
    print(tr("  entropy    {entropy} bits/byte", entropy=rep['entropy']))
    print(tr("  verdict    {v}", v=_c(tr(rep['verdict']).upper(), rep['verdict'])))
    if rep.get("yara"):
        print(tr("  YARA       {v}", v=rep["yara"]))
    if rep["verdict"] == "unknown":
        print(f"  {'; '.join(rep['reasons'])}")
    elif rep["hits"]:
        print(tr("  matched rules:"))
        for h in rep["hits"]:
            print(f"    [{tr(h['sev'])}] {h['rule']} — {h['why']}")
    else:
        print(tr("  (no rule matched; no static malware indicators)"))
    print()


def run(path: str) -> int:
    """`arx scan <fichero>`: 0 si limpio, 1 si sospechoso/malicioso/desconocido."""
    rep = analyze(path, with_yara=True)
    render(rep)
    return 0 if rep.get("verdict") == "clean" else 1
