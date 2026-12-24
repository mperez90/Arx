"""Arx · selfprofile — en qué gasta CPU el guardián, medido dentro de su propio proceso y sin reiniciarlo.

`arx profile --seconds N` deja una petición en el estado de Arx; el guardián la recoge en su barrido siguiente y, durante
N segundos, mide:

  · la CPU de cada hilo (utime+stime de /proc/self/task/<tid>/stat, por el nombre del hilo de Python),
  · la de los procesos que lanza (cutime+cstime: nft, auditctl, ss… cuentan en la CPU del servicio) y cuántos lanza de
    cada orden,
  · y, a SAMPLE_HZ, la pila de cada hilo (sys._current_frames). rc12: con el reloj de CPU de cada hilo
    (pthread_getcpuclockid, Linux), cada muestra reparte los nanosegundos de CPU que ese hilo gastó desde la anterior
    entre las funciones de su pila: el informe dice milisegundos de CPU por función, no «muestras ocupadas» (que
    contaban igual una espera dentro de C que un cálculo). Un hilo que no gastó nada no se recorre: el perfilado
    cuesta mucho menos. Sin ese reloj (macOS, pruebas), como antes: muestras que no son una espera de Python.

Escribe el informe en el estado de Arx (profile-<hora>.txt, solo root) y borra la petición. Solo nombres de funciones y
ficheros del propio Arx: ningún dato del host. El muestreo cuesta algo de CPU; el informe la descuenta (hilo
«arx-profile») para que no se confunda con lo medido.
"""
from __future__ import annotations

import collections
import os
import subprocess
import sys
import threading
import time

from arx import config, runcmd
from arx.modules import treeops

SAMPLE_HZ = 50
MAX_SECONDS = 3600
REQUEST = "profile.request"
GATE_REQUEST = "profile-gate.request"   # rc12: el gate (arx-gate) es otro proceso; recoge solo la suya
TOP = 25
TOP_CUMULATIVE = 60
# hojas que son esperas: un hilo parado ahí no gasta CPU
_IDLE_LEAVES = {"wait", "poll", "select", "recv", "recv_into", "recvfrom", "read", "readline", "sleep", "accept",
                "_wait_for_tstate_lock", "acquire", "get", "readinto", "epoll", "communicate", "_try_wait", "waitpid",
                "_wait", "pause", "sigwait", "join", "wait_for"}
_running = threading.Event()


# ── tramos con su CPU exacta (rc12) ──────────────────────────────────────────
# El muestreo no ve lo que dura menos que una muestra: los repasos de 2 s del gate o cada detector del barrido salían
# sumados a la espera en la que estaba el hilo al muestrear. Un tramo marcado con `section()` suma la CPU de su hilo
# (CLOCK_THREAD_CPUTIME_ID) y sus llamadas; fuera de un perfilado devuelve siempre el mismo objeto nulo.
_sections: dict[str, list] = {}
_sections_on = [False]


class _Null:
    __slots__ = ()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


_NULL = _Null()


class _Section:
    __slots__ = ("label", "t0")

    def __init__(self, label: str):
        self.label = label
        self.t0 = 0

    def __enter__(self):
        self.t0 = time.thread_time_ns()
        return self

    def __exit__(self, *exc):
        if _sections_on[0]:
            acc = _sections.setdefault(self.label, [0, 0])
            acc[0] += time.thread_time_ns() - self.t0
            acc[1] += 1
        return False


def section(label: str):
    """`with section("gate.keeper_sync"):` — su CPU exacta durante un perfilado; nada fuera de él."""
    return _Section(label) if _sections_on[0] else _NULL


def _sections_start() -> None:
    _sections.clear()
    _sections_on[0] = True


def _sections_stop() -> dict[str, list]:
    _sections_on[0] = False
    got = {k: list(v) for k, v in _sections.items()}
    _sections.clear()
    return got


def _path(name: str):
    return config.state_dir() / name


def _names(gate: bool) -> tuple[str, str, str]:
    """(petición, prefijo del informe, metadatos del último) del guardián o del gate."""
    return (GATE_REQUEST, "profile-gate-", "profile-gate-last.json") if gate else \
        (REQUEST, "profile-", "profile-last.json")


def request(seconds: int, gate: bool = False, memory: bool = False) -> dict:
    """Lo que hace `arx profile`: deja la petición para el guardián (o el gate) en marcha. `memory`: qué memoria crece
    (tracemalloc) en vez de en qué se gasta la CPU."""
    seconds = max(10, min(int(seconds), MEMORY_MAX_SECONDS if memory else MAX_SECONDS))
    req = {"seconds": seconds, "at": time.time()}
    if memory:
        req["memory"] = True
    config.write_json(_path(_names(gate)[0]), req)
    return req


def pending(gate: bool = False) -> dict | None:
    req = config.read_json(_path(_names(gate)[0]), None)
    return req if isinstance(req, dict) and isinstance(req.get("seconds"), (int, float)) else None


def maybe_start(gate: bool = False) -> bool:
    """El guardián (o el gate) lo llama en cada vuelta: si hay petición suya y no hay un perfilado en curso, lo arranca
    en un hilo."""
    req = pending(gate)
    if not req or _running.is_set():
        return False
    try:
        treeops.remove(_path(_names(gate)[0]), missing_ok=False)
    except OSError:
        pass
    memory = bool(req.get("memory"))
    if memory and gate:
        return False   # el gate contesta a fanotify con su memoria bloqueada (mlockall): tracemalloc ahí, no
    try:   # la petición es un fichero: lo que diga se recorta aquí también, no solo en `request`
        seconds = max(10, min(int(req["seconds"]), MEMORY_MAX_SECONDS if memory else MAX_SECONDS))
    except (TypeError, ValueError, OverflowError):
        return False
    _running.set()
    kwargs = {"gate": gate, **({"memory": True} if memory else {})}
    threading.Thread(target=_run, args=(seconds,), kwargs=kwargs, name="arx-profile", daemon=True).start()
    return True


def _clk() -> int:
    try:
        return os.sysconf("SC_CLK_TCK")
    except (ValueError, OSError, AttributeError):
        return 100


def _stat_fields(path: str) -> list[str] | None:
    try:
        with open(path, newline="\n") as f:
            raw = f.read()
    except OSError:
        return None
    return raw[raw.rfind(")") + 2:].split()


def _threads_cpu() -> dict[int, int]:
    """tid → ticks (utime+stime) de cada hilo de este proceso."""
    out = {}
    try:
        tids = os.listdir("/proc/self/task")
    except OSError:
        return out
    for tid in tids:
        f = _stat_fields(f"/proc/self/task/{tid}/stat")
        if f and len(f) > 12:
            out[int(tid)] = int(f[11]) + int(f[12])
    return out


def _process_cpu() -> tuple[int, int]:
    """(ticks propios, ticks de los hijos ya recogidos) del proceso."""
    f = _stat_fields("/proc/self/stat")
    if not f or len(f) < 15:
        return 0, 0
    return int(f[11]) + int(f[12]), int(f[13]) + int(f[14])


def _frames_key(frame) -> list[str]:
    stack = []
    while frame is not None and len(stack) < 40:
        code = frame.f_code
        name = code.co_name
        if name.startswith("<"):   # <lambda>, <listcomp>…: sin la línea, todas las de un fichero serían una sola
            name = f"{name}@{code.co_firstlineno}"
        stack.append(f"{os.path.basename(code.co_filename)}:{name}")
        frame = frame.f_back
    return stack[::-1]  # de fuera hacia dentro


def _thread_cpu_ns(ident: int) -> int | None:
    """CPU (ns) que ha gastado el hilo de Python `ident`; None sin reloj por hilo (no Linux) o si ya terminó."""
    try:
        return time.clock_gettime_ns(time.pthread_getcpuclockid(ident))
    except (AttributeError, OSError, OverflowError, ValueError):
        return None


def _idle(stack: list[str]) -> bool:
    return not stack or stack[-1].rsplit(":", 1)[-1] in _IDLE_LEAVES


def _charged(cur: list[str], prev: list[str] | None) -> list[str] | None:
    """A qué pila se carga la CPU gastada entre dos muestras: la de ahora si está trabajando; si ya espera, la de la
    muestra anterior (lo que estaba haciendo terminó entre medias); si tampoco, nadie la vio (ráfagas cortas)."""
    if not _idle(cur):
        return cur
    return prev


_WRAPPERS = {"subprocess.py", "maintenance.py", "runcmd.py"}  # quien lanza de verdad está por encima de estos


def _caller(depth: int = 2) -> str:
    """«recon.py:_run ← baseline.py:_who»: las dos funciones de Arx más cercanas por encima de subprocess."""
    f, out = sys._getframe(2), []
    while f is not None and os.path.basename(f.f_code.co_filename) in _WRAPPERS:
        f = f.f_back
    while f is not None and len(out) < depth:
        out.append(f"{os.path.basename(f.f_code.co_filename)}:{f.f_code.co_name}")
        f = f.f_back
    return " ← ".join(out) or "?"


def _count_spawns(counter: collections.Counter, lock: threading.Lock, callers: collections.Counter | None = None):
    """Envuelve subprocess.Popen mientras dura el perfilado para contar qué órdenes se lanzan, y desde dónde."""
    original = subprocess.Popen.__init__

    def init(self, args, *a, **k):
        try:
            argv = args if isinstance(args, (list, tuple)) else [str(args)]
            name = os.path.basename(str(argv[0])) if argv else "?"
            if name in ("systemd-run",) and "--" in argv:  # el auxiliar real del ámbito de mantenimiento
                name = f"systemd-run→{os.path.basename(str(argv[argv.index('--') + 1]))}"
            where = _caller()
            with lock:
                counter[name] += 1
                if callers is not None:
                    callers[(name, where)] += 1
        except Exception:  # noqa: BLE001 - contar nunca rompe un lanzamiento
            pass
        return original(self, args, *a, **k)
    return original, init


def _run(seconds: int, gate: bool = False, memory: bool = False) -> None:
    _req, prefix, last = _names(gate)
    try:
        report = measure_memory(seconds) if memory else measure(seconds)
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        path = _path(f"{prefix}{'mem-' if memory else ''}{stamp}.txt")
        path.write_text(report, encoding="utf-8")
        os.chmod(path, 0o600)
        config.write_json(_path(last), {"file": str(path), "at": time.time()}, soft=True)
    except Exception as e:  # noqa: BLE001 - un perfilado fallido nunca tumba al guardián
        config.write_json(_path(last), {"error": f"{type(e).__name__}: {e}"[:300], "at": time.time()}, soft=True)
    finally:
        _running.clear()


# el reloj y la espera de las medidas (aparte: las pruebas los cambian sin tocar el módulo time del proceso)
_clock = time.monotonic
_sleep = time.sleep


def measure(seconds: int, hz: int = SAMPLE_HZ, cpu_ns=_thread_cpu_ns) -> str:
    """Mide `seconds` y devuelve el informe de texto. `cpu_ns(ident)`: el reloj de CPU de un hilo (las pruebas)."""
    me = threading.get_ident()
    names = {t.native_id: t.name for t in threading.enumerate() if getattr(t, "native_id", None)}
    spawns: collections.Counter = collections.Counter()
    callers: collections.Counter = collections.Counter()
    lock = threading.Lock()
    original, wrapped = _count_spawns(spawns, lock, callers)
    subprocess.Popen.__init__ = wrapped
    t0, c0, tc0 = _clock(), _process_cpu(), _threads_cpu()
    samples: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    leaves: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    busy_samples: collections.Counter = collections.Counter()
    total_samples: collections.Counter = collections.Counter()
    unseen: collections.Counter = collections.Counter()      # ns de ráfagas entre dos muestras de espera
    idents = {t.ident: t.name for t in threading.enumerate()}
    clocked = cpu_ns(me) is not None
    last_ns: dict[int, int] = {}
    at_start: set[int] = set()                               # los hilos que ya estaban al empezar la ventana
    last_stack: dict[int, list[str] | None] = {}
    period = 1.0 / max(1, hz)
    _sections_start()
    writes: collections.Counter = collections.Counter()

    def on_write(path) -> None:
        with lock:
            writes[(os.path.basename(str(path)), _caller(3))] += 1
    config._write_observers.append(on_write)

    def take() -> None:
        nonlocal idents
        for ident, frame in sys._current_frames().items():
            if ident == me:
                continue
            name = idents.get(ident)
            if name is None:
                idents = {t.ident: t.name for t in threading.enumerate()}
                name = idents.get(ident, f"thread-{ident}")
            total_samples[name] += 1
            if clocked:
                ns = cpu_ns(ident)
                if ns is None:
                    continue
                # un hilo que no estaba al empezar parte de 0 (su reloj de CPU empieza al nacer: lo gastado antes de
                # su primera muestra también es de la ventana); uno que estaba, de su punto de partida. Un reloj que
                # baja es otro hilo con el mismo identificador: también desde 0
                prev = last_ns.get(ident, ns if ident in at_start else 0)
                delta = ns - prev if ns >= prev else ns
                last_ns[ident] = ns
                if delta <= 0:
                    last_stack[ident] = None   # no gastó: ni se recorre su pila
                    continue
                stack = _frames_key(frame)
                target = _charged(stack, last_stack.get(ident))
                last_stack[ident] = None if _idle(stack) else stack
                if target is None:
                    unseen[name] += delta
                    continue
                weight = delta
            else:
                target = _frames_key(frame)
                if _idle(target):
                    continue
                weight = 1
            busy_samples[name] += weight
            leaves[name][target[-1]] += weight
            for fn in dict.fromkeys(target):
                samples[name][fn] += weight

    try:
        if clocked:
            # el punto de partida de cada hilo, al empezar: con la máquina cargada, el muestreo puede tomar una sola
            # muestra (o ninguna) en la ventana, y lo gastado antes de la primera se perdía entero
            for ident in sys._current_frames():
                if ident != me:
                    at_start.add(ident)
                    if (ns := cpu_ns(ident)) is not None:
                        last_ns[ident] = ns
        end = t0 + seconds
        while _clock() < end:
            take()
            _sleep(period)
        if clocked:
            take()   # y lo gastado desde la última muestra hasta el final de la ventana
    finally:
        subprocess.Popen.__init__ = original
        sections = _sections_stop()
        if on_write in config._write_observers:
            config._write_observers.remove(on_write)
    wall = _clock() - t0
    c1, tc1 = _process_cpu(), _threads_cpu()
    names.update({t.native_id: t.name for t in threading.enumerate() if getattr(t, "native_id", None)})
    tck = _clk()
    pct = lambda ticks: 100.0 * ticks / tck / max(wall, 1e-9)  # noqa: E731
    own, kids = c1[0] - c0[0], c1[1] - c0[1]
    per_thread = sorted(((names.get(tid, f"tid-{tid}"), tc1[tid] - tc0.get(tid, 0)) for tid in tc1),
                        key=lambda x: -x[1])
    prof_ticks = sum(t for n, t in per_thread if n == "arx-profile")
    mode = "CPU clock per thread" if clocked else "busy samples"
    lines = [f"# Arx self-profile · {time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime())} UTC · {wall:.0f} s",
             f"# python {sys.version.split()[0]} · pid {os.getpid()} · sampling {hz} Hz · {mode}",
             "",
             f"process CPU      {pct(own):6.3f} % of one core (the profiler itself: {pct(prof_ticks):.3f} %;"
             f" without it: {pct(own - prof_ticks):.3f} %)",
             f"children CPU     {pct(kids):6.3f} % (programs Arx ran and reaped in the window)",
             f"total            {pct(own + kids - prof_ticks):6.3f} %",
             "", "## CPU by thread"]
    for name, ticks in per_thread:
        if ticks > 0:
            lines.append(f"  {pct(ticks):6.3f} %  {name}")
    lines += ["", f"## programs launched ({sum(spawns.values())} in {wall:.0f} s)"]
    for name, n in spawns.most_common(TOP):
        lines.append(f"  {n:5d}  {name}  ({60.0 * n / max(wall, 1):.1f}/min)")
        for (cname, where), m in callers.most_common():
            if cname == name:
                lines.append(f"           {m:4d}  from {where}")
    lines += ["", f"## state files written ({sum(writes.values())} in {wall:.0f} s; identical content is skipped "
                  "and not counted)"]
    for (name, where), n in writes.most_common(TOP):
        lines.append(f"  {n:5d}  {name}  ({60.0 * n / max(wall, 1):.1f}/min)  from {where}")
    if sections:
        lines += ["", "## exact CPU by section (ms of CPU · calls · ms per call; nested sections also count in "
                      "their parent)"]
        for label, (ns, calls) in sorted(sections.items(), key=lambda kv: -kv[1][0])[:TOP_CUMULATIVE]:
            lines.append(f"  {ns / 1e6:9.1f}  {calls:7d}  {ns / 1e6 / max(calls, 1):8.3f}  {label}")
    order = sorted(set(busy_samples) | set(unseen), key=lambda n: -(busy_samples[n] + unseen[n]))
    for name in order:
        if clocked:
            seen_ms, unseen_ms = busy_samples[name] / 1e6, unseen[name] / 1e6
            if seen_ms + unseen_ms < 0.5:
                continue
            lines += ["", f"## thread {name}: {seen_ms + unseen_ms:.1f} ms of CPU in {wall:.0f} s "
                          f"({100.0 * (seen_ms + unseen_ms) / 1e3 / max(wall, 1e-9):.3f} % of one core; "
                          f"{unseen_ms:.1f} ms in bursts shorter than a sample)",
                      "  where the CPU went (innermost function, ms):"]
            fmt = lambda v: f"{v / 1e6:9.1f}"  # noqa: E731
        else:
            if not busy_samples[name]:
                continue
            share = 100.0 * busy_samples[name] / max(1, total_samples[name])
            lines += ["", f"## thread {name}: {busy_samples[name]} busy samples of {total_samples[name]} "
                          f"({share:.1f} %)", "  where it was (innermost function):"]
            fmt = lambda v: f"{v:5d}"  # noqa: E731
        for fn, n in leaves[name].most_common(TOP):
            lines.append(f"    {fmt(n)}  {fn}")
        lines.append("  inside (cumulative, outermost first):")
        for fn, n in samples[name].most_common(TOP_CUMULATIVE):
            lines.append(f"    {fmt(n)}  {fn}")
    return "\n".join(lines) + "\n"


# ── memoria ─────────────────────────────────────────────
# `arx profile --memory`: qué crece dentro del proceso, por línea de código. tracemalloc se enciende al empezar (si no
# lo estaba ya, p. ej. con PYTHONTRACEMALLOC en un laboratorio) y solo ve lo reservado desde entonces: justo lo que
# crece. Al final: la diferencia por línea y por pila entre la primera y la última instantánea, los objetos de cada
# tipo que hay de más (gc), los hilos por nombre y la memoria del proceso y de su cgroup a cada minuto. Cuesta memoria
# mientras dura (las pilas de lo reservado): por eso tiene su propio tope de tiempo y se apaga al acabar.
MEMORY_MAX_SECONDS = 4 * 3600
MEMORY_FRAMES = 12
MEMORY_TOP = 40
MEMORY_TRACES = 12


def _status_kb() -> dict[str, int]:
    out = {}
    try:
        with open("/proc/self/status", newline="\n") as f:
            for line in f:
                key, _sep, rest = line.partition(":")
                if key in ("VmRSS", "RssAnon", "RssFile", "VmHWM", "Threads"):
                    out[key] = int(rest.split()[0])
    except (OSError, ValueError, IndexError):
        pass
    return out


def _type_counts() -> collections.Counter:
    import gc
    c: collections.Counter = collections.Counter()
    for o in gc.get_objects():
        c[type(o).__qualname__] += 1
    return c


def _mem_line(t0: float) -> str:
    import tracemalloc
    from arx.modules import vitals
    st, own = _status_kb(), vitals.own_memory()
    traced = tracemalloc.get_traced_memory()[0] >> 10 if tracemalloc.is_tracing() else 0
    cg = (f" · cgroup anon {own['anon'] >> 20} MiB file {own['file'] >> 20} MiB"
          if own.get("anon") is not None else "")
    return (f"  +{int(_clock() - t0):>6} s  rss {st.get('VmRSS', 0) >> 10} MiB  anon {st.get('RssAnon', 0) >> 10} MiB"
            f"  traced {traced >> 10} MiB  threads {st.get('Threads', 0)}{cg}")


def _mallinfo() -> dict | None:
    """Lo que glibc tiene en sus arenas (mallinfo2, glibc ≥ 2.33): reservado, en uso, libre y en mmap."""
    import ctypes
    from arx.modules import vitals
    lib = vitals._glibc()
    if lib is None or not hasattr(lib, "mallinfo2"):
        return None

    class _MI(ctypes.Structure):
        _fields_ = [(n, ctypes.c_size_t) for n in ("arena", "ordblks", "smblks", "hblks", "hblkhd", "usmblks",
                                                     "fsmblks", "uordblks", "fordblks", "keepcost")]
    try:
        lib.mallinfo2.restype = _MI
        mi = lib.mallinfo2()
    except (OSError, AttributeError, ctypes.ArgumentError):
        return None
    return {"heap": mi.arena, "in_use": mi.uordblks, "free": mi.fordblks, "mmapped": mi.hblkhd}


def _mallinfo_line(mi: dict | None) -> str:
    if not mi:
        return "  glibc: sin mallinfo2"
    return (f"  glibc: arenas {mi['heap'] >> 20} MiB (en uso {mi['in_use'] >> 20} MiB, libre {mi['free'] >> 20} MiB)"
            f" · mmap {mi['mmapped'] >> 20} MiB")


def measure_memory(seconds: int, frames: int = MEMORY_FRAMES, step_s: float = 60.0) -> str:
    """Mide `seconds` y devuelve el informe de qué memoria creció."""
    import gc
    import tracemalloc
    started = not tracemalloc.is_tracing()
    if started:
        tracemalloc.start(frames)
    try:
        gc.collect()
        types0, snap0 = _type_counts(), tracemalloc.take_snapshot()
        # la ventana empieza con la foto de partida ya tomada: en un proceso con muchos objetos vivos, recogerlos y
        # contarlos lleva segundos, y contados dentro la medida quedaba más corta que lo pedido (o sin ningún paso)
        t0 = _clock()
        curve = [_mem_line(t0)]
        end = t0 + seconds
        while _clock() < end:
            _sleep(max(0.0, min(step_s, end - _clock())))
            curve.append(_mem_line(t0))
        gc.collect()
        types1, snap1 = _type_counts(), tracemalloc.take_snapshot()
        names = collections.Counter(t.name.rstrip("0123456789-_") or t.name for t in threading.enumerate())
        garbage = len(gc.garbage)
        overhead = tracemalloc.get_tracemalloc_memory()
    finally:
        if started:
            tracemalloc.stop()
    from arx.modules import vitals
    mi_before = _mallinfo()
    released = vitals.trim_malloc(force=True)
    mi_after = _mallinfo()
    flt = (tracemalloc.Filter(False, tracemalloc.__file__), tracemalloc.Filter(False, __file__))
    snap0, snap1 = snap0.filter_traces(flt), snap1.filter_traces(flt)
    by_line = snap1.compare_to(snap0, "lineno")
    by_tb = snap1.compare_to(snap0, "traceback")
    grew = sum(d.size_diff for d in by_line)
    lines = [f"Arx · memoria durante {seconds} s (tracemalloc, {frames} marcos{'' if started else ', ya encendido'})",
             f"  crecimiento trazado: {grew / 1048576:+.2f} MiB en {sum(d.count_diff for d in by_line):+d} bloques"
             f" · gc.garbage {garbage} · lo que costó tracemalloc: {overhead >> 20} MiB",
             _mallinfo_line(mi_before),
             f"  malloc_trim al acabar: {(released or 0) >> 20} MiB devueltos al sistema", _mallinfo_line(mi_after),
             "", "Memoria a cada paso:", *curve, "",
             f"Lo que más creció, por línea (top {MEMORY_TOP}):"]
    for d in by_line[:MEMORY_TOP]:
        fr = d.traceback[0]
        lines.append(f"  {d.size_diff / 1024:+10.1f} KiB {d.count_diff:+8d} bloques  ({d.size / 1024:.1f} KiB)  "
                     f"{_short(fr.filename)}:{fr.lineno}")
    lines += ["", f"Las pilas que más crecieron (top {MEMORY_TRACES}):"]
    for d in by_tb[:MEMORY_TRACES]:
        lines.append(f"  {d.size_diff / 1024:+10.1f} KiB {d.count_diff:+8d} bloques")
        for fr in list(d.traceback)[-8:]:
            lines.append(f"      {_short(fr.filename)}:{fr.lineno}")
    diff = sorted(((types1[k] - types0.get(k, 0), k) for k in types1), reverse=True)
    lines += ["", "Objetos de más, por tipo (gc):"]
    lines += [f"  {n:+9d}  {k}  ({types1[k]})" for n, k in diff[:25] if n > 0]
    lines += ["", "Hilos vivos al acabar: " + ", ".join(f"{k}×{v}" for k, v in names.most_common())]
    return "\n".join(lines) + "\n"


def _short(path: str) -> str:
    """De la ruta, lo que dice el módulo (arx/modules/x.py, o el de la biblioteca estándar): nada del host."""
    path = str(path)
    i = path.rfind("/arx/")
    if i >= 0:
        return path[i + 1:]
    return "/".join(path.split("/")[-2:])


def last_report(gate: bool = False) -> tuple[str | None, str | None]:
    """(texto del último informe, error) para `arx profile`."""
    meta = config.read_json(_path(_names(gate)[2]), {}) or {}
    if meta.get("error"):
        return None, meta["error"]
    try:
        with open(meta.get("file", ""), encoding="utf-8", newline="\n") as f:
            return f.read(), None
    except OSError:
        return None, None


SYSTEMCTL_TIMEOUT_S = 15


def run_cli(seconds: int, wait: bool = True, gate: bool = False, memory: bool = False) -> int:
    from arx.i18n import tr
    if memory and gate:
        print(tr("the memory profile is for the guard only: the gate keeps its memory locked and answers the kernel"))
        return 2
    if not (hasattr(os, "geteuid") and os.geteuid() == 0):
        print(tr("arx profile needs root (it reads Arx's state)"))
        return 2
    unit = "arx-gate" if gate else "arx"
    try:
        active = runcmd.run(["systemctl", "is-active", "--quiet", unit], check=False,
                            timeout=SYSTEMCTL_TIMEOUT_S).returncode == 0
    except subprocess.TimeoutExpired:
        print(tr("systemctl did not answer in {s} s: try again", s=SYSTEMCTL_TIMEOUT_S))
        return 1
    except OSError as e:
        print(tr("could not run systemctl: {e}", e=e))
        return 1
    if not active:
        print(tr("the gate (arx-gate.service) is not running: there is nothing to profile") if gate else
              tr("the guard (arx.service) is not running: there is nothing to profile"))
        return 1
    last = _names(gate)[2]
    before = (config.read_json(_path(last), {}) or {}).get("at", 0)
    req = request(seconds, gate=gate, memory=memory)
    print(tr("profile requested for {s} s: the gate starts it within 2 s", s=req["seconds"]) if gate else
          tr("profile requested for {s} s: the guard starts it at its next sweep (30 s at most)", s=req["seconds"]))
    if not wait:
        return 0
    deadline = time.time() + req["seconds"] + 120
    while time.time() < deadline:
        time.sleep(5)
        meta = config.read_json(_path(last), {}) or {}
        if meta.get("at", 0) > before:
            text, err = last_report(gate)
            if err:
                print(tr("the profile failed: {e}", e=err))
                return 1
            print(text or "")
            print(tr("saved in {path}", path=meta.get("file", "?")))
            return 0
    print(tr("no report yet: look later with  arx profile --last"))
    return 1


def print_last(gate: bool = False) -> int:
    from arx.i18n import tr
    text, err = last_report(gate)
    if err:
        print(tr("the profile failed: {e}", e=err))
        return 1
    if not text:
        print(tr("there is no profile yet:  sudo arx profile --seconds 300"))
        return 1
    print(text)
    return 0
