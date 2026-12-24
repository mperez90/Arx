"""Arx · coreguard: la memoria del núcleo y el código que entra en él, también mientras el gate se reinicia.

Con la autoprotección puesta, leer la memoria del núcleo, cargar código en él e hibernar piden la ventana de una cuenta
(sudo arx protect modules unlock --minutes 10). Quién pide qué lo deciden kshield y modguard, que viven en el gate y saben
de qué sesión es la ventana. Aquí va lo mismo en el conjunto fijado (bpflsm.SEC_PROGRAMS), que sigue puesto sin él:

  · leer la memoria del núcleo por /proc/kcore, y la física por /dev/mem y /dev/port;
  · preparar otro núcleo con kexec (el de volcado de kdump, solo a una sesión) e hibernar;

y lo que solo se decide aquí:

  · cargar un módulo sin una firma que el núcleo acepte, también si lo pide un servicio o el propio núcleo;
  · leer el swap, o el dispositivo del que el servidor se reanuda, también en la sesión de quien administra.

Con cualquier ventana abierta pasa todo (de quién es la ventana lo miran los otros dos), y también lo hacen el gate y el
guardián registrados y cualquiera con el conjunto vacante. Los ejecutables que kshield exceptúa pasan en un servicio; en una
sesión, solo para el swap. Qué se niega y a quién va en el mapa `core`; los ejecutables, en `coreok`; los dispositivos de
swap, en `swaps`.

Lo que el servidor ya usaba al activar la autoprotección se queda como estaba: los módulos sin esa firma, e hibernar si ya
lo había hecho. Lo aprende el gate una vez y lo guarda en su estado sellado. Después, los módulos solo entran con una ventana
abierta, e hibernar lo cambia una cuenta (arx protect hibernate).
"""
from __future__ import annotations

import os
import re
import struct
import threading
import time

from arx import fswalk, runcmd
from arx.i18n import tr
from arx.modules import bpflsm as b
from arx.modules import vitals

CORE_MARK = 235                 # en `tries`: algo de lo de arriba; el destino es su código, y con WIDE, lo que se dejó pasar
WIDE = 1 << 32
KCORE, DEVMEM, MODULE, KEXEC, HIBERNATE, SWAP, CRASH = 1, 2, 3, 4, 5, 6, 7      # CRASH: el núcleo de volcado
NAMES = {KCORE: "kcore", DEVMEM: "devmem", MODULE: "module", KEXEC: "kexec", HIBERNATE: "hibernate", SWAP: "swap",
         CRASH: "kdump"}
# qué se hace con cada código (el primer campo de su valor en `core`)
# negarlo a una sesión, a lo demás, sin contarlo; contar lo que pasa; y si a una sesión también le valen los de `coreok`
SESSIONS, OTHERS, QUIET, TELL, TOOLS = 1, 2, 4, 8, 16
MAX_RULES, MAX_OK, MAX_SWAPS = 8, 128, 64
MAPS = ("core", "coreok", "swaps")
HOOKS = {"core": "bpf_lsm_locked_down", "kread": "bpf_lsm_kernel_read_file", "kload": "bpf_lsm_kernel_load_data",
         "swap": "bpf_lsm_file_open"}
REASONS = {"LOCKDOWN_KCORE": KCORE, "LOCKDOWN_DEV_MEM": DEVMEM, "LOCKDOWN_MODULE_SIGNATURE": MODULE,
           "LOCKDOWN_HIBERNATION": HIBERNATE}
S_SWAPFILE, S_IFMT, S_IFBLK, FMODE_READ = 1 << 8, 0o170000, 0o060000, 0x1

LOOK_S = 60
SLACK_NS = 500_000_000
LAPTOPS = (8, 9, 10, 11, 14, 30, 31, 32)        # chassis_type de SMBIOS: los que systemd llama portátil, tableta o convertible
CHASSIS = "/sys/class/dmi/id/chassis_type"
CAN_HIBERNATE = "/sys/power/disk"
RESUME, RESUME_OFFSET = "/sys/power/resume", "/sys/power/resume_offset"
HIBERNATE_UNITS = ("systemd-hibernate.service", "systemd-hybrid-sleep.service", "systemd-suspend-then-hibernate.service")
MODULE_FILE = re.compile(r"^(.+)\.ko(\.(xz|zst|gz))?$")
MAX_MODULES = 32


# ── los programas ────────────────────────────────────────────────────────────
def needs(btf) -> tuple[dict, dict]:
    """(lo que hace falta para cada gancho, lo demás que usan si este núcleo lo tiene)."""
    from arx.modules import kshield, modguard
    m, typed = btf.member, hasattr(btf, "types")
    reasons = kshield.enum_values(btf, "lockdown_reason") if typed else {}
    known = {name: reasons[name] for name in REASONS if name in reasons}
    return ({"core": {"reasons": known or None},
             "swap": {"f_mode": m("file", "f_mode"), "i_flags": m("inode", "i_flags"), "i_mode": m("inode", "i_mode"),
                      "i_rdev": m("inode", "i_rdev")}},
            {"loginuid": m("task_struct", "loginuid"), "mm": m("task_struct", "mm"),
             "exe_file": m("mm_struct", "exe_file"), "kexec_regs": modguard.kexec_regs(btf) if typed else None})


def _judge(off: dict, m: dict) -> list:
    """r8 = el código de lo que se pide: pasa o se niega según `core`, quién lo pide y la ventana. r7 = hasta cuándo dura la
    ventana de ese código; r9 = qué se hace con él."""
    # «sin sesión» es 0xFFFFFFFF: (x + 1) mod 2^32 == 0
    session = [] if off.get("loginuid") is None else [
        b.ldx_w(1, 6, off["loginuid"]), b.add_imm(1, 1), b.lsh_imm(1, 32), b.rsh_imm(1, 32), ("jeq_imm", 1, 0, "other"),
        b.mov_reg(1, 9), b.and_imm(1, SESSIONS), ("jeq_imm", 1, 0, "passes"),
        b.mov_reg(1, 9), b.and_imm(1, TOOLS), ("jne_imm", 1, 0, "listed"), ("ja", "refuse"),
        "other"]
    listed = [*(["listed"] if session else []), *([] if off.get("mm") is None or off.get("exe_file") is None else [
        *b._exe_in(off, 6, m["coreok"], "refuse"),
        b.ldx_w(1, 0, 0), b.mov_imm(2, 1), b.lsh_reg(2, 8), b.insn(0x5F, 1, 2), ("jne_imm", 1, 0, "allow")])]
    return [
        b.stx_w(10, 8, -60), b.ld_map_fd(1, m["core"]), b.mov_reg(2, 10), b.add_imm(2, -60), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        b.ldx_w(9, 0, 0), b.ldx_dw(7, 0, 8), ("jeq_imm", 9, 0, "allow"),
        *b._sec_vacant(m["occupied"], "allow"),
        *b._sec_who(off, m["who"], (b.ROLE_GATE, b.ROLE_GUARD), "allow"),       # [r10-16] = quién lo pide
        # pid 1 abre el swap al montarlo y al quitarlo, sin ejecutar nada
        ("jne_imm", 8, SWAP, "asker"), b.ldx_w(1, 10, -16), ("jeq_imm", 1, 1, "allow"), "asker",
        b.call(b.HELPER_KTIME), ("jgt_reg", 7, 0, "allow"),
        b.call(b.HELPER_CURRENT_TASK_BTF), b.mov_reg(6, 0),
        *session,
        b.mov_reg(1, 9), b.and_imm(1, OTHERS), ("jeq_imm", 1, 0, "passes"),
        *listed, ("ja", "refuse"),
        "passes",
        b.mov_reg(1, 9), b.and_imm(1, TELL), ("jeq_imm", 1, 0, "allow"),
        b.mov_imm(1, 1), b.lsh_imm(1, 32), b.or_reg(8, 1), b.mov_imm(9, 0), ("ja", "note"),
        "refuse",
        b.mov_reg(1, 9), b.and_imm(1, QUIET), ("jne_imm", 1, 0, "eperm"), b.mov_imm(9, 1),
        "note",
        b.mov_imm(7, CORE_MARK), *b._note_try(m["tries"], -16, label=None),
        ("jeq_imm", 9, 0, "allow"),
        "eperm", b.mov_imm(0, -b.EPERM), b.exit_(),
        "allow", b.mov_imm(0, 0), b.exit_()]


def _arg(n: int) -> list:
    """r1 = el argumento `n` del gancho, de 32 bits."""
    return [b.ldx_dw(1, 1, 8 * n), b.lsh_imm(1, 32), b.rsh_imm(1, 32)]


def _without_maps(m: dict) -> bool:
    return any(m.get(n) is None for n in MAPS)


def _nothing() -> bytes:
    return b.assemble([b.mov_imm(0, 0), b.exit_()])      # un conjunto de antes, que aún no tiene esos mapas


def reason_program(off: dict, m: dict) -> bytes:
    """locked_down(what): las razones salen del BTF de este núcleo (su número cambia entre versiones)."""
    if _without_maps(m):
        return _nothing()
    out = _arg(0)
    for name, number in off["reasons"].items():
        out += [b.mov_imm(8, REASONS[name]), ("jeq_imm", 1, number, "asked")]
    return b.assemble([*out, ("ja", "allow"), "asked", *_judge(off, m)])


def _kexec_kind(regs: dict | None) -> list:
    """r8 = KEXEC, o CRASH si las banderas de la propia llamada dicen que es el núcleo de volcado. Sin poder leerlas
    (`regs`: modguard.kexec_regs), CRASH. Descargar uno no mete código en el núcleo: pasa."""
    from arx.modules import modguard as mg
    if regs is None:
        return [b.mov_imm(8, CRASH)]
    return [
        b.mov_imm(8, KEXEC),
        b.call(b.HELPER_CURRENT_TASK_BTF), b.mov_reg(1, 0), b.call(mg.HELPER_TASK_PT_REGS), ("jeq_imm", 0, 0, "typed"),
        (b.ldx_w if regs["nr_size"] == 4 else b.ldx_dw)(2, 0, regs["nr"]),
        ("jeq_imm", 2, regs["file_nr"], "byfile"), ("jne_imm", 2, regs["load_nr"], "typed"),
        b.ldx_dw(2, 0, regs["load_segs"]), ("jeq_imm", 2, 0, "allow"),
        b.ldx_dw(2, 0, regs["load_flags"]), b.and_imm(2, mg.KEXEC_ON_CRASH), ("jne_imm", 2, 0, "crash"), ("ja", "typed"),
        "byfile", b.ldx_dw(2, 0, regs["file_flags"]), b.and_imm(2, mg.KEXEC_FILE_ON_CRASH), ("jeq_imm", 2, 0, "typed"),
        "crash", b.mov_imm(8, CRASH),
        "typed"]


def _kexec_program(off: dict, m: dict, arg: int) -> bytes:
    if _without_maps(m):
        return _nothing()
    from arx.modules import modguard as mg
    return b.assemble([*_arg(arg), ("jeq_imm", 1, mg.READING_KEXEC_IMAGE, "asked"),
                       ("jne_imm", 1, mg.READING_KEXEC_INITRAMFS, "allow"), "asked",
                       *_kexec_kind(off.get("kexec_regs")), *_judge(off, m)])


def read_program(off: dict, m: dict) -> bytes:
    """kernel_read_file(file, id, contents): kexec_file_load, con el núcleo o su initramfs."""
    return _kexec_program(off, m, 1)


def load_program(off: dict, m: dict) -> bytes:
    """kernel_load_data(id, contents): kexec_load."""
    return _kexec_program(off, m, 0)


def swap_program(off: dict, m: dict) -> bytes:
    """file_open: abrir para leer un fichero de swap en uso o un dispositivo de `swaps`."""
    if _without_maps(m):
        return _nothing()
    return b.assemble([
        b.ldx_dw(6, 1, 0),
        b.ldx_w(1, 6, off["f_mode"]), b.and_imm(1, FMODE_READ), ("jeq_imm", 1, 0, "allow"),
        b.ldx_dw(6, 6, off["f_inode"]),
        b.mov_imm(8, SWAP),
        b.ldx_w(1, 6, off["i_flags"]), b.and_imm(1, S_SWAPFILE), ("jne_imm", 1, 0, "asked"),
        b.insn(0x69, 1, 6, off["i_mode"]), b.and_imm(1, S_IFMT), ("jne_imm", 1, S_IFBLK, "allow"),
        b.ldx_w(1, 6, off["i_rdev"]), b.stx_w(10, 1, -60),
        b.ld_map_fd(1, m["swaps"]), b.mov_reg(2, 10), b.add_imm(2, -60), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        "asked", *_judge(off, m)])


# ── lo que este servidor ya usa ──────────────────────────────────────────────
def _text(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            return f.read(65536)
    except OSError:
        return ""


def foreign_modules(root: str = "/") -> list[str]:
    """Los módulos sin una firma que este núcleo acepte: los cargados (la marca E de su `taint`) y los de otros que hay para
    él en el disco y no están cargados con una buena."""
    from arx.modules import modguard
    sysdir, release = os.path.join(root, "sys/module"), os.uname().release
    loaded, bad = set(), set()
    try:
        names = os.listdir(sysdir)
    except OSError:
        names = []
    for name in names:
        taint = os.path.join(sysdir, name, "taint")
        if os.path.exists(taint):
            (bad if "E" in _text(taint) else loaded).add(name)
    there = set()
    for d in modguard.THIRD_PARTY_DIRS:
        for _dir, _dirs, files in fswalk.tree(os.path.join(root, "lib/modules", release, d)):
            there |= {found[1].replace("-", "_") for f in files if (found := MODULE_FILE.match(f))}
    return sorted(bad | there - loaded)[:MAX_MODULES]


def laptop() -> bool:
    kind = _text(CHASSIS).strip()
    return kind.isdigit() and int(kind) in LAPTOPS


def can_hibernate() -> bool:
    """¿Está hecho este núcleo para hibernar? Sin leer nada: leer /sys/power/state ya es preguntarle si puede ahora."""
    return os.path.exists(CAN_HIBERNATE)


_journal: dict = {"got": None, "thread": None}


def hibernated() -> bool | None:
    """En el guardián: ¿ha hibernado este servidor alguna vez, según su diario? Se pregunta una vez, en su hilo; None
    mientras no se sabe."""
    if not can_hibernate():
        return False
    if _journal["got"] is None and _journal["thread"] is None:
        def go() -> None:
            _journal["got"] = _in_journal()
        _journal["thread"] = t = threading.Thread(target=go, name="arx-hibernated", daemon=True)
        t.start()
    return _journal["got"]


def _in_journal() -> bool:
    if runcmd.tool("journalctl") is None:
        return False
    try:
        r = runcmd.run(["journalctl", "--no-pager", "-q", "-o", "cat", "-n", "1",
                        *[f"--unit={u}" for u in HIBERNATE_UNITS]], timeout=120, capture_output=True, text=True)
    except (OSError, ValueError, runcmd.subprocess.SubprocessError) as e:
        vitals.swallowed("coreguard._in_journal", e)
        return False
    return bool((r.stdout or "").strip())


def wanted(cfg: dict | None) -> bool:
    """Lo que se contestó en setup: ¿puede hibernar sin ventana? Vale al activar la autoprotección, y no después."""
    k = (cfg or {}).get("kernel")
    return isinstance(k, dict) and k.get("hibernate") == "allow"


# por qué puede hibernar sin ventana: ya lo hacía, o lo aceptó una cuenta. En la base, "" es que no, y None, que el guardián
# aún no ha dicho si lo hacía (y mientras, puede)
HIBERNATES = ("used", "accepted")


def clean_base(d) -> dict | None:
    """La base guardada, si es de las que escribe CoreGuard."""
    if not isinstance(d, dict) or not isinstance(d.get("modules"), list):
        return None
    at = d.get("at")
    return {"modules": sorted({str(n)[:64] for n in d["modules"]})[:MAX_MODULES],
            "hibernate": d.get("hibernate") if d.get("hibernate") in (None, *HIBERNATES) else "",
            "at": at if isinstance(at, int) else 0}


def rules(base: dict, strict_devmem: bool | None, memory: bool = True, code: bool = True) -> dict[int, int]:
    """{código: qué se hace}. `memory` y `code`: kernel.guard y modules.guard están en «enforce». Con CONFIG_STRICT_DEVMEM,
    /dev/mem no da la memoria: a un servicio lo juzga kshield. El núcleo de volcado de un servicio lo comprueba kdumpid."""
    out = {}
    if memory:
        out = {KCORE: SESSIONS | OTHERS, DEVMEM: SESSIONS | OTHERS if strict_devmem is False else SESSIONS,
               HIBERNATE: 0 if base["hibernate"] != "" else SESSIONS | OTHERS | QUIET, SWAP: SESSIONS | OTHERS | TOOLS}
    if code:
        out |= {MODULE: SESSIONS | TELL if base["modules"] else SESSIONS | OTHERS, KEXEC: SESSIONS | OTHERS,
                CRASH: SESSIONS | TELL}
    return out


def file_ids(paths) -> dict[str, bytes]:
    """{ruta: su clave en `coreok`} (dispositivo, inodo y generación)."""
    from arx.modules import tpmusers
    out = {}
    for p in paths:
        got, dev = tpmusers._ident(p), tpmusers.kernel_dev_of(p)
        if got is not None and dev is not None:
            out[p] = b.file_key(dev, got[0], got[1])
    return out


def allowed(learned: dict | None) -> dict[bytes, int]:
    """{ejecutable: un bit por cada código que se le deja}: los que kshield exceptúa, con lo aprendido o aceptado."""
    from arx.modules import kshield
    want = {}
    for p, bits in kshield.exempt_paths(learned).items():
        got = sum(1 << code for bit, code in ((kshield.X_KCORE, KCORE), (kshield.X_DEVMEM, DEVMEM), (kshield.X_SWAP, SWAP))
                  if bits & bit)
        if got:
            want[p] = got
    out: dict[bytes, int] = {}
    for p, key in list(file_ids(want).items())[:MAX_OK]:
        out[key] = out.get(key, 0) | want[p]
    return out


def swap_ids() -> set[int]:
    """Los dispositivos en uso como swap y aquel del que se reanuda, si es un swap (sin desplazamiento: con él, lo que hay
    en ese dispositivo es un sistema de ficheros)."""
    from arx.modules import kguard, kshield
    out = set(kshield.swap_devices())
    major, _, minor = _text(RESUME).strip().partition(":")
    if major.isdigit() and minor.isdigit() and int(major) and (_text(RESUME_OFFSET).strip() or "0") == "0":
        out.add(kguard.kernel_dev(int(major), int(minor)))
    return out


# ── el del gate ──────────────────────────────────────────────────────────────
class CoreGuard:
    """Lo que el gate les dice a esos programas, y la base de este servidor."""

    def __init__(self):
        self.told: bool | None = None           # lo que dijo el guardián: ¿ha hibernado?
        self.at: float | None = None
        self.window = False
        self.base: dict | None = None           # la que está en vigor (la guardada o, sin ella, lo de ahora)
        self.until = 0                         # hasta cuándo dura la ventana (en ns del reloj del núcleo)
        self.sec = None                         # el conjunto cuyos mapas se leyeron
        self.have: dict[str, dict[bytes, bytes]] = {}
        self._want: dict | None = None

    def due(self, now: float, window: bool) -> bool:
        return self.at is None or window != self.window or now - self.at >= LOOK_S or \
            self.told is not None and self.base is not None and self.base["hibernate"] is None

    def look(self, had: dict | None, now: float, window: bool, trusted: bool, wish: bool = False) -> tuple[dict | None, dict]:
        """(la base que hay que guardar, lo que entra ahora en ella). `trusted`: ¿está comprobado el estado guardado del gate?
        Mientras no lo esté no se guarda nada: vale lo que este gate vio al empezar. `wish`: lo contestado en setup. Los
        módulos nuevos entran con una ventana abierta o que se acaba de cerrar; hibernar, por hibernation()."""
        learning = window or self.window
        self.at, self.window = now, window
        how = "accepted" if wish else None if self.told is None else "used" if self.told else ""
        if had is None and (trusted or self.base is None):
            self.base = {"modules": foreign_modules(), "hibernate": how, "at": int(time.time())}
            return (self.base, {k: self.base[k] for k in ("modules", "hibernate") if self.base[k]}) if trusted else (None, {})
        was, added = had if had is not None else self.base, {}
        if learning and (new := [n for n in foreign_modules() if n not in was["modules"]]):
            added["modules"] = new
        if was["hibernate"] is None and how is not None:
            added["hibernate"] = how
        self.base = was
        if added:
            self.base = {"modules": sorted({*was["modules"], *added.get("modules", ())})[:MAX_MODULES],
                         "hibernate": added.get("hibernate", was["hibernate"]), "at": int(time.time())}
        return (self.base, {k: v for k, v in added.items() if v}) if had is not None else (None, {})

    def hibernates(self) -> bool:
        """¿Puede hibernar este servidor sin ventana? Mientras no se sepa, sí."""
        return self.base is None or self.base["hibernate"] != ""

    def prepare(self, learned: dict | None, memory: bool = True, code: bool = True) -> None:
        """Lo que va en los mapas con la base en vigor."""
        if self.base is None:
            return
        from arx.modules import kshield
        self._want = {"coreok": {k: struct.pack("<I", v) for k, v in allowed(learned).items()},
                      "swaps": {struct.pack("<I", d): struct.pack("<I", 1) for d in sorted(swap_ids())[:MAX_SWAPS]},
                      "core": {struct.pack("<I", c): f
                               for c, f in rules(self.base, kshield.strict_devmem(), memory, code).items()}}

    def open(self, *until_ns: int) -> None:
        """Hasta cuándo dura la ventana que acabe más tarde, en CLOCK_MONOTONIC de este proceso (0: no hay)."""
        last = max((0, *until_ns))
        until = max(0, last - b.timens_monotonic_offset_ns()) if last else 0
        if not until or abs(until - self.until) > SLACK_NS:       # el plazo se calcula de nuevo en cada vuelta
            self.until = until

    def _values(self) -> dict[str, dict[bytes, bytes]]:
        """Lo que tienen que llevar los mapas. Sin nada decidido aún (un gate que acaba de volver), lo que ya llevan, con la
        ventana de ahora."""
        want = self._want or {"coreok": dict(self.have["coreok"]), "swaps": dict(self.have["swaps"]),
                              "core": {k: struct.unpack_from("<I", v)[0] for k, v in self.have["core"].items()}}
        return {**want, "core": {k: struct.pack("<IIQ", f, 0, self.until) for k, f in want["core"].items()}}

    def apply(self, sec) -> bool:
        """Lo escribe en los mapas de ese conjunto. Los ejecutables que pasan van antes que lo que se niega."""
        if sec is None or _without_maps(getattr(sec, "fds", None) or {}):
            self.sec = None
            return False
        try:
            if self.sec is not sec:
                self.have = {name: b.map_items(sec.fds[name], *b.SEC_MAP_SPECS[name][:3]) for name in MAPS}
                self.sec = sec
            want = self._values()
            for name in ("coreok", "swaps", "core"):
                have, new = self.have[name], want[name]
                for k in [k for k in have if k not in new]:
                    b.map_delete(sec.fds[name], k)
                    del have[k]
                for k, v in new.items():
                    if have.get(k) != v:
                        b.map_update(sec.fds[name], k, v)
                        have[k] = v
        except OSError as e:
            vitals.swallowed("coreguard.CoreGuard.apply", e)
            self.sec = None                     # la vuelta siguiente lee otra vez lo que hay
            return False
        return True

    def flags(self) -> dict[int, int]:
        """{código: qué se hace} de lo que está escrito."""
        if self.sec is None:
            return {}
        return {struct.unpack("<I", k)[0]: struct.unpack_from("<I", v)[0] for k, v in self.have["core"].items()}

    def tells(self, e: dict) -> bool:
        """Una lectura del swap que kshield apuntó y dejó pasar: sin ventana, o la negó el programa de aquí, que ya lo dice, o
        es una de las herramientas de discos del sistema."""
        return e.get("hook") == "swapread" and not e.get("denied") and bool(self.flags().get(SWAP)) and \
            self.until <= time.monotonic_ns() - b.timens_monotonic_offset_ns()

    def missing(self) -> list[str]:
        """Los ganchos de este módulo que el conjunto no lleva."""
        return [hook for hook in HOOKS if self.sec is not None and self.sec.fds.get(f"l_{hook}") is None]

    def status(self) -> dict:
        return {"on": self.sec is not None, "rules": {NAMES[c]: f for c, f in sorted(self.flags().items()) if c in NAMES},
                "missing": self.missing(), "base": self.base,
                "ask": can_hibernate() and laptop() and not self.hibernates()}


# ── lo que ve la persona ─────────────────────────────────────────────────────
def _asked(code: int) -> tuple[str, str]:
    """(qué se pidió, cómo hacerlo)."""
    window = tr("if it was you: sudo arx protect modules unlock --minutes 10, and do it again")
    return {
        KCORE: (tr("read the kernel's memory (/proc/kcore)"), window),
        DEVMEM: (tr("open the physical memory (/dev/mem or /dev/port)"), window),
        SWAP: (tr("read the swap"), tr("the swap holds parts of the memory of every process. A backup leaves the swap file out; "
                                       "if it was you: sudo arx protect modules unlock --minutes 10, and do it again")),
        MODULE: (tr("load a kernel module without a signature this kernel accepts"),
                 tr("if this server needs it (a driver built here): sudo arx protect modules unlock --minutes 10, load it, and "
                    "Arx keeps such modules for this server")),
        KEXEC: (tr("prepare another kernel with kexec"), window),
        CRASH: (tr("load a crash kernel (kdump)"), window)}.get(code, ("?", window))


KINDS = {MODULE: "kernel_code_denied", KEXEC: "kernel_code_denied", CRASH: "kernel_code_denied"}


def denied_finding(e: dict) -> dict:
    """El hallazgo de un intento con CORE_MARK (`self_denied`): lo que se negó o, con WIDE, lo que se dejó pasar."""
    from arx.modules import kshield
    at = int(e.get("target") or 0)
    code, exe = at & 0xFFFFFFFF, e.get("exe")
    what, how = _asked(code)
    who = {"comm": e.get("comm") or "?", "pid": e.get("sender"), "uid": "?" if e.get("uid") is None else e["uid"],
           "what": what, "n": e.get("n")}
    out = {"target": {"pid": e.get("sender"), "exe": exe, "comm": e.get("comm"), "uid": e.get("uid")},
           "fp_key": f"coreguard|{NAMES.get(code, code)}|{exe}"}
    if at >= WIDE:
        return {**out, "kind": "kernel_code_load", "sev": "info", "fp_key": out["fp_key"] + "|told",
                "detail": tr("{comm} (pid {pid}, uid {uid}) asked the kernel to {what} ({n} time(s))",
                             comm=who["comm"], pid=who["pid"], uid=who["uid"], what=what, n=who["n"]),
                "why": tr("it happened while Arx's gate was restarting, so nothing else looked at it")}
    item = kshield._exempt_item(e, "service", kshield.X_SWAP) if code == SWAP and e.get("session") is False else {}
    return {**out, **item, "kind": KINDS.get(code, "memory_access"), "sev": "med" if code == SWAP else "high",
            "detail": tr("the kernel stopped {comm} (pid {pid}, uid {uid}) when it tried to {what} ({n} time(s))",
                         comm=who["comm"], pid=who["pid"], uid=who["uid"], what=what, n=who["n"]),
            "why": how}


def hibernation(base: dict | None, allow: bool) -> dict | None:
    """La base, con lo que decide una cuenta sobre hibernar sin ventana. None si aún no hay ninguna guardada."""
    return {**base, "hibernate": "accepted" if allow else "", "at": int(time.time())} if base is not None else None


def _uses(base: dict) -> list[str]:
    out = []
    if base.get("modules"):
        out.append(tr("modules without a signature this kernel accepts ({names})", names=", ".join(base["modules"][:8])))
    if base.get("hibernate"):
        out.append(tr("hibernation"))
    return out


def learned_finding(e: dict) -> dict:
    """El hallazgo de `self_host_core`: lo que entró en la base de este servidor."""
    names = "; ".join(_uses(e.get("added") or {}))
    return {"kind": "self_tamper", "sev": "med" if e.get("later") else "info",
            "detail": tr("Arx lets this server keep using: {names}", names=names),
            "why": tr("it was in use while an Arx account had the window open") if e.get("later")
            else tr("it was already in use when self-protection was turned on"),
            "fp_key": f"self_tamper|host_core|{names}"}


def problems(st: dict | None) -> list[tuple[str, str]]:
    """[(gancho, por qué)] de los de este módulo que no están puestos, según el estado del gate (`coreguard`)."""
    got = (st or {}).get("coreguard")
    if not isinstance(got, dict) or not got.get("on"):
        return []
    return [(HOOKS[h].removeprefix("bpf_lsm_"), tr("this kernel does not take it")) for h in got.get("missing") or ()
            if h in HOOKS]


def status_lines(st: dict | None) -> list[str]:
    """Para `arx protect status`."""
    got = (st or {}).get("coreguard")
    if not isinstance(got, dict):
        return []
    out = [tr("  kernel memory  reading it or the swap, kexec and modules without a valid signature wait for a window, also "
              "while the gate restarts")] if got.get("on") and got.get("rules") else []
    uses = _uses(got.get("base") or {})
    if uses:
        out.append(tr("  in use here    {names}", names="; ".join(uses)))
    if got.get("ask"):
        out.append(tr("  hibernation    waits for a window; to let this computer hibernate by itself: sudo arx protect "
                      "hibernate allow"))
    return out + [tr("  kernel hook    ⚠ {hook} is not in use: {why}", hook=hook, why=why) for hook, why in problems(st)]
