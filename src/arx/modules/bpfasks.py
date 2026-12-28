"""0.1.3: qué programas carga en el núcleo cada servicio y cada imagen de contenedor.

Es otro poder por unidad (unitpowers), y lo que se aprende no es «carga programas», sino cuáles: su tipo, dónde se enganchan
y si leen la memoria del núcleo o escriben en la de un proceso. Con eso, un programa de vigilancia o de red sigue haciendo lo
suyo tras actualizarse, y uno que nunca lo hizo no empieza sin que se vea.

El núcleo entrega el programa ya comprobado en `bpf_prog` (tipo y enganche), pero no qué funciones usa; esas las pregunta
antes, una a una, en `locked_down`. Por eso son tres pasos en el mismo hilo: `bpf` abre una nota al empezar una carga,
`locked_down` anota ahí lo que se pide, y `bpf_prog` la cierra y decide.

De un contenedor cuenta la imagen y no su nombre, que cambia en cada arranque; el núcleo solo ve cgroups, así que el guardián
le dice de qué imagen es cada uno."""
from __future__ import annotations

import hashlib
import os
import re
import struct
import time

from arx.i18n import tr
from arx.modules import bpflsm as b
from arx.modules import rareasks

NAME = "bpfload"
HEAD = "prog:"
BOX = "image:"                       # cómo empieza la unidad de un elemento cuando es una imagen
NEW = "new"                          # «image:x|prog:new|bpfload»: aceptada; lo que cargue se aprende
IMAGES = "images"                    # en el mapa `powers`, el nombre bajo el que va todo lo de los contenedores
PROG_LOAD, OBJ_GET, GET_BY_ID = 5, 7, 13                     # órdenes de bpf(): las tres que dan un descriptor de un programa
LOADING, READS, WRITES, CHANGES = 1 << 63, 1, 2, 4                       # la nota de un hilo
SOCKET_FILTER, CGROUP_SKB, CGROUP_DEVICE, CGROUP_ADDR, TRACING, STRUCT_OPS, EXT, LSM = 1, 8, 15, 18, 26, 27, 28, 29
HELPER_STORAGE_GET = 156             # bpf_task_storage_get
FUNC_LEN = 40                        # lo que se guarda del nombre de la función a la que se engancha (con su cero)
LEVELS = 8                           # hasta qué nivel de cgroup se busca el contenedor
OFFSETS = ("prog_type", "prog_attach", "prog_len", "prog_aux", "aux_func")
_TEXT_RE = re.compile(r"(\d{1,3}):(\d{1,3}):(-|(?=[rwo])r?w?o?):([A-Za-z0-9_.$]{0,39})")
_HOW = {n: "".join(c for bit, c in ((READS, "r"), (WRITES, "w"), (CHANGES, "o")) if n & bit) or "-" for n in range(8)}
MODIFY_RETURN = 26
# las funciones cuyo resultado decide algo: las de seguridad del núcleo y la entrada de una llamada al sistema
DECIDES = ("security_", "bpf_lsm_", "__x64_sys_", "__ia32_", "__arm64_sys_", "__se_sys_", "__do_sys_", "__sys_bpf")
# lo que systemd carga por las opciones de una unidad (IPAddress*, SocketBind*, RestrictNetworkInterfaces, RestrictFileSystems):
# quien carga uno (un contenedor con systemd dentro) carga cualquiera de ellos cuando se instala otro servicio
SYSTEMD = ("8:0:-:", "8:1:-:", "18:8:-:", "18:9:-:", "29:27:-:bpf_lsm_file_open", "29:27:r:bpf_lsm_file_open")
DAYS = rareasks.DAYS                 # lo que se observa una imagen nueva
AGAIN_S = 86400.0                    # tras una actualización (del programa, de la imagen o del núcleo), lo que se vuelve a aprender
WHOLE_S = 180.0                      # un contenedor que lleva esto en marcha terminó de arrancar
SWEEP_S = 30.0
BOXES_MAX, DIRS_MAX, DEPTH = 256, 4096, 8
IMAGES_MAX = 512
REFS_KEPT, REFS_MAX = 8, 32          # versiones que se recuerdan de una imagen: las que ya no están en marcha | todas
OFTEN = 4                            # con tantas versiones nuevas en DAYS, cambiar de versión es lo normal en ella
SEEN = "image-loads-seen.json"
_KIND_TEXT = {1: "socket_filter", 2: "kprobe", 3: "sched_cls", 4: "sched_act", 5: "tracepoint", 6: "xdp", 7: "perf_event",
              8: "cgroup_skb", 9: "cgroup_sock", 12: "sock_ops", 13: "sk_skb", 14: "sk_msg", 15: "cgroup_device",
              17: "raw_tracepoint", 18: "cgroup_sock_addr", 21: "sk_reuseport", 22: "flow_dissector", 23: "cgroup_sysctl",
              25: "cgroup_sockopt", 26: "tracing", 27: "struct_ops", 28: "ext", 29: "lsm", 30: "sk_lookup", 31: "syscall",
              32: "netfilter"}


def _up():
    from arx.modules import unitpowers
    return unitpowers


# ── la identidad de un programa ──────────────────────────────────────────────
def raw(text: str) -> bytes | None:
    """La identidad («tipo:enganche:qué usa:función»), como la escribe el programa del núcleo; None si no lo es."""
    m = _TEXT_RE.fullmatch(text)
    if m is None:
        return None
    how = next(n for n, t in _HOW.items() if t == m[3])
    return struct.pack("<IIQ", int(m[1]), int(m[2]), how) + m[4].encode().ljust(FUNC_LEN, b"\0")


def text_of(got: bytes) -> str:
    """Lo contrario; vacío si no es una identidad."""
    if len(got) != 16 + FUNC_LEN:
        return ""
    kind, attach, how = struct.unpack_from("<IIQ", got)
    text = f"{kind}:{attach}:{_HOW.get(how, '')}:{got[16:].split(bytes(1))[0].decode('ascii', 'replace')}"
    return text if raw(text) == got else ""


def value(text: str) -> int | None:
    got = raw(text)
    return None if got is None else rareasks.digest_raw(got)


def asked(what: str) -> str | None:
    """Lo cargado, de la parte central de un elemento; None si no es de este poder."""
    text = what[len(HEAD):] if what.startswith(HEAD) else ""
    return text if text == NEW or raw(text) is not None else None


def said(text: str) -> str:
    """Para decírselo a una persona."""
    m = _TEXT_RE.fullmatch(text)
    if m is None:
        return text
    kind = _KIND_TEXT.get(int(m[1]), m[1])
    return kind + (f" ({m[4]})" if m[4] else "") + (tr(", reads kernel memory") if "r" in m[3] else "") + \
        (tr(", writes to the memory of processes") if "w" in m[3] else "") + \
        (tr(", can change what a function returns") if "o" in m[3] or (int(m[1]), int(m[2])) == (TRACING, MODIFY_RETURN) else "")


def changes(text: str) -> bool:
    """¿Puede cambiar el resultado de una función que decide algo? Con una kprobe, la función se elige al engancharla: cuenta."""
    m = _TEXT_RE.fullmatch(text)
    return m is not None and ("o" in m[3] or (int(m[1]), int(m[2])) == (TRACING, MODIFY_RETURN) and m[4].startswith(DECIDES))


# ── los programas ────────────────────────────────────────────────────────────
def ready(off: dict, fds: dict) -> bool:
    return "tasknote" in fds and "aliases" in fds and _up().ready(off, fds) and all(off.get(f) is not None for f in OFFSETS)


def _note_of(fds: dict, no: str, make: bool = False) -> list:
    """r0 = la nota de este hilo, o a `no`. Usa r1-r4."""
    from arx.modules import kshield as ks
    return [b.call(ks.HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, no), b.mov_reg(2, 0), b.ld_map_fd(1, fds["tasknote"]),
            b.mov_imm(3, 0), b.mov_imm(4, 1 if make else 0), b.call(HELPER_STORAGE_GET), ("jeq_imm", 0, 0, no)]


def ask_program(off: dict, fds: dict) -> bytes:
    """`bpf(cmd)`: al empezar una carga abre la nota; las otras órdenes que dan un descriptor de un programa la cierran, así
    que `bpf_prog` nunca las toma por una carga. No decide ni apunta nada."""
    return b.assemble([
        b.ldx_dw(7, 1, 8 * off["arg"]["bpfask"]["cmd"]), b.insn(0x67, 7, 0, 0, 32), b.rsh_imm(7, 32),
        ("jeq_imm", 7, PROG_LOAD, "load"), ("jeq_imm", 7, OBJ_GET, "stop"), ("jne_imm", 7, GET_BY_ID, "allow"),
        "stop", *_note_of(fds, "allow"), b.st_dw(0, 0, 0), ("ja", "allow"),
        "load", *_note_of(fds, "allow", make=True), b.ld_imm64(1, LOADING), b.stx_dw(0, 1, 0),
        "allow", b.mov_imm(0, 0), b.exit_()])


def note_helper(fds: dict, bit: int, tag: str) -> list:
    """En `locked_down`: el programa que se está comprobando pide una función de esa clase. Usa r0-r4."""
    if "tasknote" not in fds:
        return []
    return [*_note_of(fds, f"{tag}_nonote"), b.ldx_dw(1, 0, 0), b.insn(0x47, 1, 0, 0, bit), b.stx_dw(0, 1, 0), f"{tag}_nonote"]


def _identity(off: dict) -> list:
    """La identidad del programa de r7, con r8 = lo que usa, en [HB, +56); el resto de HB, a cero. Usa r0-r3."""
    from arx.modules import kshield as ks
    return [*(b.st_dw(10, ks.HB + i, 0) for i in range(0, 64, 8)),
            b.ldx_w(1, 7, off["prog_type"]), b.stx_w(10, 1, ks.HB),
            b.ldx_w(1, 7, off["prog_attach"]), b.stx_w(10, 1, ks.HB + 4), b.stx_dw(10, 8, ks.HB + 8),
            b.ldx_dw(3, 7, off["prog_aux"]), ("jeq_imm", 3, 0, "bl_noaux"),
            b.ldx_dw(3, 3, off["aux_func"]), ("jeq_imm", 3, 0, "bl_noaux"),
            b.mov_reg(1, 10), b.add_imm(1, ks.HB + 16), b.mov_imm(2, FUNC_LEN), b.call(_up().HELPER_READ_KERNEL_STR),
            "bl_noaux"]


def _overrides(off: dict) -> list:
    """r8 |= CHANGES si el programa de r7 llama a bpf_override_return: el verificador lo deja apuntado en él. Usa r1."""
    at = off.get("prog_override")
    return [] if at is None else [_up()._ks()._ldx_b(1, 7, at // 8), b.and_imm(1, 1 << at % 8), ("jeq_imm", 1, 0, "bl_noover"),
                                  b.insn(0x47, 8, 0, 0, CHANGES), "bl_noover"]


def filter_bpfprog(off: dict, fds: dict, sleepable: bool = False) -> list:
    """`bpf_prog(prog)`: un programa ya comprobado, a punto de darse a quien lo cargó."""
    if not ready(off, fds):
        return [("ja", "allow")]
    from arx.modules import kguard as k
    from arx.modules import kshield as ks
    up = _up()
    bit, kind, _deny = up.POWERS[NAME]
    what, box, image = k.V + k.O_A, k.V + k.O_B, ks.CK
    name = [b.st_dw(10, ks.HB + i, 0) for i in range(0, 64, 8)]
    images = [*name, *rareasks._text(ks.HB, IMAGES.encode())]
    out = [b.ldx_dw(7, 6, 8 * off["arg"]["bpfprog"]["prog"]), ("jeq_imm", 7, 0, "allow"),
           *_note_of(fds, "allow"), b.ldx_dw(8, 0, 0), ("jeq_imm", 8, 0, "allow"), b.st_dw(0, 0, 0), b.and_imm(8, READS | WRITES),
           *_overrides(off),
           *ks._arx_itself(off, fds, ks.PV, "allow"),
           b.ldx_w(1, 7, off["prog_type"]), ("jne_imm", 8, 0, "bl_size"),
           # sin funciones de esas, un filtro de un socket propio o un permiso de dispositivos no dan nada que no se tuviera
           ("jeq_imm", 1, SOCKET_FILTER, "allow"), ("jeq_imm", 1, CGROUP_DEVICE, "allow"),
           "bl_size", *(("jeq_imm", 1, t, "bl_known") for t in (TRACING, STRUCT_OPS, EXT, LSM)),
           b.ldx_w(2, 7, off["prog_len"]), ("jgt_imm", 2, 2, "bl_known"), ("ja", "allow"),    # una biblioteca que prueba el núcleo
           "bl_known", *ks._zero_out(), *_identity(off), *rareasks.digest_program(ks.HB), b.stx_dw(10, 9, what),
           *images, b.st_dw(10, ks.SC, 0), b.st_dw(10, ks.EK + 8, -1), b.st_dw(10, ks.EK + 16, 0)]
    for level in range(LEVELS, 0, -1):                       # el contenedor más de dentro
        out += [b.mov_imm(1, level), b.call(b.HELPER_ANCESTOR_CGROUP), ("jeq_imm", 0, 0, f"bl_up{level}"),
                b.stx_dw(10, 0, ks.EK), *up._find(fds, f"bl_up{level}"), b.ldx_dw(9, 0, 0),
                b.ldx_dw(1, 10, ks.EK), ("ja", "bl_box"), f"bl_up{level}"]
    out += [*up.unit_name(off, "bl_none", "bl"),
            b.ldx_w(1, 10, ks.HB), ("jne_imm", 1, struct.unpack("<I", b"user")[0], "bl_unit"),
            b.ldx_w(1, 10, ks.HB + 4), b.and_imm(1, 0xFF), ("jeq_imm", 1, ord("-"), "allow"),       # una sesión: la mira bpfgrant
            "bl_unit", b.st_dw(10, image, 0), *up._note_unit(fds), ("ja", "bl_look"),
            "bl_none", b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), ("jeq_imm", 0, 1, "allow"),    # el propio systemd
            *ks._kind(kind), ("ja", "bl_note"),
            "bl_box", b.stx_dw(10, 1, box), b.stx_dw(10, 9, image),
            "bl_look", b.mov_imm(1, bit), b.stx_dw(10, 1, ks.SC),
            b.ldx_dw(1, 10, what), b.stx_dw(10, 1, ks.EK), b.st_dw(10, ks.EK + 8, -1),
            b.ldx_dw(1, 10, image), b.stx_dw(10, 1, ks.EK + 16),
            *up._find(fds, "bl_new"), ("ja", "allow"),
            "bl_new", *ks._kind(kind), *ks._policy(fds, ks.F_POWERS, ks.C_SERVICE, "bl"),
            b.ldx_dw(1, 10, ks.P), ("jeq_imm", 1, 0, "bl_note"),
            b.st_dw(10, ks.EK, 0), b.ldx_dw(1, 10, image), ("jne_imm", 1, 0, "bl_seen"), b.st_dw(10, ks.EK + 8, 0),
            "bl_seen", *up._find(fds, "bl_note"),
            b.mov_imm(2, ks.PX_SVC | ks.C_SERVICE), ("ja", "bl_put"),
            "bl_note", b.mov_imm(2, ks.PX_SVC),
            "bl_put", b.stx_dw(10, 2, ks.P),
            *(i if not isinstance(i, (str, tuple)) else _again(i) for i in _identity(off)),     # entera, para decirla y aprenderla
            b.ld_map_fd(1, fds["aliases"]), b.mov_reg(2, 10), b.add_imm(2, what), b.mov_reg(3, 10), b.add_imm(3, ks.HB),
            b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE), ("ja", "bl_done"), "bl_done"]
    return out


def _again(i):
    """La misma etiqueta, para la segunda vez que se escribe un trozo."""
    return i + "2" if isinstance(i, str) else (*i[:-1], i[-1] + "2")


# ── de qué imagen es cada contenedor ─────────────────────────────────────────
def is_image(unit: str) -> bool:
    return unit.startswith(BOX)


def unit_of(box: dict | None) -> str:
    """«image:repositorio» de un contenedor: el mismo en cada arranque y en cada versión."""
    from arx.modules import containers
    if not box:
        return ""
    try:
        name = containers.image_name(box)
    except Exception:  # noqa: BLE001 — lo que escribe otro programa
        name = None
    if not name and box.get("runtime") not in ("lxc", "incus"):
        return ""
    clean = re.sub(r"[^A-Za-z0-9._:+-]", "_", str(name or box.get("id") or "").replace("/", "+"))[:180]
    return BOX + clean if clean else ""


def number(unit: str) -> int:
    """El número con que el núcleo conoce una imagen; nunca 0."""
    return int.from_bytes(hashlib.sha256(os.fsencode(unit)).digest()[:8], "little") or 1


_seen: dict = {"at": None, "boxes": {}, "rows": None}


def find_boxes() -> list[tuple[int, dict, float]]:
    """[(número de su cgroup, contenedor, cuándo se creó)] de los que hay en marcha."""
    from arx.modules import cgnames, containers, selfprotect
    out, left, dirs = [], [("", 0)], 0
    while left and dirs < DIRS_MAX and len(out) < BOXES_MAX:
        path, depth = left.pop()
        for sub, ino in cgnames._dirs(path):
            dirs += 1
            box = containers.identify("/" + sub)
            if box and box.get("cgroup", "").strip("/") == sub:
                try:
                    out.append((ino, box, selfprotect._cg_stat(f"{cgnames.ROOT}/{sub}").st_ctime))
                except OSError:
                    pass
            elif depth + 1 < DEPTH:
                left.append((sub, depth + 1))
    return out


def load() -> dict:
    from arx import config
    got = config.read_json(config.state_dir() / SEEN, {})
    got = got if isinstance(got, dict) else {}
    out = {"v": 1, "kernel": {}, "images": {}}
    for release, at in (got.get("kernel") if isinstance(got.get("kernel"), dict) else {}).items():
        if isinstance(at, (int, float)):
            out["kernel"][release] = at
    for name, row in (got.get("images") if isinstance(got.get("images"), dict) else {}).items():
        if isinstance(row, dict) and isinstance(row.get("first"), (int, float)):
            refs = row.get("refs") if isinstance(row.get("refs"), dict) else {}
            out["images"][name] = {"first": row["first"], "whole": bool(row.get("whole")),
                                   "refs": {k: v for k, v in refs.items() if isinstance(v, (int, float))}}
    return out


def sweep(since: float | None, now: float | None = None, force: bool = False) -> dict[int, str]:
    """Qué imágenes hay en marcha, y desde cuándo se conocen. `since`: cuándo se puso el programa (monotónico)."""
    from arx import config
    from arx.modules import containers
    tick = time.monotonic()
    if not force and _seen["at"] is not None and tick - _seen["at"] < SWEEP_S:
        return _seen["boxes"]
    now, rows, boxes, live = time.time() if now is None else now, load(), {}, {}
    before = repr(rows)
    release = os.uname().release
    rows["kernel"] = {release: rows["kernel"].get(release, now)}
    for ino, box, born in find_boxes():
        unit = unit_of(box)
        if not unit:
            continue
        boxes[ino] = unit
        row = rows["images"].setdefault(unit, {"first": now, "whole": False, "refs": {}})
        try:
            ref = str(containers.image_ref(box) or box.get("image_id") or "-")[:128]
        except Exception:  # noqa: BLE001 — lo que escribe otro programa
            ref = "-"
        live.setdefault(unit, set()).add(ref)
        if since is not None and born >= now - (tick - since) and now - born >= WHOLE_S:
            row["whole"] = True
    for unit, using in live.items():                      # las que están en marcha se quedan: si rotaran, cada pasada las vería nuevas
        refs = rows["images"][unit]["refs"]
        for ref in sorted(using - refs.keys()):
            if len(using & refs.keys()) < REFS_MAX:
                refs[ref] = now
        while len(refs) > REFS_KEPT and (old := refs.keys() - using):
            del refs[min(old, key=lambda r: (refs[r], r))]
    known = {p[0] for p in map(_up().split_item, _up()._known) if p}
    for unit in sorted((u for u in rows["images"] if u not in boxes.values() and u not in known),
                       key=lambda u: rows["images"][u]["first"], reverse=True)[:max(0, len(rows["images"]) - IMAGES_MAX)]:
        del rows["images"][unit]
    if repr(rows) != before:
        config.write_json(config.state_dir() / SEEN, rows)
    _seen.update(at=tick, boxes=boxes, rows=rows)
    return boxes


def _rows() -> dict:
    return _seen["rows"] if _seen["rows"] is not None else load()


def _clock(now: float | None) -> float:
    return time.time() if now is None else now


def observed(now: float | None = None) -> list[str]:
    """Las imágenes que ya se observaron lo suficiente."""
    return sorted(u for u, r in _rows()["images"].items() if _clock(now) - r["first"] >= DAYS * 86400)


def loads(unit: str, known=None) -> bool:
    """¿Se sabe que esa unidad o esa imagen carga programas?"""
    up = _up()
    return any(p[2] == NAME and up.stable(p[0]) == up.stable(unit) for p in map(up.split_item, up._known if known is None else known) if p)


def _exe_changed(unit: str) -> float:
    """Cuándo cambió el programa de un servicio; 0 si no se sabe."""
    from arx.modules import fusefence
    up, last = _up(), 0.0
    for text in up._unit_texts(unit):
        for path in up._EXEC_RE.findall(text):
            st = fusefence.safe_stat(path)
            last = max(last, st.st_ctime if st is not None else 0.0)
    return last


def _refs(unit: str) -> dict:
    return (_rows()["images"].get(unit) or {}).get("refs") or {}


def often(unit: str, now: float | None = None) -> bool:
    """¿Es una imagen que cambia de versión cada poco? Lo que cargue de nuevo ni se niega ni se aprende solo: se avisa."""
    if not is_image(unit):
        return False
    refs = _refs(unit)
    return len(refs) >= REFS_MAX or sum(_clock(now) - v < DAYS * 86400 for v in refs.values()) >= OFTEN


def renewed(unit: str, now: float | None = None) -> bool:
    """¿Cambió hace poco de versión, ella o el núcleo? Un programa de vigilancia trae entonces otros, y elige según el núcleo."""
    at, rows = _clock(now), _rows()
    if any(at - v < AGAIN_S for v in rows["kernel"].values()):
        return True
    if is_image(unit):
        refs = _refs(unit)
        return len(refs) >= REFS_MAX or any(at - v < AGAIN_S for v in refs.values())
    return at - _exe_changed(unit) < AGAIN_S


def waits(units, known) -> set[tuple[str, str, str]]:
    """(unidad, poder, por qué) de lo que todavía no se niega."""
    rows, out = _rows()["images"], set()
    for u in units:
        if is_image(u) and not (rows.get(u) or {}).get("whole"):
            out.add((u, NAME, "start"))
        elif loads(u, known) and renewed(u):
            out.add((u, NAME, "version"))
    return out


def learning(unit: str) -> bool | None:
    """Con la base ya madura, ¿se aprende lo que cargue? None: lo decide unitpowers, como los demás poderes. Una imagen nueva
    que carga programas se aprende cuando alguien la acepta."""
    up = _up()
    if is_image(unit) and (not (_rows()["images"].get(unit) or {}).get("whole") if unit in observed()
                           else up.item(unit, HEAD + NEW, NAME) in up._known):
        return True
    if loads(unit) and renewed(unit) and not often(unit):
        return True
    return False if is_image(unit) else None


def learned(parts, boxes: dict, instances: dict[str, set]) -> list[tuple[str, str, bytes, int]]:
    """[(unidad, poder, clave del mapa, valor)]: de qué imagen es cada cgroup, y qué carga cada una y cada servicio."""
    up, have = _up(), {}
    for unit, what, name in parts:
        text = asked(what) if name == NAME else None
        if text and text != NEW:
            have.setdefault(unit, set()).add(text)
    bit, out = up.POWERS[NAME][0], []
    for ino, unit in sorted(boxes.items()):
        out.append((unit, NAME, up.raw_name(IMAGES) + struct.pack("<QQQQ", 0, int(ino), rareasks.MARK, 0), number(unit)))
    for unit, texts in sorted(have.items()):
        texts = texts | set(SYSTEMD) if texts & set(SYSTEMD) else texts
        for text in sorted(texts):
            if is_image(unit):
                out.append((unit, NAME, up.raw_name(IMAGES) + struct.pack("<QQQQ", bit, value(text), rareasks.MARK, number(unit)), 1))
            else:
                out += [(unit, NAME, up.raw_name(n) + struct.pack("<QQQQ", bit, value(text), rareasks.MARK, 0), 1)
                        for n in sorted({unit} | instances.get(unit, set()))]
    return out


def observed_key(unit: str) -> bytes:
    """La clave que dice que una imagen ya se observó."""
    up = _up()
    return up.raw_name(IMAGES) + struct.pack("<QQQQ", up.POWERS[NAME][0], 0, rareasks.MARK, number(unit))


def valid_boxes(got) -> dict | None:
    """Lo que manda el guardián, mirado: {número de cgroup: imagen}."""
    if not isinstance(got, dict) or not all(isinstance(k, str) and k.isdecimal() and len(k) < 20 and isinstance(u, str)
                                           and is_image(u) and "/" not in u and "|" not in u for k, u in got.items()):
        return None
    return dict(list(got.items())[:BOXES_MAX])


# ── el hallazgo ──────────────────────────────────────────────────────────────
def describe(ev: dict, shield) -> None:
    """Completa un registro con lo que solo saben los mapas: qué se cargó y quién es."""
    ev["value"] = shield.load_of(ev["a"])
    ev["unit"] = shield.box_of(ev["b"]) if ev["b"] else shield.unit_name(ev["cg2"])


def _matured() -> bool:
    from arx.modules import baseline
    return _up().matured(baseline.load(), NAME)


def _who(e: dict) -> str:
    """La unidad de un registro; de un contenedor que el núcleo aún no conocía, su imagen."""
    from arx.modules import containers
    unit = e.get("unit") or ""
    if is_image(unit):
        return unit
    if e.get("b") and (now := sweep(_up()._live["since"].get(NAME)).get(e["b"])):
        return now
    try:
        with open(f"/proc/{int(e.get('pid') or 0)}/cgroup", encoding="utf-8", errors="replace", newline="\n") as fh:
            box = containers.identify(fh.read(65536))
    except (OSError, ValueError):
        box = None
    return unit_of(box or containers.identify("/" + unit)) or unit        # ya terminó: por el nombre de su unidad


def findings_for(e: dict, target: dict, who: str, user, verdict: str, cls: str) -> list[dict]:
    up = _up()
    text, denied = e.get("value") or "", bool(e.get("denied"))
    if cls != "service" or raw(text) is None and not denied:
        return []
    unit = _who(e)
    if not unit and not denied:
        return []
    it, box = up.item(unit, HEAD + text, NAME), is_image(unit) or up.is_container(unit)
    if not denied and (it in up._known or e.get("package_tx")):
        return []
    what = said(text) or tr("no longer known which")
    if raw(text) is None or not is_image(unit) and box:                           # sin saber la imagen no hay a quién aprendérselo
        it = ""
    turns = changes(text)
    if is_image(unit) and not denied and not turns and not learning(unit) and unit not in observed() and _matured():
        it, text = up.item(unit, HEAD + NEW, NAME), NEW      # una sola vez por imagen, y no por cada programa que traiga
        detail = tr("{who}, in a container of an image new to this server ({image}), loaded a program into the kernel ({what}): "
                    "{verdict}", who=who, image=unit[len(BOX):], what=what, verdict=verdict)
    elif box:
        detail = tr("{who}, in a container of {image}, loaded into the kernel a program that image had not loaded before "
                    "({what}): {verdict}", who=who, image=unit[len(BOX):] if is_image(unit) else unit, what=what, verdict=verdict)
    else:
        detail = tr("{who} loaded into the kernel a program this service had not loaded before ({what}): {verdict}", who=who,
                    what=what, verdict=verdict)
    return [{"kind": "unit_power", "sev": "high" if denied or turns else "med", "detail": detail,
             "why": (tr("this one can change the answer of the functions that decide in the kernel, those Arx relies on among them")
                     if turns else tr("a program inside the kernel can watch every process, change what they see and hide itself")) + ". " +
             (tr("If it is yours, arx accept adds it to this image") if box else tr("If it is yours, arx accept adds it to this service")),
             "target": {**target, "unit": unit, "power": NAME, "asked": text},
             "fp_key": f"unit_power|{NAME}|{up.stable(unit)}|{text}", **({"set": up.SET, "item": it} if it else {})}]
