"""Los argumentos de una función del núcleo, leídos con su tamaño.

Un programa enganchado a una función (LSM, fentry, fexit, fmod_ret, iterador) recibe cada argumento en un hueco de 8 bytes:
el registro entero en que iba. Si el argumento es menor (un int, un unsigned int, un bool), la ABI no dice qué hay en los
bits que sobran: en x86_64 y en arm64 el que llama no los limpia. Un programa que lee el hueco entero compara esos bits
también. Aquí, al cargar, cada lectura de un argumento así pasa a leer solo sus bytes (los bajos: little-endian), y en el
registro queda su valor sin signo, con ceros delante. El tamaño de cada argumento lo dice el BTF de este núcleo.
"""
from __future__ import annotations

import errno
import struct

SLOT = 8
LDX_DW = 0x79
LOADS = {4: 0x61, 2: 0x69, 1: 0x71}                  # LDX de ese tamaño, sin signo
KIND_INT, KIND_STRUCT, KIND_UNION, KIND_ENUM, KIND_FUNC, KIND_PROTO = 1, 4, 5, 6, 12, 13
VALUES = (KIND_INT, KIND_STRUCT, KIND_UNION, KIND_ENUM)      # lo que puede ocupar menos que su hueco: también un kuid_t
WRAPPERS = (8, 9, 10, 11, 18)                         # typedef, volatile, const, restrict, type_tag
CTX, FRAME = 1, 10                                    # el registro con el contexto al entrar, y el de la pila
SCRATCH = 0b111111                                    # r0 a r5: una llamada se los lleva

_sizes: dict[int, dict[int, int]] = {}                # función del BTF del núcleo → {desplazamiento: bytes}


def _type(btf, tid: int) -> tuple[int, int]:
    """(clase, tamaño en bytes) de un tipo, sin sus typedef ni const. (0, 8) si no es un número ni un struct."""
    for _ in range(16):
        if not 0 < tid < len(btf.types):
            return 0, SLOT
        _n, kind, _v, size, _at, _f = btf.types[tid]
        if kind in WRAPPERS:
            tid = size
            continue
        return kind, size if kind in VALUES else SLOT
    return 0, SLOT


def sizes(btf, tid: int) -> dict[int, int]:
    """{desplazamiento en el contexto: bytes} de los argumentos de la función `tid` que no llenan su hueco, y de lo que
    devuelve (va detrás del último: lo lee un fexit)."""
    if not 0 < tid < len(btf.types) or btf.types[tid][1] != KIND_FUNC:
        return {}
    proto = btf.types[tid][3]
    if not 0 < proto < len(btf.types) or btf.types[proto][1] != KIND_PROTO:
        return {}
    _n, _k, vlen, back, at, _f = btf.types[proto]
    out, off = {}, 0
    for arg in [struct.unpack_from("<II", btf.data, at + 8 * i)[1] for i in range(vlen)] + [back]:
        kind, size = _type(btf, arg)
        if kind in VALUES and size in LOADS:
            out[off] = size
        off += SLOT * ((size + SLOT - 1) // SLOT)     # una struct vacía no ocupa ninguno
    return out


def learn(btf, tid: int | None) -> None:
    """Apunta los tamaños de una función que alguien ha buscado en el BTF del núcleo para engancharse a ella."""
    if tid is not None and not btf.type_base:         # los ids de un módulo van aparte
        _sizes[tid] = sizes(btf, tid)


def of(tid: int) -> dict[int, int]:
    """Los de la función `tid` de este núcleo. Si nadie la ha buscado por su nombre, se miran ahora."""
    if tid not in _sizes:
        from arx.modules import bpflsm
        try:
            learn(bpflsm.kernel_btf(), tid)
        except (OSError, ValueError, struct.error, IndexError) as e:
            raise bpflsm.BpfError(getattr(e, "errno", None) or errno.EIO, f"kernel BTF: {e}") from e
    return _sizes.get(tid, {})


def fit(insns: bytes, want: dict[int, int]) -> bytes:
    """El mismo programa, con cada lectura del contexto en uno de esos desplazamientos hecha de su tamaño. Sigue en qué
    registros y huecos de la pila está el contexto; por cada instrucción pasa una vez: el verificador no acepta que una
    misma lectura reciba el contexto por un camino y otra cosa por otro."""
    if not want or not any(insns[p] == LDX_DW and int.from_bytes(insns[p + 2:p + 4], "little") in want and
                           insns[p + 1] >> 4 != FRAME for p in range(0, len(insns), 8)):
        return insns
    out, n = bytearray(insns), len(insns) // 8
    seen, todo = bytearray(n), [(0, 1 << CTX)]        # bits 0 a 10: registros; los demás: huecos de la pila

    def slot(off: int) -> int:
        return 1 << (FRAME + (-off + SLOT - 1) // SLOT) if off < 0 else 0
    while todo:
        at, have = todo.pop()
        while 0 <= at < n and not seen[at]:
            seen[at] = 1
            code, regs, off, imm = struct.unpack_from("<BBhi", insns, 8 * at)
            dst, src, cls = regs & 15, regs >> 4, code & 7
            at += 1
            if cls == 1:                              # LDX
                keeps = src == FRAME and code == LDX_DW and off % SLOT == 0 and have & slot(off)
                if src != FRAME and have >> src & 1 and code == LDX_DW and off in want:
                    out[8 * at - 8] = LOADS[want[off]]
                have = have | 1 << dst if keeps else have & ~(1 << dst)
            elif cls in (4, 7):                       # ALU: solo una copia de 64 bits conserva el contexto
                keeps = code == 0xBF and off == 0 and have >> src & 1
                have = have | 1 << dst if keeps else have & ~(1 << dst)
            elif cls == 0:                            # una constante de 64 bits ocupa dos; una función empieza de cero
                have &= ~(1 << dst)
                if code == 0x18:
                    if src == 4:                      # BPF_PSEUDO_FUNC
                        todo.append((at + imm, 0))
                    at += 1
            elif cls in (2, 3):
                if dst == FRAME:
                    whole = code == 0x7B and off % SLOT == 0 and have >> src & 1
                    have = have | slot(off) if whole else have & ~slot(off)
                if cls == 3 and code & 0xE0 == 0xC0 and imm & 1:      # una atómica que devuelve lo que había
                    have &= ~(1 << src)
            elif code == 0x95:
                break
            elif code == 0x85:
                if src == 1:                          # una función del programa: recibe r1 a r5
                    todo.append((at + imm, have & (SCRATCH & ~1)))
                have &= ~SCRATCH
            elif code in (0x05, 0x06):
                at += off if code == 0x05 else imm
            else:
                todo.append((at + off, have))
    return bytes(out)


def _reads_slots(insns: bytes) -> bool:
    """Si lee 8 bytes de algo que no es su pila: si no, no hace falta el BTF del núcleo."""
    return any(insns[p] == LDX_DW and insns[p + 1] >> 4 != FRAME for p in range(0, len(insns), 8))


def fitted(insns: bytes, attach_btf_id: int) -> bytes:
    """El programa que se engancha a la función `attach_btf_id` del núcleo (0: a ninguna), con sus argumentos a su tamaño."""
    return fit(insns, of(attach_btf_id)) if attach_btf_id and _reads_slots(insns) else insns


def forms(insns: bytes, attach_btf_id: int) -> list[bytes]:
    """Cómo puede estar en el núcleo ese programa: como se carga ahora y, si no es lo mismo, tal como está escrito (así lo
    cargaba una versión que no ajustaba las lecturas). El núcleo saca su tag de las instrucciones: cada forma tiene el suyo."""
    now = fitted(insns, attach_btf_id)
    return [now] if now == insns else [now, insns]
