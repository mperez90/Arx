"""Arx · bpfgrant: qué carga de un programa BPF ha concedido el núcleo (0.1.2)

bpf(BPF_PROG_LOAD) lo puede pedir cualquiera; cargar, solo quien tiene con qué. El gancho `bpf` del LSM corre al entrar
en la llamada: ve la petición, y en los núcleos 6.5 y posteriores todavía no se ha mirado si quien pide tiene CAP_BPF.
Lo pide de forma rutinaria el `systemd --user` de cada cuenta al arrancar (un programa cgroup_skb de 2 instrucciones,
para saber si el núcleo lo admite), y el núcleo le contesta que no.

El núcleo tiene otro gancho en la misma llamada, DESPUÉS de sus propias comprobaciones (las capacidades en el espacio de
usuarios inicial, o las que delega un token de BPF; kernel.unprivileged_bpf_disabled; CAP_NET_ADMIN o CAP_PERFMON según
el tipo) y antes de verificar el programa:

  · `bpf_prog_load` (6.9 y posteriores, y los que lo traen de vuelta): recibe el mismo `attr` de la llamada;
  · `bpf_prog_alloc_security` (hasta 6.8): solo recibe el programa vacío. El tipo y las instrucciones se los deja
    apuntados el gancho `bpf` del mismo hilo, en `asked`; si no están, la carga se decide y se apunta igual, sin ellos.

Ahí decide y apunta Arx (modguard._load_branch, lo mismo que antes en `bpf`): lo que llega es una carga que el núcleo ya
concedió, la pida quien la pida (root, una capacidad de fichero, un token, un núcleo que se lo permite a todos). Lo que
el núcleo no concede no carga nada, y no llega. No se mira ni el uid, ni el nombre del programa, ni su unidad.

Sin ninguno de los dos ganchos (o si el verificador no lo admite), se decide en `bpf`, como siempre.
"""
from __future__ import annotations

from arx.modules import bpflsm as b

# el gancho y el parámetro que se usa de él, por orden de preferencia (un núcleo tiene uno u otro)
HOOKS = (("bpf_lsm_bpf_prog_load", "attr"), ("bpf_lsm_bpf_prog_alloc_security", "aux"))
MAX_ASKED = 4096
ASKED_KEY, ASKED_VALUE = 8, 8        # pid y tgid → tipo | instrucciones << 32 | 1 << 63 si es una pregunta
KEY_AT, VALUE_AT = -24, -32          # en la pila, fuera de lo de modguard._load_branch y kguard.classify


def offsets(btf: b.BTF) -> dict | None:
    """El gancho de ESTE núcleo: su id de BTF, el parámetro que se lee y si hay que apuntar antes qué se pidió."""
    from arx.modules import kbrake
    for func, want in HOOKS:
        params = kbrake.func_params(btf, func) or []
        if want in params:
            return {"hook": func.removeprefix("bpf_lsm_"), "btf_id": btf.find(btf.KIND_FUNC, func),
                    "arg": params.index(want), "asks": want == "aux", "asked_fd": None}
    return None


def _attr_what() -> list:
    """De `attr` (en r3) a r4: tipo | instrucciones << 32."""
    from arx.modules import modguard
    return [b.ldx_w(4, 3, 0), b.ldx_w(5, 3, 4), modguard.kbrake_lsh(5, 32), modguard.add_reg(4, 5)]


def ask_branch(off: dict, grant: dict) -> list:
    """La rama de BPF_PROG_LOAD en el gancho `bpf` (r6 = ctx) cuando decide el otro: apunta qué pide este hilo, si el
    otro no lo recibe, y deja pasar. Vacía si no hace falta."""
    from arx.modules import modguard as m
    if not grant["asks"] or grant.get("asked_fd") is None:
        return []
    arg = off["arg"]["attr"]
    form = [b.stx_dw(10, 4, m.LV + 40), b.st_dw(10, m.LV + m.L_FORM, 0), b.st_dw(10, m.LV + m.L_KINDS, 0),
            *m._question(off, arg),
            b.ldx_dw(4, 10, m.LV + 40), b.ldx_dw(1, 10, m.LV + m.L_FORM), b.lsh_imm(1, 63), b.or_reg(4, 1)] \
        if off.get("who") else []
    return ["load",
            b.ldx_dw(3, 6, 8 * arg), ("jeq_imm", 3, 0, "allow"),
            *_attr_what(), *form, b.stx_dw(10, 4, VALUE_AT),
            b.call(b.HELPER_PID_TGID), b.stx_dw(10, 0, KEY_AT),
            b.ld_map_fd(1, grant["asked_fd"]), b.mov_reg(2, 10), b.add_imm(2, KEY_AT),
            b.mov_reg(3, 10), b.add_imm(3, VALUE_AT), b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
            ("ja", "allow")]


def _asked_what(off: dict, asked_fd: int | None) -> list:
    """En r4, lo que este hilo dejó apuntado en el gancho `bpf`; 0 si no está. Sirve para una carga: al leerlo se quita, y
    lo de una no se queda para la siguiente. Si era una pregunta, queda dicho en el registro como lo deja modguard._question."""
    from arx.modules import modguard as m
    if asked_fd is None:
        return [b.mov_imm(4, 0)]
    form = [b.mov_reg(1, 4), b.rsh_imm(1, 63), ("jeq_imm", 1, 0, "asked"),
            b.lsh_imm(4, 1), b.rsh_imm(4, 1), b.st_dw(10, m.LV + m.L_FORM, 1),
            b.mov_reg(1, 4), b.and_imm(1, 63), b.mov_imm(2, 1), b.lsh_reg(2, 1), b.stx_dw(10, 2, m.LV + m.L_KINDS)] \
        if off.get("who") else []
    return [b.call(b.HELPER_PID_TGID), b.stx_dw(10, 0, KEY_AT),
            b.ld_map_fd(1, asked_fd), b.mov_reg(2, 10), b.add_imm(2, KEY_AT), b.call(b.HELPER_MAP_LOOKUP),
            b.mov_imm(4, 0), ("jeq_imm", 0, 0, "asked"), b.ldx_dw(4, 0, 0), b.stx_dw(10, 4, VALUE_AT),
            b.ld_map_fd(1, asked_fd), b.mov_reg(2, 10), b.add_imm(2, KEY_AT), b.call(b.HELPER_MAP_DELETE),
            b.ldx_dw(4, 10, VALUE_AT),
            *form,
            "asked"]


def program(off: dict, grant: dict, state_fd: int, maps: dict, loads_fd: int, seq_fd: int,
            win_fd: int | None = None, homes: dict | None = None, procs_fd: int | None = None) -> bytes:
    """El programa del gancho: apunta la carga y niega la de la sesión de quien no administra, salvo que la ventana la haya
    abierto ella misma (`win_fd`, modguard._own_window). Con la autoprotección puesta, un programa que puede leer la memoria
    del núcleo sigue la regla de modguard._kmem_branch (`homes`: las unidades conocidas; `procs_fd`: los procesos de Arx)."""
    from arx.modules import modguard
    if grant["asks"]:
        what = _asked_what(off, grant.get("asked_fd"))
    else:
        what = [b.ldx_dw(3, 6, 8 * grant["arg"]), b.mov_imm(4, 0), ("jeq_imm", 3, 0, "asked"), *_attr_what(), "asked"]
    return b.assemble([
        b.mov_reg(6, 1),
        *modguard._load_branch(off, state_fd, maps, loads_fd, seq_fd, what=what, arg=None if grant["asks"] else grant["arg"],
                                win_fd=win_fd, homes=homes, procs_fd=procs_fd),
        "deny",
        b.mov_imm(0, -b.EPERM),
        b.exit_(),
        "allow",
        b.mov_imm(0, 0),
        b.exit_()])
