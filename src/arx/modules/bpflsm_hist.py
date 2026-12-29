"""Arx · bpflsm_hist: los programas del conjunto de los secretos de versiones anteriores de Arx, para reconocerlos.

Un conjunto creado por una versión anterior lleva los programas de esa versión. Al adoptarlo, el gate los reconoce por su
tag (SecretGuard.expected_tags) y los sustituye por los de esta versión (mend, upgrade_programs); lo que no es ninguno de
estos ni de los de ahora es ajeno. Cada función reproduce, byte a byte, el código de la versión que se indica (lo
comprueba tests/test_0112_gatepin9.py con el resumen de su código).
"""
from __future__ import annotations

from arx.modules.bpflsm import (  # noqa: F401
    BPF_ANY, EPERM, FMODE_WRITE_BIT, HELPER_COMM, HELPER_MAP_LOOKUP, HELPER_MAP_UPDATE, HELPER_PID_TGID, HELPER_UID_GID,
    IDS_ANY_FD, MAPW_MARK, NSEC_PER_TICK, PIN_MARK, PTRACE_MARK, PTRACE_MODE_ATTACH, RELAY_OK_SIGNALS, ROLE_GATE,
    ROLE_GUARD, ROLE_RELAY, SECRET_MARK, _sec_pinned, _sec_target_relay, _sec_vacant, _sec_who, _tree_gate_down,
    _tree_granted, add_imm, and_imm, assemble, atomic_add_dw, call, div_imm, exit_, ld_map_fd, ldx_dw, ldx_w, mov_imm,
    mov_reg, one_target, rsh_imm, st_dw, st_w, stx_dw, stx_w, tree_code_program, tree_rename_program, tree_rmdir_program,
    tree_trunc_program, tree_unlink_program)
from arx.modules.bpflsm import SEC_PROGRAMS, sec_map_program, sec_open_program, sec_prog_program
from arx.modules.bpflsm import _sec_tail as _sec_tail_now
from arx.modules.keepguard import ioctl_program as keep_ioctl_program


@one_target()
def _sec_tail_4(tries_fd: int) -> list:
    """La cola de los esquemas 4 a 11: una entrada por proceso y clase."""
    return _sec_tail_now(tries_fd)


def _sec_tail(tries_fd: int) -> list:
    """La cola de los programas hasta el esquema 3: la clave de `tries` era el tgid solo (r7 = marca, r8 = destino; el
    tgid en [r10-16]) y lo que no cabía no se contaba."""
    return [
        "record",
        ld_map_fd(1, tries_fd),
        mov_reg(2, 10), add_imm(2, -16),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "new"),
        mov_reg(6, 0),
        mov_imm(1, 1),
        atomic_add_dw(6, 1, 0),
        stx_dw(6, 7, 8),
        stx_dw(6, 8, 16),
        call(HELPER_UID_GID),
        stx_dw(6, 0, 24),
        mov_reg(1, 6), add_imm(1, 32),
        mov_imm(2, 16),
        call(HELPER_COMM),
        ("ja", "deny"),
        "new",
        st_dw(10, -88, 1),
        stx_dw(10, 7, -80),
        stx_dw(10, 8, -72),
        call(HELPER_UID_GID),
        stx_dw(10, 0, -64),
        mov_reg(1, 10), add_imm(1, -56),
        mov_imm(2, 16),
        call(HELPER_COMM),
        ld_map_fd(1, tries_fd),
        mov_reg(2, 10), add_imm(2, -16),
        mov_reg(3, 10), add_imm(3, -88),
        mov_imm(4, BPF_ANY),
        call(HELPER_MAP_UPDATE),
        "deny",
        mov_imm(0, -EPERM),
        exit_(),
        "allow",
        mov_imm(0, 0),
        exit_(),
    ]


def _v_open_ce9c4381(off: dict, m: dict) -> bytes:
    """De 85c5ba40 (variante ce9c4381)."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(1, 6, 0),                       # file
        ldx_dw(2, 1, off["f_inode"]),
        ldx_dw(8, 2, off["i_ino"]),
        stx_dw(10, 8, -40),
        ldx_dw(3, 2, off["i_sb"]),
        ldx_w(9, 3, off["s_dev"]),
        stx_w(10, 9, -32),
        st_w(10, -28, 0),
        ld_map_fd(1, m["files"]),
        mov_reg(2, 10), add_imm(2, -40),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        *_sec_who(off, m["who"], (ROLE_GATE, ROLE_RELAY), "allow"),
        mov_imm(7, SECRET_MARK),
        *_sec_tail(m["tries"]),
    ])


def _v_map_047bf4da(off: dict, m: dict) -> bytes:
    """De c55e99e4 (variante 047bf4da)."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(2, 6, 8),                       # fmode
        and_imm(2, FMODE_WRITE_BIT),
        ("jeq_imm", 2, 0, "allow"),
        ldx_dw(1, 6, 0),                       # bpf_map
        ldx_w(8, 1, off["map_id"]),
        stx_w(10, 8, -32),
        ld_map_fd(1, m["ids"]),
        mov_reg(2, 10), add_imm(2, -32),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        *_sec_who(off, m["who"], (ROLE_GATE, ROLE_GUARD), "allow"),
        mov_imm(7, 251),
        *_sec_tail(m["tries"]),
    ])


def _v_map_25536b52(off: dict, m: dict) -> bytes:
    """De ce362d0a (variante 25536b52)."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(1, 6, 0),                       # bpf_map
        ldx_w(8, 1, off["map_id"]),
        stx_w(10, 8, -32),
        ld_map_fd(1, m["ids"]),
        mov_reg(2, 10), add_imm(2, -32),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        ldx_w(9, 0, 0),                        # el valor (r9: sobrevive a las llamadas)
        ldx_dw(2, 6, 8),                       # fmode
        and_imm(2, FMODE_WRITE_BIT),
        ("jeq_imm", 9, IDS_ANY_FD, "strict"),
        ("jeq_imm", 2, 0, "allow"),            # para leer: cualquiera
        ("ja", "who"),
        "strict",                              # lo negado del gate: para leer o escribir, solo el registrado
        "who",
        *_sec_who(off, m["who"], (ROLE_GATE, ROLE_GUARD), "allow"),
        mov_imm(7, MAPW_MARK),
        *_sec_tail(m["tries"]),
    ])


def _v_map_3ff39c5a(off: dict, m: dict) -> bytes:
    """De d1622e5d (variante 3ff39c5a)."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(2, 6, 8),                       # fmode
        and_imm(2, FMODE_WRITE_BIT),
        ("jeq_imm", 2, 0, "allow"),
        ldx_dw(1, 6, 0),                       # bpf_map
        ldx_w(8, 1, off["map_id"]),
        stx_w(10, 8, -32),
        ld_map_fd(1, m["ids"]),
        mov_reg(2, 10), add_imm(2, -32),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        *_sec_who(off, m["who"], (ROLE_GATE, ROLE_GUARD), "allow"),
        mov_imm(7, MAPW_MARK),
        *_sec_tail(m["tries"]),
    ])


def _v_map_7a8e1e6b(off: dict, m: dict) -> bytes:
    """De 4d30cf20 (variante 7a8e1e6b)."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(2, 6, 8),                       # fmode
        and_imm(2, FMODE_WRITE_BIT),
        ("jeq_imm", 2, 0, "allow"),
        ldx_dw(1, 6, 0),                       # bpf_map
        ldx_w(8, 1, off["map_id"]),
        stx_w(10, 8, -32),
        ld_map_fd(1, m["ids"]),
        mov_reg(2, 10), add_imm(2, -32),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        *_sec_who(off, m["who"], (ROLE_GATE, ROLE_GUARD), "allow"),
        *_sec_vacant(m["occupied"], "allow"),
        mov_imm(7, 251),
        *_sec_tail(m["tries"]),
    ])


def _v_map_97b756e2(off: dict, m: dict) -> bytes:
    """De f11a0691 (variante 97b756e2)."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(1, 6, 0),                       # bpf_map
        ldx_w(8, 1, off["map_id"]),
        stx_w(10, 8, -32),
        ld_map_fd(1, m["ids"]),
        mov_reg(2, 10), add_imm(2, -32),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        ldx_w(9, 0, 0),                        # el valor (r9: sobrevive a las llamadas)
        ldx_dw(2, 6, 8),                       # fmode
        and_imm(2, FMODE_WRITE_BIT),
        ("jeq_imm", 9, IDS_ANY_FD, "strict"),
        ("jeq_imm", 2, 0, "allow"),            # para leer: cualquiera
        ("ja", "who"),
        "strict",
        ("jne_imm", 2, 0, "who"),              # para escribir: solo el registrado
        *_sec_vacant(m["occupied"], "allow"),  # para leer, vacante: el gate siguiente lo lee antes de descartarlo
        "who",
        *_sec_who(off, m["who"], (ROLE_GATE, ROLE_GUARD), "allow"),
        mov_imm(7, MAPW_MARK),
        *_sec_tail(m["tries"]),
    ])


def _v_open_c5c46f5e(off: dict, m: dict) -> bytes:
    """De d1622e5d (variante c5c46f5e)."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(1, 6, 0),                       # file
        ldx_dw(2, 1, off["f_inode"]),
        ldx_dw(8, 2, off["i_ino"]),
        stx_dw(10, 8, -40),
        ldx_dw(3, 2, off["i_sb"]),
        ldx_w(9, 3, off["s_dev"]),
        stx_w(10, 9, -32),
        st_w(10, -28, 0),
        ld_map_fd(1, m["files"]),
        mov_reg(2, 10), add_imm(2, -40),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        *_sec_who(off, m["who"], (ROLE_GATE,), "allow"),
        mov_imm(7, SECRET_MARK),
        *_sec_tail(m["tries"]),
    ])


def _v_pin_1054d671(off: dict, m: dict) -> bytes:
    """De 55a72a77 (variante 1054d671)."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(2, 6, 0),                       # el directorio (inode)
        ldx_dw(8, 2, off["i_ino"]),
        stx_dw(10, 8, -40),
        ldx_dw(3, 2, off["i_sb"]),
        ldx_w(9, 3, off["s_dev"]),
        stx_w(10, 9, -32),
        st_w(10, -28, 0),
        ld_map_fd(1, m["pins"]),
        mov_reg(2, 10), add_imm(2, -40),
        call(HELPER_MAP_LOOKUP),
        ("jne_imm", 0, 0, "guarded"),
        ldx_dw(1, 6, 8),                       # dentry
        ldx_dw(2, 1, off["d_inode"]),
        ("jeq_imm", 2, 0, "allow"),            # un dentry negativo (el verificador exige mirarlo)
        ldx_dw(8, 2, off["i_ino"]),
        stx_dw(10, 8, -40),
        ldx_dw(3, 2, off["i_sb"]),
        ldx_w(9, 3, off["s_dev"]),
        stx_w(10, 9, -32),
        ld_map_fd(1, m["pins"]),
        mov_reg(2, 10), add_imm(2, -40),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        "guarded",
        *_sec_who(off, m["who"], (ROLE_GATE,), "allow"),
        *_sec_vacant(m["occupied"], "allow"),
        mov_imm(7, PIN_MARK),
        *_sec_tail(m["tries"]),
    ])


def _v_pin_40243182(off: dict, m: dict) -> bytes:
    """De 77bbc160 (variante 40243182)."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(2, 6, 0),                       # el directorio (inode)
        ldx_dw(8, 2, off["i_ino"]),
        stx_dw(10, 8, -40),
        ldx_dw(3, 2, off["i_sb"]),
        ldx_w(9, 3, off["s_dev"]),
        stx_w(10, 9, -32),
        st_w(10, -28, 0),
        ld_map_fd(1, m["pins"]),
        mov_reg(2, 10), add_imm(2, -40),
        call(HELPER_MAP_LOOKUP),
        ("jne_imm", 0, 0, "guarded"),
        ldx_dw(1, 6, 8),                       # dentry
        ldx_dw(2, 1, off["d_inode"]),
        ldx_dw(8, 2, off["i_ino"]),
        stx_dw(10, 8, -40),
        ldx_dw(3, 2, off["i_sb"]),
        ldx_w(9, 3, off["s_dev"]),
        stx_w(10, 9, -32),
        ld_map_fd(1, m["pins"]),
        mov_reg(2, 10), add_imm(2, -40),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        "guarded",
        *_sec_who(off, m["who"], (ROLE_GATE,), "allow"),
        *_sec_vacant(m["occupied"], "allow"),
        mov_imm(7, 252),
        *_sec_tail(m["tries"]),
    ])


def _v_pin_c7b24251(off: dict, m: dict) -> bytes:
    """De c55e99e4 (variante c7b24251)."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(2, 6, 0),                       # el directorio (inode)
        ldx_dw(8, 2, off["i_ino"]),
        stx_dw(10, 8, -40),
        ldx_dw(3, 2, off["i_sb"]),
        ldx_w(9, 3, off["s_dev"]),
        stx_w(10, 9, -32),
        st_w(10, -28, 0),
        ld_map_fd(1, m["pins"]),
        mov_reg(2, 10), add_imm(2, -40),
        call(HELPER_MAP_LOOKUP),
        ("jne_imm", 0, 0, "guarded"),
        ldx_dw(1, 6, 8),                       # dentry
        ldx_dw(2, 1, off["d_inode"]),
        ("jeq_imm", 2, 0, "allow"),            # un dentry negativo (el verificador exige mirarlo)
        ldx_dw(8, 2, off["i_ino"]),
        stx_dw(10, 8, -40),
        ldx_dw(3, 2, off["i_sb"]),
        ldx_w(9, 3, off["s_dev"]),
        stx_w(10, 9, -32),
        ld_map_fd(1, m["pins"]),
        mov_reg(2, 10), add_imm(2, -40),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        "guarded",
        *_sec_who(off, m["who"], (ROLE_GATE,), "allow"),
        *_sec_vacant(m["occupied"], "allow"),
        mov_imm(7, 252),
        *_sec_tail(m["tries"]),
    ])


def _v_umount_1d745d7d(off: dict, m: dict) -> bytes:
    """De c55e99e4 (variante 1d745d7d)."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(1, 6, 0),                       # vfsmount
        ldx_dw(3, 1, off["mnt_sb"]),
        ldx_w(9, 3, off["s_dev"]),
        mov_imm(8, 0),
        stx_dw(10, 8, -40),
        stx_w(10, 9, -32),
        st_w(10, -28, 0),
        ld_map_fd(1, m["pins"]),
        mov_reg(2, 10), add_imm(2, -40),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        *_sec_who(off, m["who"], (ROLE_GATE,), "allow"),
        *_sec_vacant(m["occupied"], "allow"),
        mov_imm(7, 252),
        *_sec_tail(m["tries"]),
    ])


# enlace → constructores de versiones anteriores
def _v_open_24807a19(off: dict, m: dict) -> bytes:
    """El open del esquema 3 (variante 24807a19)."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(1, 6, 0),                       # file
        ldx_dw(2, 1, off["f_inode"]),
        ldx_dw(8, 2, off["i_ino"]),
        stx_dw(10, 8, -40),
        ldx_dw(3, 2, off["i_sb"]),
        ldx_w(9, 3, off["s_dev"]),
        stx_w(10, 9, -32),
        ldx_w(4, 2, off["i_generation"]),      # lab de gatepin: la generación (un inodo reutilizado no es el mismo)
        stx_w(10, 4, -28),
        ld_map_fd(1, m["files"]),
        mov_reg(2, 10), add_imm(2, -40),
        call(HELPER_MAP_LOOKUP),
        ("jne_imm", 0, 0, "listed"),
        st_w(10, -28, 0),                      # lo que se apuntó sin generación (cgroupfs)
        ld_map_fd(1, m["files"]),
        mov_reg(2, 10), add_imm(2, -40),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        "listed",
        # gatepin (revisión M5): el relevo de una actualización atiende las cuentas con esos secretos mientras no hay gate
        *_sec_who(off, m["who"], (ROLE_GATE, ROLE_RELAY), "allow"),
        mov_imm(7, SECRET_MARK),
        *_sec_tail(m["tries"]),
    ])


def _v_rename_082b6510(off: dict, m: dict) -> bytes:
    """El rename del esquema 3 (variante 082b6510)."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(2, 6, 0),                       # old_dir
        *_sec_pinned(off, m, 2),
        ("jne_imm", 0, 0, "guarded"),
        ldx_dw(1, 6, 8),                       # old_dentry
        ldx_dw(2, 1, off["d_inode"]),
        ("jeq_imm", 2, 0, "to"),
        *_sec_pinned(off, m, 2),
        ("jne_imm", 0, 0, "guarded"),
        "to",
        ldx_dw(2, 6, 16),                      # new_dir
        *_sec_pinned(off, m, 2),
        ("jne_imm", 0, 0, "guarded"),
        ldx_dw(1, 6, 24),                      # new_dentry (negativo si el destino no existe)
        ldx_dw(2, 1, off["d_inode"]),
        ("jeq_imm", 2, 0, "allow"),
        *_sec_pinned(off, m, 2),
        ("jeq_imm", 0, 0, "allow"),
        "guarded",
        *_sec_who(off, m["who"], (ROLE_GATE,), "allow"),
        *_sec_vacant(m["occupied"], "allow"),
        mov_imm(7, PIN_MARK),
        *_sec_tail(m["tries"]),
    ])


def _v_umount_a7892f18(off: dict, m: dict) -> bytes:
    """El umount del esquema 3 (variante a7892f18)."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(1, 6, 0),                       # vfsmount
        ldx_dw(3, 1, off["mnt_sb"]),
        ldx_w(9, 3, off["s_dev"]),
        mov_imm(8, 0),
        stx_dw(10, 8, -40),
        stx_w(10, 9, -32),
        st_w(10, -28, 0),
        ld_map_fd(1, m["pins"]),
        mov_reg(2, 10), add_imm(2, -40),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        *_sec_who(off, m["who"], (ROLE_GATE,), "allow"),
        *_sec_vacant(m["occupied"], "allow"),
        mov_imm(7, PIN_MARK),
        *_sec_tail(m["tries"]),
    ])


def _v_umount_af1a6ffb(off: dict, m: dict) -> bytes:
    """El umount de los esquemas 4 a 7 hasta 4d41c972 (dev 0.1.2): sin distinguir los montajes del mismo bpffs."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(1, 6, 0),                       # vfsmount
        ldx_dw(3, 1, off["mnt_sb"]),
        ldx_w(9, 3, off["s_dev"]),
        mov_imm(8, 0),
        stx_dw(10, 8, -40),
        stx_w(10, 9, -32),
        st_w(10, -28, 0),
        ld_map_fd(1, m["pins"]),
        mov_reg(2, 10), add_imm(2, -40),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        *_sec_who(off, m["who"], (ROLE_GATE,), "allow"),
        *_sec_vacant(m["occupied"], "allow"),
        mov_imm(7, PIN_MARK),
        *_sec_tail_4(m["tries"]),
    ])


def _v_map_f811ca94(off: dict, m: dict) -> bytes:
    """El map del esquema 3 (variante f811ca94)."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(1, 6, 0),                       # bpf_map
        ldx_w(8, 1, off["map_id"]),
        stx_w(10, 8, -32),
        ld_map_fd(1, m["ids"]),
        mov_reg(2, 10), add_imm(2, -32),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        ldx_w(9, 0, 0),                        # el valor (r9: sobrevive a las llamadas)
        ldx_dw(2, 6, 8),                       # fmode
        and_imm(2, FMODE_WRITE_BIT),
        ("jeq_imm", 9, IDS_ANY_FD, "strict"),
        ("jeq_imm", 2, 0, "allow"),            # para leer: cualquiera
        ("ja", "who"),
        "strict",                              # lo negado del gate: para leer o escribir, solo el registrado
        "who",
        *_sec_who(off, m["who"], (ROLE_GATE, ROLE_GUARD, ROLE_RELAY), "allow"),
        mov_imm(7, MAPW_MARK),
        *_sec_tail(m["tries"]),
    ])


def _sec_target_relay_3(off: dict, who_fd: int, task_reg: int, no: str) -> list:
    """El relevo, como lo miraban los programas hasta 77904260: el comienzo del group_leader, sin comparar el puntero
    con 0 (Linux lo da por no nulo; los de ahora lo miran, por si deja de darlo)."""
    return [
        ldx_w(8, task_reg, off["tgid"]),
        stx_w(10, 8, -16),
        st_w(10, -12, ROLE_RELAY),
        ldx_dw(2, task_reg, off["group_leader"]),
        ldx_dw(3, 2, off["start"]),
        div_imm(3, NSEC_PER_TICK),
        stx_dw(10, 3, -8),
        ld_map_fd(1, who_fd), mov_reg(2, 10), add_imm(2, -16),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, no),
        call(HELPER_PID_TGID), rsh_imm(0, 32),
        ("jeq_reg", 0, 8, no),                 # él mismo
    ]


def _v_kill_21fb7237(off: dict, m: dict) -> bytes:
    """El kill del esquema 3 (variante 21fb7237)."""
    return assemble([
        mov_reg(6, 1),
        ldx_w(7, 6, 16),                       # la señal (tercer argumento)
        *[("jeq_imm", 7, sig, "allow") for sig in RELAY_OK_SIGNALS],
        ldx_dw(1, 6, 0),                       # el destino
        *_sec_target_relay_3(off, m["who"], 1, "allow"),
        *_sec_who(off, m["who"], (ROLE_GATE, ROLE_GUARD, ROLE_RELAY), "allow"),
        *_sec_tail(m["tries"]),
    ])


def _v_ptrace_a2d824ca(off: dict, m: dict) -> bytes:
    """El ptrace del esquema 3 (variante a2d824ca)."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(2, 6, 8),                       # mode
        and_imm(2, PTRACE_MODE_ATTACH),
        ("jeq_imm", 2, 0, "allow"),
        ldx_dw(1, 6, 0),                       # el destino
        *_sec_target_relay_3(off, m["who"], 1, "allow"),
        *_sec_who(off, m["who"], (ROLE_GATE, ROLE_GUARD, ROLE_RELAY), "allow"),
        mov_imm(7, PTRACE_MARK),
        *_sec_tail(m["tries"]),
    ])


def _v_free_2c8f2019(off: dict, m: dict) -> bytes:
    """pinroot (dev 0.1.2, antes de P2): task_free sin mirar el líder de la tarea."""
    out = [
        mov_reg(6, 1),
        ldx_dw(1, 6, 0),
        ("jeq_imm", 1, 0, "out"),
        ldx_w(2, 1, off["pid"]),
        ldx_w(3, 1, off["tgid"]),
        ("jne_reg", 2, 3, "out"),
        stx_w(10, 3, -16),
        ldx_dw(2, 1, off["start"]),
        div_imm(2, NSEC_PER_TICK),
        stx_dw(10, 2, -8),
        st_dw(10, -24, 1),
    ]
    for role in (ROLE_GATE, ROLE_GUARD, ROLE_RELAY):
        nxt = f"free_next{role}"
        out += [st_w(10, -12, role), ld_map_fd(1, m["who"]), mov_reg(2, 10), add_imm(2, -16),
                call(HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, nxt),
                ld_map_fd(1, m["gone"]), mov_reg(2, 10), add_imm(2, -16), mov_reg(3, 10), add_imm(3, -24),
                mov_imm(4, BPF_ANY), call(HELPER_MAP_UPDATE),
                nxt]
    return assemble(out + ["out", mov_imm(0, 0), exit_()])


def _v_free_238f02b5(off: dict, m: dict) -> bytes:
    """pinroot (dev 0.1.2, con P2 y antes de mirar si el líder es nulo): task_free."""
    out = [
        mov_reg(6, 1),
        ldx_dw(1, 6, 0),
        ("jeq_imm", 1, 0, "out"),
        ldx_w(2, 1, off["pid"]),
        ldx_w(3, 1, off["tgid"]),
        ("jne_reg", 2, 3, "out"),
        ldx_dw(2, 1, off["group_leader"]),
        ("jne_reg", 2, 1, "out"),
        stx_w(10, 3, -16),
        ldx_dw(2, 1, off["start"]),
        div_imm(2, NSEC_PER_TICK),
        stx_dw(10, 2, -8),
        st_dw(10, -24, 1),
    ]
    for role in (ROLE_GATE, ROLE_GUARD, ROLE_RELAY):
        nxt = f"free_next{role}"
        out += [st_w(10, -12, role), ld_map_fd(1, m["who"]), mov_reg(2, 10), add_imm(2, -16),
                call(HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, nxt),
                ld_map_fd(1, m["gone"]), mov_reg(2, 10), add_imm(2, -16), mov_reg(3, 10), add_imm(3, -24),
                mov_imm(4, BPF_ANY), call(HELPER_MAP_UPDATE),
                nxt]
    return assemble(out + ["out", mov_imm(0, 0), exit_()])


def _v_open_0f8ed0e5(off: dict, m: dict) -> bytes:
    """El open del esquema 4 hasta 77904260 (variante 0f8ed0e5): file->f_inode sin comparar con 0."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(1, 6, 0),                       # file
        ldx_dw(2, 1, off["f_inode"]),
        ldx_dw(8, 2, off["i_ino"]),
        stx_dw(10, 8, -40),
        ldx_dw(3, 2, off["i_sb"]),
        ldx_w(9, 3, off["s_dev"]),
        stx_w(10, 9, -32),
        ldx_w(4, 2, off["i_generation"]),
        stx_w(10, 4, -28),
        ld_map_fd(1, m["files"]),
        mov_reg(2, 10), add_imm(2, -40),
        call(HELPER_MAP_LOOKUP),
        ("jne_imm", 0, 0, "listed"),
        st_w(10, -28, 0),
        ld_map_fd(1, m["files"]),
        mov_reg(2, 10), add_imm(2, -40),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        "listed",
        *_sec_who(off, m["who"], (ROLE_GATE, ROLE_RELAY), "allow"),
        mov_imm(7, SECRET_MARK),
        *_sec_tail_4(m["tries"]),
    ])


def _v_open_4ff3c0ec(off: dict, m: dict) -> bytes:
    """El open de 0.1.3rc1 (variante 4ff3c0ec): lo del guardián registrado también se cuenta en `tries`."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(1, 6, 0),                       # file
        ldx_dw(2, 1, off["f_inode"]),
        ("jeq_imm", 2, 0, "allow"),
        ldx_dw(8, 2, off["i_ino"]),
        stx_dw(10, 8, -40),
        ldx_dw(3, 2, off["i_sb"]),
        ldx_w(9, 3, off["s_dev"]),
        stx_w(10, 9, -32),
        ldx_w(4, 2, off["i_generation"]),
        stx_w(10, 4, -28),
        ld_map_fd(1, m["files"]),
        mov_reg(2, 10), add_imm(2, -40),
        call(HELPER_MAP_LOOKUP),
        ("jne_imm", 0, 0, "listed"),
        st_w(10, -28, 0),
        ld_map_fd(1, m["files"]),
        mov_reg(2, 10), add_imm(2, -40),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        "listed",
        *_sec_who(off, m["who"], (ROLE_GATE, ROLE_RELAY), "allow"),
        mov_imm(7, SECRET_MARK),
        *_sec_tail_4(m["tries"]),
    ])


def _v_open_c21920dc(off: dict, m: dict) -> bytes:
    """El open de los esquemas 12 y 13 (variante c21920dc): como el de 0.1.3rc1, con lo negado apuntado por destino."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(1, 6, 0),                       # file
        ldx_dw(2, 1, off["f_inode"]),
        ("jeq_imm", 2, 0, "allow"),
        ldx_dw(8, 2, off["i_ino"]),
        stx_dw(10, 8, -40),
        ldx_dw(3, 2, off["i_sb"]),
        ldx_w(9, 3, off["s_dev"]),
        stx_w(10, 9, -32),
        ldx_w(4, 2, off["i_generation"]),
        stx_w(10, 4, -28),
        ld_map_fd(1, m["files"]),
        mov_reg(2, 10), add_imm(2, -40),
        call(HELPER_MAP_LOOKUP),
        ("jne_imm", 0, 0, "listed"),
        st_w(10, -28, 0),
        ld_map_fd(1, m["files"]),
        mov_reg(2, 10), add_imm(2, -40),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        "listed",
        *_sec_who(off, m["who"], (ROLE_GATE, ROLE_RELAY), "allow"),
        mov_imm(7, SECRET_MARK),
        *_sec_tail_now(m["tries"]),
    ])


def _v_kill_b5114a90(off: dict, m: dict) -> bytes:
    """El kill del esquema 4 hasta 77904260 (variante b5114a90)."""
    return assemble([
        mov_reg(6, 1),
        ldx_w(7, 6, 16),                       # la señal (tercer argumento)
        *[("jeq_imm", 7, sig, "allow") for sig in RELAY_OK_SIGNALS],
        ldx_dw(1, 6, 0),                       # el destino
        *_sec_target_relay_3(off, m["who"], 1, "allow"),
        *_sec_who(off, m["who"], (ROLE_GATE, ROLE_GUARD, ROLE_RELAY), "allow"),
        *_sec_tail_4(m["tries"]),
    ])


def _v_ptrace_7340bf5a(off: dict, m: dict) -> bytes:
    """El ptrace del esquema 4 hasta 77904260 (variante 7340bf5a)."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(2, 6, 8),                       # mode
        and_imm(2, PTRACE_MODE_ATTACH),
        ("jeq_imm", 2, 0, "allow"),
        ldx_dw(1, 6, 0),                       # el destino
        *_sec_target_relay_3(off, m["who"], 1, "allow"),
        *_sec_who(off, m["who"], (ROLE_GATE, ROLE_GUARD, ROLE_RELAY), "allow"),
        mov_imm(7, PTRACE_MARK),
        *_sec_tail_4(m["tries"]),
    ])

def _tree_rule_8(off: dict, m: dict, deny: str, allow: str) -> list:
    """Los árboles de Arx hasta el esquema 8: si vive el gate se miraba antes que quién está registrado."""
    return [*_tree_gate_down(m, deny, allow), *_sec_who(off, m["who"], (ROLE_GATE, ROLE_GUARD, ROLE_RELAY), allow),
            *_tree_granted(off, m, allow)]


@one_target()
def _v_tree_unlink_55369835(off: dict, m: dict) -> bytes:
    """Del esquema 8 (l_tree_unlink, l_tree_rmdir)."""
    return tree_unlink_program(off, m, rule=_tree_rule_8)


@one_target()
def _v_tree_rename_895f9ad5(off: dict, m: dict) -> bytes:
    """Del esquema 8 (l_tree_rename)."""
    return tree_rename_program(off, m, rule=_tree_rule_8)


@one_target()
def _v_tree_ptrunc_ea983fe2(off: dict, m: dict) -> bytes:
    """Del esquema 8 (l_tree_ptrunc)."""
    return tree_trunc_program(off, m, rule=_tree_rule_8)


@one_target()
def _v_tree_ftrunc_42915276(off: dict, m: dict) -> bytes:
    """Del esquema 8 (l_tree_ftrunc)."""
    return tree_trunc_program(off, m, file=True, rule=_tree_rule_8)


@one_target()
def _v_tree_link_640cf1e5(off: dict, m: dict) -> bytes:
    """Del esquema 8 (l_tree_link)."""
    return tree_trunc_program(off, m, link=True, rule=_tree_rule_8)


@one_target()
def _v_tree_open_69d08f6f(off: dict, m: dict) -> bytes:
    """Del esquema 8 (l_tree_open)."""
    return tree_code_program(off, m, rule=_tree_rule_8)


@one_target()
def _v_tree_setattr_2ec722bf(off: dict, m: dict) -> bytes:
    """Del esquema 8 (l_tree_setattr)."""
    return tree_code_program(off, m, setattr=True, rule=_tree_rule_8)



def _sec_target_relay_4(off: dict, who_fd: int, task_reg: int, no: str) -> list:
    """El relevo, como lo miraba el kill del esquema 5: con el group_leader comparado con 0."""
    out = _sec_target_relay_3(off, who_fd, task_reg, no)
    return [*out[:4], ("jeq_imm", 2, 0, no), *out[4:]]


def _v_kill_bc1302a5(off: dict, m: dict) -> bytes:
    """El kill del esquema 5 (variante bc1302a5): solo el relevo."""
    return assemble([
        mov_reg(6, 1),
        ldx_w(7, 6, 16),                       # la señal (tercer argumento)
        *[("jeq_imm", 7, sig, "allow") for sig in RELAY_OK_SIGNALS],
        ldx_dw(1, 6, 0),                       # el destino
        *_sec_target_relay_4(off, m["who"], 1, "allow"),
        *_sec_who(off, m["who"], (ROLE_GATE, ROLE_GUARD, ROLE_RELAY), "allow"),
        *_sec_tail_4(m["tries"]),
    ])


def _v_keep_ioctl_370642dc(off: dict, m: dict) -> bytes:
    """Las órdenes sobre un fichero de una versión, en los esquemas 13 y 14: sin las de device-mapper."""
    return keep_ioctl_program(off, m, tables=False)


def _v_prog_d3b0add4(off: dict, m: dict) -> bytes:
    """El que mira los programas de sysctl, hasta el esquema 15: abría uno que cambia lo que escriben los demás solo el gate."""
    return sec_prog_program(off, m, looks=False)


def _v_map_849d6b0f(off: dict, m: dict) -> bytes:
    """El que da los mapas del conjunto, hasta el esquema 17: sin quien acaba de presentar el valor de salida."""
    return sec_map_program(off, m, claims=False)


def _v_tree_rmdir_ec9531cc(off: dict, m: dict) -> bytes:
    """El que guarda los directorios de los árboles, hasta el esquema 18: con la marca de quitar un fichero."""
    return tree_unlink_program(off, m)


OLD_BUILDS = {
    "l_free": (_v_free_2c8f2019, _v_free_238f02b5,),
    "l_ptrace": (_v_ptrace_a2d824ca, _v_ptrace_7340bf5a,),
    "l_kill": (_v_kill_21fb7237, _v_kill_b5114a90, _v_kill_bc1302a5,),
    "l_ioctl": (_v_open_ce9c4381, _v_open_24807a19, _v_open_0f8ed0e5, _v_open_4ff3c0ec, _v_open_c21920dc),
    "l_ioctl32": (_v_open_24807a19, _v_open_0f8ed0e5, _v_open_4ff3c0ec, _v_open_c21920dc),
    "l_lock": (_v_open_ce9c4381, _v_open_24807a19, _v_open_0f8ed0e5, _v_open_4ff3c0ec, _v_open_c21920dc),
    "l_map": (_v_map_047bf4da, _v_map_25536b52, _v_map_3ff39c5a, _v_map_7a8e1e6b, _v_map_97b756e2, _v_map_f811ca94, _v_map_849d6b0f),
    "l_open": (_v_open_ce9c4381, _v_open_c5c46f5e, _v_open_24807a19, _v_open_0f8ed0e5, _v_open_4ff3c0ec, _v_open_c21920dc),
    "l_rename": (_v_pin_1054d671, _v_pin_40243182, _v_pin_c7b24251, _v_rename_082b6510,),
    "l_umount": (_v_umount_af1a6ffb, _v_umount_1d745d7d, _v_umount_a7892f18,),
    "l_unlink": (_v_pin_40243182, _v_pin_c7b24251, _v_pin_1054d671,),
    "l_tree_unlink": (_v_tree_unlink_55369835,),
    "l_tree_rmdir": (_v_tree_unlink_55369835, _v_tree_rmdir_ec9531cc),
    "l_tree_rename": (_v_tree_rename_895f9ad5,),
    "l_tree_ptrunc": (_v_tree_ptrunc_ea983fe2,),
    "l_tree_ftrunc": (_v_tree_ftrunc_42915276,),
    "l_tree_link": (_v_tree_link_640cf1e5,),
    "l_tree_open": (_v_tree_open_69d08f6f,),
    "l_tree_setattr": (_v_tree_setattr_2ec722bf,),
    "l_prog": (_v_prog_d3b0add4,),
    "l_keep_ioctl": (_v_keep_ioctl_370642dc,),
    "l_keep_ioctl32": (_v_keep_ioctl_370642dc,),
}
# resumen (sha1, 8) del código de cada uno con DIGEST_OFF/DIGEST_MAPS: lo comprueban las pruebas
DIGEST_OFF = {'s_magic': 20, 'group_leader': 1, 'start': 2, 'f_inode': 3, 'i_ino': 4, 'i_sb': 5, 's_dev': 6, 'd_inode': 7, 'mnt_sb': 8, 'map_id': 9, 'i_generation': 10, 'tgid': 11, 'pid': 12,
              'd_name': 21, 'qstr_name': 22, 'p_dentry': 23, 'd_parent': 24, 'real_parent': 26, 'f_path': 27,
              'f_mode': 28, 'ia_valid': 29, 'setattr_dentry': 1, 'd_sb': 34, 's_root': 35, 'i_mode': 36,
              'btrfs': {'btrfs_root': 1, 'btrfs_vfs_inode': 2, 'btrfs_anon_dev': 3}}
DIGEST_MAPS = {'who': 3, 'files': 4, 'pins': 5, 'ids': 6, 'occupied': 7, 'tries': 8, 'episode': 9, 'gone': 10,
               'lead': 11, 'left': 12, 'roots': 13, 'store': 14, 'tx': 15, 'allow': 16, 'code': 17, 'keep': 18, 'exit': 20}
DIGESTS = {
    "_v_free_2c8f2019": "2c8f2019",
    "_v_free_238f02b5": "238f02b5",
    "_v_open_24807a19": "24807a19",
    "_v_rename_082b6510": "082b6510",
    "_v_umount_a7892f18": "a7892f18",
    "_v_umount_af1a6ffb": "af1a6ffb",
    "_v_map_f811ca94": "f811ca94",
    "_v_kill_21fb7237": "21fb7237",
    "_v_ptrace_a2d824ca": "a2d824ca",
    "_v_open_ce9c4381": "ce9c4381",
    "_v_map_047bf4da": "047bf4da",
    "_v_map_25536b52": "25536b52",
    "_v_map_3ff39c5a": "3ff39c5a",
    "_v_map_7a8e1e6b": "7a8e1e6b",
    "_v_map_97b756e2": "97b756e2",
    "_v_open_c5c46f5e": "c5c46f5e",
    "_v_pin_1054d671": "1054d671",
    "_v_pin_40243182": "40243182",
    "_v_pin_c7b24251": "c7b24251",
    "_v_umount_1d745d7d": "1d745d7d",
    "_v_open_0f8ed0e5": "0f8ed0e5",
    "_v_open_4ff3c0ec": "4ff3c0ec",
    "_v_open_c21920dc": "c21920dc",
    "_v_kill_b5114a90": "b5114a90",
    "_v_kill_bc1302a5": "bc1302a5",
    "_v_ptrace_7340bf5a": "7340bf5a",
    "_v_tree_unlink_55369835": "55369835",
    "_v_tree_rename_895f9ad5": "895f9ad5",
    "_v_tree_ptrunc_ea983fe2": "ea983fe2",
    "_v_tree_ftrunc_42915276": "42915276",
    "_v_tree_link_640cf1e5": "640cf1e5",
    "_v_tree_open_69d08f6f": "69d08f6f",
    "_v_tree_setattr_2ec722bf": "2ec722bf",
    "_v_keep_ioctl_370642dc": "370642dc",
    "_v_map_849d6b0f": "849d6b0f",
    "_v_tree_rmdir_ec9531cc": "ec9531cc",
}


# con todo lo que un constructor mira: uno al que le falta un mapa puede dar otro programa, o el vacío
WHOLE_OFF = {**DIGEST_OFF, "p_type": 40, "p_aux": 41, "a_dst": 42, "p_len": 43, "p_insns": 44, "a_id": 45,
             "sysctl_entry": 46, "procname": 47}
WHOLE_MAPS = {**DIGEST_MAPS, "knobs": 18, "judged": 19}
# los del esquema 11 (0.1.3rc1) que apuntan lo que niegan: los constructores de ahora, como apuntaban entonces
# (one_target). Con el resumen de cada uno (WHOLE_OFF/WHOLE_MAPS), para que quien cambie uno de los de ahora deje aquí el
# de antes
SCHEMA_11 = {
    "l_open": "4ff3c0ec", "l_unlink": "924cf598", "l_rename": "19569dc9", "l_umount": "7c22cc8f",
    "l_map": "3031ccfe", "l_kill": "91f32f46", "l_ptrace": "06bc7aa5", "l_ioctl": "4ff3c0ec", "l_lock": "4ff3c0ec",
    "l_ioctl32": "4ff3c0ec", "l_bpf": "ec27d904", "l_rmdir": "924cf598", "l_mkdir": "ba78cb9d",
    "l_symlink": "ba78cb9d", "l_create": "ba78cb9d", "l_link": "198f5907", "l_renin": "065f600c",
    "l_mount": "d010e3d4", "l_mvmount": "d010e3d4", "l_tree_unlink": "8be75f6c", "l_tree_rmdir": "8be75f6c",
    "l_tree_rename": "8cd070e3", "l_tree_ptrunc": "830c388d", "l_tree_ftrunc": "2250b3e3",
    "l_tree_link": "bb7b6029", "l_tree_open": "474c0b2e", "l_tree_setattr": "b5c5a94d", "l_sigio": "cce092b6",
    "l_limit": "f57b5daf", "l_prog": "55804a67", "l_switch": "55fefa93",
}


def schema_11(link: str) -> tuple:
    """El programa del esquema 11 de ese enlace, si es de los que apuntan lo que niegan."""
    return (_SCHEMA_11[link],) if link in _SCHEMA_11 else ()


# el de abrir cambió en el esquema 14: el de entonces sale del de los esquemas 12 y 13
# el de los programas de sysctl, en el 16
_THEN = {sec_open_program: _v_open_c21920dc, sec_prog_program: _v_prog_d3b0add4,
         sec_map_program: _v_map_849d6b0f, tree_rmdir_program: _v_tree_rmdir_ec9531cc}
_SCHEMA_11 = {link: one_target()(_THEN.get(build, build))
              for _hook, link, build, _name in SEC_PROGRAMS if link in SCHEMA_11}
