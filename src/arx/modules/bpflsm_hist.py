"""Arx · bpflsm_hist: los programas del conjunto de los secretos de versiones anteriores de Arx, para reconocerlos.

Un conjunto creado por una versión anterior lleva los programas de esa versión. Al adoptarlo, el gate los reconoce por su
tag (SecretGuard.expected_tags) y los sustituye por los de esta versión (mend, upgrade_programs); lo que no es ninguno de
estos ni de los de ahora es ajeno. Cada función reproduce, byte a byte, el código de la versión que se indica (lo
comprueba tests/test_0112_gatepin9.py con el resumen de su código).
"""
from __future__ import annotations

from arx.modules.bpflsm import (  # noqa: F401
    FMODE_WRITE_BIT, HELPER_MAP_LOOKUP, IDS_ANY_FD, MAPW_MARK, PIN_MARK, ROLE_GATE, ROLE_GUARD, ROLE_RELAY,
    SECRET_MARK, _sec_tail, _sec_vacant, _sec_who, add_imm, and_imm, assemble, call, ld_map_fd, ldx_dw, ldx_w,
    mov_imm, mov_reg, st_w, stx_dw, stx_w)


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
OLD_BUILDS = {
    "l_ioctl": (_v_open_ce9c4381,),
    "l_lock": (_v_open_ce9c4381,),
    "l_map": (_v_map_047bf4da, _v_map_25536b52, _v_map_3ff39c5a, _v_map_7a8e1e6b, _v_map_97b756e2,),
    "l_open": (_v_open_ce9c4381, _v_open_c5c46f5e,),
    "l_rename": (_v_pin_1054d671, _v_pin_40243182, _v_pin_c7b24251,),
    "l_umount": (_v_umount_1d745d7d,),
    "l_unlink": (_v_pin_40243182, _v_pin_c7b24251,),
}
# resumen (sha1, 8) del código de cada uno con DIGEST_OFF/DIGEST_MAPS: lo comprueban las pruebas
DIGEST_OFF = {'group_leader': 1, 'start': 2, 'f_inode': 3, 'i_ino': 4, 'i_sb': 5, 's_dev': 6, 'd_inode': 7, 'mnt_sb': 8, 'map_id': 9, 'i_generation': 10, 'tgid': 11}
DIGEST_MAPS = {'who': 3, 'files': 4, 'pins': 5, 'ids': 6, 'occupied': 7, 'tries': 8, 'episode': 9}
DIGESTS = {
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
}
