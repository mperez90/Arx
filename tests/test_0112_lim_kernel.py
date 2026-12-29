"""0.1.2 · lim-kernel (pista L1, los límites del núcleo, de los procesos y de la memoria): la lógica.

Lo del núcleo (los programas eBPF con el verificador de verdad) se prueba como root en Linux en
test_0112_lim_kernel_root.py; aquí, que todo se ensambla, el juicio de lo apuntado, las piezas de Python y el juicio con
un /proc de mentira en un directorio temporal (no se simula lo que se prueba: el juicio lee ficheros como los de /proc).
Corre con:  python -m unittest discover -s tests
"""
import os
import tempfile

os.environ["ARX_LANG"] = "es"
_TMP = tempfile.mkdtemp(prefix="arx-limk-")
__import__("atexit").register(__import__("shutil").rmtree, _TMP, True)   # nada se queda en el disco
from unittest import mock  # noqa: E402
# El estado y la configuración de este módulo, solo mientras corren sus pruebas (setUpModule y tearDownModule): unittest importa todos
# los módulos antes de correr ninguno, y lo puesto aquí al importar se quedaba para las pruebas de los demás
_ARX_ENV = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(_TMP, "state"),
                                        "ARX_CONFIG_DIR": os.path.join(_TMP, "cfg")})

import contextlib  # noqa: E402
import struct  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import bpflsm as b  # noqa: E402
from arx.modules import ctrescape, kguard, kshield, procid, response, safepath, selfprotect  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)

PID = 3999902   # un pid de evento que no es el de la prueba (should_stop nunca para al propio proceso)
# desplazamientos de mentira (el ensamblador no los mira; el verificador sí, en la prueba de root)
OFF = {"hooks": {h: i for i, h in enumerate(kguard.HOOKS, 1)}, "loginuid": 2000, "tgid": 1200, "comm": 1800,
       "cred_uid": 4, "cred_euid": 20, "cred_suid": 12, "cred_fsuid": 32, "cred_gid": 12, "cred_egid": 28,
       "cred_sgid": 20, "cred_fsgid": 36, "f_mode": 20, "f_inode": 32, "i_mode": 0, "i_rdev": 60, "i_ino": 64,
       "d_inode": 48, "unix_path": 760, "path_dentry": 8, "group_leader": 1440, "start_boottime": 1728, "d_name": 32,
       "d_parent": 24, "qstr_name": 8, "i_uid": 4, "mm": 2152, "exe_file": 952, "i_sb": 40, "s_dev": 16,
       "cred_user_ns": 136, "ns_level": 200, "cred_group_info": 152, "gi_ngroups": 4, "gi_gid": 8, "sk_peer_cred": 600,
       "ctime_sec": 120, "ctime_nsec": 128, "ctime_nsec_w": 4, "bprm_file": 64, "bprm_cred": 72, "f_path": 64,
       "path_mnt": 0, "mnt_flags": 16, "i_nlink": 72, "i_flags": 12, "i_link": 568, "i_size": 80, "s_magic": 96, "seals": 4,
       "shmem_vfs": 128, "proc_pid": 0, "proc_vfs": 72, "pid_numbers": 112, "upid_nr": 0, "upid_ns": 8, "child_reaper": 72, "pid_tasks": 16,
       "task_pid_links": 1500, "task_cred": 1904,
       "real_cred": 1896, "task_pid": 1376, "real_parent": 1392, "task_fs": 1900, "nsproxy": 2008, "thread_pid": 1480, "pid_level": 4,
       "fs_root": 8, "mnt_ns": 32, "mntns_inum": 16, "vfs_sb": 8, "sock_sk": 24, "map_id": 48, "mnt_idmap": 24,
       "lockdown": {"LOCKDOWN_KCORE": 22, "LOCKDOWN_DEV_MEM": 2, "LOCKDOWN_BPF_READ_KERNEL": 24,
                    "LOCKDOWN_BPF_WRITE_USER": 17, "LOCKDOWN_MSR": 8, "LOCKDOWN_IOPORT": 7},
       "arg": {"setuid": {"new": 0, "old": 1}, "setgid": {"new": 0, "old": 1}, "setgroups": {"new": 0, "old": 1},
               "ptrace": {"child": 0, "mode": 1}, "blk": {"file": 0}, "blkpg": {"file": 0, "cmd": 1},
               "agent": {"other": 1}, "userns": {}, "memexec": {"bprm": 0}, "mmapx": {"file": 0, "prot": 2, "flags": 3},
               "memopen": {"file": 0}, "credexec": {"old": 1}, "memdev": {"what": 0}, "mprot": {"vma": 0, "prot": 2},
               "heapx": {}, "sockfam": {"family": 0, "type": 1, "protocol": 2, "kern": 3}, "autoload": {"kmod_name": 0},
               "bpfask": {"cmd": 0}, "bpfprog": {"prog": 0}, "tracex": {"child": 0, "mode": 1}},
       "cgroups": 2400, "dfl_cgrp": 136, "cg_level": 200, "cg_self": 0, "cg_ancestors": 1200, "css_parent": 56, "cg_kn": 240,
       "kn_name": 16, "arg_start": 360, "arg_end": 368, "vma_anon": 104, "vma_flags": 32, "vma_file": 136, "task_files": 2880,
       "files_fdt": 32, "fdt_fd": 8, "fdt_max": 0, "fdt_cloexec": 16, "fdt_open": 24, "personality": 1108, "task_nameidata": 3000, "nd_name": 200, "filename_name": 0,
       "prog_type": 4, "prog_attach": 8, "prog_len": 12, "prog_aux": 56, "aux_func": 208, "prog_override": 25,
       "pending": 3100, "sig": 16, "signal": 3132, "shared": 64, "stopping": 100, "s_flags": 104}
NAMES = ("state", "seq", "admins", "victims", "mounted", "log", "marked", "nonadmins", "sessions", "fcaps", "userns",
         "slices", "sgids", "exempt", "hashes", "anon_ok", "swapdevs", "arxid", "agents", "credexp", "shield_state",
         "holds", "ctrs", "escapes", "esc_seq", "lineage_state", "suid_ok", "suid_aux", "copies", "copies_beat",
         "copies_ring", "powers", "unit_names", "script_buf", "script_opts", "unproven", "steps", "aliases", "tasknote",
         "exe_changes", "given", "links", "exe_names", "script_runs")
FDS = {k: n for n, k in enumerate(NAMES, 3)}


@contextlib.contextmanager
def _files_of_root():
    """Los ficheros de la prueba, como si fueran de root y nadie más pudiera escribirlos: por su ruta o por un
    descriptor (fusefence mira cada tramo con fstat donde hay O_PATH)."""
    def as_root(real):
        def got(*a, **k):
            st = real(*a, **k)
            return os.stat_result((st.st_mode & ~0o022, st.st_ino, st.st_dev, st.st_nlink, 0, 0, st.st_size,
                                   st.st_atime, st.st_mtime, st.st_ctime))
        return got
    with mock.patch.object(os, "stat", side_effect=as_root(os.stat)), \
            mock.patch.object(os, "fstat", side_effect=as_root(os.fstat)):
        yield


def maps_loaded(code: bytes) -> set[int]:
    return {struct.unpack("<i", code[i + 4:i + 8])[0] for i in range(0, len(code), 8) if code[i] == 0x18}


def helpers(code: bytes) -> set[int]:
    return {struct.unpack("<i", code[i + 4:i + 8])[0] for i in range(0, len(code), 8) if code[i] == 0x85}


@_fakeproc.isolated
class Programs(unittest.TestCase):
    """Todo se ensambla, sin etiquetas repetidas (una repetida dejaba código inalcanzable: lo encontró el verificador
    de Debian 13 en mmapx), con y sin dormir, con y sin los mapas opcionales."""

    def test_shield_hooks_assemble(self):
        for hook in kguard.SHIELD_HOOKS:
            for sleepable in (True, False):
                code = kguard.program(hook, OFF, {**FDS, "_sleepable": sleepable})
                self.assertEqual(len(code) % 8, 0, hook)
                self.assertLess(len(code) // 8, 4096, hook)
            bare = {k: v for k, v in FDS.items() if k not in ("exempt", "hashes", "anon_ok", "swapdevs", "arxid",
                                                              "agents", "copies", "copies_beat", "copies_ring")}
            kguard.program(hook, OFF, bare)

    def test_only_sleepable_programs_hash_the_file(self):
        for hook in ("memexec", "mmapx"):
            self.assertIn(kshield.HELPER_IMA_FILE_HASH, helpers(kguard.program(hook, OFF, {**FDS, "_sleepable": True})))
            self.assertNotIn(kshield.HELPER_IMA_FILE_HASH, helpers(kguard.program(hook, OFF, FDS)))

    def test_duplicate_labels_are_refused(self):
        with self.assertRaises(ValueError):
            b.assemble(["x", b.mov_imm(0, 0), "x", b.exit_()])

    def test_unsigned_magic_in_a_32_bit_compare(self):
        code = b.assemble([("jeq32_imm", 2, kshield.RAMFS_MAGIC, "y"), b.mov_imm(0, 0), "y", b.exit_()])
        self.assertEqual(code[0], 0x16)
        self.assertEqual(struct.unpack("<I", code[4:8])[0], kshield.RAMFS_MAGIC)

    def test_lineage_and_trackers_assemble(self):
        for build in (kshield.fork_program, kshield.exit_program, kshield.exec_program, kshield.track_exec_program,
                      kshield.track_setuid_program, kshield.agent_mark_program):
            code = build(OFF, FDS)
            self.assertEqual(len(code) % 8, 0)
        kshield.agent_free_program(FDS)

    def test_exec_of_a_setuid_binary_under_binfmt_misc_credentials(self):
        """Con binfmt_misc «C» (qemu-user), la cred sale de bprm->executable: también se mira su set-uid."""
        short = kshield.track_exec_program(OFF, FDS)
        full = kshield.track_exec_program({**OFF, "bprm_executable": 48}, FDS)
        self.assertGreater(len(full), len(short))

    def test_ptrace_victim_name_is_read_as_a_string(self):
        """Rocky 9 (5.14): task->comm no va rellenado de ceros tras el NUL; la clave de `victims` se lee con
        bpf_probe_read_kernel_str sobre un hueco a cero, no con los 16 bytes en bruto."""
        code = kguard.program("ptrace", OFF, FDS)
        self.assertIn(kguard.HELPER_PROBE_READ_KERNEL_STR, helpers(code))
        stores = {struct.unpack("<h", code[i + 2:i + 4])[0] for i in range(0, len(code), 8)
                  if code[i] == 0x7A and code[i + 1] & 0xF == 10}
        self.assertTrue({kguard.V + kguard.O_COMM2, kguard.V + kguard.O_COMM2 + 8} <= stores)

    def test_setgroups_without_its_hook_is_watched_at_commit_creds(self):
        """Rocky 9 (5.14, sin task_fix_setgroups): el mismo juicio en un fentry de commit_creds; no puede negar, así que
        el núcleo le manda SIGSTOP (se para antes de ejecutar nada con el grupo) y lo apunta como DEC_KSTOP."""
        fentry = kguard.program("setgroups", OFF, {**FDS, "_fentry": True})
        lsm = kguard.program("setgroups", OFF, FDS)
        self.assertIn(kguard.HELPER_SEND_SIGNAL, helpers(fentry))
        self.assertNotIn(kguard.HELPER_SEND_SIGNAL, helpers(lsm))
        movs = {struct.unpack("<i", fentry[i + 4:i + 8])[0] for i in range(0, len(fentry), 8)
                if fentry[i] == 0xB7 and fentry[i + 1] & 0xF == 1}
        self.assertTrue({kguard.DEC_KSTOP, kguard.SIGSTOP} <= movs)
        value = bytearray(104)
        struct.pack_into("<Q", value, kguard.O_DEC, kguard.DEC_KSTOP | kguard.CLS_NONADMIN << 8)
        # un pid que no puede ser el de la prueba (should_stop nunca para al propio proceso: en un contenedor de la CI
        # la prueba puede tener un pid pequeño, el 77 de antes salió en Fedora)
        ev = kguard.decode(struct.pack("<Q", kguard.KIND["setgroups"] << 32 | 3999901), bytes(value))
        self.assertEqual((ev["hook"], ev["denied"], ev.get("kstopped")), ("setgroups", False, True))
        self.assertTrue(kguard.should_stop(ev))
        with mock.patch.object(kguard, "sensitive_gids", return_value=[0, 6]):
            f = kguard.findings([{**ev, "action": "kcover", "b": 2}])[0]
        self.assertEqual((f["kind"], f["sev"]), ("gid_elevation", "crit"))
        self.assertIn("lo paró", f["detail"])

    def test_setuid_carries_the_legitimate_identity(self):
        """credforge: el programa de setuid de kguard escribe la nueva identidad legítima en su salida «allow»."""
        self.assertIn(FDS["credexp"], maps_loaded(kguard.program("setuid", OFF, FDS)))
        self.assertNotIn(FDS["credexp"], maps_loaded(kguard.program("setgid", OFF, FDS)))
        bare = {k: v for k, v in FDS.items() if k != "credexp"}
        self.assertNotIn(FDS["credexp"], maps_loaded(kguard.program("setuid", OFF, bare)))

    def test_agent_recognised_by_its_listener(self):
        self.assertIn(FDS["agents"], maps_loaded(kguard.program("agent", OFF, FDS)))

    def test_fcap_key_carries_the_ctime(self):
        """L1-7: la exención de fcaps usa la clave de 24 bytes (inodo, s_dev, ctime)."""
        code = kguard.program("setuid", OFF, FDS)
        self.assertIn(FDS["fcaps"], maps_loaded(code))
        off = {k: v for k, v in OFF.items() if k != "ctime_sec"}
        self.assertNotIn(FDS["fcaps"], maps_loaded(kguard.program("setuid", off, FDS)))

    def test_dynamic_kind_and_policy(self):
        """El tipo de registro y la decisión por clase de kshield salen de la pila (DK y P), no de una constante."""
        code = kguard.program("memopen", OFF, FDS)
        loads = {struct.unpack("<h", code[i + 2:i + 4])[0] for i in range(0, len(code), 8)
                 if code[i] == 0x79 and code[i + 1] >> 4 == 10}
        self.assertTrue({kshield.DK, kshield.P} <= loads)


class Decode(unittest.TestCase):
    def ev(self, kind: int, dec: int = 1, cls: int = kguard.CLS_NONADMIN, a: int = 0, bb: int = 0) -> dict:
        value = bytearray(104)
        struct.pack_into("<QQQ", value, kguard.O_A, a, bb, dec | cls << 8)
        value[kguard.O_COMM2:kguard.O_COMM2 + 13] = b"memfd:payload"
        return {**kguard.decode(struct.pack("<Q", kind << 32 | PID), bytes(value)), "action": "kcover"}

    def test_names_of_the_dynamic_kinds(self):
        for name, kind in kshield.KIND.items():
            self.assertEqual(self.ev(kind)["hook"], name)
            self.assertIn(kguard.SUB_HOOK[name], kshield.HOOKS)

    def test_findings_by_rule_and_class(self):
        with mock.patch.object(kshield, "_own", return_value=False), \
                mock.patch.object(kguard, "_packaged", return_value=True):
            f = kguard.findings([self.ev(kshield.KIND["memexec"])])[0]
            self.assertEqual((f["kind"], f["sev"], f["target"]["how"]), ("fileless_exec", "crit", "memexec"))
            self.assertEqual(f["target"]["memory_name"], "memfd:payload")
            f = kguard.findings([self.ev(kshield.KIND["memmap"], cls=kguard.CLS_ADMIN, dec=0)])[0]
            self.assertEqual(f["sev"], "info")
            f = kguard.findings([self.ev(kshield.KIND["suidmap"], bb=1000 << 32 | 1000)])[0]
            self.assertEqual((f["kind"], f["sev"], f["target"]["library_owner"]), ("uid_elevation", "crit", 1000))
            f = kguard.findings([self.ev(kshield.KIND["credforge"], cls=kguard.CLS_ADMIN, bb=1000)])[0]
            self.assertEqual((f["kind"], f["sev"], f["target"]["forged"]), ("uid_elevation", "crit", True))
            e = {**self.ev(kshield.KIND["memdev"], a=22), "reason": "LOCKDOWN_KCORE"}
            f = kguard.findings([e])[0]
            self.assertEqual((f["kind"], f["sev"], f["target"]["reason"]), ("memory_access", "crit", "LOCKDOWN_KCORE"))
            e = {**self.ev(kshield.KIND["memdev"], dec=0, cls=kguard.CLS_SERVICE, a=8), "reason": "LOCKDOWN_MSR"}
            self.assertEqual(kguard.findings([e])[0]["sev"], "med")
            f = kguard.findings([self.ev(kshield.KIND["swapread"], cls=kguard.CLS_SERVICE, dec=0, a=(8 << 20) | 3)])[0]
            self.assertEqual((f["kind"], f["sev"]), ("memory_access", "high"))

    def test_arx_itself_is_never_a_finding(self):
        with mock.patch.object(kshield, "_own", return_value=True):
            self.assertEqual(kguard.findings([self.ev(kshield.KIND["memdev"])]), [])

    def test_a_runtime_that_reexecutes_itself_is_low_and_never_stopped(self):
        ev = {**self.ev(kshield.KIND["memexec"]), "pid": PID, "self_clone": "ab" * 32}
        self.assertFalse(kguard.should_stop(ev))
        with mock.patch.object(kshield, "_own", return_value=False):
            f = kguard.findings([ev])[0]
        self.assertEqual((f["kind"], f["sev"]), ("fileless_exec", "low"))

    def test_a_forged_credential_on_sshd_is_refused_but_not_stopped(self):
        ev = {**self.ev(kshield.KIND["credforge"], cls=kguard.CLS_SERVICE), "pid": PID}
        with mock.patch.object(kshield, "protected_daemon", return_value=True):
            self.assertFalse(kguard.should_stop(ev))
        with mock.patch.object(kshield, "protected_daemon", return_value=False):
            self.assertTrue(kguard.should_stop(ev))
        self.assertTrue(kguard.should_stop({**self.ev(kshield.KIND["memexec"]), "pid": PID}))
        self.assertFalse(kguard.should_stop({**self.ev(kshield.KIND["suidmap"], cls=kguard.CLS_ADMIN), "pid": PID}))

    def test_protected_daemon_asks_procid_for_the_process_identity(self):
        """Decisión 0.1.2: credforge niega también en sesiones de administración, pero a sshd, systemd o journald no se
        les para nunca. La excepción pregunta a procid.protected por el PROCESO (sin la prueba del paquete: decide el
        gate); antes preguntaba por funciones que procid no tiene y nunca protegía a nadie salvo al pid 1."""
        calls = []
        exes = {PID: "/usr/sbin/sshd", PID + 1: "/lib/systemd/systemd-journald"}   # sin /usr fusionado: /lib

        def fake(exe, pid, **kw):
            calls.append((exe, pid, kw))
            return {PID: "sshd", PID + 1: "systemd-journald"}.get(pid)
        with mock.patch.object(procid, "protected", side_effect=fake), \
                mock.patch.object(procid, "running_exe", side_effect=exes.get):
            self.assertTrue(kshield.protected_daemon(PID))
            self.assertTrue(kshield.protected_daemon(PID + 1))
            self.assertFalse(kshield.protected_daemon(PID + 2))
            ev = {**self.ev(kshield.KIND["credforge"], cls=kguard.CLS_SERVICE), "pid": PID}
            self.assertTrue(ev.get("denied"))
            self.assertFalse(kguard.should_stop(ev))                       # sshd: negado, nunca parado
            self.assertFalse(kguard.should_stop({**ev, "pid": PID + 1}))    # journald, igual
            self.assertTrue(kguard.should_stop({**ev, "pid": PID + 2}))     # otro servicio: se para
        self.assertEqual(calls[0], (None, PID, {"verify_package": False}))
        self.assertTrue(kshield.protected_daemon(1))
        self.assertFalse(kshield.protected_daemon(True))
        with mock.patch.object(procid, "protected", side_effect=OSError):
            self.assertTrue(kshield.protected_daemon(PID), "sin poder saberlo, no se para")

    def test_a_protected_name_outside_its_package_path_is_not_protected(self):
        """Revisión de las decisiones: el gate decide sin la prueba del paquete, así que el demonio protegido ha de
        correr desde la ruta donde lo instala su paquete; con su nombre en otra ruta, no se le exceptúa."""
        cases = {"/usr/sbin/sshd": True, "/sbin/sshd": True, "/usr/bin/sshd": True,
                 "/usr/lib/openssh/sshd-session": True, "/usr/libexec/openssh/sshd-session": True,
                 "/usr/lib/systemd/systemd-journald": True, "/usr/bin/dbus-daemon": True,
                 "/usr/local/sbin/sshd": False, "/usr/sbin/sshd-session": False, "/opt/x/systemd-journald": False,
                 "/usr/sbin/sshd (deleted)": True}
        for exe, want in cases.items():
            name = os.path.basename(exe.removesuffix(" (deleted)"))
            with mock.patch.object(procid, "protected", return_value=name), \
                    mock.patch.object(procid, "running_exe", return_value=exe):
                self.assertIs(kshield.protected_daemon(PID), want, exe)
        self.assertNotIn("arx", kshield.DAEMON_PATHS)   # Arx se reconoce por su pid y su cgroup, no por un nombre
        self.assertLessEqual(set(kshield.DAEMON_PATHS), set(procid.DAEMON_NAMES))

    def test_credforge_is_refused_to_every_class_admin_included(self):
        """Decisión 0.1.2: lo que credforge niega, lo niega a toda clase, administración incluida (C_ALL), en los dos
        programas que lo miran (credexec y memopen)."""
        seen = []
        real = kshield._policy

        def spy(fds, flag, mask, tag, extra=()):
            seen.append((flag, mask))
            return real(fds, flag, mask, tag, extra)
        with mock.patch.object(kshield, "_policy", side_effect=spy):
            for hook in ("credexec", "memopen"):
                kguard.program(hook, OFF, FDS)
        self.assertEqual({m for f, m in seen if f == kshield.F_CREDFORGE}, {kshield.C_ALL})
        self.assertEqual(sum(f == kshield.F_CREDFORGE for f, _m in seen), 2)
        self.assertTrue(kshield.C_ALL & kshield.C_ADMIN)

    def test_policy(self):
        st = kguard.settings({})
        self.assertTrue(set(kguard.SHIELD_HOOKS) <= set(st["enforce_hooks"]))
        self.assertEqual(kguard.settings({"kernel": {"guard": "observe"}})["enforce_hooks"], ())


class Helpers(unittest.TestCase):
    def test_exe_key_is_what_the_kernel_computes(self):
        p = os.path.join(_TMP, "prog")
        with open(p, "wb") as f:
            f.write(b"x")
        st = os.stat(p)
        key = kshield.exe_key_of(p, mountinfo="")
        ino, dev, nsec, sec = struct.unpack("<QIIq", key)
        self.assertEqual((ino, nsec, sec), (st.st_ino, st.st_ctime_ns % 10**9, st.st_ctime_ns // 10**9))
        self.assertEqual(dev, kguard.kernel_dev(os.major(st.st_dev), os.minor(st.st_dev)))
        os.chmod(p, 0o700)   # cualquier cambio de metadatos la invalida
        if os.stat(p).st_ctime_ns != st.st_ctime_ns:
            self.assertNotEqual(kshield.exe_key_of(p, mountinfo=""), key)
        self.assertIsNone(kshield.exe_key_of(_TMP))

    def test_btrfs_subvolumes_do_not_collide(self):
        """Mismo número de inodo y mismo superbloque (dos subvolúmenes de btrfs), distinto ctime: claves distintas."""
        a = os.path.join(_TMP, "a")
        c = os.path.join(_TMP, "c")
        for p in (a, c):
            with open(p, "w") as f:
                f.write("x")
        sa, sc = os.stat(a), os.stat(c)

        def fake(st, ino):
            return os.stat_result((st.st_mode, ino, st.st_dev, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
                                   st.st_ctime_ns, st.st_ctime_ns, st.st_ctime_ns))
        real = os.stat
        with mock.patch.object(os, "stat", side_effect=lambda p, *x, **k: fake(real(p), 256)):
            ka, kc = kshield.exe_key_of(a, mountinfo=""), kshield.exe_key_of(c, mountinfo="")
        if sa.st_ctime_ns != sc.st_ctime_ns:
            self.assertNotEqual(ka, kc)
        self.assertEqual(ka[:12], kc[:12])   # mismo inodo y superbloque: solo el ctime los separa

    def test_swap_devices(self):
        swaps = ("Filename\tType\tSize\tUsed\tPriority\n/dev/zram0 partition 1000 0 100\n"
                 "/swapfile file 1000 0 -2\n")
        with mock.patch.object(kguard, "_rdev", return_value=(252, 0)):
            self.assertEqual(kshield.swap_devices(swaps), {kguard.kernel_dev(252, 0)})

    def test_runtime_hashes(self):
        p = os.path.join(_TMP, "runc")
        with open(p, "wb") as f:
            f.write(b"runtime")
        import hashlib
        keys = kshield.runtime_hashes([p])
        self.assertIn(hashlib.sha256(b"runtime").digest(), keys)
        self.assertIn(hashlib.sha1(b"runtime").digest().ljust(32, b"\0"), keys)   # noqa: S324
        self.assertIn(hashlib.sha512(b"runtime").digest()[:32], keys)

    def test_strict_devmem(self):
        cfg = os.path.join(_TMP, "config")
        with open(cfg, "w") as f:
            f.write("CONFIG_STRICT_DEVMEM=y\n")
        real = open
        with mock.patch("builtins.open", side_effect=lambda p, *a, **k: real(cfg, *a, **k)
                        if str(p).startswith("/boot/config-") else real(p, *a, **k)):
            self.assertTrue(kshield.strict_devmem())

    def test_docker_in_docker_runtimes(self):
        """El runc de un motor que corre dentro de un contenedor (NSpid con dos niveles) entra en los resúmenes; el de
        un motor del host, no (ese ya es el del host)."""
        root = tempfile.mkdtemp(dir=_TMP)
        for pid, nspid, comm in (("40", "40\t7", "dockerd"), ("41", "41", "dockerd"), ("42", "42\t9", "bash")):
            d = os.path.join(root, pid)
            os.makedirs(os.path.join(d, "root", "usr", "bin"))
            with open(os.path.join(d, "comm"), "w") as f:
                f.write(comm + "\n")
            with open(os.path.join(d, "status"), "w") as f:
                f.write(f"Name:\t{comm}\nNSpid:\t{nspid}\n")
            with open(os.path.join(d, "root", "usr", "bin", "runc"), "wb") as f:
                f.write(b"runc")
        with _files_of_root():
            got = kshield.inner_runtimes(root)
        self.assertEqual(got, [os.path.join(root, "40", "root", "usr", "bin", "runc")])

    def test_an_inner_runtime_counts_only_as_its_image_shipped_it(self):
        """Revisión de L1 (punto 5d): el runc de un Docker dentro de un contenedor vale (por su inodo) si no está en la
        capa escribible del overlay que es su raíz; tocado, o sin overlay, no. Y nunca va a `hashes` (vale en todo el
        host)."""
        root = tempfile.mkdtemp(dir=_TMP)
        uppers = {}
        for pid, fstype in (("40", "overlay"), ("41", "overlay"), ("42", "ext4"), ("43", "overlay")):
            d = os.path.join(root, pid)
            os.makedirs(os.path.join(d, "root", "usr", "bin"))
            with open(os.path.join(d, "comm"), "w") as f:
                f.write("dockerd\n")
            with open(os.path.join(d, "status"), "w") as f:
                f.write(f"Name:\tdockerd\nNSpid:\t{pid}\t7\n")
            with open(os.path.join(d, "root", "usr", "bin", "runc"), "wb") as f:
                f.write(b"runc" + pid.encode())
            upper = os.path.join(root, "layers", pid, "diff")
            os.makedirs(upper)
            uppers[pid] = upper
            with open(os.path.join(d, "mountinfo"), "w") as f:
                f.write(f"500 400 0:50 / / rw - {fstype} overlay rw,lowerdir=/l,upperdir={upper},workdir=/w\n")
        with open(os.path.join(root, "43", "mountinfo"), "a") as f:            # con otro montaje en /usr/bin
            f.write("501 500 0:51 / /usr/bin rw - tmpfs tmpfs rw\n")
        os.makedirs(os.path.join(uppers["41"], "usr", "bin"))
        open(os.path.join(uppers["41"], "usr", "bin", "runc"), "w").close()   # copiado arriba: lo cambiaron
        with _files_of_root():
            got = {v["pid"]: (v["verified"], len(v["key"])) for v in kshield.inner_runtime_verdicts(root)}
            asked = {}

            def moved(rootdir, name, start=None, whole=safepath.stat_as):
                asked[rootdir] = asked.get(rootdir, 0) + 1
                got_ = whole(rootdir, name, start)
                return got_ and (got_[0], "/otro/runc") if asked[rootdir] > len(kshield.INNER_RUNTIMES) else got_
            with mock.patch.object(safepath, "stat_as", moved):            # un enlace en el camino, desde que se encontró
                self.assertEqual(kshield.inner_runtime_verdicts(root), [])
        self.assertEqual(got, {40: (True, 24), 41: (False, 24), 42: (False, 24), 43: (False, 24)})
        sm = kshield.ShieldMaps.__new__(kshield.ShieldMaps)
        put = {}
        sm.set_exempt = put.update
        sm.set_hashes = lambda h: put.__setitem__("hashes", h)
        sm.set_swapdevs = sm.set_arxid = lambda *a: None
        with mock.patch.object(kshield, "exempt_paths", return_value={}), \
                mock.patch.object(kshield, "inner_runtime_verdicts",
                                  return_value=[{"key": b"k" * 24, "verified": True, "path": "/x", "pid": 40},
                                                {"key": b"n" * 24, "verified": False, "path": "/y", "pid": 41}]), \
                mock.patch.object(kshield, "swap_devices", return_value=set()):
            sm.refresh()
        self.assertEqual(put.get(b"k" * 24), kshield.X_RUNTIME)
        self.assertNotIn(b"n" * 24, put)
        self.assertEqual(put.get("hashes"), set())                            # nada de su contenido, en todo el host

    def test_the_engines_built_on_liblxc_are_runtimes(self):
        """Incus 6.0.4 en Debian 13: /usr/libexec/incus/incusd se reejecuta desde una copia sellada de sí mismo para
        entrar en un contenedor privilegiado."""
        d = os.path.realpath(tempfile.mkdtemp(dir=_TMP))
        for n in ("incusd", "incus-user"):
            with open(os.path.join(d, n), "w") as f:
                f.write("x")
        self.assertIn("/usr/libexec/incus", kshield.TOOL_DIRS)
        snap = os.path.join(d, "lxd")
        with open(snap, "w") as f:
            f.write("x")
        with mock.patch.object(kshield, "TOOL_DIRS", (d,)), mock.patch.object(procid, "trusted_file", lambda p: p), \
                mock.patch.object(kshield, "RUNTIME_CONFIGS", ()), mock.patch.object(kshield, "RUNTIME_GLOBS", ()), \
                mock.patch.object(kshield, "LXD_SNAP", snap), \
                mock.patch.object(kshield, "verified_files", lambda named: frozenset({os.path.join(d, "incusd")})), \
                mock.patch.object(kshield, "engine_owned", lambda e: frozenset()):
            self.assertEqual(kshield.engine_runtimes(comms={}), [snap])
            out = kshield.exempt_sets(comms={})[0]
        self.assertEqual(out.get(os.path.join(d, "incusd")), kshield.X_RUNTIME)
        self.assertNotIn(os.path.join(d, "incus-user"), out)
        self.assertNotIn(snap, out)          # sin paquete y sin su motor en marcha, ninguna excepción

    def test_runtimes_found_next_to_engines_and_in_their_config(self):
        """Revisión de L1 (#3): runc junto al binario de un motor en marcha y el que nombra la config de containerd."""
        root = tempfile.mkdtemp(dir=_TMP)
        bindir = os.path.join(root, "k3s", "bin")
        os.makedirs(bindir)
        for n in ("containerd", "runc", "crun"):
            with open(os.path.join(bindir, n), "w") as f:
                f.write("x")
        proc = os.path.join(root, "proc", "77")
        os.makedirs(proc)
        with open(os.path.join(proc, "comm"), "w") as f:
            f.write("containerd\n")
        os.symlink(os.path.join(bindir, "containerd"), os.path.join(proc, "exe"))
        conf = os.path.join(root, "config.toml")
        other = os.path.join(root, "custom", "runc")
        os.makedirs(os.path.dirname(other))
        with open(other, "w") as f:
            f.write("x")
        with open(conf, "w") as f:
            f.write(f'[plugins.x.options]\n  BinaryName = "{other}"\n')
        with mock.patch.object(kshield, "RUNTIME_CONFIGS", (conf,)), mock.patch.object(kshield, "RUNTIME_GLOBS", ()), \
                mock.patch.object(procid, "trusted_file", return_value=object()):
            got = kshield.engine_runtimes(os.path.join(root, "proc"))
        self.assertEqual(set(got), {os.path.realpath(os.path.join(bindir, "runc")),
                                    os.path.realpath(os.path.join(bindir, "crun")), os.path.realpath(other)})

    @unittest.skipUnless(sys.platform.startswith("linux"), "memfd y /proc")
    def test_a_sealed_copy_of_itself_is_recognised(self):
        """Revisión de L1 (#3): el memfd que un proceso tiene abierto y es, byte a byte, su propio ejecutable."""
        import hashlib
        exe = os.path.realpath(f"/proc/{os.getpid()}/exe")
        if procid.trusted_file(exe) is None:
            self.skipTest("el intérprete de la prueba no es un fichero de root")
        fd = os.memfd_create("self")
        try:
            with open(exe, "rb") as f:
                os.write(fd, f.read())
            got = kshield.self_clone(os.getpid())
            with open(exe, "rb") as f:
                self.assertEqual(got, hashlib.sha256(f.read()).digest())
        finally:
            os.close(fd)

    def test_exemptions_only_for_root_files_in_system_dirs(self):
        fake = os.path.join(_TMP, "falco")
        with open(fake, "w") as f:
            f.write("x")
        paths = kshield.exempt_paths({fake: kshield.X_BPFREAD})
        self.assertNotIn(fake, paths)           # una copia de un usuario no se exceptúa
        for p, bits in paths.items():
            self.assertTrue(p.startswith("/"))
            self.assertTrue(bits)

    def test_open_source_accepts_another_process_descriptor(self):
        self.assertIsNone(safepath.open_source("/proc/1/root/etc/passwd"))
        self.assertIsNone(safepath.open_source("/proc/1/fd/../exe"))
        if sys.platform.startswith("linux"):
            fd = os.memfd_create("evidence")
            os.write(fd, b"payload")
            try:
                got = safepath.open_source(f"/proc/{os.getpid()}/fd/{fd}")
                self.assertIsNotNone(got)
                os.close(got[0])
            finally:
                os.close(fd)

    @unittest.skipUnless(sys.platform.startswith("linux"), "memfd")
    def test_a_memfd_is_recognised_by_its_mount_not_its_name(self):
        """Con la valla de FUSE de L4 (un mnt_id que no sale en ninguna tabla es sospechoso), un memfd se reconoce por
        el montaje interno de shmem, no por su nombre «/memfd:…» (que un FUSE de otro espacio de montaje podría tener)."""
        fd = os.memfd_create("evidence")
        try:
            self.assertTrue(safepath._is_memfd(fd))
        finally:
            os.close(fd)
        with tempfile.NamedTemporaryFile(dir=_TMP) as f:
            self.assertFalse(safepath._is_memfd(f.fileno()))

    @unittest.skipUnless(sys.platform.startswith("linux"), "memfd")
    def test_the_denied_payload_is_found_for_evidence(self):
        """En un proceso aparte: el de las pruebas puede tener abierto otro fichero sin nombre."""
        p = subprocess.Popen([sys.executable, "-c", "import os,sys; print(os.memfd_create('payload'), flush=True); "
                              "sys.stdin.read()"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        try:
            fd = int(p.stdout.readline())
            self.assertEqual(response._memory_payload(p.pid), f"/proc/{p.pid}/fd/{fd}")
        finally:
            p.communicate("", timeout=30)


class LearnedExemptions(unittest.TestCase):
    """Revisión de L1 (#4, #9): lo aprendible lleva su conjunto; la maduración aprende lo de un programa del sistema;
    kcover lo manda al gate."""

    def test_items_and_parsing(self):
        e = {"exe": "/usr/bin/falco", "class": "service"}
        self.assertEqual(kshield._exempt_item(e, "service", kshield.X_BPFREAD),
                         {"set": "kernel_exempt", "item": f"/usr/bin/falco|{kshield.X_BPFREAD}"})
        self.assertEqual(kshield._exempt_item(e, "nonadmin", kshield.X_BPFREAD), {})
        self.assertEqual(kshield._exempt_item({**e, "exe": None}, "service", kshield.X_BPFREAD), {})
        got = kshield.learned_exemptions(["/usr/bin/falco|2", "/usr/bin/falco|8", "relative|2", "/x|no"])
        self.assertEqual(got, {"/usr/bin/falco": 10})

    def test_maturation_adopts_only_system_programs(self):
        from arx.modules import baseline, guard
        f = {"kind": "memory_access", "set": "kernel_exempt", "item": "/usr/sbin/kexec|4"}
        with mock.patch.object(procid, "trusted_file", return_value=object()), \
                mock.patch.object(baseline, "accept", return_value=True) as acc, \
                mock.patch.object(guard.response, "record"):
            self.assertTrue(guard._adopt_kernel_exempt(f))
            acc.assert_called_once_with("kernel_exempt", "/usr/sbin/kexec|4")
            self.assertFalse(guard._adopt_kernel_exempt({**f, "item": "/tmp/x|4"}))
        with mock.patch.object(procid, "trusted_file", return_value=None):
            self.assertFalse(guard._adopt_kernel_exempt(f))

    def test_kcover_sends_what_was_learned_and_accepted(self):
        from arx.modules import kcover, privwatch
        sent = []
        kcover._state.pop("sent", None)
        with mock.patch.object(privwatch, "kernel_state", return_value={"sessions": [], "marked": [], "fcaps": []}), \
                mock.patch.object(selfprotect, "ask_gate", side_effect=lambda req, timeout=3.0: sent.append(req) or {}):
            kcover._state["exempt"] = kshield.learned_exemptions(["/usr/bin/falco|2"])
            kcover._state["suid_pairs"] = ["/usr/bin/sudo|" + "ab" * 24]
            kcover._send_state(1e9)
        self.assertEqual(sent[0]["exempt"], {"/usr/bin/falco": 2})
        self.assertEqual(sent[0]["suid_pairs"], ["/usr/bin/sudo|" + "ab" * 24])

    def test_suidmap_finding_carries_the_pair(self):
        value = bytearray(104)
        struct.pack_into("<QQQ", value, kguard.O_A, 7, 1000 << 32 | 1000, 1 | kguard.CLS_ADMIN << 8)
        ev = {**kguard.decode(struct.pack("<Q", kshield.KIND["suidmap"] << 32 | 9), bytes(value)),
              "action": "kcover", "exe": "/usr/bin/sudo", "lib_key": "cd" * 24}
        with mock.patch.object(kshield, "_own", return_value=False):
            f = kguard.findings([ev])[0]
        self.assertEqual((f["set"], f["item"]), ("suid_pairs", "/usr/bin/sudo|" + "cd" * 24))


class FakeProc:
    def __init__(self, root: str):
        self.root = root

    def add(self, pid: int, uid=(0, 0), tracer: int = 0, ppid: int = 1, maps: str = "", comm: str = "x"):
        d = os.path.join(self.root, str(pid))
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "status"), "w") as f:
            f.write(f"Name:\t{comm}\nPPid:\t{ppid}\nTracerPid:\t{tracer}\nUid:\t{uid[0]}\t{uid[1]}\t{uid[0]}\t{uid[0]}\n")
        with open(os.path.join(d, "maps"), "w") as f:
            f.write(maps)


class ProcessIdentity(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(dir=_TMP)
        self.proc = FakeProc(self.root)
        p = mock.patch.object(procid, "PROC", self.root)
        p.start()
        self.addCleanup(p.stop)

    def test_shared_memfd_is_a_jit_private_is_injected(self):
        """L1-1: «r-xs» de un memfd (doble mapeo de .NET o libffi) se tolera en un demonio; «r-xp» no."""
        self.proc.add(10, maps="7f00-7f10 r-xs 00000000 00:01 5 /memfd:doublemapper (deleted)\n")
        ok, notes = procid._maps_check(10, None, strict=False)
        self.assertTrue(ok)
        self.assertIn("memfd_jit", notes)
        self.assertFalse(procid._maps_check(10, None, strict=True)[0])
        self.proc.add(11, maps="7f00-7f10 r-xp 00000000 00:01 5 /memfd:payload (deleted)\n")
        self.assertFalse(procid._maps_check(11, None, strict=False)[0])

    def test_trusted_tracer(self):
        """L1-10: el strace de root del administrador no quita la protección; el de un usuario, o el de un root salido
        de una escalada sin razón, sí."""
        self.proc.add(20, uid=(1000, 1000), tracer=30)
        self.proc.add(30, uid=(0, 0))
        self.proc.add(31, uid=(1000, 1000))
        st = procid._status(20)
        from arx.modules import privwatch
        with mock.patch.object(privwatch, "_marked", {}), \
                mock.patch.object(privwatch, "session_class", return_value="admin"):
            self.assertTrue(procid.trusted_tracer(st))
        with mock.patch.object(privwatch, "_marked", {30: {}}):
            self.assertFalse(procid.trusted_tracer(st))
        with mock.patch.object(privwatch, "_marked", {}), \
                mock.patch.object(privwatch, "session_class", return_value="nonadmin"):
            self.assertFalse(procid.trusted_tracer(st))
        self.assertFalse(procid.trusted_tracer({**st, "tracerpid": 31}))
        self.assertTrue(procid.trusted_tracer({**st, "tracerpid": 0}))


@_fakeproc.isolated
class ContainerLineage(unittest.TestCase):
    def test_what_runs_on_the_host_decides(self):
        ctrescape._events.clear()
        with mock.patch.object(ctrescape, "cgroup_path_of", return_value="system.slice/docker-abc.scope"):
            n = ctrescape.note_lineage([{"pid": 77, "cgroup": 999, "full": True, "exe": "/usr/bin/bash"},
                                        {"pid": 78, "cgroup": 999, "full": True, "exe": "/usr/bin/mount"},
                                        {"pid": 79, "cgroup": 999, "full": False, "exe": "/bin/sh"}])
        self.assertEqual(n, 3)
        evs = ctrescape.drain()
        self.assertEqual([(e["pid"], e["host_shell"], e["escaped"]) for e in evs],
                         [(77, True, "lineage"), (78, False, "lineage"), (79, True, "lineage_root")])
        self.assertEqual(ctrescape.lineage_findings([]), [])

    def test_marked_and_outside_is_a_candidate_even_out_of_its_cgroup(self):
        root = tempfile.mkdtemp(dir=_TMP)
        os.makedirs(os.path.join(root, "50"))
        with open(os.path.join(root, "50", "cgroup"), "w") as f:
            f.write("0::/user.slice\n")
        os.symlink("/usr/bin/bash", os.path.join(root, "50", "exe"))
        with mock.patch.object(ctrescape, "escaped", return_value="mnt"), \
                mock.patch.object(ctrescape, "cgroup_path_of", return_value=None):
            got = ctrescape.lineage_candidates([{"pid": 50, "cgroup": 9, "birth_ns": 1}], proc=root, host={})
        self.assertEqual([(g["pid"], g["escaped"], g["host_shell"]) for g in got], [(50, "lineage", True)])
        with mock.patch.object(ctrescape, "escaped", return_value=None):
            self.assertEqual(ctrescape.lineage_candidates([{"pid": 50, "cgroup": 9}], proc=root, host={}), [])

    def _shell_sweep(self, sets, known, exe="/bin/bash", drift=False):
        box = {"runtime": "docker", "id": "c" * 64, "cgroup": "system.slice/docker-cc.scope"}
        procs = [{"pid": 210, "exe": exe, "box": box, "image": "sha256:img", "start": None}]
        if drift:
            procs.append({"pid": 211, "exe": "/tmp/x", "box": box, "image": "sha256:img", "drift": True,
                          "admin": False})
        ctrescape._events.clear()
        with mock.patch.object(ctrescape, "escaped", side_effect=lambda pid, *a: "mnt" if pid == 210 else None), \
                mock.patch.object(ctrescape, "host_ns", return_value={}), \
                mock.patch.object(ctrescape, "risky", return_value=None):
            found, _ = ctrescape.sweep(False, sets, _TMP, procs=procs, peers=lambda: b"", moved=[], lineage=[],
                                       known=known)
        return [f for f in found if f["kind"] == "container_escape"]

    def test_a_host_shell_freezes_only_with_a_new_image_or_drift(self):
        """Revisión de L1 (#10): una shell en el host desde un contenedor es crítica; se congela si la imagen es nueva
        o hay drift; si la imagen se vio mientras la base maduraba o su escape se aceptó, crítica sin congelar; aceptar
        la shell la calla; un envoltorio de paso (nsenter) no es una shell."""
        (f,) = self._shell_sweep({}, None)
        self.assertEqual((f["sev"], f["target"]["drift"], response.classify(f)["tier"]), ("crit", True, 1))
        (f,) = self._shell_sweep({}, lambda repo, image_id: True)
        self.assertEqual((f["sev"], f["target"]["drift"], response.classify(f)["tier"]), ("crit", False, 0))
        self.assertEqual(f["item"], "sha256:img|shell:bash")
        (f,) = self._shell_sweep({"container_escape": {"sha256:img": 1}}, None)
        self.assertEqual((f["sev"], f["target"]["drift"]), ("crit", False))
        self.assertEqual(self._shell_sweep({"container_escape": {"sha256:img|shell:bash": 1}}, None), [])
        (f,) = self._shell_sweep({}, lambda repo, image_id: True, drift=True)
        self.assertEqual((f["sev"], f["target"]["drift"]), ("crit", True))
        (f,) = self._shell_sweep({}, None, exe="/usr/bin/nsenter")
        self.assertEqual((f["sev"], f["target"]["drift"]), ("high", False))

    def test_an_image_seen_while_the_baseline_matured(self):
        from datetime import datetime, timedelta, timezone

        from arx.modules import netcover
        now = datetime(2026, 12, 15, tzinfo=timezone.utc)

        def ago(days):
            return (now - timedelta(days=days)).isoformat(timespec="seconds")
        base = {"meta": {"sealed": True, "sealed_at": ago(30),
                         "container_repos": {"old/repo": ago(28), "new/repo": ago(20), "id:sha256:o": ago(27)},
                         "container_images": {"sha256:n": ago(2)}},
                "sets": {"container_exec": {"sha256:legacy|/app": 1, "sha256:n|/app": 1}}}
        known = netcover._image_matured(base, now=now)
        self.assertTrue(known("old/repo", None))
        self.assertFalse(known("new/repo", "sha256:n"))
        self.assertTrue(known("other", "sha256:o"))
        self.assertTrue(known("other", "sha256:legacy"))   # una base anterior a 0.1.0, sin fecha
        self.assertFalse(known("other", None))
        self.assertTrue(netcover._image_matured({"meta": {}}, now=now)("x", None))   # sin sellar, todo madura
        fresh = {"meta": {"sealed": True, "sealed_at": ago(3)}}
        self.assertTrue(netcover._image_matured(fresh, now=now)("x", None))

    def test_cgroup_path_by_id(self):
        root = tempfile.mkdtemp(dir=_TMP)
        os.makedirs(os.path.join(root, "system.slice", "docker-abc.scope"))
        cg = os.stat(os.path.join(root, "system.slice", "docker-abc.scope")).st_ino
        ctrescape._cg_paths.clear()
        self.assertEqual(ctrescape.cgroup_path_of(cg, root), "system.slice/docker-abc.scope")
        self.assertIsNone(ctrescape.cgroup_path_of(1, root))


class Holding(unittest.TestCase):
    def test_the_mark_goes_before_the_sigstop(self):
        asked = []

        def gate(req, timeout=3.0):
            asked.append(req)
            return {"ok": True, "id": 5} if req["op"] == "hold_mark" else {"ok": True, "family": [[4001, 2 * 10**9]]}
        finding = {"kind": "fileless_exec", "sev": "crit", "target": {"pids": [4000]}}
        with mock.patch.object(selfprotect, "ask_gate", side_effect=gate), \
                mock.patch.object(response, "_can_freeze", return_value=False):
            response._prepare_hold(finding)
            self.assertEqual(finding["_hold_mark"], 5)
            self.assertEqual(asked[0], {"op": "hold_mark", "pids": [4000]})
            fam = response._hold_marked(5)
        self.assertEqual(fam, [(4001, 2 * response._clk_tck())])   # ns → ticks, como /proc/<pid>/stat

    def test_a_weak_finding_is_not_marked(self):
        with mock.patch.object(selfprotect, "ask_gate") as gate:
            response._prepare_hold({"kind": "executables", "sev": "med", "target": {"pids": [4000]}})
            gate.assert_not_called()


class Orphans(unittest.TestCase):
    def test_the_main_process_systemd_restarted_is_not_an_orphan(self):
        """Revisión de L1 (#21): el MainPID relanzado de la unidad (padre 1, nacido tras la marca) no se congela; otro
        huérfano de la misma cuenta, sí."""
        with mock.patch.object(response, "_cgroup_procs", return_value=[100, 300, 301]), \
                mock.patch.object(response, "_unit_pids", return_value={300}), \
                mock.patch.object(response, "_is_own_process", return_value=False), \
                mock.patch.object(response.procsig, "birth_of", return_value=50), \
                mock.patch.object(response, "_ppid_of", return_value=1), \
                mock.patch.object(response, "_proc_status_uid", return_value=33):
            got = response._presumed_orphans({100: "system.slice/web.service"}, [100], since=10)
        self.assertEqual(got, [(301, 50)])

    def test_unit_pids_only_for_services(self):
        self.assertEqual(response._unit_pids("user.slice/user-1000.slice/session-3.scope"), set())
        done = mock.Mock(stdout="812\n0\n")
        with mock.patch.object(response.subprocess, "run", return_value=done) as run:
            self.assertEqual(response._unit_pids("system.slice/web.service"), {812})
        self.assertEqual(run.call_args[0][0][-1], "web.service")


class NestedAndFull(unittest.TestCase):
    def test_a_nested_pid_namespace_is_told_apart_from_the_initial_one(self):
        """Revisión de L1 (CI, lab systemd): Arx dentro de un contenedor con su espacio de pids no marca contenedores
        (los pids del núcleo no son los suyos: daban escapes falsos de su propio contenedor) ni retiene por pid."""
        root = tempfile.mkdtemp(dir=_TMP)
        path = os.path.join(root, "pid")
        open(path, "w").close()
        self.assertTrue(kshield.nested_pidns(path))                    # otro número: anidado
        self.assertFalse(kshield.nested_pidns(os.path.join(root, "no")))
        with mock.patch.object(kshield.os, "stat", return_value=mock.Mock(st_ino=kshield.PROC_PID_INIT_INO)):
            self.assertFalse(kshield.nested_pidns(path))
        lin = kshield.Lineage.__new__(kshield.Lineage)
        lin.nested, lin.why = True, {"containers": "x"}
        self.assertEqual(lin.hold_mark([(4000, 0)]), 0)
        self.assertIsNone(kshield.canary(lin))

    def test_what_did_not_fit_is_counted_in_the_programs(self):
        """Revisión de L1 (#22): tras el map_update de una marca, si falla (mapa lleno), lineage_cnt[i] += 1."""
        fds = {"credexp": 3, "holds": 4, "ctrs": 5, "escapes": 6, "esc_seq": 7, "shield_state": 8,
               "lineage_state": 9, "lineage_cnt": 10}
        code = kshield._count_failed(fds, 1, "done")
        self.assertEqual(code[0], ("jeq_imm", 0, 0, "done"))
        self.assertEqual(kshield._count_failed({}, 1, "done"), [])
        off = dict(OFF)
        for build in (kshield.fork_program, kshield.exec_program):
            with_cnt = build(off, fds)
            without = build(off, {k: v for k, v in fds.items() if k != "lineage_cnt"})
            self.assertGreater(len(with_cnt), len(without))

    def test_partial_lineage_and_full_maps_reach_the_shield_finding(self):
        from arx.modules import kcover
        kcover._state.pop("shield_sig", None)
        kcover._state["shield_at"] = 0.0
        st = {"kcover": ["exec"], "kcover_missing": {}, "lineage": ["exec", "fork"], "lineage_why": None,
              "lineage_partial": {"containers": "nested"}, "lineage_counters": {"holds_full": 0, "ctrs_full": 3},
              "shield_verified": {"ok": 1, "total": 1, "bad": []}}
        with mock.patch.object(selfprotect, "ask_gate", return_value=st):
            (f,) = kcover.shield_health(1e9)
        self.assertIn("lineage.containers", f["target"]["missing"])
        self.assertEqual(f["target"]["full"], {"ctrs_full": 3})
        self.assertIn("contenedores 3", f["detail"])
        self.assertNotIn("guion", f["detail"])
        st["lineage_counters"] = {"scripts_full": 7}
        kcover._state["shield_at"] = 0.0
        with mock.patch.object(selfprotect, "ask_gate", return_value=st):
            (f,) = kcover.shield_health(1e9)
        self.assertIn("procesos de los que el núcleo no pudo apuntar su guion (mapa lleno): 7", f["detail"])
        self.assertNotIn("retención 0", f["detail"])

    def test_the_counters_of_the_lineage(self):
        lin = kshield.Lineage.__new__(kshield.Lineage)
        lin.lcnt_fd = 3
        with mock.patch.object(b, "_elem", lambda *_a: struct.pack("<Q", 2)):
            self.assertEqual(lin.counters(), dict.fromkeys(kshield.LCNT, 2))
            lin.scripts = mock.Mock(lost=lambda: 5)
            self.assertEqual(lin.counters()["scripts_full"], 5)


class Pinned(unittest.TestCase):
    """Revisión de L1 (#11): el linaje clavado en bpffs (lo de root, en test_0112_lim_kernel_root.Pins)."""

    def test_bpffs_is_found_in_mountinfo(self):
        root = tempfile.mkdtemp(dir=_TMP)
        mi = os.path.join(root, "mountinfo")
        with open(mi, "w") as f:
            f.write("25 22 0:21 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n"
                    "26 22 0:22 / /sys/fs/bpf rw,nosuid - bpf bpf rw,mode=700\n")
        self.assertTrue(kshield.PinStore._bpffs("/sys/fs/bpf", mi))
        self.assertFalse(kshield.PinStore._bpffs("/sys/fs/cgroup/x", mi))
        with open(mi, "w") as f:
            f.write("26 22 0:22 / /sys/fs/bpf rw - tmpfs tmpfs rw\n")
        self.assertFalse(kshield.PinStore._bpffs("/sys/fs/bpf", mi))
        st = kshield.PinStore(base=os.path.join(root, "nobpf", "arx"), mountinfo=mi)
        self.assertFalse(st.ok)
        self.assertFalse(os.path.exists(os.path.join(root, "nobpf")))

    def test_the_guard_and_the_tick_births_assemble(self):
        fds = {"pindir": 3, "pinids": 4, "pindeny": 5, "arxid": 6}
        for dirs in ((0,), (0, 2), None):
            self.assertGreater(len(kshield.pin_guard_program(OFF, fds, dirs)), 40)
        code = kshield._birth_ne(-48, "ne", "t")
        self.assertIn(("jne_reg", 1, 2, "ne"), code)
        self.assertEqual(code[-1], "t_ok")

    def test_a_mark_seeded_with_ticks_is_alive_only_for_the_same_process(self):
        with mock.patch.object(kguard, "_birth", return_value=777):
            self.assertTrue(kshield._alive_with_birth(50, kshield.TICKS | 777))
            self.assertFalse(kshield._alive_with_birth(50, kshield.TICKS | 778))   # pid reutilizado

    def test_what_runs_with_a_foreign_root_is_seeded_with_its_ticks(self):
        root = tempfile.mkdtemp(dir=_TMP)
        other = tempfile.mkdtemp(dir=_TMP)
        for pid, r in ((60, other), (61, "/")):
            os.makedirs(os.path.join(root, str(pid)))
            os.symlink(r, os.path.join(root, str(pid), "root"))
            with open(os.path.join(root, str(pid), "stat"), "w") as f:
                f.write(f"{pid} (x) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 {900 + pid} 0 0\n")
            with open(os.path.join(root, str(pid), "cgroup"), "w") as f:
                f.write("0::/system.slice/docker-abc.scope\n")
        lin = kshield.Lineage.__new__(kshield.Lineage)
        lin.ctrs_fd = 9
        put = []
        with mock.patch.object(kshield.b, "_elem", side_effect=lambda *a: put.append(a)), \
                mock.patch.object(kshield.b, "cgroup_id", return_value=4242):
            self.assertEqual(kshield.seed_containers(lin, proc=root), 1)
        (cmd, fd, key, value, flags), = put
        self.assertEqual((struct.unpack("<I", key)[0], struct.unpack("<QQ", value), flags),
                         (60, (4242, kshield.TICKS | 960), 1))

    def _kc(self, lin, prev, pinned):
        kc = kguard.KernelCover.__new__(kguard.KernelCover)
        kc.lineage, kc.loaded, kc.why = lin, {"credexec": True, "trk_exec": True, "trk_setuid": True}, {}
        kc.prev_trk, kc.pinned_trk = set(prev), set(pinned)
        return kc

    def test_credforge_continues_only_with_everything_pinned(self):
        trk = set(kshield.TRACKER_LINKS)
        lin = mock.Mock(continuous=True, pinned=True, load_ns=0)
        lin.armed_ns.return_value = 5_000
        kc = self._kc(lin, trk, trk)
        kc._arm_credforge()
        self.assertTrue(kc.armed and kc.continued)
        self.assertEqual(lin.load_ns, 5_000)
        lin.arm.assert_not_called()
        lin.disarm.assert_not_called()
        # cerrar el gate con los rastreadores clavados no borra las identidades
        kc.fds = []
        kc.close()
        lin.disarm.assert_not_called()
        # falta un rastreador clavado de antes: se borra lo apuntado y se arma de nuevo
        lin2 = mock.Mock(continuous=True, pinned=True, load_ns=0)
        lin2.armed_ns.return_value = 5_000
        kc2 = self._kc(lin2, {"trk_exec"}, trk)
        kc2._arm_credforge()
        self.assertTrue(kc2.armed and not getattr(kc2, "continued", False))
        lin2.disarm.assert_called_once()
        lin2.arm.assert_called_once()
        # sin clavar, cerrar desarma (como antes)
        lin3 = mock.Mock(continuous=False, pinned=False, load_ns=0, reused=False)
        lin3.armed_ns.return_value = 0
        kc3 = self._kc(lin3, set(), set())
        kc3._arm_credforge()
        lin3.disarm.assert_not_called()
        kc3.fds = []
        kc3.close()
        lin3.disarm.assert_called_once()

    def test_who_touched_the_pins_becomes_self_tamper(self):
        from arx.modules import modguard
        kc = kguard.KernelCover.__new__(kguard.KernelCover)
        kc.pindeny_fd, kc.pin_seen = 7, {}
        with mock.patch.object(kguard.b, "map_items", return_value={struct.pack("<I", 4321): struct.pack("<Q", 2)}):
            got = kc.pin_attempts()
            self.assertEqual(kc.pin_attempts(), [])                     # lo ya contado no se repite
        self.assertEqual([(a["pid"], a["n"], a["kind"]) for a in got], [(4321, 2, "arx_pin")])
        (f,) = modguard.findings([{"action": "kernel_code", **got[0], "exe": "/usr/bin/rm"}])
        self.assertEqual((f["kind"], f["sev"]), ("self_tamper", "crit"))
        self.assertIn("clavado", f["detail"])

    def test_the_gate_may_write_in_bpffs(self):
        from arx.modules import gate
        self.assertIn("ReadWritePaths=/var/lib/arx -/sys/fs/bpf", gate.unit_text("/usr/bin/arx"))


class PendingSetuid(unittest.TestCase):
    def test_with_the_commit_tracker_the_setuid_identity_waits_for_its_cred(self):
        """Revisión de L1 (#15): con `pending`, el gancho de setuid escribe en pending (con la cred nueva), no en
        credexp; commit_creds la pasa si es la misma cred; al salir el hilo, fuera."""
        off = {**OFF, "arg": {**OFF["arg"], "setuid": {"new": 0, "old": 1}}}
        direct = kshield.setuid_track(off, {"credexp": 3})
        waits = kshield.setuid_track(off, {"credexp": 3, "pending": 4})
        self.assertIn(b.ld_map_fd(1, 3), direct)
        self.assertNotIn(b.ld_map_fd(1, 3), waits)
        self.assertIn(b.ld_map_fd(1, 4), waits)
        self.assertIn(b.stx_dw(10, 4, kshield.PV), waits)          # la dirección de la cred nueva
        code = kshield.track_commit_program({"credexp": 3, "pending": 4})
        self.assertIn(b.ld_map_fd(1, 3), [code[i:i + 16] for i in range(0, len(code), 8)])
        ex = kshield.exit_program(OFF, {"credexp": 3, "pending": 4})
        self.assertGreater(len(ex), len(kshield.exit_program(OFF, {"credexp": 3})))
        self.assertIn("pending", kshield.Lineage.MAPS)
        self.assertIn("trk_commit", kshield.TRACKER_LINKS)


class RootBeforeArming(unittest.TestCase):
    """Revisión de L1 (punto 5b): el root que ya corría al armar credforge sin continuidad."""

    def _proc(self, procs):
        root = tempfile.mkdtemp(dir=_TMP)
        for pid, (uid, ppid, exe) in procs.items():
            d = os.path.join(root, str(pid))
            os.makedirs(d)
            with open(os.path.join(d, "status"), "w") as f:
                f.write(f"Name:\tx\nPPid:\t{ppid}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
            with open(os.path.join(d, "stat"), "w") as f:
                f.write(f"{pid} (x) S {ppid} 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 {500 + pid} 0 0\n")
            os.symlink(exe, os.path.join(d, "exe"))
        return root

    def test_only_a_root_with_nothing_that_explains_it(self):
        suid = os.path.join(tempfile.mkdtemp(dir=_TMP), "sudo")
        open(suid, "w").close()
        os.chmod(suid, 0o4755)
        root = self._proc({
            1: (0, 0, "/usr/lib/systemd/systemd"),
            100: (0, 1, "/usr/sbin/sshd"),                   # servicio: padre root
            200: (1000, 100, "/usr/bin/bash"),               # la shell de alguien
            300: (0, 200, suid),                             # sudo (set-uid de root): explicado
            301: (0, 300, "/usr/bin/vim"),                   # lo que lanza sudo: padre root
            400: (0, 200, "/tmp/.x/exploit"),                # root bajo una shell de usuario, sin set-uid: no
            500: (0, 200, "/usr/bin/apt"),                   # pkexec (ejecuta en el sitio), apuntado en el journal
            600: (0, 2, "/usr/sbin/modprobe"),               # lo lanza el núcleo
        })
        with mock.patch.object(os, "getuid", return_value=0):
            got = kshield.unexplained_root(proc=root, journal=lambda pid: pid == 500)
        if os.stat(suid).st_uid != 0:   # sin root, el «sudo» de la prueba no es de root: también sale
            got = [g for g in got if g["pid"] != 300]
        self.assertEqual([(g["pid"], g["exe"], g["parent_exe"]) for g in got],
                         [(400, "/tmp/.x/exploit", "/usr/bin/bash")])
        f = kshield.root_unexplained_finding({**got[0], "pid": 400})
        self.assertEqual((f["kind"], f["sev"], f["set"]), ("root_unexplained", "med", "root_unexplained"))
        self.assertEqual(response.classify(f)["tier"], 0)                 # nunca se niega ni se para

    def test_the_journal_check_asks_by_pid_and_identifier(self):
        calls = []

        def run(cmd, **kw):
            calls.append(cmd)
            return mock.Mock(stdout="user: Executing command [USER=root]" if "SYSLOG_IDENTIFIER=pkexec" in cmd else "")
        self.assertTrue(kshield._journal_elevation(777, run=run))
        self.assertIn("_PID=777", calls[0])
        self.assertFalse(kshield._journal_elevation(778, run=lambda cmd, **kw: mock.Mock(stdout="")))

    def test_the_gate_starts_before_logins(self):
        from arx.modules import gate
        text = gate.unit_text("/usr/bin/arx")
        self.assertIn("Before=ssh.service sshd.service cron.service crond.service systemd-user-sessions.service", text)
        self.assertIn("\nBefore=kdump.service kdump-tools.service\n", text)       # y que el kernel de volcado
        self.assertNotIn("Requires=", text)                               # solo orden: si no arranca, ellos sí


class ValuableTrees(unittest.TestCase):
    """Revisión de L1 (punto 5c): árboles valiosos (lo de root, en test_0112_lim_kernel_root)."""

    def test_settings(self):
        v = kshield.valuable_settings({"kernel": {"valuable": {"trees": ["/srv/data", "rel", "/"], "budget": 3,
                                                               "window_s": 99999, "snapshots": True}}})
        self.assertEqual((v["trees"], v["budget"], v["window_s"], v["snapshots"]),
                         ([os.path.realpath("/srv/data")], 10, 3600, True))
        self.assertEqual(kshield.valuable_settings({})["trees"], [])

    def test_the_programs_assemble(self):
        off = {**OFF, "func_ids": {}, "i_generation": 72, "vma_flags": 32, "vma_file": 136, "vmf_vma": 0}
        fds = {"vtrees": 3, "vstate": 4, "vcount": 5, "vbraked": 6, "arxid": 7, "vcreated": 9, "vwritten": 10, "vdir": 11, "vwin": 12, "vout": 13, "vcquota": 14, "vsb": 15, "vanc": 16, "vstop": 17, "vtbudget": 18, "vabudget": 19, "vtotal": 20, "vwinused": 21}
        for _name, (_f, kind, arg) in kshield.VALUABLE_HOOKS.items():
            self.assertGreater(len(kshield.valuable_program(off, fds, kind, arg)), 8 * kshield.VT_DEPTH * 10)

    def test_snapshots_where_the_filesystem_allows(self):
        root = tempfile.mkdtemp(dir=_TMP)
        mi = os.path.join(root, "mountinfo")
        tree = os.path.join(root, "data")
        os.makedirs(tree)
        calls = []

        def run(cmd):
            calls.append(cmd)
            return mock.Mock(returncode=0, stdout="pool/data@arx-1\npool/data@arx-2\n")
        roomy = mock.patch.object(kshield.os, "statvfs", return_value=mock.Mock(f_blocks=100, f_bavail=50))
        roomy.start()
        self.addCleanup(roomy.stop)
        with open(mi, "w") as f:
            f.write(f"30 1 0:40 / {tree} rw - btrfs /dev/sdb rw\n")
        r = kshield.snapshot_tree(tree, run=run, stamp="S1", mountinfo=mi)
        self.assertEqual((r["ok"], r["how"]), (True, "btrfs"))
        self.assertIn(["btrfs", "subvolume", "snapshot", "-r", tree, os.path.join(root, ".arx-snapshots", "data-S1")],
                      calls)
        calls.clear()
        with open(mi, "w") as f:
            f.write(f"30 1 0:40 / {tree} rw - zfs pool/data rw\n")
        r = kshield.snapshot_tree(tree, run=run, stamp="S2", mountinfo=mi)
        self.assertEqual((r["ok"], r["name"]), (True, "pool/data@arx-S2"))
        with open(mi, "w") as f:
            f.write(f"30 1 8:1 / {tree} rw - ext4 /dev/sda1 rw\n")
        r = kshield.snapshot_tree(tree, run=run, stamp="S3", mountinfo=mi)
        self.assertFalse(r["ok"])
        self.assertIn("ext4", r["why"])

    def test_snapshots_need_room_and_only_arx_names_are_pruned(self):
        """Verificación de 5e578fe: sin un 10 % libre no hay instantánea; al podar, solo los nombres exactos de Arx."""
        root = tempfile.mkdtemp(dir=_TMP)
        mi, tree = os.path.join(root, "mountinfo"), os.path.join(root, "data")
        os.makedirs(os.path.join(root, ".arx-snapshots"))
        os.makedirs(tree)
        for n in [f"data-202612{d:02d}T000000" for d in range(1, 31)] + ["data-mine", "data-20261201T000000-keep"]:
            os.makedirs(os.path.join(root, ".arx-snapshots", n))
        with open(mi, "w") as f:
            f.write(f"30 1 0:40 / {tree} rw - btrfs /dev/sdb rw\n")
        calls = []

        def run(cmd):
            calls.append(cmd)
            return mock.Mock(returncode=0, stdout="")
        with mock.patch.object(kshield.os, "statvfs", return_value=mock.Mock(f_blocks=100, f_bavail=5)):
            self.assertEqual(kshield.snapshot_tree(tree, run=run, stamp="S", mountinfo=mi)["ok"], False)
        self.assertEqual(calls, [])
        with mock.patch.object(kshield.os, "statvfs", return_value=mock.Mock(f_blocks=100, f_bavail=50)):
            kshield.snapshot_tree(tree, run=run, stamp="20261231T000000", mountinfo=mi)
        deleted = [c[-1].rsplit("/", 1)[-1] for c in calls if c[:3] == ["btrfs", "subvolume", "delete"]]
        self.assertEqual(len(deleted), 6)                                # 30 de Arx, se quedan 24
        self.assertNotIn("data-mine", deleted)
        self.assertNotIn("data-20261201T000000-keep", deleted)

    def test_system_directories_are_not_valuable_trees(self):
        v = kshield.valuable_settings({"kernel": {"valuable": {"trees": ["/", "/etc", "/var/log/x", "/usr/local",
                                                                         "/srv/data", "/var/backups"]}}})
        self.assertEqual(v["trees"], [os.path.realpath(t) for t in ("/srv/data", "/var/backups")
                                      if kshield.valuable_tree_ok(os.path.realpath(t))])
        self.assertEqual(v["refused"], ["/", "/etc", "/var/log/x", "/usr/local"])
        self.assertFalse(kshield.valuable_tree_ok("/var/log/x"))
        self.assertTrue(kshield.valuable_tree_ok("/srv/data"))

    def test_the_brake_becomes_a_high_alert(self):
        f = kshield.valuable_finding({"uid": 1000, "user": "ana", "tree": "/srv/data", "n": 7, "budget": 200,
                                      "window_s": 60})
        self.assertEqual((f["kind"], f["sev"], f["item"]), ("valuable_brake", "high", "ana|/srv/data"))
        self.assertIn("/srv/data", f["detail"])
        from arx.modules import kcover
        kcover._state.pop("snap_at", None)
        cfg = {"kernel": {"valuable": {"trees": ["/nonexistent-arx-tree"], "snapshots": True}}}
        with mock.patch.object(kshield, "snapshot_tree", return_value={"ok": False, "why": "ext4: no"}):
            (g,) = kcover.valuable_snapshots(cfg, 1e9)
            self.assertEqual(g["kind"], "valuable_no_snapshot")
            self.assertEqual(kcover.valuable_snapshots(cfg, 1e9 + 4000), [])   # se dice una vez


class LineageReply(unittest.TestCase):
    def test_ok_only_when_the_kernel_really_follows_containers(self):
        """El guardián (y el respaldo de lim-red) solo dan por bueno el linaje del núcleo si sigue contenedores: con el
        exec cargado y la raíz del host; dentro de un contenedor con su espacio de pids, no (el respaldo sigue)."""
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        lin = mock.Mock(loaded={"fork": True, "exec": True}, why={})
        lin.contained.return_value = [{"pid": 5}]
        k.lin = lin
        self.assertEqual(k._lineage_reply(), {"ok": True, "contained": [{"pid": 5}]})
        lin.why = {"containers": "nested"}
        self.assertEqual(k._lineage_reply(), {"ok": False, "contained": []})
        lin.why, lin.loaded = {}, {"fork": True}
        self.assertFalse(k._lineage_reply()["ok"])
        k.lin = None
        self.assertFalse(k._lineage_reply()["ok"])


class SecondVerification(unittest.TestCase):
    """Verificación de 5e578fe (lo de root, en test_0112_lim_kernel_root)."""

    def test_default_exemptions_only_for_verified_package_files(self):
        self.assertNotIn("crash", kshield.KCORE_TOOLS)
        with mock.patch.object(kshield, "find_tools", side_effect=lambda names: ["/usr/bin/bpftrace"]
                               if "bpftrace" in names else ["/usr/local/bin/kexec"] if "kexec" in names else []), \
                mock.patch.object(kshield, "engine_runtimes", return_value=[]), \
                mock.patch.object(kshield.unitpowers, "interpreters", return_value={}), \
                mock.patch.object(kshield, "verified_files", return_value=frozenset({"/usr/bin/bpftrace"})):
            got = kshield.exempt_paths()
        self.assertEqual(got, {"/usr/bin/bpftrace": kshield.X_BPFREAD})   # el kexec copiado, no

    def test_verified_files_by_dpkg_lists_and_md5sums(self):
        from arx.modules import pkgdb, provenance
        info = tempfile.mkdtemp(dir=_TMP)
        with open(os.path.join(info, "runc.list"), "w") as f:
            f.write("/usr/sbin/runc\n/usr/share/doc/runc\n")
        with open(os.path.join(info, "other.list"), "w") as f:
            f.write("/usr/bin/other\n")
        got = kshield._dpkg_owners(["/usr/sbin/runc", "/usr/local/bin/runc"], info=info)
        self.assertEqual(got, {"/usr/sbin/runc": "runc"})
        kshield._verified_memo.forget()
        with mock.patch.object(pkgdb, "backend", return_value="dpkg"), \
                mock.patch.object(pkgdb, "generation", return_value="g1"), \
                mock.patch.object(kshield, "_dpkg_owners", return_value={"/usr/sbin/runc": "runc",
                                                                         "/usr/bin/x": "x"}), \
                mock.patch.object(provenance, "_intact_uncached", side_effect=lambda p, pkg: p == "/usr/sbin/runc"):
            self.assertEqual(kshield.verified_files(["/usr/sbin/runc", "/usr/bin/x", "/opt/y"]),
                             frozenset({"/usr/sbin/runc"}))

    def test_an_exemption_never_helps_a_session_that_does_not_administer(self):
        """El filtro deja la política solo para C_NONADMIN y PX_EXEMPT; kguard, ya con la clase, deja pasar sin registro
        a las demás."""
        code = kguard.program("memdev", OFF, FDS)
        px = b.and_imm(1, kshield.PX_EXEMPT)
        self.assertIn(px, [code[i:i + 8] for i in range(0, len(code), 8)])
        for build, has in ((kshield.filter_memdev, True), (kshield.filter_memopen, True),
                           (kshield.filter_memexec, False), (kshield.filter_mmapx, False)):
            # (una copia en memoria no la exime el programa que la ejecuta, sino su contenido: sealedcopy)
            parts = b.assemble([*build(OFF, FDS), "allow", b.mov_imm(0, 0), b.exit_()])
            self.assertEqual(kshield._or_imm(1, kshield.PX_EXEMPT) in
                             [parts[i:i + 8] for i in range(0, len(parts), 8)], has, build.__name__)

    def test_the_exec_of_a_thread_copies_only_when_the_new_pid_has_nothing(self):
        """ALTA 2: en el exec de un hilo, la identidad vieja se copia con BPF_NOEXIST (no pisa la que puso el exec)."""
        code = kshield.exec_program(OFF, {"credexp": 3, "holds": 4, "ctrs": 5, "escapes": 6, "esc_seq": 7,
                                          "shield_state": 8, "lineage_state": 9})
        insns = [code[i:i + 8] for i in range(0, len(code), 8)]
        first_update = next(i for i, x in enumerate(insns) if x == b.call(b.HELPER_MAP_UPDATE))
        self.assertEqual(insns[first_update - 1], b.mov_imm(4, 1))

    def test_a_program_deleted_from_a_disk_is_not_in_memory(self):
        code = b.assemble([*kshield._svc_policy(OFF, FDS, kshield.F_MEMDEV, "t"), "allow"])
        insns = [code[i:i + 8] for i in range(0, len(code), 8)]
        self.assertNotIn(b.ldx_w(2, 1, OFF["i_nlink"]), insns)

    def test_self_clone_takes_the_memfd_of_the_record(self):
        """Por el inodo (y el dispositivo) del registro, no por el primer memfd del mismo tamaño."""
        root = tempfile.mkdtemp(dir=_TMP)
        exe = os.path.join(root, "runc")
        with open(exe, "wb") as f:
            f.write(b"R" * 64)
        other = os.path.join(root, "other")
        with open(other, "wb") as f:
            f.write(b"X" * 64)
        twin = os.path.join(root, "twin")
        with open(twin, "wb") as f:
            f.write(b"R" * 64)
        d = os.path.join(root, "proc", "9", "fd")
        os.makedirs(d)
        os.symlink(exe, os.path.join(root, "proc", "9", "exe"))
        os.symlink(other, os.path.join(d, "3"))
        os.symlink(twin, os.path.join(d, "4"))
        real_readlink = os.readlink
        with mock.patch.object(procid, "trusted_file", return_value=True), \
                mock.patch.object(kshield.os, "readlink",
                                  side_effect=lambda p, **k: "/memfd:x (deleted)" if "/fd/" in str(p) and not k
                                  else real_readlink(p, **k)):
            self.assertIsNone(kshield.self_clone(9, os.path.join(root, "proc"), ino=os.stat(other).st_ino))
            self.assertIsNotNone(kshield.self_clone(9, os.path.join(root, "proc"), ino=os.stat(twin).st_ino))


class ThirdVerification(unittest.TestCase):
    """Verificación de dd5b203 (lo de root, en test_0112_lim_kernel_root)."""

    def test_the_gate_unit_keeps_all_of_sys_read_only(self):
        from arx.modules import gate
        text = gate.unit_text("/usr/bin/arx")
        self.assertNotIn("\nProtectControlGroups=", text)      # en systemd 257 volvía a montar /sys de escritura
        for p in ("-/sys/kernel/debug", "-/sys/kernel/tracing", "/sys/fs/cgroup", "-/sys/devices"):
            self.assertIn(p, text)
        self.assertIn("ReadWritePaths=/var/lib/arx -/sys/fs/bpf", text)

    def test_an_engine_runtime_counts_with_its_engine_running(self):
        root = tempfile.mkdtemp(dir=_TMP)
        os.makedirs(os.path.join(root, "70"))
        with open(os.path.join(root, "70", "comm"), "w") as f:
            f.write("rke2\n")
        os.symlink("/usr/local/bin/rke2", os.path.join(root, "70", "exe"))
        rt = "/var/lib/rancher/rke2/data/v1/bin/runc"
        from arx.modules import procid
        from arx.modules import exeid
        other = []
        with mock.patch.object(procid, "trusted_file", return_value=True), \
                mock.patch.object(exeid, "another", lambda pid, path, proc: (pid, path, proc) in other), \
                mock.patch.object(kshield, "_trusted_chain", side_effect=lambda p: p == rt):
            self.assertEqual(kshield.engine_owned([rt, "/opt/bin/runc"], proc=root), frozenset({rt}))
            other.append((70, os.path.realpath("/usr/local/bin/rke2"), root))                   # corre otra cosa
            self.assertEqual(kshield.engine_owned([rt], proc=root), frozenset())
            other.clear()
            self.assertEqual(kshield.engine_owned(["/var/lib/rancher/k3s/data/x/bin/runc"], proc=root), frozenset())
        with mock.patch.object(procid, "trusted_file", return_value=None):
            self.assertEqual(kshield.engine_owned([rt], proc=root), frozenset())   # su motor no es de fiar

    def test_a_self_clone_is_of_the_file_that_runs(self):
        from arx.modules import exeid, procid
        root = os.path.realpath(tempfile.mkdtemp(dir=_TMP))
        for name in ("runc", "copia"):
            with open(os.path.join(root, name), "wb") as f:
                f.write(b"R" * 64)
        os.makedirs(os.path.join(root, "9", "fd"))
        os.symlink(os.path.join(root, "runc"), os.path.join(root, "9", "exe"))
        os.symlink(os.path.join(root, "copia"), os.path.join(root, "9", "fd", "3"))
        link = os.readlink
        for what, there in ((exeid.SAME, True), (exeid.COPY, True), (exeid.OTHER, False), (exeid.UPDATED, False), (None, False)):
            with mock.patch.object(procid, "trusted_file", return_value=True), \
                    mock.patch.object(exeid, "of", lambda pid, path, proc, what=what: what), \
                    mock.patch.object(kshield.os, "readlink",
                                      side_effect=lambda p, *a, **k: "/memfd:x (deleted)" if "/fd/" in str(p) else link(p, *a, **k)):
                self.assertEqual(kshield.self_clone_of(9, root) is not None, there, what)

    def test_a_runtime_learned_by_self_clone_survives_a_restart(self):
        sm = kshield.ShieldMaps.__new__(kshield.ShieldMaps)
        key = b"K" * 24
        with mock.patch.object(kshield, "exe_key_of", return_value=key), \
                mock.patch.object(kshield, "_trusted_chain", return_value=True):
            self.assertTrue(sm.learn_runtime("/opt/odd/runc"))
            self.assertFalse(sm.learn_runtime("/opt/odd/runc"))           # ya estaba
        put = {}
        ino, _dev, nsec, sec = struct.unpack("<QIIq", key)
        sm.hashes = set()
        sm.set_exempt = put.update
        sm.set_hashes = lambda h: put.__setitem__("hashed", h)
        sm.set_swapdevs = sm.set_arxid = lambda *a: None
        with mock.patch.object(kshield, "exempt_paths", return_value={}), \
                mock.patch.object(kshield, "inner_runtime_verdicts", return_value=[]), \
                mock.patch.object(kshield, "swap_devices", return_value=set()), \
                mock.patch.object(kshield, "runtime_mark", side_effect=lambda p: (
                    ino, 0, sec * 10 ** 9 + nsec, "x", frozenset({p.encode().ljust(32, b"_")}))), \
                mock.patch.object(kshield, "exe_key_of", return_value=key), \
                mock.patch.object(kshield, "_trusted_chain", return_value=True):
            sm.refresh()
        self.assertEqual(put.get(key), kshield.X_RUNTIME)
        self.assertEqual(put["hashed"], {b"/opt/odd/runc".ljust(32, b"_")})
        # otro fichero en esa ruta (otra clave): se olvida
        with mock.patch.object(kshield, "exempt_paths", return_value={}), \
                mock.patch.object(kshield, "inner_runtime_verdicts", return_value=[]), \
                mock.patch.object(kshield, "swap_devices", return_value=set()), \
                mock.patch.object(kshield, "exe_key_of", return_value=b"Z" * 24):
            put.clear()
            sm.refresh()
        self.assertEqual(sm.learned_rt, {})

    def test_the_gate_saves_what_it_learned(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        shield = mock.Mock(learned_rt={})

        def learn(path):
            shield.learned_rt[path] = "ab"
            return True
        shield.learn_runtime.side_effect = learn
        kc = mock.Mock(shield=shield)
        with mock.patch.object(selfprotect.config, "write_json") as w, \
                mock.patch.object(selfprotect.Keeper, "_shield_refresh") as r:
            k._learn_self_clones(kc, [{"self_clone": "cd" * 32, "self_clone_exe": "/opt/odd/runc"}])
        shield.add_hash.assert_called_once()
        self.assertEqual(w.call_args[0][1], {"runtimes": {"/opt/odd/runc": "ab"}})
        r.assert_called_once()


@_fakeproc.isolated
class GateOps(unittest.TestCase):
    class Lin:
        def __init__(self):
            self.marks = {}
            self.fds = []

        def hold_mark(self, procs):
            self.marks.update({p: 7 for p, _b in procs})
            return 7

        def hold_family(self, hid):
            return [(p, 0) for p, h in self.marks.items() if h == hid]

        def hold_clear(self, hid):
            self.marks = {p: h for p, h in self.marks.items() if h != hid}

        def escapes(self):
            return [{"pid": 4242, "cgroup": 9, "full": True}]

        def prune(self):
            return 0

    def test_hold_ops(self):
        k = selfprotect.Keeper({})
        k.lin = self.Lin()
        self.assertEqual(k._hold_op({"op": "hold_mark", "pids": [10, 1, "x", 11]}), {"ok": True, "id": 7})
        self.assertEqual(sorted(p for p, _b in k._hold_op({"op": "hold_family", "id": 7})["family"]), [10, 11])
        self.assertEqual(k._hold_op({"op": "hold_clear", "id": 7}), {"ok": True})
        self.assertFalse(k._hold_op({"op": "hold_family", "id": "7"})["ok"])
        k.lin = None
        self.assertFalse(k._hold_op({"op": "hold_mark", "pids": [10]})["ok"])

    def test_escapes_become_gate_events(self):
        k = selfprotect.Keeper({})
        k.lin = self.Lin()
        k._lineage_tick()
        self.assertEqual([e["action"] for e in k.events], ["kshield_escape"])

    def test_learned_exemptions_reach_the_shield(self):
        k = selfprotect.Keeper({})
        k.maps = mock.Mock()
        with mock.patch.object(k, "_shield_refresh") as refresh:
            k.set_kernel_state([], [], None, exempt={"/usr/bin/falco": kshield.X_BPFREAD}, strict_services=True)
            refresh.assert_called_once()
        self.assertEqual(k.shield_learned, {"/usr/bin/falco": kshield.X_BPFREAD})
        self.assertTrue(k.shield_strict)


def setUpModule():
    _ARX_ENV.start()


def tearDownModule():
    _ARX_ENV.stop()


if __name__ == "__main__":
    unittest.main()


@_fakeproc.isolated
class Wipers(unittest.TestCase):
    """L1-6."""

    def test_slow_wiper_crosses_the_long_budget(self):
        from arx.modules import ransomware
        t = [0.0]
        d = ransomware.Deletes(now=lambda: t[0])
        hit = None
        for i in range(ransomware.SLOW_MIN + 40):      # uno cada 3 s: nunca 40 en 20 s (y decae un poco)
            t[0] += 3.0
            hit = d.add(("p:9", "u:1001"), ransomware.FAN_DELETE, b"dir%d" % (i % 4)) or hit
        self.assertIsNotNone(hit)
        self.assertEqual(len(hit), 3)                   # (clave, directorios, «lento»)

    def test_slow_budget_decays(self):
        from arx.modules import ransomware
        t = [0.0]
        d = ransomware.Deletes(now=lambda: t[0])
        for i in range(ransomware.SLOW_MIN - 20):
            t[0] += 3.0
            self.assertIsNone(d.add(("p:9",), ransomware.FAN_DELETE, b"dir%d" % (i % 4)))
        t[0] += ransomware.SLOW_HALF_S * 4              # cuatro horas sin borrar: casi nada queda
        for i in range(30):
            t[0] += 3.0
            self.assertIsNone(d.add(("p:9",), ransomware.FAN_DELETE, b"dir%d" % (i % 4)))

    def test_moving_inside_the_roots_offsets_the_slow_budget_too(self):
        from arx.modules import ransomware
        t = [0.0]
        d = ransomware.Deletes(now=lambda: t[0])
        for i in range(ransomware.SLOW_MIN * 2):
            t[0] += 3.0
            self.assertIsNone(d.add(("p:9",), ransomware.FAN_MOVED_FROM, b"dir%d" % (i % 4)))
            self.assertIsNone(d.add(("p:9",), ransomware.FAN_MOVED_TO, b"dst"))

    def test_short_signatures_no_longer_disguise_destruction(self):
        """DER, lzma, TZif, cpio, JKS… delante de bytes al azar ya no avalan nada; los de verdad, sí."""
        import secrets
        from arx.modules import ransomware
        rnd = secrets.token_bytes(4096)
        for magic in ransomware.SYSTEM_MAGIC:
            head = magic + rnd[len(magic):]
            self.assertTrue(ransomware.destroyed_system("/etc/passwd", head), magic)
        # un TZif de verdad (UTC, como lo trae tzdata) y un DER bien formado del tamaño del fichero
        tz = b"TZif2" + b"\0" * 15 + struct.pack(">6I", 0, 0, 0, 0, 1, 4) + b"\0\0\0\0\0\0" + b"UTC\0"
        self.assertTrue(ransomware.system_magic_ok(tz, "/etc/localtime", len(tz)))
        der = b"\x30\x82\x01\x00" + b"\x30\x81\xfc" + b"\x02\x01\x00" + bytes(range(256))[:250]
        self.assertTrue(ransomware.system_magic_ok(der, "/etc/ssl/x.der", len(der)))
        self.assertFalse(ransomware.system_magic_ok(der, "/etc/ssl/x.der", len(der) + 7))
        cpio = b"070701" + b"0" * 104 + rnd[:600]
        self.assertTrue(ransomware.system_magic_ok(cpio, "/boot/x", 4096))

    def test_who_launched_a_transient_unit(self):
        from arx.modules import kexec
        kexec._runs.clear()
        kexec._runs.append({"at": 100.0, "pid": 5, "unit": None, "uid": 0, "loginuid": 1000,
                            "cgroup": "user.slice/user-1000.slice/session-3.scope"})
        self.assertEqual(kexec.requester_of("run-u77.service", 101.0)["pid"], 5)
        self.assertIsNone(kexec.requester_of("run-u77.service", 200.0))          # nada cerca: no se sabe
        kexec._runs.append({"at": 100.5, "pid": 6, "unit": None, "uid": 0, "loginuid": 1001,
                            "cgroup": "user.slice/user-1001.slice/session-9.scope"})
        self.assertIsNone(kexec.requester_of("run-u78.service", 101.0))          # dos sesiones: no se sabe
        kexec._runs.append({"at": 50.0, "pid": 7, "unit": "limpia", "uid": 0, "loginuid": None, "cgroup": "x"})
        self.assertEqual(kexec.requester_of("limpia.service", None)["pid"], 7)   # --unit lo nombra
        kexec._runs.clear()

    def test_sudo_systemd_run_still_passes_by_the_sudo_check(self):
        """Revisión de L1 (#20): «sudo systemd-run …» se anota como lanzador de unidad Y pasa por sudo_child_exec."""
        from arx.modules import kexec, privwatch
        root = tempfile.mkdtemp(dir=_TMP)
        os.makedirs(os.path.join(root, "60"))
        os.symlink("/usr/bin/systemd-run", os.path.join(root, "60", "exe"))
        with open(os.path.join(root, "60", "stat"), "w") as f:
            f.write("60 (systemd-run) S 59 60 60 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 999 0 0\n")
        seen = []
        with mock.patch.object(privwatch, "_sudo_root", {59: {}}), \
                mock.patch.object(privwatch, "sudo_child_exec", side_effect=lambda pid, ppid: seen.append((pid, ppid))), \
                mock.patch.object(kexec, "_note_run") as noted:
            kexec.observe_exec(60, proc=root)
        noted.assert_called_once()
        self.assertEqual(seen, [(60, 59)])

    def test_transient_units_of_one_requester_count_together(self):
        from arx.modules import kexec, ransomware
        w = ransomware.Watch(["/home"], enforce=lambda: False)
        with mock.patch.object(kexec, "requester_of", return_value={"loginuid": 1000, "cgroup": "s3", "uid": 0}):
            keys = w._keys_of(41, lambda pid: {"pid": pid, "uid": 0, "cgroup": "/system.slice/run-u812.service"})
        self.assertIn("t:1000|s3|0", keys)
        w2 = ransomware.Watch(["/home"], enforce=lambda: False)
        with mock.patch.object(kexec, "requester_of", return_value=None):
            keys = w2._keys_of(42, lambda pid: {"pid": pid, "uid": 0, "cgroup": "/system.slice/run-u813.service"})
        self.assertIn("t:0", keys)                                              # sin saberlo: por cuenta, como antes


class ServiceStops(unittest.TestCase):
    """L1-11: la expansión del patrón, en el instante del exec."""

    def test_expanded_at_exec_wins_over_the_sweep(self):
        from arx.modules import kcover
        verb, units = kcover._stop_units(["systemctl", "stop", "app*"], expand=lambda p: set(),
                                         expanded={"app*": ["app1.service", "app2.service", "app3.service"]})
        self.assertEqual((verb, units), ("stop", ["app1.service", "app2.service", "app3.service"]))
        verb, units = kcover._stop_units(["systemctl", "stop", "app*"], expand=lambda p: {"app9.service"})
        self.assertEqual(units, ["app9.service"])

    def test_the_exec_expands_in_a_worker_thread(self):
        import threading
        from arx.modules import kcover, kexec
        rec = {"argv": ["systemctl", "stop", "db*", "web.service"]}
        done = threading.Event()

        def fake(pattern, *a, **k):
            done.set()
            return {"db1.service", "db2.service"}
        with mock.patch.object(kcover, "_units_matching", side_effect=fake):
            kexec._expand_now(rec)
            self.assertTrue(done.wait(5))
            for _ in range(100):
                if "expanded" in rec:
                    break
                __import__("time").sleep(0.01)
        self.assertEqual(rec.get("expanded"), {"db*": ["db1.service", "db2.service"]})
        rec2 = {"argv": ["systemctl", "stop", "web.service"]}
        kexec._expand_now(rec2)
        self.assertNotIn("expanded", rec2)                                      # sin patrón, nada que calcular


class FileCapabilities(unittest.TestCase):
    """L1-7: el primer arranque, sin barrido aún, ya no deja vacío el mapa de fcaps."""

    def test_minute_zero_without_saved_state(self):
        from arx.modules import kcover
        k = selfprotect.Keeper({})
        maps = mock.Mock()
        with mock.patch.object(selfprotect, "config") as cfg, \
                mock.patch("arx.modules.bpflsm.available", return_value=(True, "")), \
                mock.patch.object(kguard, "SessionMaps", return_value=maps), \
                mock.patch.object(kguard, "Accounts"), \
                mock.patch.object(kcover, "_walk_caps", return_value=["/usr/libexec/sssd/selinux_child"]), \
                mock.patch.object(procid, "trusted_file", return_value=object()), \
                mock.patch.object(kguard, "fcap_keys", return_value={b"k" * 24}) as keys, \
                mock.patch.object(k, "_start_fast"):
            cfg.read_json.return_value = None
            cfg.state_dir.return_value = __import__("pathlib").Path(_TMP)
            self.assertIs(k._session_maps(), maps)
        keys.assert_called_with(["/usr/libexec/sssd/selinux_child"])
        maps.set_fcaps.assert_called_with({b"k" * 24})


class ShieldHealth(unittest.TestCase):
    """Revisión de L1 (#7, punto 5a): lo que falta se ve (estado, hallazgo, latido)."""

    def test_status_line_says_what_is_missing_and_verified(self):
        line = kguard.describe(["setuid", "memexec"], {}, {"setuid"}, {"credforge": "sin armar"},
                               {"ok": 15, "total": 16})
        self.assertIn("15/16", line)
        self.assertIn("credforge", line)

    def test_degraded_shield_is_a_finding_once_per_change(self):
        from arx.modules import kcover
        st = {"kcover": ["setuid"], "kcover_missing": {"memopen": "error"}, "lineage": ["fork"],
              "shield_verified": {"ok": 1, "total": 1, "bad": [], "canary": True}}
        kcover._state.pop("shield_at", None)
        kcover._state.pop("shield_sig", None)
        with mock.patch.object(selfprotect, "ask_gate", return_value=st):
            f = kcover.shield_health(1e9)
            self.assertEqual([x["kind"] for x in f], ["kernel_shield_degraded"])
            kcover._state.pop("shield_at", None)
            self.assertEqual(kcover.shield_health(2e9), [])               # lo mismo: no se repite
        self.assertEqual(kcover.shield_summary()["missing"], ["memopen"])
        from arx.modules import witness
        with mock.patch.object(kcover, "shield_summary", return_value={"verified": 1, "total": 1}):
            self.assertEqual(witness.build()["shield"], {"verified": 1, "total": 1})
