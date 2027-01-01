"""0.1.2 · pista «cuentas» · revisión de L3: los secretos TOTP de las cuentas, solo del gate.

Vivían en /etc/arx/secrets.json, que root lee: con ellos calculaba el código de cualquier cuenta sin llave. Ahora los
tiene el gate en su fichero (/var/lib/arx/gate-totp.json), el núcleo (bpf-lsm) niega abrirlo a todo proceso que no sea
el gate, y el guardián los quita de secrets.json en cuanto el gate dice tenerlos escritos. Con un TPM, el fichero va
sellado (arx.tpmseal, de la pista L3).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import base64  # noqa: E402
import contextlib  # noqa: E402
import json  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config, totp  # noqa: E402
from arx.modules import bpflsm, selfprotect, treeops  # noqa: E402
from test_0112_cuentas_gate import KEY, _Gate, code_at  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)
from _fakefds import closes_all_but  # noqa: E402


def disk_secrets():
    return config.load_secrets().get("accounts_totp") or {}


class _Held(_Gate):
    def setUp(self):
        # sin conjunto en el núcleo, también como root en una máquina con BPF: el gate esperaría al de verdad. Las
        # clases que prueban el conjunto ponen el suyo
        p = mock.patch.object(bpflsm, "available", lambda *a, **k: (False, "test"))
        p.start()
        self.addCleanup(p.stop)
        super().setUp()
        selfprotect._gate_seen.clear()                 # lo que vio un guardián no lo hereda la prueba siguiente
        selfprotect._gate_seen.update(started=None, accounts=None, tainted=False, down=False)
        self.addCleanup(selfprotect._gate_seen.clear)

    def held_and_scrubbed(self):
        """El gate escribe su fichero (lo hace en cada repaso) y el guardián limpia secrets.json en su barrido."""
        self.start()
        self.k._sync_totp()
        with self.as_guardian():
            selfprotect.gate_restart_findings(self.ask({"op": "status"}))

    def manage(self, name, key):
        self.assertEqual(self.login(name, key, "accounts", "account manage"), name)

    def code_ok(self, name, key):
        return self.login(name, key, "maintain", "protect unlock", creds=True) is not None


class TheGateKeepsThem(_Held):
    def test_written_0600_and_then_gone_from_secrets_json(self):
        self.held_and_scrubbed()
        path = config.state_dir() / selfprotect.TOTP_FILE
        self.assertEqual(oct(os.stat(path).st_mode & 0o777), "0o600")
        self.assertEqual(selfprotect.load_totp(), {n: self.secrets[n] for n in ("mperez", "ana", "luis")})
        self.assertEqual(disk_secrets(), {})

    def test_codes_still_work_through_the_gate_also_after_a_restart(self):
        self.held_and_scrubbed()
        self.assertTrue(self.code_ok("mperez", KEY))
        self.start()                                   # systemctl restart arx-gate: lo lee de su fichero
        self.assertEqual(self.k.accts["secrets"]["mperez"], self.secrets["mperez"])
        self.assertTrue(self.code_ok("mperez", KEY))

    def test_a_restart_does_not_take_a_secret_root_wrote_into_secrets_json(self):
        self.held_and_scrubbed()
        sec = config.load_secrets()
        sec["accounts_totp"] = {"mperez": totp.new_secret()}
        config.save_secrets(sec)
        self.start()
        self.assertEqual(self.k.accts["secrets"]["mperez"], self.secrets["mperez"])

    def test_nothing_is_removed_before_it_is_written(self):
        self.start()                                   # sin el repaso del gate, nada escrito todavía
        with self.as_guardian():
            selfprotect.gate_restart_findings(self.ask({"op": "status"}))
        self.assertEqual(set(disk_secrets()), {"mperez", "ana", "luis"})

    def test_a_secret_the_gate_does_not_hold_stays(self):
        self.held_and_scrubbed()
        sec = config.load_secrets()
        sec["accounts_totp"] = {"mperez": totp.new_secret()}
        config.save_secrets(sec)
        with self.as_guardian():
            selfprotect.gate_restart_findings(self.ask({"op": "status"}))
        self.assertIn("mperez", disk_secrets())

    def test_a_scrubbed_secret_is_not_a_change_of_the_accounts(self):
        self.held_and_scrubbed()
        self.watch(after=10)
        self.assertEqual(self.tampered(), [])


class ANewAccountAfterward(_Held):
    def test_enrolled_adopted_written_and_scrubbed(self):
        self.held_and_scrubbed()
        self.manage("mperez", KEY)
        ok, code = accounts.invite("mperez", "eva", "eva", "subadmin", ["read"])
        self.assertTrue(ok, code)
        ok, why, secret, _seed = accounts.enroll("eva", code, "frase larga de la invitada")
        self.assertTrue(ok, why)
        self.assertIn("eva", disk_secrets())           # lo nuevo, en el disco hasta que el gate lo tenga
        self.k._sync_totp()
        with self.as_guardian():
            selfprotect.gate_restart_findings(self.ask({"op": "status"}))
        self.assertNotIn("eva", disk_secrets())
        self.assertEqual(selfprotect.load_totp().get("eva"), secret)
        self.now += 60
        self.assertIsNone(accounts.check_code("eva", code_at(secret, self.now), perm="activate"))


class WithATpm(_Held):
    """Con arx.tpmseal (la API de la pista: available(), seal(nombre, datos), unseal(nombre, sobre)) y un TPM de
    mentira: lo que haría systemd-creds, sin él."""

    def setUp(self):
        from arx import tpmseal
        self.tpmseal = tpmseal
        self.calls = []

        def seal(name, data):
            self.calls.append(("seal", name))
            return tpmseal.HEADER + b" tpm2\n" + bytes(reversed(data))

        def unseal(name, blob):
            self.calls.append(("unseal", name))
            head, _, body = blob.partition(b"\n")
            if head != tpmseal.HEADER + b" tpm2" or name != selfprotect.TOTP_KEY_NAME:
                raise ValueError("no abre")
            return bytes(reversed(body))
        for p in (mock.patch.object(tpmseal, "available", lambda: True), mock.patch.object(tpmseal, "seal", seal),
                  mock.patch.object(tpmseal, "unseal", unseal)):
            p.start()
            self.addCleanup(p.stop)
        super().setUp()

    def test_the_file_is_encrypted_with_a_key_the_tpm_seals(self):
        """Verificación de 0c8abc4: el TPM sella solo la llave de datos (32 bytes, en gate-totp.key: no es secreta,
        solo este TPM la abre); el cuerpo va cifrado con ella (ChaCha20-Poly1305) y la llave en claro solo vive en la
        memoria del gate, abierta al arrancar."""
        self.held_and_scrubbed()
        raw = json.loads((config.state_dir() / selfprotect.TOTP_FILE).read_text())
        self.assertEqual(raw["v"], 2)
        self.assertNotIn("secrets", raw)
        self.assertNotIn(self.secrets["mperez"], json.dumps(raw))
        sealed = (config.state_dir() / selfprotect.TOTP_KEY_FILE).read_bytes()
        self.assertTrue(sealed.startswith(self.tpmseal.HEADER + b" tpm2"))
        self.assertEqual(oct(os.stat(config.state_dir() / selfprotect.TOTP_KEY_FILE).st_mode & 0o777), "0o600")
        self.assertEqual(selfprotect.load_totp()["mperez"], self.secrets["mperez"])
        self.assertTrue(self.ask({"op": "status"})["totp_sealed"])

    def test_a_restarted_gate_opens_the_key_once_and_codes_still_work(self):
        self.held_and_scrubbed()
        self.calls.clear()
        self.start()
        self.assertEqual(self.calls, [("unseal", selfprotect.TOTP_KEY_NAME)])
        self.assertEqual(self.k.accts["secrets"]["mperez"], self.secrets["mperez"])
        self.calls.clear()
        self.k._sync_totp()
        self.ask({"op": "status"})
        self.assertEqual(self.calls, [])                      # después de arrancar, el TPM no se toca (ni se lanza nada)

    def test_a_box_changed_on_disk_does_not_open(self):
        self.held_and_scrubbed()
        path = config.state_dir() / selfprotect.TOTP_FILE
        raw = json.loads(path.read_text())
        box = bytearray(base64.b64decode(raw["box"]))
        box[0] ^= 1
        raw["box"] = base64.b64encode(bytes(box)).decode()
        path.write_text(json.dumps(raw))
        self.assertEqual(selfprotect.load_totp(), {})

    def test_a_plain_envelope_is_not_sealing(self):
        """tpmseal degrada a «plain» si systemd-creds falla: eso no es cifrar con TPM, y no se dice que lo sea."""
        with mock.patch.object(self.tpmseal, "seal", lambda name, data: self.tpmseal.HEADER + b" plain\n" + data.hex().encode()):
            self.assertIsNone(selfprotect.totp_data_key(create=True))
        self.assertFalse((config.state_dir() / selfprotect.TOTP_KEY_FILE).exists())


class TheKernelRefusesEveryoneButTheGate(unittest.TestCase):
    OFF = {"f_inode": 32, "i_ino": 64, "i_sb": 40, "s_dev": 16, "tgid": 0}

    def test_the_map_follows_the_file(self):
        """Verificación de 0c8abc4: el fichero vive en el conjunto fijado; su mapa `files` sigue al inodo (dispositivo
        e inodo en la CLAVE)."""
        g = bpflsm.SecretGuard(None, {"files": 9}, {}, True)
        calls = []
        with mock.patch.object(bpflsm, "map_update", lambda fd, k, v: calls.append(("+", struct.unpack("<QII", k)[:2]))), \
                mock.patch.object(bpflsm, "map_delete", lambda fd, k: calls.append(("-", struct.unpack("<QII", k)[:2]))):
            g.set_files([(2049, 111)])
            g.set_files([(2049, 222)])
        # rev-gatepin8 (G2): primero lo nuevo, después se quita lo viejo (nunca queda un hueco sin guardar)
        self.assertEqual(calls, [("+", (111, 2049)), ("+", (222, 2049)), ("-", (111, 2049))])

    def test_the_kernel_device_number(self):
        st_dev = os.makedev(8, 1)
        self.assertEqual(selfprotect._kernel_dev(st_dev), (8 << 20) | 1)

    def test_an_attempt_is_a_critical_alert_that_says_what(self):
        f = selfprotect.findings([{"action": "self_denied", "sig": 253, "comm": "cat", "sender": 4242, "n": 1}])
        self.assertEqual(f[0]["sev"], "crit")
        self.assertIn("secretos", f[0]["detail"])


if __name__ == "__main__":
    unittest.main()


class _Isolated(unittest.TestCase):
    """Su propio estado y configuración: lo que escriba no cae en el directorio de la prueba anterior (ya borrado)."""

    def setUp(self):
        import shutil
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(d, "s"), "ARX_CONFIG_DIR": os.path.join(d, "c")})
        p.start()
        self.addCleanup(p.stop)


class V0c8_BackupToolsAreHighNotCritical(_Isolated):
    """Verificación de 0c8abc4, punto 3: restic, borg, clamscan o AIDE recorren /var/lib y tropiezan con el fichero de
    los secretos: el núcleo lo niega igual, pero el aviso es alto, uno por herramienta y con qué hacer (quién es y cada
    cuánto se dice, en test_0112_lectores)."""

    def ev(self, comm, exe, sig=bpflsm.SECRET_MARK):
        return {"action": "self_denied", "sender": 4242, "comm": comm, "exe": exe, "uid": 0, "sig": sig, "n": 3,
                "target": 99, "at": 1000.0, "kexe": (exe or "?").encode().hex()}

    def packaged(self, ok=True, same=True, signed=True):
        """El ejecutable de un paquete: sin cambios, el mismo que vio el núcleo y de un repositorio firmado (o no)."""
        from arx.modules import kshield, provenance, secretreads
        st = contextlib.ExitStack()
        self.addCleanup(st.close)
        for p in (mock.patch.object(provenance, "available", lambda: True),
                  mock.patch.object(provenance, "package_of", lambda path: "paquete" if path.startswith("/usr/bin/")
                                    else None),
                  mock.patch.object(provenance, "intact", lambda path, pkg: ok),
                  mock.patch.object(provenance, "signed_origin", lambda pkg, installed_only=False: (signed, "x")),
                  mock.patch.object(kshield, "exe_key_of", lambda path, *a: path.encode() if same else b"otro"),
                  mock.patch.object(secretreads, "_sig", lambda path: [1, 2, 3, 4, 5])):
            st.enter_context(p)
        return st

    def test_a_backup_is_high_and_says_what_to_exclude(self):
        self.packaged()
        for comm, exe in (("restic", "/usr/bin/restic"), ("otro", "/usr/bin/borg"),
                          ("clamscan", "/usr/bin/clamscan"), ("aide", "/usr/bin/aide")):
            f = selfprotect.findings([self.ev(comm, exe)])[0]
            self.assertEqual(f["sev"], "high", comm)
            self.assertEqual(f["kind"], "self_secrets_read")
            self.assertIn("gate-totp.json", f["detail"])
            self.assertIn("Para excluirlos:", f["why"])
            self.assertTrue(f["fp_key"].startswith(f"self_secrets_read|{exe}|paquete="), f["fp_key"])

    def test_each_executable_is_told_and_what_is_not_known_every_day(self):
        self.packaged()
        keys = [selfprotect.findings([{**self.ev("rsync", exe), "at": at}])[0]["fp_key"]
                for exe, at in (("/usr/bin/restic", 1000.0), ("/usr/bin/restic", 90_000.0), ("/usr/bin/borg", 1000.0))]
        self.assertEqual(keys[0], keys[1])
        self.assertEqual(len(set(keys)), 2)
        crit = [selfprotect.findings([{**self.ev("x", "/usr/bin/cat"), "at": at}])[0]["fp_key"]
                for at in (1000.0, 90_000.0)]
        self.assertNotEqual(crit[0], crit[1])

    def test_a_general_copier_on_its_own_is_critical(self):
        self.packaged()
        for exe in ("/usr/bin/rsync", "/usr/bin/tar", "/usr/bin/cp"):
            f = selfprotect.findings([self.ev(os.path.basename(exe), exe)])[0]
            self.assertEqual((f["sev"], f["kind"]), ("crit", "self_tamper"), exe)

    def test_the_name_alone_leaves_it_critical_with_the_hint(self):
        self.packaged()
        for comm, exe in (("rsync", "/usr/bin/cat"), ("borg", "/usr/bin/python3.11"), ("rsync", None),
                          ("restic", "/opt/restic"), ("restic", "/usr/bin/restic (deleted)")):
            f = selfprotect.findings([self.ev(comm, exe)])[0]
            self.assertEqual((f["sev"], f["kind"]), ("crit", "self_tamper"), (comm, exe))
            self.assertIn(f"Se llama {comm}", f["why"])
        self.assertNotIn("Se llama", selfprotect.findings([self.ev("cat", "/usr/bin/cat")])[0]["why"])

    def test_its_executable_has_to_be_the_one_of_the_package(self):
        for kw in ({"ok": False}, {"ok": None}, {"same": False}, {"signed": False}):
            st = self.packaged(**kw)
            self.assertEqual(selfprotect.findings([self.ev("restic", "/usr/bin/restic")])[0]["sev"], "crit", kw)
            st.close()
        from arx.modules import provenance
        self.packaged()
        with mock.patch.object(provenance, "package_of", mock.Mock(side_effect=provenance.NoAnswer("dpkg"))):
            self.assertEqual(selfprotect.findings([self.ev("restic", "/usr/bin/restic")])[0]["sev"], "crit")
        with mock.patch.object(provenance, "available", lambda: False):
            self.assertEqual(selfprotect.findings([self.ev("restic", "/usr/bin/restic")])[0]["sev"], "crit")

    def test_the_same_file(self):
        import tempfile
        with tempfile.NamedTemporaryFile() as a, tempfile.NamedTemporaryFile() as b:
            fd = os.open(a.name, os.O_RDONLY)
            self.addCleanup(os.close, fd)
            st = os.fstat(fd)
            ident = [bpflsm.kernel_dev_of(fd, st.st_dev), st.st_ino]
            self.assertTrue(selfprotect._same_exe(a.name, ident))
            self.assertFalse(selfprotect._same_exe(b.name, ident))
            for none in (None, [], "?", [ident[0], ident[1] + 1], [ident[0] + 1, ident[1]]):
                self.assertFalse(selfprotect._same_exe(a.name, none), none)
            self.assertFalse(selfprotect._same_exe(a.name + "-no", ident))

    def test_what_a_process_runs_comes_from_its_maps(self):
        text = ("55d0-55d1 r--p 00000000 fe:01 77 /usr/bin/rsync\n7f00-7f01 r-xp 00000000 fe:01 88 /lib/libc.so.6\n"
                "7ffd-7ffe rw-p 00000000 00:00 0 [stack]\n")
        with mock.patch("builtins.open", mock.mock_open(read_data=text)):
            self.assertEqual(selfprotect._exe_ident(9, "/usr/bin/rsync"), [(0xfe << 20) | 1, 77])
            self.assertIsNone(selfprotect._exe_ident(9, "/usr/bin/tar"))
            self.assertIsNone(selfprotect._exe_ident(9, None))
        with mock.patch("builtins.open", mock.Mock(side_effect=OSError)):
            self.assertIsNone(selfprotect._exe_ident(9, "/usr/bin/rsync"))

    def test_anything_else_is_critical_with_its_own_reason(self):
        f = selfprotect.findings([self.ev("cat", "/usr/bin/cat")])[0]
        self.assertEqual(f["sev"], "crit")
        self.assertIn("secretos de los códigos", f["why"])
        self.assertNotIn("traza al guardián", f["why"].lower())

    def test_the_name_only_counts_for_the_secrets(self):
        f = selfprotect.findings([self.ev("rsync", "/usr/bin/rsync", sig=15)])[0]
        self.assertEqual(f["sev"], "crit")


class V0c8_ThePinnedSetAssembles(unittest.TestCase):
    """Verificación de 0c8abc4, punto 2 (en curso): los cinco programas del conjunto fijado se ensamblan con los
    saltos dentro del programa y llevan su marca (el núcleo los verifica en el lab)."""
    OFF = {"group_leader": 1, "start": 2, "f_inode": 3, "i_ino": 4, "i_sb": 5, "s_dev": 6, "d_inode": 7, "mnt_sb": 8,
           "map_id": 9, "tgid": 10, "i_generation": 11, "p_type": 12, "p_len": 13, "p_aux": 14, "p_insns": 15, "a_id": 16,
           "a_dst": 17, "f_mode": 18, "s_magic": 19, "sysctl_entry": -20, "procname": 21, "i_flags": 22, "i_mode": 23,
           "i_rdev": 24, "loginuid": 25, "mm": 26, "exe_file": 27, "reasons": {"LOCKDOWN_KCORE": 20},
           **{name: 28 + i for i, name in enumerate((
               "real_parent", "task_fs", "fs_root", "path_dentry", "thread_pid", "pid_level", "pid_numbers", "upid_ns",
               "child_reaper", "cgroups", "dfl_cgrp", "cg_level", "kn", "cg_self", "css_parent", "kn_name", "event_attr", "attr_type",
               "f_path", "d_name", "qstr_name", "p_dentry", "d_parent", "pid", "ia_valid"))},
           "setattr_dentry": 1, "d_sb": 60, "s_root": 61,
           "btrfs": {"btrfs_vfs_inode": 376, "btrfs_root": 0, "btrfs_anon_dev": 864}}
    MAPS = {name: 3 + i for i, name in enumerate((
        "who", "files", "pins", "ids", "occupied", "tries", "knobs", "judged", "lead", "gone",
        "left", "roots", "store", "tx", "allow", "code",        # los árboles de Arx
        "core", "coreok", "swaps", "corepid", "keep", "exit"))}

    def test_jumps_stay_inside_and_the_marks_are_there(self):
        import struct
        from arx.modules import coreguard, procguard
        # gatepin (relevo): task_kill apunta la señal misma (en r7 desde el contexto), no una marca
        marks = {"open": bpflsm.SECRET_MARK, "unlink": bpflsm.PIN_MARK, "rename": bpflsm.PIN_MARK,
                 "umount": bpflsm.PIN_MARK, "map": bpflsm.MAPW_MARK, "claim": bpflsm.MAPW_MARK, "kill": -bpflsm.EPERM,
                 "ptrace": bpflsm.PTRACE_MARK,
                 # rev-gatepin7: ioctl y bloqueos con la misma regla (y la misma marca) que abrir los secretos
                 "ioctl": bpflsm.SECRET_MARK, "lock": bpflsm.SECRET_MARK,
                 "ioctl32": bpflsm.SECRET_MARK,   # (los ioctl de 32 bits, con la regla de file_ioctl)
                 "bpf": bpflsm.CGBPF_MARK, "prog": bpflsm.CGBPF_MARK,
                 # pinroot: quitar el directorio y montar encima, como quitar lo de dentro; crear un nombre de conjunto,
                 # su marca; lo de task_free no niega nada (solo apunta)
                 "rmdir": bpflsm.PIN_MARK, "mount": bpflsm.PIN_MARK, "mvmount": bpflsm.PIN_MARK,
                 **{h: bpflsm.ROOT_MARK for h in bpflsm.ROOT_NAME_HOOKS}, "free": 0,
                 **{h: bpflsm.TREE_MARK for h in bpflsm.SEC_HOOKS if h.startswith("tree_")},
                 "tree_rmdir": bpflsm.TREE_DIR_MARK,
                 "tree_free": 0,                  # los árboles de Arx: la muerte del gate, apuntada (no niega)
                 "sigio": procguard.SIGIO_MARK, "limit": procguard.LIMIT_MARK, "switch": bpflsm.SWITCH_MARK,
                 **dict.fromkeys(coreguard.HOOKS, coreguard.CORE_MARK),
                 **dict.fromkeys(bpflsm.KEEP_HOOKS, bpflsm.KEEP_MARK)}       # las versiones de recuperación
        for hook, _link, build, _name in bpflsm.SEC_PROGRAMS:
            code = build(self.OFF, self.MAPS)
            n = len(code) // 8
            for i in range(n):
                op = code[8 * i]
                if op & 0x07 == 0x05 and op not in (0x85, 0x95):
                    rel = struct.unpack_from("<h", code, 8 * i + 2)[0]
                    self.assertTrue(0 <= i + 1 + rel < n, hook)
            imms = [struct.unpack_from("<i", code, 8 * i + 4)[0] for i in range(n) if code[8 * i] == 0xB7]
            self.assertIn(marks[hook], imms, hook)

    def test_the_identity_is_in_the_key(self):
        self.assertEqual(bpflsm.who_key(4242, bpflsm.ROLE_GATE, 123456), struct_pack("<IIQ", 4242, 2, 123456))
        self.assertEqual(bpflsm.file_key((8 << 20) | 1, 77), struct_pack("<QII", 77, (8 << 20) | 1, 0))


def struct_pack(fmt, *a):
    import struct
    return struct.pack(fmt, *a)


class FakeSet:
    """Un conjunto fijado de mentira (lo que haría el núcleo, sin el núcleo). Las anclas, con lo de verdad: sin su mapa."""
    made: list = []
    anchor_put, anchors = bpflsm.SecretGuard.anchor_put, bpflsm.SecretGuard.anchors

    def __init__(self, path="/sys/fs/bpf/arx-sec-1", pinned=True):
        self.path = path if pinned else None
        self.files, self.who, self.ids, self.fds = set(), set(), {"who": 11}, {}
        self.unpinned = self.closed = False
        self.vacated = None

    @property
    def pinned(self):
        return self.path is not None

    def set_who(self, e):
        self.who = set(e)

    def generation(self):
        return 0                                      # (como SecretGuard: lo calculado por ruta lleva la suya)

    def set_files(self, f, gen=None):
        self.files = {(x[0], x[1]) for x in f}     # (lab de gatepin: con su generación; aquí, solo inodo y dispositivo)
        return True

    def add_file(self, d, i, gen=0):
        self.files.add((d, i))

    def lists(self, d, i):
        return (d, i) in self.files

    def attempts(self):
        return []

    def vacate(self, me):
        self.vacated = me
        self.who.discard(me)
        return not self.who

    def unpin(self):
        self.unpinned = True

    def close(self):
        self.closed = True


class V0c8_PinnedSecretsInTheGate(_Held):
    """Verificación de 0c8abc4, punto 2: el gate con el conjunto fijado (núcleo simulado)."""

    def setUp(self):
        super().setUp()
        self.sets = []                       # lo que hay en /sys/fs/bpf
        self.occupied = set()
        self.created, self.adopted, self.discarded = [], [], []
        for p in (mock.patch.object(bpflsm, "PIN_ROOT", "/sys/fs/bpf"),      # sus conjuntos son de mentira: la ruta, la de siempre
                  mock.patch.object(bpflsm, "secret_sets", lambda root=None: list(self.sets)),
                  mock.patch.object(bpflsm, "discard_set", self.discard),
                  mock.patch.object(bpflsm.SecretGuard, "create", self.create),
                  mock.patch.object(bpflsm.SecretGuard, "adopt", self.adopt),
                  mock.patch.object(selfprotect, "_set_occupied", lambda p: p in self.occupied),
                  mock.patch.object(selfprotect.Keeper, "_secrets_expected", lambda k: True),
                  # pinroot: los conjuntos simulados son de Arx (lo de ver que lo son, en test_0112_pinroot)
                  mock.patch.object(selfprotect, "set_foreign_why", lambda path, registered=False: None),
                  # y se anotan en el estado como en un servidor (un arranque con su id; los ids de su «who»): el gate
                  # usa un conjunto fijado solo anotado (test_0112_conjunto_anotado)
                  mock.patch.object(selfprotect, "_boot_id", lambda: "boot-1"),
                  mock.patch.object(selfprotect, "set_ids", lambda p: {"who": 11})):
            p.start()
            self.addCleanup(p.stop)

    def held_and_scrubbed(self):
        self.start()
        self.k._sync_secrets()
        self.k._sync_totp()
        with self.as_guardian():
            selfprotect.gate_restart_findings(self.ask({"op": "status"}))

    def create(self, me, root=None, btf_path=None, pin=True, name=None):
        g = FakeSet(f"/sys/fs/bpf/{name}" if name else f"/sys/fs/bpf/arx-sec-{len(self.created) + 2}")
        g.pin_asked = pin
        g.who = {(me[0], bpflsm.ROLE_GATE, me[1])}
        self.created.append(g)
        return g

    def adopt(self, path, ids):
        if path not in self.sets:
            raise OSError(1, "EPERM")
        g = FakeSet(path)
        self.adopted.append((path, ids))
        return g

    def discard(self, path):
        if path in self.occupied:
            raise OSError(1, "EPERM")
        self.discarded.append(path)
        self.sets.remove(path)

    def test_nothing_is_written_without_the_kernel_guard_when_it_should_be_there(self):
        self.start()
        path = config.state_dir() / selfprotect.TOTP_FILE
        self.k._sync_totp()
        self.assertFalse(path.exists())              # sin conjunto, no se escribe (debía guardarlo el núcleo)
        self.k._sync_secrets()
        self.assertEqual(len(self.created), 1)
        self.k._sync_totp()
        self.assertTrue(path.exists())
        self.assertIn(selfprotect._totp_ident(), self.created[0].files)

    def test_a_restart_with_the_file_already_there_does_not_rewrite_it(self):
        self.held_and_scrubbed()
        path = config.state_dir() / selfprotect.TOTP_FILE
        before = os.stat(path).st_ino
        self.start()
        self.k._sync_secrets()
        self.k._sync_totp()
        self.assertEqual(os.stat(path).st_ino, before)
        # su inodo, antes de nada; junto a él, las llaves que firman que haya ya (0.1.2, gatesign)
        keys = {os.stat(p).st_ino for p in (config.state_dir() / n for n in ("witness.key", "node.key", "node.x25519",
                                                                            "logchain.key", "logchain.sign", "logchain.tree")) if p.exists()}
        self.assertEqual({f for f in self.created[-1].files if f[1] not in keys}, {selfprotect._totp_ident()})

    def test_a_file_it_cannot_open_is_waited_for_never_overwritten(self):
        self.held_and_scrubbed()
        path = config.state_dir() / selfprotect.TOTP_FILE
        before = path.read_bytes()
        self.sets, self.occupied = ["/sys/fs/bpf/arx-sec-1"], {"/sys/fs/bpf/arx-sec-1"}
        real = selfprotect.load_totp

        def guarded(p=None, strict=False, key=None, open_key=True, plain_ok=True, meta=None):
            if strict and not self.adopted:
                raise selfprotect.TotpUnreadable("EPERM")
            return real(p, strict, key, open_key, plain_ok, meta)
        with mock.patch.object(selfprotect, "load_totp", guarded):
            self.start()
            self.assertTrue(self.k.totp_wait)
            self.k._sync_secrets()
            self.k._sync_totp()
            self.assertEqual(self.k.sec_state, "waiting")
            self.assertEqual(path.read_bytes(), before)
            st = self.ask({"op": "status"})
            self.assertTrue(st["totp_wait"])
            self.ask({"op": "secrets_handover", "path": "/sys/fs/bpf/arx-sec-1", "ids": {"who": 11}})   # no es el servicio
            self.assertEqual(self.adopted, [])
            self.assertTrue(self.k.totp_wait)
            with self.as_guardian(), mock.patch.object(selfprotect, "set_not_arx", lambda path, registered: None):
                # revisión gatepin (H1/H2): primero lo prueba (el núcleo lo guarda), después lo adopta
                r = self.ask({"op": "secrets_handover", "path": "/sys/fs/bpf/arx-sec-1", "ids": {"who": 11}})
                self.assertEqual(r["why"], "not probed")
                self.assertTrue(self.ask({"op": "secrets_probe", "path": "/sys/fs/bpf/arx-sec-1",
                                          "contract": selfprotect.RELAY_CONTRACT})["ok"])
                r = self.ask({"op": "secrets_handover", "path": "/sys/fs/bpf/arx-sec-1", "ids": {"who": 11}})
            self.assertTrue(r["ok"])
            self.assertFalse(self.k.totp_wait)
            self.assertEqual(self.adopted, [("/sys/fs/bpf/arx-sec-1", {"who": 11})])
            self.assertEqual(self.k.accts["secrets"]["mperez"], self.secrets["mperez"])
            self.assertEqual(path.read_bytes(), before)

    def test_vacant_sets_go_after_the_new_one_guards_the_file(self):
        self.held_and_scrubbed()
        self.sets = ["/sys/fs/bpf/arx-sec-1"]
        self.start()
        with mock.patch.object(bpflsm, "obj_get", side_effect=PermissionError(1, "x")):      # sin poder leer sus anclas
            self.k._sync_secrets()
        self.assertEqual(self.discarded, ["/sys/fs/bpf/arx-sec-1"])
        self.assertEqual(self.created[0].files, {selfprotect._totp_ident()})
        self.assertFalse(self.k.kdump_turn())

    def test_how_the_gate_leaves(self):
        self.start()
        self.k._sync_secrets()
        g = self.created[0]
        self.k.leave_secrets("window")
        self.assertIsNotNone(g.vacated)
        self.assertFalse(g.unpinned)
        self.k._sync_secrets()
        g2 = self.created[1]
        self.k.leave_secrets("off")
        self.assertTrue(g2.unpinned)
        self.k._sync_secrets()
        g3 = self.created[2]
        with mock.patch.object(selfprotect, "package_transaction", lambda: False):
            self.k.leave_secrets()              # una parada sin razón: sigue fijado y ocupado
        self.assertFalse(g3.unpinned)
        self.assertIsNone(g3.vacated)
        self.assertTrue(g3.closed)

    def test_a_replaced_file_is_written_again_and_said(self):
        self.start()
        self.k._sync_secrets()
        self.k._sync_totp()
        path = config.state_dir() / selfprotect.TOTP_FILE
        tmp = path.with_name("x")
        tmp.write_text('{"v": 1, "secrets": {"mperez": "AAAA"}}')
        os.replace(tmp, path)
        self.k._sync_totp()
        self.assertIn("self_totp_replaced", self.events())
        self.assertNotEqual(selfprotect.load_totp().get("mperez"), "AAAA")
        f = [x for x in selfprotect.findings(self.k.events) if x["fp_key"].startswith("self_tamper|totp_replaced")]
        self.assertEqual(f[0]["sev"], "crit")


class V0c8_TheGuardianHandsOver(_Held):
    def setUp(self):
        super().setUp()
        for name in ("_left", "_known"):      # «este guardián ya se va» es de todo el proceso: no pasa a otras pruebas
            p = mock.patch.object(treeops, name, list(getattr(treeops, name)))
            p.start()
            self.addCleanup(p.stop)

    def test_while_the_gate_waits_its_accounts_are_not_compared(self):
        st = {"started": 123.0, "accounts": "otra", "totp_wait": True}
        with mock.patch.object(selfprotect, "secrets_handover", lambda s: []) as _h:
            self.assertEqual(selfprotect.gate_restart_findings(st), [])
        self.assertFalse(selfprotect._gate_seen.get("tainted"))

    def test_an_unverified_gate_gets_nothing_and_after_a_minute_it_is_critical(self):
        st = {"started": 77.0, "totp_wait": True}
        with mock.patch.object(selfprotect, "_main_pid", lambda u: None), \
                mock.patch.object(selfprotect.time, "monotonic", lambda: 1000.0):
            self.assertEqual(selfprotect.secrets_handover(st), [])
        with mock.patch.object(selfprotect, "_main_pid", lambda u: None), \
                mock.patch.object(selfprotect.time, "monotonic", lambda: 1000.0 + selfprotect.HANDOVER_GRACE_S + 1):
            f = selfprotect.secrets_handover(st)
            self.assertEqual(f[0]["sev"], "crit")
            self.assertEqual(selfprotect.secrets_handover(st), [])      # una vez

    def test_the_verified_gate_is_registered_and_told(self):
        calls, told = [], []
        with mock.patch.object(selfprotect, "_main_pid", lambda u: 600), \
                mock.patch.object(selfprotect, "_stat", lambda p: (1, 4000)), \
                mock.patch.object(selfprotect, "unit_foreign", lambda u: ([], [])), \
                mock.patch.object(selfprotect, "_gate_tampered", lambda pid: None), \
                mock.patch.object(bpflsm, "secret_sets", lambda root=None: ["/sys/fs/bpf/arx-sec-9"]), \
                mock.patch.object(bpflsm, "obj_get", lambda p, f=0: 50 if p.endswith("/who") and not f else 51), \
                mock.patch.object(bpflsm, "map_info", lambda fd: {"id": fd}), \
                mock.patch.object(bpflsm, "map_update", lambda fd, k, v: calls.append((fd, k))), \
                mock.patch.object(bpflsm, "map_delete", lambda fd, k: True), \
                mock.patch.object(selfprotect, "probe_outsider", lambda path: None), \
                mock.patch.object(selfprotect, "set_foreign_why", lambda path, registered=False: None), \
                mock.patch.object(selfprotect.os, "close", closes_all_but(50, 51)), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: told.append(req) or {"ok": True}), \
                mock.patch.object(selfprotect, "_guard_registered", lambda path: True), \
                mock.patch.object(selfprotect, "recorded_set_ok", lambda path, rec: None):   # el anotado (P1)
            self.assertEqual(selfprotect.secrets_handover({"started": 5.0, "totp_wait": True}), [])
        self.assertEqual(calls, [(50, bpflsm.who_key(600, bpflsm.ROLE_GATE, 4000))])
        self.assertEqual([t["op"] for t in told if t["op"] != "secrets_state"],
                         ["secrets_probe", "secrets_handover"])   # revisión gatepin (H1/H2)
        self.assertEqual(told[1]["path"], "/sys/fs/bpf/arx-sec-9")

    def test_a_gate_with_foreign_lines_in_its_unit_gets_nothing(self):
        with mock.patch.object(selfprotect, "_main_pid", lambda u: 600), \
                mock.patch.object(selfprotect, "unit_foreign", lambda u: (["/etc/systemd/system/arx-gate.service.d/x.conf"], [])), \
                mock.patch.object(bpflsm, "secret_sets", side_effect=AssertionError("no debía mirar")):
            self.assertEqual(selfprotect.secrets_handover({"started": 6.0, "totp_wait": True}), [])

    def test_the_guardian_leaves_and_vacates_when_nobody_is_left(self):
        deleted = []
        with mock.patch.object(bpflsm, "secret_sets", lambda root=None: ["/sys/fs/bpf/arx-sec-9"]), \
                mock.patch.object(bpflsm, "obj_get", lambda p, f=0: 60 if p.endswith("/who") else 61), \
                mock.patch.object(bpflsm, "map_delete", lambda fd, k: deleted.append(fd) or True), \
                mock.patch.object(bpflsm, "map_items", lambda fd, ks, vs, n=0: {}), \
                mock.patch.object(selfprotect.os, "close", closes_all_but(60, 61)), \
                mock.patch.object(selfprotect, "_guard_registered", lambda path: True):
            selfprotect.guardian_leave_secrets()
        self.assertEqual(deleted, [60, 61])

    def test_where_it_is_not_registered_it_asks_for_nothing_to_write(self):
        """Lab de gatestop (reinstalar con permiso): el guardián sin registrar pedía «who» para escribir en cada vuelta y
        el núcleo lo apuntaba como un intento ajeno (crítico). Ni para pasar el conjunto ni para dejar su registro."""
        asked = []
        with mock.patch.object(bpflsm, "secret_sets", lambda root=None: ["/sys/fs/bpf/arx-sec-9"]), \
                mock.patch.object(bpflsm, "obj_get", lambda p, f=0: asked.append((p, f)) or 60), \
                mock.patch.object(selfprotect, "_guard_registered", lambda path: False), \
                mock.patch.object(selfprotect, "_main_pid", lambda u: 600), \
                mock.patch.object(selfprotect, "unit_foreign", lambda u: ([], [])), \
                mock.patch.object(selfprotect, "_gate_tampered", lambda pid: None), \
                mock.patch.object(selfprotect, "_relay_holding", lambda: None), \
                mock.patch.object(selfprotect.os, "close", closes_all_but(60)):
            selfprotect.guardian_leave_secrets()
            selfprotect._try_handover_locked({"started": 5.0, "totp_wait": True})
        self.assertEqual([a for a in asked if not a[1]], [], "nada para escribir")

    def test_it_leaves_while_another_of_its_threads_looks(self):
        """El hilo del relevo mira el registro y abre para escribir; el principal lo quita al irse: nunca entre medias."""
        import threading
        here, looked, late = {"in": True}, threading.Event(), []
        relay = threading.Thread(target=selfprotect.half_relay_expire, daemon=True)

        def registered(path):
            if threading.current_thread() is not relay:
                return True
            was = here["in"]
            looked.set()
            time.sleep(0.2)              # el principal llega aquí a quitar el registro
            return was

        def opens(p, f=0):
            if threading.current_thread() is relay and not here["in"]:
                late.append(p)
            return 60
        with mock.patch.object(bpflsm, "secret_sets", lambda root=None: ["/sys/fs/bpf/arx-sec-9"]), \
                mock.patch.object(bpflsm, "obj_get", opens), \
                mock.patch.object(bpflsm, "half_take_fd", lambda fd, expired_at=None: None), \
                mock.patch.object(bpflsm, "map_delete", lambda fd, k: here.update({"in": False}) or True), \
                mock.patch.object(bpflsm, "map_items", lambda fd, ks, vs, n=0: {}), \
                mock.patch.object(selfprotect.os, "close", closes_all_but(60)), \
                mock.patch.object(selfprotect, "_guard_registered", registered):
            relay.start()
            self.assertTrue(looked.wait(5))
            selfprotect.guardian_leave_secrets()
            relay.join(5)
        self.assertEqual((here["in"], late, relay.is_alive()), (False, [], False))

    def test_the_gate_down_with_the_file_there_is_critical(self):
        self.held_and_scrubbed()
        selfprotect._gate_seen["down"] = False
        # B111a: callado más que un reinicio normal (antes, un reinicio de needrestart ya era «parado»)
        selfprotect._gate_seen["silent_since"] = time.monotonic() - selfprotect.GATE_SILENT_GRACE_S - 1
        with mock.patch.object(bpflsm, "secret_sets", lambda root=None: []):
            f = selfprotect.gate_restart_findings(None)
        self.assertEqual(f[0]["sev"], "crit")
        self.assertIn("el núcleo no los guarda", f[0]["detail"])


class V0c8_TheRelayIsQuick(_Held):
    """El relevo no espera al barrido (30 s): un hilo del guardián pregunta cada 2 s, y los avisos siguen en el barrido
    (el hilo no se los traga)."""

    def test_anyone_can_ask_whether_the_gate_waits(self):
        self.start()
        self.k.totp_wait = True
        st = self.ask({"op": "secrets_state"})
        self.assertEqual(st, {"totp_wait": True, "why": None, "started": self.k.started,
                              "accounts": selfprotect._accounts_print(self.k.accts),
                              "set": None, "registered": None})   # lab de gatepin: qué conjunto tiene y si sigue en él

    def test_the_relay_hands_over_and_leaves_the_alert_to_the_sweep(self):
        tried = []
        with mock.patch.object(selfprotect, "_try_handover", lambda st: tried.append(st) or "no-set"), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: {"totp_wait": True, "started": 9.0}), \
                mock.patch.object(selfprotect, "SECRETS_RELAY_S", 0.01):
            selfprotect.start_secrets_relay()
            for _ in range(200):
                if tried:
                    break
                time.sleep(0.01)
            selfprotect._relay["on"] = False
            selfprotect._relay["thread"].join(2)       # sin hilos que sobrevivan a la prueba
        self.addCleanup(selfprotect._relay.update, {"on": False})
        self.assertTrue(tried)
        self.assertNotIn("wait_told", selfprotect._gate_seen)


@_fakeproc.isolated
class V0c8_TheGuardiansOwnFanotifyReadIsNotAnAttack(_Isolated):
    """Lab de totp-gate: el vigía de ransomware del guardián (fanotify) recibe un descriptor de cada fichero escrito;
    el del fichero de los secretos se lo niega el núcleo. Sin aviso por eso; el de cualquier otro, crítico."""

    def test_only_the_guardian_is_quiet(self):
        k = selfprotect.Keeper({})
        g = FakeSet()
        g.attempts = lambda: [{"sender": 500, "n": 1, "sig": bpflsm.SECRET_MARK, "target": 7, "uid": 0, "comm": "python3"},
                              {"sender": 777, "n": 1, "sig": bpflsm.SECRET_MARK, "target": 7, "uid": 0, "comm": "cat"}]
        k.sec = g
        with mock.patch.object(selfprotect, "_main_pid", lambda u: 500 if u == "arx.service" else None):
            got = [e for e in k.poll() if e.get("action") == "self_denied"]
        self.assertEqual([e["sender"] for e in got], [777])


class V0c8_GoingBackKeepsTheSecrets(_Held):
    """Bajar a un Arx anterior a que los secretos vivieran con el gate (664c069, 0.1.2): esa versión solo los busca en
    secrets.json. Con el permiso de la bajada, el gate los devuelve a la CLI que lo pidió y ella los escribe ahí."""

    def setUp(self):
        super().setUp()
        from arx.modules import upgrade_permit
        self.up = upgrade_permit

    def downgrade_to(self, to):
        creds = self.login("mperez", KEY, "configure", f"authorize-upgrade --to {to}", creds=True)
        return self.up.issue("downgrade", to, creds)

    def test_the_cli_writes_them_back_0600_and_the_guardian_leaves_them(self):
        self.held_and_scrubbed()
        self.assertEqual(disk_secrets(), {})
        ok, msg = self.downgrade_to("0.1.1")
        self.assertTrue(ok, msg)
        self.assertIn("secrets.json", msg)
        self.assertEqual(disk_secrets(), {"mperez": self.secrets["mperez"]})     # solo el de quien firma
        self.assertEqual(oct(os.stat(config.secrets_path()).st_mode & 0o777), "0o600")
        st = self.ask({"op": "status"})
        self.assertEqual(st["totp_held"], {})                # mientras dure el permiso, no son «suyos»
        with self.as_guardian():
            selfprotect.gate_restart_findings(st)
        self.assertEqual(len(disk_secrets()), 1)              # el guardián no lo vuelve a quitar
        f = [x for x in selfprotect.findings(self.k.events) if x["fp_key"].startswith("self_permit|totp_back")]
        self.assertEqual(f[0]["sev"], "high")

    def test_the_signing_accounts_key_is_stored_with_the_cost_that_version_checks(self):
        """Lab de bajada real: 0.1.1.1 comprueba scrypt con 64 MiB como mucho y desde 0.1.2 la clave va con 2^17
        («wrong key» tras bajar). La de quien firma la bajada se guarda con 2^15 (la propone el gate) y no se vuelve a
        subir mientras dure el permiso."""
        self.held_and_scrubbed()
        ok, msg = self.downgrade_to("0.1.1")
        self.assertTrue(ok, msg)
        pw = accounts.load()["accounts"]["mperez"]["pw"]
        self.assertEqual(pw["n"], accounts.LEGACY_SCRYPT_N)
        self.assertTrue(accounts.verify_pw(KEY, pw))
        self.assertEqual(self.k.accts["accounts"]["mperez"]["pw"], pw)          # el gate lo adoptó (sin aviso)
        self.assertNotIn("self_state_tampered", self.events())
        self.assertEqual(self.login("mperez", KEY), "mperez")                     # sigue entrando…
        self.assertEqual(accounts.load()["accounts"]["mperez"]["pw"]["n"], accounts.LEGACY_SCRYPT_N)   # …sin subirla

    def test_an_admin_gets_only_her_own(self):
        """Sonda del revisor (r4): una admin con «configure» pedía el permiso (a una versión que ni existe) y se llevaba
        el secreto del superadmin."""
        from test_0112_cuentas_gate import AKEY
        self.held_and_scrubbed()
        creds = self.login("ana", AKEY, "configure", "authorize-upgrade --to 0.1.1.1", creds=True)
        self.assertIsNotNone(creds)
        r = self.ask({"op": "permit", "grant": creds.gate["grant"], "what": "downgrade", "to": "0.1.1.1"})
        self.assertEqual(r.get("totp"), {"ana": self.secrets["ana"]})

    def test_when_the_permit_ends_the_cost_goes_back_up(self):
        """Sin bajada, al caducar el permiso el gate vuelve a proponer el coste de ahora para quien firmó. (Las pruebas
        bajan el coste de ahora a 2^10: el «de antes», aquí, por debajo.)"""
        self.held_and_scrubbed()
        p = mock.patch.object(accounts, "LEGACY_SCRYPT_N", 2 ** 9)
        p.start()
        self.addCleanup(p.stop)
        self.assertTrue(self.downgrade_to("0.1.1")[0])
        self.assertEqual(accounts.load()["accounts"]["mperez"]["pw"]["n"], accounts.LEGACY_SCRYPT_N)
        self.k.permits["downgrade"]["until"] = time.time() - 1
        self.k.permits["downgrade"]["plazo"] = __import__("arx.obstime", fromlist=["x"]).stamp(-1, persist=False)
        self.assertEqual(self.login("mperez", KEY), "mperez")
        self.assertEqual(accounts.load()["accounts"]["mperez"]["pw"]["n"], accounts.SCRYPT_N)

    def test_when_the_permit_ends_the_guardian_takes_them_out_again(self):
        self.held_and_scrubbed()
        self.assertTrue(self.downgrade_to("0.1.1")[0])
        self.k.permits["downgrade"]["until"] = time.time() - 1
        self.k.permits["downgrade"]["plazo"] = __import__("arx.obstime", fromlist=["x"]).stamp(-1, persist=False)
        with self.as_guardian():
            selfprotect.gate_restart_findings(self.ask({"op": "status"}))
        self.assertEqual(disk_secrets(), {})

    def test_a_version_that_keeps_them_in_the_gate_gets_nothing(self):
        with mock.patch("arx.__version__", "0.1.2"):
            self.assertFalse(selfprotect.totp_back_for("0.1.2"))
            self.assertFalse(selfprotect.totp_back_for("0.1.3"))
            for rc in ("0.1.2rc1", "0.1.2rc4", "0.1.2~rc4", "0.1.2-0.rc4.fc42", "0.1.3rc1"):   # sus candidatas también
                self.assertFalse(selfprotect.totp_back_for(rc), rc)
            self.assertTrue(selfprotect.totp_back_for("0.1.1.1"))
            self.assertFalse(selfprotect.totp_back_for("nope"))
        for running in ("0.1.1.1", "0.1.2rc4", "0.1.2", "0.1.3"):   # solo cuenta la de destino, se llame como se llame
            with mock.patch("arx.__version__", running):
                self.assertTrue(selfprotect.totp_back_for("0.1.1.1"), running)
                self.assertFalse(selfprotect.totp_back_for("0.1.2"), running)

    def test_without_the_permit_nobody_gets_them(self):
        self.held_and_scrubbed()
        r = self.ask({"op": "permit", "grant": "no-such-grant", "what": "downgrade", "to": "0.1.1"})
        self.assertFalse(r.get("ok"))
        self.assertNotIn("totp", r)

    def test_the_gate_leaving_for_that_version_takes_its_guard_and_only_what_went_back(self):
        """Lo devuelto (el de quien firmó, ya en secrets.json) sale del fichero; el de las demás cuentas se queda."""
        self.held_and_scrubbed()
        self.assertTrue(self.downgrade_to("0.1.1")[0])
        g = FakeSet()
        self.k.sec = g
        self.k.leave_secrets()
        self.assertTrue(g.unpinned)
        self.assertEqual(selfprotect.load_totp(), {n: self.secrets[n] for n in ("ana", "luis")})

    def test_only_well_formed_secrets_are_written(self):
        self.held_and_scrubbed()
        self.assertEqual(self.up.restore_totp({"mperez": "not base32!", "x": 5, "ana": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"}),
                         1)
        self.assertEqual(disk_secrets().get("ana"), "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")


class L3_TheSuperblockDeviceNotStatsOne(unittest.TestCase):
    """Hallazgo de L3: el programa compara con sb->s_dev y se le daba el st_dev de stat. En btrfs (cada subvolumen
    tiene el suyo) y en overlayfs sin xino no coinciden, y el fichero de secretos quedaba sin guarda."""

    def setUp(self):
        import tempfile
        self.proc = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, self.proc, True)
        os.makedirs(os.path.join(self.proc, "self", "fdinfo"))

    def fake(self, fd, mnt, line):
        with open(os.path.join(self.proc, "self", "fdinfo", str(fd)), "w") as f:
            f.write(f"pos:\t0\nflags:\t0100000\nmnt_id:\t{mnt}\nino:\t257\n")
        with open(os.path.join(self.proc, "self", "mountinfo"), "w") as f:
            f.write("22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n" + line)

    def test_btrfs_subvolume(self):
        # stat da 0:63 (el del subvolumen); el superbloque es 0:55
        self.fake(7, 98, "98 22 0:55 /@arx /var/lib/arx rw,relatime shared:40 - btrfs /dev/loop0 rw,subvol=/@arx\n")
        self.assertEqual(bpflsm.kernel_dev_of(7, st_dev=os.makedev(0, 63), proc=self.proc), (0 << 20) | 55)

    def test_without_mountinfo_it_is_stats_one(self):
        self.assertEqual(bpflsm.kernel_dev_of(7, st_dev=os.makedev(8, 1), proc=self.proc + "/nope"), (8 << 20) | 1)

    def test_the_gate_registers_the_superblocks_device(self):
        """El inodo que entra en el mapa del núcleo lleva el dispositivo del superbloque, no el de stat."""
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": d, "ARX_CONFIG_DIR": d}), \
                mock.patch.object(bpflsm, "kernel_dev_of", lambda fd, st_dev=None, proc="/proc": 4242):
            k = selfprotect.Keeper({})
            k.totp_wait = False
            g = FakeSet()
            k.sec = g
            self.assertTrue(k._write_totp({"mperez": "JBSWY3DPEHPK3PXP"}))
            ino = os.stat(os.path.join(d, selfprotect.TOTP_FILE)).st_ino
            self.assertEqual(g.files, {(4242, ino)})
            self.assertEqual(selfprotect._totp_ident(), (4242, ino))


class C0d_MapsNoProgramWrites(unittest.TestCase):
    """Verificación de c0dbcc0 (alta, medido en 6.12): un programa BPF escribía en un mapa por un descriptor de solo
    lectura. who, files, pins, ids y occupied se crean con BPF_F_RDONLY_PROG; un conjunto vacante solo se descarta."""

    def test_the_guard_maps_are_read_only_for_programs(self):
        made = []

        def fake_create(ks, vs, n, name, kind=bpflsm.BPF_MAP_TYPE_HASH, flags=0):
            made.append((name, flags))
            raise bpflsm.BpfError(1, "stop")             # basta con ver cómo se piden
        with mock.patch.object(bpflsm, "map_create", fake_create), \
                mock.patch.object(bpflsm, "sec_offsets", lambda btf: {"x": 1}), \
                mock.patch.object(bpflsm, "BTF", lambda data: None), \
                mock.patch("builtins.open", mock.mock_open(read_data=b"")):
            with self.assertRaises(bpflsm.BpfError):
                bpflsm.SecretGuard.create((1, 2))
        self.assertEqual(made[0], (b"arx_sec_who", bpflsm.BPF_F_RDONLY_PROG))
        self.assertEqual(set(bpflsm.SEC_RDONLY_PROG), {"who", "files", "pins", "ids", "occupied", "episode", "anchors",
                                                       "knobs", "lead", "progs",                          # pinroot
                                                       "roots", "store", "tx", "code",                    # los árboles de Arx
                                                       "core", "coreok", "swaps", "corepid", "keep", "half"})
        self.assertEqual(set(bpflsm.SEC_MAP_SPECS) - set(bpflsm.SEC_RDONLY_PROG),
                         {"tries", "judged", "gone", "left", "allow", "killed", "exit"},
                         "los que escriben sus programas")
        self.assertEqual(bpflsm.SEC_ANY_FD, ("gone", "left", "half", "exit"),
                         "los que deciden, el valor de las dos mitades y el de salida: ni para leer sin estar registrado")

    def test_a_vacant_set_gives_no_write_descriptor(self):
        """Ejecutado (0.1.2 · gatepin: un descriptor para escribir, vacante, nunca; lo negado del gate, ni para
        leer)."""
        sys.path.insert(0, os.path.dirname(__file__))
        from test_0112_gatepin import SetMapGuard
        g = SetMapGuard()
        for value in (1, bpflsm.IDS_ANY_FD):
            self.assertEqual(g.decide(value, write=True, vacant=True, registered=False), "deny", value)

    def test_a_set_whose_maps_programs_can_write_is_not_adopted(self):
        infos = {n: {"id": i, "key": ks, "value": vs, "flags": 0}
                 for i, (n, (ks, vs, _m, _k)) in enumerate(bpflsm.SEC_MAP_SPECS.items(), 1)}
        with mock.patch.object(bpflsm, "obj_get", lambda p, f=0: 9), \
                mock.patch.object(bpflsm, "map_info", lambda fd, _it=iter(infos.values()): next(_it)), \
                mock.patch.object(bpflsm.os, "close", closes_all_but(9)):
            with self.assertRaises(bpflsm.BpfError):
                bpflsm.SecretGuard.adopt("/sys/fs/bpf/arx-sec-1", {n: v["id"] for n, v in infos.items()})


class C0d_ASealedFileThatDoesNotOpenIsNeverOverwritten(_Held):
    """Verificación de c0dbcc0 (media, sonda test_probe_tpm_loss.py): un fichero v2 cuyo TPM no abre la llave daba
    «vacío» y el gate lo reescribía sin nada."""

    def test_the_gate_waits_and_keeps_the_file(self):
        from arx import tpmseal

        def seal(name, data):
            return tpmseal.HEADER + b" tpm2\n" + bytes(reversed(data))

        def unseal(name, blob):
            return bytes(reversed(blob.partition(b"\n")[2]))
        with mock.patch.object(tpmseal, "available", lambda: True), mock.patch.object(tpmseal, "seal", seal), \
                mock.patch.object(tpmseal, "unseal", unseal):
            self.held_and_scrubbed()
        path = config.state_dir() / selfprotect.TOTP_FILE
        before = path.read_bytes()
        self.assertEqual(json.loads(before)["v"], 2)
        with mock.patch.object(selfprotect, "_tpm", lambda: None):    # el TPM no está (o no abre)
            with self.assertRaises(selfprotect.TotpSealed):
                selfprotect.load_totp(strict=True)
            self.start()
            self.assertTrue(self.k.totp_wait)
            self.assertEqual(self.k.totp_wait_why, "sealed")
            self.k._sync_totp()
            self.assertEqual(path.read_bytes(), before)             # nada se sobrescribe
            st = self.ask({"op": "status"})
            self.assertEqual(st["totp_wait_why"], "sealed")
        f = selfprotect.secrets_handover({"started": 3.0, "totp_wait": True, "totp_wait_why": "sealed"})
        self.assertEqual(f, [])                                      # al minuto, no antes
        with mock.patch.object(selfprotect.time, "monotonic", lambda: 1e12):
            f = selfprotect.secrets_handover({"started": 3.0, "totp_wait": True, "totp_wait_why": "sealed"})
        self.assertEqual(f[0]["sev"], "crit")
        self.assertIn("TPM", f[0]["detail"])

    def test_what_the_gate_refused_is_told_once_by_the_gate(self):
        """Lo que no tomó del disco lo dice el gate con su motivo: del conjunto no se dice nada, que no es la causa."""
        for n, why in enumerate((None, "kernel", "replaced", "unverified")):
            st = {"started": 40.0 + n, "totp_wait": True, "totp_wait_why": why}
            with self.subTest(why=why), mock.patch.object(selfprotect, "_try_handover", lambda st: "no-set"):
                self.assertEqual(selfprotect.secrets_handover(st), [])
                with mock.patch.object(selfprotect.time, "monotonic", lambda: 1e12):
                    self.assertEqual(len(selfprotect.secrets_handover(st)), 0 if why in ("replaced", "unverified") else 1)

    def test_the_status_says_which_wait_it_is(self):
        import contextlib
        import io
        import types
        for why, said in (("replaced", True), ("unverified", True), ("kernel", False)):
            st, buf = {"ok": True, "totp_held": True, "totp_wait": True, "totp_wait_why": why}, io.StringIO()
            with self.subTest(why=why), contextlib.redirect_stdout(buf), \
                    mock.patch.object(selfprotect, "orphaned_seen", lambda st: False), \
                    mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: st):
                selfprotect.run(types.SimpleNamespace(protect_cmd="status"))
            self.assertEqual("el gate no toma los de este disco" in buf.getvalue(), said)
            self.assertEqual("sudo arx account recover <nombre>" in buf.getvalue(), said)


@_fakeproc.isolated
class C0d_ASeedRecoveryIsTheWayOutWithoutARestart(_Held):
    """Verificación de c0dbcc0 (media): un admin legítimo (ventana, parar el guardián, reiniciar el gate) dejaba los
    códigos inservibles hasta reiniciar. Rehacer el código con las 12 palabras y la clave (comprobadas en el gate) es
    la salida: conjunto y fichero nuevos, y lo de las demás cuentas se queda atrás (lo dice)."""

    def test_the_waiting_gate_starts_over_with_the_recovered_account(self):
        self.held_and_scrubbed()
        self.k.totp_wait, self.k.totp_wait_why = True, "kernel"     # el gate espera un relevo que nadie da
        self.k.accts["secrets"] = {}
        ok, why, secret, _seed = accounts.recover("mperez", " ".join(self.seed), "otra clave bien larga")
        self.assertTrue(ok, why)
        self.assertFalse(self.k.totp_wait)
        ev = [e for e in self.k.events if e["action"] == "self_totp_abandoned"]
        self.assertEqual(ev[0]["account"], "mperez")
        self.assertEqual(ev[0]["lost"], ["ana", "luis"])
        self.k._sync_totp()
        self.assertEqual(selfprotect.load_totp(), {"mperez": secret})
        f = [x for x in selfprotect.findings(self.k.events) if x["fp_key"].startswith("self_accounts|totp_abandoned")]
        self.assertIn("ana, luis", f[0]["detail"])

    def test_without_the_words_nothing_changes(self):
        self.held_and_scrubbed()
        self.k.totp_wait = True
        ok, _why, _s, _seed = accounts.recover("mperez", "estas no son las palabras " * 2, "otra clave bien larga")
        self.assertFalse(ok)
        self.assertTrue(self.k.totp_wait)


@_fakeproc.isolated
class ANewCodeThatCannotBeKeptSealedIsNotDone(_Held):
    """Con TPM en la máquina y la llave de los secretos sin poder sellarse ahora, un cambio de código (aquí, con las 12
    palabras) se perdería si el gate se reiniciara antes de guardarlo: no se da por hecho. Ni se gasta nada ni se da un
    secreto nuevo, y lo de antes sigue valiendo: al repetirlo con el TPM de vuelta, las mismas 12 palabras valen."""

    def no_key(self):
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(selfprotect, "_tpm_present", lambda: True))
        stack.enter_context(mock.patch.object(selfprotect, "totp_data_key", lambda create=False: None))
        stack.enter_context(mock.patch.dict(selfprotect._totp_key_unanswered, {"why": "busy"}))
        self.k._totp_key = None
        return stack

    def unchanged_since(self, before, secret_before):
        self.assertEqual(accounts.load()["accounts"]["mperez"], before)
        self.assertEqual(accounts._secret_of("mperez"), secret_before)

    def test_asked_while_the_tpm_does_not_answer_nothing_is_done(self):
        self.held_and_scrubbed()
        before, secret_before = accounts.load()["accounts"]["mperez"], accounts._secret_of("mperez")
        with self.no_key():
            ok, why, secret, seed = accounts.recover("mperez", " ".join(self.seed), "otra clave bien larga")
        self.assertFalse(ok)
        self.assertIn("TPM", why)
        self.assertIsNone(secret)
        self.unchanged_since(before, secret_before)
        ok, why, secret, _seed = accounts.recover("mperez", " ".join(self.seed), "otra clave bien larga")
        self.assertTrue(ok, why)

    def test_if_it_stops_answering_in_the_middle_the_gate_does_not_take_it_and_all_is_put_back(self):
        """El corte en ese hueco: pasó la comprobación de antes y el TPM deja de contestar justo al tomarlo."""
        self.held_and_scrubbed()
        before, secret_before = accounts.load()["accounts"]["mperez"], accounts._secret_of("mperez")
        held_before = dict(self.k.accts.get("secrets") or {})
        with self.no_key(), mock.patch.object(accounts, "tpm_not_ready", lambda: None):
            ok, why, secret, _seed = accounts.recover("mperez", " ".join(self.seed), "otra clave bien larga")
        self.assertFalse(ok)
        self.assertIn("TPM", why)
        self.assertIsNone(secret)
        self.assertEqual(self.k.accts.get("secrets") or {}, held_before, "el gate sigue con lo de antes")
        self.unchanged_since(before, secret_before)
        self.assertTrue([e for e in self.k.events if e["action"] == "self_totp_key_pending"])

    def test_the_way_out_with_the_12_words_is_not_done_either_without_the_key(self):
        self.held_and_scrubbed()
        self.k.totp_wait, self.k.totp_wait_why = True, "kernel"
        self.k.accts["secrets"] = {}
        before, secret_before = accounts.load()["accounts"]["mperez"], accounts._secret_of("mperez")
        with self.no_key(), mock.patch.object(accounts, "tpm_not_ready", lambda: None):
            ok, why, _secret, _seed = accounts.recover("mperez", " ".join(self.seed), "otra clave bien larga")
        self.assertFalse(ok)
        self.assertIn("TPM", why)
        self.unchanged_since(before, secret_before)
        self.assertEqual(self.k.accts.get("secrets") or {}, {})
        ok, why, secret, _seed = accounts.recover("mperez", " ".join(self.seed), "otra clave bien larga")
        self.assertTrue(ok, why)

    def test_the_check_before_asks_the_gate(self):
        for st, want in (({"totp_tpm": True, "totp_sealed": False, "totp_key_why": "busy"}, True),
                         ({"totp_tpm": True, "totp_sealed": True}, False),
                         ({"totp_tpm": False, "totp_sealed": False}, False),
                         ({"totp_tpm": True, "totp_sealed": False, "totp_key_why": "denied"}, False),
                         ({"totp_tpm": True, "totp_sealed": False, "totp_key_why": "gone"}, False)):
            with mock.patch.object(selfprotect, "ask_gate", lambda req, timeout=None, st=st: st):
                self.assertEqual(bool(accounts.tpm_not_ready()), want, st)


class C0d_TheGateMustNotCarryForeignCode(unittest.TestCase):
    """Verificación de c0dbcc0 (media): antes del relevo, el entorno del gate, lo que tiene cargado y ld.so.preload."""

    def setUp(self):
        import tempfile
        self.d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, self.d, True)
        os.makedirs(os.path.join(self.d, "600"))
        self.preload = os.path.join(self.d, "ld.so.preload")
        self.write(env=b"NOTIFY_SOCKET=/run/x\0INVOCATION_ID=1\0",
                   maps="5555-6666 r-xp 0 08:01 12 /usr/bin/python3.13\n7777-8888 r--p 0 08:01 13 /tmp/data\n")

    def write(self, env=None, maps=None):
        if env is not None:
            with open(os.path.join(self.d, "600", "environ"), "wb") as f:
                f.write(env)
        if maps is not None:
            with open(os.path.join(self.d, "600", "maps"), "w") as f:
                f.write(maps)

    def check(self):
        return selfprotect._gate_tampered(600, proc=self.d, preload=self.preload)

    def test_clean(self):
        self.assertIsNone(self.check())

    def test_ld_preload_or_pythonpath_in_its_environment(self):
        self.write(env=b"LD_PRELOAD=/tmp/x.so\0PATH=/usr/bin\0")
        self.assertIn("LD_PRELOAD", self.check())
        self.write(env=b"PYTHONPATH=/tmp\0")
        self.assertIn("PYTHONPATH", self.check())

    def test_code_loaded_from_elsewhere(self):
        self.write(maps="5555-6666 r-xp 0 08:01 12 /usr/bin/python3.13\n9999-aaaa r-xp 0 08:01 14 /dev/shm/x.so\n")
        self.assertIn("/dev/shm/x.so", self.check())

    def test_ld_so_preload(self):
        with open(self.preload, "w") as f:
            f.write("/lib/x.so\n")
        self.assertEqual(self.check(), "ld.so.preload")

    def test_the_gate_unit_keeps_its_socket_dir_writable(self):
        """Fusión con L1 (sin ProtectKernelTunables): ProtectSystem=strict deja /run de solo lectura y el gate se quedaba
        sin socket (medido en cobr-d13 con la unidad real). /run/arx es su RuntimeDirectory, y bpffs de escritura."""
        from arx.modules import gate
        text = gate.unit_text("/usr/bin/python3 -I -S /usr/lib/arx/arx.pyz")
        for line in ("RuntimeDirectory=arx", "RuntimeDirectoryPreserve=yes", "ReadWritePaths=/var/lib/arx -/sys/fs/bpf",
                     "TimeoutStopSec=15s", "WatchdogSignal=SIGKILL", "LimitMEMLOCK=infinity"):
            self.assertIn(line, text)
        self.assertNotIn("\nBindPaths=", text)
        self.assertNotIn("\nProtectKernelTunables=", text)
        self.assertNotIn("\nProtectControlGroups=", text)

    def test_the_units_take_it_out(self):
        from arx.modules import gate, service
        for text in (gate.unit_text("/usr/bin/python3 -I /usr/lib/arx/arx.pyz"),
                     service.unit_text("/usr/bin/python3 -I /usr/lib/arx/arx.pyz")):
            self.assertIn("UnsetEnvironment=LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT GLIBC_TUNABLES PYTHONPATH", text)
        self.assertEqual(service.isolated("/usr/bin/env python3 /usr/lib/arx/arx.pyz"),
                         "/usr/bin/env python3 -I -S /usr/lib/arx/arx.pyz")
        self.assertEqual(service.isolated("/usr/bin/python3 -I /usr/lib/arx/arx.pyz"),
                         "/usr/bin/python3 -I -S /usr/lib/arx/arx.pyz")
        # y la orden de la unidad se sigue reconociendo como de Arx (el programa va el quinto)
        forms = selfprotect.own_exec_forms("arx.service", {"ExecStart": "{ path=/usr/bin/env ; argv[]=/usr/bin/env "
                                                                     "python3 -I -S /usr/lib/arx/arx.pyz guard ; "
                                                                     "ignore_errors=no ; }"})
        self.assertIn("/usr/bin/env python3 -I -S /usr/lib/arx/arx.pyz guard", forms.get("ExecStart", ()))


class C0d_Small(_Held):
    def test_the_relay_takes_the_new_print_of_the_same_gate(self):
        """Una cuenta pasa de pendiente a activa (misma huella de arranque): el relevo lo apunta ya."""
        selfprotect._gate_seen.update(started=5.0, accounts="vieja", tainted=False)
        gate = {"started": 5.0, "accounts": "nueva", "totp_wait": False}
        with mock.patch.object(selfprotect, "_save_seen", lambda: None), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **k: dict(gate)):
            selfprotect._refresh_seen(dict(gate))
            self.assertEqual(selfprotect._gate_seen["accounts"], "nueva")
            selfprotect._refresh_seen({"started": 6.0, "accounts": "otra", "totp_wait": False})
            self.assertEqual(selfprotect._gate_seen["accounts"], "nueva")   # otro arranque: lo decide el barrido
            # lo que contestó el gate antes de un cambio que otro hilo ya apuntó no lo deshace
            selfprotect._refresh_seen({"started": 5.0, "accounts": "vieja", "totp_wait": False})
        self.assertEqual(selfprotect._gate_seen["accounts"], "nueva")

    def test_no_sweep_without_news_from_systemd(self):
        k = selfprotect.Keeper({"protect": {"enabled": True}})
        with mock.patch.object(selfprotect, "unit_cache_stale", lambda: ["arx.service"]), \
                mock.patch.object(selfprotect, "_main_pid", side_effect=AssertionError("no debía mirar")):
            k._sweep_foreign({})


class E8_AGuardedInodeIsNeverFreedWhileListed(_Held):
    """Verificación de e8f946b (media, sonda vm/inoreuse.py): un conjunto que ya no se puede actualizar lista el inodo
    hasta reiniciar; si el fichero se sustituye, ext4 da ese número a otro fichero cualquiera y nadie puede abrirlo."""

    def setUp(self):
        super().setUp()
        p = mock.patch.object(treeops, "_direct", lambda: True)     # aquí es el gate; el de un Arx instalado no se pregunta
        p.start()
        self.addCleanup(p.stop)

    def test_a_rewrite_keeps_the_old_inode_until_the_kernel_drops_it(self):
        self.held_and_scrubbed()
        path = config.state_dir() / selfprotect.TOTP_FILE
        before = os.stat(path).st_ino
        seen = []
        g = FakeSet()

        def set_files(files, gen=None):
            olds = [n for n in os.listdir(path.parent) if n.endswith(".old")]
            seen.append((set(files), olds, [os.stat(path.parent / n).st_ino for n in olds]))
            g.files = set(files)
            return True
        g.set_files = set_files
        self.k.sec = g
        self.k.accts["secrets"]["mperez"] = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
        self.k._sync_totp()
        # cuando el núcleo cambia al nuevo, el de antes sigue enlazado aparte (su número no está libre)
        self.assertTrue(any(before in inos for _f, _n, inos in seen))
        self.assertEqual([n for n in os.listdir(path.parent) if n.endswith(".old")], [])   # y después se borra

    def test_leaving_behind_keeps_the_old_file_aside_until_its_set_is_gone(self):
        self.held_and_scrubbed()
        path = config.state_dir() / selfprotect.TOTP_FILE
        before = os.stat(path).st_ino
        sets = ["/sys/fs/bpf/arx-sec-77"]
        with mock.patch.object(bpflsm, "secret_sets", lambda root=None: list(sets)), \
                mock.patch.object(selfprotect.Keeper, "_secrets_expected", lambda k: False):
            self.k.totp_wait, self.k.totp_wait_why = True, "kernel"
            self.k._abandon_locked("mperez")
            aside = path.with_name(f"{selfprotect.TOTP_FILE}.locked-arx-sec-77")
            self.assertEqual(os.stat(aside).st_ino, before)
            selfprotect._drop_unlocked()
            self.assertTrue(aside.exists())                  # su conjunto sigue ahí: no se libera
            sets.clear()                                     # tras reiniciar
            selfprotect._drop_unlocked()
            self.assertFalse(aside.exists())


class Merge466_TheGateNeverStartsTheFileWorker(unittest.TestCase):
    """Fusión con release 466460d (gate-restart-lab en cobr-d13, con containerd): al arrancar con un contenedor vivo, el
    gate intentaba lanzar el trabajador de ficheros de L4. Con gatefix5, en el gate es un hilo: la ruta real llega igual
    y ningún proceso se intenta."""

    def test_the_container_path_is_resolved_by_a_thread(self):
        from arx.modules import fsworker, fusefence, gate
        with mock.patch.object(fsworker, "NO_PROCESSES", True), mock.patch.object(fsworker, "INPROC", False), \
                mock.patch.object(fsworker, "_stuck", []), mock.patch.object(sys, "platform", "linux"), \
                mock.patch.object(fusefence, "risky", return_value=None), \
                mock.patch.object(fusefence, "worker_thread", lambda on_step=None: None), \
                mock.patch.object(fsworker, "_spawn", side_effect=AssertionError("lanzaría un proceso")), \
                mock.patch.object(fsworker, "_do", return_value=({"path": "/var/lib/containerd/x/rootfs"}, b"")):
            self.assertEqual(gate._real_safe("/proc/4242/root"), "/var/lib/containerd/x/rootfs")
