"""0.1.2 · gatepin (rev-gatepin9 y lo que sigue): el estado del conjunto a la vista y el gate que no lanza apt-cache.

  · `arx doctor` y `arx protect status` dicen cuándo el conjunto que guarda los secretos sigue con programas de un gate
    anterior (status.secrets: «kernel (old programs: …)» o «kernel (not mended: …)»), cuándo espera o falla;
  · en el gate (pkgdb.NO_PROCESSES) provenance.signed_origin no lanza `apt-cache policy`: lo que diría lo pregunta el
    guardián de los dueños de los ejecutables que pasan por el TPM (tpmusers.origins) y se lo manda en kcover_state.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import io  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config  # noqa: E402
from arx.modules import bpflsm, doctor, kcover, pkgdb, pkgseal, provenance, selfprotect, tpmusers  # noqa: E402
from _cuentas_fake import _Gate  # noqa: E402


class TheDoctorSaysHowTheSetIs(unittest.TestCase):
    def setUp(self):
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        p = mock.patch.dict(os.environ, {"ARX_CONFIG_DIR": d, "ARX_STATE_DIR": d})
        p.start()
        self.addCleanup(p.stop)

    def check(self, st):
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: st), \
                mock.patch.object(selfprotect, "guard_running", lambda: True), \
                mock.patch.object(selfprotect, "secrets_orphaned", lambda: []):
            return doctor.check_gate_secrets({})

    def test_the_states(self):
        self.assertEqual(self.check(None)["status"], doctor.OK)
        self.assertEqual(self.check({"secrets": "off"})["status"], doctor.OK)
        self.assertEqual(self.check({"secrets": "kernel", "secrets_pinned": True})["status"], doctor.OK)
        old = self.check({"secrets": "kernel (old programs: BpfError: [Errno 1] Operation not permitted)"})
        self.assertEqual(old["status"], doctor.WARN)
        self.assertIn("Operation not permitted", old["detail"])
        self.assertIn("gate anterior", old["detail"])
        self.assertEqual(self.check({"secrets": "kernel (not mended: OSError: x)"})["status"], doctor.WARN)
        self.assertEqual(self.check({"secrets": "waiting"})["status"], doctor.WARN)
        self.assertEqual(self.check({"secrets": "unpinned (FileNotFoundError: x)"})["status"], doctor.WARN)
        self.assertEqual(self.check({"secrets": "error: OSError: y"})["status"], doctor.WARN)

    def test_it_is_in_the_list(self):
        self.assertIn("gate_secrets", [i for i, _f in doctor.CHECKS])


class ProtectStatusSaysIt(unittest.TestCase):
    def out(self, secrets):
        gst = {"secrets": secrets}
        st = {"enabled": True, "dropin": True, "kernel": True, "kernel_why": None, "unlocked_until": 0}

        def ask(req, **kw):
            return {"names": []} if req.get("op") == "names" else gst
        from arx import accounts
        with mock.patch.object(selfprotect, "status", lambda cfg: st), \
                mock.patch.object(selfprotect, "ask_gate", ask), \
                mock.patch.object(accounts, "exist", lambda: False), \
                mock.patch.object(accounts, "key_warning", lambda: None), \
                mock.patch.object(selfprotect.config, "load_config", lambda: {}), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            selfprotect.run(types.SimpleNamespace(protect_cmd="status"))
        return out.getvalue()

    def test_old_programs_show(self):
        text = self.out("kernel (old programs: BpfError: [Errno 1] Operation not permitted)")
        self.assertIn("guarda núcleo", text)
        self.assertIn("Operation not permitted", text)

    def test_a_good_set_says_nothing_more(self):
        self.assertNotIn("guarda núcleo", self.out("kernel"))


class TheGateNeverRunsAptCache(unittest.TestCase):
    def setUp(self):
        for p in (mock.patch.object(pkgdb, "NO_PROCESSES", True), mock.patch.object(pkgdb, "backend", lambda: "dpkg"),
                  mock.patch.object(provenance.runcmd, "run",
                                    lambda *a, **k: self.fail("the gate never runs processes")),
                  mock.patch.dict(provenance._told, {"at": None, "pkgs": {}, "marks": {}})):
            p.start()
            self.addCleanup(p.stop)
        from arx.modules import pkgseal
        p = mock.patch.object(pkgseal, "origin", lambda pkg: None)
        p.start()
        self.addCleanup(p.stop)
        provenance._cache.clear()
        self.addCleanup(provenance._cache.clear)

    def test_without_word_from_the_guardian_it_is_not_known(self):
        ok, why = provenance.signed_origin("systemd", installed_only=True)
        self.assertFalse(ok)
        self.assertIn("guard", why)

    def test_what_the_guardian_said_counts_while_that_package_is_the_same(self):
        marks = {"systemd": ["systemd", 1, 2, 3], "tpm2-abrmd": ["tpm2-abrmd", 4, 5, 6]}
        with mock.patch.object(provenance, "_pkg_mark", lambda pkg: marks.get(pkg)):
            provenance.tell_origins({"systemd": True, "tpm2-abrmd": False})
            self.assertTrue(provenance.signed_origin("systemd", installed_only=True)[0])
            self.assertTrue(provenance.signed_origin("systemd:arm64", installed_only=True)[0])
            self.assertFalse(provenance.signed_origin("tpm2-abrmd", installed_only=True)[0])
            provenance._told["at"] -= provenance.TOLD_TTL_S + 1
            self.assertTrue(provenance.signed_origin("systemd", installed_only=True)[0],
                            "entre dos barridos del guardián, de cualquier duración, vale")
            marks["tpm2-abrmd"] = ["tpm2-abrmd", 4, 9, 6]
            self.assertTrue(provenance.signed_origin("systemd", installed_only=True)[0], "otro paquete: no cambia")
            marks["systemd"] = ["systemd", 1, 7, 3]
            self.assertFalse(provenance.signed_origin("systemd", installed_only=True)[0], "otra versión: no se sabe")

    def test_without_a_mark_it_expires(self):
        with mock.patch.object(provenance, "_pkg_mark", lambda pkg: None):
            provenance.tell_origins({"systemd": True})
            self.assertTrue(provenance.signed_origin("systemd", installed_only=True)[0])
            provenance._told["at"] -= provenance.TOLD_TTL_S + 1
            self.assertFalse(provenance.signed_origin("systemd", installed_only=True)[0])

    def test_the_mark_is_the_dpkg_list_of_the_package(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d, mock.patch.object(pkgdb, "INFO_DIR", d):
            self.assertIsNone(provenance._pkg_mark("systemd"))
            open(os.path.join(d, "libc6:arm64.list"), "w").write("/x\n")
            self.assertEqual(provenance._pkg_mark("libc6")[0], "libc6:arm64")
            open(os.path.join(d, "systemd.list"), "w").write("/usr/lib/systemd/systemd\n")
            m = provenance._pkg_mark("systemd")
            self.assertEqual(m[0], "systemd")
            with open(os.path.join(d, "systemd.list"), "a") as f:
                f.write("/usr/lib/systemd/systemd-executor\n")
            self.assertNotEqual(provenance._pkg_mark("systemd"), m, "dpkg la reescribe con otra versión")

    def test_not_known_is_not_cached(self):
        self.assertFalse(provenance.signed_origin("systemd", installed_only=True)[0])
        provenance.tell_origins({"systemd": True})
        self.assertTrue(provenance.signed_origin("systemd", installed_only=True)[0])

    def test_the_tpm_list_gets_systemd_without_a_process(self):
        provenance.tell_origins({"systemd": True})
        with mock.patch.object(provenance, "available", lambda: True), \
                mock.patch.object(provenance, "package_of", lambda p: "systemd"), \
                mock.patch.object(provenance, "intact", lambda real, pkg: True):
            self.assertTrue(tpmusers.signed_intact("/usr/lib/systemd/systemd"))


class TheGuardianTellsTheGate(unittest.TestCase):
    def test_origins_from_the_guardian(self):
        with mock.patch.object(provenance, "available", lambda: True), \
                mock.patch.object(tpmusers.os.path, "exists", lambda p: p == "/usr/lib/systemd/systemd"), \
                mock.patch.object(provenance, "package_of", lambda p: "systemd"), \
                mock.patch.object(provenance, "signed_origin", lambda pkg, installed_only=False: (True, "x")):
            self.assertEqual(tpmusers.origins(), {"systemd": True})

    def test_it_goes_in_kcover_state(self):
        sent = []
        from arx.modules import privwatch
        with mock.patch.object(privwatch, "kernel_state", lambda: {"sessions": [], "marked": []}), \
                mock.patch.object(tpmusers, "origins", lambda: {"systemd": True}), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: sent.append(req) or {"ok": True}), \
                mock.patch.dict(kcover._state, {"sent": None, "sent_at": None}, clear=False):
            kcover._send_state(1000.0)
        self.assertEqual(sent[0]["tpm_origins"], {"systemd": True})

    def test_the_gate_takes_it_and_looks_again(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k._tpm_exes_at = 12345.0
        k._session_maps = lambda: None
        with mock.patch.dict(provenance._told, {"at": None, "pkgs": {}, "marks": {}}):
            k.set_kernel_state([], [], tpm_origins={"systemd": True, 7: "no"})
            self.assertEqual(provenance._told["pkgs"], {"systemd": True})
            self.assertEqual(k._tpm_exes_at, 0.0, "la lista del TPM, otra vez en la vuelta siguiente")
            k._tpm_exes_at = 5.0
            k.set_kernel_state([], [], tpm_origins={"systemd": True})
            self.assertEqual(k._tpm_exes_at, 5.0, "lo mismo: no hace falta")

    def test_the_next_gate_starts_with_what_was_said_while_the_package_is_the_same(self):
        marks = {"systemd": ["systemd", 1, 2, 3]}
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k._session_maps = lambda: None
        k.auth, persisted = {}, []
        k._persist_auth = lambda now=False: persisted.append(1) or True
        with mock.patch.dict(provenance._told, {"at": None, "pkgs": {}, "marks": {}}), \
                mock.patch.object(provenance, "_pkg_mark", lambda pkg: marks.get(pkg)):
            k.set_kernel_state([], [], tpm_origins={"systemd": True})
            self.assertEqual(k.auth["tpm_origins"], {"pkgs": {"systemd": True}, "marks": {"systemd": ["systemd", 1, 2, 3]}})
            self.assertEqual(persisted, [1])
            k.set_kernel_state([], [], tpm_origins={"systemd": True})
            self.assertEqual(persisted, [1], "lo mismo no se vuelve a escribir")
        k2 = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k2.auth, k2.auth_seal = dict(k.auth), "ok"
        for mark, want in ((["systemd", 1, 2, 3], {"systemd": True}), (["systemd", 1, 9, 3], {})):
            with mock.patch.dict(provenance._told, {"at": None, "pkgs": {}, "marks": {}}), \
                    mock.patch.object(provenance, "_pkg_mark", lambda pkg, mark=mark: mark):
                k2._restore_origins()
                self.assertEqual(provenance._told["pkgs"], want, mark)
                if want:
                    self.assertTrue(provenance.signed_origin("systemd", installed_only=True)[0] if pkgdb.NO_PROCESSES
                                    else True)
        k2.auth_seal = "forged"
        with mock.patch.dict(provenance._told, {"at": None, "pkgs": {}, "marks": {}}), \
                mock.patch.object(provenance, "_pkg_mark", lambda pkg: ["systemd", 1, 2, 3]):
            k2._restore_origins()
            self.assertEqual(provenance._told["pkgs"], {}, "un estado que no se pudo comprobar no vale")

    def test_the_dispatch_passes_it(self):
        import inspect
        self.assertIn('tpm_origins=req.get("tpm_origins")', inspect.getsource(selfprotect.Keeper._dispatch))


class _OldSet:
    """Un conjunto heredado de esquema `schema`: lo que escribe en «files» según su esquema, y el orden de todo."""

    def __init__(self, schema, files, order, fail=0):
        self.schema, self.files, self.order, self.fail = schema, set(files), order, fail
        self.path, self.unheld = "/sys/fs/bpf/arx-sec-77", {}

    def set_who(self, want):
        pass

    def upgrade_programs(self):
        if self.fail:
            self.fail -= 1
            raise bpflsm.BpfError(1, "Operation not permitted")
        self.order.append("upgrade")
        self.schema = bpflsm.SET_SCHEMA

    def generation(self):
        return 0

    def set_files(self, want, gen=None):
        with_gen = self.schema >= bpflsm.GEN_SCHEMA
        self.files = {(d, i, g if with_gen else 0) for d, i, g in want}
        self.order.append(("files", frozenset(self.files)))
        return True


class Rev9TheGenerationAfterTheSchema(unittest.TestCase):
    """n7 y n16 de rev-gatepin9: en un conjunto heredado, el esquema sube y DESPUÉS la clave del fichero de los
    secretos lleva su generación; también si la subida llega en otra vuelta, después de haberla leído con el esquema
    viejo (antes quedaba con 0 para siempre)."""

    def keeper(self, fail=0):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.order = []
        k.sec = _OldSet(1, {(8, 77, 0)}, k.order, fail)
        k.totp_inode, k.totp_gen, k.totp_wait, k.sec_state = (8, 77), None, False, "kernel"
        k.lock, k.events = __import__("threading").Lock(), []
        k._me = lambda: (1, 2)
        k._registered = lambda: True
        k._extra_guard = lambda: set()          # sin tpm-auth.key en este disco de mentira

        def guard_key():
            k.totp_gen = ((8, 77), 5)
            return (8, 77, 5)
        k._totp_guard_key = guard_key
        return k

    def sync(self, k):
        with mock.patch.object(selfprotect, "_main_pid", lambda unit, now=None: None), \
                contextlib.redirect_stdout(io.StringIO()):
            k._sync_secrets()

    def test_in_the_same_pass(self):
        k = self.keeper()
        self.sync(k)
        self.assertEqual(k.order, ["upgrade", ("files", frozenset({(8, 77, 5)}))])

    def test_when_the_upgrade_comes_later(self):
        k = self.keeper(fail=1)
        self.sync(k)
        self.assertEqual(k.sec.files, {(8, 77, 0)}, "con el esquema viejo, lo que busca su programa")
        k._mend_next = 0.0
        self.sync(k)
        self.assertEqual(k.sec.schema, bpflsm.SET_SCHEMA)
        self.assertEqual(k.sec.files, {(8, 77, 5)}, "n16: tras subir, con la generación")
        i_up = k.order.index("upgrade")
        self.assertTrue(all(o[1] == frozenset({(8, 77, 0)}) for o in k.order[:i_up] if o != "upgrade"))
        self.sync(k)
        self.assertEqual(k.order.count(("files", frozenset({(8, 77, 5)}))), 1, "y no se reescribe en cada vuelta")

    def test_the_state_comes_back_after_a_late_upgrade(self):
        k = self.keeper(fail=1)
        self.sync(k)
        self.assertIn("old programs", k.sec_state)
        k._mend_next = 0.0
        self.sync(k)
        self.assertEqual(k.sec_state, "kernel")


class MendSkipsWhatThisKernelLacks(unittest.TestCase):
    def test_optional_hooks_missing_here_leave_the_list(self):
        g = bpflsm.SecretGuard("/sys/fs/bpf/arx-sec-77", {"who": 3, "files": 4, "pins": 5, "ids": 6, "occupied": 7,
                                                          "tries": 8}, {}, False)
        g.unheld = {"l_kill": "missing", "l_ioctl": "missing"}
        off = {h: 1 for h in bpflsm.SEC_HOOKS if h != "ioctl"}
        off.update({"group_leader": 1, "start": 2, "f_inode": 3, "i_ino": 4, "i_sb": 5, "s_dev": 6, "d_inode": 7,
                    "mnt_sb": 8, "map_id": 9, "i_generation": 10, "tgid": 11})
        pinned = []
        with mock.patch("builtins.open", mock.mock_open(read_data=b"")), \
                mock.patch.object(bpflsm, "BTF", lambda data: None), \
                mock.patch.object(bpflsm, "sec_offsets", lambda btf: off), \
                mock.patch.object(bpflsm, "prog_load", lambda insns, btf_id, name: (300, "")), \
                mock.patch.object(bpflsm, "attach", lambda pfd: 301), \
                mock.patch.object(bpflsm, "obj_pin", lambda fd, path: pinned.append(os.path.basename(path))), \
                mock.patch.object(bpflsm.os, "unlink", lambda p: None), \
                mock.patch.object(bpflsm.os, "replace", lambda a, b: None), \
                mock.patch.object(bpflsm.os, "close", lambda fd: None):
            g.mend(list(g.unheld))
        self.assertEqual(pinned, ["l_kill-new"])
        self.assertEqual(g.unheld, {}, "sin el gancho en este núcleo, no se vuelve a intentar")


HOOK_IDS_ = {h: 100 + i for i, h in enumerate(bpflsm.SEC_HOOKS)}


class TheMergedSetKnowsItsSchema(unittest.TestCase):
    """pinguard sobre gatepin: en un conjunto de esquema anterior los programas son los de la versión que lo creó (un tag
    que no es de esta versión no es ajeno si es un enlace de LSM en su gancho); los opcionales que el núcleo no admite
    no cuentan; el relevo también sujeta el directorio y los enlaces."""

    def hold(self, schema, pins, tags_missing=(), maps=None, older=None):
        sys.path.insert(0, os.path.dirname(__file__))
        from test_0112_setlinks import CUR, HOOK_IDS, SET_MAPS, _linfo, _pinfo
        g = bpflsm.SecretGuard("/sys/fs/bpf/arx-sec-77", {"who": 3, "files": 4},
                               {"who": 11, "files": 12, "occupied": 13, "tries": 14, "pins": 15, "ids": 16}, False)
        g.schema = schema
        by_fd = {}

        def obj_get(path, flags=0):
            n = os.path.basename(path)
            if pins.get(n) == "missing":
                raise bpflsm.BpfError(2, "ENOENT")
            fd = 100 + len(by_fd)
            by_fd[fd] = n
            return fd

        def link_program(lfd):
            n = by_fd[lfd]
            hook = [p[0] for p in bpflsm.SEC_PROGRAMS if p[1] == n][0]
            got = pins.get(n, (CUR, HOOK_IDS[hook]))
            if got is None:
                raise bpflsm.BpfError(0, "not a link")
            return 500 + lfd, _linfo(got[1]), _pinfo(got[0], got[1])
        tags = {p[1]: {CUR: ("ok", SET_MAPS, HOOK_IDS[p[0]]),
                       **({(older or {})[p[1]]: ("old", SET_MAPS, HOOK_IDS[p[0]])} if p[1] in (older or {}) else {})}
                for p in bpflsm.SEC_PROGRAMS if p[1] not in tags_missing}
        with mock.patch.object(bpflsm, "obj_get", obj_get), mock.patch.object(bpflsm, "link_program", link_program), \
                mock.patch.object(bpflsm.SecretGuard, "expected_tags", lambda self, off: tags), \
                mock.patch.object(bpflsm, "prog_map_ids",
                                  lambda pfd: list((maps or {}).get(by_fd[pfd - 500], SET_MAPS))), \
                mock.patch.object(bpflsm.os, "close", lambda fd: None):
            return g.hold_links(HOOK_IDS), HOOK_IDS

    def test_an_earlier_schema_with_an_earlier_program_is_old(self):
        unheld, _h = self.hold(1, {"l_open": (b"EARLIER1", HOOK_IDS_["open"]), "l_kill": "missing"},
                               older={"l_open": b"EARLIER1"})
        self.assertEqual(unheld, {"l_open": "old", "l_kill": "old"})

    def test_an_earlier_schema_with_a_program_of_nobody_is_foreign(self):
        """Un programa propio en su gancho que usa solo los mapas del conjunto, en un conjunto de esquema anterior."""
        unheld, _h = self.hold(1, {"l_open": (b"NOBODYS1", HOOK_IDS_["open"])})
        self.assertEqual(unheld, {"l_open": "foreign"})

    def test_an_earlier_schema_with_maps_of_another_set_is_foreign(self):
        unheld, _h = self.hold(1, {"l_open": (b"EARLIER1", HOOK_IDS_["open"])}, maps={"l_open": (11, 12, 99)},
                               older={"l_open": b"EARLIER1"})
        self.assertEqual(unheld, {"l_open": "foreign"})
        unheld, _h = self.hold(1, {}, maps={"l_unlink": (11, 99)})
        self.assertEqual(unheld, {"l_unlink": "foreign"}, "con el tag de esta versión, los mapas también cuentan")

    def test_this_schema_with_an_unknown_tag_is_foreign(self):
        unheld, _h = self.hold(bpflsm.SET_SCHEMA, {"l_open": (b"EARLIER1", HOOK_IDS_["open"])})
        self.assertEqual(unheld, {"l_open": "foreign"})

    def test_wrong_hook_or_not_a_link_is_foreign_in_any_schema(self):
        from test_0112_setlinks import HOOK_IDS
        unheld, _h = self.hold(1, {"l_open": (b"EARLIER1", HOOK_IDS["unlink"]), "l_unlink": None})
        self.assertEqual(unheld, {"l_open": "foreign", "l_unlink": "foreign"})

    def test_an_optional_hook_this_kernel_refuses_does_not_count(self):
        unheld, _h = self.hold(bpflsm.SET_SCHEMA, {"l_ioctl": "missing", "l_lock": "missing"},
                               tags_missing=("l_ioctl", "l_lock"))
        self.assertEqual(unheld, {})
        unheld, _h = self.hold(bpflsm.SET_SCHEMA, {"l_ioctl": "missing"})
        self.assertEqual(unheld, {"l_ioctl": "missing"}, "este núcleo lo admite y no está")

    def test_the_relay_holds_the_directory_and_the_links(self):
        from arx.modules import gaterelay, kept
        h = gaterelay.Hold("/sys/fs/bpf/arx-sec-77")
        got, closed = [], []
        with mock.patch.object(bpflsm, "obj_get", lambda path, flags=0: got.append(os.path.basename(path)) or 700 + len(got)), \
                mock.patch.object(bpflsm, "set_dir_fd", lambda path: 900), \
                mock.patch.object(bpflsm, "timens_monotonic_offset_ns", lambda: 0), \
                mock.patch.object(kept, "map_sets", lambda path: [kept.MAPS]), \
                mock.patch.object(kept, "beat_of", lambda fd: (1, 0)), mock.patch.object(kept, "in_force", bool), \
                mock.patch.object(gaterelay.os.path, "exists", lambda p: False):
            h.open()
        self.assertEqual(h.dir_fd, 900)
        self.assertEqual(sorted(got[3:]), sorted((*bpflsm.SEC_LINKS, "k_m_hb")))    # y el latido de lo que sigue sin el gate
        with mock.patch.object(gaterelay.os, "close", closed.append):
            h.close()
        self.assertIn(900, closed)
        self.assertEqual(len(closed), 3 + 1 + len(bpflsm.SEC_LINKS) + 1)


class EarlierProgramsAreKnown(unittest.TestCase):
    def test_each_one_is_byte_for_byte_its_version(self):
        import hashlib
        from arx.modules import bpflsm_hist as h
        for name, digest in h.DIGESTS.items():
            code = getattr(h, name)(h.DIGEST_OFF, h.DIGEST_MAPS)
            self.assertEqual(hashlib.sha1(code).hexdigest()[:8], digest, name)

    def test_the_one_that_looks_at_sysctl_programs_with_its_maps(self):
        """Con DIGEST_MAPS daría el vacío: el suyo, con todos."""
        import hashlib
        from arx.modules import bpflsm_hist as h
        code = h._v_prog_d3b0add4(h.WHOLE_OFF, h.WHOLE_MAPS)
        self.assertEqual(hashlib.sha1(code).hexdigest()[:8], "d3b0add4")
        self.assertIn(h._v_prog_d3b0add4, bpflsm.old_builds("l_prog"))

    def test_schema_11_noted_one_entry_per_process_and_class(self):
        """Los de ahora que apuntan lo que niegan, construidos como en el esquema 11: byte a byte los de entonces."""
        import hashlib
        from arx.modules import bpflsm_hist as h
        noting = {link for hook, link, build, _n in bpflsm.SEC_PROGRAMS
                  if hook not in (*bpflsm.KEEP_HOOKS, "claim")       # los de keepguard son del esquema 13; claim, del 18
                  and build(h.WHOLE_OFF, h.WHOLE_MAPS) != bpflsm.one_target()(build)(h.WHOLE_OFF, h.WHOLE_MAPS)}
        self.assertEqual(noting, set(h.SCHEMA_11))
        for link, digest in h.SCHEMA_11.items():
            [build] = h.schema_11(link)
            self.assertIn(build, bpflsm.old_builds(link), link)
            self.assertEqual(hashlib.sha1(build(h.WHOLE_OFF, h.WHOLE_MAPS)).hexdigest()[:8], digest, link)

    # 0.1.3rc1 tal como salió: sus mapas, un núcleo 6.8, y el resumen de cada programa sacado de su propio código. No se
    # recalculan con el de ahora: cada versión que salga deja aquí los suyos
    RC1_MAPS = {n: 3 + i for i, n in enumerate(("who", "files", "pins", "ids", "occupied", "tries", "episode", "anchors",
                                                "knobs", "judged", "lead", "gone", "progs"))}
    RC1_OFF = {"a_dst": 128, "a_id": 32, "d_inode": 48, "d_name": 32, "d_parent": 24, "f_inode": 168, "group_leader": 1656,
               "i_generation": 592, "i_ino": 80, "i_sb": 56, "m_group": 312, "m_id": 300, "m_mnt": 32, "m_parent": 16,
               "map_id": 52, "mnt_sb": 8, "p_aux": 56, "p_dentry": 8, "p_insns": 72, "p_len": 12, "p_type": 4, "pid": 1592,
               "qstr_name": 8, "s_dev": 16, "s_magic": 96, "start": 1944, "tgid": 1596}
    RC1 = {"l_open": "2eaac7e8", "l_unlink": "aef86b92", "l_rename": "8ea2bad6", "l_umount": "6b8f9dd4",
           "l_map": "0ea03fa7", "l_kill": "1e6af2bc", "l_ptrace": "c04a31a6", "l_ioctl": "2eaac7e8", "l_lock": "2eaac7e8",
           "l_ioctl32": "2eaac7e8", "l_bpf": "ed8ef969", "l_prog": "67960eff", "l_rmdir": "aef86b92",
           "l_mkdir": "6319ba9b", "l_symlink": "6319ba9b", "l_create": "6319ba9b", "l_link": "a55d3655",
           "l_renin": "37d75208", "l_mount": "b04f0272", "l_mvmount": "b04f0272", "l_free": "29e05ae8"}

    def test_every_program_of_013rc1_is_known(self):
        import hashlib
        builds = {link: build for _hook, link, build, _n in bpflsm.SEC_PROGRAMS}
        for link, digest in self.RC1.items():
            known = {hashlib.sha1(b(self.RC1_OFF, self.RC1_MAPS)).hexdigest()[:8]
                     for b in (builds[link], *bpflsm.old_builds(link))}
            self.assertIn(digest, known, link)

    def test_with_every_map_none_is_the_empty_program(self):
        """Con lo que miran al completo, ninguno de los que se comparan aquí es el que solo deja pasar."""
        from arx.modules import bpflsm_hist as h
        empty = bpflsm.assemble([bpflsm.mov_imm(0, 0), bpflsm.exit_()])
        for link in h.SCHEMA_11:
            self.assertNotEqual(h.schema_11(link)[0](h.WHOLE_OFF, h.WHOLE_MAPS), empty, link)

    def test_the_links_know_them(self):
        from arx.modules import coreguard
        from arx.modules import bpflsm_hist as h
        for link in ("l_open", "l_ioctl", "l_lock", "l_rename", "l_unlink", "l_umount", "l_map"):
            self.assertTrue(bpflsm.old_builds(link), link)
        self.assertIn(h._v_open_ce9c4381, bpflsm.old_builds("l_open"), "el open del esquema 1, con relevo")
        self.assertIn(h._v_open_c5c46f5e, bpflsm.old_builds("l_open"), "y el de release")
        for link in ("l_open", "l_ioctl", "l_ioctl32", "l_lock"):
            self.assertIn(h._v_open_4ff3c0ec, bpflsm.old_builds(link), "el de 0.1.3rc1")
        off = {**h.WHOLE_OFF, "s_magic": 20, "d_name": 21, "qstr_name": 22, "p_dentry": 23, "d_parent": 24, "pid": 25,
               "real_parent": 26, "f_path": 27, "f_mode": 28, "ia_valid": 29, "setattr_dentry": 1,
               "m_mnt": 30, "m_id": 31, "m_group": 32, "m_parent": 33,
               "d_sb": 34, "s_root": 35, **{k: 40 + i for i, k in enumerate(coreguard.WHERE_UNIT)}, "i_mode": 36, "i_rdev": 37, "btrfs": {"btrfs_root": 1, "btrfs_vfs_inode": 2, "btrfs_anon_dev": 3}}
        m = {**h.WHOLE_MAPS, "keep": 20, "lead": 10, "gone": 11, "left": 12, "roots": 13, "store": 14, "tx": 15, "allow": 16,
             "code": 17, "ids": 18, "exit": 19}
        for _hook, link, build, _n in bpflsm.SEC_PROGRAMS:
            self.assertNotIn(build(off, m), [b(off, m) for b in bpflsm.old_builds(link)], "el de ahora no es anterior")


class TheUpgradeSaysWhatWasForeign(unittest.TestCase):
    def test_an_earlier_schema_with_something_foreign_is_said_and_upgraded(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock, k.events, k.totp_wait, k.sec_state, k.totp_inode = __import__("threading").Lock(), [], False, "kernel", None
        k._me = lambda: (1, 2)
        k._registered = lambda: True
        k.sec = mock.Mock(path="/sys/fs/bpf/arx-sec-77", unheld={"l_open": "foreign", "l_kill": "old"}, schema=1)
        with mock.patch.object(selfprotect, "_main_pid", lambda unit, now=None: None):
            k._sync_secrets()
        k.sec.upgrade_programs.assert_called_once()
        ev = [e for e in k.events if e["action"] == "self_set_pin_replaced"]
        self.assertEqual([e["pins"] for e in ev], [["l_open"]])
        self.assertEqual(selfprotect.findings(ev)[0]["sev"], "crit")


class TheGateStateKeepsTheOrigins(unittest.TestCase):
    def test_written_and_read(self):
        import inspect
        self.assertIn('"tpm_origins"', inspect.getsource(selfprotect.Keeper._auth_body))
        self.assertIn('d.get("tpm_origins")', inspect.getsource(selfprotect.Keeper._load_auth))
        self.assertIn('d.get("tpm_origins")', inspect.getsource(selfprotect.Keeper._recheck_auth))


class _SyncThread:
    """threading.Thread de mentira: el hilo del sello corre en el sitio (la prueba no depende de cuándo lo planifica)."""
    def __init__(self, target=None, name=None, daemon=None, args=(), kwargs=None):
        self.target, self.args, self.kwargs, self.done = target, args, kwargs or {}, False

    def start(self):
        self.target(*self.args, **self.kwargs)
        self.done = True

    def is_alive(self):
        return False


class TheTpmListFollowsAnUpdate(unittest.TestCase):
    """Una actualización de systemd cambia el inodo de sus ejecutables: el gate lo ve en su vuelta, el guardián le dice
    los orígenes en cuanto cambia la lista de dpkg (tpm_refresh) y pkgseal sella después, y `arx protect tpm-sync`, al
    terminar dpkg, no deja seguir hasta que la lista del gate tiene los de ahora, juzgados ahora (tpm_check)."""
    EXE = "/usr/lib/systemd/systemd-executor"

    def world(self):
        """Un sistema de mentira: el inodo del ejecutable, el veredicto de cada inodo y lo que hace pkgseal."""
        w = types.SimpleNamespace(ino=100, verdicts={100: True}, mark=["systemd", 1, 1, 1], refreshed=0, present=True)
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(mock.patch.object(tpmusers, "exe_stats",
                                              lambda: {self.EXE: (w.ino, 7)} if w.present else {}))
        stack.enter_context(mock.patch.object(tpmusers, "exe_inodes",
                                              lambda mounts=None: {self.EXE: [w.ino, 7]} if w.present else {}))
        stack.enter_context(mock.patch.object(tpmusers, "_mounts", lambda path=None: []))
        stack.enter_context(mock.patch.dict(tpmusers._owner_mem, {}, clear=True))
        stack.enter_context(mock.patch.object(tpmusers, "verdict", lambda path: w.verdicts.get(w.ino)))
        stack.enter_context(mock.patch.object(provenance, "_pkg_mark", lambda pkg: list(w.mark)))
        # el contenido de cada inodo (su sha256), leído por su ruta o por PID 1
        w.content = {100: "a", 200: "b", 300: "c"}
        w.held = {}                              # {(inodo, dispositivo): por dónde lo lee PID 1}
        stack.enter_context(mock.patch.object(tpmusers, "content_sha", lambda path: w.content.get(
            w.ino if path == self.EXE else w.held_ino.get(path))))
        w.held_ino = {}                          # {ruta de /proc/1: inodo}
        stack.enter_context(mock.patch.object(tpmusers, "pid1_held", lambda: dict(w.held)))
        from arx.modules import pkgseal
        stack.enter_context(mock.patch.object(pkgseal, "dpkg_busy", lambda *a, **k: None))
        return w

    def hold(self, w, ino):
        """PID 1 sigue usando ese inodo (el ejecutor de antes, por su descriptor)."""
        w.held[(ino, 7)] = f"/proc/1/fd/{ino}"
        w.held_ino[f"/proc/1/fd/{ino}"] = ino

    def tpm_events(self, k):
        return [(e["why"], e["name"]) for e in k.events if e["action"] == "self_tpm_exe"]

    def keeper(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock, k.events, k.auth, k.auth_seal = __import__("threading").Lock(), [], {}, "ok"
        k.state_lock, k.accts = __import__("threading").RLock(), {"accounts": {}}
        k.sg = types.SimpleNamespace(tpm_guarded=True, tpm_strict=False, tpm_exes={})
        k.sg.protect_devices = lambda strict=False: []
        k.sg.allow_tpm_exes = lambda exes: k.sg.tpm_exes.clear() or k.sg.tpm_exes.update(exes)
        k._tpm_strict = lambda: False
        k._tpm_held_told = True
        k._persist_auth = lambda: None           # el estado del gate, en ningún disco (ni en el de otra prueba)
        return k

    def gate_of(self, k, service=True):
        def gate(req, **kw):
            with mock.patch.object(selfprotect, "is_service", lambda pid: service):
                return k._dispatch(req["op"], req, 9)
        return gate

    def test_the_gate_looks_again_as_soon_as_the_inode_changes(self):
        w, k = self.world(), self.keeper()
        k._sync_tpm({})
        self.assertIn((100, 7), k.sg.tpm_exes)
        w.ino = 200                              # dpkg puso la versión nueva: sin veredicto todavía
        k._sync_tpm({})
        self.assertEqual(k._tpm_checked["inodes"], {self.EXE: [200, 7]}, "en la vuelta siguiente, no a los 60 s")
        self.assertEqual(k._tpm_checked["waiting"], [self.EXE], "sin veredicto: espera")
        w.verdicts[200] = True
        k._tpm_recompute()
        self.assertEqual((k._tpm_checked["waiting"], dict(k.sg.tpm_exes)), ([], {(200, 7): "systemd-executor"}))

    def test_every_path_without_a_verdict_waits_and_what_does_not_pass_does_not(self):
        w, k = self.world(), self.keeper()
        w.verdicts = {}
        k._tpm_recompute()
        self.assertEqual(k._tpm_checked["waiting"], [self.EXE], "nunca pasó, y sin veredicto: espera igual")
        w.verdicts = {100: False}
        k._tpm_recompute()
        self.assertEqual((k._tpm_checked["waiting"], dict(k.sg.tpm_exes)), ([], {}))

    def test_what_pid1_still_runs_keeps_passing_until_it_reexecutes(self):
        """Tras una actualización, systemd lanza cada servicio con el systemd-executor de antes (lo tiene abierto) hasta
        que se re-ejecuta: ese inodo, que pasaba, sigue en la lista mientras PID 1 lo tenga y siga siendo lo que pasó;
        después, fuera."""
        w, k = self.world(), self.keeper()
        k._tpm_recompute()
        w.ino, w.verdicts[200] = 200, True
        self.hold(w, 100)
        k._tpm_recompute()
        self.assertEqual(set(k.sg.tpm_exes), {(100, 7), (200, 7)}, "el de antes, mientras PID 1 lo use")
        w.held.clear()                           # systemctl daemon-reexec
        k._tpm_recompute()
        self.assertEqual(set(k.sg.tpm_exes), {(200, 7)})
        self.assertEqual(self.tpm_events(k), [])
        self.hold(w, 999)
        k._tpm_recompute()
        self.assertEqual(set(k.sg.tpm_exes), {(200, 7)}, "lo que PID 1 tenga y nunca pasó, nunca")

    def test_the_same_inode_that_stops_passing_is_never_kept(self):
        """rev-gatepin12 (G1a): el mismo inodo, en su ruta, cuyo veredicto pasa a False (su contenido cambió en el sitio)
        no se conserva aunque PID 1 lo tenga: fuera de la lista y aviso."""
        w, k = self.world(), self.keeper()
        k._tpm_recompute()
        self.hold(w, 100)
        w.verdicts[100], w.content[100] = False, "a-cambiado"
        k._tpm_recompute()
        self.assertEqual(dict(k.sg.tpm_exes), {})
        self.assertEqual(self.tpm_events(k), [("changed", "systemd-executor")])

    def test_a_change_in_place_is_said_also_without_a_verdict(self):
        """rev-gatepin13 (N1): el contenido cambiado en el sitio mientras dpkg no contesta (veredicto None): fuera y aviso
        igual (el sha de cuando pasó contra el de ahora no depende de dpkg)."""
        w, k = self.world(), self.keeper()
        k._tpm_recompute()
        w.verdicts.pop(100)
        w.content[100] = "a-cambiado"
        k._tpm_recompute()
        self.assertEqual(dict(k.sg.tpm_exes), {})
        self.assertEqual(self.tpm_events(k), [("changed", "systemd-executor")])
        w.verdicts[100] = False
        k._tpm_recompute()
        self.assertEqual(self.tpm_events(k), [("changed", "systemd-executor")], "una vez")

    def test_what_stops_passing_without_changing_goes_without_an_alarm(self):
        w, k = self.world(), self.keeper()
        k._tpm_recompute()
        self.hold(w, 100)
        w.verdicts[100] = False                  # lo que se sabe de su origen, no su contenido
        k._tpm_recompute()
        self.assertEqual((dict(k.sg.tpm_exes), self.tpm_events(k)), ({}, []))

    def test_what_pid1_keeps_is_read_again_and_must_be_what_passed(self):
        """rev-gatepin12 (G1b): el inodo de antes, borrado y retenido, reescrito por el descriptor de PID 1: fuera y
        aviso."""
        w, k = self.world(), self.keeper()
        k._tpm_recompute()
        w.ino, w.verdicts[200] = 200, True
        self.hold(w, 100)
        k._tpm_recompute()
        self.assertIn((100, 7), k.sg.tpm_exes)
        w.content[100] = "a-reescrito"
        k._tpm_recompute()
        self.assertEqual(set(k.sg.tpm_exes), {(200, 7)})
        self.assertEqual(self.tpm_events(k), [("kept_changed", "systemd-executor")])
        w.content[100] = "a"
        k._tpm_recompute()
        self.assertEqual(set(k.sg.tpm_exes), {(200, 7)}, "lo que dejó de valer no vuelve")

    def test_what_pid1_keeps_lasts_at_most_tpm_keep_max_s(self):
        w, k = self.world(), self.keeper()
        k._tpm_recompute()
        w.ino, w.verdicts[200] = 200, True
        self.hold(w, 100)
        clock = [1000.0]
        with mock.patch.object(selfprotect.time, "monotonic", lambda: clock[0]):
            k._tpm_recompute()
            self.assertIn((100, 7), k.sg.tpm_exes)
            clock[0] += selfprotect.TPM_KEEP_MAX_S - 1
            k._tpm_recompute()
            self.assertIn((100, 7), k.sg.tpm_exes)
            clock[0] += 2
            k._tpm_recompute()
        self.assertEqual(set(k.sg.tpm_exes), {(200, 7)})
        self.assertEqual(self.tpm_events(k), [("kept_long", "systemd-executor")])

    def test_the_alarms_are_findings(self):
        got = selfprotect.findings([{"action": "self_tpm_exe", "why": w, "name": "systemd-executor",
                                     "path": "/usr/lib/systemd/systemd-executor"}
                                    for w in ("changed", "kept_changed", "kept_long", "otro")])
        self.assertEqual([f["sev"] for f in got], ["high"] * 3)
        self.assertEqual(len({f["fp_key"] for f in got}), 3)

    def test_what_is_not_known_yet_is_looked_at_again_soon(self):
        w, k = self.world(), self.keeper()
        w.verdicts = {}
        with mock.patch.object(selfprotect.time, "time", lambda: 1000.0):
            k._sync_tpm({})
        calls = []
        real = k._tpm_recompute
        k._tpm_recompute = lambda now=None: calls.append(now) or real(now)
        with mock.patch.object(selfprotect.time, "time", lambda: 1000.0 + selfprotect.TPM_RETRY_S + 0.1):
            k._sync_tpm({})
        self.assertEqual(len(calls), 1, "a los TPM_RETRY_S, no a los TPM_EXES_EVERY_S")
        w.verdicts = {100: True}
        with mock.patch.object(selfprotect.time, "time", lambda: 1000.0 + 2 * selfprotect.TPM_RETRY_S + 0.3):
            k._sync_tpm({})
        self.assertEqual(len(calls), 2)
        with mock.patch.object(selfprotect.time, "time", lambda: 1000.0 + 4 * selfprotect.TPM_RETRY_S):
            k._sync_tpm({})
        self.assertEqual(len(calls), 2, "con todo juzgado, a su ritmo")

    def test_a_new_tpm_user_holds_tpm_sync_until_the_guardian_tells(self):
        """Un paquete recién instalado que usa el TPM (tpm2-abrmd, keylime): su ejecutable aparece sin veredicto;
        tpm-sync no dice «ok» hasta que el guardián dice su origen y el gate lo juzga."""
        w, k = self.world(), self.keeper()
        w.present = False
        k._tpm_recompute()
        w.present, w.verdicts = True, {}
        polls = []

        def sleep(_s):
            polls.append(1)
            if len(polls) == 3:
                w.verdicts[100] = True           # lo dijo el guardián (tpm_refresh)
        with mock.patch.object(selfprotect.os.path, "exists", lambda p: p in tpmusers.DEVICES), \
                mock.patch.object(selfprotect, "TPM_CHECK_EVERY_S", 0.0), \
                mock.patch.object(selfprotect, "ask_gate", self.gate_of(k, service=False)):
            self.assertEqual(selfprotect.tpm_sync(30, sleep=sleep), "ok")
        self.assertEqual(len(polls), 3, "esperó al veredicto")
        self.assertIn((100, 7), k.sg.tpm_exes)

    def test_tpm_check_judges_now_for_anyone_and_at_most_each_second(self):
        w, k = self.world(), self.keeper()
        k._tpm_recompute()
        w.ino, w.verdicts[200] = 200, True
        gate = self.gate_of(k, service=False)
        got = gate({"op": "tpm_check"})
        self.assertEqual(got["tpm"]["checked"]["inodes"], {self.EXE: [200, 7]}, "juzgado ahora, no en la vuelta")
        w.ino, w.verdicts[300] = 300, True
        self.assertEqual(gate({"op": "tpm_check"})["tpm"]["checked"]["inodes"], {self.EXE: [200, 7]},
                         "dos seguidas: la segunda no rehace la lista")
        k.sg.tpm_guarded = False
        self.assertEqual(gate({"op": "tpm_check"})["tpm"], {"guarded": False, "checked": None})

    def test_tpm_sync_with_a_gate_from_before_tpm_check(self):
        w = self.world()
        asked = []

        def gate(req, **kw):
            asked.append(req["op"])
            if req["op"] == "tpm_check":
                return {"ok": False, "why": "op"}
            return {"tpm": {"guarded": True, "checked": {"inodes": {self.EXE: [w.ino, 7]}, "waiting": []}}}
        with mock.patch.object(selfprotect.os.path, "exists", lambda p: p in tpmusers.DEVICES), \
                mock.patch.object(selfprotect, "ask_gate", gate):
            self.assertEqual(selfprotect.tpm_sync(30, sleep=lambda s: None), "ok")
        self.assertEqual(asked, ["tpm_check", "status"])

    def test_the_guardian_refresh_reaches_the_gate(self):
        w, k = self.world(), self.keeper()
        k._sync_tpm({})
        w.ino = 200
        w.verdicts[200] = True
        with mock.patch.object(selfprotect, "is_service", lambda pid: True), \
                mock.patch.dict(provenance._told, {"at": None, "pkgs": {}, "marks": {}}):
            got = k._dispatch("tpm_refresh", {"tpm_origins": {"systemd": True}}, 9)
            self.assertEqual(provenance._told["pkgs"], {"systemd": True})
        self.assertEqual(got["checked"]["inodes"], {self.EXE: [200, 7]})
        self.assertIn((200, 7), k.sg.tpm_exes)

    def test_tpm_refresh_only_from_the_guardian(self):
        """Quien no es el proceso principal de arx.service no dice orígenes ni rehace la lista."""
        w, k = self.world(), self.keeper()
        k._tpm_recompute()
        w.ino, w.verdicts[200] = 200, True
        with mock.patch.dict(provenance._told, {"at": None, "pkgs": {}, "marks": {}}), \
                mock.patch.object(k, "_tpm_recompute", side_effect=AssertionError("rehízo la lista")):
            try:
                self.gate_of(k, service=False)({"op": "tpm_refresh", "tpm_origins": {"systemd": True}})
            except AssertionError:
                raise
            except Exception:  # noqa: BLE001 - cae a otra rama, que este gate a medias no sabe atender
                pass
            self.assertEqual(provenance._told["pkgs"], {}, "nada dicho por quien no es el guardián")
        self.assertNotIn((200, 7), k.sg.tpm_exes)

    def watch(self, w, owners, steps, tell=None, seal=None, stats=None):
        """El vigía, con un tope de vueltas (si lo esperado no llega, para y la prueba falla, no se queda en bucle):
        `steps` = {vuelta: función} lo que pasa en el sistema antes de esa vuelta."""
        import threading
        from arx.modules import pkgdb
        stop, rounds, calls = threading.Event(), [0], []

        def sleep(_s):
            rounds[0] += 1
            if rounds[0] in steps:
                steps[rounds[0]]()
            if rounds[0] >= 12:
                stop.set()
        with mock.patch.object(tpmusers, "owner_pkgs", owners), \
                mock.patch.object(pkgdb, "generation", lambda: "g"), \
                mock.patch.object(selfprotect, "guardian_tpm_tell", tell or (lambda: calls.append("tell") or {"ok": True})), \
                mock.patch.object(selfprotect, "guardian_tpm_seal", seal or (lambda: calls.append("seal"))), \
                mock.patch.object(selfprotect.threading, "Thread", _SyncThread), \
                mock.patch.object(selfprotect, "TPM_SETTLE_S", 0.0):
            selfprotect.guardian_tpm_watch(stop, sleep=sleep)
        return calls, rounds[0]

    def test_the_guardian_watch_tells_when_the_dpkg_list_changes(self):
        w = self.world()

        def dpkg():
            w.mark = ["systemd", 1, 2, 1]        # dpkg reescribió la lista de systemd
        calls, rounds = self.watch(w, lambda: ["systemd"], {2: dpkg})
        self.assertLessEqual(rounds, 12)
        self.assertEqual(calls[:2], ["tell", "seal"], "sin refresco: el vigía no vio la lista nueva")
        self.assertEqual(calls.count("tell"), 2, "y otra vez con la lista quieta (TPM_SETTLE_S)")

    def test_the_guardian_watch_sees_a_new_tpm_package_at_once(self):
        """Un paquete nuevo con un ejecutable del TPM: el vigía recalcula los dueños en cuanto cambia el ejecutable, no a
        los TPM_OWNERS_EVERY_S."""
        w = self.world()
        w.present = False
        owners = lambda: ["systemd", "tpm2-abrmd"] if w.present else ["systemd"]  # noqa: E731

        def install():
            w.present = True
        calls, _ = self.watch(w, owners, {3: install})
        self.assertIn("tell", calls, "el paquete nuevo, sin esperar 300 s")

    def test_the_guardian_watch_tells_a_new_gate_at_once(self):
        """Un gate reiniciado a mitad de una transacción (needrestart, una actualización de Arx): el vigía lo ve por su
        socket y le dice los orígenes enseguida, sin esperar al barrido."""
        w = self.world()
        socks = iter([None, (1, 1), (1, 1), (1, 1), (2, 5)])
        with mock.patch.object(selfprotect, "_sock_print", lambda: next(socks, (2, 5))):
            calls, _ = self.watch(w, lambda: ["systemd"], {}, tell=None)
        self.assertEqual(calls.count("tell"), 2, "al aparecer el gate y al cambiar su socket")

    def test_what_the_guardian_said_survives_a_gate_restart(self):
        """tpm_refresh, como kcover_state: lo dicho va al estado del gate (con las marcas de dpkg) y el gate siguiente
        lo recupera si la lista de dpkg es la misma."""
        w, k = self.world(), self.keeper()
        saved = []
        k._persist_auth = lambda: saved.append(dict(k.auth))
        with mock.patch.dict(provenance._told, {"at": None, "pkgs": {}, "marks": {}}):
            self.gate_of(k)({"op": "tpm_refresh", "tpm_origins": {"systemd": True}})
        self.assertEqual(saved[-1]["tpm_origins"]["pkgs"], {"systemd": True})
        self.assertEqual(saved[-1]["tpm_origins"]["marks"], {"systemd": list(w.mark)})
        k2 = self.keeper()
        k2.auth = {"tpm_origins": saved[-1]["tpm_origins"]}
        with mock.patch.dict(provenance._told, {"at": None, "pkgs": {}, "marks": {}}):
            k2._restore_origins()
            self.assertEqual(provenance._told_origin("systemd")[0], True)

    def test_what_was_not_said_this_time_is_kept(self):
        with mock.patch.dict(provenance._told, {"at": None, "pkgs": {}, "marks": {}}):
            provenance.tell_origins({"systemd": True})
            provenance.tell_origins({})
            self.assertEqual(provenance._told["pkgs"], {"systemd": True}, "nada dicho no es «nada firmado»")
            provenance.tell_origins({"tpm2-abrmd": True})
            self.assertEqual(provenance._told["pkgs"], {"systemd": True, "tpm2-abrmd": True})
            provenance.tell_origins({"systemd": False})
            self.assertEqual(provenance._told["pkgs"]["systemd"], False)
            provenance.tell_origins({f"p{i}": True for i in range(provenance.TOLD_MAX + 10)})
            self.assertLessEqual(len(provenance._told["pkgs"]), provenance.TOLD_MAX)

    def test_origins_skips_what_dpkg_does_not_answer_now(self):
        def owner(p):
            if "executor" in p:
                raise provenance.NoAnswer("dpkg-query: could not run")
            return "systemd"
        with mock.patch.object(provenance, "available", lambda: True), \
                mock.patch.object(tpmusers.os.path, "exists", lambda p: p in (self.EXE, "/usr/lib/systemd/systemd")), \
                mock.patch.object(provenance, "package_of", owner), \
                mock.patch.object(provenance, "signed_origin", lambda pkg, installed_only=False: (True, "x")):
            self.assertEqual(tpmusers.origins(), {"systemd": True})

    def test_the_seal_waits_for_dpkg_and_a_running_pass_then_tells_again(self):
        import threading
        from arx.modules import pkgseal
        order, busy = [], ["lock", "lock"]
        with mock.patch.object(pkgseal, "dpkg_busy", lambda *a, **k: busy.pop() if busy else None), \
                mock.patch.object(pkgseal, "_run_lock", threading.Lock()), \
                mock.patch.object(pkgseal, "update", lambda record=None: order.append("pkgseal") or {}), \
                mock.patch.object(selfprotect, "guardian_tpm_tell", lambda: order.append("tell") or {"ok": True}):
            got = selfprotect.guardian_tpm_refresh(sleep=lambda s: order.append("busy"))
        self.assertEqual(order, ["tell", "busy", "busy", "pkgseal", "tell"],
                         "los orígenes primero; el sello cuando dpkg termina; y otra vez al gate")
        self.assertEqual(got, {"ok": True})

    def test_the_seal_pass_waits_for_the_running_one(self):
        """update_safely(wait=…) espera a la pasada que va y hace la suya (no la da por hecha si otra empieza entre
        medias)."""
        import threading
        from arx.modules import pkgseal
        lock, ran = threading.Lock(), []
        lock.acquire()
        threading.Timer(0.2, lock.release).start()
        with mock.patch.object(pkgseal, "_run_lock", lock), \
                mock.patch.object(pkgseal, "update", lambda record=None: ran.append(1) or {}):
            self.assertFalse(pkgseal.update_safely(), "sin esperar: hay otra")
            self.assertTrue(pkgseal.update_safely(wait=5.0))
        self.assertEqual(ran, [1])

    def test_the_gate_has_it_before_the_pkgseal_pass(self):
        """Una pasada de pkgseal en un primer día puede durar minutos: lo que dice apt llega antes al gate."""
        import threading
        from arx.modules import pkgseal
        w, k = self.world(), self.keeper()
        k._sync_tpm({})
        w.ino = 200
        told = lambda path: True if provenance._told["pkgs"].get("systemd") and w.ino == 200 else None  # noqa: E731
        listed = []
        with mock.patch.object(pkgseal, "_run_lock", threading.Lock()), \
                mock.patch.object(pkgseal, "update_safely", lambda wait=0.0: listed.append((200, 7) in k.sg.tpm_exes)), \
                mock.patch.object(tpmusers, "origins", lambda: {"systemd": True}), \
                mock.patch.object(tpmusers, "verdict", told), \
                mock.patch.object(selfprotect, "ask_gate", self.gate_of(k)), \
                mock.patch.dict(provenance._told, {"at": None, "pkgs": {}, "marks": {}}):
            selfprotect.guardian_tpm_refresh(sleep=lambda s: None)
        self.assertEqual(listed, [True])

    def test_a_path_whose_inode_just_changed_waits_too(self):
        """Lo que no pasaba (una versión que ningún índice firmado sirve) y se actualiza: la versión nueva, sin veredicto
        todavía, también espera (tpm-sync no termina antes de que el gate la juzgue)."""
        w, k = self.world(), self.keeper()
        w.verdicts = {100: False}
        k._tpm_recompute()
        self.assertEqual(k._tpm_checked["waiting"], [])
        w.ino = 200
        k._tpm_recompute()
        self.assertEqual(k._tpm_checked["waiting"], [self.EXE])
        w.verdicts[200] = True
        k._tpm_recompute()
        self.assertEqual((k._tpm_checked["waiting"], dict(k.sg.tpm_exes)), ([], {(200, 7): "systemd-executor"}))

    def test_tpm_sync_waits_for_the_gate(self):
        w = self.world()
        states = [{"tpm": {"guarded": True, "checked": {"inodes": {self.EXE: [100, 7]}, "waiting": []}}},
                  {"tpm": {"guarded": True, "checked": {"inodes": {self.EXE: [200, 7]}, "waiting": [self.EXE]}}},
                  {"tpm": {"guarded": True, "checked": {"inodes": {self.EXE: [200, 7]}, "waiting": []}}}]
        w.ino = 200
        seen = []
        with mock.patch.object(selfprotect.os.path, "exists", lambda p: p in tpmusers.DEVICES), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: seen.append(1) or states[len(seen) - 1]):
            self.assertEqual(selfprotect.tpm_sync(30, sleep=lambda s: None), "ok")
        self.assertEqual(len(seen), 3, "los inodos viejos y luego el que espera veredicto no valen")
        with mock.patch.object(selfprotect.os.path, "exists", lambda p: False):
            self.assertEqual(selfprotect.tpm_sync(30, sleep=lambda s: None), "none")
        calls = []
        with mock.patch.object(selfprotect.os.path, "exists", lambda p: p in tpmusers.DEVICES), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: calls.append(1) or None):
            self.assertEqual(selfprotect.tpm_sync(30, sleep=lambda s: None), "none")
        self.assertEqual(len(calls), 1, "sin gate: una consulta y sin esperar")

    def test_an_update_of_systemd_and_the_tpm_at_once(self):
        """De punta a punta: systemd pasa; dpkg pone la versión nueva; el vigía del guardián ve la lista de dpkg
        cambiada y le dice los orígenes al gate, que rehace su lista; pkgseal sella después; `tpm-sync` (el post-invoke
        de dpkg) termina; el ejecutable nuevo, lanzado enseguida, abre el TPM (está en la lista del núcleo)."""
        import threading
        from arx.modules import pkgdb, pkgseal
        w, k = self.world(), self.keeper()
        k._sync_tpm({})
        stop, rounds, sealed = threading.Event(), [0], []
        told = lambda path: True if provenance._told["pkgs"].get("systemd") and w.ino == 200 else \
            w.verdicts.get(w.ino)  # noqa: E731

        def sleep(_s):
            rounds[0] += 1
            if rounds[0] == 1:
                w.ino, w.mark = 200, ["systemd", 1, 2, 1]   # dpkg: el ejecutable nuevo y la lista reescrita
            if rounds[0] >= 6:
                stop.set()
        with mock.patch.object(pkgseal, "_run_lock", threading.Lock()), \
                mock.patch.object(pkgseal, "update_safely", lambda wait=0.0: sealed.append(1)), \
                mock.patch.object(tpmusers, "origins", lambda: {"systemd": True}), \
                mock.patch.object(tpmusers, "owner_pkgs", lambda: ["systemd"]), \
                mock.patch.object(tpmusers, "verdict", told), \
                mock.patch.object(pkgdb, "generation", lambda: "g"), \
                mock.patch.object(selfprotect, "ask_gate", self.gate_of(k)), \
                mock.patch.object(selfprotect.threading, "Thread", _SyncThread), \
                mock.patch.dict(provenance._told, {"at": None, "pkgs": {}, "marks": {}}):
            selfprotect.guardian_tpm_watch(stop, sleep=sleep)
            with mock.patch.object(selfprotect.os.path, "exists", lambda p: p in tpmusers.DEVICES):
                self.assertEqual(selfprotect.tpm_sync(5, sleep=lambda s: None), "ok")
        self.assertEqual(sealed, [1], "y pkgseal selló después")
        self.assertIn((200, 7), k.sg.tpm_exes, "el ejecutable de la versión nueva abre el TPM nada más terminar dpkg")

    def test_dpkg_runs_it_after_each_operation(self):
        with open(os.path.join(os.path.dirname(__file__), "..", "packaging", "build-deb.sh"), encoding="utf-8") as f:
            text = f.read()
        self.assertIn("post-invoke=", text)
        self.assertIn("arx protect tpm-sync", text)


class TheVerdictSaysWhatIsNotKnownYet(unittest.TestCase):
    """tpmusers.verdict: True (un fichero sin tocar de un paquete firmado), False (no lo es) o None (todavía no se sabe:
    nadie ha dicho el origen de la versión instalada, o las listas de dpkg no contestan ahora)."""
    P = "/usr/lib/systemd/systemd-executor"

    def run_verdict(self, signed, unknown, intact=True, owner=lambda p: "systemd"):
        with mock.patch.dict(tpmusers._owner_mem, {}, clear=True), \
                mock.patch.object(pkgdb, "kept_owner", lambda p: None), \
                mock.patch.dict(provenance._told, {"at": None, "pkgs": {}, "marks": {}}), \
                mock.patch.object(provenance, "available", lambda: True), \
                mock.patch.object(provenance, "package_of", owner), \
                mock.patch.object(provenance, "intact", lambda path, pkg: intact), \
                mock.patch.object(provenance, "signed_origin", lambda pkg, installed_only=False: (signed, "x")), \
                mock.patch.object(provenance, "origin_unknown", lambda pkg: unknown), \
                mock.patch.object(tpmusers.os.path, "realpath", lambda p: p):
            return tpmusers.verdict(self.P)

    def test_the_three_answers(self):
        self.assertIs(self.run_verdict(True, False), True)
        self.assertIsNone(self.run_verdict(False, True), "origen sin decir: todavía no se sabe")
        self.assertIs(self.run_verdict(False, False), False, "dicho y no firmado: no")
        self.assertIsNone(self.run_verdict(True, False, intact=None))
        self.assertIs(self.run_verdict(True, False, intact=False), False)

    def test_dpkg_lists_that_do_not_answer_now_are_not_a_no(self):
        def no_answer(p):
            raise provenance.NoAnswer("dpkg lists: too many scans this minute")
        self.assertIsNone(self.run_verdict(True, False, owner=no_answer))

        def broken(p):
            raise RuntimeError("x")
        self.assertIs(self.run_verdict(True, False, owner=broken), False)


class TheOwnerWithoutScanningEveryList(unittest.TestCase):
    """tpmusers.owner_of: el dueño de un ejecutable del TPM, primero en la lista de dpkg de sus candidatos (el de la
    última vez, los paquetes cuyo origen dijo el guardián). En el gate, recorrer todas las listas tiene un tope por
    minuto (pkgdb.LIST_SCANS_PER_MIN) que una transacción agota: una actualización no lo necesita."""
    P = "/usr/lib/systemd/systemd-executor"

    def setUp(self):
        import shutil
        import tempfile
        from arx.modules import pkgdb
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        with open(os.path.join(self.d, "systemd.list"), "w", encoding="utf-8") as f:
            f.write("/.\n/usr\n/usr/lib/systemd/systemd\n/usr/lib/systemd/systemd-executor\n")
        with open(os.path.join(self.d, "tpm2-abrmd.list"), "w", encoding="utf-8") as f:
            f.write("/usr/sbin/tpm2-abrmd\n")
        for p in (mock.patch.object(pkgdb, "INFO_DIR", self.d), mock.patch.dict(tpmusers._owner_mem, {}, clear=True),
                  mock.patch.object(pkgdb, "kept_owner", lambda p: None),   # lo que este equipo ya sepa de sus paquetes
                  mock.patch.dict(provenance._told, {"at": None, "pkgs": {}, "marks": {}})):
            p.start()
            self.addCleanup(p.stop)
        self.scans = []

        def scan(path):
            self.scans.append(path)
            raise provenance.NoAnswer("dpkg lists: too many scans this minute")
        p = mock.patch.object(provenance, "package_of", scan)
        p.start()
        self.addCleanup(p.stop)

    def test_it_remembers_the_owner_and_scans_once(self):
        """rev-gatepin12 (h16): el dueño que dio pkgdb la primera vez es el candidato de la siguiente."""
        calls = []
        with mock.patch.object(provenance, "package_of", lambda p: calls.append(p) or "systemd"):
            self.assertEqual(tpmusers.owner_of(self.P), "systemd")
        self.assertEqual(len(calls), 1)
        self.assertEqual(tpmusers.owner_of(self.P), "systemd", "la segunda, de su lista: sin recorrer")
        self.assertEqual(self.scans, [])

    def test_the_owner_of_last_time_without_a_scan(self):
        tpmusers._owner_mem[self.P] = "systemd"
        self.assertEqual(tpmusers.owner_of(self.P), "systemd")
        self.assertEqual(self.scans, [])

    def test_a_package_the_guardian_spoke_of_without_a_scan(self):
        provenance._told["pkgs"] = {"tpm2-abrmd": True}
        self.assertEqual(tpmusers.owner_of("/usr/sbin/tpm2-abrmd"), "tpm2-abrmd")
        self.assertEqual(self.scans, [])

    def test_otherwise_pkgdb_and_its_no_answer(self):
        with self.assertRaises(provenance.NoAnswer):
            tpmusers.owner_of(self.P)
        self.assertEqual(len(self.scans), 1)

    def test_a_candidate_whose_list_no_longer_has_it(self):
        tpmusers._owner_mem[self.P] = "tpm2-abrmd"
        with self.assertRaises(provenance.NoAnswer):
            tpmusers.owner_of(self.P)


class WhatPid1Holds(unittest.TestCase):
    """tpmusers.pid1_held, de un /proc de mentira: su ejecutable (maps y exe) y, de sus descriptores, solo el del ejecutor
    (su ruta exacta y los flags con que lo abre systemd), también ya borrados de su ruta. Lo que un servicio le deje por
    FDSTORE (otros flags, otro ejecutable del TPM) no cuenta (rev-gatepin12, G2)."""

    def test_the_executor_and_its_binary_only(self):
        import shutil
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "fd"))
        os.makedirs(os.path.join(d, "fdinfo"))
        for n, target, ino, mnt, flags in (
                ("9", "/usr/lib/systemd/systemd-executor (deleted)", 88804, 25, "012000000"),   # el de systemd
                ("10", "/etc/passwd", 5, 25, "02000000"),
                ("11", "/usr/sbin/tpm2-abrmd", 2013, 25, "012000000"),        # otro del TPM: por FDSTORE
                ("12", "/usr/lib/systemd/systemd-executor", 777, 25, "02000002"),   # el ejecutor, por FDSTORE (O_RDWR)
                ("13", "/usr/lib/systemd/systemd-executor", 778, 99, "012000000")):   # montaje que no está
            os.symlink(target, os.path.join(d, "fd", n))
            with open(os.path.join(d, "fdinfo", n), "w", encoding="utf-8") as f:
                f.write(f"pos:\t0\nflags:\t{flags}\nmnt_id:\t{mnt}\nino:\t{ino}\n")
        os.symlink("/usr/lib/systemd/systemd (deleted)", os.path.join(d, "exe"))
        with open(os.path.join(d, "mountinfo"), "w", encoding="utf-8") as f:
            f.write("25 1 253:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw\n")
        with open(os.path.join(d, "maps"), "w", encoding="utf-8") as f:
            f.write("aaaa-bbbb r--p 00000000 fd:01 88782                      /usr/lib/systemd/systemd (deleted)\n"
                    "cccc-dddd r--p 00000000 fd:01 2013                       /usr/sbin/tpm2-abrmd\n"
                    "eeee-ffff r--p 00000000 fd:01 77                         /usr/lib/libc.so.6\n")
        opened = []
        ident = {f"{d}/fd/9": (88804, 5), f"{d}/exe": (88782, 6)}
        with mock.patch.object(tpmusers, "_ident", lambda p: opened.append(p) or ident.get(p)):
            got = tpmusers.pid1_held(proc=d)
        dev = (253 << 20) | 1
        self.assertEqual(got, {(88804, dev, 5): f"{d}/fd/9", (88782, dev, 6): f"{d}/exe"},
                         "el ejecutor de antes y el binario en ejecución, con su generación; nada más")
        self.assertEqual(sorted(opened), sorted(ident), "solo se abre lo que ya se sabe que es uno de ellos")

    def test_the_generation_goes_into_the_kernel_key(self):
        """rev-gatepin13 (N2): con la generación del inodo en la clave de `exes`, un inodo liberado y reutilizado por otro
        fichero (lo que dpkg crea al desempaquetar) no es el que pasó: ni abre el TPM ni se le niega escribir."""
        import struct
        sg = bpflsm.SelfGuard.__new__(bpflsm.SelfGuard)
        sg.exes_fd, sg.tpm_exes, sg.off = 10, {}, {"i_generation": 80}
        seen = []
        with mock.patch.object(bpflsm, "map_update", lambda fd, k, v: seen.append(k)), \
                mock.patch.object(bpflsm, "map_delete", lambda fd, k: seen.append(("del", k))):
            sg.allow_tpm_exes({(1234, (8 << 20) | 1, 777): "systemd-executor"})
            sg.allow_tpm_exes({(1234, (8 << 20) | 1, 778): "systemd-executor"})
        self.assertEqual(seen, [struct.pack("<QII", 1234, (8 << 20) | 1, 777),
                                ("del", struct.pack("<QII", 1234, (8 << 20) | 1, 777)),
                                struct.pack("<QII", 1234, (8 << 20) | 1, 778)])
        code = bpflsm.exewrite_program({"f_mode": 8, "f_inode": 16, "i_ino": 24, "i_sb": 32, "s_dev": 40,
                                        "i_generation": 80}, 3, 4, 5, 7)
        ins = [code[i:i + 8] for i in range(0, len(code), 8)]
        # ldx_w r4, [r2 + 80] (la generación del inodo) y stx_w [r10 - 92], r4
        self.assertTrue(any(i[0] == 0x61 and i[1] == (2 << 4 | 4) and struct.unpack("<h", i[2:4])[0] == 80
                            for i in ins))
        self.assertTrue(any(i[0] == 0x63 and i[1] == (4 << 4 | 10) and struct.unpack("<h", i[2:4])[0] == -92
                            for i in ins))


class AWriteInPlaceIsSeenAtOnce(unittest.TestCase):
    """tpmusers.exe_stats cambia también con una escritura en el sitio (mismo inodo): el gate rehace su lista en la
    vuelta siguiente, no a los TPM_EXES_EVERY_S (rev-gatepin12, G1a)."""

    def test_same_inode_other_content(self):
        import shutil
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        exe = os.path.join(d, "systemd-executor")
        with open(exe, "wb") as f:
            f.write(b"uno")
        with mock.patch.object(tpmusers, "EXES", (("systemd-executor", (exe,)),)):
            before = tpmusers.exe_stats()
            ino = os.stat(exe).st_ino
            import time as _t
            _t.sleep(0.01)
            with open(exe, "r+b") as f:
                f.write(b"dos")
            self.assertEqual(os.stat(exe).st_ino, ino)
            self.assertNotEqual(tpmusers.exe_stats(), before)


class NobodyWritesOverATpmUser(unittest.TestCase):
    """rev-gatepin13 (N2): el LSM niega abrir PARA ESCRIBIR un inodo de la lista del TPM (lo que pasa y lo que PID 1
    conserva), también por el enlace mágico de /proc: lo permitido por inodo no cambia sin cambiar de inodo."""
    OFF = {"f_mode": 8, "f_inode": 16, "i_ino": 24, "i_sb": 32, "s_dev": 40}

    @staticmethod
    def insns(code):
        return [code[i:i + 8] for i in range(0, len(code), 8)]

    def test_the_program_looks_at_write_opens_of_the_list(self):
        import struct
        code = bpflsm.exewrite_program(self.OFF, 3, 4, 5, 7)
        ins = self.insns(code)
        # and r2, FMODE_WRITE (op 0x57: ALU64 and con inmediato)
        self.assertTrue(any(i[0] == 0x57 and i[1] & 0x0F == 2 and struct.unpack("<i", i[4:])[0] == bpflsm.FMODE_WRITE
                            for i in ins))
        # ld_imm64 del mapa `exes` (src = BPF_PSEUDO_MAP_FD, imm = su descriptor)
        self.assertTrue(any(i[0] == 0x18 and i[1] >> 4 == 1 and struct.unpack("<i", i[4:])[0] == 7 for i in ins))
        # r7 = EXEW_MARK (mov64 con inmediato)
        self.assertTrue(any(i[0] == 0xB7 and i[1] & 0x0F == 7 and struct.unpack("<i", i[4:])[0] == bpflsm.EXEW_MARK
                            for i in ins))
        # ni «el propio proceso» (jeq r9, r8): el destino es un inodo
        self.assertFalse(any(i[0] == 0x1D and i[1] == (8 << 4 | 9) for i in ins))

    def test_the_kernel_saying_it_is_a_finding(self):
        got = selfprotect.findings([{"action": "self_denied", "sig": bpflsm.EXEW_MARK, "comm": "cp", "sender": 7,
                                     "uid": 0, "n": 1, "exe": "/usr/bin/cp"}])
        self.assertEqual(got[0]["sev"], "crit")
        self.assertIn("TPM", got[0]["detail"])


class WithStrictNothingWritesALaterTpmUser(unittest.TestCase):
    """N2 de raíz, con protect.tpm_strict: file_permission (MAY_WRITE), mmap_file (PROT_WRITE y MAP_SHARED) y
    file_mprotect (a PROT_WRITE una proyección compartida) niegan escribir en un inodo de la lista del TPM por un
    descriptor o una proyección de antes de entrar en ella; se cargan con estricto y se sueltan sin él."""
    OFF = {"f_inode": 16, "i_ino": 24, "i_sb": 32, "s_dev": 40, "i_generation": 80, "vm_flags": 32, "vm_file": 160,
           "perm": 101, "mmap": 102, "mprot": 103}

    @staticmethod
    def insns(code):
        import struct
        return [(c[0], c[1], struct.unpack("<h", c[2:4])[0], struct.unpack("<i", c[4:8])[0])
                for c in (code[i:i + 8] for i in range(0, len(code), 8))]

    def common(self, code):
        ins = self.insns(code)
        self.assertIn((0x18, 1 << 4 | 1, 0, 7), ins, "el mapa `exes`")
        self.assertIn((0xB7, 7, 0, bpflsm.EXEW_MARK), ins)
        self.assertTrue(any(op == 0x61 and off == 80 for op, _r, off, _i in ins), "con la generación del inodo")
        return ins

    def test_file_permission_leaves_at_once_without_may_write(self):
        ins = self.common(bpflsm.permwrite_program(self.OFF, 3, 4, 5, 7))
        self.assertEqual(ins[0][:3], (0x79, 1 << 4 | 2, 8), "lo primero, la máscara (ctx[1])")
        self.assertEqual(ins[1], (0x57, 2, 0, bpflsm.MAY_WRITE))
        self.assertEqual((ins[2][0], ins[2][1] & 0x0F, ins[2][3]), (0x15, 2, 0), "sin MAY_WRITE, fuera")

    def test_mmap_looks_at_write_and_shared(self):
        ins = self.common(bpflsm.mmapwrite_program(self.OFF, 3, 4, 5, 7))
        self.assertEqual(ins[0][:3], (0x79, 1 << 4 | 2, 16), "prot (ctx[2])")
        self.assertEqual(ins[1], (0x57, 2, 0, bpflsm.PROT_WRITE))
        self.assertEqual(ins[3][:3], (0x79, 1 << 4 | 3, 24), "flags (ctx[3])")
        self.assertEqual(ins[4], (0x57, 3, 0, bpflsm.MAP_SHARED_BIT))

    def test_mprotect_looks_at_write_and_a_shared_mapping(self):
        ins = self.common(bpflsm.mprotwrite_program(self.OFF, 3, 4, 5, 7))
        self.assertEqual(ins[1], (0x57, 2, 0, bpflsm.PROT_WRITE))
        self.assertIn((0x57, 3, 0, bpflsm.VM_SHARED), ins)
        self.assertTrue(any(op == 0x79 and off == 160 for op, _r, off, _i in ins), "vma->vm_file")

    def guard(self):
        sg = bpflsm.SelfGuard.__new__(bpflsm.SelfGuard)
        sg.off, sg.exes_fd, sg.protect_fd, sg.state_fd, sg.tries_fd = dict(self.OFF), 7, 3, 4, 5
        return sg

    def test_loaded_with_strict_and_let_go_without(self):
        sg = self.guard()
        loads, closed, n = [], [], iter(range(50, 100))
        with mock.patch.object(bpflsm, "prog_load", lambda code, btf_id, name: loads.append((btf_id, name)) or
                               (next(n), "")), \
                mock.patch.object(bpflsm, "attach", lambda fd: fd + 100), \
                mock.patch.object(bpflsm.os, "close", lambda fd: closed.append(fd)):
            self.assertEqual(sg.strict_writes(True), ["mmap", "mprot", "perm"])
            self.assertEqual(sg.strict_writes(True), ["mmap", "mprot", "perm"], "una vez")
            self.assertEqual(sorted(b for b, _n in loads), [101, 102, 103])
            self.assertEqual(sg.strict_writes(False), [])
            self.assertEqual(sorted(closed), sorted([50, 150, 51, 151, 52, 152]), "programas y enlaces soltados")

    def test_what_this_kernel_lacks_or_refuses_is_skipped(self):
        sg = self.guard()
        sg.off.pop("mprot")

        def load(code, btf_id, name):
            if btf_id == 101:
                raise bpflsm.BpfError("verificador")
            return 60, ""
        with mock.patch.object(bpflsm, "prog_load", load), mock.patch.object(bpflsm, "attach", lambda fd: fd + 100):
            self.assertEqual(sg.strict_writes(True), ["mmap"])

    def test_its_cost_is_what_the_kernel_counts(self):
        import struct
        sg = self.guard()
        sg.strict_fds = {"perm": [50, 150], "mmap": [51, 151]}
        info = bytearray(232)
        struct.pack_into("<QQ", info, 192, 4200, 100)
        with mock.patch.object(bpflsm, "obj_info", lambda fd, size=88: bytes(info) if fd == 50 else
                               (_ for _ in ()).throw(OSError())):
            self.assertEqual(sg.strict_stats(), {"perm": [4200, 100]})

    def test_protect_devices_follows_strict(self):
        sg = self.guard()
        sg.tpm_guarded, sg.devs_fd = True, 9
        calls = []
        sg.strict_writes = lambda on: calls.append(on) or []
        with mock.patch.object(bpflsm.os, "stat", side_effect=OSError()):
            sg.protect_devices(strict=True)
            sg.protect_devices(strict=False)
        self.assertEqual(calls, [True, False])


class Rev14TruncateGenerationAndLoading(unittest.TestCase):
    """rev-gatepin14: truncar un ejecutable de la lista (N1), lo que no da la generación (N2) y lo que pedían los
    mutantes q4, q7, q8, q9 y q12."""
    OFF = {"f_mode": 8, "f_inode": 16, "i_ino": 24, "i_sb": 32, "s_dev": 40, "i_generation": 80, "path_dentry": 8,
           "d_inode": 48, "open": 100, "ptrunc": 104, "ftrunc": 105}

    @staticmethod
    def insns(code):
        import struct
        return [(c[0], c[1], struct.unpack("<h", c[2:4])[0], struct.unpack("<i", c[4:8])[0])
                for c in (code[i:i + 8] for i in range(0, len(code), 8))]

    def test_truncate_by_path_and_by_descriptor(self):
        by_path = self.insns(bpflsm.truncate_program(self.OFF, 3, 4, 5, 7, True))
        self.assertEqual(by_path[2][:3], (0x79, 1 << 4 | 1, 8), "path->dentry")
        self.assertIn((0x79, 1 << 4 | 2, 48, 0), by_path, "dentry->d_inode")
        by_fd = self.insns(bpflsm.truncate_program(self.OFF, 3, 4, 5, 7, False))
        self.assertEqual(by_fd[2][:3], (0x79, 1 << 4 | 2, 16), "file->f_inode")
        for ins in (by_path, by_fd):
            self.assertIn((0x18, 1 << 4 | 1, 0, 7), ins)
            self.assertIn((0xB7, 7, 0, bpflsm.EXEW_MARK), ins)

    def test_no_role_so_not_even_arx_children(self):
        """q4: lo que niega escribir un ejecutable de la lista no deja pasar a los hijos de Arx (sin rol en [r10-8])."""
        for code in (bpflsm.exewrite_program(self.OFF, 3, 4, 5, 7), bpflsm.truncate_program(self.OFF, 3, 4, 5, 7, True),
                     bpflsm.permwrite_program(self.OFF, 3, 4, 5, 7)):
            ins = self.insns(code)
            mark = ins.index((0xB7, 7, 0, bpflsm.EXEW_MARK))
            self.assertEqual(ins[mark - 1], (0x62, 10, -8, 0), "st_w [r10-8], 0 justo antes")

    def test_the_self_guard_loads_them_with_the_list(self):
        """q8: con la lista del TPM, SelfGuard carga el de abrir para escribir y los de truncar que admita el núcleo."""
        sg = bpflsm.SelfGuard.__new__(bpflsm.SelfGuard)
        sg.off, sg.exes_fd, sg.protect_fd, sg.state_fd, sg.tries_fd = dict(self.OFF), 7, 3, 4, 5
        sg.tpm_guarded, sg.fds = True, []
        loads = []
        with mock.patch.object(bpflsm, "prog_load", lambda code, btf, name: loads.append((btf, name)) or (60, "")), \
                mock.patch.object(bpflsm, "attach", lambda fd: 160):
            sg._load_exe_writes()
        self.assertTrue(sg.exes_write_guarded)
        self.assertEqual(sg.exes_truncate_guarded, ["ptrunc", "ftrunc"])
        self.assertEqual([b for b, _n in loads], [100, 104, 105])
        sg2 = bpflsm.SelfGuard.__new__(bpflsm.SelfGuard)
        sg2.off, sg2.exes_fd, sg2.tpm_guarded, sg2.fds = dict(self.OFF), None, False, []
        sg2._load_exe_writes()
        self.assertEqual((sg2.exes_write_guarded, sg2.exes_truncate_guarded), (False, []))

    def test_pid1_held_matches_the_descriptor_inode(self):
        """q7: un descriptor del ejecutor que, abierto, ya es otro inodo (lo cambiaron entre fdinfo y abrirlo), no cuenta."""
        import shutil
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "fd"))
        os.makedirs(os.path.join(d, "fdinfo"))
        os.symlink("/usr/lib/systemd/systemd-executor (deleted)", os.path.join(d, "fd", "9"))
        with open(os.path.join(d, "fdinfo", "9"), "w", encoding="utf-8") as f:
            f.write("pos:\t0\nflags:\t012000000\nmnt_id:\t25\nino:\t88804\n")
        with open(os.path.join(d, "mountinfo"), "w", encoding="utf-8") as f:
            f.write("25 1 253:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw\n")
        with mock.patch.object(tpmusers, "_ident", lambda p: (99999, 5)):
            self.assertEqual(tpmusers.pid1_held(proc=d), {})
        with mock.patch.object(tpmusers, "_ident", lambda p: (88804, 5)):
            self.assertEqual(list(tpmusers.pid1_held(proc=d)), [(88804, (253 << 20) | 1, 5)])

    def test_exe_inodes_carry_the_generation_and_without_it_nothing_passes(self):
        """q12 y N2: exe_inodes da [inodo, dispositivo, generación]; sin generación legible (tmpfs, overlayfs) la ruta
        no está, así que no pasa nunca, y arx doctor lo dice (no_generation)."""
        exe = "/usr/lib/systemd/systemd-executor"
        with mock.patch.object(tpmusers, "EXES", (("systemd-executor", (exe,)),)), \
                mock.patch.object(tpmusers, "_ident", lambda p: (4242, 9)), \
                mock.patch.object(tpmusers, "kernel_dev_of", lambda p, mounts=None: 77):
            self.assertEqual(tpmusers.exe_inodes([]), {exe: [4242, 77, 9]})
        with mock.patch.object(tpmusers, "EXES", (("systemd-executor", (exe,)),)), \
                mock.patch.object(tpmusers, "_ident", lambda p: None), \
                mock.patch.object(tpmusers, "kernel_dev_of", lambda p, mounts=None: 77):
            self.assertEqual(tpmusers.exe_inodes([]), {})

    def test_ident_without_generation_is_none(self):
        import tempfile
        with tempfile.NamedTemporaryFile() as f:
            with mock.patch.object(bpflsm, "file_generation_or_none", lambda fd: None):
                self.assertIsNone(tpmusers._ident(f.name))
            with mock.patch.object(bpflsm, "file_generation_or_none", lambda fd: 3):
                self.assertEqual(tpmusers._ident(f.name), (os.stat(f.name).st_ino, 3))
            with mock.patch.object(tpmusers, "EXES", (("x", (f.name,)),)), \
                    mock.patch.object(bpflsm, "file_generation_or_none", lambda fd: None):
                self.assertEqual(tpmusers.no_generation(), [f.name])

    def test_doctor_says_what_never_passes(self):
        from arx.modules import doctor
        gate = {"tpm": {"tpm2": True, "nv": True, "secure_boot": True, "strict": True}}
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: gate), \
                mock.patch.object(tpmusers, "detect", lambda: []), \
                mock.patch.object(tpmusers, "no_generation", lambda: ["/usr/lib/systemd/systemd-executor"]):
            got = doctor.check_tpm({})
        self.assertIn("/usr/lib/systemd/systemd-executor", got["detail"])
        self.assertIn("reutilizado", got["detail"])

    def test_doctor_warns_with_the_strict_mode_and_says_the_way_out(self):
        """rev-gatepin15 (N2-a): ZFS, tmpfs u overlayfs sin generación y el estricto puesto: aviso, con la salida."""
        from arx.modules import doctor
        for strict, status in ((True, doctor.WARN), (False, doctor.OK)):
            gate = {"tpm": {"tpm2": True, "nv": True, "secure_boot": True, "strict": strict}}
            with mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: gate), \
                    mock.patch.object(tpmusers, "detect", lambda: []), \
                    mock.patch.object(tpmusers, "no_generation", lambda: ["/usr/lib/systemd/systemd-executor"]):
                got = doctor.check_tpm({})
            self.assertEqual(got["status"], status, strict)
            if strict:
                self.assertIn("ZFS", got["detail"])
                self.assertIn("tpm_strict", got.get("fix") or "")

    def test_the_gate_says_it_once_when_the_strict_mode_is_on(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock, k.events, k._tpm_held_told = __import__("threading").Lock(), [], True
        k.sg = mock.Mock()
        k._tpm_recompute = lambda now=None: {}
        strict = [True]
        k._tpm_strict = lambda: strict[0]
        with mock.patch.object(tpmusers, "exe_stats", lambda: object()), \
                mock.patch.object(tpmusers, "no_generation", lambda: ["/z/systemd-executor"]):
            for _ in range(3):
                k._sync_tpm({})
            strict[0] = False
            k._sync_tpm({})
            strict[0] = True
            k._sync_tpm({})
        got = [e for e in k.events if e["action"] == "self_tpm_nogen"]
        self.assertEqual(len(got), 2, "una vez por vez que se pone")
        f = selfprotect.findings(got[:1])[0]
        self.assertEqual(f["sev"], "high")
        self.assertIn("/z/systemd-executor", f["detail"])

    def test_the_texts_say_what_happened(self):
        """q9: los textos de self_tpm_exe dicen lo que pasó (cambiado en su sitio, cambiado lo de antes, sin re-ejecutar o
        un descriptor dejado a PID 1)."""
        out = {f["fp_key"].split("|")[2]: f["detail"] for f in selfprotect.findings(
            [{"action": "self_tpm_exe", "why": w, "name": "systemd-executor", "path": "/x"}
             for w in ("changed", "kept_changed", "kept_long")])}
        self.assertIn("cambió en su sitio", out["changed"])
        self.assertIn("cambió su contenido", out["kept_changed"])
        self.assertIn("no se re-ejecutó", out["kept_long"])
        self.assertIn("descriptor", out["kept_long"])


class ThePostInvokeNeverStopsDpkg(unittest.TestCase):
    """El post-invoke de dpkg, ejecutado en sh: sin Arx o sin TPM no hace nada; con los dos, `arx protect tpm-sync` con
    tope (`timeout -k 5 130`) y, salga como salga, dpkg sigue."""

    def line(self):
        import re
        with open(os.path.join(os.path.dirname(__file__), "..", "packaging", "build-deb.sh"), encoding="utf-8") as f:
            m = re.search(r'"post-invoke=([^"]*)"', f.read())
        self.assertIsNotNone(m)
        return m.group(1)

    def run_hook(self, arx_present, dev_present, arx_rc=1):
        import shutil
        import subprocess
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        bin_dir, log = os.path.join(d, "bin"), os.path.join(d, "log")
        os.mkdir(bin_dir)
        with open(os.path.join(bin_dir, "timeout"), "w", encoding="utf-8") as f:
            f.write(f'#!/bin/sh\necho "$@" >> {log}\nshift 3\nexec "$@"\n')
        os.chmod(os.path.join(bin_dir, "timeout"), 0o755)
        arx, dev1, dev2 = os.path.join(d, "arx"), os.path.join(d, "tpmrm0"), os.path.join(d, "tpm0")
        if arx_present:
            with open(arx, "w", encoding="utf-8") as f:
                f.write(f"#!/bin/sh\nexit {arx_rc}\n")
            os.chmod(arx, 0o755)
        if dev_present:
            open(dev1, "w").close()
        cmd = self.line().replace("/usr/bin/arx", arx).replace("/dev/tpmrm0", dev1).replace("/dev/tpm0", dev2)
        env = dict(os.environ, PATH=bin_dir + os.pathsep + os.environ.get("PATH", ""))
        rc = subprocess.run(["sh", "-c", cmd], env=env, timeout=20).returncode
        try:
            with open(log, encoding="utf-8") as f:
                calls = f.read().strip()
        except OSError:
            calls = ""
        return rc, calls, arx

    def test_without_arx_or_without_a_tpm_nothing(self):
        self.assertEqual(self.run_hook(False, True)[:2], (0, ""))
        self.assertEqual(self.run_hook(True, False)[:2], (0, ""))

    def test_with_both_bounded_and_dpkg_goes_on(self):
        for rc_arx in (0, 1, 124):
            rc, calls, arx = self.run_hook(True, True, arx_rc=rc_arx)
            self.assertEqual(rc, 0, f"tpm-sync con salida {rc_arx}: dpkg sigue")
            self.assertEqual(calls, f"-k 5 130 {arx} protect tpm-sync")


class TheGateJudgesWithWhatTheGuardianSealed(_Gate):
    """El gate conoce el último sello del registro que leyó al arrancar (pkgseal.last_seal). Lo que el guardián sella
    después lo atestigua la huella que le anuncia al escribirlo: con ese pkgseal.json juzga el gate desde ahí
    (pkgseal.vouch), y la lista del TPM se rehace en la vuelta siguiente."""

    def setUp(self):
        super().setUp()
        self.start()
        accounts._forget_gate()
        for d, v in ((pkgseal._vouched, {"sha256": None}), (pkgseal._mem, {"sig": None, "store": None, "sha": None}),
                     (pkgseal._bind, {"key": None, "value": None}), (pkgseal._coming, {})):
            p = mock.patch.dict(d, v)
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(pkgseal._unsaid.__setitem__, slice(None), [0.0, 0])
        pkgseal._unsaid[:] = [0.0, 0]
        first = self.store(17)
        config.write_json(config.state_dir() / pkgseal.STATE, first)
        # lo que el gate leyó del registro al arrancar: el sello de esa pasada
        p = mock.patch.object(pkgseal, "last_seal", lambda: {"root": first["root"], "prev": None, "anchors": None})
        p.start()
        self.addCleanup(p.stop)
        self.k._tpm_exes_at = 123.0

    @staticmethod
    def store(n):
        s = {"v": 1, "sealed": True, "anchors": {},
             "pkgs": {"systemd:arm64": {"ver": f"255.4-1ubuntu8.{n}", "md5": "x", "lvl": "signed"}}}
        s["root"] = pkgseal.root_of(s)
        return s

    def guardian_writes(self, n, **patches):
        with self.as_guardian(), mock.patch.object(config, "in_service", lambda: True), \
                contextlib.ExitStack() as st:
            for name, fn in patches.items():
                st.enter_context(mock.patch.object(pkgseal, name, fn))
            self.assertTrue(pkgseal._save(self.store(n)))

    def test_the_seal_at_start_is_good(self):
        self.assertEqual(pkgseal.bound(), "ok")

    def test_a_seal_written_after_the_gate_started(self):
        self.guardian_writes(19)
        self.assertEqual(pkgseal.bound(), "ok")
        self.assertEqual(self.k._tpm_exes_at, 0.0, "la lista del TPM, otra vez en la vuelta siguiente")

    def test_also_when_only_the_announcement_before_arrives(self):
        self.guardian_writes(19, _announce=lambda *a, **k: None)
        self.watch()
        self.assertEqual(pkgseal.bound(), "ok")
        self.assertEqual(self.k._tpm_exes_at, 0.0)

    def test_the_log_alone_does_not_know_that_seal(self):
        with mock.patch.object(self.k, "_service_file_adopted", lambda key, cur: None):
            self.guardian_writes(19, _announce_intent=lambda *a, **k: None)
        self.assertEqual(pkgseal.bound(), "tampered")

    def test_what_the_guardian_announced_is_good_before_it_is_adopted(self):
        """Del anuncio a la adopción: los bytes viejos y los anunciados valen, y otros no."""
        self.guardian_writes(18)
        seen = []
        real = pkgseal._announce_intent

        def announced(*a, **k):
            real(*a, **k)
            seen.append(pkgseal.bound())
        with mock.patch.object(self.k, "_service_file_adopted", lambda key, cur: None):
            self.guardian_writes(19, _announce_intent=announced)
            self.assertEqual((seen, pkgseal.bound()), (["ok"], "ok"))
            self.assertIs(pkgseal.judge()[1], "ok")
            config.write_json(config.state_dir() / pkgseal.STATE, self.store(20))
            self.assertEqual(pkgseal.bound(), "tampered")

    def test_an_announcement_is_not_good_for_ever(self):
        with mock.patch.object(self.k, "_service_file_adopted", lambda key, cur: None):
            self.guardian_writes(19)
        late = time.monotonic() + selfprotect.EXPECT_S + 1
        with mock.patch.object(pkgseal.time, "monotonic", lambda: late):
            self.assertEqual(pkgseal.bound(), "tampered")

    def test_once_adopted_the_earlier_ones_are_not_expected(self):
        with mock.patch.object(self.k, "_service_file_adopted", lambda key, cur: None):
            self.guardian_writes(18)
        self.guardian_writes(19)
        self.assertEqual(pkgseal._coming, {})
        config.write_json(config.state_dir() / pkgseal.STATE, self.store(18))
        self.assertEqual(pkgseal.bound(), "tampered")

    def test_what_another_process_writes_after_it_is_not(self):
        self.guardian_writes(19)
        config.write_json(config.state_dir() / pkgseal.STATE, self.store(20))
        self.assertEqual(pkgseal.bound(), "tampered")
        pkgseal.vouch("no es una huella")
        self.assertIsNone(pkgseal._vouched["sha256"])

    def test_the_seal_speaks_of_the_version_it_judged(self):
        self.guardian_writes(17)
        with mock.patch.object(pkgseal, "_status_for", lambda pkg: {"name": "systemd", "version": "255.4-1ubuntu8.17"}):
            self.assertEqual(pkgseal.origin("systemd"), "signed")
        with mock.patch.object(pkgseal, "_status_for", lambda pkg: {"name": "systemd", "version": "255.4-1ubuntu8.19"}):
            self.assertIsNone(pkgseal.origin("systemd"), "la versión instalada aún no la juzgó")

    def test_the_bytes_judged_are_the_bytes_vouched(self):
        self.guardian_writes(19)
        got = pkgseal.load()
        self.assertEqual(got["pkgs"]["systemd:arm64"]["ver"], "255.4-1ubuntu8.19")
        self.assertEqual(pkgseal._mem["sha"], pkgseal._vouched["sha256"])


if __name__ == "__main__":
    unittest.main()
