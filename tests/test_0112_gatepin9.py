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
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: st):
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

    def set_files(self, want):
        gen = self.schema >= bpflsm.GEN_SCHEMA
        self.files = {(d, i, g if gen else 0) for d, i, g in want}
        self.order.append(("files", frozenset(self.files)))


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
        from arx.modules import gaterelay
        h = gaterelay.Hold("/sys/fs/bpf/arx-sec-77")
        got, closed = [], []
        with mock.patch.object(bpflsm, "obj_get", lambda path, flags=0: got.append(os.path.basename(path)) or 700 + len(got)), \
                mock.patch.object(bpflsm, "set_dir_fd", lambda path: 900), \
                mock.patch.object(bpflsm, "timens_monotonic_offset_ns", lambda: 0), \
                mock.patch.object(gaterelay.os.path, "exists", lambda p: False):
            h.open()
        self.assertEqual(h.dir_fd, 900)
        self.assertEqual(sorted(got[3:]), sorted(bpflsm.SEC_LINKS))
        with mock.patch.object(gaterelay.os, "close", closed.append):
            h.close()
        self.assertIn(900, closed)
        self.assertEqual(len(closed), 3 + 1 + len(bpflsm.SEC_LINKS))


class EarlierProgramsAreKnown(unittest.TestCase):
    def test_each_one_is_byte_for_byte_its_version(self):
        import hashlib
        from arx.modules import bpflsm_hist as h
        for name, digest in h.DIGESTS.items():
            code = getattr(h, name)(h.DIGEST_OFF, h.DIGEST_MAPS)
            self.assertEqual(hashlib.sha1(code).hexdigest()[:8], digest, name)

    def test_the_links_know_them(self):
        from arx.modules import bpflsm_hist as h
        for link in ("l_open", "l_ioctl", "l_lock", "l_rename", "l_unlink", "l_umount", "l_map"):
            self.assertTrue(bpflsm.old_builds(link), link)
        self.assertIn(h._v_open_ce9c4381, bpflsm.old_builds("l_open"), "el open del esquema 1, con relevo")
        self.assertIn(h._v_open_c5c46f5e, bpflsm.old_builds("l_open"), "y el de release")
        for _hook, link, build, _n in bpflsm.SEC_PROGRAMS:
            off, m = h.DIGEST_OFF, h.DIGEST_MAPS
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
        self.assertIn('"tpm_origins"', inspect.getsource(selfprotect.Keeper._persist_auth))
        self.assertIn('d.get("tpm_origins")', inspect.getsource(selfprotect.Keeper._load_auth))
        self.assertIn('d.get("tpm_origins")', inspect.getsource(selfprotect.Keeper._recheck_auth))


class TheTpmListFollowsAnUpdate(unittest.TestCase):
    """Una actualización de systemd cambia el inodo de sus ejecutables: el gate lo ve en su vuelta, el guardián comprueba
    lo nuevo en cuanto cambia la lista de dpkg y se lo dice (tpm_refresh), y `arx protect tpm-sync`, al terminar dpkg,
    no deja seguir hasta que la lista del gate tiene los de ahora."""
    EXE = "/usr/lib/systemd/systemd-executor"

    def world(self):
        """Un sistema de mentira: el inodo del ejecutable, el veredicto de cada inodo y lo que hace pkgseal."""
        w = types.SimpleNamespace(ino=100, verdicts={100: True}, mark=["systemd", 1, 1, 1], refreshed=0)
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(mock.patch.object(tpmusers, "exe_stats", lambda: {self.EXE: (w.ino, 7)}))
        stack.enter_context(mock.patch.object(tpmusers, "exe_inodes", lambda mounts=None: {self.EXE: [w.ino, 7]}))
        stack.enter_context(mock.patch.object(tpmusers, "_mounts", lambda path=None: []))
        stack.enter_context(mock.patch.object(tpmusers, "verdict", lambda path: w.verdicts.get(w.ino)))
        stack.enter_context(mock.patch.object(provenance, "_pkg_mark", lambda pkg: list(w.mark)))
        return w

    def keeper(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock, k.events, k.auth, k.auth_seal = __import__("threading").Lock(), [], {}, "ok"
        k.state_lock, k.accts = __import__("threading").RLock(), {"accounts": {}}
        k.sg = types.SimpleNamespace(tpm_guarded=True, tpm_strict=False, tpm_exes={})
        k.sg.protect_devices = lambda strict=False: []
        k.sg.allow_tpm_exes = lambda exes: k.sg.tpm_exes.clear() or k.sg.tpm_exes.update(exes)
        k._tpm_strict = lambda: False
        k._tpm_held_told = True
        return k

    def test_the_gate_looks_again_as_soon_as_the_inode_changes(self):
        w, k = self.world(), self.keeper()
        k._sync_tpm({})
        self.assertIn((100, 7), k.sg.tpm_exes)
        w.ino = 200                              # dpkg puso la versión nueva: sin veredicto todavía
        k._sync_tpm({})
        self.assertEqual(k._tpm_checked["inodes"], {self.EXE: [200, 7]}, "en la vuelta siguiente, no a los 60 s")
        self.assertEqual(k._tpm_checked["waiting"], [self.EXE], "pasaba con otro inodo: espera veredicto")
        w.verdicts[200] = True
        k._tpm_recompute()
        self.assertEqual((k._tpm_checked["waiting"], dict(k.sg.tpm_exes)), ([], {(200, 7): "systemd-executor"}))

    def test_a_path_that_never_passed_does_not_wait(self):
        w, k = self.world(), self.keeper()
        w.verdicts = {}
        k._tpm_recompute()
        self.assertEqual(k._tpm_checked["waiting"], [])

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

    def test_the_guardian_watch_refreshes_when_the_dpkg_list_changes(self):
        import threading
        w = self.world()
        stop, calls = threading.Event(), []

        def sleep(_s):
            if len(calls) == 0 and w.mark[2] == 1:
                w.mark[2] = 2                    # dpkg reescribió la lista de systemd
            elif calls:
                stop.set()
        with mock.patch.object(tpmusers, "origins", lambda: {"systemd": True}), \
                mock.patch.object(selfprotect, "guardian_tpm_refresh", lambda: calls.append(1)):
            selfprotect.guardian_tpm_watch(stop, sleep=sleep)
        self.assertEqual(calls, [1])

    def test_the_refresh_waits_for_a_pkgseal_pass_and_tells_the_gate(self):
        import threading
        from arx.modules import pkgseal
        order = []
        with mock.patch.object(pkgseal, "_run_lock", threading.Lock()), \
                mock.patch.object(pkgseal, "update_safely", lambda: order.append("pkgseal")), \
                mock.patch.object(tpmusers, "origins", lambda: {"systemd": True}), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: order.append(req["op"]) or {"ok": True}):
            selfprotect.guardian_tpm_refresh()
        self.assertEqual(order, ["tpm_refresh", "pkgseal", "tpm_refresh"], "lo de apt primero; el sello, después")

    def test_the_gate_has_it_before_the_pkgseal_pass(self):
        """Una pasada de pkgseal en un primer día puede durar minutos: lo que dice apt llega antes al gate."""
        import threading
        from arx.modules import pkgseal
        w, k = self.world(), self.keeper()
        k._sync_tpm({})
        w.ino = 200
        told = lambda path: True if provenance._told["pkgs"].get("systemd") and w.ino == 200 else None  # noqa: E731
        listed = []

        def gate(req, **kw):
            with mock.patch.object(selfprotect, "is_service", lambda pid: True):
                return k._dispatch(req["op"], req, 9)
        with mock.patch.object(pkgseal, "_run_lock", threading.Lock()), \
                mock.patch.object(pkgseal, "update_safely", lambda: listed.append((200, 7) in k.sg.tpm_exes)), \
                mock.patch.object(tpmusers, "origins", lambda: {"systemd": True}), \
                mock.patch.object(tpmusers, "verdict", told), \
                mock.patch.object(selfprotect, "ask_gate", gate), \
                mock.patch.dict(provenance._told, {"at": None, "pkgs": {}, "marks": {}}):
            selfprotect.guardian_tpm_refresh()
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
        k._tpm_recompute()
        self.assertEqual(k._tpm_checked["waiting"], [self.EXE], "sigue esperando mientras no tenga veredicto")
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

    def test_an_update_of_systemd_and_the_tpm_at_once(self):
        """De punta a punta: systemd pasa; dpkg pone la versión nueva; el vigía del guardián ve la lista de dpkg
        cambiada, pkgseal la comprueba y el gate rehace su lista; `tpm-sync` (el post-invoke de dpkg) termina; el
        ejecutable nuevo, lanzado enseguida, abre el TPM (está en la lista del núcleo)."""
        import threading
        from arx.modules import pkgseal
        w, k = self.world(), self.keeper()
        k._sync_tpm({})
        w.ino, w.mark = 200, ["systemd", 1, 2, 1]        # dpkg: el ejecutable nuevo y la lista reescrita

        def pkgseal_pass():
            w.verdicts[200] = True                      # lo comprobó contra lo firmado
        stop = threading.Event()

        def gate(req, **kw):
            if req["op"] == "status":                    # lo del TPM del estado del gate, como lo da _tpm_status
                return {"tpm": {"guarded": True, "checked": getattr(k, "_tpm_checked", None)}}
            with mock.patch.object(selfprotect, "is_service", lambda pid: True):
                return k._dispatch(req["op"], req, 9)
        with mock.patch.object(pkgseal, "_run_lock", threading.Lock()), \
                mock.patch.object(pkgseal, "update_safely", pkgseal_pass), \
                mock.patch.object(tpmusers, "origins", lambda: {"systemd": True}), \
                mock.patch.object(selfprotect, "ask_gate", gate), \
                mock.patch.dict(provenance._told, {"at": None, "pkgs": {}, "marks": {}}):
            seen = []

            def sleep(_s):
                seen.append(1)
                if len(seen) >= 2:
                    stop.set()
            marks = [["systemd", 1, 1, 1]]
            with mock.patch.object(provenance, "_pkg_mark", lambda pkg: list(marks.pop(0) if marks else w.mark)):
                selfprotect.guardian_tpm_watch(stop, sleep=sleep)
            with mock.patch.object(selfprotect.os.path, "exists", lambda p: p in tpmusers.DEVICES):
                self.assertEqual(selfprotect.tpm_sync(5, sleep=lambda s: None), "ok")
        self.assertIn((200, 7), k.sg.tpm_exes, "el ejecutable de la versión nueva abre el TPM nada más terminar dpkg")

    def test_dpkg_runs_it_after_each_operation(self):
        text = open(os.path.join(os.path.dirname(__file__), "..", "packaging", "build-deb.sh")).read()
        self.assertIn("post-invoke=", text)
        self.assertIn("arx protect tpm-sync", text)


class TheGateJudgesWithWhatTheGuardianSealed(_Gate):
    """El gate conoce el último sello del registro que leyó al arrancar (pkgseal.last_seal). Lo que el guardián sella
    después lo atestigua la huella que le anuncia al escribirlo: con ese pkgseal.json juzga el gate desde ahí
    (pkgseal.vouch), y la lista del TPM se rehace en la vuelta siguiente."""

    def setUp(self):
        super().setUp()
        self.start()
        accounts._forget_gate()
        for d, v in ((pkgseal._vouched, {"sha256": None}), (pkgseal._mem, {"sig": None, "store": None, "sha": None}),
                     (pkgseal._bind, {"key": None, "value": None})):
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
            self.guardian_writes(19)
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
