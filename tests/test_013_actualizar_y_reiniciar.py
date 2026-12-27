"""0.1.3: actualizar y reiniciar sin perder el sello ni avisar de lo que no pasó."""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

os.environ["ARX_LANG"] = "es"
ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests")]
from arx.modules import arxprog, baseline, bpflsm, exeid, guard, pkgstory, pkgtx, provenance, selfprotect, sensors  # noqa: E402
from test_0112_cuentas_rev_identidad import _Base as Unidades  # noqa: E402
from test_0112_preinst import _Scripts, deb_script, rpm_scriptlet  # noqa: E402
from test_013_package_story import StoryBase  # noqa: E402


class Principal(unittest.TestCase):
    """El proceso que systemd nombra, cuando ninguno se pudo tomar por Arx."""
    UNIT = "arx.service"

    def setUp(self):
        selfprotect._refused.pop(self.UNIT, None)
        self.st = {500: (1, 100 * selfprotect._clk_tck())}   # hijo de pid 1, nacido en el segundo 100
        for name, value in {"_systemd_main": lambda u: 500, "_systemd_newborn": lambda p: False,
                            "_unit_times": lambda u: (99.0, 100.5, "simple"), "_stat": lambda p: self.st.get(p),
                            "_looks_like_arx": lambda p, u: True, "_candidates": lambda u, t=None: [],
                            "_finishing": lambda u, p: False, "refresh_soon": lambda *a: None}.items():
            p = mock.patch.object(selfprotect, name, value)
            p.start()
            self.addCleanup(p.stop)
        for d in (selfprotect._main_cache, selfprotect._unresolved, selfprotect._forged, selfprotect._ambiguous):
            p = mock.patch.dict(d, clear=True)
            p.start()
            self.addCleanup(p.stop)

    def forged(self):
        selfprotect._unresolved.clear()
        self.assertIsNone(selfprotect._main_pid(self.UNIT))
        return selfprotect._forged.get(self.UNIT)

    def test_uno_que_hizo_su_exec_mientras_se_miraba_no_es_un_falso(self):
        self.assertIsNone(self.forged())

    def test_uno_de_antes_o_que_no_lanzo_systemd_si(self):
        tck = selfprotect._clk_tck()
        for st in ((1, 50 * tck), (77, 100 * tck)):
            self.st[500] = st
            self.assertEqual(self.forged(), 500)

    def test_uno_que_ya_no_esta_no(self):
        self.st.clear()
        self.assertIsNone(self.forged())


class SinCambios(unittest.TestCase):
    """Una herramienta de cuentas a la que piden lo que ya está."""

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        env = mock.patch.dict(os.environ, {"ARX_CONFIG_DIR": d.name, "ARX_STATE_DIR": d.name})
        env.start()
        self.addCleanup(env.stop)
        self.path = os.path.join(os.path.realpath(d.name), "passwd")
        Path(self.path).write_text("root:x:0:0::/root:/bin/sh\n")
        self.at = time.time() + 1
        self.free = True
        for obj, name, value in ((sensors, "_nobody_writing", lambda fd: self.free),
                                 (sensors, "_own_identity_write", lambda ev: False),
                                 (pkgtx, "judge", lambda ev, c: ("no", {})), (pkgtx, "take_deferred", lambda: [])):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def event(self, kind="NORMAL", inode=None, serial=7):
        st = os.stat(self.path)
        return [f'type=SYSCALL msg=audit({self.at:.3f}:{serial}): arch=c00000b7 syscall=56 success=yes exit=5 items=1 '
                'ppid=1 pid=903 auid=4294967295 uid=0 ses=4294967295 comm="usermod" exe="/usr/sbin/usermod" key="arx_ident"',
                f'type=CWD msg=audit({self.at:.3f}:{serial}): cwd="/"',
                f'type=PATH msg=audit({self.at:.3f}:{serial}): item=0 name="{self.path}" inode={inode or st.st_ino} '
                f'dev={pkgtx._dev(st.st_dev)} mode=0100644 nametype={kind}']

    def sevs(self, *events):
        with mock.patch.object(sensors, "_audit_new", lambda key: list(events) if key == "arx_ident" else []):
            return [(f["sev"], f["kind"]) for f in sensors.read_auditd_events() if f["kind"] == "auditd"]

    def test_abrir_y_no_cambiar_queda_a_la_vista_sin_alarma(self):
        self.assertEqual(self.sevs(self.event(), self.event(serial=8)), [("info", "auditd")])

    def test_cualquier_cambio_avisa_como_siempre(self):
        self.assertEqual(self.sevs(self.event(), self.event(kind="CREATE", serial=8)), [("high", "auditd")])
        self.assertEqual(self.sevs(self.event(inode=1)), [("high", "auditd")])
        self.free = False
        self.assertEqual(self.sevs(self.event()), [("high", "auditd")])
        self.free, self.at = True, time.time() - 60          # el fichero cambió después de esa llamada
        self.assertEqual(self.sevs(self.event()), [("high", "auditd")])

    @unittest.skipUnless(sys.platform == "linux", "la reserva de lectura es de Linux")
    def test_el_nucleo_dice_si_alguien_lo_tiene_abierto(self):
        fd = os.open(self.path, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        with open(self.path, "a", encoding="utf-8"):
            self.assertFalse(REAL_NOBODY(fd))
        self.assertTrue(REAL_NOBODY(fd))


REAL_NOBODY = sensors._nobody_writing


class PuertoQueCambia(StoryBase):
    """Un servicio de paquete que pide «el puerto que sea»: otro número en cada arranque."""
    OLD, NEW = "tcp 44349 local", "tcp 37711 local"

    def setUp(self):
        super().setUp()
        self.windows = {}
        self.base = {"meta": {"sealed": "x"}, "sets": {"listen_ports": [self.OLD]}}
        self.listening = {44349: [700]}
        self.start = {700: 5}
        self.by = {"exes": ["/usr/bin/containerd"], "units": ["containerd.service"]}
        self.patch(baseline, "_ephemeral_range", lambda: (32768, 60999))
        self.patch(provenance, "_listener_pids", lambda proto, port: self.listening.get(port, []))
        self.patch(provenance, "package_of", lambda path: "containerd.io")
        self.patch(exeid, "another", lambda *a, **k: False)
        self.patch(sensors, "_start_ticks", lambda pid: self.start.get(pid))
        self.patch(pkgstory.os, "readlink", lambda path: self.by["exes"][0])
        self.patch(pkgstory, "_port", lambda target, packages: ("ok", dict(self.by)))
        self.sweep()

    def restart(self):
        self.listening, self.start = {37711: [812]}, {812: 9}

    def kinds(self, item=None):
        return [f["kind"] for f in self.sweep(self.listen(item or self.NEW))]

    def test_el_mismo_servicio_con_otro_numero(self):
        self.restart()
        self.assertEqual(self.kinds(), [])
        self.assertEqual(self.kinds(), [])          # y en los barridos siguientes
        self.listening, self.start = {50123: [30]}, {30: 2}
        self.assertEqual(self.kinds("tcp 50123 local"), [])

    def test_lo_que_no_se_pudo_mirar_se_vuelve_a_mirar(self):
        pkgstory._load()["ports"].clear()
        pkgstory._state.pop("movers", None)
        with mock.patch.object(pkgstory, "_port", lambda target, packages: ("pending", {})):
            self.sweep()
        self.sweep()
        self.restart()
        self.assertEqual(self.kinds(), [])

    def test_lo_que_no_es_eso_avisa(self):
        def same_process():
            self.listening, self.start = {37711: [700]}, {700: 5}

        def still_there():
            self.listening[44349] = [700]
        for name, change, item in (("otro programa", lambda: self.by.update(exes=["/usr/bin/nc"]), None),
                                   ("otra unidad", lambda: self.by.update(units=["x.service"]), None),
                                   ("el mismo proceso", same_process, None), ("los dos a la vez", still_there, None),
                                   ("un intérprete", lambda: self.by.update(exes=["/usr/bin/python3"]), None),
                                   ("un número fijo", lambda: self.listening.update({8080: [812]}), "tcp 8080 local"),
                                   ("a la vista de la red", lambda: None, "tcp 37711 all")):
            with self.subTest(name):
                by = dict(self.by)
                self.restart()
                change()
                self.assertEqual(self.kinds(item), ["listen_ports"])
                self.by = by


class LaUnidadQueEjecutaUnEnlace(unittest.TestCase):
    """containerd.service lanza antes /sbin/modprobe, que es un enlace de otro paquete (kmod)."""

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.link, self.real = os.path.join(d.name, "modprobe"), os.path.join(os.path.realpath(d.name), "kmod")
        Path(self.real).write_text("x")
        os.symlink(self.real, self.link)
        self.owner = {self.link: "kmod", self.real: "kmod"}
        for mod, name, new in ((provenance, "package_of", lambda p: self.owner.get(p)), (pkgtx, "transaction", lambda *a: None),
                               (guard, "_pkg_file_strict", lambda p: "ok" if p == self.real else "no")):
            p = mock.patch.object(mod, name, new)
            p.start()
            self.addCleanup(p.stop)

    def test_un_enlace_de_su_paquete_a_su_programa(self):
        self.assertEqual(pkgstory._program(self.link, {"containerd"}), "ok")

    def test_un_enlace_que_lleva_a_otra_parte(self):
        self.owner[self.real] = "netcat"
        self.assertEqual(pkgstory._program(self.link, {"containerd"}), "no")
        self.owner[self.real] = None
        self.assertEqual(pkgstory._program(self.link, {"containerd"}), "no")

    def test_un_enlace_que_se_puso_despues(self):
        laid, lstat = os.stat(self.real).st_ctime, os.lstat
        for after, verdict in ((60, "ok"), (3600, "no")):     # lo que tarda un paquete, y una hora después
            with self.subTest(after), mock.patch.object(pkgstory.os, "lstat", lambda p, **k: mock.Mock(
                    st_ctime=laid + after, st_mode=lstat(p).st_mode) if p == self.link else lstat(p, **k)):
                self.assertEqual(pkgstory._program(self.link, {"containerd"}), verdict)

    def test_el_de_la_propia_instalacion_sigue_siendo_de_su_transaccion(self):
        self.assertEqual(pkgstory._program(self.link, {"kmod"}), "no")


class Relanzado(Unidades):
    """systemd vuelve a lanzar la unidad con el proceso de antes, ya comprobado, aún en marcha."""

    def setUp(self):
        super().setUp()
        self.assertEqual(selfprotect._main_pid("arx.service", now=1000.0), 500)
        self.f.add(520, 1, start=9000)                        # nació a los 90 s
        self.f.main["arx.service"] = 520
        self.f.started["arx.service"] = 89.99

    def forged(self, after=1):
        now = 1000.0 + after * (selfprotect.MAIN_RECHECK_S + 1)
        self.assertEqual(selfprotect._main_pid("arx.service", now=now), 500)
        return selfprotect._forged.get("arx.service")

    def test_el_siguiente_que_espera_no_es_un_falso(self):
        self.assertIsNone(self.forged())
        self.f.why[520] = arxprog.PENDING                     # el gestor de paquetes aún no contestó
        self.assertIsNone(self.forged(2))
        self.assertEqual(selfprotect._refused["arx.service"], {520: arxprog.PENDING})
        del self.f.why[520]
        self.assertIsNone(self.forged(3))
        self.assertEqual(selfprotect._refused["arx.service"], {})

    def test_otro_nombre_sin_otro_lanzamiento_si(self):
        for name, change in (("la unidad no se relanzó", lambda: self.f.started.update({"arx.service": 50.0})),
                             ("otro programa", lambda: self.f.add(520, 1, "/usr/bin/sleep", ["sleep", "9"], 9000)),
                             ("no lo lanzó systemd", lambda: self.f.add(520, 77, start=9000)),
                             ("de antes de este lanzamiento", lambda: self.f.add(520, 1, start=7000)),
                             ("no corre solo Arx", lambda: self.f.why.update({520: "traced by 7"}))):
            with self.subTest(name):
                self.setUp()
                change()
                self.assertEqual(self.forged(), 520)


class LoQueSeNegoYYaNoEsta(unittest.TestCase):
    """Lo que el núcleo negó se lee un momento después, cuando el cgroup o el proceso puede haberse ido."""

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.state, self.k, self.tx = Path(d.name), selfprotect.Keeper({}), False
        for p in (mock.patch.dict(selfprotect._limits_seen, clear=True),
                  mock.patch.object(selfprotect, "_tries_full", lambda s: []),
                  mock.patch.object(selfprotect, "_exe", lambda pid: None),
                  mock.patch.object(selfprotect.config, "standing_state_dir", lambda: self.state),
                  mock.patch.object(self.k, "vouched_package_tx", lambda: self.tx)):
            p.start()
            self.addCleanup(p.stop)

    def said(self, tried, where="sec"):
        got = SimpleNamespace(attempts=lambda: [{"n": 2, "uid": 0, "comm": "x", **tried}], anchors=lambda: {},
                              tpm_strict=True, lost=0, seen={})
        self.k.sg, self.k.sec = (got, None) if where == "sg" else (None, got)
        events = [e for e in self.k.poll() if e["action"] == "self_denied"]
        return [f["sev"] for f in selfprotect.findings(events)]

    def test_los_topes_de_una_unidad_que_ya_se_fue(self):
        selfprotect._note_limit(987654321, "arx-gate.service/memory.max")
        for where in ("sec", "sg"):
            with self.subTest(where):
                self.tx, self.k.pkg_limits_quiet = False, 0
                a = {"sender": 1, "sig": bpflsm.CG_MARK, "target": 987654321}
                self.assertEqual(self.said(a, where), ["info"])
                self.assertEqual(self.said({**a, "target": 987654322}, where), ["crit"])   # no era un tope de Arx
                self.assertEqual(self.said({**a, "sender": 4242}, where), ["crit"])        # ni era systemd
                self.tx = True                                            # la transacción del paquete que avaló el gate
                self.assertEqual((self.said(a, where), self.k.pkg_limits_quiet), ([], 2))
                self.assertEqual(self.said({**a, "target": 987654322}, where), ["crit"])

    def test_al_recorrer_los_cgroups_se_recuerdan_los_topes(self):
        root = os.path.join(str(self.state), "arx.slice")
        d = os.path.join(root, "arx-gate.service")
        os.makedirs(d)
        for name in ("memory.max", "cgroup.procs"):
            open(os.path.join(d, name), "w").close()
        selfprotect._arx_cgfiles(root)
        self.assertIn("arx-gate.service/memory.max", selfprotect._limits_seen.values())
        self.assertFalse([n for n in selfprotect._limits_seen.values() if n.endswith("cgroup.procs")])
        for i in range(selfprotect.LIMITS_KEEP + 5):
            selfprotect._note_limit(-1 - i, "x/pids.max")
        self.assertEqual(len(selfprotect._limits_seen), selfprotect.LIMITS_KEEP)

    def test_el_vigia_de_antes_que_guardaba_su_estado_al_irse(self):
        tmp, other = self.state / ".dns_early.json.700.ab12.tmp", self.state / "accounts.json"
        for p in (tmp, other):
            p.write_text("{}")
        a = {"sender": 700, "sig": selfprotect._tree_mark(), "target": tmp.stat().st_ino}
        self.k.__dict__["_watch_seen"] = {700: time.monotonic()}
        self.assertEqual(self.said(a), ["info"])
        self.assertEqual(self.said({**a, "target": other.stat().st_ino}), ["crit"])
        self.k.__dict__["_watch_seen"] = {701: time.monotonic()}
        self.assertEqual(self.said({**a}), ["crit"])                      # no era el vigía
        self.k.__dict__["_watch_seen"] = {700: time.monotonic() - selfprotect.WATCH_LEFT_S - 1}
        self.assertEqual(self.said(a), ["crit"])


class ElPrimerTemporal(unittest.TestCase):
    """El sitio de donde sale lo que escriben las órdenes de Arx, dado a los programas antes de la primera."""

    def test_el_gate_lo_hace_donde_falta(self):
        with tempfile.TemporaryDirectory() as d:
            etc, state = Path(d) / "etc", Path(d) / "state"
            etc.mkdir()
            with mock.patch.object(selfprotect.config, "standing_config_dir", lambda: etc), \
                    mock.patch.object(selfprotect.config, "standing_state_dir", lambda: state):
                self.assertNotIn(bpflsm.TREE_TMP, [k for _i, _d, k in selfprotect.tree_roots()])
                self.assertFalse((etc / ".arx-tmp").exists())             # quien solo mira no hace nada
                roots = selfprotect.tree_roots(make=True)
            st = (etc / ".arx-tmp").stat()
            self.assertIn((st.st_ino, bpflsm.TREE_TMP), [(i, k) for i, _d, k in roots])
            self.assertEqual(st.st_mode & 0o777, 0o700)
            self.assertFalse(state.exists())                              # un árbol que no está sigue sin estar

    def test_el_del_codigo_no(self):
        made = []
        with mock.patch.object(selfprotect, "_root_stat", lambda p, make: made.append((p, make)) or os.stat("/")):
            selfprotect.tree_roots(make=True)
        self.assertEqual([m for p, m in made if p == "/usr/lib/arx/.arx-tmp"], [False])
        self.assertEqual(sum(m for _p, m in made), 2)


class ElConjuntoDeLaRc1(unittest.TestCase):
    """La 0.1.3rc1 llamaba a su conjunto como al último de sus mapas: se ve y se comprueba como los demás."""

    def test_se_ve_solo_si_es_un_conjunto(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "arx-sec-7"))
            os.makedirs(os.path.join(d, "progs"))
            self.assertEqual([os.path.basename(p) for p in bpflsm.secret_sets(d)], ["arx-sec-7"])
            for n in ("who", "occupied", "files", "ids"):
                Path(d, "progs", n).touch()
            self.assertEqual([os.path.basename(p) for p in bpflsm.secret_sets(d)], ["progs", "arx-sec-7"])

    def test_los_nombres(self):
        for name, ok in (("arx-sec-12", True), ("progs", True), ("arx-sec-", False), ("arx-sec-x", False),
                         ("arx-sec-\u0661", False), ("progs2", False), ("", False)):
            with self.subTest(name):
                self.assertEqual((bpflsm.set_name_ok(name), selfprotect._set_name_ok(f"/sys/fs/bpf/{name}")), (ok, ok))
        self.assertNotEqual(bpflsm.new_set_name(), bpflsm.RC1_SET_NAME)

    def test_lo_anotado_por_su_gate(self):
        ids = {"who": 101, "files": 102, "occupied": 105}
        with mock.patch.object(selfprotect, "set_ids", lambda p: ids):
            self.assertIsNone(selfprotect.recorded_set_ok("/sys/fs/bpf/progs", {"name": "progs", "ids": ids}))
            self.assertIsNotNone(selfprotect.recorded_set_ok("/sys/fs/bpf/progs", {"name": "progs", "ids": {"who": 9}}))


class ElGateDeAntesEspera(_Scripts):
    """De la 0.1.3rc1: su gate sigue en su sitio hasta que el guardián nuevo está en marcha."""
    FOLLOWS = "run/arx/package-gate-follows"

    def setUp(self):
        super().setUp()
        self.pinned_set()
        rpm = os.path.join(self.bin, "rpm")
        with open(rpm, "w", encoding="utf-8") as f:
            f.write('#!/bin/sh\ncase "$*" in *--qf*) cat "$FAKE/old" ;; *vercmp*) echo 1 ;; esac\n')
        os.chmod(rpm, 0o755)

    def before(self, kind, old):
        self.put("arx.service.state", "active")
        self.put("arx-gate.service.state", "active")
        self.put("old", old)
        text, args = (deb_script("preinst"), ("upgrade", old)) if kind == "deb" else (rpm_scriptlet("pre", "post"), ("2",))
        r, calls = self.run_script(text, *args)
        self.assertEqual(r.returncode, 0, r.stderr)
        return calls

    def after(self, kind, old):
        text, args = (deb_script("postinst"), ("configure", old)) if kind == "deb" else (rpm_scriptlet("post", "preun"), ("2",))
        return self.run_script(text, *args)

    def test_primero_el_guardian_y_luego_el_gate(self):
        for kind, old in (("deb", "0.1.3~rc1"), ("rpm", "0.1.3-0.rc1.1")):
            with self.subTest(kind):
                calls = self.before(kind, old)
                self.assertIn("conflict-stop arx.service", calls)
                self.assertNotIn("conflict-stop arx-gate.service", calls)
                self.assertEqual((self.state("arx-gate.service"), self.exists(self.FOLLOWS)), ("active", True))
                r, calls = self.after(kind, old)
                self.assertEqual(r.returncode, 0, r.stderr)
                steps = [calls.index(c) for c in ("start arx.service", "sleep 5", "conflict-stop arx-gate.service",
                                                  "start arx-gate.service")]
                self.assertEqual(steps, sorted(steps))
                self.assertNotIn("conflict-stop arx.service", calls)
                self.assertFalse(self.exists(self.FOLLOWS))
                self.assertNotIn("the version before", r.stderr)

    def test_su_conjunto_con_el_nombre_que_le_ponia_esa_version(self):
        os.rmdir(os.path.join(self.d, "sys/fs/bpf/arx-sec-1"))
        os.makedirs(os.path.join(self.d, "sys/fs/bpf/progs/who"))
        self.assertNotIn("conflict-stop arx-gate.service", self.before("deb", "0.1.3~rc1"))
        self.assertTrue(self.exists(self.FOLLOWS))

    def test_las_demas_versiones_como_siempre(self):
        for kind, old in (("deb", "0.1.2~rc50"), ("deb", "0.1.3~rc10"), ("rpm", "0.1.3-0.rc10.1"), ("rpm", "0.1.3-1")):
            with self.subTest(old):
                calls = self.before(kind, old)
                self.assertIn("conflict-stop arx-gate.service", calls)
                self.assertFalse(self.exists(self.FOLLOWS))
                _r, calls = self.after(kind, old)
                self.assertNotIn("conflict-stop arx-gate.service", calls)

    def test_un_gate_que_no_se_va_se_dice(self):
        self.before("deb", "0.1.3~rc1")
        self.put("arx-gate.service.refuse", "")
        self.alive_in_cgroup("arx-gate.service")
        self.put("arx-gate.service.cg", "/system.slice/arx-gate.service")
        r, calls = self.after("deb", "0.1.3~rc1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("the version before", r.stderr)
        self.assertEqual(self.state("arx.service"), "active")
        self.assertFalse(self.exists("run/arx/planned-stop"))


if __name__ == "__main__":
    unittest.main()
