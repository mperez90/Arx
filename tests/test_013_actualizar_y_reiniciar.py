"""0.1.3: actualizar y reiniciar sin perder el sello ni avisar de lo que no pasó."""
import contextlib
import inspect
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
from arx import config, state_migrate  # noqa: E402
from arx.modules import (arxprog, baseline, bpflsm, containers, exeid, fsworker, guard, pkgstory, pkgtx, provenance,  # noqa: E402
                         selfprotect, sensors, treeops)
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
        for d in (selfprotect._main_cache, selfprotect._unresolved, selfprotect._forged, selfprotect._ambiguous,
                  selfprotect._late_seen):
            p = mock.patch.dict(d, clear=True)
            p.start()
            self.addCleanup(p.stop)

    def forged(self):
        selfprotect._unresolved.clear()
        self.assertIsNone(selfprotect._main_pid(self.UNIT))
        return selfprotect._forged.get(self.UNIT)

    def test_uno_que_hizo_su_exec_mientras_se_miraba_no_es_un_falso(self):
        self.assertIsNone(self.forged())

    def test_cada_uno_se_admite_una_vez(self):
        self.assertIsNone(self.forged())
        self.assertEqual(self.forged(), 500)
        self.st[500] = (1, 101 * selfprotect._clk_tck())     # otro proceso con ese número
        self.assertIsNone(self.forged())
        selfprotect.forget_identity()
        self.assertIsNone(self.forged())

    def test_dos_preguntas_a_la_vez_son_la_misma_vez(self):
        asked = time.monotonic()
        times = (99.0, 100.5, "simple")
        self.assertTrue(selfprotect._seen_late(self.UNIT, 500, times, asked))
        self.assertTrue(selfprotect._seen_late(self.UNIT, 500, times, asked))
        self.assertFalse(selfprotect._seen_late(self.UNIT, 500, times, time.monotonic()))

    def test_los_admitidos_no_crecen_sin_fin(self):
        for i in range(3 * selfprotect.LATE_KEEP):
            self.st[1000 + i] = (1, 100 * selfprotect._clk_tck())
            selfprotect._seen_late(self.UNIT, 1000 + i, (99.0, 100.5, "simple"), time.monotonic())
        self.assertEqual(len(selfprotect._late_seen[self.UNIT]), selfprotect.LATE_KEEP)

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
        self.patch(provenance, "_listener_pids", lambda proto, port, exposed=None: self.listening.get(port, []))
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

    def test_los_mirados_se_olvidan_y_no_crecen_sin_fin(self):
        now, keep = time.time(), pkgstory.MAX_PORTS
        for asked, left in (({f"tcp {i} local": now - pkgstory.MOVER_AGAIN_S - 1 for i in range(9)}, 0),
                            ({"tcp 1 local": now + 999}, 0), ({"tcp 1 local": now - 5}, 1),
                            ({f"tcp {i} local": now - 5 for i in range(3 * keep)}, keep - 1)):
            pkgstory._state["movers"] = dict(asked)
            with mock.patch.object(pkgstory, "_mover", lambda item: ("no", {})):
                pkgstory._owner("tcp 65000 local", now)
            self.assertEqual(len(pkgstory._state["movers"]), left + 1)
            self.assertIn("tcp 65000 local", pkgstory._state["movers"])

    def test_se_apunta_de_quien_es_antes_de_saber_si_es_de_fiar(self):
        pkgstory._load()["ports"].clear()
        pkgstory._state.pop("movers", None)
        verdict = ["pending"]
        self.patch(pkgstory, "_port", lambda target, packages: (verdict[0], dict(self.by)))
        self.sweep()
        self.restart()                                  # la máquina se reinicia antes de la respuesta
        self.assertEqual(self.sweep(self.listen(self.NEW))[0].get("postponed"), True)     # se espera, no se adopta
        self.assertEqual(list(pkgstory._load()["ports"]), [self.OLD])
        verdict[0] = "ok"
        self.assertEqual(self.kinds(), [])
        self.restart()
        pkgstory._keep_port(self.OLD, pkgstory._load()["ports"].pop(self.NEW) | {"born": [["b", 1, 1]]}, 1)
        verdict[0] = "no"
        self.assertEqual(self.kinds(), ["listen_ports"])                                  # y si no es de fiar, avisa

    def test_del_que_la_base_no_supo_de_quien_era_se_avisa_una_vez(self):
        pkgstory._load()["ports"].clear()               # el número de la base ya no lo escuchaba nadie
        self.restart()
        self.assertEqual(self.kinds(), ["listen_ports"])
        self.assertEqual(self.kinds(), ["listen_ports"])          # mientras siga ahí, el aviso no se calla
        self.assertEqual(pkgstory._load()["ports"], {})
        self.listening, self.start = {50123: [30]}, {30: 2}
        self.assertEqual(self.kinds("tcp 50123 local"), [])
        self.assertEqual(pkgstory._load()["warned"], {})
        self.listening, self.start = {41000: [31]}, {31: 3}
        self.assertEqual(self.kinds("tcp 41000 local"), [])

    def test_del_avisado_otro_programa_vuelve_a_avisar(self):
        for name, change in (("otro programa", lambda: self.by.update(exes=["/usr/bin/nc"])),
                             ("otra unidad", lambda: self.by.update(units=["x.service"])),
                             ("el de antes sigue", lambda: self.listening.update({37711: [812]})),
                             ("con señales de daño", lambda: self.patch(pkgstory, "_harm", lambda e, f: True))):
            with self.subTest(name):
                by = dict(self.by)
                pkgstory.clear()
                pkgstory._load()["ports"].clear()
                self.restart()
                self.assertEqual(self.kinds(), ["listen_ports"])
                self.listening, self.start = {50123: [30]}, {30: 2, 812: 9}
                change()
                self.assertEqual(self.kinds("tcp 50123 local"), ["listen_ports"])
                self.by = by

    def test_uno_con_senales_de_dano_no_se_apunta(self):
        pkgstory._load()["ports"].clear()
        self.restart()
        with mock.patch.object(pkgstory, "_harm", lambda e, f: True):
            self.assertEqual(self.kinds(), ["listen_ports"])
        self.assertEqual(pkgstory._load()["warned"], {})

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


class PuertoDeUnoSinPaquete(StoryBase):
    """Lo mismo con un servicio que nadie empaquetó: un containerd copiado en /usr/local, o el de k3s."""
    OLD, NEW = PuertoQueCambia.OLD, PuertoQueCambia.NEW
    restart, kinds = PuertoQueCambia.restart, PuertoQueCambia.kinds

    def setUp(self):
        super().setUp()
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.windows, self.owned = {}, {}
        self.exe, self.unit, self.env, self.helper, self.drop = (
            os.path.join(os.path.realpath(d.name), n) for n in ("containerd", "c.service", "c.env", "modprobe", "x.conf"))
        for path in (self.exe, self.unit, self.env, self.helper):
            Path(path).write_text(path)
        self.owned[self.helper] = "kmod"
        self.base = {"meta": {"sealed": "x"}, "sets": {"listen_ports": [self.OLD]}}
        self.listening, self.start = {44349: [700]}, {700: 5}
        self.runs, self.of, self.writer, self.drops, self.strict = self.exe, "containerd.service", 0, [], "ok"
        self.patch(baseline, "_ephemeral_range", lambda: (32768, 60999))
        self.patch(provenance, "_listener_pids", lambda proto, port, exposed=None: self.listening.get(port, []))
        self.patch(provenance, "package_of", lambda path: self.owned.get(path))
        self.patch(exeid, "package", lambda pid, path, **k: self.owned.get(path))
        self.patch(exeid, "another", lambda *a, **k: False)
        self.patch(sensors, "_start_ticks", lambda pid: self.start.get(pid))
        self.patch(sensors, "_unit_of_pid", lambda pid: self.of)
        self.patch(containers, "of_pid", lambda pid: None)
        readlink = os.readlink
        self.patch(pkgstory.os, "readlink", lambda path, **k: self.runs if str(path).startswith("/proc/") else readlink(path, **k))
        self.patch(guard, "_unit_files", lambda unit: (self.unit, self.drops))
        self.patch(guard, "_exec_entries", lambda unit: [(self.helper, [self.helper, "overlay"]), (self.exe, [self.exe])])
        self.patch(guard, "_unit_env_files", lambda unit: [self.env, self.env + ".no"])
        self.patch(guard, "_pkg_file_strict", lambda path: self.strict)
        self.patch(fsworker, "chain", lambda path: [[path, {"uid": 0, "mode": 0o755}, None],
                                                    ["/", {"uid": self.writer, "mode": 0o755}, None]])
        self.sweep()

    def test_el_mismo_servicio_con_otro_numero(self):
        self.restart()
        self.assertEqual(self.kinds(), [])
        self.assertEqual(self.kinds(), [])
        self.listening, self.start = {50123: [30]}, {30: 2}
        self.assertEqual(self.kinds("tcp 50123 local"), [])
        self.assertEqual(list(pkgstory._load()["ports"]), ["tcp 50123 local"])

    def test_con_algo_distinto_avisa(self):
        def write(name):
            return lambda: Path(getattr(self, name)).write_text("otra cosa")

        def drop():
            Path(self.drop).write_text("[Service]")
            self.drops = [self.drop]
        for name, change in (("el programa", write("exe")), ("la unidad", write("unit")),
                             ("su entorno", write("env")), ("un añadido", drop),
                             ("falta su entorno", lambda: os.unlink(self.env)),
                             ("otra unidad", lambda: setattr(self, "of", "x.service")),
                             ("sin unidad", lambda: setattr(self, "of", None)),
                             ("de un arranque suelto", lambda: setattr(self, "of", "run-u5.service")),
                             ("otra cuenta puede cambiarlo", lambda: setattr(self, "writer", 1000)),
                             ("un programa de paquete alterado", lambda: setattr(self, "strict", "no")),
                             ("un contenedor", lambda: self.patch(containers, "of_pid", lambda pid: "c")),
                             ("un programa cambiado en marcha", lambda: self.patch(exeid, "another", lambda *a, **k: True)),
                             ("con señales de daño", lambda: self.patch(pkgstory, "_harm", lambda e, f: True))):
            with self.subTest(name):
                self.setUp()
                self.restart()
                change()
                self.assertEqual(self.kinds(), ["listen_ports"])
                self.assertEqual(list(pkgstory._load()["ports"]), [self.OLD])

    def test_ya_reconocido_un_cambio_vuelve_a_avisar(self):
        self.restart()
        self.assertEqual(self.kinds(), [])
        Path(self.exe).write_text("otra cosa")
        self.assertEqual(self.kinds(), ["listen_ports"])

    def test_un_interprete_no_dice_que_ejecuta(self):
        pkgstory._load()["ports"].clear()
        pkgstory._state.pop("movers", None)
        self.runs = os.path.join(os.path.dirname(self.exe), "python3")
        Path(self.runs).write_text("x")
        self.sweep()
        self.assertEqual(pkgstory._load()["ports"], {})

    def test_un_disco_que_no_contesta_no_es_un_cambio(self):
        self.restart()
        with mock.patch.object(fsworker, "chain", lambda path: None):
            self.assertTrue(self.sweep(self.listen(self.NEW))[0].get("postponed"))
        self.assertEqual(self.kinds(), [])

    def test_del_avisado_se_avisa_hasta_que_alguien_lo_acepta(self):
        pkgstory._load()["ports"].clear()
        self.restart()
        self.assertEqual(self.kinds(), ["listen_ports"])
        self.assertEqual(pkgstory._load()["warned"], {})
        self.listening, self.start = {50123: [30]}, {30: 2}
        self.assertEqual(self.kinds("tcp 50123 local"), ["listen_ports"])
        self.base["sets"]["listen_ports"].append("tcp 50123 local")     # lo acepta una persona
        self.sweep()
        self.listening, self.start = {41000: [31]}, {31: 3}
        self.assertEqual(self.kinds("tcp 41000 local"), [])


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
        with mock.patch.object(pkgtx, "transaction", lambda n, ts: {} if ts == os.stat(self.real).st_ctime else None), \
                mock.patch.object(pkgstory.os, "lstat", lambda p, real=os.lstat, **k: mock.Mock(st_ctime=1.0, st_mode=real(p).st_mode)
                                  if p == self.link else real(p, **k)):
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

    def test_con_el_equipo_suspendido_antes_o_despues(self):
        for name, before, after in (("antes del lanzamiento", 3600.0, 3600.0), ("después", 0.0, 7200.0)):
            with self.subTest(name):
                self.setUp()
                self.f.add(520, 1, start=9000 + int(before * 100))      # /proc cuenta la suspensión; systemd no
                with mock.patch.object(selfprotect, "_suspended", lambda: before):
                    self.assertIsNone(self.forged())
                with mock.patch.object(selfprotect, "_suspended", lambda: after):
                    self.assertIsNone(self.forged(2))

    def test_uno_de_antes_de_este_lanzamiento_con_el_equipo_suspendido(self):
        with mock.patch.object(selfprotect, "_suspended", lambda: 3600.0):
            self.f.add(520, 1, start=7000 + 360000)
            self.assertEqual(self.forged(), 520)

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
        events = [e for e in self.k.poll() if e["action"] in ("self_denied", selfprotect.USUAL_ACTION)]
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

    def test_el_guardian_que_llega_recuerda_los_del_gate_de_antes(self):
        """Actualización: el gate de antes lo cuenta sin decir cuál era y se va; el guardián nuevo ya lo había visto."""
        there = {f"arx-gate.service/{n}": 700 + i for i, n in enumerate(bpflsm.CG_ATTR_FILES)}

        def cg_stat(path, ns=True):
            for name, ino in there.items():
                if path == os.path.join(selfprotect.CGROUP, name):
                    return SimpleNamespace(st_ino=ino)
            raise FileNotFoundError(path)
        a = {"sender": 1, "sig": bpflsm.CG_MARK, "target": 703}
        event = {"at": 1.0, "action": "self_denied", "n": 36, "uid": 0, "comm": "systemd", **a}
        with mock.patch.object(selfprotect, "_cg_stat", cg_stat), \
                mock.patch.object(selfprotect, "_unit_root", lambda unit, root=None: selfprotect.CGROUP):
            selfprotect.note_unit_limits()
            there.clear()
            self.assertEqual([f["sev"] for f in selfprotect.findings([event])], ["info"])
            self.assertEqual([f["sev"] for f in selfprotect.findings([{**event, "target": 704}])], ["crit"])

    def test_se_recuerdan_antes_de_que_el_guardian_empiece_a_trabajar(self):
        """El vigía de DNS de antes se va en cuanto el guardián nuevo vigila el DNS: sus topes, antes que nada."""
        import inspect
        from arx.modules import guard
        text = inspect.getsource(guard.run)
        self.assertEqual(text.count("note_unit_limits"), 1)
        at = text.index("note_unit_limits")
        for later in ("_own_sockets(first=True)", "origin.start", "dnswatch.", "start_secrets_relay"):
            if later in text:
                self.assertLess(at, text.index(later), later)
        self.assertIn("arx-dnsearly.service", [u for u, _ in selfprotect.PROTECTED_UNITS])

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
    """El sitio de donde sale lo que escriben las órdenes de Arx, dado a los programas antes de la primera. El gate se lo
    da, pero no puede crear el de la configuración: systemd le deja /etc de solo lectura."""

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.etc, self.state = Path(d.name) / "etc", Path(d.name) / "state"
        self.etc.mkdir()
        for name, path in (("standing_config_dir", self.etc), ("standing_state_dir", self.state)):
            p = mock.patch.object(selfprotect.config, name, lambda path=path: path)
            p.start()
            self.addCleanup(p.stop)

    def temps(self):
        return [i for i, _d, k in selfprotect.tree_roots() if k == bpflsm.TREE_TMP]

    def test_se_hace_donde_falta(self):
        before = self.temps()
        self.assertFalse((self.etc / ".arx-tmp").exists())            # quien solo mira no hace nada
        with mock.patch.object(treeops.os, "mkdir", side_effect=os.mkdir) as mkdir:
            treeops.make_temps()
        st = (self.etc / ".arx-tmp").stat()
        self.assertEqual([i for i in self.temps() if i not in before], [st.st_ino])
        self.assertEqual(st.st_mode & 0o777, 0o700)
        self.assertFalse(self.state.exists())                         # un árbol que no está sigue sin estar
        self.assertFalse([c for c in mkdir.call_args_list if str(c.args[0]).startswith("/usr/lib/arx")])
        treeops.make_temps()                                          # la segunda vez no cambia nada
        self.assertEqual((self.etc / ".arx-tmp").stat().st_ino, st.st_ino)

    def test_el_paquete_antes_de_arrancar_el_gate_y_el_guardian_al_arrancar(self):
        seen = []
        with mock.patch.object(state_migrate, "in_package_transaction", lambda: True), \
                mock.patch.object(state_migrate, "run", lambda: seen.append((self.etc / ".arx-tmp").is_dir()) or 0):
            self.assertEqual(state_migrate.command(), 0)
        self.assertEqual(seen, [True])
        for name in ("build-deb.sh", "build-rpm.sh"):
            text = (ROOT / "packaging" / name).read_text(encoding="utf-8")
            at = text.index("arx migrate-state")
            self.assertGreater(text.index("arx service refresh-maintenance", at), at)
        self.assertIn("_quietly(treeops.make_temps, None)", inspect.getsource(guard.run))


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
    MARK = "run/arx/package-upgrade-active"
    gate = "active"

    def setUp(self):
        super().setUp()
        self.pinned_set()
        rpm = os.path.join(self.bin, "rpm")
        with open(rpm, "w", encoding="utf-8") as f:
            f.write('#!/bin/sh\ncase "$*" in *--qf*) cat "$FAKE/old" ;; *vercmp*) echo 1 ;; esac\n')
        os.chmod(rpm, 0o755)

    def before(self, kind, old):
        self.put("arx.service.state", "active")
        self.put("arx-gate.service.state", self.gate)
        self.put("old", old)
        text, args = (deb_script("preinst"), ("upgrade", old)) if kind == "deb" else (rpm_scriptlet("pre", "post"), ("2",))
        r, calls = self.run_script(text, *args)
        self.assertEqual(r.returncode, 0, r.stderr)
        return calls

    def after(self, kind, old):
        text, args = (deb_script("postinst"), ("configure", old)) if kind == "deb" else (rpm_scriptlet("post", "preun"), ("2",))
        return self.run_script(text, *args)

    def test_primero_el_guardian_y_luego_el_gate(self):
        for kind, old in (("deb", "0.1.3~rc1"), ("rpm", "0.1.3-0.rc1.1"), ("deb", "0.1.3~rc10"), ("deb", "0.1.3"),
                          ("rpm", "0.1.3-0.rc10.1"), ("rpm", "0.1.3-1"), ("deb", "0.2.0")):
            with self.subTest(old):
                calls = self.before(kind, old)
                self.assertIn("conflict-stop arx.service", calls)
                self.assertNotIn("conflict-stop arx-gate.service", calls)
                self.assertEqual((self.state("arx-gate.service"), self.exists(self.FOLLOWS)), ("active", True))
                r, calls = self.after(kind, old)
                self.assertEqual(r.returncode, 0, r.stderr)
                steps = [calls.index(c) for c in ("start arx.service", "arx authorize-upgrade --check guardian",
                                                  "conflict-stop arx-gate.service", "start arx-gate.service",
                                                  "arx authorize-upgrade --check gate")]
                self.assertEqual(steps, sorted(steps))
                self.assertNotIn("conflict-stop arx.service", calls)
                self.assertFalse(self.exists(self.FOLLOWS))
                self.assertNotIn("the version before", r.stderr)

    @unittest.skipIf(os.geteuid() == 0, "root abre un fichero de solo lectura")
    def test_con_los_ficheros_de_arx_aun_cerrados_no_se_cambia_nada(self):
        """Antes de que el gestor de paquetes mueva el primero: si no, el paquete quedaría a medias."""
        pyz = os.path.join(self.d, "usr/lib/arx/arx.pyz")
        self.PATHS = (*self.PATHS, "/usr/lib/arx/arx.pyz")
        os.makedirs(os.path.dirname(pyz), exist_ok=True)
        for kind, old in (("deb", "0.1.3~rc1"), ("rpm", "0.1.3-0.rc1.1"), ("deb", "0.1.2"), ("rpm", "0.1.2-1")):
            with self.subTest(old):
                with open(pyz, "w", encoding="utf-8") as f:
                    f.write("x")
                os.chmod(pyz, 0o444)
                self.put("arx.service.state", "active")
                self.put("arx-gate.service.state", self.gate)
                self.put("old", old)
                text, args = (deb_script("preinst"), ("upgrade", old)) if kind == "deb" else (rpm_scriptlet("pre", "post"), ("2",))
                r, calls = self.run_script(text, *args)
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertIn("cannot be replaced yet", r.stderr)
                self.assertEqual([c for c in calls if c in ("sleep 2", "sleep 10")][-4:], ["sleep 2"] + ["sleep 10"] * 3, calls)
                self.assertEqual((self.exists(self.FOLLOWS), self.exists("run/arx/package-transaction")), (False, False))
                if kind == "deb":
                    r, calls = self.run_script(deb_script("postrm"), "abort-upgrade", old)
                    self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual((self.state("arx.service"), self.state("arx-gate.service"), self.exists(self.MARK)),
                                 ("active", "active", False))
                os.chmod(pyz, 0o644)
                self.before(kind, old)
                with open(pyz, encoding="utf-8") as f:
                    self.assertEqual(f.read(), "x")
                for f in (self.FOLLOWS, self.MARK):
                    if self.exists(f):
                        os.unlink(os.path.join(self.d, f))

    def test_su_conjunto_con_el_nombre_que_le_ponia_esa_version(self):
        os.rmdir(os.path.join(self.d, "sys/fs/bpf/arx-sec-1"))
        os.makedirs(os.path.join(self.d, "sys/fs/bpf/progs/who"))
        self.assertNotIn("conflict-stop arx-gate.service", self.before("deb", "0.1.3~rc1"))
        self.assertTrue(self.exists(self.FOLLOWS))

    def test_las_demas_versiones_como_siempre(self):
        for kind, old in (("deb", "0.1.2~rc50"), ("deb", "0.1.1.1"), ("deb", "0.1.2"), ("rpm", "0.1.2-1")):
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
        self.assertIn("did not leave and keeps running", r.stderr)
        self.assertIn("arx protect unlock", r.stderr)
        self.assertEqual(self.state("arx.service"), "active")
        self.assertFalse(self.exists("run/arx/planned-stop"))
        self.assertTrue(self.exists(self.FOLLOWS))

    def test_un_gate_que_no_aceptaria_irse_no_se_le_pide(self):
        for kind, old in (("deb", "0.1.3~rc1"), ("rpm", "0.1.3-0.rc1.1")):
            for guardian in ("0", "4"):
                with self.subTest(kind=kind, guardian=guardian):
                    self.before(kind, old)
                    self.put("registered.guardian.rc", guardian)
                    self.put("registered.gate-leaves.rc", "1")
                    r, calls = self.after(kind, old)
                    self.assertEqual(r.returncode, 0, r.stderr)          # lo instalado queda bien puesto
                    self.assertNotIn("conflict-stop arx-gate.service", calls)
                    self.assertEqual((self.state("arx.service"), self.state("arx-gate.service"), self.exists(self.FOLLOWS)),
                                     ("active", "active", True))
                    self.assertIn("stays for now", r.stderr)
                    self.assertIn("sudo arx protect unlock && sudo systemctl restart arx-gate", r.stderr)
                    for f in ("registered.guardian.rc", "registered.gate-leaves.rc"):
                        os.unlink(os.path.join(self.fake, f))
                    r, calls = self.after(kind, old)
                    self.assertIn("conflict-stop arx-gate.service", calls)
                    self.assertFalse(self.exists(self.FOLLOWS))

    def held(self, kind, r, calls):
        """El gate de antes sigue, sin que se le pidiera irse, y lo pendiente se puede terminar."""
        self.assertEqual(r.returncode, 1 if kind == "deb" else 0, r.stderr)
        self.assertNotIn("conflict-stop arx-gate.service", calls)
        self.assertNotIn("start arx-gate.service", calls)
        self.assertEqual((self.state("arx-gate.service"), self.exists(self.FOLLOWS), self.exists(self.MARK)),
                         ("active", True, True))
        self.assertIn("the version before keeps running", r.stderr)
        self.assertIn("sudo dpkg --configure arx" if kind == "deb" else "systemctl restart arx-gate", r.stderr)

    def test_el_guardian_que_no_esta_en_su_sitio_deja_el_gate(self):
        for kind, old in (("deb", "0.1.3~rc1"), ("rpm", "0.1.3-0.rc1.1")):
            for name, files in (("no arranca", {"arx.service.start.rc": "1", "arx.service.start.state": "failed"}),
                                ("arranca y se cae", {"arx.service.start.state": "failed", "registered.guardian.rc": "1"}),
                                ("no consta", {"registered.guardian.rc": "1"}),
                                ("la pregunta no acaba", {"registered.guardian.rc": "124"})):
                with self.subTest(kind=kind, name=name):
                    self.before(kind, old)
                    for f, v in files.items():
                        self.put(f, v)
                    self.held(kind, *self.after(kind, old))
                    for f in files:
                        os.unlink(os.path.join(self.fake, f))
                    r, calls = self.after(kind, old)              # y a la siguiente, ya bien, acaba
                    self.assertEqual(r.returncode, 0, r.stderr)
                    self.assertIn("conflict-stop arx-gate.service", calls)
                    self.assertEqual((self.exists(self.FOLLOWS), self.exists(self.MARK)), (False, False))

    def test_el_gate_que_no_consta_no_tiene_nada_que_pasar(self):
        for kind, old in (("deb", "0.1.3~rc1"), ("rpm", "0.1.3-0.rc1.1")):
            with self.subTest(kind):
                self.before(kind, old)
                self.put("registered.guardian.rc", "4")
                self.put("registered.gate.rc", "1")               # el nuevo tampoco constará: basta con que siga en marcha
                r, calls = self.after(kind, old)
                self.assertEqual(r.returncode, 0, r.stderr)
                steps = [calls.index(c) for c in ("arx authorize-upgrade --check guardian", "conflict-stop arx-gate.service",
                                                  "start arx-gate.service", "arx authorize-upgrade --check gate-runs")]
                self.assertEqual(steps, sorted(steps))
                self.assertIn("arx protect status", r.stderr)
                self.assertEqual((self.exists(self.FOLLOWS), self.exists(self.MARK)), (False, False))
                for f in ("registered.guardian.rc", "registered.gate.rc"):
                    os.unlink(os.path.join(self.fake, f))

    def test_el_gate_nuevo_que_no_consta_no_da_el_relevo_por_hecho(self):
        for kind, old in (("deb", "0.1.3~rc1"), ("rpm", "0.1.3-0.rc1.1")):
            with self.subTest(kind):
                self.before(kind, old)
                self.put("registered.gate.rc", "1")
                r, _calls = self.after(kind, old)
                self.assertEqual(r.returncode, 1 if kind == "deb" else 0)
                self.assertIn("the new one is not in place", r.stderr)
                self.assertTrue(self.exists(self.FOLLOWS))
                self.put("arx-gate.service.state", "failed")
                os.unlink(os.path.join(self.fake, "registered.gate.rc"))
                r, calls = self.after(kind, old)                  # sin gate en marcha no hay a quien esperar
                self.assertEqual((r.returncode, self.exists(self.FOLLOWS)), (0, False), r.stderr)
                self.assertNotIn("conflict-stop arx-gate.service", calls)

    def test_la_marca_de_otra_transaccion_no_cuenta_sola(self):
        for kind, old in (("deb", "0.1.2~rc50"), ("rpm", "0.1.2-1")):
            for name, gate, waits in (("sin gate", "inactive", False), ("con el gate y su conjunto", "active", True)):
                with self.subTest(kind=kind, name=name):
                    os.makedirs(os.path.join(self.d, "run/arx"), exist_ok=True)
                    Path(self.d, self.FOLLOWS).touch()
                    self.gate = gate
                    calls = self.before(kind, old)
                    self.assertEqual(self.exists(self.FOLLOWS), waits)
                    self.assertEqual("conflict-stop arx-gate.service" in calls, not waits)

    def test_la_que_no_sigue_adelante_deja_lo_pendiente_como_estaba(self):
        for kind, old in (("deb", "0.1.3~rc1"), ("rpm", "0.1.3-0.rc1.1")):
            for pending in (True, False):
                with self.subTest(kind=kind, pending=pending):
                    self.before(kind, old)
                    if not pending:
                        os.unlink(os.path.join(self.d, self.FOLLOWS))
                    self.put("arx.service.state", "active")
                    self.put("verdict.rc", "3")
                    text, args = (deb_script("preinst"), ("upgrade", old)) if kind == "deb" else (rpm_scriptlet("pre", "post"), ("2",))
                    r, _calls = self.run_script(text, *args)
                    self.assertEqual((r.returncode, self.exists(self.FOLLOWS)), (1, pending), r.stderr)
                    os.unlink(os.path.join(self.fake, "verdict.rc"))


class LoQueContestariaElGate(unittest.TestCase):
    """gate_would_stay dice lo mismo que decide el gate con lo suyo."""

    @contextlib.contextmanager
    def asked(self, on, answers=True, **status):
        with mock.patch.object(selfprotect, "ask_gate", lambda *a, **k: status if answers else None), \
                mock.patch.object(config, "load_config", lambda *a, **k: {"protect": {"enabled": on}}):
            yield

    def test_la_autoproteccion_quitada(self):
        with mock.patch.object(selfprotect, "package_transaction", lambda *a: False):
            for on, answers, unvouched, leaves in ((False, True, [], True), (False, True, ["protect.enabled"], False),
                                                   (False, False, [], False), (True, True, [], False)):
                with self.subTest(on=on, answers=answers, unvouched=unvouched), \
                        self.asked(on, answers, ok=True, config_unvouched=unvouched):
                    self.assertEqual(selfprotect.gate_would_stay("/nonexistent") is None, leaves)

    def test_como_decide_el(self):
        with tempfile.TemporaryDirectory() as d:
            mark = os.path.join(d, "follows")
            for age in (None, 0, 200, 290, 4000):
                for tx in (True, False):
                    for window in (True, False):
                        if age is None:
                            Path(mark).unlink(missing_ok=True)
                        else:
                            Path(mark).touch()
                            os.utime(mark, (time.time() - age,) * 2)
                        k = mock.Mock(unlocked_until=time.time() + 60 if window else 0, permits=None, _reseal=None,
                                      package_stop_until=0 if age is None else
                                      time.monotonic() + selfprotect.PACKAGE_STOP_S - age)
                        with self.subTest(age=age, tx=tx, window=window), \
                                mock.patch.object(selfprotect, "package_transaction", lambda *a: tx), \
                                self.asked(True, unlocked_until=k.unlocked_until):
                            p = selfprotect.GateStopPolicy(k, {"protect": {"enabled": True}})
                            p.shutdown = lambda: False
                            stays, leaves = selfprotect.gate_would_stay(mark), p.decide()
                            self.assertEqual(stays is None, window or (tx and age in (0, 200)), stays)
                            if stays is None:                     # lo que se le pide, lo acepta; con margen de plazo
                                self.assertIsNotNone(leaves)


class ConstaEnElConjunto(unittest.TestCase):
    """La espera del guion del paquete, con un reloj de mentira."""

    def setUp(self):
        self.t, self.known = 0.0, None
        self.at = lambda t: ("active", 500, 10, True)              # (estado, pid, comienzo, ¿consta?)
        for obj, name, new in ((selfprotect.time, "monotonic", lambda: self.t), (selfprotect.time, "sleep", self.sleep),
                               (selfprotect, "_systemd_show", lambda u, p, **k: {"ActiveState": self.at(self.t)[0],
                                                                                "MainPID": str(self.at(self.t)[1])}),
                               (selfprotect, "_stat", lambda p: (1, self.at(self.t)[2]) if p else None),
                               (bpflsm, "secret_sets", lambda: ["/s"]), (bpflsm, "obj_get", lambda *a: 7),
                               (bpflsm, "map_items", self.items), (selfprotect.os, "close", lambda fd: None)):
            p = mock.patch.object(obj, name, new)
            p.start()
            self.addCleanup(p.stop)

    def sleep(self, s):
        self.t += s

    def items(self, fd, *a):
        _state, pid, start, known = self.at(self.t)
        got = {bpflsm.who_key(pid, self.role, start): b"\0" * 4} if known else {}
        if self.gate(self.t):                                     # el mismo pid vale: el papel es otro
            got[bpflsm.who_key(pid, bpflsm.ROLE_GATE, start)] = b"\0" * 4
        return got

    role = bpflsm.ROLE_GUARD
    gate = staticmethod(lambda t: True)

    def wait(self, unit="arx.service"):
        self.t = 0.0
        return selfprotect.wait_registered(unit)

    def test_el_que_consta(self):
        self.assertIsNone(self.wait())
        self.assertLess(self.t, 10)
        self.gate = lambda t: False
        self.assertIn("not registered", self.wait("arx-gate.service"))       # con su papel, no con otro
        self.role = bpflsm.ROLE_GATE
        self.assertIsNone(self.wait("arx-gate.service"))

    def test_el_que_tarda(self):
        self.at = lambda t: ("active", 500, 10, t >= 40)
        self.assertIsNone(self.wait())
        self.assertGreaterEqual(self.t, 40)

    def test_el_que_no_llega_a_constar(self):
        self.at = lambda t: ("active", 500, 10, False)
        self.assertIn("not registered", self.wait())
        self.assertLess(self.t, selfprotect.REGISTERED_WAIT_S + 5)

    def test_el_gate_que_no_consta_no_puede_apuntar_a_nadie(self):
        self.at, self.gate = (lambda t: ("active", 500, 10, False)), (lambda t: False)
        self.assertEqual(self.wait(), selfprotect.NOT_HELD)
        self.assertLess(self.t, 20)
        self.gate = lambda t: int(t) % 6 != 0                        # una lectura que falla de vez en cuando no lo dice
        self.assertIn("not registered in the set", self.wait())
        self.assertGreaterEqual(self.t, selfprotect.REGISTERED_WAIT_S)
        self.gate = lambda t: False                                  # el guardián que no sigue en marcha, como siempre
        self.at = lambda t: ("active", 500, int(t) // 3, False)
        self.assertNotIn(self.wait(), (None, selfprotect.NOT_HELD))

    def test_solo_en_marcha(self):
        self.at, self.gate = (lambda t: ("active", 500, 10, False)), (lambda t: False)
        self.t = 0.0
        self.assertIsNone(selfprotect.wait_registered("arx-gate.service", in_set=False))

    def test_el_que_se_cae(self):
        self.at = lambda t: ("active", 500, 10, True) if t < 2 else ("failed", 0, 0, False)
        self.assertEqual(self.wait(), "arx.service: failed")
        self.assertLess(self.t, 20)                                          # no se espera hasta el tope

    def test_el_que_se_relanza_una_y_otra_vez(self):
        self.at = lambda t: ("active", 500 + int(t) // 3, 10, True) if int(t) % 3 else ("activating", 0, 0, False)
        self.assertIsNotNone(self.wait())
        self.at = lambda t: ("active", 500, int(t) // 3, True)                # el mismo número, otro proceso
        self.assertIsNotNone(self.wait())

    def test_sin_conjunto_basta_con_que_siga_en_marcha(self):
        self.at = lambda t: ("active", 500, 10, False)
        with mock.patch.object(bpflsm, "secret_sets", lambda: []):
            self.assertIsNone(self.wait())

    def test_el_conjunto_que_no_se_puede_leer_no_vale(self):
        def broken(*a):
            raise OSError(1, "x")
        self.at = lambda t: ("active", 500, 10, False)               # ni el suyo ni el del gate: no se da por registrado
        for name in ("obj_get", "map_items"):
            with self.subTest(name), mock.patch.object(bpflsm, name, broken):
                self.assertIn("pid 500), not registered", self.wait())


class ElArchivoConElQueArranco(unittest.TestCase):
    """El gate puede seguir en marcha con /usr/lib/arx/arx.pyz ya cambiado: importa de aquel con el que arrancó."""

    PROGRAM = """import os, sys
sys.path.insert(0, sys.argv[1])
from arx.modules import gaterelay
print(gaterelay.hold_archive() if sys.argv[2] == "hold" else "-", gaterelay.hold_archive() if sys.argv[2] == "hold" else "-")
if sys.argv[3:]:
    os.rename(sys.argv[3], sys.argv[1])
try:
    from arx.modules import late
    print(late.WHO)
except ImportError as e:
    print(type(e).__name__)
"""

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.d = Path(d.name)

    def pyz(self, name, who, extra=""):
        import zipfile
        src = Path(selfprotect.__file__).with_name("gaterelay.py").read_text(encoding="utf-8")
        with zipfile.ZipFile(self.d / name, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("arx/__init__.py", extra)
            z.writestr("arx/modules/__init__.py", "")
            z.writestr("arx/modules/gaterelay.py", src)
            z.writestr("arx/modules/late.py", f"WHO = {who!r}\n")
        return str(self.d / name)

    def run_it(self, *args):
        import subprocess
        got = subprocess.run([sys.executable, "-I", "-S", "-c", self.PROGRAM, *args], capture_output=True, text=True,
                             timeout=60)
        self.assertEqual(got.returncode, 0, got.stderr)
        return got.stdout.split()

    def test_importa_del_suyo_con_el_paquete_ya_cambiado(self):
        old, new = self.pyz("a.pyz", "antes"), self.pyz("b.pyz", "nuevo", extra="# " + "x1y2" * 900)
        self.assertEqual(self.run_it(old, "hold", new), ["True", "True", "antes"])
        old, new = self.pyz("a.pyz", "antes"), self.pyz("b.pyz", "nuevo", extra="# " + "x1y2" * 900)
        self.assertEqual(self.run_it(old, "no", new)[-1], "ZipImportError")   # sin sujetarlo no lo encuentra

    def test_sin_cambiarlo_todo_igual(self):
        self.assertEqual(self.run_it(self.pyz("a.pyz", "antes"), "hold"), ["True", "True", "antes"])

    def test_si_ya_no_es_el_que_leyo_no_lo_sujeta(self):
        from arx.modules import gaterelay
        import zipimport
        loader = zipimport.zipimporter(self.pyz("a.pyz", "antes"))
        os.replace(self.pyz("b.pyz", "nuevo", extra="# otro"), self.d / "a.pyz")
        read = zipimport._get_data
        self.assertFalse(gaterelay.hold_archive(loader))
        self.assertIs(zipimport._get_data, read)
        self.assertFalse(gaterelay.hold_archive(object()))      # desde el código fuente, nada que sujetar

    def test_el_gate_lo_hace_al_arrancar(self):
        from arx.modules import gate, gate_cli, gaterelay, sysctls
        seen = []
        with mock.patch.object(gaterelay, "hold_archive", lambda: seen.append("archivo")), \
                mock.patch.dict(selfprotect._in_force_cache, {"told": False}), \
                mock.patch.object(sysctls, "keep", lambda: seen.append(selfprotect._in_force_cache["told"])), \
                mock.patch.object(gate, "run_service", lambda: seen.append("gate") or 0):
            self.assertEqual(gate_cli.run(SimpleNamespace(gate_cmd="run")), 0)
        self.assertEqual(seen, ["archivo", True, "gate"], "sabe que es él quien arranca antes de leer la configuración")


class ElPermisoConElGateDeAntes(unittest.TestCase):
    def refused(self, check, status):
        from arx import accounts
        from arx.modules import upgrade_permit as up
        asked = []
        with mock.patch.object(selfprotect, "ask_relaying", lambda r, **k: asked.append(r["op"]) or check), \
                mock.patch.object(selfprotect, "ask_gate", lambda r, **k: status), \
                mock.patch.object(up, "_record", lambda *a, **k: None), mock.patch.object(up, "_say", lambda *a: None), \
                mock.patch.object(accounts, "governs_mark", lambda: True), \
                mock.patch.object(up, "left_permit", lambda *a: None):
            return up.check("remove")

    def test_se_niega_y_dice_como_acabar(self):
        ok, why = self.refused(None, {"ok": True})
        self.assertFalse(ok)
        self.assertIn("arx protect unlock && sudo systemctl restart arx-gate", why)
        ok, why = self.refused(None, None)                      # no contesta a nada: eso es otra cosa
        self.assertFalse(ok)
        self.assertNotIn("protect unlock", why)


class LoQueSeCuentaMientrasSigueElGateDeAntes(Unidades):
    """Al actualizar, el guardián nuevo cuenta lo que apunta un gate que todavía es el de la versión anterior."""

    RAW = "ExecStart={ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 /usr/lib/arx/arx.pyz guard ; status=0/0 }"

    def told(self, execs, dropins=(), foreign=(), shown=True):
        e = {"at": 1.0, "action": "self_unit_foreign", "unit": "arx.service", "dropins": list(dropins), "execs": execs}
        with mock.patch.object(selfprotect, "_systemd_show", lambda u, p: {"ExecStart": "x"} if shown else {}), \
                mock.patch.object(selfprotect, "unit_foreign", lambda *a, **k: ([], list(foreign))):
            return selfprotect.findings([e])

    def test_las_ordenes_que_son_de_arx_no_se_cuentan(self):
        self.assertEqual(self.told([self.RAW]), [])

    def test_las_que_no_lo_son_si(self):
        self.assertEqual([f["sev"] for f in self.told([self.RAW], foreign=["ExecStart=/tmp/x"])], ["crit"])
        self.assertEqual([f["sev"] for f in self.told(["ExecReload=/bin/sleep infinity"])], ["crit"])
        self.assertEqual([f["sev"] for f in self.told([self.RAW, "ExecReload=/bin/sleep infinity"])], ["crit"])
        self.assertEqual([f["sev"] for f in self.told([self.RAW], shown=False)], ["crit"])   # no se sabe: se cuenta

    def test_el_fichero_ajeno_se_cuenta_igual(self):
        got = self.told([self.RAW], dropins=["/etc/systemd/system/arx.service.d/x.conf"])
        self.assertEqual([f["sev"] for f in got], ["high"])
        self.assertNotIn("argv[]", str(got))

    def test_la_memoria_que_mira_el_propio_guardian(self):
        from arx.modules import kguard
        e = {"at": 1.0, "action": "kcover", "hook": "ptrace", "denied": False, "loginuid": None, "comm": "python3", "comm2": "sudo",
             "pid": os.getpid(), "start": 77, "a": 5605, "uid": 0, "exe": "/tmp/x", "n": 1}
        with mock.patch.object(selfprotect, "_stat", lambda pid: (1, 77)):
            self.assertEqual(kguard.findings([dict(e)]), [])
            self.assertEqual(len(kguard.findings([{**e, "start": 78}])), 1)          # el mismo número, otro proceso
            self.assertEqual(len(kguard.findings([{**e, "pid": os.getpid() + 1}])), 1)


if __name__ == "__main__":
    unittest.main()
