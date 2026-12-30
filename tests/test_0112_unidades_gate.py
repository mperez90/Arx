"""0.1.2 · qué unidades de systemd conoce Arx (knownunits): cómo se juzgan sus ficheros, cuándo valen las que arrancan y
qué se dice de las que no.

systemd, el gestor de paquetes y los mapas del núcleo son de mentira; los ficheros y el árbol de cgroups, carpetas de prueba.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path[:0] = [os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"),
                os.path.dirname(os.path.abspath(__file__))]

from arx import sdbus  # noqa: E402
from arx.modules import events, kguard, knownunits as ku, kshield, modguard, selfprotect, unitprogs  # noqa: E402
from test_0112_cuentas_gate import _Gate  # noqa: E402

FOREVER = ku.FOREVER
SERVICE = "[Unit]\nDescription=prueba\n[Service]\nExecStart=/usr/bin/agente\n"


class Clock:
    """El reloj de verdad, que además se puede adelantar."""

    def __init__(self):
        self.skew = 0.0

    def monotonic(self):
        return time.monotonic() + self.skew

    def time_ns(self):
        return time.time_ns() + int(self.skew * 1e9)

    def boottime_ns(self):
        return int(self.monotonic() * 1e9)

    sleep = staticmethod(lambda s: None)


class Homes:
    def __init__(self, kept=None):
        self.units, self.live, self.reused, self.asked = dict(kept or {}), set(), bool(kept), 0

    def know(self, cg, until=0, since=0):
        self.units[cg] = (until, since)

    def forget(self, cg):
        self.units.pop(cg, None)

    def known(self):
        return dict(self.units)

    def used(self):
        return set(self.live)

    def executors(self):
        self.asked += 1


class Gate(unittest.TestCase):
    """Un servidor: su carpeta de unidades, su árbol de cgroups y lo que contesta systemd."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = os.path.realpath(tmp.name)
        self.etc, self.lib, self.run, self.cg = (f"{self.dir}/{d}" for d in ("etc", "lib", "run", "cg"))
        for d in (self.etc, self.lib, self.run, f"{self.cg}/system.slice"):
            os.makedirs(d)
        self.clock, self.homes, self.told = Clock(), Homes(), []
        self.shown, self.owned, self.busy, self.state, self.read = {}, {}, False, "active", None
        self.started, self.asks = [], 0
        for p in (mock.patch.object(ku, "time", self.clock), mock.patch.object(kshield, "boottime_ns", self.clock.boottime_ns),
                  mock.patch.object(ku, "ROOT", self.cg), mock.patch.object(ku, "packages", self.packages),
                  mock.patch.object(ku, "RUNTIME", self.run), mock.patch.object(ku, "LISTERS", ()),
                  mock.patch.object(sdbus, "show_many", self.show_many), mock.patch.object(sdbus, "show", self.show),
                  mock.patch.object(sdbus, "start_unit", lambda u: self.started.append(u) or True),
                  mock.patch.object(sdbus, "manager_property", self.manager),
                  mock.patch("arx.modules.unithome.EXECUTORS", ())):
            p.start()
            self.addCleanup(p.stop)
        self.g = self.gate()

    def gate(self, homes=None, heard=True):
        g = ku.Units(homes or self.homes, lambda what, **kw: self.told.append((what, kw)))
        g.heard = heard
        return g

    # lo que contestan los demás
    def packages(self, paths):
        out = {}
        for p in paths:
            want = self.owned.get(p)
            out[p] = (None, "pending") if self.busy else (False, "unpackaged") if want is None else \
                (True, "") if want == self.sum(p) else (False, "changed")
        return out

    def show_many(self, names, props):
        self.asks += 1
        return None if self.shown is None else {n: dict(self.shown[n]) for n in names if n in self.shown}

    def show(self, name, props):
        return {"ActiveState": self.state}

    def manager(self, name):
        return {"UnitsLoadTimestampMonotonic": self.read and int(self.read * 1e6),
                "UnitsLoadStartTimestampMonotonic": 1}.get(name)

    @staticmethod
    def sum(path):
        with open(path, "rb") as f:
            return hashlib.md5(f.read()).hexdigest()

    # lo que pasa en el servidor
    def write(self, path, text):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path + ".new", "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        os.replace(path + ".new", path)
        self.clock.skew += 1
        return path

    def unit(self, name, text=SERVICE, where=None, own=True, drops=(), **more):
        """Una unidad, tal como systemd la tiene leída; de su paquete, si `own`."""
        path = self.write(f"{where or self.lib}/{name}", text)
        if own:
            self.owned[path] = self.sum(path)
        self.shown[name] = {"FragmentPath": path, "DropInPaths": " ".join(drops), "SourcePath": "", "Transient": "no",
                            "NeedDaemonReload": "no", "DelegateSubgroup": "", **more}
        return path

    def reload(self):
        self.clock.skew += 1
        self.read = self.clock.monotonic()
        self.clock.skew += 1

    def starts(self, name, sub=""):
        """systemd crea el cgroup de la unidad y avisa inotify. Devuelve su id."""
        rel = f"system.slice/{name}{sub and '/' + sub}"
        os.makedirs(f"{self.cg}/{rel}", exist_ok=True)
        parent, _, leaf = rel.rpartition("/")
        ino = os.stat(f"{self.cg}/{rel}").st_ino
        self.g._born(parent, leaf, ino)
        return ino

    def turn(self, after=0.0):
        self.clock.skew += after
        self.g.turn()

    def verdict(self, name):
        u = self.g.units[name]
        return u.ok, u.why


class WhereItWatches(Gate):
    """La carpeta del árbol de cgroups que se vigila."""

    def test_the_copy_the_open_root_or_the_test_tree(self):
        from arx.modules import selfprotect as sp
        unified = f"{sp.CGROUP_ROOT}/unified"
        self.assertEqual(self.g._cg_base(), self.cg)
        for tree, root, want in (("/proc/self/fd/7", unified, "/proc/self/fd/7"), (sp._NO_TREE, unified, unified),
                                 (sp._NO_TREE, sp.CGROUP_ROOT, sp.CGROUP_ROOT), (sp._NO_TREE, None, sp.CGROUP_ROOT)):
            with mock.patch.object(ku, "ROOT", sp.CGROUP_ROOT), mock.patch.object(sp, "cg_tree_dir", lambda tree=tree: tree), \
                    mock.patch.object(sp, "_cg_root", lambda root=root: root and types.SimpleNamespace(path=root)):
                self.assertEqual(self.g._cg_base(), want)


class Judged(Gate):
    """Qué ficheros hacen conocida a una unidad."""

    def judged(self, name, **kw):
        self.unit(name, **kw)
        self.reload()
        cg = self.starts(name)
        self.turn()
        return cg, self.verdict(name)

    def test_the_unit_of_a_package_is_known(self):
        cg, got = self.judged("agente.service")
        self.assertEqual((got, self.homes.units), ((True, ""), {cg: (0, 0)}))

    def test_one_that_nobody_vouches_for_is_not(self):
        cg, got = self.judged("mia.service", where=self.etc, own=False)
        self.assertEqual((got, self.homes.units), ((False, "unpackaged"), {}))
        self.assertEqual(self.g.denied(cg), {"unit": "mia.service", "unit_why": "unpackaged",
                                             "unit_file": f"{self.etc}/mia.service"})

    def test_accepted_in_the_baseline_is_known_at_once(self):
        cg, _got = self.judged("mia.service", where=self.etc, own=False)
        path = f"{self.etc}/mia.service"
        self.g.told({path: hashlib.sha256(SERVICE.encode()).hexdigest()}, {})
        self.turn()
        self.assertEqual((self.verdict("mia.service"), self.homes.units), ((True, ""), {cg: (0, 0)}))
        self.g.told({path: "0" * 64}, {})                      # la base ya no dice eso: a la vuelta siguiente
        self.turn(ku.ALL_S + 1)
        self.assertEqual((self.verdict("mia.service"), self.homes.units), ((False, "unpackaged"), {}))

    def test_nobody_is_refused_before_the_guardian_speaks(self):
        self.g = self.gate(heard=False)
        cg, got = self.judged("mia.service", where=self.etc, own=False)
        self.assertEqual((got, self.g.ready), ((None, "pending"), False))
        self.g.told(None, {})
        self.turn()
        self.assertEqual(self.verdict("mia.service"), (None, "pending"))
        _cg, got = self.judged("run-r1.service", where=f"{self.run}/transient", own=False)
        self.assertEqual(got, (False, "transient"))            # de esta no hay nada que decir
        self.g.told({f"{self.etc}/mia.service": hashlib.sha256(SERVICE.encode()).hexdigest()}, {})
        self.turn()
        self.assertEqual((self.verdict("mia.service"), self.homes.units, self.g.ready), ((True, ""), {cg: (0, 0)}, True))

    def test_what_the_guardian_says_is_checked(self):
        self.g.told({"relativa": "0" * 64, "/corta": "abc", "/buena": "1" * 64}, "nada")
        self.g.turn()
        self.assertEqual((self.g.accepted, self.g.coming), ({"/buena": "1" * 64}, {}))
        self.g.told(None, {"/x": "2" * 32})
        self.g.turn()
        self.assertEqual((self.g.accepted, self.g.coming), ({"/buena": "1" * 64}, {"/x": "2" * 32}))

    def test_a_file_changed_after_its_package_wrote_it(self):
        self.unit("agente.service")
        self.write(f"{self.lib}/agente.service", SERVICE + "ExecStartPre=/tmp/x\n")
        self.reload()
        self.starts("agente.service")
        self.turn()
        self.assertEqual(self.verdict("agente.service"), (False, "changed"))

    def test_every_drop_in_counts_except_what_runs_no_code(self):
        limits = self.write(f"{self.etc}/a.service.d/topes.conf", "[Service]\nMemoryMax=1G\nCPUQuota=20%\n")
        _cg, got = self.judged("a.service", drops=(limits,))
        self.assertEqual(got, (True, ""))
        code = self.write(f"{self.etc}/b.service.d/antes.conf", "[Service]\nExecStartPre=/usr/local/bin/x\n")
        _cg, got = self.judged("b.service", drops=(code,))
        self.assertEqual(got, (False, "unpackaged"))
        self.assertEqual(self.g.units["b.service"].file, code)

    def test_one_started_on_the_fly(self):
        _cg, got = self.judged("run-r1.service", where=f"{self.run}/transient", own=True, Transient="yes")
        self.assertEqual(got, (False, "transient"))
        _cg, got = self.judged("run-r2.service", where=f"{self.run}/transient", own=False)
        self.assertEqual(got, (False, "transient"))
        self.shown["run-p1.scope"] = {}
        self.g._born("system.slice", "run-p1.scope", 99)       # un scope no lo arranca el PID 1
        self.assertNotIn("run-p1.scope", self.g.units)

    def test_one_with_no_file(self):
        self.shown["nada.service"] = {"FragmentPath": "", "DropInPaths": ""}
        self.starts("nada.service")
        self.turn()
        self.assertEqual(self.verdict("nada.service"), (False, "gone"))

    def test_mounts_are_not_code(self):
        with mock.patch.object(ku, "signature", lambda p: (1, 1, 1, 1, 1)), \
                mock.patch.object(ku, "_bytes", lambda p: b"[Mount]\nWhat=/dev/sda2\nWhere=/datos\nType=ext4\n"):
            self.assertEqual(ku.look(["/run/systemd/generator/datos.mount"], {}, {}),
                             {"/run/systemd/generator/datos.mount": (True, "")})
            self.assertEqual(ku.look(["/run/x/datos.service"], {}, {})["/run/x/datos.service"][0], False)

    def test_the_wrapper_of_an_init_script(self):
        text = ("[Unit]\nSourcePath=/etc/init.d/viejo\n[Service]\nType=forking\nRemainAfterExit=yes\nGuessMainPID=no\n"
                "ExecStart=/etc/init.d/viejo start\nExecStop=/etc/init.d/viejo stop\n")
        self.assertEqual(ku._script_of(text), "/etc/init.d/viejo")
        for other in ("ExecStartPre=/tmp/x\n", "ExecStart=/etc/init.d/otro start\n", "Environment=LD_PRELOAD=/tmp/x.so\n",
                      "User=ana\nExecReload=/bin/sh -c x\n"):
            self.assertIsNone(ku._script_of(text + other), other)
        path = self.write(f"{self.run}/generator.late/viejo.service", text)
        with mock.patch.object(ku, "packages", lambda ps: {p: (p == "/etc/init.d/viejo", "") for p in ps}), \
                mock.patch.object(ku, "_bytes", lambda p: text.encode()):
            self.assertEqual(ku.look(["/run/systemd/generator.late/viejo.service"], {}, {}),
                             {"/run/systemd/generator.late/viejo.service": (False, "runtime")})
            with mock.patch.object(ku, "RUNTIME", "/run/systemd"):
                self.assertEqual(ku.look(["/run/systemd/generator.late/viejo.service", "/run/systemd/system/viejo.service"],
                                         {}, {}), {"/run/systemd/generator.late/viejo.service": (True, ""),
                                                   "/run/systemd/system/viejo.service": (False, "runtime")})
        self.assertTrue(os.path.exists(path))

    def test_arxs_own_units_by_what_arx_put_in_them(self):
        self.unit("arx.service", own=False)
        self.reload()
        self.starts("arx.service")
        for code, want in (([], (True, "")), (["ExecStart=/tmp/x"], (False, "changed"))):
            with mock.patch.object(selfprotect, "_unit_code", lambda u, c=code: c):
                self.g.units["arx.service"].due = 0.0
                self.turn()
            self.assertEqual(self.verdict("arx.service"), want)

    def test_the_program_that_prepares_every_service(self):
        ex = self.write(f"{self.dir}/systemd-executor", "x")
        with mock.patch("arx.modules.unithome.EXECUTORS", (ex,)):
            _cg, got = self.judged("agente.service")
            self.assertEqual((got, self.g.units["agente.service"].file), ((None, "pending"), "systemd-executor"))
            self.g.told(None, {ex: self.sum(ex)})              # lo trae el .deb que se está instalando
            self.turn(60)
            self.assertEqual(self.verdict("agente.service"), (True, ""))
            self.g.coming, self.g.executor = {}, None
            self.owned[ex] = self.sum(ex)
            self.assertTrue(self.g._executor())
            self.write(ex, "otro")
            self.assertFalse(self.g._executor())


class WhatItKeeps(Gate):
    """Lo que se recuerda de lo que ya no corre, y lo que sigue valiendo mientras no se puede preguntar."""

    def test_the_names_of_what_runs_are_never_dropped(self):
        self.unit("agente.service")
        self.reload()
        cg = self.starts("agente.service")
        self.turn()
        self.g.names.update({10**9 + i: f"x{i}.service" for i in range(ku.NAMES_MAX)})
        self.turn(ku.ROUND_S + 1)
        self.assertEqual((self.g.names.get(cg), len(self.g.names)), ("agente.service", ku.NAMES_MAX))

    def test_one_per_connection_does_not_pile_up(self):
        names = [f"sshd@{i}-10.0.0.1:22-10.0.0.2:{4000 + i}.service" for i in range(ku.IDLE_MAX + 40)]
        self.unit("sshd@.service")
        self.unit("agente.service")
        for n in names:
            self.shown[n] = dict(self.shown["sshd@.service"])
        self.reload()
        for n in ("agente.service", *names):
            self.starts(n)
        self.turn()
        self.assertEqual(self.verdict(names[0]), (True, ""))
        for n in ("agente.service", *names[:-1]):
            os.rmdir(f"{self.cg}/system.slice/{n}")
        self.turn(ku.ROUND_S + 1)
        left = {n for n in self.g.units if n.startswith("sshd@")}
        self.assertEqual(left, set(names[-ku.IDLE_MAX - 1:]))          # la que corre y las últimas que corrieron
        self.assertIn("agente.service", self.g.units)                 # una sin plantilla sigue lista para volver a arrancar

    def test_what_was_checked_is_still_good_while_dpkg_works(self):
        path = self.unit("agente.service")
        self.reload()
        self.starts("agente.service")
        self.turn()
        self.busy = True
        self.reload()
        self.g._reloading()
        self.turn()
        self.assertEqual(self.verdict("agente.service"), (True, ""))
        os.rename(f"{self.cg}/system.slice/agente.service", f"{self.cg}/anterior")
        self.assertEqual(self.homes.units[self.starts("agente.service")], (0, 0))
        self.write(path, SERVICE + "ExecStartPre=/tmp/x\n")           # con otro contenido, se espera
        self.reload()
        self.g._reloading()
        self.turn()
        self.assertEqual(self.verdict("agente.service"), (None, "pending"))

    def test_a_file_written_with_the_clock_ahead(self):
        now = self.clock.monotonic()
        ahead = time.time_ns() + 3600 * 10**9
        self.assertLessEqual(now, ku._changed([(1, 1, 1, ahead, ahead)]))
        self.assertLessEqual(ku._changed([(1, 1, 1, ahead, ahead)]), self.clock.monotonic())
        self.assertAlmostEqual(ku._changed([(1, 1, 1, 0, self.clock.time_ns() - 5 * 10**9)]), self.clock.monotonic() - 5, delta=1)


class Generated(Gate):
    """Las que escribe un generador al arrancar."""
    HEAD = "# Automatically generated by cifra-generator\n[Unit]\nSourcePath=/etc/crypttab\n[Service]\nType=oneshot\nTimeoutSec=0\n"

    def setUp(self):
        super().setUp()
        self.gen, self.prog, self.other = (self.write(f"{self.dir}/{n}", t) for n, t in (
            ("gens/cifra-generator", "x"), ("cifra", "programa"), ("otro", "programa")))
        self.write(self.gen, f"\x7fELF…ExecStart={self.prog} attach…/usr/bin/sh")
        for p in (self.gen, self.prog, self.other):
            self.owned[p] = self.sum(p)
        p = mock.patch.object(ku, "GENERATORS", (f"{self.dir}/etc-gens", f"{self.dir}/gens"))
        p.start()
        self.addCleanup(p.stop)

    def got(self, rest, head=HEAD, where="generator"):
        path, text = f"/run/systemd/{where}/disco.service", (head + rest).encode()
        with mock.patch.object(ku, "RUNTIME", "/run/systemd"), mock.patch.object(ku, "_bytes", lambda p: text):
            return ku.look([path], {}, {})[path]

    def test_only_what_its_generator_launches(self):
        good = f"ExecStart={self.prog} attach a b\nExecStop=-{self.prog} detach a\n"
        self.assertEqual(self.got(good), (True, ""))
        for rest, kw in ((good, {"head": self.HEAD.replace("cifra-", "nada-")}), (good, {"head": self.HEAD.partition("\n")[2]}),
                         (good, {"where": "system"}), (good + f"ExecStartPre={self.other}\n", {}),
                         (good + "ExecStartPre=/usr/bin/sh -c x\n", {}), (good + "Environment=LD_PRELOAD=/tmp/x.so\n", {}),
                         (good + "RootDirectory=/tmp/x\n", {}), (good + "ExecStartPre=cifra\n", {}), ("", {})):
            self.assertEqual(self.got(rest, **kw), (False, "runtime"), (rest, kw))

    def test_the_generator_and_the_program_are_checked(self):
        good = f"ExecStart={self.prog} attach a b\n"
        self.busy = True
        self.assertEqual(self.got(good), (None, "pending"))
        self.busy = False
        for p in (self.gen, self.prog):
            with mock.patch.dict(self.owned, {p: "0"}):
                self.assertEqual(self.got(good), (False, "runtime"))
        self.write(f"{self.dir}/etc-gens/cifra-generator", self.prog)          # el que manda es otro
        self.assertEqual(self.got(good), (False, "runtime"))


class Order(Gate):
    """Cuándo vale lo que arranca: antes y después de un cambio, de que systemd lo lea y de que Arx lo compruebe."""

    def installed(self, name="agente.service", **kw):
        path = self.unit(name, **kw)
        self.reload()
        return path

    def at(self):
        self.clock.skew += 1
        t = self.clock.boottime_ns()
        self.clock.skew += 1
        return t

    def allowed(self, cg, launch):
        """Lo que decide el núcleo (unithome.placed)."""
        got = self.homes.units.get(cg)
        return got is not None and (launch <= got[0] or launch >= got[1])

    def test_a_known_unit_is_in_the_kernel_when_its_cgroup_is_born(self):
        self.installed()
        cg = self.starts("agente.service")
        self.turn()
        os.rmdir(f"{self.cg}/system.slice/agente.service")
        asks = self.asks
        new = self.starts("agente.service")                    # la vez siguiente: en el acto, sin preguntar nada
        self.assertEqual((self.homes.units[new], self.asks), ((0, 0), asks))
        self.assertIn(cg, self.homes.units)

    def test_a_package_that_installs_a_service_comes_before_its_first_start(self):
        self.g.arm()
        self.g.told(None, {f"{self.lib}/falco.service": hashlib.md5(SERVICE.encode()).hexdigest()})
        self.unit("falco.service", own=False)                  # dpkg lo pone; su base aún no lo dice
        self.g._touched("falco.service")
        self.busy = True
        self.reload()                                          # y su postinst pide releer
        self.g._reloading()
        self.turn()
        self.assertEqual(self.verdict("falco.service"), (True, ""))
        cg = self.starts("falco.service")
        self.assertTrue(self.allowed(cg, self.at()))
        self.assertEqual(self.told, [])

    def test_the_race_it_starts_before_arx_knows(self):
        self.busy = True
        self.unit("falco.service")
        self.g._touched("falco.service")
        self.reload()
        cg = self.starts("falco.service")
        launch = self.at()
        self.turn()
        self.assertEqual((self.verdict("falco.service"), self.allowed(cg, launch)), ((None, "pending"), False))
        self.assertEqual(self.g.denied(cg)["unit_why"], "pending")
        self.assertGreater(self.g._wait(), 0)
        self.busy, self.state = False, "failed"                # termina la transacción, y por la negativa terminó él
        self.g.denied(cg)
        self.turn()                                            # se mira en el acto, no a la vuelta siguiente
        self.assertTrue(self.allowed(cg, launch))
        self.assertEqual((self.started, self.told), (["falco.service"],
                                                     [("self_unit_known", {"unit": "falco.service", "started": True})]))
        self.g.denied(cg)
        self.turn()
        self.assertEqual(len(self.started), 1)                 # una vez: no en bucle
        self.turn(ku.RESTART_EVERY_S)
        self.g.denied(cg)
        self.state = "active"
        self.turn()
        self.assertEqual((self.started, self.told[-1][1]["started"]), (["falco.service"], False))

    def test_a_late_answer_starts_nothing(self):
        self.busy = True
        self.installed()
        cg = self.starts("agente.service")
        self.turn()
        self.g.denied(cg)
        self.turn()
        self.busy = False
        self.turn(ku.RESTART_S + 1)
        self.assertEqual((self.verdict("agente.service"), self.told), ((True, ""), []))

    def test_upgrading_a_package_leaves_the_running_one_alone(self):
        path = self.installed()
        cg = self.starts("agente.service")
        self.turn()
        old = self.at()
        self.write(path, SERVICE + "# 2\n")
        self.g._touched("agente.service")
        during = self.at()
        self.assertEqual((self.allowed(cg, old), self.allowed(cg, during)), (True, False))
        self.owned[path] = self.sum(path)
        self.turn()
        # el de antes y el de ahora, buenos: da igual cuál haya leído systemd
        self.assertEqual((self.homes.units[cg], self.verdict("agente.service")), ((0, 0), (True, "")))

    def test_a_bad_content_in_between(self):
        path = self.installed()
        cg = self.starts("agente.service")
        self.turn()
        before = self.at()
        good = open(path, encoding="utf-8", newline="\n").read()
        self.write(path, SERVICE + "ExecStartPre=/tmp/x\n")
        self.g._touched("agente.service")
        self.turn()
        self.assertEqual(self.verdict("agente.service"), (False, "changed"))
        self.reload()
        self.g._reloading()
        with_it = self.at()
        self.turn()
        self.assertEqual((self.allowed(cg, before), self.allowed(cg, with_it)), (True, False))
        self.write(path, good)                                 # se deja como estaba, sin que systemd lo lea
        self.g._touched("agente.service")
        self.turn()
        still = self.at()
        self.assertEqual((self.verdict("agente.service"), self.allowed(cg, still)), ((None, "reload"), False))
        self.reload()
        self.g._reloading()
        self.turn()
        after = self.at()
        self.assertEqual([self.allowed(cg, t) for t in (before, with_it, still, after)], [True, False, False, True])
        self.assertEqual([self.g.denied(cg, launch=t)["unit_why"] for t in (before, with_it, still, after, None)],
                         ["late", "before", "before", "late", "before"])
        self.g.news = [n for n in self.g.news if not n[2]]
        self.turn()
        self.assertEqual(self.told, [])                        # lo que arrancó con el otro no se vuelve a arrancar
        self.write(path, SERVICE + "ExecStartPre=/tmp/y\n")     # y otra vez: lo de entre medias sigue sin valer
        self.g._touched("agente.service")
        self.assertEqual([self.allowed(cg, t) for t in (before, with_it, after, self.at())], [True, False, False, False])

    def test_a_content_that_was_there_when_systemd_read_and_nobody_saw(self):
        path = self.installed()
        cg = self.starts("agente.service")
        self.turn()
        good = self.at()
        self.write(path, SERVICE + "ExecStartPre=/tmp/x\n")     # sin aviso (un montaje encima): se compara al releer
        self.reload()
        self.g._reloading()
        with_it = self.at()
        self.turn()
        self.assertEqual((self.verdict("agente.service")[0], self.allowed(cg, good), self.allowed(cg, with_it)),
                         (False, True, False))

    def test_a_change_seen_only_when_judging(self):
        path = self.installed()
        cg = self.starts("agente.service")
        self.turn()
        self.write(path, SERVICE + "ExecStartPre=/tmp/x\n")
        self.turn(ku.ALL_S + 1)
        self.assertEqual((self.verdict("agente.service")[0], self.allowed(cg, self.at())), (False, False))

    def test_a_changed_file_is_not_known_at_birth(self):
        path = self.installed()
        self.starts("agente.service")
        self.turn()
        self.write(path, SERVICE + "ExecStartPre=/tmp/x\n")
        os.rename(f"{self.cg}/system.slice/agente.service", f"{self.cg}/anterior")      # el siguiente, con otro número: el núcleo no los repite
        cg = self.starts("agente.service")
        self.assertNotIn(cg, self.homes.units)
        self.assertEqual(self.g.units["agente.service"].due, 0.0)
        self.turn()
        self.assertFalse(self.allowed(cg, self.at()))

    def test_accepting_what_is_already_running(self):
        path = self.installed("mia.service", where=self.etc, own=False)
        cg = self.starts("mia.service")
        launch = self.at()
        self.turn()
        self.g.told({path: hashlib.sha256(SERVICE.encode()).hexdigest()}, None)
        self.turn()
        self.assertTrue(self.allowed(cg, launch))

    def test_before_systemd_250_it_says_whether_it_needs_to_read_again(self):
        self.unit("a.service")
        self.read = None
        self.shown["a.service"]["NeedDaemonReload"] = "yes"
        self.starts("a.service")
        self.turn()
        self.assertEqual(self.verdict("a.service"), (None, "reload"))
        self.shown["a.service"]["NeedDaemonReload"] = "no"
        self.turn(60)
        self.assertEqual(self.verdict("a.service"), (True, ""))

    def test_the_processes_systemd_puts_in_a_folder_of_the_unit(self):
        self.installed("udevd.service", DelegateSubgroup="udev")
        top, sub, own = (self.starts("udevd.service", s) for s in ("", "udev", "suya"))
        self.turn()
        self.assertEqual(self.homes.units, {top: (0, 0), sub: (0, 0)})
        ctl, other = self.starts("udevd.service", ".control"), self.starts("udevd.service", "otra")
        self.assertEqual(self.homes.units, {top: (0, 0), sub: (0, 0), ctl: (0, 0)})     # las que crea el servicio, no
        self.assertEqual({self.g.names[i] for i in (own, other)}, {"udevd.service"})
        again = self.g._born("system.slice/udevd.service", "udev", 4343)
        self.assertEqual((again, self.homes.units[4343]), (None, (0, 0)))

    def test_a_full_map_does_not_stop_the_others(self):
        self.installed()
        with mock.patch.object(self.homes, "know", side_effect=OSError(7, "lleno")), \
                mock.patch("arx.modules.vitals.counted") as said:
            self.starts("agente.service")
            self.turn()
        self.assertEqual((said.call_count, self.verdict("agente.service")), (1, (True, "")))

    def test_other_units_with_the_same_files(self):
        path = self.installed("getty@.service")
        self.shown["getty@tty1.service"] = self.shown["getty@.service"]
        cg = self.starts("getty@tty1.service")
        self.turn()
        self.assertIn(cg, self.homes.units)
        self.write(path, SERVICE + "ExecStartPre=/tmp/x\n")
        self.g._touched("getty@.service")
        self.assertFalse(self.allowed(cg, self.at()))
        for what, unit, want in (("a.service", "a.service", 1), ("a@.service", "a@b.service", 1), ("a@.service", "a.service", 0),
                                 ("service", "a.service", 1), ("socket", "a.service", 0), ("a-.service", "a-b.service", 1),
                                 ("a-.service", "ab.service", 0), ("a-.socket", "a-b.service", 0), ("b.service", "a.service", 0)):
            self.assertEqual(ku.concerns(what, unit), bool(want), (what, unit))


class Thread(Gate):
    """El hilo: lo que vigila, cuándo mira y qué hereda de un gate anterior."""

    def test_what_was_already_running(self):
        for n in ("a.service", "b.service"):
            self.unit(n, DelegateSubgroup="udev" if n[0] == "b" else "")
            os.makedirs(f"{self.cg}/system.slice/{n}")
        os.makedirs(f"{self.cg}/system.slice/b.service/udev")
        os.makedirs(f"{self.cg}/system.slice/system-getty.slice/getty@tty1.service")
        os.makedirs(f"{self.cg}/user.slice/user-1000.slice/user@1000.service")
        self.shown["getty@tty1.service"] = {}
        self.reload()
        self.g.arm()
        self.assertEqual((sorted(self.g.units), self.g.ready), (["a.service", "b.service", "getty@tty1.service"], False))
        self.turn()
        self.assertEqual((len(self.homes.units), self.g.ready), (3, True))
        self.assertEqual(self.g.status(), {"known": 2, "unknown": [("getty@tty1.service", "gone", "")]})

    def test_ready_waits_for_what_is_running_but_not_forever(self):
        self.unit("a.service")
        self.shown["b.service"] = {}
        self.busy = True
        self.reload()
        self.starts("a.service")
        self.turn()
        self.assertFalse(self.g.ready)
        self.g._touched("b.service")                           # una que no corre no hace esperar
        self.busy = False
        self.turn(ku.SLOW_S)
        self.assertTrue(self.g.ready)
        g = self.g = self.gate()
        self.busy = True
        self.starts("a.service")
        self.turn()
        self.assertFalse(g.ready)
        self.turn(ku.FIRST_S)
        self.assertTrue(g.ready)

    def test_what_the_previous_gate_left(self):
        self.unit("a.service")
        self.reload()
        cg = self.starts("a.service")
        self.g = self.gate(Homes({cg: (50, 70), 5: (0, 0)}))
        self.assertTrue(self.g.ready)
        self.starts("a.service")
        self.turn()
        self.assertEqual(self.g.homes.units[cg], (50, 70))     # el intervalo que no valía sigue sin valer
        self.g = self.gate(Homes({cg: (50, FOREVER)}))
        self.starts("a.service")
        self.turn()
        until, since = self.g.homes.units[cg]
        self.assertEqual((until, since < self.clock.boottime_ns()), (50, True))

    def test_nothing_is_asked_twice_and_what_is_unknown_slows_down(self):
        self.unit("a.service")
        self.busy = True
        self.reload()
        self.starts("a.service")
        waits = []
        for _ in range(14):
            self.turn()
            waits.append(self.g.units["a.service"].due - self.clock.monotonic())
            self.clock.skew += waits[-1] + 0.001
        self.assertLess(waits[0], 0.06)
        self.assertGreater(waits[-1], ku.SLOW_S - 1)
        self.busy = False
        self.turn()
        asks = self.asks
        self.turn()
        self.assertEqual((self.asks, self.g.units["a.service"].due), (asks, None))

    def test_systemd_does_not_answer(self):
        self.unit("a.service")
        self.reload()
        self.starts("a.service")
        there, self.shown = self.shown, None
        self.turn()
        self.assertEqual(self.verdict("a.service"), (None, "pending"))
        self.shown = there
        self.turn(60)
        self.assertEqual(self.verdict("a.service"), (True, ""))

    def test_what_ended_leaves_the_kernel(self):
        self.unit("a.service")
        self.reload()
        cg, gone = self.starts("a.service"), 4242
        self.g._born("system.slice", "a.service", gone)
        self.homes.live = {gone}                               # algún proceso suyo sigue en otro cgroup
        self.turn()
        self.assertEqual(set(self.homes.units), {cg, gone})
        self.turn(ku.ROUND_S + 1)
        self.assertIn(gone, self.homes.units)
        self.homes.live = set()
        self.turn(ku.ROUND_S + 1)
        self.assertEqual(set(self.homes.units), {cg})
        self.assertEqual(self.g.denied(gone)["unit"], "a.service")      # su nombre se recuerda
        with mock.patch.object(selfprotect, "_cg_entries", side_effect=OSError):
            self.turn(ku.ROUND_S + 1)                          # sin el árbol, nada se da por ido
        self.assertEqual(set(self.homes.units), {cg})

    def test_the_notices_of_inotify(self):
        seen = []
        self.g.dirs = {1: ("cg", "system.slice"), 2: ("unit", self.lib), 3: ("drop", "a.service"), 4: ("run", ""),
                       5: ("exec", ""), 6: ("cg", "")}
        os.makedirs(f"{self.cg}/system.slice/a.service")

        def ev(wd, mask, name):
            raw = name.encode() + b"\0" * (16 - len(name) % 16)
            return struct.pack("iIII", wd, mask, 0, len(raw)) + raw
        with mock.patch.object(self.g, "_touched", lambda w: seen.append(("touched", w))), \
                mock.patch.object(self.g, "_reloading", lambda: seen.append("reload")), \
                mock.patch.object(self.g, "_watch", lambda *a: seen.append(("watch", a[0], a[2])) or True), \
                mock.patch.object(self.g, "_born", lambda p, n, i: seen.append((p, n, i))):
            data = b"".join((ev(1, events.IN_CREATE, "a.service"), ev(1, events.IN_CREATE, "ida.service"),
                             ev(2, events.IN_MOVED_TO, "b.service"), ev(2, events.IN_CREATE, "c.service.d"),
                             ev(3, events.IN_CLOSE_WRITE, "x.conf"), ev(3, events.IN_CLOSE_WRITE, "x.conf.tmp"),
                             ev(4, events.IN_CREATE, "generator"), ev(4, events.IN_CREATE, "otra"),
                             ev(5, events.IN_MOVED_TO, "systemd-executor"), ev(5, events.IN_MOVED_TO, "systemd")))
            self.assertFalse(self.g.handle(data))
        ino = os.stat(f"{self.cg}/system.slice/a.service").st_ino
        self.assertEqual(seen, [("system.slice", "a.service", ino), ("touched", "b.service"),
                                ("watch", f"{self.lib}/c.service.d", ("drop", "c.service")), ("touched", "c.service"),
                                ("touched", "a.service"), "reload"])
        self.assertEqual(self.homes.asked, 1)
        self.g.handle(ev(6, events.IN_IGNORED, ""))
        self.assertNotIn(6, self.g.dirs)
        self.assertTrue(self.g.handle(ev(-1, events.IN_Q_OVERFLOW, "")))       # se perdió algo: todo otra vez

    def test_names_systemd_escapes(self):
        self.unit("cgroup.service")
        self.reload()
        ino = self.starts("_cgroup.service")
        self.turn()
        self.assertEqual((self.g.names[ino], self.homes.units), ("cgroup.service", {ino: (0, 0)}))

    def test_stopping_leaves_the_maps_alone(self):
        self.g.stop()
        self.assertIsNone(self.g.homes)

    def test_the_tools_that_go_through_every_program(self):
        tool = self.write(f"{self.dir}/bpftool", "x")
        with mock.patch.object(ku, "LISTERS", (f"{self.dir}/bpft*", "/no/hay")), \
                mock.patch("arx.modules.unithome.exec_key", lambda p: p.encode()):
            self.g._find_tools()
            self.assertEqual(self.g.tools, frozenset())        # la de nadie
            self.owned[tool] = self.sum(tool)
            self.busy, self.g.tools_at = True, None
            self.g._find_tools()
            self.assertEqual((self.g.tools, self.g.tools_at), (frozenset(), None))
            self.busy = False
            self.g._find_tools()
            self.assertEqual(self.g.tools, {tool.encode()})
            with mock.patch.object(ku, "packages", side_effect=AssertionError("no cambió")):
                self.g._find_tools()


class Packages(unittest.TestCase):
    """packages(): de un paquete, sin cambios, y ese paquete, comprobado."""

    def ask(self, owners, intact=(), bad=(), unknown=(), backend="dpkg", busy=(None,), trust=None):
        from arx.modules import provenance
        busy = iter(busy)

        def own(paths):
            if owners is None:
                raise provenance.NoAnswer("x")
            return {p: owners.get(p) for p in paths}
        with mock.patch("arx.modules.pkgdb.owners", own), mock.patch("arx.modules.pkgdb.backend", lambda: backend), \
                mock.patch("arx.modules.pkgseal.dpkg_busy", lambda: next(busy, None)), \
                mock.patch.object(provenance, "intact", lambda p, pkg: p in intact), \
                mock.patch("arx.modules.kdumpid._conffile_ok", lambda p, pkg: p.startswith("/etc/ok")), \
                mock.patch("arx.modules.kdumpid.ids_of", lambda pkgs: {p: "1 x" for p in pkgs}), \
                mock.patch("arx.modules.kdumpid.trust", trust or (lambda ids, acc: ([p for p in ids if p in bad],
                                                                                   [p for p in ids if p in unknown]))):
            return ku.packages(["/a", "/a", "/etc/ok", "/c", "/d"])

    def test_who_vouches_for_each(self):
        owners = {"/a": "uno", "/etc/ok": "uno", "/c": "dos"}
        want = {"/a": (True, ""), "/etc/ok": (True, ""), "/c": (False, "changed"), "/d": (False, "unpackaged")}
        self.assertEqual(self.ask(owners, intact=("/a",)), want)
        self.assertEqual(self.ask(owners, intact=("/a",), backend="rpm", busy=("lock",)), want)
        self.assertEqual(self.ask(owners, intact=("/a", "/c"), bad=("uno",), unknown=("dos",)),
                         {"/a": (False, "unsigned"), "/etc/ok": (False, "unsigned"), "/c": (None, "pending"),
                          "/d": (False, "unpackaged")})

    def test_without_an_answer_nobody_is_accused(self):
        pending = dict.fromkeys(("/a", "/etc/ok", "/c", "/d"), (None, "pending"))
        self.assertEqual(self.ask(None), pending)
        self.assertEqual(self.ask({}, busy=("lock",)), pending)
        # una transacción que empezó mientras se miraba: lo bueno vale, lo demás no se sabe
        self.assertEqual(self.ask({"/a": "uno"}, intact=("/a",), busy=(None, "updates")),
                         {**pending, "/a": (True, "")})
        self.assertEqual(ku.packages([]), {})

    def test_a_seal_that_cannot_be_read_now_is_a_pending_answer(self):
        from arx.modules import vitals
        trust = mock.Mock(side_effect=PermissionError(1, "Operation not permitted", "logchain.key"))
        with mock.patch.dict(vitals._silenced, clear=True):
            got = self.ask({"/a": "uno", "/c": "dos"}, intact=("/a",), trust=trust)
            self.assertEqual(vitals._silenced["knownunits.packages"][0], 1)
        self.assertEqual(got, {"/a": (None, "pending"), "/etc/ok": (False, "unpackaged"), "/c": (False, "changed"),
                               "/d": (False, "unpackaged")})


class Guardian(unittest.TestCase):
    """Lo que el guardián dice al gate: lo aceptado, y las unidades de un .deb firmado."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.spool, self.sent, self.reply = os.path.realpath(tmp.name), [], {"ok": True}
        self.files, self.signed, self.read = {}, {}, []

        def manifest(path):
            self.read.append(os.path.basename(path))
            return self.files[os.path.basename(path)]
        self.sock = 1
        for p in (mock.patch("arx.modules.pkgseal.spool_dir", lambda: self.spool),
                  mock.patch.object(selfprotect, "_sock_print", lambda: self.sock),
                  mock.patch("arx.modules.pkgseal.anchor_certs", lambda store: ["llave"]),
                  mock.patch("arx.modules.pkgseal.load", dict),
                  mock.patch("arx.modules.aptchain.deb_files",
                             lambda p: set((self.files[os.path.basename(p)] or {}).get("md5sums", ()))),
                  mock.patch("arx.modules.aptchain.deb_manifest", manifest),
                  mock.patch("arx.modules.aptchain.signed_records", lambda certs, want: self.signed if certs == ["llave"] else {}),
                  mock.patch.object(selfprotect, "ask_gate", lambda req, timeout: self.sent.append(req) or self.reply)):
            p.start()
            self.addCleanup(p.stop)
        self.t = ku.Teller()

    def deb(self, name, files, sha="a", signed=True, conffiles=None):
        self.files[f"{name}.deb"] = {"sha256": sha, "package": name, "version": "1", "architecture": "amd64", "md5sums": files,
                            "conffiles": conffiles or {}}
        if signed:
            self.signed[(name, "amd64", "1")] = [{"sha256": sha}]
        with open(f"{self.spool}/{name}.deb", "wb"):
            pass

    def test_what_the_baseline_accepts(self):
        base = {"integrity_files": {
            "/etc/systemd/system/a.service": {"g": "systemd", "sha": "1" * 64},
            "/usr/lib/systemd/system/b.service": {"g": "unit_files", "sha": "2" * 64},
            "/etc/systemd/system/x.wants/a.service": {"g": "systemd", "sha": None, "link": "../a.service"},
            "/etc/crontab": {"g": "cron", "sha": "3" * 64}}}
        self.t.accept(base)
        self.assertEqual(self.sent, [{"op": "units_state", "coming": {}, "accepted": {
            "/etc/systemd/system/a.service": "1" * 64, "/usr/lib/systemd/system/b.service": "2" * 64},
            "programs": {}, "images": {}, "programs_coming": {}, "mature": False}])
        self.t.accept(base)
        self.assertEqual(len(self.sent), 1)                    # lo mismo, no
        self.t.sent_at -= ku.TELL_S
        self.t.accept(base)
        self.assertEqual(len(self.sent), 2)                    # al minuto
        self.sock = 2
        self.t.accept(base)
        self.assertEqual(len(self.sent), 3)                    # y a un gate nuevo, en cuanto se ve
        self.t.accept(None)
        self.assertEqual(self.sent[-1]["accepted"], {})
        self.reply = None                                      # el gate no contesta: se repite en la siguiente
        self.t.accept(base)
        self.t.accept(base)
        self.assertEqual(len(self.sent), 6)

    def test_the_programs_and_images_the_baseline_accepts(self):
        sha = "a" * 64
        base = {"integrity_files": {}, "sets": {"unit_programs": [f"/opt/a b sha256:{sha}", "/opt/a b sha256:" + "b" * 64, "mal"],
                                                "unit_images": ["docker.io/falco sha256:1"]}, "meta": {"sealed": 1}}
        from arx.modules import baseline
        for maturing in (True, False):
            self.sent.clear()
            with mock.patch.object(baseline, "in_maturation", lambda b, maturing=maturing: maturing):
                self.t.accept(base)
            got = self.sent[-1]
            self.assertEqual({k: sorted(v) for k, v in got["programs"].items()}, {"/opt/a b": [sha, "b" * 64]})
            self.assertEqual({k: list(v) for k, v in got["images"].items()}, {"docker.io/falco": ["sha256:1"]})
            self.assertIs(got["mature"], not maturing)

    def test_the_programs_the_gate_is_waiting_for(self):
        """Dentro de una transacción de apt, el programa de un servicio aún no es de ningún paquete: se busca en su .deb."""
        md5 = "5" * 32
        self.deb("falco", {"usr/bin/falco": md5, "usr/share/doc/falco": "6" * 32})
        self.assertFalse(self.t.debs())
        path = os.path.realpath("/usr/bin") + "/falco"
        self.t.want = {path}
        self.assertTrue(self.t.debs())
        self.t.accepted = {}
        self.t.send()
        self.assertEqual(self.sent[-1]["programs_coming"], {path: md5})
        self.assertFalse(self.t.debs())                        # ya mirado

    def test_the_units_of_a_signed_package(self):
        md5 = "4" * 32
        self.deb("falco", {"usr/lib/systemd/system/falco.service": md5, "usr/bin/falco": "5" * 32},
                 conffiles={"etc/systemd/system/falco.service.d/x.conf": "6" * 32})
        self.deb("libreria", {"usr/lib/x.so": "7" * 32})
        self.deb("propio", {"lib/systemd/system/propio.service": md5}, signed=False)
        self.deb("cambiado", {"lib/systemd/system/cambiado.service": md5})
        self.signed[("cambiado", "amd64", "1")] = [{"sha256": "otro"}]
        self.assertTrue(self.t.debs())
        lib = os.path.realpath("/usr/lib/systemd/system")
        etc = os.path.realpath("/etc/systemd/system/falco.service.d")
        self.assertEqual(self.t.coming(), {f"{lib}/falco.service": md5, f"{etc}/x.conf": "6" * 32})
        self.assertNotIn("libreria.deb", self.read)                # sin unidades, ni se lee entero
        self.read.clear()
        self.assertFalse(self.t.debs())
        self.deb("otro", {"usr/lib/x.so": "7" * 32})
        self.t.dir_sig = None
        self.assertEqual((self.t.debs(), self.read), (False, []))      # cada uno, una vez

    def test_a_package_that_is_gone_is_forgotten_after_a_while(self):
        self.deb("falco", {"usr/lib/systemd/system/falco.service": "4" * 32})
        self.t.debs()
        os.unlink(f"{self.spool}/falco.deb")
        self.t.dir_sig = None
        self.t.debs()
        self.assertEqual(len(self.t.coming()), 1)
        at, files = self.t.seen["falco.deb"]
        self.t.seen["falco.deb"], self.t.dir_sig = (at - ku.COMING_S - 1, files), None
        self.t.debs()
        self.assertEqual(self.t.coming(), {})

    def test_the_loop_sends_what_it_finds_and_survives(self):
        import threading
        stop, turns = threading.Event(), []

        def sleep(_s):
            turns.append(1)
            if len(turns) == 1:
                self.assertEqual(self.sent, [])                # sin nada que decir
                self.deb("falco", {"usr/lib/systemd/system/falco.service": "4" * 32})
                self.t.dir_sig = None
            elif len(turns) == 2:
                self.assertIsNone(self.sent[0]["accepted"])    # aún no hubo barrido: el gate sigue esperándolo
                self.t.accepted = {}
                self.t.sent, self.sock = (None, None), 2
            elif len(turns) == 3:
                self.t.debs = mock.Mock(side_effect=ValueError("x"))
            else:
                stop.set()
        with mock.patch("arx.modules.vitals.swallowed") as said:
            self.t.run(stop, sleep)
        self.assertEqual((len(self.sent), said.call_count), (2, 1))


class Files(unittest.TestCase):
    """Las unidades que no están en /etc y no son de ningún paquete: en la línea base, como las de /etc."""

    def setUp(self):
        from arx.modules import integrity
        self.i = integrity
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = os.path.realpath(tmp.name)
        self.lib, self.etc, self.att = (f"{self.dir}/{d}" for d in ("lib", "etc", "attached"))
        for d in (self.lib, self.etc, self.att, f"{self.dir}/opt"):
            os.makedirs(d)
        self.owned, self.gen, self.asked = set(), "1", 0
        for p in (mock.patch.object(integrity, "UNIT_LIB_DIRS", (self.lib,)),
                  mock.patch.object(integrity, "UNIT_ATTACHED_DIRS", (self.att,)),
                  mock.patch.object(integrity, "_SYSTEMD_DIRS", (self.etc,)), mock.patch.object(integrity, "_GENERATOR_DIRS", ()),
                  mock.patch("arx.modules.pkgdb.owners", self.owners), mock.patch("arx.modules.pkgdb.generation", lambda: self.gen)):
            p.start()
            self.addCleanup(p.stop)
        integrity.clear_cache()
        self.addCleanup(integrity.clear_cache)

    def owners(self, paths):
        from arx.modules import provenance
        self.asked += 1
        if self.owned is None:
            raise provenance.NoAnswer("x")
        return {p: "pkg" if p in self.owned else None for p in paths}

    def put(self, path, text=SERVICE):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        return path

    def test_which_ones(self):
        mine, theirs = self.put(f"{self.lib}/mia.service"), self.put(f"{self.lib}/suya.service")
        drop, att = self.put(f"{self.lib}/suya.service.d/x.conf"), self.put(f"{self.att}/portatil.service")
        far, near = self.put(f"{self.dir}/opt/app.service"), self.put(f"{self.etc}/de-etc.service")
        os.symlink(far, f"{self.etc}/app.service")
        os.symlink(theirs, f"{self.etc}/alias.service")
        os.symlink("/dev/null", f"{self.etc}/tapada.service")
        os.symlink(mine, f"{self.lib}/otra.service")
        self.owned = {theirs}
        self.assertEqual(sorted(self.i._unit_file_paths()), sorted((mine, drop, att, far)))
        for p, want in ((mine, 1), (theirs, 1), (drop, 1), (att, 1), (far, 1), (near, 0), (f"{self.lib}/x.txt", 0),
                        (f"{self.dir}/opt/otra.service", 0)):
            self.assertEqual(self.i.is_unit_file(p), bool(want), p)

    def test_they_are_listed_again_only_when_something_changes(self):
        self.put(f"{self.lib}/mia.service")
        os.utime(self.lib, (1, 1))
        with mock.patch.object(self.i.statsig, "sig", lambda st: (st.st_ino, st.st_mtime_ns)):
            for _ in range(3):
                self.assertEqual(self.i._unit_file_paths(), [f"{self.lib}/mia.service"])
            self.assertEqual(self.asked, 1)
            new = self.put(f"{self.lib}/nueva.service")
            self.assertIn(new, self.i._unit_file_paths())
            self.gen = "2"                                     # cambió la base de paquetes: puede ser de uno
            self.owned = {new}
            self.assertNotIn(new, self.i._unit_file_paths())
            self.owned, self.gen = None, "3"                   # no contesta: lo de la última vez
            self.assertEqual(self.i._unit_file_paths(), [f"{self.lib}/mia.service"])

    def test_what_is_in_the_baseline_is_still_watched(self):
        path = self.put(f"{self.lib}/suya.service")
        self.owned = {path}
        self.assertEqual(self.i._unit_file_paths(), [])
        self.i.watch_units({path: {"g": "unit_files"}, f"{self.lib}/ida.service": {"g": "unit_files"},
                            f"{self.etc}/x.service": {"g": "systemd"}})
        self.assertEqual(self.i._unit_file_paths(), [path])

    def test_a_new_one_is_told_like_those_in_etc_and_accepting_it(self):
        from arx.modules import attack, baseline, intrusion
        path = self.put(f"{self.lib}/mia.service")
        f, = self.i.drift({}, {path: self.i.state(path, "unit_files")})[0]
        self.assertEqual((f["sev"], f["set"], f["item"]), ("high", "integrity", path))
        self.assertEqual(attack.technique_ids("integrity", {"file": "unit_files"}), ["T1543.002"])
        self.assertIn("unit_files", intrusion._PERSIST_GROUPS)
        base = {"meta": {}, "integrity": {}}
        with mock.patch.object(self.i, "groups", lambda: {"unit_files": []}), mock.patch.object(baseline, "save"), \
                mock.patch.object(baseline, "integrity_fingerprint", lambda **kw: {}), \
                mock.patch("arx.modules.response.backup_critical"):
            self.assertTrue(baseline._accept_integrity_path(base, path))      # la de un paquete, cambiada
            self.assertFalse(baseline._accept_integrity_path(base, f"{self.dir}/opt/x"))
        self.assertEqual(base["integrity_files"][path]["g"], "unit_files")
        t = ku.Teller()
        with mock.patch.object(t, "send"):
            t.accept(base)
        self.assertEqual(t.accepted, {path: hashlib.sha256(SERVICE.encode()).hexdigest()})


class Keeper(_Gate):
    """El gate: cuándo empieza, qué da a los dos guardianes del núcleo y cómo completa lo que apuntaron."""

    def setUp(self):
        super().setUp()
        self.start()
        self.where = {}
        self.homes = types.SimpleNamespace(of=self.where.get, lsm_fds=lambda: {"homes": 3, "units": 4})
        self.k.lin = types.SimpleNamespace(homes=self.homes, why={}, loaded={}, own_fds=lambda: [])
        self.addCleanup(setattr, self.k, "lin", None)
        self.addCleanup(self.k.__dict__.pop, "known", None)

    def known(self, ready=True):
        self.asked = []
        self.k.known = types.SimpleNamespace(
            ready=ready, names={}, standing=lambda *a, **k: True, tools=frozenset({b"h"}), told=lambda *a: self.asked.append(a), stop=lambda: None,
            status=lambda: {"known": 1, "unknown": []},
            denied=lambda cg, name="", launch=None: self.asked.append((cg, name, launch)) or {"unit": "x.service", "unit_why": "unpackaged",
                                                                         "unit_file": "/etc/x"})

    def test_it_starts_once_with_self_protection_on(self):
        made = []

        class Fake:
            def __init__(self, homes, tell):
                made.append((homes, tell))

            def start(self):
                return len(made) > 1
        with mock.patch.object(ku, "Units", Fake):
            with mock.patch.object(selfprotect, "settings", lambda cfg: {"enabled": False}), mock.patch.object(self.k, "sg", None):
                self.k._sync_units()
            self.assertEqual(made, [])
            self.k._sync_units()                               # no pudo empezar: se repite
            self.assertIsNone(self.k.__dict__.get("known"))
            self.k._sync_units()
            self.k._sync_units()
            self.assertEqual(made, [(self.homes, self.k._event)] * 2)
        self.k.known = None
        self.k.lin = None
        with mock.patch.object(ku, "Units", Fake):
            self.k._sync_units()
        self.assertEqual(len(made), 2)

    def test_both_guards_ask_only_when_the_units_are_told(self):
        c = mock.Mock(own_fds=lambda: [], prog_ids=set())
        g = mock.Mock(own_fds=lambda: [], prog_ids=set())
        with mock.patch.object(self.k, "kc", c), mock.patch.object(self.k, "mg", g), \
                mock.patch.object(modguard, "user_slice_id", lambda: 5), mock.patch.object(selfprotect, "arx_procs", dict), \
                mock.patch.object(selfprotect, "_publish_ids", lambda ids: None):
            for ready, want in ((None, False), (False, False), (True, True)):
                self.k.__dict__.pop("known", None)
                if ready is not None:
                    self.known(ready)
                    self.k.auth["host"] = {**(self.k.auth.get("host") or {}), "units": {"ran": 0, "on": ready}}
                self.k._sync_modules()
                self.assertEqual((g.set.call_args.kwargs["units"], c.set_lock.call_args.kwargs["units"]), (want, want))
            g.known_tools.assert_called_with(frozenset({b"h"}))
            got = self.k._units_status()
            self.assertEqual({k: got[k] for k in ("on", "known", "unknown", "why")},
                             {"on": True, "known": 1, "unknown": [], "why": None})

    def test_a_guard_made_without_the_lineage_is_made_again(self):
        old = mock.Mock(own_fds=lambda: [], prog_ids=set(), homes=None, attempts=lambda: [{"pid": 9}])
        new = mock.Mock(own_fds=lambda: [], prog_ids=set())
        order = []
        old.close = lambda: order.append("fuera")
        new.set = lambda *a, **kw: order.append("puesto")
        with mock.patch.object(self.k, "mg", old), mock.patch.object(modguard, "user_slice_id", lambda: 5), \
                mock.patch.object(selfprotect, "arx_procs", dict), mock.patch.object(selfprotect, "_publish_ids", lambda ids: None):
            with mock.patch.object(self.k, "_new_modguard", side_effect=OSError("no")):
                self.k._sync_modules()
            self.assertIs(self.k.mg, old)                      # no se pudo: sigue el de antes
            old.set.assert_called()
            self.assertEqual(order, [])
            self.k.retry["modguard"].ok()
            with mock.patch.object(self.k, "_new_modguard", lambda ids: setattr(self.k, "mg", new)):
                self.k._sync_modules()
            self.assertEqual((order, self.k.held_attempts), (["puesto", "fuera"], [{"pid": 9}]))
            self.k.held_attempts = []

    def test_the_module_guard_is_born_with_the_lineage(self):
        got = []

        def make(maps=None, provisional=None, homes=None):
            got.append(homes)
            return mock.Mock(own_fds=lambda: [], ids=set(), hold_attempts=lambda: [])
        for lin, want in ((None, None), (self.k.lin, {"homes": 3, "units": 4})):
            got.clear()
            with mock.patch.object(self.k, "lin", None), mock.patch.object(self.k, "mg", None), \
                    mock.patch.object(modguard, "ModGuard", make), \
                    mock.patch.object(self.k, "_sync_lineage", lambda lin=lin: setattr(self.k, "lin", lin)):
                self.k._new_modguard(set())
            self.assertEqual(got, [None, want])

    def test_which_unit_asked(self):
        self.known()
        launch = self.boot() - 5 * 10**9
        self.where[7] = {"birth": 1, "home": 70, "launch": launch}
        self.where[8] = {"birth": 1, "home": (1 << 64) - 2, "launch": 0}
        rows = [{"class": "unit", "pid": 7, "cg": 5}, {"class": "unit", "pid": 8, "cg": 5, "unit": "otra.slice/a.service"},
                {"class": "unit", "pid": 9, "cg2": 6}, {"class": "service", "pid": 7}]
        with mock.patch.object(selfprotect, "_started", lambda ns: time.time() - (self.boot() - ns) / 1e9):
            self.k._of_unit(rows)
        self.assertEqual(self.asked, [(70, "", launch), (5, "a.service", None), (6, "", None)])
        self.assertAlmostEqual(rows[0].pop("unit_at"), time.time() - 5, delta=2)
        self.assertEqual(rows[0], {"class": "unit", "pid": 7, "unit": "x.service", "unit_why": "unpackaged",
                                   "unit_file": "/etc/x"})
        self.assertEqual(rows[3], {"class": "service", "pid": 7})
        self.k.__dict__.pop("known")
        row = {"class": "unit", "pid": 9, "unit": "b.service"}
        self.k._of_unit([row])
        self.assertEqual((row["unit"], row["unit_why"]), ("b.service", ""))

    @staticmethod
    def boot():
        return int(time.clock_gettime(getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC)) * 1e9)

    def test_what_the_kernel_noted_is_completed(self):
        self.known()
        with mock.patch.object(self.k, "mg", mock.Mock(attempts=lambda: [
                {"pid": 9, "kind": "module", "decision": "denied", "class": "unit", "cg": 5, "uid": 0}])), \
                mock.patch.object(self.k, "kc", None):
            e, = [e for e in self.k.poll() if e["action"] == "kernel_code"]
        self.assertEqual((e["unit"], e["unit_why"]), ("x.service", "unpackaged"))
        self.k._kc_tell([{"hook": "memdev", "class": "unit", "pid": 9, "cg2": 5}],
                        [{"kind": "bpf_load", "class": "unit", "pid": 9, "cg": 5, "loginuid": None, "uid": 0}])
        self.assertEqual([e["unit"] for e in self.k.events if e["action"] in ("kcover", "kernel_code")], ["x.service"] * 2)

    def test_only_the_guardian_says_what_is_accepted(self):
        self.known()
        req = {"op": "units_state", "accepted": {"/a": "1"}, "coming": {}, "images": {"i": ["1"]}}
        with mock.patch.object(selfprotect, "is_service", lambda pid: False):
            self.assertIn("own_sockets", self.ask_op(req))       # como cualquier otra petición: solo el estado
        self.assertEqual(self.asked, [])
        with mock.patch.object(selfprotect, "is_service", lambda pid: True):
            self.assertTrue(self.ask_op(req)["ok"])
            self.assertEqual(self.asked, [({"/a": "1"}, {}, {"i": ["1"]})])
            self.k.__dict__.pop("known")
            self.assertFalse(self.ask_op(req)["ok"])           # aún no hay quien lo tome: el guardián lo repite

    def test_a_package_operation_is_looked_at_when_it_says_so(self):
        met = []
        self.k.__dict__["_vouch"] = lambda: types.SimpleNamespace(meet=lambda pid: met.append(pid) or True)
        self.addCleanup(self.k.__dict__.pop, "_vouch")
        self.assertEqual(self.ask({"op": "package_step"}), {"ok": True, "met": True})
        self.assertEqual(met, [self.pid])

    def ask_op(self, req):
        return self.ask(req)

    # ── primero, mirar ──
    def watched(self, days=0.0, mature=None):
        """Una vuelta del gate `days` días después de la anterior."""
        self.at = getattr(self, "at", 1000.0) + days * 86400
        with mock.patch.object(selfprotect.time, "monotonic", lambda: self.at), \
                mock.patch.object(self.k, "_state_checked", lambda: self.checked), \
                mock.patch.object(self.k, "_persist_auth", lambda: self.saved.append(dict(self.k.auth["host"]["units"]))), \
                mock.patch.object(self.k, "_sync_memlock", lambda: self.saved.append("puesto")):
            self.k._units_week(mature)

    def watching(self):
        self.checked, self.saved = True, []
        self.k.auth.pop("host", None)
        for n in ("_units_ran", "_units_at", "_units_mature"):
            self.k.__dict__.pop(n, None)
        self.known()

    def test_it_only_watches_for_two_weeks(self):
        self.watching()
        self.watched()
        self.assertEqual((self.saved, self.k._units_ready()), ([{"ran": 0, "on": False}], False))
        self.watched(0.01, mature=True)
        self.assertEqual(len(self.saved), 1)                   # no se escribe en cada vuelta
        self.watched(13)
        self.assertEqual((self.k._units_status()["watched_days"], self.k._units_ready()), (13, False))
        self.k.known.ready = False                             # sin las unidades dichas, ese tiempo no cuenta
        self.watched(5)
        self.k.known.ready = True
        self.watched()
        self.assertFalse(self.k._units_ready())
        self.watched(1)
        self.assertEqual(self.saved[-2:], [{"ran": selfprotect.UNITS_WATCH_S, "on": True}, "puesto"])
        self.assertTrue(self.k._units_ready())
        self.assertEqual([e["days"] for e in self.k.events if e["action"] == "self_units_enforced"], [14])
        n = len(self.saved)
        self.watched(1, mature=False)                          # ya no se vuelve atrás
        self.assertEqual((len(self.saved), self.k._units_ready()), (n, True))

    def test_a_baseline_still_learning_waits(self):
        for mature in (None, False):
            self.watching()
            self.watched(mature=mature)
            self.watched(20)
            self.assertEqual((self.k._units_ready(), self.k.auth["host"]["units"]["ran"]), (False, selfprotect.UNITS_WATCH_S))
        self.watched(mature=True)
        self.assertTrue(self.k._units_ready())

    def test_what_was_kept_of_this_server(self):
        """Otro gate sigue la cuenta; con el estado sin comprobar no se escribe nada en él."""
        self.watching()
        self.k.auth["host"] = {"ha": [], "at": 0, "units": {"ran": selfprotect.UNITS_WATCH_S - 60, "on": False}}
        self.checked = False
        self.watched(mature=True)
        self.watched(1)
        self.assertEqual((self.saved, self.k._units_ready()), ([], False))
        self.checked = True
        self.watched()
        self.assertTrue(self.k._units_ready())
        self.assertEqual(self.k.auth["host"]["ha"], [])

    def progs(self, **kw):
        self.k.programs = types.SimpleNamespace(**kw)
        self.addCleanup(self.k.__dict__.pop, "programs", None)

    def test_what_would_have_been_refused(self):
        self.watching()
        self.where[7] = {"birth": 1, "home": 70, "launch": 3}
        no = unitprogs.Verdict(False, "unpackaged", "/opt/a", "/opt/a sha256:1")
        self.k.known.names = {70: "x.service"}
        load = {"class": "service", "pid": 7, "kind": "module", "decision": "allowed"}
        read = {"class": "service", "pid": 7, "hook": "memdev", "reason": "LOCKDOWN_KCORE"}
        bpf = {"class": "service", "pid": 7, "kind": "bpf_load", "decision": "allowed", "prog_type": 2}
        chain = {"unit": "x.service", "unit_chain": True, "unit_why": "unpackaged", "unit_file": "/opt/a",
                 "unit_item": "/opt/a sha256:1", "would": True}

        def told(standing, verdict, *rows):
            self.k.known.standing = lambda home, launch, ask=True: self.assertFalse(ask) or standing
            self.progs(standing=lambda pid, mine: verdict)
            rows = [dict(r) for r in rows]
            self.k._of_unit(rows)
            return rows
        for r in told(False, no, load, read, bpf):             # su unidad no se conoce
            self.assertEqual((r["unit"], r["unit_why"], r["would"]), ("x.service", "unpackaged", True))
            self.assertNotIn("unit_chain", r)
        for r, was in zip(told(True, no, read, bpf), (read, bpf)):
            self.assertEqual(r, {**was, **chain})
        others = [load, {**read, "denied": True}, {**read, "reason": "LOCKDOWN_KPROBES"}, {**bpf, "prog_type": 1}, {**read, "pid": 99}]
        self.assertEqual(told(True, no, *others), others)      # con la unidad conocida, un módulo no mira la cadena
        for verdict in (None, unitprogs.Verdict(True)):        # sin juzgar todavía, o vale
            self.assertEqual(told(True, verdict, read), [read])
        self.assertEqual(told(None, None, read), [read])
        # el guardián: el núcleo tampoco se lo niega
        # y el gate que espera el conjunto, sin estar aún en su «who»: la lista es la que mira el núcleo
        with mock.patch.object(selfprotect, "_stat", lambda pid: ("S", 70) if pid == 7 else None), \
                mock.patch.object(self.k, "mg", mock.Mock(procs={(7, 71)}), create=True):
            self.assertTrue(told(True, no, bpf)[0]["would"])   # otro proceso con ese pid
            self.k.mg.procs = {(7, 70)}
            self.assertEqual(told(True, no, bpf), [bpf])
            self.assertEqual(told(False, no, bpf), [bpf])
            self.assertTrue(told(True, no, read)[0]["would"])  # la memoria del núcleo, como a todos
        self.k.auth["host"] = {"units": {"ran": 0, "on": True}}
        self.assertEqual(told(False, no, read), [read])        # ya se niega: lo dice el núcleo

    def test_a_refusal_says_what_the_service_ran(self):
        self.known()
        self.progs(reason=lambda pid: unitprogs.Verdict(False, "args", "/usr/bin/dd") if pid == 7 else
                   unitprogs.Verdict(False, "unit") if pid == 8 else None)
        rows = [{"class": "unit", "pid": p, "cg": 5} for p in (7, 8, 9)]
        self.k._of_unit(rows)
        self.assertEqual([(r["unit"], r["unit_why"], r.get("unit_chain")) for r in rows],
                         [("x.service", "args", True), ("x.service", "unpackaged", None), ("x.service", "unpackaged", None)])

    def test_what_judges_the_programs_starts_again(self):
        self.homes.chain, made = True, []

        class Programs:
            def __init__(self, homes, units, tell):
                made.append((homes, units))

            def start(self):
                if len(made) == 1:
                    raise RuntimeError("can't start new thread")
        self.known()
        with mock.patch.object(unitprogs, "Programs", Programs):
            self.k._sync_units()
            self.assertIsNone(self.k.__dict__.get("programs"))
            self.assertIn("RuntimeError", self.k._units_status()["why"])
            self.assertFalse(self.k._units_seen())             # sin quien juzgue, ni cuenta el tiempo ni se niega
            self.k._sync_units()                               # aún no toca
            self.assertEqual(len(made), 1)
            self.k.retry["programs"].ok()
            self.k._sync_units()
            self.k._sync_units()
        self.addCleanup(self.k.__dict__.pop, "programs", None)
        self.assertEqual(made, [(self.homes, self.k.known)] * 2)
        self.assertTrue(self.k._units_seen())
        self.assertIsNone(self.k._units_status()["why"])

    def test_the_guardian_says_programs_and_gets_what_to_look_for(self):
        self.known()
        got = []
        self.progs(told=lambda *a: got.append(a), wanted=lambda: ["/opt/a"])
        with mock.patch.object(selfprotect, "is_service", lambda pid: True), mock.patch.object(self.k, "_units_week") as week:
            r = self.ask_op({"op": "units_state", "accepted": {}, "coming": {}, "programs": {"/a": ["1"]}, "images": {},
                             "programs_coming": {}, "mature": True})
        self.assertEqual((r["want"], got), (["/opt/a"], [({"/a": ["1"]}, {}, {})]))
        week.assert_any_call(True)


class Notices(unittest.TestCase):
    """Lo que se dice: qué unidad, por qué no se conoce y la orden que lo arregla."""

    def setUp(self):
        self.ran = None
        for p in (mock.patch("arx.modules.kexec.requester_of", lambda unit, born: self.ran),
                  mock.patch("arx.modules.kcover.inspect_bpf_soon"),
                  mock.patch.object(selfprotect, "_user", lambda uid: {1000: "ana", 0: "root"}.get(uid))):
            p.start()
            self.addCleanup(p.stop)

    ROW = {"class": "unit", "pid": 9, "uid": 0, "comm": "dd", "exe": "/usr/bin/dd", "unit": "x.service",
           "unit_file": "/etc/systemd/system/x.service", "at": 1e9, "loginuid": None}

    def module(self, why, **kw):
        f, = modguard.findings([{**self.ROW, "action": "kernel_code", "kind": "module", "decision": "denied", "unit_why": why,
                                 **kw}])
        return f

    def test_the_three_ways(self):
        load, = modguard.findings([{**self.ROW, "action": "kernel_code", "kind": "bpf_load", "decision": "locked",
                                    "prog_type": 2, "insns": 9, "unit_why": "unpackaged"}])
        read, = kguard.findings([{**self.ROW, "action": "kcover", "hook": "memdev", "reason": "LOCKDOWN_DEV_MEM", "a": 1,
                                  "b": 0, "denied": True, "locked": True, "unit_why": "unpackaged"}])
        mod = self.module("unpackaged")
        self.assertEqual([f["kind"] for f in (load, read, mod)], ["bpf_load", "memory_access", "kernel_code_denied"])
        for f in (load, read, mod):
            self.assertEqual((f["sev"], f["set"], f["item"]), ("high", "integrity", self.ROW["unit_file"]))
            self.assertEqual((f["target"]["session"], f["target"]["unit"]), ("unit", "x.service"))
            for word in ("/usr/bin/dd" if f is read else "dd", "x.service", self.ROW["unit_file"]):
                self.assertIn(word, f["detail"])
            self.assertIn("sudo arx accept", f["why"])
            self.assertIn("sudo systemctl restart x.service", f["why"])
        self.assertEqual(len({f["fp_key"] for f in (load, read, mod)}), 3)
        self.assertIn("/dev/mem", read["detail"])

    def test_each_reason_and_its_order(self):
        orders = {"transient": "unlock --minutes 10", "runtime": "unlock --minutes 10", "gone": "unlock --minutes 10",
                  "": "unlock --minutes 10", "changed": "arx accept", "unsigned": "arx accept", "reload": "daemon-reload",
                  "before": "restart x.service", "pending": "", "late": ""}
        seen = set()
        for why, order in orders.items():
            f = self.module(why)
            self.assertIn(order, f["why"], why)
            self.assertEqual(f["sev"], "info" if why in ("pending", "late") else "high", why)
            self.assertEqual("set" in f, why == "changed", why)
            seen.add(f["detail"])
        self.assertEqual(len(seen), len(orders))
        self.assertIn("una unidad de systemd", self.module("", unit="", unit_file="")["detail"])

    def test_what_arx_only_watches(self):
        for why, sev in (("unpackaged", "info"), ("pending", "info")):
            f = self.module(why, decision="allowed", **{"class": "service", "would": True})
            self.assertEqual((f["sev"], f["target"]["session"], f["target"]["would"]), ("med" if "item" in f else sev, "service", True))
            self.assertIn("lo negará más adelante", f["detail"])
            self.assertIn("|would|", f["fp_key"])
        read, normal = kguard.findings([{**self.ROW, "action": "kcover", "hook": "memdev", "reason": "LOCKDOWN_DEV_MEM", "a": 1,
                                         "b": 0, "class": "service", "denied": False, "would": True, "unit_why": "unpackaged"}])
        self.assertTrue(read["target"]["would"])
        self.assertNotIn("would", normal.get("target") or {})   # lo de siempre se sigue diciendo

    def test_what_a_service_of_a_known_unit_ran(self):
        item = "/opt/agent sha256:" + "a" * 64
        row = {"unit_chain": True, "unit_file": "/opt/agent", "unit_item": item}
        load = modguard.findings([{**self.ROW, **row, "action": "kernel_code", "kind": "bpf_load", "decision": "locked",
                                   "prog_type": 2, "insns": 9, "unit_why": "unpackaged"}])[0]
        self.assertEqual((load["sev"], load["set"], load["item"]), ("high", "unit_programs", item))
        self.assertIn("/opt/agent", load["detail"])
        self.assertIn("sudo arx accept", load["why"])
        said = set()
        for code in unitprogs.CODES[1:]:
            for would in (False, True):
                f = kguard.findings([{**self.ROW, **row, "action": "kcover", "hook": "memdev", "reason": "LOCKDOWN_KCORE", "a": 1,
                                      "b": 0, "unit_why": code, "unit_item": "" if code != "image" else "repo sha256:1",
                                      **({"class": "service", "denied": False, "would": True} if would else
                                         {"denied": True, "locked": True})}])[0]
                checking = f["sev"] == "info"
                self.assertEqual(f.get("set"), "unit_images" if code == "image" else None, code)
                self.assertTrue(checking or not would or code == "image", code)
                said.add(f["detail"])
        same = {"unknown", "unit"}                           # como «lost»: no se vio todo
        self.assertEqual(len(said), 2 * len(set(unitprogs.CODES[1:]) - same))    # cada motivo, con sus palabras

    def test_what_is_adopted_while_the_baseline_matures(self):
        from arx.modules import baseline, guard, procid, response
        item, took = "/opt/agent sha256:1", []
        f = {"set": "unit_programs", "item": item, "kind": "memory_access", "target": {"would": True}}
        with mock.patch.object(baseline, "accept", lambda s, i: took.append((s, i)) or True), \
                mock.patch.object(response, "record", lambda e: None), \
                mock.patch.object(procid, "trusted_file", lambda p: None if p.endswith("mal") else p):
            self.assertTrue(guard._adopt_unit(f))
            self.assertTrue(guard._adopt_unit({**f, "set": "unit_images", "item": "repo sha256:1"}))
            for no in ({"target": {}}, {"item": "/home/a/x sha256:1"}, {"item": "/opt/mal sha256:1"}, {"set": "integrity"}, {"item": ""}):
                self.assertFalse(guard._adopt_unit({**f, **no}), no)
        self.assertEqual(took, [("unit_programs", item), ("unit_images", "repo sha256:1")])

    def test_the_end_of_the_watch_and_a_new_image(self):
        a, c = selfprotect.findings([{"action": "self_units_enforced", "at": 1e9, "days": 14},
                                     {"action": "self_image_new", "at": 1e9, "image": "docker.io/a", "digest": "sha256:2"}])
        self.assertEqual((a["sev"], c["sev"]), ("info", "info"))
        self.assertIn("14 días", a["detail"])
        self.assertIn("docker.io/a", c["detail"])

    def test_two_runs_of_the_same_are_one_notice(self):
        a, b = (self.module("transient", unit=f"run-r{n}.service", unit_file="") for n in (1, 2))
        self.assertEqual(a["fp_key"], b["fp_key"])

    def test_who_started_it(self):
        self.ran = {"loginuid": 1000}
        f = self.module("transient")
        self.assertTrue(f["detail"].endswith("una sesión de ana"), f["detail"])
        self.assertEqual(f["target"]["by"], "ana")
        for self.ran in ({"loginuid": 0xFFFFFFFF}, {}, None):
            self.assertNotIn("by", self.module("transient")["target"])

    def test_a_known_service_that_sets_a_probe_is_noted(self):
        for reason in ("LOCKDOWN_KPROBES", "LOCKDOWN_TRACEFS"):
            f, = kguard.findings([{**self.ROW, "action": "kcover", "hook": "memdev", "reason": reason, "a": 1, "b": 0,
                                   "class": "service", "denied": False}])
            self.assertEqual((f["sev"], f["kind"]), ("info", "memory_access"))
            self.assertIn("/usr/bin/dd", f["detail"])

    def test_it_is_refused_not_stopped(self):
        ev = {"hook": "memdev", "pid": 3999902, "denied": True, "mode": "full", "reason": "LOCKDOWN_DEV_MEM"}
        self.assertEqual([kguard.should_stop({**ev, "class": c}) for c in ("unit", "service")], [False, True])

    def test_only_what_arx_had_already_checked_counts_as_an_intrusion(self):
        from arx.modules import intrusion
        self.assertEqual([intrusion.signal_of(self.module(w)) is None for w in ("pending", "late", "transient", "changed")],
                         [True, True, False, False])

    def test_when_it_is_known_at_last(self):
        for started in (False, True):
            f, = selfprotect.findings([{"action": "self_unit_known", "at": 1e9, "unit": "falco.service", "started": started}])
            self.assertEqual((f["sev"], f["kind"], f["target"]), ("info", "self_unit_known", {"unit": "falco.service"}))
            self.assertEqual("volvió a arrancar" in f["detail"], started)

    # ── tras una actualización ──
    def updated(self, latest=None, accepted=None, **kw):
        teller = ku.Teller()
        teller.latest, teller.accepted = latest or {}, accepted or {}
        with mock.patch.object(ku, "teller", teller):
            return modguard.findings([{**self.ROW, "action": "kernel_code", "kind": "module", "decision": "denied",
                                       "unit_why": "unpackaged", **kw}])[0]

    def chain(self, path, sha, **kw):
        return {"unit_chain": True, "unit_file": path, "unit_item": f"{path} sha256:{sha * 64}", **kw}

    def test_an_updated_program_says_what_changed_and_its_order(self):
        from arx.modules import response
        had = {"/opt/agent": "a" * 64}
        f = self.updated(had, **self.chain("/opt/agent", "b"))
        self.assertEqual((f["sev"], f["set"], f["item"]), ("high", "unit_programs", "/opt/agent sha256:" + "b" * 64))
        for word in ("x.service", "/opt/agent", "a" * 12, "b" * 12, "no está como se aceptó"):
            self.assertIn(word, f["detail"])
        self.assertIn(f"sudo arx accept {response.fingerprint(f)})", f["why"])
        self.assertIn("sudo systemctl restart x.service", f["why"])

    def test_an_agent_that_also_comes_in_a_package(self):
        for path, package in (("/opt/netdata/usr/sbin/netdata", "netdata"), ("/usr/local/bin/cloudflared", "cloudflared"),
                              ("/opt/Elastic/Agent/data/elastic-agent-1/elastic-agent", "elastic-agent"),
                              ("/opt/agent", ""), ("/usr/local/bin/cloudflared2", "")):
            why = self.updated({path: "a" * 64}, **self.chain(path, "b"))["why"]
            self.assertIn("sudo arx accept", why)
            self.assertEqual("se actualiza solo" in why, bool(package), path)
            self.assertIn(f"su paquete {package} (.deb o .rpm)" if package else "", why)

    def test_once_for_each_version(self):
        had = {"/opt/agent": "a" * 64}
        same = [self.updated(had, **self.chain("/opt/agent", "b", exe=exe)) for exe in ("/usr/bin/dd", "/usr/bin/kmod")]
        same += [kguard_read(self, had, self.chain("/opt/agent", "b"))]
        self.assertEqual(len({f["fp_key"] for f in same}), 1)                      # pida lo que pida
        other = self.updated(had, **self.chain("/opt/agent", "c"))
        self.assertNotEqual(other["fp_key"], same[0]["fp_key"])
        would = self.updated(had, **self.chain("/opt/agent", "b"), **{"class": "service", "decision": "allowed", "would": True})
        self.assertEqual((would["sev"], would["target"]["would"]), ("med", True))
        self.assertNotEqual(would["fp_key"], same[0]["fp_key"])                    # lo que se negará no tapa lo que se niega

    def test_the_folder_of_another_version(self):
        had = {"/opt/agent-1.2.9/bin/agent": "a" * 64, "/opt/agent-1.2.10/bin/agent": "c" * 64, "/opt/other/bin/agent": "d" * 64}
        f = self.updated(had, **self.chain("/opt/agent-1.3.0/bin/agent", "b"))
        self.assertIn("/opt/agent-1.2.10/bin/agent", f["detail"])                  # lo último que se aceptó
        for path in ("/opt/agent-1.3.0/bin/helper", "/opt/new/bin/agent"):         # eso no lo aceptó nadie: la primera vez
            first = self.updated(had, **self.chain(path, "b"))
            self.assertNotIn("se aceptó", first["detail"], path)
            self.assertIn("|chain|", first["fp_key"])

    def test_an_updated_unit_file(self):
        from arx.modules import integrity
        path = self.ROW["unit_file"]
        with mock.patch.object(integrity, "state", lambda p, g: {"sha": "b" * 64}):
            f = self.updated(accepted={path: "a" * 64})
            self.assertEqual((f["set"], f["item"], f["target"]["session"]), ("integrity", path, "unit"))
            self.assertIn("no está como se aceptó", f["detail"])
            for accepted in ({}, {path: "b" * 64}):                                # nunca se aceptó, o ya es lo aceptado
                self.assertIn("no conoce", self.updated(accepted=accepted)["detail"])
            self.assertIn("no conoce", self.updated(accepted={path: "a" * 64}, unit_why="transient")["detail"])

    def test_the_last_accepted_one(self):
        teller = ku.Teller()
        with mock.patch.object(teller, "send"):
            teller.accept({"sets": {"unit_programs": {f"/opt/a sha256:{'f' * 64}": 1, f"/opt/b sha256:{'1' * 64}": 1,
                                                      f"/opt/a sha256:{'0' * 64}": 1}}})
        self.assertEqual(list(teller.latest.items()), [("/opt/b", "1" * 64), ("/opt/a", "0" * 64)])


def kguard_read(case, had, row):
    teller = ku.Teller()
    teller.latest = had
    with mock.patch.object(ku, "teller", teller):
        return kguard.findings([{**case.ROW, **row, "action": "kcover", "hook": "memdev", "reason": "LOCKDOWN_KCORE", "a": 1,
                                 "b": 0, "denied": True, "locked": True, "unit_why": "unpackaged"}])[0]


class OnePlace(unittest.TestCase):
    """knownunits.origin: lo único que decide si un fichero de un servicio se conoce."""

    def one(self, sums=("s", "m"), asks="/a", why="", accepted=None, coming=None, says=(False, "unpackaged"), fresh=False):
        self.read, self.asked = 0, []

        def read():
            self.read += 1
            return sums

        def packages(paths, fresh=False):
            self.asked.append((list(paths), fresh))
            return {p: says for p in paths}
        with mock.patch.object(ku, "packages", packages):
            return ku.origin({"k": ku.Piece(("/a", "/real/a"), read, asks, why)}, accepted or {}, coming or {}, fresh)["k"]

    def test_what_is_known(self):
        for fresh in (False, True):
            for kw in ({"accepted": {"/a": "s"}}, {"accepted": {"/real/a": {"x", "s"}}}, {"coming": {"/a": "m"}},
                       {"says": (True, "")}, {"accepted": {"/a": ["s"]}, "says": (None, "pending")}):
                self.assertEqual(self.one(fresh=fresh, **kw), (True, ""), kw)
            for kw, want in (({}, (False, "unpackaged")), ({"says": (None, "pending")}, (None, "pending")),
                             ({"accepted": {"/a": "x"}, "coming": {"/a": "x"}}, (False, "unpackaged")),
                             ({"sums": ("", ""), "accepted": {"/a": ""}, "coming": {"/a": ""}}, (False, "unpackaged")),
                             ({"asks": "", "why": "runtime"}, (False, "runtime"))):
                self.assertEqual(self.one(fresh=fresh, **kw), want, kw)

    def test_what_it_costs(self):
        self.one(accepted={"/a": "s"})
        self.assertEqual((self.read, self.asked), (1, []))                         # ya aceptado: no se pregunta a los paquetes
        self.one(says=(True, ""), fresh=True)
        self.assertEqual((self.read, self.asked), (0, [(["/a"], True)]))           # de su paquete: no se lee otra vez

    def test_nobody_decides_elsewhere(self):
        import ast
        import pathlib
        src, calls = pathlib.Path(ku.__file__).parent, []
        for name in ("knownunits.py", "unitprogs.py", "tracehooks.py", "selfprotect.py"):
            for f in ast.walk(ast.parse((src / name).read_text(encoding="utf-8"))):
                if isinstance(f, ast.FunctionDef):
                    calls += [(name, f.name) for c in ast.walk(f) if isinstance(c, ast.Call)
                              and (getattr(c.func, "id", None) or getattr(c.func, "attr", None)) == "packages"
                              and (name == "knownunits.py" or getattr(getattr(c.func, "value", None), "id", "") == "knownunits")]
        # _find_tools solo dice qué programas saben enseñar lo que hay cargado
        self.assertEqual(set(calls), {("knownunits.py", "origin"), ("knownunits.py", "_find_tools")})


if __name__ == "__main__":
    unittest.main()
