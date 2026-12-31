"""0.1.2 · bajada (B1): la vuelta de una bajada autorizada (0.1.2 → 0.1.1.1 → 0.1.2), sin avisos falsos.

Del lab (fotos-3b, 23-dic), a la vuelta salían tres avisos que no eran de nadie:
  · «alguien bajó los topes del gate de Arx» (memory.max=256M, pids.max=16): no era el gate nuevo. Lo apuntó el gate de
    0.1.2 que siguió vivo durante la 0.1.1.1 (B1): el daemon-reload de la 0.1.1.1 le puso los topes de su unidad y él los
    repuso; el guardián de vuelta leyó esos eventos de antes. Con B1 ese gate ya no sigue vivo. Y la unidad del gate de la
    0.1.1.1, sellada por ella, se reescribe con la de esta versión ANTES de arrancar el gate nuevo;
  · «volvió con otras cuentas de Arx de las que tenía»: con el gate ido por el permiso de esa bajada, a la vuelta es
    informativo y dice qué cuentas cambiaron; sin permiso sigue crítico;
  · «el permiso se usó, pero el Arx instalado es el mismo»: el gate se fue por ese permiso (lo selló al irse): en la ida y
    vuelta el programa del final es el mismo, pero entre medias corrió otra versión.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))
sys.path.insert(0, HERE)

from arx import config  # noqa: E402
from arx.modules import custodyboot, gate, selfprotect, service, tpmlock  # noqa: E402
from _cuentas_fake import _Gate  # noqa: E402
import _fakeproc  # noqa: E402,F401  (pids inventados: su /proc, simulado)

MANAGER, BORN = 900, 777      # el dpkg de la transacción (from_package) y su nacimiento


class _RoundTrip(_Gate):
    def setUp(self):
        super().setUp()
        selfprotect._gate_seen.clear()
        selfprotect._gate_seen.update(started=None, accounts=None, tainted=False, down=False)
        self.addCleanup(selfprotect._gate_seen.clear)
        self.prog = ["a" * 64, "0.1.2"]
        for p in (mock.patch.object(selfprotect, "_program_id", lambda: list(self.prog)),
                  mock.patch.object(selfprotect, "shutting_down", lambda *a, **k: False)):
            p.start()
            self.addCleanup(p.stop)
        self.alive = True        # el dpkg de la transacción sigue

    def stat(self, pid):
        return (1, BORN) if pid == MANAGER and self.alive else None

    def sweep(self):
        return selfprotect.gate_restart_findings(self.ask({"op": "status"}))

    def go_down(self, permit=True, leave=True, package_branch=False, protect=True):
        """0.1.2 instalada y vigilada; la bajada a 0.1.1.1: el permiso, su comprobación desde el prerm (un hijo de dpkg) y
        el SIGTERM que el gate decide."""
        self.start()
        self.sweep()                                   # el guardián lo conoce (la primera vez: qué cuentas tomó)
        self.assertEqual(self.sweep(), [])
        if permit:
            self.k.permits["downgrade"] = {"what": "downgrade", "to": "0.1.1.1", "by": "mperez",
                                           "until": time.time() + 600, "used_at": None, "gate": True}
        decided = None
        with self.from_package(), mock.patch.object(selfprotect, "_stat", self.stat):
            if permit:
                self.assertTrue(self.ask({"op": "permit_check", "what": "downgrade", "to": "0.1.1.1"})["permit"])
            if leave:
                self.k.package_stop_until = time.monotonic() + 60 if package_branch else 0.0
                with mock.patch.object(selfprotect, "package_transaction", lambda proc="/proc": package_branch):
                    decided = selfprotect.GateStopPolicy(self.k, {"protect": {"enabled": protect}}).decide()
        with mock.patch.object(selfprotect, "package_transaction", lambda proc="/proc": True):
            self.k.close()
        return decided

    def come_back(self, change=None):
        """Lo que hizo la otra versión con las cuentas (`change`), y de vuelta a 0.1.2: el guardián y el gate, nuevos."""
        before = self.k.started
        if change:
            self.by_hand(change)
        selfprotect._gate_seen.update(started=None, accounts=None)       # el guardián se reinició con el paquete
        self.start()
        self.k.started = before + 5
        return self.sweep()

    def said(self, *actions):
        return [e["action"] for e in self.k.events if e["action"] in actions]


def _carla_from_0111(d):
    """La 0.1.1.1 dio de alta a carla (con sus órdenes de entonces: lo que el gate de 0.1.2 no vio)."""
    d["accounts"]["carla"] = {**d["accounts"]["luis"], "name": "carla"}


class TheGateLeavesForThePermitAndSaysSo(_RoundTrip):
    def test_it_seals_that_it_left_for_that_permit(self):
        self.assertEqual(self.go_down(), "permit")
        left = (self.k._reseal or {}).get("left")
        self.assertEqual((left["what"], left["to"]), ("downgrade", "0.1.1.1"))
        self.k = selfprotect.Keeper(selfprotect.read_config_capped())      # sellado: lo lee el gate siguiente
        self.assertIsInstance((self.k.sealed.get("reseal") or {}).get("left"), dict)

    def test_also_when_the_guardian_had_already_let_the_package_through(self):
        self.assertEqual(self.go_down(package_branch=True), "package")
        self.assertIsInstance((self.k._reseal or {}).get("left"), dict)

    def test_also_with_self_protection_off(self):
        self.assertEqual(self.go_down(protect=False), "off")
        left = (self.k._reseal or {}).get("left")
        self.assertEqual((left["what"], left["to"], left["via"]), ("downgrade", "0.1.1.1", [MANAGER, BORN]))

    def test_with_self_protection_off_and_no_permit_nothing_is_marked(self):
        self.assertEqual(self.go_down(permit=False, protect=False), "off")
        self.assertNotIn("left", getattr(self.k, "_reseal", None) or {})

    def test_without_a_live_transaction_it_does_not_leave_nor_mark(self):
        self.start()
        self.k.permits["downgrade"] = {"what": "downgrade", "to": "0.1.1.1", "by": "mperez",
                                       "until": time.time() + 600, "used_at": None, "gate": True}
        with self.from_package(), mock.patch.object(selfprotect, "_stat", self.stat):
            self.ask({"op": "permit_check", "what": "downgrade", "to": "0.1.1.1"})
            self.alive = False                                                 # ese dpkg ya acabó
            with mock.patch.object(selfprotect, "package_transaction", lambda proc="/proc": False):
                self.assertIsNone(selfprotect.GateStopPolicy(self.k, {"protect": {"enabled": True}}).decide())
        self.assertNotIn("left", getattr(self.k, "_reseal", None) or {})


class TheReturn(_RoundTrip):
    def test_the_same_program_after_the_round_trip_is_not_the_unused_permit(self):
        self.go_down()
        self.come_back()
        self.assertEqual(self.said("self_reseal_unused"), [])
        self.assertTrue(self.k.sealed.get("reseal"))

    def test_other_accounts_after_the_authorized_downgrade_are_info_with_their_names(self):
        self.go_down()
        f = self.come_back(_carla_from_0111)
        self.assertEqual([(x["sev"], x["kind"]) for x in f], [("info", "self_accounts")])
        self.assertIn("carla", f[0]["detail"])
        self.assertNotIn("mperez", f[0]["detail"])
        self.assertFalse(selfprotect._gate_seen.get("tainted"))
        self.assertTrue(selfprotect.gate_trusted(self.ask({"op": "status"})))
        self.assertEqual(self.sweep(), [])                                     # una vez

    def test_with_the_same_accounts_there_is_nothing_to_say(self):
        self.go_down()
        self.assertEqual(self.come_back(), [])
        self.assertEqual(self.ask({"op": "status"})["resealed"]["changed"], [])

    def test_with_the_guardian_still_running_it_is_info_too(self):
        self.go_down()
        before = self.k.started
        self.by_hand(_carla_from_0111)
        self.start()
        self.k.started = before + 5
        f = self.sweep()
        self.assertEqual([(x["sev"], x["kind"]) for x in f], [("info", "self_accounts")])
        self.assertFalse(selfprotect._gate_seen.get("tainted"))

    def test_an_aborted_downgrade_brings_back_the_gate_without_an_alarm(self):
        self.go_down()
        before = self.k.started
        self.start()                                   # postinst abort-upgrade: el mismo gate vuelve
        self.k.started = before + 5
        f = self.sweep()
        self.assertEqual([x["sev"] for x in f], ["info"])


class WhoComparesTheStateOnTheWayBack(_RoundTrip):
    """El gate le dice al primer guardián de la vuelta que hubo una versión anterior con permiso, y solo a ese."""

    def setUp(self):
        super().setUp()
        self.born = {501: 11, 502: 22}
        p = mock.patch.object(selfprotect, "_start_time", lambda pid: self.born.get(pid))
        p.start()
        self.addCleanup(p.stop)

    def again(self):
        self.k.close()
        self.start()

    def test_the_first_guardian_and_no_other(self):
        self.go_down()
        self.come_back()
        self.assertEqual(self.k._return_for(501), {"to": "0.1.1.1", "by": "mperez"})
        self.assertEqual(self.k._return_for(501), {"to": "0.1.1.1", "by": "mperez"})     # el mismo, si pregunta otra vez
        self.assertIsNone(self.k._return_for(502))
        self.born[501] = 33                                                               # el mismo número, otro proceso
        self.assertIsNone(self.k._return_for(501))
        self.again()                                                                      # y el gate siguiente lo recuerda
        self.assertIsNone(self.k._return_for(502))

    def test_without_the_permit_there_is_no_return(self):
        self.go_down(permit=False, protect=False)
        self.come_back()
        self.assertIsNone(self.k._return_for(501))

    def test_not_past_its_time(self):
        self.go_down()
        self.come_back()
        epoch, seen = self.k._seen_now()
        with mock.patch.object(self.k, "_seen_now", lambda: (epoch, seen + selfprotect.RETURNED_TTL_S + 60)):
            self.assertIsNone(self.k._return_for(501))

    def test_a_process_that_is_gone_is_nobody(self):
        self.go_down()
        self.come_back()
        self.assertIsNone(self.k._return_for(777))
        self.assertIsNotNone(self.k._return_for(501))

    def test_a_removal_is_not_a_downgrade(self):
        self.go_down()
        self.come_back()
        self.k._returned_from["left"]["what"] = "remove"
        self.assertEqual(self.k._return_left(), {})
        self.assertIsNone(self.k._return_for(501))


class WithoutThePermitNothingChanges(_RoundTrip):
    def test_other_accounts_after_a_restart_stay_critical(self):
        self.go_down(permit=False, leave=False)
        self.assertEqual(self.come_back(_carla_from_0111), [])       # el gate no las toma: sigue con las suyas
        self.assertNotIn("carla", (self.k.accts or {}).get("accounts") or {})
        found = selfprotect.findings([e for e in self.k.events if e["action"] == "self_state_tampered"])
        self.assertEqual([(x["sev"], x["kind"]) for x in found], [("crit", "self_tamper")])

    def test_and_a_gate_that_took_them_without_a_permit_is_critical_for_the_guardian(self):
        self.go_down(permit=False, leave=False)
        self.by_hand(_carla_from_0111)
        before = self.k.started
        selfprotect._gate_seen.update(started=None, accounts=None)
        os.unlink(config.state_dir() / __import__("arx.accounts", fromlist=["x"]).GATE_STATE)   # sin estado: las toma
        self.start()
        self.k.started = before + 5
        f = self.sweep()
        self.assertEqual([(x["sev"], x["kind"]) for x in f], [("crit", "self_tamper")])

    def test_a_used_permit_without_the_gate_leaving_for_it_compares_with_what_was_sealed(self):
        self.go_down(leave=False)
        self.come_back()
        self.assertEqual(self.said("self_reseal_unused"), ["self_reseal_unused"])
        self.assertFalse(self.k.sealed.get("reseal"))

    def test_a_status_that_says_resealed_without_left_is_not_a_permitted_return(self):
        st = {"started": 1.0, "accounts": "x", "resealed": {"what": "downgrade", "left": False, "changed": []}}
        self.assertFalse(selfprotect._permitted_return(st))
        st["resealed"] = {"what": "upgrade", "left": True}
        self.assertFalse(selfprotect._permitted_return(st))


class TheGuardiansProbesAreNoOnesAttempts(_RoundTrip):
    """Al irse por la transacción, el guardián prueba con un hijo suyo, sin registrar, que el conjunto le niega
    escribir en sus mapas (MAPW_MARK). En una actualización esos pids se los da al gate el relevo; en una bajada no hay
    relevo: van con el «package_stop» (si no, la versión anterior leía esa negativa como una señal 249, crítico)."""

    def test_the_package_stop_brings_them(self):
        from _cuentas_fake import GUARD
        self.start()
        with mock.patch.object(selfprotect, "is_service", lambda p: p == GUARD), mock.patch.object(self, "pid", GUARD):
            self.assertTrue(self.ask({"op": "package_stop", "probes": [3567, "x", -1]})["ok"])
        self.assertEqual(self.k._probe_ok, {3567})

    def test_only_from_the_guardian(self):
        self.start()
        self.ask({"op": "package_stop", "probes": [3567]})
        self.assertFalse(getattr(self.k, "_probe_ok", set()))

    def test_the_guardian_sends_them(self):
        sent = []
        with mock.patch.object(selfprotect, "_probe_pids", [3567]), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: sent.append(req) or {"ok": True}), \
                mock.patch.object(selfprotect, "guardian_leave_secrets", lambda why: None), \
                mock.patch.object(selfprotect, "exit_now", lambda *a, **k: None):
            p = selfprotect.StopPolicy({"protect": {"enabled": True}})
            p.leave("package")
        self.assertEqual(sent, [{"op": "package_stop", "probes": [3567]}])


class TheDNSWatchLeavesForTheTransactionTheGateVouchesFor(_RoundTrip):
    """El vigía del DNS no puede leer el paquete que se instala (sin CAP_SYS_PTRACE no ve los descriptores del gestor):
    juzgándola él, una bajada le parecía una retirada sin permiso (un aviso alto por cada vuelta de su espera) y negaba
    el SIGTERM, y con el gate vivo nadie podía matarlo. Con la parada planeada de la transacción, pregunta al gate si hay
    un permiso usado por un gestor de paquetes que sigue, y se va por él."""

    def policy(self, live):
        asked = []

        def ask(req, **kw):
            asked.append(req["op"])
            return {"ok": True, "live": live} if req["op"] == "package_permitted" else None
        p = selfprotect.StopPolicy({"protect": {"enabled": True}}, ask=ask, gate_vouches=True)
        return p, asked

    def decide(self, p):
        with mock.patch.object(selfprotect.os.path, "exists", lambda path: path == selfprotect.PLANNED_STOP), \
                mock.patch.object(selfprotect, "package_transaction", lambda proc="/proc": True):
            return p.decide()

    def test_with_the_gate_vouching_it_leaves_without_judging_the_package(self):
        p, asked = self.policy(True)
        with mock.patch.object(p, "_package_without_permit", lambda **k: self.fail("no lo juzga él")):
            self.assertEqual(self.decide(p), "package")
        self.assertIn("package_permitted", asked)

    def test_without_it_it_judges_as_always(self):
        p, _asked = self.policy(False)
        with mock.patch.object(p, "_package_without_permit", lambda **k: "sin permiso"):
            self.assertIsNone(self.decide(p))
        self.assertEqual(p.why_refused, "sin permiso")

    def test_the_guardian_still_judges_the_package_itself(self):
        p = selfprotect.StopPolicy({"protect": {"enabled": True}}, ask=lambda req, **kw: {"ok": True, "live": True})
        with mock.patch.object(p, "_package_without_permit", lambda **k: "sin permiso"):
            self.assertIsNone(self.decide(p))

    def test_the_gate_says_whether_a_used_permit_has_its_transaction_alive(self):
        self.start()
        self.k.permits["downgrade"] = {"what": "downgrade", "to": "0.1.1.1", "by": "mperez",
                                       "until": time.time() + 600, "used_at": None, "gate": True}
        with self.from_package(), mock.patch.object(selfprotect, "_stat", self.stat):
            self.ask({"op": "permit_check", "what": "downgrade", "to": "0.1.1.1"})
            self.assertEqual(self.ask({"op": "package_permitted"}), {"ok": True, "live": True, "what": "downgrade"})
            self.alive = False
            self.assertEqual(self.ask({"op": "package_permitted"}), {"ok": True, "live": False})

    def test_the_dns_watch_asks_the_gate(self):
        import inspect
        from arx.modules import dnsearly
        self.assertIn("gate_vouches=True", inspect.getsource(dnsearly.run_service))


class TheOlderVersionsPreinstAsksTheInstalledArx(_RoundTrip):
    """dpkg: prerm de la instalada (aparta guardián y gate) → preinst de la anterior, que pregunta al Arx instalado por
    el permiso. El gate ya no está: vale el permiso con el que se fue, para esa transacción y nadie más."""

    def setUp(self):
        super().setUp()
        from arx.modules import upgrade_permit as up
        self.up = up
        self.absent = True
        for p in (mock.patch.object(up, "_say", lambda *a, **k: None),
                  mock.patch.object(up, "_record", lambda *a, **k: None),
                  mock.patch.object(selfprotect, "gate_absent", lambda: self.absent)):
            p.start()
            self.addCleanup(p.stop)
        self.me = os.getpid()
        self.child = True       # quien pregunta es un hijo del dpkg de la transacción

    def tree(self, pid):
        if pid == self.me:
            return (MANAGER if self.child else 4321, 5)
        return self.stat(pid)

    def ask_preinst(self, to="0.1.1.1"):
        with mock.patch.object(selfprotect, "_stat", self.tree):
            return self.up.check("upgrade", to, background=True)

    def gone(self, **kw):
        self.go_down(**kw)
        self.k = None
        __import__("arx.accounts", fromlist=["x"])._forget_gate()

    def test_the_same_transaction_passes(self):
        self.gone()
        self.assertEqual(self.ask_preinst(), (True, ""))

    def test_nobody_else(self):
        self.gone()
        self.child = False
        self.assertFalse(self.ask_preinst()[0])

    def test_not_after_the_transaction(self):
        self.gone()
        self.alive = False
        self.assertFalse(self.ask_preinst()[0])

    def test_not_for_another_version(self):
        self.gone()
        self.assertFalse(self.ask_preinst("0.1.1")[0])

    def test_not_once_the_permit_expired_nor_for_something_else(self):
        self.gone()
        with mock.patch.object(selfprotect, "_stat", self.tree):
            self.assertIsNotNone(self.up.left_permit("downgrade", "0.1.1.1", time.time()))
            self.assertIsNone(self.up.left_permit("downgrade", "0.1.1.1", time.time() + 3600))
            self.assertIsNone(self.up.left_permit("remove", None, time.time()))

    def test_not_while_a_gate_runs(self):
        self.gone()
        self.absent = False
        self.assertFalse(self.ask_preinst()[0])

    def test_not_without_the_gate_having_left_for_it(self):
        self.gone(leave=False)
        self.assertFalse(self.ask_preinst()[0])

    def test_not_with_the_state_forged(self):
        self.gone()
        path = config.state_dir() / __import__("arx.accounts", fromlist=["x"]).GATE_STATE
        d = __import__("json").loads(path.read_text())
        d["reseal"]["left"]["to"] = "0.1.1"
        path.write_text(__import__("json").dumps(d))
        self.assertFalse(self.ask_preinst("0.1.1")[0])

    def test_the_prerm_that_could_not_get_arx_out_of_the_way_refuses_it_even_with_the_gate(self):
        self.start()
        self.k.permits["downgrade"] = {"what": "downgrade", "to": "0.1.1.1", "by": "mperez",
                                       "until": time.time() + 600, "used_at": None, "gate": True}
        self.absent = False
        self.assertTrue(self.ask_preinst()[0])                      # el gate vivo, con el permiso
        self.k.refused_downgrade = lambda: [MANAGER, BORN]          # el prerm: el gate no se fue, y lo anotó
        self.assertFalse(self.ask_preinst()[0])
        self.k.refused_downgrade = lambda: [MANAGER, 1]             # el de otra transacción no cuenta
        self.assertTrue(self.ask_preinst()[0])
        Path(os.path.join(self.tmp, "downgrade-refused")).write_text(f"{MANAGER} {BORN}\n")
        self.assertTrue(self.ask_preinst()[0])                      # un fichero suelto no niega nada


# La unidad del gate de 0.1.1.1 (la que su refresh-maintenance escribió y selló en la bajada), con el ExecStart del lab
GATE_UNIT_0111 = os.path.join(HERE, "data", "arx-gate-0.1.1.1.service")
EXEC = "/usr/bin/python3 -I -S /usr/lib/arx/arx.pyz"


class TheGateUnitOfThisVersionBeforeItsGateStarts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, self.tmp, True)
        d = Path(self.tmp)
        self.paths = {"unit": d / "arx.service", "gate": d / "arx-gate.service"}
        env = mock.patch.dict(os.environ, {"ARX_STATE_DIR": str(d / "s")})
        env.start()
        self.addCleanup(env.stop)
        os.makedirs(d / "s")
        for p in (mock.patch.object(service, "UNIT_PATH", str(self.paths["unit"])),
                  mock.patch.object(gate, "UNIT_PATH", str(self.paths["gate"])),
                  mock.patch.object(tpmlock, "UNIT_PATH", str(d / "arx-tpm-lock.service")),
                  mock.patch.object(custodyboot, "UNIT_PATH", str(d / custodyboot.UNIT)),
                  # las demás (las que esta versión trae y 0.1.1.1 no tenía), también en la carpeta de la prueba
                  *(mock.patch.object(service, k, str(d / os.path.basename(getattr(service, k))))
                    for k in ("EARLY_UNIT_PATH", "DOWN_UNIT_PATH", "REVIVE_UNIT_PATH", "REVIVE_TIMER_PATH", "SCRUB_UNIT_PATH",
                              "TXWATCH_UNIT_PATH", "TXWATCH_TIMER_PATH"))):
            p.start()
            self.addCleanup(p.stop)
        self.paths["unit"].write_text(service.unit_text(EXEC, True))
        self.paths["gate"].write_text(Path(GATE_UNIT_0111).read_text())

    def seal(self):
        return {str(self.paths["unit"]): service._sha(str(self.paths["unit"])),
                str(self.paths["gate"]): service._sha(str(self.paths["gate"]))}

    def test_the_fixture_is_the_unit_of_0111(self):
        text = Path(GATE_UNIT_0111).read_text()
        self.assertIn("MemoryMax=256M", text)
        self.assertIn("TasksMax=16", text)
        self.assertIn(f"ExecStart={EXEC} gate", text)

    def test_the_unit_that_0111_sealed_is_rewritten_with_the_limits_of_this_version(self):
        config.write_json(config.state_dir() / "self.json", self.seal())
        done, failed = service.place_units(service._units_to_refresh(service.sealed_units()))
        self.assertEqual(failed, [])
        self.assertIn(str(self.paths["gate"]), done)
        text = self.paths["gate"].read_text()
        self.assertEqual(text, gate.unit_text(EXEC))
        self.assertIn(f"MemoryMax={gate.GATE_MEMORY_MAX_TEXT}", text)
        self.assertIn(f"TasksMax={gate.GATE_TASKS_MAX}", text)
        self.assertEqual(service.sealed_units()[str(self.paths["gate"])], hashlib.sha256(text.encode()).hexdigest())

    def test_and_before_the_gate_starts(self):
        """refresh-maintenance: la unidad nueva, escrita; después el daemon-reload y solo entonces el arranque."""
        order = []
        real = service.place_units

        def place(texts):
            out = real(texts)
            order.append(("units", self.paths["gate"].read_text() == gate.unit_text(EXEC)))
            return out

        def run(argv, **kw):
            order.append(tuple(argv[1:]))
            return mock.Mock(returncode=0, stdout="", stderr="")
        config.write_json(config.state_dir() / "self.json", self.seal())
        from arx.modules import dnsearly
        with mock.patch.object(service, "_systemd_available", lambda: True), \
                mock.patch.object(service, "_is_root", lambda: True), \
                mock.patch.object(service, "_refresh_auto_timer", lambda: None), \
                mock.patch.object(service, "MAINTENANCE_SLICE_PATH", os.path.join(self.tmp, "arx-maintenance.slice")), \
                mock.patch.object(service, "SLICE_PATH", os.path.join(self.tmp, "arx.slice")), \
                mock.patch.object(service, "_persist_audit_rules", lambda: None), \
                mock.patch.object(service, "place_units", place), \
                mock.patch.object(dnsearly, "UNIT_PATH", os.path.join(self.tmp, "arx-dnsearly.service")), \
                mock.patch.object(service, "_install_dnsearly", lambda e: True), \
                mock.patch.object(selfprotect, "settings", lambda cfg: {"enabled": False}), \
                mock.patch.object(service.runcmd, "run", run):
            self.assertEqual(service.refresh_maintenance(), 0)
        self.assertEqual(order[0], ("units", True))
        self.assertLess(order.index(("daemon-reload",)), order.index(("start", "arx-gate")))


class TheDNSWatchComesBackEnabled(TheGateUnitOfThisVersionBeforeItsGateStarts):
    """Tras una bajada que lo deshabilitó (la anterior no lo conoce), refresh-maintenance lo vuelve a habilitar y arrancar
    si lo estaba (la marca, en el estado); si no hay marca, lo que el dueño dejó."""

    def refresh(self, marked):
        from arx.modules import dnsearly
        unit = os.path.join(self.tmp, "arx-dnsearly.service")
        Path(unit).write_text("x")
        mark = config.state_dir() / dnsearly.REENABLE_MARK
        if marked:
            mark.write_text("")
        installed = []
        config.write_json(config.state_dir() / "self.json", self.seal())
        with mock.patch.object(service, "_systemd_available", lambda: True), \
                mock.patch.object(service, "_is_root", lambda: True), \
                mock.patch.object(service, "_refresh_auto_timer", lambda: None), \
                mock.patch.object(service, "MAINTENANCE_SLICE_PATH", os.path.join(self.tmp, "arx-maintenance.slice")), \
                mock.patch.object(service, "SLICE_PATH", os.path.join(self.tmp, "arx.slice")), \
                mock.patch.object(service, "_persist_audit_rules", lambda: None), \
                mock.patch.object(dnsearly, "UNIT_PATH", unit), \
                mock.patch.object(service, "_install_dnsearly", lambda e: installed.append(e) or True), \
                mock.patch.object(selfprotect, "settings", lambda cfg: {"enabled": False}), \
                mock.patch.object(service.runcmd, "run", lambda argv, **kw: mock.Mock(returncode=0, stdout="")):
            self.assertEqual(service.refresh_maintenance(), 0)
        return installed, mark.exists()

    def test_marked_it_is_enabled_and_started_again(self):
        installed, left = self.refresh(True)
        self.assertEqual(installed, [EXEC])
        self.assertFalse(left)

    def test_unmarked_it_is_left_as_it_is(self):
        self.assertEqual(self.refresh(False), ([], False))


if __name__ == "__main__":
    unittest.main()
