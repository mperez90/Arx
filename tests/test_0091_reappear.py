"""Piloto B, f5-lenta-2 (2026-11-29 08:05): la misma concesión de sudoers que f5-lenta había plantado y la limpieza
había quitado 16 h antes volvió, letra a letra, con las mismas huellas (`integrity|ruta|sha`). Ningún host dio el crit
«sudoers_d concede algo nuevo»: `handle` solo llama nuevo a una huella que nunca vio, y nada anotaba que la amenaza se
había ido. Solo avisó auditd (high, uno por escritura); sin auditd, una reinfección idéntica pasaba en silencio.

Regla: un hallazgo de ESTADO (integridad de ficheros, SUID nuevo, cuenta con uid 0) que un barrido que lo mira ya no ve
se anota como ido; si vuelve, es otra vez: nuevo, con su aviso. Lo de comportamiento (puertos, procesos, ejecutables) va
y viene por naturaleza y sigue como antes. Un barrido que no miró ese ámbito (el ligero no mira ficheros; el SUID va por
horas; uid 0 con su detección rota) no da nada por ido. Una ráfaga abierta sigue viva aunque el fichero se vea un
momento limpio.

Corre con:  python -m unittest discover -s tests
"""
import argparse
import contextlib
import io
import shutil  # noqa: E402
import os

os.environ["ARX_LANG"] = "es"

import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import cli  # noqa: E402
from arx.modules import burst, guard, response  # noqa: E402

PATH = "/etc/sudoers.d/zz-f5-lenta"


def grant(sha="a1"):
    return {"sev": "crit", "kind": "integrity", "set": "integrity", "item": PATH,
            "detail": f"{PATH}: sudoers_d concede algo nuevo: nobody ALL=(ALL) NOPASSWD: ALL",
            "fp_key": f"integrity|{PATH}|{sha}", "target": {"file": "sudoers_d", "path": PATH}}


UID0 = {"sev": "crit", "kind": "uid0_account", "detail": "cuenta con uid 0 distinta de root: evil3",
        "fp_key": "uid0_account|cuenta con uid 0 distinta de root: evil3"}
SUID = {"sev": "crit", "kind": "suid_new", "detail": "binario SUID nuevo: /tmp/x", "set": "suid_binaries",
        "item": "/tmp/x", "fp_key": "suid_new|binario SUID nuevo: /tmp/x"}
PORT = {"sev": "high", "kind": "listen_ports", "set": "listen_ports", "item": "tcp/8080",
        "detail": "nuevo en listen_ports: tcp/8080", "fp_key": "listen_ports|nuevo en listen_ports: tcp/8080"}


class _State(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.environ["ARX_STATE_DIR"], os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "s"), os.path.join(d, "c")
        response._pending_seen.clear()
        burst.reset()
        self.addCleanup(burst.reset)
        p = mock.patch.object(response, "record", lambda *a, **k: None)
        p.start()
        self.addCleanup(p.stop)


class Scope(unittest.TestCase):
    def test_what_counts_as_state(self):
        self.assertEqual(response.state_scope(grant()), "files")
        self.assertEqual(response.state_scope(UID0), "uid0")
        self.assertEqual(response.state_scope(SUID), "suid")
        self.assertEqual(response.state_scope({"kind": "integrity", "item": "suid_set"}), "suid")
        self.assertEqual(response.state_scope(PORT), "ports")  # piloto E: el mismo puerto reabierto no avisaba
        for f in ({"kind": "processes"}, {"kind": "executables"}, {"kind": "login_users"},
                  {"kind": "unexpected_exec"}, {"kind": "auditd"}, {}):
            self.assertIsNone(response.state_scope(f))


class GoneAndBack(_State):
    def test_a_grant_that_was_cleaned_and_comes_back_is_new_again(self):
        self.assertTrue(response.handle(grant())["new"])
        self.assertFalse(response.handle(grant())["new"], "mientras sigue ahí, el mismo incidente")
        self.assertEqual(response.settle_state(set(), {"files"}), 1)  # la limpieza: el barrido ya no lo ve
        o = response.handle(grant())
        self.assertTrue(o["new"])
        self.assertIn("reappeared", o)
        self.assertFalse(response.handle(grant())["new"], "y vuelve a ser el mismo mientras siga")

    def test_aslr_turned_off_again_after_it_was_restored_is_new_again(self):
        """ATT&CK A5: la segunda vez que se apagaba ASLR (tras restaurarlo, sin aceptar nada) no avisaba."""
        aslr = {"sev": "high", "kind": "sysctl_weakened", "set": "sysctl", "item": "kernel.randomize_va_space=0",
                "detail": "kernel.randomize_va_space changed to 0 (it was 2)",
                "fp_key": "sysctl_weakened|kernel.randomize_va_space=0"}
        self.assertEqual(response.state_scope(aslr), "sysctl")
        self.assertTrue(response.handle(aslr)["new"])
        self.assertEqual(response.settle_state(set(), {"sysctl"}), 1)   # restaurado: el barrido de sysctl no lo ve
        self.assertTrue(response.handle(aslr)["new"])

    def test_present_in_the_sweep_is_not_gone(self):
        fp = response.handle(grant())["fp"]
        self.assertEqual(response.settle_state({fp}, {"files"}), 0)
        self.assertFalse(response.handle(grant())["new"])

    def test_a_sweep_that_did_not_look_gives_nothing_up(self):
        response.handle(grant())
        response.handle(UID0)
        response.handle(SUID)
        self.assertEqual(response.settle_state(set(), {"uid0"}), 1)   # el ligero: solo uid 0
        self.assertFalse(response.handle(grant())["new"])
        self.assertFalse(response.handle(SUID)["new"])
        self.assertTrue(response.handle(UID0)["new"])

    def test_behaviour_comes_and_goes_as_before(self):
        response.handle(PORT)
        self.assertEqual(response.settle_state(set(), {"files", "suid", "uid0"}), 0)
        self.assertFalse(response.handle(PORT)["new"])

    def test_a_port_that_closed_and_reopens_is_new_again(self):
        self.assertTrue(response.handle(PORT)["new"])
        self.assertFalse(response.handle(PORT)["new"], "mientras escucha, el mismo incidente")
        self.assertEqual(response.settle_state(set(), {"ports"}), 1)  # el barrido ya no lo ve escuchar
        o = response.handle(PORT)
        self.assertTrue(o["new"])
        self.assertIn("reappeared", o)

    def test_gone_twice_is_marked_once(self):
        response.handle(grant())
        self.assertEqual(response.settle_state(set(), {"files"}), 1)
        self.assertEqual(response.settle_state(set(), {"files"}), 0, "sin reescribir el estado en cada barrido")


class _Sweeps(_State):
    def _sweep(self, files=(), uid0=(), full=True, include_suid=False, uid0_broken=False, ports=None):
        def detect(**k):
            if uid0_broken:
                raise OSError("getent")
            return [dict(f) for f in uid0]
        stubs = {(guard, "_integrity_drift"): lambda *a, **k: [dict(f) for f in files],
                 (guard.sensors, "detect_uid0_accounts"): detect,
                 (guard.sensors, "collect_events"): lambda: [],
                 (guard.response, "restore_kernel_blocks"): lambda: None,
                 (guard.response, "ensure_nft_tracking"): lambda: True,
                 (guard.baseline, "snapshot"): lambda: {"sets": {"listen_ports": ["tcp 22 all"] + [
                     p["item"] for p in ports or []]}} if ports is not None else {},
                 (guard.baseline, "compare"): lambda b, s: [dict(p) for p in ports or []],
                 (guard.canaries, "check"): lambda: [], (guard.vaccines, "findings"): lambda **k: [],
                 (guard.profile, "sweep"): lambda **k: [],
                 (guard, "_detectors_010"): lambda base, snap, sets: [],  # los de 0.1.0: no son de esta prueba
                 (guard.pressure, "psi"): lambda: None}  # el PSI del host (un runner cargado) no es de esta prueba
        ps = [mock.patch.object(o, n, v) for (o, n), v in stubs.items()]
        ps.append(mock.patch.object(guard, "_self_checked", [time.monotonic()]))
        for p in ps:
            p.start()
        try:
            _, outcomes = guard.sweep({}, full=full, include_suid=include_suid)
        finally:
            for p in ps:
                p.stop()
        return [o for o in outcomes if o.get("new")]


class InTheSweep(_Sweeps):
    """El guardián: qué da por ido cada barrido."""

    def test_f5_lenta_2(self):
        self.assertEqual(len(self._sweep(files=[grant()])), 1)       # f5-lenta: aviso
        self.assertEqual(self._sweep(files=[grant()]), [])           # sigue ahí: nada nuevo
        self.assertEqual(self._sweep(files=[]), [])                  # limpia-lenta: se fue
        again = self._sweep(files=[grant()])                         # f5-lenta-2, 16 h después
        self.assertEqual(len(again), 1)
        self.assertEqual(again[0]["sev"], "crit")

    def test_a_listener_reopened_on_the_same_port_alerts_again_even_in_light_sweeps(self):
        self.assertEqual(len(self._sweep(ports=[PORT], full=False)), 1)
        self.assertEqual(self._sweep(ports=[PORT], full=False), [])     # sigue escuchando
        self.assertEqual(self._sweep(ports=[], full=False), [])         # cerró
        self.assertEqual(len(self._sweep(ports=[PORT], full=False)), 1)  # reabierto: otra vez

    def test_an_empty_port_reading_closes_nothing(self):
        self._sweep(ports=[PORT])
        self._sweep()  # sin lectura de puertos (ss falló): no se da nada por cerrado
        self.assertEqual(self._sweep(ports=[PORT]), [])

    def test_a_light_sweep_does_not_give_files_up(self):
        self._sweep(files=[grant()])
        self._sweep(files=[], full=False)                            # el ligero no mira ficheros
        self.assertEqual(self._sweep(files=[grant()]), [])

    def test_suid_only_when_suid_was_looked_at(self):
        self._sweep(files=[SUID], include_suid=True)
        self._sweep(files=[], include_suid=False)                    # un barrido completo sin la ronda de SUID
        self.assertEqual(self._sweep(files=[SUID], include_suid=True), [])
        self._sweep(files=[], include_suid=True)                     # la ronda de SUID: ya no está
        self.assertEqual(len(self._sweep(files=[SUID], include_suid=True)), 1)

    def test_a_broken_uid0_detection_gives_nothing_up(self):
        self._sweep(uid0=[UID0])
        self._sweep(uid0_broken=True)
        self.assertEqual(self._sweep(uid0=[UID0]), [])
        self._sweep(uid0=[])
        self.assertEqual(len(self._sweep(uid0=[UID0])), 1)

    def test_an_overflowing_group_gives_no_file_up(self):
        # con un grupo desbordado no se miró cada fichero: lo que no salió puede seguir ahí (RV de Q)
        overflow = {"sev": "high", "kind": "integrity", "set": "integrity", "item": "cron",
                    "detail": "demasiados ficheros en cron", "fp_key": "integrity|overflow|cron",
                    "target": {"file": "cron"}}
        self._sweep(files=[grant()])
        self._sweep(files=[overflow])
        self.assertEqual(self._sweep(files=[grant(), overflow]), [])

    def test_a_broken_burst_registry_does_not_break_the_sweep(self):
        self._sweep(files=[grant()])
        with mock.patch.object(guard.burst, "open_roots", side_effect=OSError("disco")):
            self._sweep(files=[])  # sin poder saber qué ráfagas siguen abiertas, no se da nada por ido
        self.assertNotIn("gone_at", response.load_findings()[response.fingerprint(grant())])

    def test_an_open_burst_survives_a_clean_moment(self):
        # en mitad de la escritura el fichero se ve un instante «limpio» (vacío = mismo significado): la ráfaga sigue
        self._sweep(files=[grant("n")])
        root = response.fingerprint(grant("n"))
        with mock.patch.object(guard.burst, "open_roots", return_value=[grant("n")["fp_key"]]):
            self._sweep(files=[])
        self.assertNotIn("gone_at", response.load_findings()[root])


def package(ver="1.0"):
    return {"sev": "crit", "kind": "unverified_change", "set": "pkg_trust", "item": f"unverified|foo|{ver}",
            "detail": f"el paquete foo cambió a {ver}", "fp_key": "unverified_change|foo"}


class WhatCanBeAccepted(_Sweeps):
    """`arx accept` sin argumentos ofrece lo que sigue abierto; lo que ya no se ve o ya es normal, no."""

    def _listed(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli.cmd_accept(argparse.Namespace(fp=None)), 0)
        return out.getvalue()

    def test_a_finding_the_sweep_no_longer_sees_is_not_offered(self):
        fp = response.handle(grant())["fp"]
        self.assertIn(fp, self._listed())
        response.settle_state(set(), {"files"})
        self.assertNotIn(fp, self._listed())
        response.handle(grant())
        self.assertIn(fp, self._listed(), "si vuelve, se ofrece otra vez")

    def test_what_the_baseline_already_holds_is_not_offered(self):
        one = {"sev": "high", "kind": "kernel_modules", "set": "kernel_modules", "item": "wg", "detail": "módulo wg"}
        two = {"sev": "med", "kind": "audit_mutes", "set": "audit_mutes", "item": "a + b", "detail": "reglas a y b"}
        fps = [response.handle(f)["fp"] for f in (one, two)]
        with mock.patch.object(guard.baseline, "load", lambda *a, **k: {"sets": {"kernel_modules": {"wg": 1},
                                                                                 "audit_mutes": {"a": 1}}}):
            text = self._listed()
        self.assertNotIn(fps[0], text)
        self.assertIn(fps[1], text, "una de las dos sigue sin aceptar")

    def test_a_package_notice_closes_with_the_sweep_that_no_longer_has_it(self):
        from arx.modules import pkgseal
        fp = response.fingerprint(package())
        with mock.patch.object(pkgseal, "findings", lambda **k: [package()]):
            self.assertEqual(len(self._sweep(full=False)), 1)
            self.assertEqual(self._sweep(full=False), [])
        with mock.patch.object(pkgseal, "findings", side_effect=OSError("disco")):
            self._sweep(full=False)
        self.assertIn(fp, self._listed(), "sin poder mirarlo no se cierra nada")
        with mock.patch.object(pkgseal, "findings", lambda **k: []):
            self._sweep(full=False)
        self.assertNotIn(fp, self._listed())
        with mock.patch.object(pkgseal, "findings", lambda **k: [package("2.0")]):
            self.assertEqual(len(self._sweep(full=False)), 1)
        self.assertEqual(response.load_findings()[fp]["item"], "unverified|foo|2.0", "se acepta lo de ahora")


if __name__ == "__main__":
    unittest.main()
