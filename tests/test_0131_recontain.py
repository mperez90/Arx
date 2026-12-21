"""rc12 · B100 (servidor de pruebas, 11-dic): la decisión de una persona manda, también 24 h después.

El 10-dic a las 15:25 UTC la oficina simulada abrió por Samba un cebo de ransomware para escribir (B91, un falso
positivo del montaje): Arx contuvo la cuenta `contabilidad`. A las 15:39 llegó otro cebo del mismo proceso, que quedó
y el barrido lo siguió viendo (un hallazgo persistente: el mismo proceso). A las 19:48 una persona desbloqueó la
cuenta. El 11-dic a las 15:25, sin nada nuevo, Arx la volvió a contener (Unix y Samba) con esa misma prueba, y así
habría seguido cada día (también sin desbloqueo): al contener, las señales pasan al historial, y `note` solo miraba
las señales vigentes para no repetir: el barrido siguiente volvía a anotar el mismo hallazgo como señal nueva; mientras
la cuenta estaba contenida no hacía nada («no corre de nuevo»), y al caducar la marca de «ya contenida» (24 h) esa
señal, aún en su ventana, contenía otra vez. Lo pendiente (Tier 2) tenía el mismo problema con su hora."""
import os
import sys
import unittest
from datetime import timedelta
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import _intrusion_base as T  # noqa: E402
from arx.modules import intrusion, response  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)

BAIT = "/srv/empresa/contabilidad/cebo.docx"   # la ruta no importa aquí: lo que se prueba es la decisión


def bait(pid):
    return {"kind": "ransomware", "sev": "crit", "fp_key": f"ransomware|smbd|{pid}",
            "detail": f"ransomware parado antes de tocar un byte: /usr/sbin/smbd (pid {pid}) intentó abrir para "
                      f"escribir un fichero cebo ({BAIT})",
            "target": {"exe": "/usr/sbin/smbd", "pids": [pid], "path": BAIT}}


@_fakeproc.isolated
class HumanDecisionStands(T.Base):
    def setUp(self):
        super().setUp()
        for name, uid in (("contabilidad", 1016),):
            T.ACCOUNTS[name] = (uid, "/bin/bash")
            self.addCleanup(T.ACCOUNTS.pop, name, None)
        for pid in (171433, 171916, 180000):
            T.OWNERS[pid] = "contabilidad"
            self.addCleanup(T.OWNERS.pop, pid, None)
        self.t0 = self.now
        # como en el señuelo: lo pendiente sigue pendiente (allí quedaban 9 decisiones sin tomar)
        p = mock.patch.object(intrusion, "decide_pending", lambda after, now=None: [])
        p.start()
        self.addCleanup(p.stop)

    def step(self, findings, at):
        return intrusion.step(findings, {"intrusion": {"mode": "autonomous"}}, True, now=at)

    def pend(self, finding, at):
        response._save_pending(response._load_pending() + [{
            "id": response.fingerprint(finding)[:6], "sev": finding["sev"], "kind": finding["kind"],
            "detail": finding["detail"], "target": finding["target"], "fp_key": finding["fp_key"],
            "remediation": "x", "at": response._iso(at)}])

    def unlock(self, user, at):
        response._save_blocks(response._load_blocks() + [{"fp": "lock", "detail": "cuenta", "revert": {
            "tool": "usermod", "user": user}, "applied_at": response._iso(at)}])
        with mock.patch.object(response, "_now", lambda: at), \
                mock.patch.object(intrusion, "_now", lambda: at):
            self.assertIsNotNone(response.unlock_account(user))

    def contained(self):
        return [u for u, _by in self.locked if u == "contabilidad"]

    def test_the_decoy_timeline_contains_once(self):
        first, second = bait(171433), bait(171916)
        self.step([first], self.t0)                                        # 15:25: contenida (impacto)
        self.assertEqual(len(self.contained()), 1)
        for m in range(14, 263, 1):                                        # 15:39: otro cebo, y el barrido lo sigue viendo
            self.step([second], self.t0 + timedelta(minutes=m))
        self.unlock("contabilidad", self.t0 + timedelta(hours=4, minutes=23))   # 19:48: una persona la desbloquea
        before = len(self.contained())   # (otro proceso que tocó un cebo mientras tanto también contuvo)
        for h in range(5, 74, 1):                                          # tres días de barridos, el mismo hallazgo
            self.step([second], self.t0 + timedelta(hours=h))
        self.assertEqual(len(self.contained()), before, "la misma prueba volvió a contener una cuenta desbloqueada")

    def test_the_same_evidence_never_contains_twice_even_without_a_person(self):
        second = bait(171916)
        self.step([second], self.t0)
        for h in range(1, 74):                                             # el mismo proceso, visto cada hora 3 días
            self.step([second], self.t0 + timedelta(hours=h))
        self.assertEqual(len(self.contained()), 1)

    def test_pending_evidence_keeps_its_own_time(self):
        """Lo pendiente es lo que pasó cuando pasó: pasada la ventana (24 h) no empieza ninguna historia."""
        old = bait(171916)
        self.pend(old, self.t0 - timedelta(hours=30))
        self.step([], self.t0)
        self.assertEqual(self.contained(), [])

    def test_something_new_after_the_unlock_still_counts(self):
        self.step([bait(171433)], self.t0)
        self.unlock("contabilidad", self.t0 + timedelta(hours=1))
        self.step([bait(180000)], self.t0 + timedelta(hours=2))            # otro proceso, otra vez: sí
        self.assertEqual(len(self.contained()), 2)


if __name__ == "__main__":
    unittest.main()
