"""Pista Q · M5 — eventos en lugar de sondeo (v0.0.9.1). Pruebas en ROJO (TDD) + interfaz. SIN implementar.

Hoy casi todo va por sondeo cada 30 s: un cambio de configuración tarda hasta un barrido. M5 pone eventos
(inotify en las rutas vigiladas, señales de systemd por D-Bus, vigilancia de dpkg) para detectar en segundos, con
el barrido como RED DE SEGURIDAD cada pocos minutos. Criterios (plan maestro §2): latencia de configuración ≤ 5 s;
CPU en reposo < 0,3 %.

M5 es de la pista S (arx-98); aquí Q deja la interfaz mínima y las pruebas en rojo para que no se implemente a
ciegas, y el lab que mide los dos criterios. Nada de esto existe aún: las pruebas fallan hasta que se implemente.

## Interfaz mínima esperada (`arx.modules.events`)

`events.available() -> dict`            {"inotify": bool, "sdbus": bool, "dpkg": bool} — qué fuentes hay aquí.
`events.integrity_watch_paths() -> list[str]`  los DIRECTORIOS a vigilar con inotify, derivados de
    `integrity.groups()` (apt, systemd, cron, sudoers.d, .ssh…): nunca menos cobertura que el barrido.
`events.BACKUP_SWEEP_S: int`            el barrido pasa a este intervalo (red de seguridad, ≥ 120 s) cuando los
    eventos cubren la vía rápida; sin eventos, sigue el de 30 s.
`events.LATENCY_BUDGET_S: float`        presupuesto de latencia de un evento → acción (≤ 5 s).
`events.start(on_event) -> handle`      arranca los vigilantes; ante un cambio llama a `on_event(reason)` dentro
    del presupuesto. No bloquea; degrada de forma explícita si una fuente falta (como el resto de sensores).
`events.stop(handle) -> None`           para los vigilantes y libera marcas de inotify.

Propiedades que el lab mide en real (no aquí): detección ≤ 5 s; CPU en reposo < 0,3 %.

Ejecutar:  python3 -m pytest tests/test_m5_events.py -q
"""
import os

os.environ["ARX_LANG"] = "es"

import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))


class M5Interface(unittest.TestCase):

    def test_module_defines_the_interface(self):
        from arx.modules import events
        for name in ("available", "integrity_watch_paths", "start", "stop", "BACKUP_SWEEP_S", "LATENCY_BUDGET_S"):
            self.assertTrue(hasattr(events, name), name)

    def test_latency_budget_is_at_most_5_seconds(self):
        from arx.modules import events
        self.assertLessEqual(events.LATENCY_BUDGET_S, 5)

    def test_backup_sweep_is_slower_than_the_poll_but_still_a_net(self):
        from arx.modules import events
        self.assertGreaterEqual(events.BACKUP_SWEEP_S, 120)   # el barrido es respaldo, no la vía principal
        self.assertLessEqual(events.BACKUP_SWEEP_S, 600)      # pero sigue siendo una red (unos minutos)

    def test_watch_paths_cover_the_integrity_dirs(self):
        from arx.modules import events, integrity
        watched = set(events.integrity_watch_paths())
        # cada DIRECTORIO de un fichero de integridad debe estar cubierto por inotify (nunca menos que el barrido)
        for group, paths in integrity.groups().items():
            for p in paths:
                d = os.path.dirname(p)
                self.assertTrue(any(d == w or d.startswith(w.rstrip("/") + "/") or w == d for w in watched),
                                f"{d} ({group}) sin vigilancia de eventos")

    def test_available_reports_each_source(self):
        from arx.modules import events
        a = events.available()
        self.assertEqual(set(a), {"inotify", "sdbus", "dpkg"})
        self.assertTrue(all(isinstance(v, bool) for v in a.values()))


class M5LatencyContract(unittest.TestCase):
    """El contrato de latencia con un vigilante simulable: un cambio dispara on_event ≤ presupuesto."""

    def test_a_watched_change_fires_on_event_within_budget(self):
        import time

        from arx.modules import events
        fired = []
        handle = events.start(lambda reason: fired.append((reason, time.monotonic())))
        try:
            t0 = time.monotonic()
            events._simulate_change("/etc/sudoers.d/evil")   # gancho de prueba que el implementador expone
            for _ in range(int(events.LATENCY_BUDGET_S * 20)):
                if fired:
                    break
                time.sleep(0.05)
            self.assertTrue(fired, "un cambio vigilado no disparó ningún evento")
            self.assertLessEqual(fired[0][1] - t0, events.LATENCY_BUDGET_S)
        finally:
            events.stop(handle)

    def test_a_missing_source_degrades_without_crashing(self):
        from arx.modules import events
        # sin inotify, start NO debe caerse: arranca lo que pueda y lo dice (como el resto de sensores)
        handle = events.start(lambda reason: None, sources={"inotify": False, "sdbus": False, "dpkg": False})
        events.stop(handle)


class Bursts(unittest.TestCase):
    """Cuándo se avisa: una tanda de escrituras en la lista de certificados es un solo cambio; lo demás no espera por ella."""
    def watcher(self):
        import types
        from arx.modules import events
        cls, = [c for c in vars(events).values() if isinstance(c, type) and "_due" in vars(c)]
        return events, types.SimpleNamespace(last_dpkg=None, last_certs=None), cls._due

    def test_certificates_wait_until_they_are_quiet(self):
        events, w, due = self.watcher()
        certs = [f"integrity:{events.CERTS_DIR}/a.0", f"integrity:{events.CERTS_DIR}/ca-certificates.crt"]
        w.last_certs = 104.0
        self.assertEqual(due(w, 100.0, certs), 104.0 + events.CERTS_QUIET_S)
        w.last_certs = 500.0                                  # no callan: el tope
        self.assertEqual(due(w, 100.0, certs), 100.0 + events.CERTS_HOLD_MAX_S)
        self.assertLess(events.CERTS_HOLD_MAX_S, 30)

    def test_any_other_change_does_not_wait_for_them(self):
        events, w, due = self.watcher()
        w.last_certs = 104.0
        for other in ("integrity:/etc/passwd", "overflow", "gone:/etc/ssl/certs", "created:/etc/cron.d"):
            self.assertEqual(due(w, 100.0, [f"integrity:{events.CERTS_DIR}/a.0", other]), 100.0 + events.COALESCE_S, other)
        self.assertEqual(due(w, 100.0, ["integrity:/etc/passwd"]), 100.0 + events.COALESCE_S)


if __name__ == "__main__":
    unittest.main()
