"""Arx · export — los incidentes de Arx hacia fuera: SIEM, chats, correo y métricas (W11, 0.1.0).

Un solo bus: cada línea del registro sellado de incidentes (`incidents.jsonl`) se convierte en un evento estable
`arx.event/1` (export.schema) y cada destino la recibe en su formato (export.formats) por su transporte
(export.transports). El registro hace de cola duradera (export.runner): nada se pierde por un corte ni por un reinicio.

  arx export list | add TIPO NOMBRE … | test NOMBRE | rm NOMBRE
"""
from __future__ import annotations

from arx.export.runner import running, start  # noqa: F401  (API del guardián)


def status() -> list[dict]:
    """Cada destino definido con su estado (también los que no validan: con sus errores)."""
    from arx import config
    from arx.export import runner, sinks
    out = []
    for spec in ((config.load_config().get("export") or {}).get("sinks") or []):
        if not isinstance(spec, dict):
            continue
        name = spec.get("name")
        st = runner.sink_state(name) if isinstance(name, str) else {}
        out.append({"name": name, "type": spec.get("type"), "spec": spec, "errors": sinks.validate(spec),
                    "disabled": bool(spec.get("disabled")), "state": st,
                    "lag": runner.lag(name) if isinstance(name, str) else None})
    return out
