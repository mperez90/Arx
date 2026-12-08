"""Arx · export.wazuh — las reglas de Wazuh para los eventos `arx.event/1` (W11).

En el agente de Wazuh, el fichero JSON de Arx como `localfile` (log_format json); en el manager, estas reglas
(`arx export wazuh-rules > /var/ossec/etc/rules/arx_rules.xml`). Se generan del mismo mapa ATT&CK que usa la
exportación (modules/attack.py): nunca se desincronizan.

  100500          un evento de Arx (nivel 0: solo agrupa)
  100501-100505   por gravedad: info 3 · low 4 · med 7 · high 10 · crit 12
  100600-…        por tipo y gravedad, con sus técnicas de ATT&CK (5 reglas por tipo, una por gravedad)

Los textos que van en la descripción (detail) los escribe a veces el atacante: Wazuh los muestra, no los interpreta.
"""
from __future__ import annotations

from xml.sax.saxutils import escape

from arx.modules import attack

BASE_ID = 100500
SEV = (("info", 3), ("low", 4), ("med", 7), ("high", 10), ("crit", 12))
KIND_BASE = 100600


def kinds() -> list[str]:
    return sorted(set(attack.BY_KIND) | {"integrity"})


def _rule(rid: int, level: int, body: list[str], description: str, groups: str | None = None) -> list[str]:
    out = [f'  <rule id="{rid}" level="{level}">', *[f"    {b}" for b in body],
           f"    <description>{description}</description>"]
    if groups:
        out.append(f"    <group>{groups}</group>")
    out.append("  </rule>")
    return out


def rules_xml() -> str:
    lines = ["<!-- Arx: reglas para los eventos arx.event/1 (generadas por `arx export wazuh-rules`). -->",
             '<group name="arx,">']
    lines += _rule(BASE_ID, 0, ["<decoded_as>json</decoded_as>", '<field name="schema">^arx.event/1$</field>'],
                   "Arx event")
    for i, (sev, level) in enumerate(SEV, 1):
        lines += _rule(BASE_ID + i, level, [f"<if_sid>{BASE_ID}</if_sid>", f'<field name="sev">^{sev}$</field>'],
                       f"Arx [{sev}] $(kind): $(detail)", f"arx_{sev},")
    for k, kind in enumerate(kinds()):
        if kind == "integrity":
            continue   # su técnica depende del fichero: la lleva el propio evento en mitre[]
        techs = attack.technique_ids(kind)
        for i, (sev, level) in enumerate(SEV, 1):
            rid = KIND_BASE + k * len(SEV) + (i - 1)
            body = [f"<if_sid>{BASE_ID + i}</if_sid>", f'<field name="kind">^{escape(kind)}$</field>']
            if techs:   # el vigente y, para un manager con una base de ATT&CK anterior a v19, el que reemplazó
                ids = list(dict.fromkeys(x for t in techs for x in (t, attack.LEGACY.get(t)) if x))
                body += ["<mitre>", *[f"  <id>{t}</id>" for t in ids], "</mitre>"]
            lines += _rule(rid, level, body, f"Arx [{sev}] {escape(kind)}: $(detail)", f"arx_{sev},arx_{kind},")
    lines.append("</group>")
    return "\n".join(lines) + "\n"


OSSEC_LOCALFILE = """<!-- en el agente: /var/ossec/etc/ossec.conf -->
<localfile>
  <log_format>json</log_format>
  <location>/var/log/arx/events.json</location>
</localfile>
"""
