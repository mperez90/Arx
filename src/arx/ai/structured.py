"""Arx · ai.structured: el segundo juicio, solo con lo estructurado (0.1.3)

El expediente mezcla lo que mide el código (números, booleanos, códigos, direcciones, hashes) con texto que pudo escribir
un tercero (`attacker_writable`: nombres, rutas, argumentos, líneas de registro). Cuando lleva texto de terceros y el
primer juicio se queda en lo tranquilo, el modelo juzga otra vez el mismo caso sin ese texto. Si el segundo es más
prudente, gana él, no se actúa solo y el caso va a una persona, con el motivo escrito.

La vista (`view`) es una lista de lo que se deja pasar, no de lo que se quita: un número, un booleano, una dirección IP,
un hash, una fecha, o un texto que sale de una lista cerrada del código. Los hechos conservan su id (F1, F2…), así que
lo que cite el segundo juicio se comprueba con el expediente entero.

Solo se pregunta cuando el resultado puede cambiar: un primer juicio de «amenaza» que mantiene, contiene o pregunta ya es
lo más prudente que podría salir del segundo.
"""
from __future__ import annotations

import ipaddress
import re

from arx.ai import dossier
from arx.i18n import tr

# lo prudente que es cada veredicto: de «no pasa nada» a «es un ataque»
RANK = {"benign": 0, "unknown": 1, "suspicion": 2, "threat": 3}
UNCONFIRMED_CEILING = 40   # la certeza de un «benigno» que el segundo juicio no pudo confirmar

# hechos cuyo texto lo pone el código, de una lista cerrada
_CODED = re.compile(r"^(?:member\d+\.)?(?:kind|severity|incident\.severity|pending\.(?:source|kind|severity)|"
                    r"target\.(?:heuristic|category|proto)|login\.method|author\.(?:login_known_origin|"
                    r"unknown_while_blind)|process\[\d+\]\.state|file\[\]\.(?:type|mode))$")
_CODE = re.compile(r"[A-Za-z0-9_.+-]{1,32}")
_HASH = re.compile(r"[0-9a-f]{32,128}")
_DATE = re.compile(r"\d{4}-\d\d-\d\d(?:[T ]\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?:Z|[+-]\d\d:\d\d)?)?")
_SUBJECT = re.compile(r"^(?P<head>(?:member\d+\.)?(?:file|package|logins))\[.*\](?P<tail>\.[a-z_0-9]+)?$", re.S)
_FIELD = re.compile(r"^[A-Za-z0-9_.\[\]-]{1,80}$")
_PATH_FACTS = re.compile(r"(?:^|\.)(?:exe|path|script|victim_exe)$")
_USER_FACTS = re.compile(r"(?:^|\.)(?:user|owner|account)$")
_PACKAGE = re.compile(r"\]\.package$")
# de una ruta solo se dice en qué sitio del sistema está; de lo más concreto a lo más general
_PLACES = ("/usr/local/sbin", "/usr/local/bin", "/usr/local", "/usr/sbin", "/usr/bin", "/usr/lib", "/usr", "/sbin",
           "/bin", "/lib", "/var/tmp", "/var/www", "/var/spool/cron", "/var/lib", "/var", "/dev/shm", "/dev", "/tmp",
           "/run", "/home", "/root", "/opt", "/srv", "/etc", "/proc", "/boot")
_ELEMENTS = 40
_OWN_FACTS = ("detail", "incident.title")   # los escribe Arx, con lo que vio dentro


def _place(path: str) -> str:
    if ".." in path.split("/"):
        return "another place"
    return next((p for p in _PLACES if path == p or path.startswith(p + "/")), "another place")


def _word(name: str, text: str):
    """El texto, si no puede decir nada por sí mismo; None si no pasa."""
    if _CODED.match(name) and _CODE.fullmatch(text):
        return text
    if _HASH.fullmatch(text) or _DATE.fullmatch(text):
        return text
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def _value(name: str, value):
    if isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        if _PATH_FACTS.search(name) and value.startswith("/"):
            return {"located_in": _place(value), "deleted": value.endswith(" (deleted)")}
        if _USER_FACTS.search(name):
            return "root" if value.partition("@")[0] == "root" else "an account other than root"
        if _PACKAGE.search(name):
            return "none" if value == "none" else "from a package"
        if value == "none":
            return value
        return _word(name, value)
    if isinstance(value, (list, tuple)):
        kept = [x if isinstance(x, (bool, int, float)) else _word(name, x) if isinstance(x, str) else None
                for x in value]
        if value and len(kept) <= _ELEMENTS and all(x is not None for x in kept):
            return kept
        return {"count": len(value)}
    if isinstance(value, dict):   # solo sus números, sus booleanos y el veredicto del análisis de Arx
        kept = {k: v for k, v in value.items() if isinstance(k, str) and k in ("score", "entropy", "count", "n", "size")
                and isinstance(v, (bool, int, float))}
        if value.get("verdict") in ("clean", "suspicious", "malicious", "unknown"):
            kept["verdict"] = value["verdict"]
        return kept or None
    return None


def _name(name: str) -> str | None:
    """El nombre del hecho sin su sujeto (`file[/ruta].size` → `file[].size`): entre corchetes va texto de fuera."""
    if m := _SUBJECT.match(name):
        name = m["head"] + "[]" + (m["tail"] or "")
    return name if _FIELD.match(name) else None


def view(d: dossier.Dossier) -> dossier.Dossier:
    """El mismo expediente, con sus ids, solo con lo estructurado."""
    out = dossier.Dossier()
    out.subject = {k: set(v) for k, v in d.subject.items()}
    for f in d.facts:
        name = _name(str(f["name"]))
        value = _value(name, f["value"]) if name else None
        if value is None:
            continue
        fact = {**f, "name": name, "value": value}
        out.facts.append(fact)
        out.by_id[f["id"]] = fact
    return out


# lo que puede ir en los huecos de un texto de Arx sin que sea texto de nadie: una cifra, una hora, una dirección, root
_DATA = (r"(?:root|\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5}|/\d{1,2})?|[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?:/\d{1,3})?"
         r"|[+-]?\d+(?:[.,:]\d+)*(?: ?(?:%|[kKMGT]i?B|B|ms|s|min|h|d))?|\d{4}-\d\d-\d\d[T ]\d\d:\d\d(?::\d\d)?(?:Z|[+-]\d\d:\d\d)?)")
_LIST = _DATA + "(?:, " + _DATA + ")*"
_templates: dict = {"of": None, "by": ()}


def _catalog() -> tuple:
    """((trozo fijo más largo, plantilla), …) de los textos de Arx, en los dos idiomas."""
    from arx.locale_es import ES as table
    if _templates["of"] is not table:
        out = []
        for text in {*table, *table.values()}:
            fixed = _HOLE.split(text)
            longest = max(fixed, key=len)
            if len(longest) >= 6:   # una plantilla casi sin palabras no dice de quién es el texto
                out.append((longest, text))
        _templates.update(of=table, by=tuple(out))
    return _templates["by"]


_HOLE = re.compile(r"\{[^{}]*\}")


def _pattern(template: str) -> re.Pattern:
    """La plantilla con sus huecos: cifras y direcciones, y en `{reasons}` los motivos, que son otros textos de Arx."""
    out, at = [], 0
    for m in _HOLE.finditer(template):
        reasons = m.group() == "{reasons}" and "(?P<reasons>" not in out
        out += [re.escape(template[at:m.start()]), *(("(?P<reasons>", ".{1,400}", ")") if reasons else (_LIST,))]
        at = m.end()
    return re.compile("".join(out) + re.escape(template[at:]), re.A)


def ours(text: str) -> bool:
    """¿Es un texto de Arx tal cual, con solo cifras y direcciones en sus huecos? Vale también con su coletilla («: el
    núcleo la frena…»), que es otro texto del catálogo. Lo que no se reconoce entero, no."""
    text = text.strip()
    if not text or len(text) > 2000:
        return False
    whole = [_pattern(template) for longest, template in _catalog() if longest in text]
    for r in whole:
        m = r.fullmatch(text)
        if m and all(ours(x) for x in (m.groupdict().get("reasons") or "").split("; ") if x):
            return True
    whole = [r for r in whole if not r.groupindex]
    ends = {m.end() for r in whole if (m := r.match(text))}
    return any(text[e:e + 1] in (":", ";", ",", "·", " ") and r.fullmatch(text, e) for e in ends for r in whole)


def has_foreign_text(d: dossier.Dossier) -> bool:
    """¿Lleva texto que pudo escribir un tercero? (un número o una dirección de procedencia dudosa no convencen a nadie)"""
    for f in d.facts:
        if f["trust"] != dossier.ATTACKER:
            continue
        name = _name(str(f["name"]))
        if f["name"] in _OWN_FACTS and isinstance(f["value"], str) and ours(f["value"]):
            continue
        if name is None or _value(name, f["value"]) != f["value"]:
            return True
    return False


def needed(v: dict, d: dossier.Dossier) -> bool:
    """¿Hace falta el segundo juicio? Solo con texto de terceros y si el primero se queda en lo tranquilo."""
    verdict, action = v["verdict"], v["action"]
    calm = (verdict == "benign" or verdict == "unknown" and action != "escalate"
            or action in ("none", "release") or verdict == "suspicion" and action == "keep")
    return calm and has_foreign_text(d)


REQUEST = ("This is the same incident with only its structured data: every name, path, argument, log line and any other "
           "text that a third party could have written has been left out, so ids may be missing. Judge it on these codes, "
           "numbers and flags alone. What was left out is not evidence of anything, neither good nor bad.\n"
           "There are no tools in this request: give your final verdict now (next=final).")


def differ(first: dict, second: dict) -> bool:
    """¿El segundo es más prudente que el primero? (en el veredicto o, con el mismo veredicto, en lo que haría)"""
    from arx.ai import verdict as ver
    if RANK[second["verdict"]] != RANK[first["verdict"]]:
        return RANK[second["verdict"]] > RANK[first["verdict"]]
    if first["action"] == "release":
        return second["action"] != "release"
    return first["action"] in ("none", "keep") and second["verdict"] in ("suspicion", "threat") and (
        second["action"] == "escalate" or ver.ACTION_TIER.get(second["action"], 0) >= 1 and second["action"] != "release")


def disagreement(first: dict, second: dict) -> str:
    return tr("two judgements did not agree: with all the text it was «{a}», with only the measured data it is «{b}»; the "
              "more cautious one stands and it is up to you", a=tr(first["verdict"]), b=tr(second["verdict"]))


def unconfirmed() -> str:
    return tr("the judgement rests on text that others can write and could not be repeated without it: it is up to you")
