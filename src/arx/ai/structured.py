"""Arx · ai.structured: el segundo juicio, solo con lo estructurado (0.1.3)

El expediente mezcla lo que mide el código (números, booleanos, códigos, direcciones, hashes) con texto que pudo escribir
un tercero (`attacker_writable`: nombres, rutas, argumentos, líneas de registro). Cuando lleva texto de terceros y el
primer juicio se queda en lo tranquilo, el modelo juzga otra vez el mismo caso sin ese texto. Si el segundo es más
prudente, gana él, no se actúa solo y el caso va a una persona, con el motivo escrito.

La vista (`view`) es una lista de lo que se deja pasar, no de lo que se quita: un número, un booleano, una dirección IP,
un hash, una fecha, o un texto que sale de una lista cerrada del código. Los hechos conservan su id (F1, F2…), así que
lo que cite el segundo juicio se comprueba con el expediente entero.

Solo se pregunta cuando el resultado puede cambiar: un primer juicio que ya frena (contiene o pregunta) y no dice que
todo está bien es lo más prudente que podría salir del segundo.
"""
from __future__ import annotations

import ipaddress
import re

from arx.ai import dossier
from arx.i18n import tr

# lo prudente que es cada veredicto: de «no pasa nada» a «es un ataque»
RANK = {"benign": 0, "unknown": 1, "suspicion": 2, "threat": 3}
# lo que hace cada acción con el caso: soltar lo que Arx hizo, dejarlo como está o frenarlo (contener, o preguntar)
_STANCE = {"release": "loosen", "none": "leave", "keep": "leave", "contain": "brake", "block_origin": "brake",
           "quarantine": "brake", "restore": "brake", "lock_account": "brake", "end_process": "brake",
           "escalate": "brake"}
# los pares (primer juicio, segundo) en que el segundo gana: por lo que haría y por lo que dice. En cualquier otro se
# queda el primero. Las dos partes se miran por separado: gana siempre lo que frena y el veredicto más grave
_ACTS_MORE = {"loosen": ("leave", "brake"), "leave": ("brake",), "brake": ()}
_SAYS_MORE = {"benign": ("unknown", "suspicion", "threat"), "unknown": ("suspicion", "threat"),
              "suspicion": ("threat",), "threat": ()}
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
_STATUS = re.compile(r"^(?:member\d+\.)?arx\.response$")   # lo que respondió Arx: textos suyos, unidos con « · »
# el dato lo da el núcleo, pero el nombre lo eligió quien creó el contenedor, la unidad o el fichero
_NAMED_BY_OTHERS = re.compile(r"^(?:member\d+\.)?target\.(?:image|unit|cgroup|victim_exe|volume)$")
_UNIT_FACTS = re.compile(r"^(?:member\d+\.)?target\.(?:unit|cgroup)$")
# las unidades corrientes de un servidor y las que systemd nombra con un número
_UNITS = re.compile(r"(?:(?:system|user|machine|init|user-\d{1,10})\.slice|init\.scope|session-c?\d{1,10}\.scope"
                    r"|user@\d{1,10}\.service|(?:ssh|sshd|cron|crond|nginx|apache2|httpd|mysql|mysqld|mariadb|postgresql"
                    r"|redis|redis-server|docker|containerd|rsyslog|postfix|dovecot|smbd|nmbd|named|bind9|vsftpd|proftpd"
                    r"|dbus|systemd-(?:journald|logind|networkd|resolved|timesyncd|udevd))\.service)", re.A)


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
    return text if _address(text) else None


def _address(text: str) -> bool:
    """¿Una dirección IP? Sin la interfaz que IPv6 admite detrás de «%», que es texto libre."""
    if len(text) > 45 or "%" in text:
        return False
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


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
        if value == "none" or _STATUS.match(name) and ours(value):
            return value
        if _UNIT_FACTS.match(name):
            return value if all(_UNITS.fullmatch(x) for x in value.strip("/").split("/")) else None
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


# Reconocer un texto de Arx: el texto y las plantillas del catálogo pasan por la misma forma (`_canonical`), en la que
# cada dato (una cifra, una hora, una dirección, «root») y cada lista de datos es una sola marca; después es buscar en un
# conjunto. Cada elemento lo valida una función, así que el tiempo crece con el tamaño del texto y nada más.
_MARK = "\x00"
# los huecos que llevan otro texto de Arx: los motivos (separados por «; »), lo que se hizo y hasta cuándo dura
_TEXT_HOLE = re.compile(r"\{(?:reasons|done|blk)\}")
_OURS_MAX = 8000
_FIXED = 6           # una plantilla casi sin palabras no dice de quién es el texto
_JOINED = 16         # trozos unidos en un mismo texto, como mucho
_HOLE = re.compile(r"\{[^{}]*\}")
_TOKEN = re.compile(r"[0-9A-Za-z_.:/+%-]+")
_UNIT = r"(?:%|[kKMGT]i?B|B|ms|s|min|h|d)"
_NUMBER = re.compile(r"[+-]?\d{1,20}(?:[.:/]\d{1,20}){0,8}" + _UNIT + "?(?:/(?:s|min|h|d))?", re.A)
_ID = re.compile(r"[0-9a-f]{4,16}")        # el identificador de algo pendiente: hexadecimal, y corto para decir nada
_WITH_UNIT = re.compile(_MARK + r" (?:day\(s\)|día\(s\)|(?:UTC|" + _UNIT + r")(?![0-9A-Za-z_]))")
_MARKS = re.compile(_MARK + "(?:(?:, ?| )" + _MARK + ")+")
_JOIN = re.compile("( · | → )")
_templates: dict = {"of": None, "whole": frozenset(), "around": (), "longest": 0}


def _is_data(text: str) -> bool:
    """¿Un dato que no es texto de nadie? Una cifra (con su unidad), una hora, una fecha, una dirección, un
    identificador o root."""
    if text == "root":
        return True
    if ":" not in text and not any(c in "0123456789" for c in text):   # una palabra
        return False
    if _NUMBER.fullmatch(text) or _ID.fullmatch(text) or _DATE.fullmatch(text) or _address(text):
        return True
    host, sep, rest = text.rpartition("/" if "/" in text else ":")
    return bool(sep) and rest.isdigit() and len(rest) <= 5 and _address(host)


def _token(m: re.Match) -> str:
    text = m.group()
    if _is_data(text):
        return _MARK
    core = text.strip(".:/")
    if core and core != text and _is_data(core):
        before, _, after = text.partition(core)
        return before + _MARK + after
    return text


def _canonical(text: str) -> str:
    return _MARKS.sub(_MARK, _WITH_UNIT.sub(_MARK, _TOKEN.sub(_token, text)))


def _catalog() -> dict:
    """Los textos de Arx, en los dos idiomas y ya en su forma: {whole, around: ((antes, después), …), longest}."""
    from arx.locale_es import ES as table
    if _templates["of"] is not table:
        whole, around = set(), set()
        for text in {*table, *table.values()}:
            halves = [_canonical(_HOLE.sub("7", x)) for x in _TEXT_HOLE.split(text, maxsplit=1)]
            if max(len(piece) for half in halves for piece in half.split(_MARK)) < _FIXED:
                continue
            if len(halves) == 2:
                around.add(tuple(halves))
            else:
                whole.add(halves[0])
        _templates.update(of=table, whole=frozenset(whole), around=tuple(around), longest=max(map(len, whole), default=0))
    return _templates


def _one(text: str, cat: dict) -> bool:
    """¿Es una plantilla entera?, o una que lleva otros textos de Arx dentro."""
    if text in cat["whole"]:
        return True
    for before, after in cat["around"]:
        if len(text) > len(before) + len(after) and text.startswith(before) and text.endswith(after):
            inside = text[len(before):len(text) - len(after)]
            if inside in cat["whole"] or all(x in cat["whole"] for x in inside.split("; ")):
                return True
    return False


def _with_tail(text: str, cat: dict) -> bool:
    """Una plantilla, sola o con su coletilla («: el núcleo la frena…»), que es otra."""
    if _one(text, cat):
        return True
    return any(text[at] in ":;,· " and (tail := text[at:]) in cat["whole"] and _one(text.removesuffix(tail), cat)
               for at in range(max(1, len(text) - cat["longest"]), len(text)))


def ours(text: str) -> bool:
    """¿Es un texto de Arx tal cual, con solo cifras y direcciones en sus huecos? Vale también con su coletilla, y varios
    unidos con « · » o « → ». Lo que no se reconoce entero, no."""
    text = text.strip()
    if not text or len(text) > _OURS_MAX or _MARK in text:
        return False
    cat, text = _catalog(), _canonical(text)
    if _with_tail(text, cat):
        return True
    parts = _JOIN.split(text)       # trozo, unión, trozo…
    if not 3 <= len(parts) <= 2 * _JOINED:
        return False
    good = {0}                      # hasta dónde se reconoce: una plantilla puede llevar la unión dentro
    for end in range(1, len(parts) + 1, 2):
        if any(at in good and _with_tail("".join(parts[at:end]), cat) for at in range(0, end, 2)):
            good.add(end + 1)
    return len(parts) + 1 in good


def has_foreign_text(d: dossier.Dossier) -> bool:
    """¿Lleva texto que pudo escribir un tercero? (un número o una dirección de procedencia dudosa no convencen a nadie)"""
    for f in d.facts:
        name = _name(str(f["name"]))
        if f["trust"] != dossier.ATTACKER and not (name and _NAMED_BY_OTHERS.match(name)):
            continue
        if f["name"] in _OWN_FACTS and isinstance(f["value"], str) and ours(f["value"]):
            continue
        if name is None or _value(name, f["value"]) != f["value"]:
            return True
    return False


def needed(v: dict, d: dossier.Dossier) -> bool:
    """¿Hace falta el segundo juicio? Solo con texto de terceros y si el primero se queda en lo tranquilo."""
    calm = v["verdict"] == "benign" or _STANCE.get(v["action"], "leave") != "brake"
    return calm and has_foreign_text(d)


REQUEST = ("This is the same incident with only its structured data: every name, path, argument, log line and any other "
           "text that a third party could have written has been left out, so ids may be missing. Judge it on these codes, "
           "numbers and flags alone. What was left out is not evidence of anything, neither good nor bad.\n"
           "There are no tools in this request: give your final verdict now (next=final).")


def _acts_more(first: dict, second: dict) -> bool:
    return _STANCE.get(second["action"], "leave") in _ACTS_MORE[_STANCE.get(first["action"], "leave")]


def _says_more(first: dict, second: dict) -> bool:
    return second["verdict"] in _SAYS_MORE[first["verdict"]]


def differ(first: dict, second: dict) -> bool:
    """¿El segundo es más prudente que el primero, en el veredicto o en lo que haría?"""
    return _acts_more(first, second) or _says_more(first, second)


def stands(first: dict, second: dict) -> dict:
    """Lo que queda cuando no coinciden: el veredicto más grave de los dos y la acción que frena, sea de quien sea. El
    resumen y el motivo son los del segundo, que es el que lo cambia."""
    out = {**second, "verdict": second["verdict"] if RANK[second["verdict"]] >= RANK[first["verdict"]] else first["verdict"],
           "action": first["action"] if _acts_more(second, first) else second["action"]}
    if out["action"] == "release" and out["verdict"] != "benign":   # soltar es solo de lo que está bien
        out["action"] = "escalate"
    return out


def disagreement(first: dict, second: dict) -> str:
    if not _says_more(first, second):
        return tr("two judgements did not agree on what to do: with only the measured data the case has to be stopped or "
                  "asked about, and with all the text it did not; the more cautious one stands and it is up to you")
    return tr("two judgements did not agree: with all the text it was «{a}», with only the measured data it is «{b}»; the "
              "more cautious one stands and it is up to you", a=tr(first["verdict"]), b=tr(second["verdict"]))


def unconfirmed() -> str:
    return tr("the judgement rests on text that others can write and could not be repeated without it: it is up to you")
