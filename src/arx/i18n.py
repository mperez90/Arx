"""Arx · idioma de la salida. El texto fuente está en inglés; el español vive en `locale_es`.

Orden: $ARX_LANG → `lang` en la configuración → locale del sistema → inglés. El servicio no hereda
el locale del operador, por eso `arx setup` deja el idioma escrito en la configuración.

La plantilla de `tr` es siempre un literal del código: formatear un texto que venga del host dejaría
a un atacante leer atributos de los argumentos (`{x.__class__}`). Los datos van en los argumentos.
"""
from __future__ import annotations

import contextlib
import os

SUPPORTED = ("en", "es")
_lang: str | None = None


def _from_config() -> str | None:
    from arx import config  # perezoso: config también traduce sus mensajes

    try:
        return config.load_config().get("lang")
    except (Exception, SystemExit):
        return None


def _resolve() -> str:
    env = os.environ.get("ARX_LANG") or _from_config() or os.environ.get("LC_ALL") \
        or os.environ.get("LC_MESSAGES") or os.environ.get("LANG") or ""
    return "es" if str(env).lower().startswith("es") else "en"


def lang() -> str:
    global _lang
    if _lang is None:
        _lang = "en"  # si resolver el idioma necesita un mensaje, ese sale en inglés: sin recursión
        _lang = _resolve()
    return _lang


def set_lang(value: str | None) -> None:
    """Fija el idioma de este proceso (None: volver a resolverlo). Lo usa `arx setup`."""
    global _lang
    _lang = value


def set_from_disk() -> None:
    """For a process that runs while the server starts: the language of config.json as it is, without asking the gate."""
    from arx import config

    global _lang
    _lang = "en"
    disk = None
    if not os.environ.get("ARX_LANG"):
        with contextlib.suppress(Exception, SystemExit):
            disk = config.load_config_disk().get("lang")
    value = os.environ.get("ARX_LANG") or disk or os.environ.get("LC_ALL") or os.environ.get("LANG") or ""
    _lang = "es" if str(value).lower().startswith("es") else "en"


def N_(text: str) -> str:
    """Marca un texto de la interfaz que se traduce al USARLO (con `tr`), no al importar el módulo: el idioma es el del
    momento en que se muestra (05-B R6). Para las tablas de nivel de módulo; la plantilla es siempre un literal."""
    return text


def tr(text: str, **values) -> str:
    if lang() == "es":
        from arx.locale_es import ES

        text = ES.get(text, text)
    return text.format(**values) if values else text


def starts(text, template: str) -> bool:
    """¿`text` empieza como la plantilla `template` (hasta su primer «{»), en inglés o en español? Lo que decide por el
    principio de un mensaje no depende del idioma del proceso que lo escribió ni del que lo lee."""
    if not text:
        return False
    from arx.locale_es import ES

    heads = {template.split("{", 1)[0], ES.get(template, template).split("{", 1)[0]}
    return any(h and str(text).startswith(h) for h in heads)
