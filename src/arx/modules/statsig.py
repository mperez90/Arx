"""Arx · statsig: la firma de un fichero para una caché, y cuándo no fiarse de ella

Las cachés del barrido (B78) no releen lo que no cambió: comparan una firma de `stat`. Dos reglas la hacen segura:

1. **Con ctime.** El mtime lo devuelve cualquiera con `touch -d` (utimensat): quien reescribe un fichero con el mismo
   tamaño y le devuelve el mtime pasaría por intacto, y heredaría el hash, el veredicto o el análisis de antes. El ctime
   lo pone el kernel en cada cambio (también en ese `touch`) y nadie lo puede fijar.

2. **«Racy», como git.** El kernel apunta las fechas con su reloj grueso: un tic (10 ms con HZ=100, el de RHEL en
   aarch64; 4 ms con HZ=250) o lo que dé el sistema de ficheros (1 s en ext3 y FAT). Dos escrituras dentro del mismo
   tic dejan la MISMA firma, así que una firma tomada cuando el fichero acababa de cambiar no prueba que no haya
   habido otro cambio justo después. Hasta que el ctime tenga RACY_NS, la firma no acierta en ninguna caché: se
   vuelve a leer. Cuesta una relectura de lo que cambió hace un instante; nada en reposo.

Un reloj que salta hacia atrás deja ficheros «del futuro»: se releen (más CPU) hasta que el reloj los alcanza.

Hay dos formas de aplicar la segunda regla:

  · `sig`: mientras el fichero es reciente no se acierta nunca. Para lo que es barato de releer.
  · `settling`: se guarda lo decidido al ver el cambio y se decide UNA vez más cuando el fichero ya está asentado. Para
    lo que cuesta (`sudo -l`, el gestor de paquetes, criptografía) o cuya respuesta hace falta también en esos 2 s
    (quién administra): lo guardado vale desde el primer momento y se confirma como mucho RACY_NS después. Un cambio
    cuesta dos lecturas; en reposo, ninguna; con el reloj saltado hacia atrás, ninguna de más.
"""
from __future__ import annotations

import os
import time

RACY_NS = 2_000_000_000  # 2 s: cubre el tic de cualquier kernel y la fecha de 1 s de ext3/FAT, con margen


class _Racy:
    """Una firma reciente: no es igual a nada, ni a otra marca, así que no acierta en ninguna caché."""
    __slots__ = ()

    def __eq__(self, other):
        return False

    def __ne__(self, other):
        return True

    __hash__ = object.__hash__

    def __repr__(self):
        return "racy"


def _clock() -> int:
    return time.time_ns()


def settled(st: os.stat_result, now_ns: int | None = None) -> bool:
    """¿Lleva el fichero lo bastante sin cambiar como para que su firma diga algo?"""
    return st.st_ctime_ns < (_clock() if now_ns is None else now_ns) - RACY_NS


def sig(st: os.stat_result, now_ns: int | None = None):
    """(dev, ino, tamaño, mtime, ctime) si el fichero está asentado; si no, una marca que no acierta nunca."""
    if not settled(st, now_ns):
        return _Racy()
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def settling(st: os.stat_result, now_ns: int | None = None) -> tuple:
    """(dev, ino, tamaño, mtime, ctime, ¿asentado?): acierta también con lo recién cambiado, y deja de acertar una vez,
    cuando se asienta (entonces se decide de nuevo). Se toma ANTES de leer lo que se decide con ella."""
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, settled(st, now_ns))


def settling_at(path) -> tuple | None:
    """`settling` de una ruta (siguiendo enlaces); None si no se puede mirar."""
    try:
        return settling(os.stat(path))
    except OSError:
        return None


def racy(value) -> bool:
    """¿Hay una marca «racy» en esta firma (o en una tupla de firmas)? Entonces no se guarda nada con ella."""
    if isinstance(value, _Racy):
        return True
    return isinstance(value, tuple) and any(racy(v) for v in value)


def stamp(st: os.stat_result, now_ns: int | None = None) -> str | None:
    """La firma como texto (para un estado en JSON o una generación); None mientras sea reciente."""
    if not settled(st, now_ns):
        return None
    return f"{st.st_dev}:{st.st_ino}:{st.st_size}:{st.st_mtime_ns}:{st.st_ctime_ns}"
