"""Las pruebas de coste miden lo que se guarda en reposo, y en reposo los ficheros llevan tiempo sin cambiar.

`statsig` no se fía de la firma de un fichero recién cambiado (dos cambios en el mismo tic del reloj del kernel dejan
la misma firma), así que lo que una prueba acaba de escribir no se guardaría en ninguna caché. Con `old_files()`
el reloj de statsig va un día por delante: todo lo escrito hasta ahora cuenta como asentado. La regla en sí tiene sus
pruebas en test_040_statsig.py.

    def setUp(self):
        _settled.start(self)
"""
import time
from unittest import mock

DAY_NS = 86400 * 10**9


def old_files():
    from arx.modules import statsig
    return mock.patch.object(statsig, "_clock", lambda: time.time_ns() + DAY_NS)


def start(test) -> None:
    p = old_files()
    p.start()
    test.addCleanup(p.stop)
