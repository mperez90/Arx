"""Las pruebas antiguas simulan `os.kill` con pids de mentira. `procsig` comprueba la identidad de verdad (por /proc) antes de
señalar, y para un pid de mentira no hay /proc: sin esto, ninguna señal saldría y esas pruebas no probarían nada.

`legacy_signals` deja las señales saliendo por `os.kill` (lo que la prueba simula) sin comprobar la identidad, que esas
pruebas no miran; `strict()` restablece la comprobación real, con los `birth_of`/`exe_of` que la prueba parchee, para las que
sí prueban que un pid reutilizado no recibe la señal.

Corre con: python -m unittest discover -s tests
"""
import contextlib
import os
from unittest import mock

from arx.modules import procsig

_real_matches = procsig.matches


def legacy_signals(cls):
    original = cls.setUp

    def setUp(self):
        original(self)
        for target in (mock.patch.dict(os.environ, {"ARX_PIDFD": "0"}),
                       mock.patch.object(procsig, "matches", lambda *a, **k: True)):
            target.start()
            self.addCleanup(target.stop)
    cls.setUp = setUp
    return cls


@contextlib.contextmanager
def strict():
    """La comprobación de identidad de verdad (con lo que la prueba haya parcheado en `birth_of`, `exe_of`, `uid_of`)."""
    with mock.patch.object(procsig, "matches", _real_matches):
        yield
