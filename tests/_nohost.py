"""Lo que la máquina que corre la suite no debe poner en una prueba: el Arx que tenga instalado y el tic de su reloj."""
import os
import tempfile
from unittest import mock

NOWHERE = "/nonexistent/arx-tests"


def no_installed_arx(test) -> None:
    """El Arx instalado en este equipo no cuenta: su gate no guarda las llaves de la prueba ni avala sus secretos, y sus
    unidades no son las que la prueba sigue. `test`: una prueba, o su clase (en setUpClass)."""
    from arx.modules import dnsearly, gate, selfprotect
    for p in (*(mock.patch.object(mod, "UNIT_PATH", f"{NOWHERE}/{os.path.basename(mod.UNIT_PATH)}") for mod in (gate, dnsearly)),
              mock.patch.dict(selfprotect._dns_known, {"gate": False})):   # al gate de verdad no se le pregunta
        p.start()
        (test.addClassCleanup if isinstance(test, type) else test.addCleanup)(p.stop)


def next_tick(where: str) -> None:
    """Vuelve cuando lo que se escriba en `where` ya lleva otra fecha que lo escrito hasta ahora: muchos núcleos la dan
    por tics (4 ms, o 10), y dos cambios en el mismo tic no se distinguen por ella."""
    fd, path = tempfile.mkstemp(dir=where)
    try:
        first = os.fstat(fd).st_ctime_ns
        while os.fstat(fd).st_ctime_ns == first:
            os.utime(path)
    finally:
        os.close(fd)
        os.unlink(path)
