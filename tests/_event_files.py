"""Los ficheros en los que el gate anota quedan abiertos lo que dura su proceso, uno por ruta: aquí, con un directorio de
estado por prueba, se cierran al acabar cada una."""
import os

from arx.modules import gate


def close() -> None:
    with gate._event_fds_lock:
        while gate._event_fds:
            _path, (fd, _who) = gate._event_fds.popitem()
            os.close(fd)
