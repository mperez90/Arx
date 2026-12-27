"""Descriptores inventados: la prueba da un número y el código, al acabar con él, lo cierra."""
import os


def closes_all_but(*made_up: int):
    """Un `os.close` que no toca los inventados (podrían ser de otro) y cierra de verdad los demás: lo que el código abra
    de paso (un /proc/N/stat) no se queda abierto."""
    real = os.close

    def close(fd: int) -> None:
        if fd not in made_up:
            real(fd)
    return close
