"""La suite se aísla sola también cuando Python la importa como paquete: con `python -m unittest` a secas, con una ruta
(`python -m unittest tests/test_x.py`) o con un nombre (`tests.test_x`), este fichero se importa antes que las pruebas.
Lo que hace es cargar test_0000_entorno, el único sitio que fija el entorno por defecto de las pruebas (ARX_STATE_DIR y
ARX_CONFIG_DIR en un temporal propio que se borra al salir, solo si faltan, y la vigilancia de ~/.arx): lo mismo que
cuando `discover -s tests` lo carga el primero, por su nombre. Con scripts/run_tests.py ya vienen puestas y no cambia
nada. Y tests/ va en sys.path, para los módulos de ayuda (_core_fixture y los demás)."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from . import test_0000_entorno  # noqa: E402,F401  (al importarse fija el entorno: ver su docstring)
