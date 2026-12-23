"""La suite se aísla sola. Con `python -m unittest` a secas, con una ruta (`python -m unittest tests/test_x.py`) o con un
nombre (`tests.test_x`), Python importa este paquete antes que las pruebas: si falta ARX_STATE_DIR o ARX_CONFIG_DIR, van a
un temporal propio que se borra al salir, nunca al /var/lib/arx, /etc/arx o ~/.arx de la máquina. scripts/run_tests.py
ya los pone (y mira lo que queda en el temporal): ahí esto no cambia nada. Y tests/ va en sys.path, para los módulos de
ayuda (_core_fixture y los demás), como cuando la suite se busca desde tests/."""
import atexit
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

ISOLATED = None   # el temporal de esta ejecución, si se puso aquí
if not (os.environ.get("ARX_STATE_DIR") and os.environ.get("ARX_CONFIG_DIR")):
    ISOLATED = tempfile.mkdtemp(prefix="arx-tests-")
    if not os.environ.get("ARX_STATE_DIR"):
        os.environ["ARX_STATE_DIR"] = os.path.join(ISOLATED, "state")
    if not os.environ.get("ARX_CONFIG_DIR"):
        os.environ["ARX_CONFIG_DIR"] = os.path.join(ISOLATED, "config")
    atexit.register(shutil.rmtree, ISOLATED, True)
