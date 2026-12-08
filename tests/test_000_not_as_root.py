"""La suite no corre como root salvo que se pida (ARX_TESTS_AS_ROOT=1, en una máquina desechable).

Sin privilegios, el sistema protege las rutas del host que alguna prueba no aísla del todo. Como root en una VM con
Arx instalado (W9, 2026-12-08), una ejecución puso el /etc/sudoers real en cuarentena (sin sudo), desinstaló las
unidades de Arx y vació su tabla de nftables. Este módulo es el primero que se importa (por su nombre): corta la
ejecución antes de que se importe ninguna otra prueba. Las que de verdad necesitan root (SELinux real, nftables
real) se piden a propósito, una a una.
"""
import os
import sys

if hasattr(os, "geteuid") and os.geteuid() == 0 and os.environ.get("ARX_TESTS_AS_ROOT") != "1":
    sys.stderr.write("\nArx tests refuse to run as root: some touch host paths that only root can change.\n"
                     "Run them as a normal user, or set ARX_TESTS_AS_ROOT=1 on a throwaway machine.\n\n")
    sys.stderr.flush()
    os._exit(2)
