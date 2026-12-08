"""Las pruebas escritas para un host Debian (dpkg) lo siguen siendo en un runner RHEL o Fedora (W9).

En un host con rpm, `pkgdb.backend()` encuentra la base de rpm real y las pruebas que simulan «sin dpkg» (STATUS en
una ruta que no existe) acabarían preguntando al rpm del runner. Un módulo de pruebas de dpkg lo declara con

    from _debian_host import setUpModule, tearDownModule  # noqa: F401

y durante el módulo no hay base de rpm ni registro de dnf: el host que simulan es el que dicen.
"""
from unittest import mock

_patches: list = []


def setUpModule():
    from arx.modules import rpmdb
    for p in (mock.patch.object(rpmdb, "DB_DIRS", ()),):
        p.start()
        _patches.append(p)


def tearDownModule():
    while _patches:
        _patches.pop().stop()
