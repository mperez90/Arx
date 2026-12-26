"""Los nombres de los programas que Arx reconoce por su `comm`, en un solo sitio. Un nombre lo elige cualquiera: sirve para
descartar rápido, nunca para fiarse (quién es de verdad lo dicen `exeid` y `procring.package_manager`)."""
from __future__ import annotations

# los que abren una transacción de rpm: `rpm` va aparte, porque también lo lanzan ellos
RPM_FRONTENDS = ("dnf", "dnf5", "yum", "dnf-automatic", "dnf-3", "microdnf", "packagekitd")
