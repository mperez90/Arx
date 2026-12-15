#!/bin/sh
# Una orden de construcción dentro del constructor fijado por digest (scripts/ci-image builder; revisión 0.1.2, O-H10 y
# S-H11). build-package (lo que se publica) y reproducible (la comprobación) construyen los dos aquí, no en dos runners
# que pueden tener imágenes distintas durante una renovación de GitHub: la base es la misma byte a byte. Lo que no queda
# fijado son los paquetes que apt instala al empezar (python3, rpm…): si el archivo de Ubuntu los actualiza entre los
# dos jobs, la comparación puede dar un falso rojo; se relanza.
#   packaging/in-builder.sh <orden> [args…]       (desde la raíz del repositorio; pasa SOURCE_DATE_EPOCH y ARX_PYZ)
set -eu
cd "$(dirname "$0")/.."
IMG=$(scripts/ci-image builder)
exec docker run --rm -v "$PWD":/src -w /src -e SOURCE_DATE_EPOCH -e ARX_PYZ \
  -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" "$IMG" bash -c '
  set -e
  export DEBIAN_FRONTEND=noninteractive
  { apt-get -o Acquire::Retries=5 update -qq &&
    apt-get -o Acquire::Retries=5 install -y -qq --no-install-recommends python3 rpm rpm2cpio cpio git; } >/dev/null
  git config --global --add safe.directory /src
  rc=0; "$@" || rc=$?
  for d in dist dist-rebuild; do [ -d "/src/$d" ] && chown -R "$HOST_UID:$HOST_GID" "/src/$d"; done
  exit "$rc"' arx-builder "$@"
