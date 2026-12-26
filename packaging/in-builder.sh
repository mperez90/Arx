#!/bin/sh
# Una orden de construcción dentro del constructor fijado por digest (scripts/ci-image builder; revisión 0.1.2, O-H10 y
# S-H11). build-package (lo que se publica) y reproducible (la comprobación) construyen los dos aquí, no en dos runners
# que pueden tener imágenes distintas durante una renovación de GitHub: la base es la misma byte a byte. Los paquetes que
# apt instala al empezar (python3, rpm…) salen del snapshot del archivo fijado con los digests (scripts/ci-apt): los
# mismos en los dos jobs, y los mismos aunque el archivo del día esté a medio publicar.
# ARX_BUILDER=second_builder: el otro constructor (0.1.3, A44; job second-build), con otra distribución y otras versiones
# de cada herramienta: si lo que sale es lo mismo, no lo puso ninguna de las dos.
#   packaging/in-builder.sh <orden> [args…]       (desde la raíz del repositorio; pasa SOURCE_DATE_EPOCH y ARX_PYZ)
set -eu
cd "$(dirname "$0")/.."
IMG=$(scripts/ci-image "${ARX_BUILDER:-builder}")
APT_PIN=$(scripts/ci-apt prelude); export APT_PIN
# shellcheck disable=SC2046 # docker-args: palabras sueltas (opción y ruta, sin espacios)
exec docker run --rm -v "$PWD":/src -w /src -e SOURCE_DATE_EPOCH -e ARX_PYZ -e APT_PIN -e CI $(scripts/ci-apt docker-args) \
  -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" "$IMG" bash -c '
  set -e
  export DEBIAN_FRONTEND=noninteractive
  sh -c "$APT_PIN"
  # en la CI, nada de un archivo sin fecha: lo que se instala es lo del snapshot fijado con los digests
  if [ -n "${CI:-}" ] && live=$(grep -rhE "^[^#]*://" /etc/apt/sources.list /etc/apt/sources.list.d 2>/dev/null | grep -v "://snapshot\."); then
    echo "in-builder: apt sources without a fixed date: $live" >&2; exit 1
  fi
  { apt-get -o Acquire::Retries=5 update -qq &&
    apt-get -o Acquire::Retries=5 install -y -qq --no-install-recommends python3 rpm rpm2cpio cpio git; } >/dev/null
  git config --global --add safe.directory /src
  dpkg-query -W -f "\${Package} \${Version} \${Architecture}\n" dpkg rpm python3 zlib1g "liblzma5*" gzip | sed "s/^/builder: /" >&2
  rc=0; "$@" || rc=$?
  for d in dist dist-rebuild; do [ -d "/src/$d" ] && chown -R "$HOST_UID:$HOST_GID" "/src/$d"; done
  exit "$rc"' arx-builder "$@"
