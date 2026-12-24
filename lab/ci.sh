#!/usr/bin/env bash
# Los labs del job «lab» de la CI que viven en el repositorio privado de pruebas, en su orden de siempre. La CI los pone
# encima de su checkout (scripts/ci_private_tests.py --overlay) y lanza este fichero. Cada uno corre aunque falle el
# anterior (uno que falla no tapa lo que dirían los siguientes), y al final sale con 1 si falló cualquiera.
set -euo pipefail
cd "$(dirname "$0")/.."
FAILED=()
run() {
  local rc=0
  echo "::group::$*"
  "$@" || rc=$?
  echo "::endgroup::"
  if [ "$rc" != 0 ]; then
    echo "::error::falló (código $rc): $*"
    FAILED+=("$*")
  fi
}

run bash lab/docker-lab.sh                 # mini-lab: L1-L9, identidad, vacunas, propuestas
run sudo bash lab/containers-lab.sh        # contenedores: drift, base por imagen, congelar; Docker y Podman, Arx en el host
run sudo bash lab/ai-lab.sh                # operador IA con un modelo falso local
run sudo bash lab/witness-lab.sh           # testigo: latido firmado, registro sellado, testigo HTTPS local
run sudo bash lab/gate-lab.sh              # gate: fanotify de permiso en zonas escribibles, 20 arranques sin cuelgue
run sudo env ARX_LAB_LANG=es bash lab/gate-lab.sh   # lo mismo con el gate, el guardián y las órdenes en español
run sudo apt-get install -y -qq btrfs-progs e2fsprogs libcap2-bin
run sudo python3 lab/lim-varios/fuse_lab.py "$PWD"    # 0.1.2: un FUSE de usuario que no contesta
run sudo python3 lab/lim-varios/vault_lab.py "$PWD"   # 0.1.2: mover sin copiar lo que no cabe en el vault

if [ "${#FAILED[@]}" != 0 ]; then
  echo "✗ ${#FAILED[@]} lab(s) fallaron:"
  printf '    %s\n' "${FAILED[@]}"
  exit 1
fi
echo "✓ todos los labs"
