#!/usr/bin/env bash
# Los labs del job «lab» de la CI que viven en el repositorio privado de pruebas, en su orden de siempre. La CI los pone
# encima de su checkout (scripts/ci_private_tests.py --overlay) y lanza este fichero; para en el primero que falla.
set -euo pipefail
cd "$(dirname "$0")/.."
run() { echo "::group::$*"; "$@"; echo "::endgroup::"; }

run bash lab/docker-lab.sh                 # mini-lab: L1-L9, identidad, vacunas, propuestas
run sudo bash lab/containers-lab.sh        # contenedores: drift, base por imagen, congelar; Docker y Podman, Arx en el host
run sudo bash lab/ai-lab.sh                # operador IA con un modelo falso local
run sudo bash lab/witness-lab.sh           # testigo: latido firmado, registro sellado, testigo HTTPS local
run sudo bash lab/gate-lab.sh              # gate: fanotify de permiso en zonas escribibles, 20 arranques sin cuelgue
run sudo env ARX_LAB_LANG=es bash lab/gate-lab.sh   # lo mismo con el gate, el guardián y las órdenes en español
sudo apt-get install -y -q btrfs-progs e2fsprogs libcap2-bin >/dev/null
run sudo python3 lab/lim-varios/fuse_lab.py "$PWD"    # 0.1.2: un FUSE de usuario que no contesta
run sudo python3 lab/lim-varios/vault_lab.py "$PWD"   # 0.1.2: mover sin copiar lo que no cabe en el vault
