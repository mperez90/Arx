#!/usr/bin/env bash
# Lab de los repositorios firmados (W9): packaging/build-repos.sh de punta a punta, con una llave de usar y tirar.
#   1. en la VM Ubuntu: construye el .deb y el .rpm, genera la llave (sin contraseña, 1 día) y los repositorios;
#      los sirve por HTTP SOLO dentro del lab (en producción, HTTPS);
#   2. Rocky: `dnf install arx` desde el repositorio con gpgcheck y repo_gpgcheck; el rpm instalado está firmado por
#      esa llave; un repomd.xml alterado se rechaza; se desinstala y se quita el repositorio;
#   3. Ubuntu: `apt-get update` verifica InRelease con signed-by y baja el paquete (sin instalarlo: el Arx de la VM sigue
#      como está); un Release alterado se rechaza.
#
#   bash lab/repo-lab.sh        ARX_LIMA_BUILD=arx-victim ARX_LIMA_EL=arx-rocky9 bash lab/repo-lab.sh
set -uo pipefail
cd "$(dirname "$0")/.."
B=${ARX_LIMA_BUILD:-arx-victim}
EL=${ARX_LIMA_EL:-arx-rocky9}
PORT=8099
PASS=0; FAIL=0
step() { printf '\n▸ %s\n' "$1"; }
pass() { echo "  ✓ $1"; PASS=$((PASS + 1)); }
fail() { echo "  ✗ $1"; FAIL=$((FAIL + 1)); }
check() { local name=$1; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }
bb() { limactl shell "$B" sudo bash -c "$1"; }
eb() { limactl shell "$EL" sudo bash -c "$1"; }
IP=$(limactl shell "$B" bash -c "ip -4 -o addr show | awk '\$4 ~ /^192\\.168\\./ {sub(\"/.*\",\"\",\$4); print \$4; exit}'")
[ -n "$IP" ] || { echo "no lab address on $B"; exit 2; }
REPO="http://$IP:$PORT"

cleanup() {
    bb "systemctl stop arx-repo-http 2>/dev/null; rm -rf /tmp/arxrepo /etc/apt/sources.list.d/arxlab.sources \
        /usr/share/keyrings/arxlab-keyring.gpg; apt-get update -qq >/dev/null 2>&1" >/dev/null 2>&1
    eb "rm -f /etc/yum.repos.d/arxlab.repo; rpm -q arx >/dev/null 2>&1 && dnf -y -q remove arx >/dev/null 2>&1
        for k in \$(rpm -q gpg-pubkey --qf '%{NAME}-%{VERSION}-%{RELEASE} %{SUMMARY}\n' | awk '/Arx lab repo/ {print \$1}'); do
          rpm -e \$k; done" >/dev/null 2>&1
}
trap cleanup EXIT

step "1. construir y firmar"
bb 'export DEBIAN_FRONTEND=noninteractive; apt-get -o DPkg::Lock::Timeout=300 install -y -qq apt-utils createrepo-c rpm gnupg >/dev/null 2>&1
    rm -rf /tmp/arxrepo; mkdir -p /tmp/arxrepo/src /tmp/arxrepo/gpg; chmod 700 /tmp/arxrepo/gpg'
git archive HEAD src packaging | limactl shell "$B" sudo tar xf - -C /tmp/arxrepo/src
check "el .deb y el .rpm" bb 'cd /tmp/arxrepo/src && packaging/build-deb.sh >/dev/null 2>&1 && packaging/build-rpm.sh >/dev/null 2>&1 && ls dist/arx_all.deb dist/arx.noarch.rpm >/dev/null'
bb 'export GNUPGHOME=/tmp/arxrepo/gpg; gpg --batch --passphrase "" --pinentry-mode loopback \
    --quick-gen-key "Arx lab repo <lab@arx.invalid>" rsa4096 sign 1d >/dev/null 2>&1'
FPR=$(bb "GNUPGHOME=/tmp/arxrepo/gpg gpg --batch --with-colons --list-secret-keys | awk -F: '/^fpr/ {print \$10; exit}'")
check "llave de usar y tirar" test -n "$FPR"
check "build-repos.sh firma y se verifica a sí mismo" bb "cd /tmp/arxrepo/src && GNUPGHOME=/tmp/arxrepo/gpg ARX_REPO_KEY=$FPR \
    ARX_REPO_URL=$REPO ARX_REPO_INSECURE_URL=1 packaging/build-repos.sh dist/arx_all.deb dist/arx.noarch.rpm /tmp/arxrepo/out >/dev/null"
check "sin https:// se niega" bb "cd /tmp/arxrepo/src && ! GNUPGHOME=/tmp/arxrepo/gpg ARX_REPO_KEY=$FPR ARX_REPO_URL=$REPO \
    packaging/build-repos.sh dist/arx_all.deb dist/arx.noarch.rpm /tmp/arxrepo/out2 >/dev/null 2>&1"
# Servidor en una unidad transitoria: nada queda colgado de la sesión de limactl (sudo con use_pty la retiene).
bb "systemctl stop arx-repo-http 2>/dev/null; systemd-run -q --unit=arx-repo-http --collect \
    --working-directory=/tmp/arxrepo/out python3 -m http.server $PORT --bind $IP"
check "el servidor del lab sirve el repositorio" bb "for _ in \$(seq 20); do curl -fsS -o /dev/null --max-time 2 $REPO/arx.repo && exit 0; sleep 0.5; done; exit 1"

step "2. dnf (Rocky)"
eb 'rpm -q arx >/dev/null 2>&1 && dnf -y -q remove arx >/dev/null 2>&1; true'  # lo que haya: se instala el del repositorio
eb "curl -fsS $REPO/arx.repo | sed 's/^\\[arx\\]/[arxlab]/' > /etc/yum.repos.d/arxlab.repo"
check "dnf install arx desde el repositorio (gpgcheck y repo_gpgcheck)" eb 'dnf -y -q --disablerepo="*" --enablerepo=arxlab \
    --setopt=arxlab.skip_if_unavailable=0 install arx >/dev/null 2>&1 && rpm -q arx >/dev/null'
check "el rpm instalado lleva la firma de la llave del repositorio" eb "rpm -q --qf '%{SIGPGP:pgpsig}%{RSAHEADER:pgpsig}\n' arx | grep -qi '${FPR: -16}'"
eb 'dnf -y -q remove arx >/dev/null 2>&1; dnf clean all >/dev/null 2>&1'
# Lo alterado se rechaza por la firma, no por otra cosa: primero el bueno pasa, luego el alterado falla diciendo GPG.
check "makecache con el repomd.xml bueno" eb 'dnf -y -q --disablerepo="*" --enablerepo=arxlab makecache >/dev/null 2>&1'
bb 'cd /tmp/arxrepo/out/rpm/repodata && cp repomd.xml repomd.xml.good && sed -i "s/<revision>/<revision>9/" repomd.xml'
check "un repomd.xml alterado se rechaza por su firma" eb 'dnf clean all >/dev/null 2>&1
    ! out=$(dnf -y --disablerepo="*" --enablerepo=arxlab makecache 2>&1) && echo "$out" | grep -qi "gpg\|signature"'
bb 'cd /tmp/arxrepo/out/rpm/repodata && mv repomd.xml.good repomd.xml'

step "3. apt (Ubuntu)"
bb "cp /tmp/arxrepo/out/arx-archive-keyring.gpg /usr/share/keyrings/arxlab-keyring.gpg
    sed -e 's#arx-archive-keyring#arxlab-keyring#' /tmp/arxrepo/out/arx.sources > /etc/apt/sources.list.d/arxlab.sources"
check "apt-get update verifica InRelease con signed-by" bb "apt-get update 2>&1 | grep -Eq '^(Get|Hit):[0-9]+ $REPO/apt stable InRelease' && \
    ! apt-get update 2>&1 | grep -qi 'NO_PUBKEY\\|not signed\\|BADSIG\\|is not signed'"
check "el paquete viene de ese repositorio y baja verificado" bb 'cd /tmp && apt-get download -qq arx >/dev/null 2>&1 && ls /tmp/arx_*_all.deb >/dev/null && rm -f /tmp/arx_*_all.deb'
bb 'cd /tmp/arxrepo/out/apt/dists/stable && cp InRelease InRelease.good && sed -i "s/^Codename: stable$/Codename: stable9/" InRelease'
check "un InRelease alterado se rechaza por su firma" bb "apt-get update 2>&1 | grep -qi 'BADSIG\\|signatures were invalid'"
bb 'cd /tmp/arxrepo/out/apt/dists/stable && mv InRelease.good InRelease'

echo
echo "repo-lab: $PASS ok, $FAIL fallos"
[ "$FAIL" = 0 ]
