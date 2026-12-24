#!/usr/bin/env bash
# Lab de los repositorios firmados (W9): packaging/build-repos.sh de punta a punta, con una llave de usar y tirar.
#   1. en la VM Ubuntu sin Arx (arx-attacker): construye el .deb y el .rpm, genera la llave (sin contraseña, 1 día)
#      y los repositorios; el Mac los sirve por HTTP en su 127.0.0.1, que las VMs ven como host.lima.internal (en
#      producción, HTTPS);
#   2. Rocky: `dnf install arx` desde el repositorio con gpgcheck y repo_gpgcheck; el rpm instalado está firmado por
#      esa llave; un repomd.xml alterado se rechaza; se desinstala y se quita el repositorio;
#   3. Ubuntu: `apt-get update` verifica InRelease con signed-by y baja el paquete; un InRelease
#      alterado se rechaza.
#
#   bash lab/repo-lab.sh        ARX_LIMA_BUILD=arx-attacker ARX_LIMA_EL=arx-rocky9 bash lab/repo-lab.sh
set -uo pipefail
cd "$(dirname "$0")/.."
# Se construye en una VM sin Arx y se sirve desde el Mac: un intérprete que sirve código fuera de paquete en un puerto
# nuevo es justo lo que Arx bloquea (listen_ports alto), y las VMs están en redes de usuario distintas de Lima que solo
# comparten el host (host.lima.internal → el 127.0.0.1 del Mac).
B=${ARX_LIMA_BUILD:-arx-attacker}
EL=${ARX_LIMA_EL:-arx-rocky9}
PORT=8099
PASS=0; FAIL=0
step() { printf '\n▸ %s\n' "$1"; }
pass() { echo "  ✓ $1"; PASS=$((PASS + 1)); }
fail() { echo "  ✗ $1"; FAIL=$((FAIL + 1)); }
check() { local name=$1; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }
bb() { limactl shell "$B" sudo bash -c "$1"; }
eb() { limactl shell "$EL" sudo bash -c "$1"; }
REPO="http://host.lima.internal:$PORT"
WORK=$(mktemp -d)
SRV=

cleanup() {
    [ -n "$SRV" ] && { kill "$SRV" 2>/dev/null; wait "$SRV" 2>/dev/null; }
    rm -rf "$WORK"
    bb "rm -rf /tmp/arxrepo /etc/apt/sources.list.d/arxlab.sources \
        /usr/share/keyrings/arxlab-keyring.gpg; apt-get update -qq >/dev/null 2>&1" >/dev/null 2>&1
    eb "rm -f /etc/yum.repos.d/arxlab.repo /etc/pki/rpm-gpg/RPM-GPG-KEY-arx; rpm -q arx >/dev/null 2>&1 && dnf -y -q remove arx >/dev/null 2>&1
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
# testigo: se niega con su mensaje («must be https://»), no por otro fallo
check "sin https:// se niega" bb "cd /tmp/arxrepo/src || exit 1; out=\$(GNUPGHOME=/tmp/arxrepo/gpg ARX_REPO_KEY=$FPR ARX_REPO_URL=$REPO \
    packaging/build-repos.sh dist/arx_all.deb dist/arx.noarch.rpm /tmp/arxrepo/out2 2>&1); [ \$? != 0 ] && grep -q 'must be https://' <<<\"\$out\""
limactl shell "$B" sudo tar cf - -C /tmp/arxrepo out | tar xf - -C "$WORK"
python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "$WORK/out" >/dev/null 2>&1 < /dev/null &
SRV=$!
check "el servidor del lab sirve el repositorio a las dos VMs" eb "for _ in \$(seq 20); do curl -fsS -o /dev/null --max-time 2 $REPO/arx.repo && exit 0; sleep 0.5; done; exit 1"
check "… también a la de construir" bb "curl -fsS -o /dev/null --max-time 5 $REPO/arx.repo"

step "2. dnf (Rocky)"
eb 'rpm -q arx >/dev/null 2>&1 && dnf -y -q remove arx >/dev/null 2>&1; true'  # lo que haya: se instala el del repositorio
# 0.1.2 (05-A5): arx.repo toma la llave de un fichero local, nunca de donde vienen los paquetes (en producción la pone
# install.sh, o el administrador tras comprobar la huella)
eb "curl -fsS $REPO/arx-archive-keyring.asc > /etc/pki/rpm-gpg/RPM-GPG-KEY-arx
    curl -fsS $REPO/arx.repo | sed 's/^\\[arx\\]/[arxlab]/' > /etc/yum.repos.d/arxlab.repo"
check "dnf install arx desde el repositorio (gpgcheck y repo_gpgcheck)" eb 'dnf -y -q --disablerepo="*" --enablerepo=arxlab \
    --setopt=arxlab.skip_if_unavailable=0 install arx >/dev/null 2>&1 && rpm -q arx >/dev/null'
check "el rpm instalado lleva la firma de la llave del repositorio" eb "rpm -q --qf '%{SIGPGP:pgpsig}%{RSAHEADER:pgpsig}\n' arx | grep -qi '${FPR: -16}'"
eb 'dnf -y -q remove arx >/dev/null 2>&1; dnf clean all >/dev/null 2>&1'
# Lo alterado se rechaza por la firma, no por otra cosa: primero el bueno pasa, luego el alterado falla diciendo GPG.
check "makecache con el repomd.xml bueno" eb 'dnf -y -q --disablerepo="*" --enablerepo=arxlab makecache >/dev/null 2>&1'
(cd "$WORK/out/rpm/repodata" && cp repomd.xml repomd.xml.good && perl -pi -e 's/<revision>/<revision>9/' repomd.xml)
# testigo: dnf dice por qué (gpg o signature), y el bueno pasó justo antes
check "un repomd.xml alterado se rechaza por su firma" eb 'dnf clean all >/dev/null 2>&1
    ! out=$(dnf -y --disablerepo="*" --enablerepo=arxlab makecache 2>&1) && echo "$out" | grep -qi "gpg\|signature"'
mv "$WORK/out/rpm/repodata/repomd.xml.good" "$WORK/out/rpm/repodata/repomd.xml"

step "3. apt (Ubuntu)"
bb "cp /tmp/arxrepo/out/arx-archive-keyring.gpg /usr/share/keyrings/arxlab-keyring.gpg
    sed -e 's#arx-archive-keyring#arxlab-keyring#' /tmp/arxrepo/out/arx.sources > /etc/apt/sources.list.d/arxlab.sources"
# testigo: apt trajo el InRelease del repositorio del lab (Get o Hit)
check "apt-get update verifica InRelease con signed-by" bb "apt-get update 2>&1 | grep -Eq '^(Get|Hit):[0-9]+ $REPO/apt stable InRelease' && \
    ! apt-get update 2>&1 | grep -qi 'NO_PUBKEY\\|not signed\\|BADSIG\\|is not signed'"
check "el paquete viene de ese repositorio y baja verificado" bb 'd=$(mktemp -d) && chown _apt "$d" && cd "$d" && \
    { apt-cache policy arx | grep -q "host.lima.internal" || { apt-cache policy arx; false; }; } && \
    v=$(apt-cache madison arx | awk -F"|" "/host.lima.internal/ {gsub(/ /,\"\",\$2); print \$2; exit}") && [ -n "$v" ] && \
    { out=$(apt-get download "arx=$v" 2>&1) || { echo "$out" | tail -5; false; }; } && ls arx_*_all.deb >/dev/null; r=$?; cd /; rm -rf "$d"; exit $r'
(cd "$WORK/out/apt/dists/stable" && cp InRelease InRelease.good && perl -pi -e 's/^Codename: stable$/Codename: stable9/' InRelease)
check "un InRelease alterado se rechaza por su firma" bb "apt-get update 2>&1 | grep -qi 'BADSIG\\|signatures were invalid'"
mv "$WORK/out/apt/dists/stable/InRelease.good" "$WORK/out/apt/dists/stable/InRelease"

echo
echo "repo-lab: $PASS ok, $FAIL fallos"
[ "$FAIL" = 0 ]
