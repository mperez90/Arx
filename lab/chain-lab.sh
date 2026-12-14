#!/usr/bin/env bash
# Lab de la cadena de suministro (revisión 0.1.2, 05-A1/A2/A5): lo que hacen los jobs `repos` y `release` con la llave
# de verdad, aquí con llaves de usar y tirar y sin publicar nada, y después install.sh de punta a punta en un contenedor
# limpio de una distribución, con apt, dnf, gpgv, sqv y rpmkeys de verdad:
#   · llaves con la forma de la ceremonia (tools/repo-key/repo-key.sh): la heredada (una primaria que firma, como la de
#     antes) y la nueva (primaria fuera, solo su subclave en la «CI»); el Release de APT, firmado por las dos;
#   · repositorio bueno, con la firma rota, firmado por otra llave (quien controle el sitio) y caducado (Valid-Until);
#   · release buena, firmada por otra llave, con el .rpm sin firmar, y sin gpgv/sqv;
#   · un cliente que solo tiene la llave heredada (uno de antes de 0.1.2) se actualiza y el paquete le deja la nueva;
#   · purge (deb) / remove (rpm) quitan lo que puso install.sh.
#
#   bash lab/chain-lab.sh IMAGE [DIST]       (DIST con arx_all.deb, arx.noarch.rpm y arx.pyz; por defecto dist/)
# Requiere en la máquina: docker, python3, gpg, gpgv, apt-ftparchive (apt-utils), createrepo_c, rpmsign/rpmkeys (rpm).
set -uo pipefail
IMG=${1:?usage: chain-lab.sh IMAGE [DIST]}
DIST=$(cd "${2:-dist}" && pwd)
cd "$(dirname "$0")/.."
ROOT=$(pwd)
W=$(mktemp -d)
SRV=""
PASS=0; FAIL=0
pass() { echo "  ✓ $1"; PASS=$((PASS + 1)); }
fail() { echo "  ✗ $1"; FAIL=$((FAIL + 1)); }
step() { printf '\n▸ %s\n' "$1"; }
cleanup() {
  [ -n "$SRV" ] && kill "$SRV" 2>/dev/null
  # CHAIN_LAB_KEEP=<dir>: lo servido y las llaves públicas, para analizar un fallo (la CI lo sube como artefacto)
  if [ -n "${CHAIN_LAB_KEEP:-}" ] && [ "$FAIL" != 0 ]; then
    mkdir -p "$CHAIN_LAB_KEEP" && cp -r "$W/www" "$W"/*.asc "$W"/*.log "$CHAIN_LAB_KEEP/" 2>/dev/null
    rm -f "$CHAIN_LAB_KEEP/ci.asc"
  fi
  for h in "$W"/g-*; do [ -d "$h" ] && gpgconf --homedir "$h" --kill gpg-agent >/dev/null 2>&1; done
  rm -rf "$W"
}
trap cleanup EXIT

if [ -n "${CHAIN_LAB_BUILD_ONLY:-}" ]; then FAM=build
else
  case "$(docker run --rm --entrypoint sh "$IMG" -c 'command -v apt-get >/dev/null && echo deb || echo rpm')" in
    deb) FAM=deb ;; *) FAM=rpm ;;
  esac
fi
echo "# chain lab · $IMG ($FAM) · $(git rev-parse --short HEAD 2>/dev/null)"

step "1. llaves con la forma de la ceremonia"
export ARX_REPO_KEY_ALGO=rsa3072
: > "$W/empty"
export ARX_KEY_PASSPHRASE_FILE="$W/empty"
mkdir -m 700 "$W/g-legacy" "$W/g-other"
gpg --homedir "$W/g-legacy" --batch --pinentry-mode loopback --passphrase '' \
  --quick-gen-key "Arx release signing key (legacy, lab)" rsa3072 sign,cert 7d 2>/dev/null
gpg --homedir "$W/g-legacy" --batch --armor --export > "$W/legacy.asc"
gpg --homedir "$W/g-other" --batch --pinentry-mode loopback --passphrase '' \
  --quick-gen-key "Mallory <m@invalid>" rsa3072 sign,cert 7d 2>/dev/null
for step_args in "init $W/g-primary $W/g-legacy" "export-ci $W/g-primary $W/ci.asc $W/g-legacy" \
                 "publish $W/g-primary $W/pub.asc $W/legacy.asc"; do
  # shellcheck disable=SC2086
  if ! bash tools/repo-key/repo-key.sh $step_args > "$W/repo-key.log" 2>&1; then
    fail "repo-key.sh ${step_args%% *}"; cat "$W/repo-key.log"; exit 1
  fi
done
python3 packaging/pgp.py show "$W/pub.asc" | sed 's/^/    /'
python3 packaging/pgp.py show "$W/pub.asc" | grep -q '(modern)' && pass "la llave nueva es moderna (primaria que solo certifica + subclaves)" \
  || fail "la llave nueva no es moderna"
mkdir -m 700 "$W/g-ci"
gpg --homedir "$W/g-ci" --batch --import "$W/ci.asc" 2>/dev/null
SIG=$(GNUPGHOME="$W/g-ci" python3 packaging/pgp.py ci-signers "$W/pub.asc" 2>/dev/null) \
  && pass "la CI solo tiene la subclave nueva y la heredada (ci-signers)" || fail "ci-signers"
eval "$(printf '%s\n' "$SIG" | sed -n 's/^\(ARX_REPO_[A-Z_]*\)=\(.*\)$/export \1="\2"/p')"
NEWPRIMARY=$(printf '%s' "${ARX_REPO_SIGNED_BY:-}" | cut -d, -f1)
[ "$(printf '%s' "$ARX_REPO_KEY" | wc -w)" -eq 2 ] && pass "dos firmantes: $ARX_REPO_KEY" || fail "firmantes: ${ARX_REPO_KEY:-}"
[ "${ARX_REPO_KEY%%!*}" != "$NEWPRIMARY" ] && pass "firma la subclave, nunca la primaria nueva" || fail "firma la primaria nueva"

step "2. repositorios y release, como los jobs repos y release"
PORT=$((20000 + RANDOM % 20000))
BASE="http://host.docker.internal:$PORT"
mkdir -p "$W/www"
build() {  # build NOMBRE GNUPGHOME FIRMANTES LLAVERO
  GNUPGHOME="$2" ARX_REPO_KEY="$3" ARX_REPO_KEYRING="$4" ARX_REPO_SIGNED_BY="" ARX_REPO_URL="$BASE/$1" \
    ARX_REPO_INSECURE_URL=1 packaging/build-repos.sh "$DIST/arx_all.deb" "$DIST/arx.noarch.rpm" "$W/www/$1" >"$W/build-$1.log" 2>&1
}
build good "$W/g-ci" "$ARX_REPO_KEY" "$W/pub.asc" && pass "build-repos.sh firma y se verifica (llavero publicado)" \
  || { fail "build-repos.sh"; cat "$W/build-good.log"; }
grep -q "^Valid-Until: " "$W/www/good/apt/dists/stable/Release" && pass "Release con Valid-Until" || fail "sin Valid-Until"
grep -q "^Signed-By: " "$W/www/good/apt/dists/stable/Release" && pass "Release con Signed-By" || fail "sin Signed-By"
OTHER=$(gpg --homedir "$W/g-other" --batch --with-colons --list-keys | awk -F: '/^fpr/ {print $10; exit}')
gpg --homedir "$W/g-other" --batch --armor --export > "$W/other.asc"
build other "$W/g-other" "$OTHER!" "$W/other.asc" && pass "repositorio de «otra llave» (quien controle el sitio)" \
  || fail "build other"
# firma rota: el Release (y repomd.xml) cambian después de firmar
cp -r "$W/www/good" "$W/www/badsig"
perl -pi -e 's/^Codename: stable$/Codename: stab1e/' "$W/www/badsig/apt/dists/stable/InRelease"
perl -pi -e 's/<revision>/<revision>9/' "$W/www/badsig/rpm/repodata/repomd.xml"
# caducado: el mismo repositorio, con un Release que caduca en 1 s, firmado por las llaves de verdad del lab
cp -r "$W/www/good" "$W/www/expired"
(
  cd "$W/www/expired/apt" && apt-ftparchive -o APT::FTPArchive::Release::Suite=stable \
    -o APT::FTPArchive::Release::Codename=stable -o APT::FTPArchive::Release::Origin=Arx \
    -o APT::FTPArchive::Release::Label=Arx -o APT::FTPArchive::Release::Components=main \
    -o APT::FTPArchive::Release::Architectures="amd64 arm64 all" -o APT::FTPArchive::Release::ValidTime=1 \
    release dists/stable > "$W/Release" && mv "$W/Release" dists/stable/Release
  users=(); for k in $ARX_REPO_KEY; do users+=(--local-user "$k"); done
  GNUPGHOME="$W/g-ci" gpg --batch --yes "${users[@]}" --digest-algo SHA512 --clearsign -o dists/stable/InRelease dists/stable/Release
)
# releases: los ficheros que publica el job release (el .rpm, el firmado del repositorio)
mkrel() {  # mkrel NOMBRE GNUPGHOME FIRMANTE LLAVERO RPM
  mkdir -p "$W/www/$1"
  cp "$DIST/arx_all.deb" "$DIST/arx.pyz" packaging/install.sh "$W/www/$1/"
  cp "$5" "$W/www/$1/arx.noarch.rpm"
  GNUPGHOME="$2" ARX_REPO_KEY="$3" ARX_REPO_KEYRING="$4" packaging/sign-release.sh "$W/www/$1" \
    arx_all.deb arx.noarch.rpm arx.pyz install.sh >"$W/rel-$1.log" 2>&1
}
mkrel rel "$W/g-ci" "$ARX_REPO_KEY" "$W/pub.asc" "$W/www/good/rpm/arx.noarch.rpm" \
  && pass "sign-release.sh: SHA256SUMS.asc con la subclave" || { fail "sign-release.sh"; cat "$W/rel-rel.log"; }
mkrel rel-other "$W/g-other" "$OTHER!" "$W/other.asc" "$W/www/other/rpm/arx.noarch.rpm" || fail "release otra llave"
mkrel rel-unsigned "$W/g-ci" "$ARX_REPO_KEY" "$W/pub.asc" "$DIST/arx.noarch.rpm" || fail "release rpm sin firmar"
# install.sh con la llave del lab (la heredada y la nueva) en lugar de la de Arx
python3 - "$ROOT/packaging/install.sh" "$W/pub.asc" "$W/install.sh" <<'PY'
import sys
sys.path.insert(0, "packaging")
import pgp
armored = pgp.armored_keyring_text(sys.argv[2])
open(sys.argv[3], "w").write(pgp.embed(open(sys.argv[1]).read(), armored, pgp.parse(pgp.dearmor(armored))))
PY
python3 packaging/pgp.py dearmor "$W/legacy.asc" "$W/www/legacy.gpg"
cp "$W/install.sh" "$W/www/install.sh"
if [ -n "${CHAIN_LAB_BUILD_ONLY:-}" ]; then   # en una máquina sin docker: solo los pasos de la CI
  echo; echo "chain-lab (build only): $PASS ok, $FAIL failed"; [ "$FAIL" = 0 ]; exit; fi
python3 -m http.server "$PORT" --bind 0.0.0.0 --directory "$W/www" >/dev/null 2>&1 &
SRV=$!
sleep 1

# run NOMBRE ESPERADO SCRIPT: un contenedor limpio por caso; ESPERADO = el código de install.sh (0 o 1)
run() {
  local name=$1 want=$2 script=$3 out
  out=$(docker run --rm --add-host=host.docker.internal:host-gateway -e BASE="$BASE" -e FAM="$FAM" \
    --entrypoint sh "$IMG" -c "set -u
$script" 2>&1)
  local got
  got=$(printf '%s\n' "$out" | sed -n 's/^RESULT=//p' | tail -n 1)
  if [ "$got" = "$want" ]; then pass "$name"
  else fail "$name (RESULT=${got:-none}, want $want)"; printf '%s\n' "$out" | tail -n 25 | sed 's/^/      | /'; fi
}
# lo común: install.sh del servidor del lab (con curl o, en Debian/Ubuntu sin curl, con apt-get)
GET='if command -v curl >/dev/null 2>&1; then curl -fsS "$BASE/install.sh" -o /i.sh
else (apt-get update -qq && apt-get install -y -qq curl) >/dev/null 2>&1; curl -fsS "$BASE/install.sh" -o /i.sh; fi'
GOOD="ARX_REPO_URL=\$BASE/good ARX_REPO_INSECURE_URL=1"

step "3. repositorio firmado ($IMG)"
if [ "$FAM" = deb ]; then
  run "repositorio bueno: apt verifica e instala; la fuente queda atada a la llave" 0 "$GET
    $GOOD sh /i.sh > /out 2>&1; rc=\$?; cat /out
    apt-cache policy arx | grep -q 'host.docker.internal' || rc=10
    arx --version >/dev/null || rc=11
    grep -q 'Signed-By: /usr/share/keyrings/arx-archive-keyring.gpg' /etc/apt/sources.list.d/arx.sources || rc=12
    cmp -s /usr/lib/arx/keys/arx-archive-keyring.gpg /usr/share/keyrings/arx-archive-keyring.gpg || rc=13
    grep -q 'Pin-Priority: 100' /etc/apt/preferences.d/arx.pref || rc=14
    apt-get purge -y -qq arx >/dev/null 2>&1
    [ ! -e /etc/apt/sources.list.d/arx.sources ] && [ ! -e /usr/share/keyrings/arx-archive-keyring.gpg ] \
      && [ ! -e /etc/apt/preferences.d/arx.pref ] || rc=15
    echo RESULT=\$rc"
  for bad in badsig other expired; do
    run "repositorio $bad: nada instalado y ninguna fuente rota detrás" 1 "$GET
      sleep 2; ARX_REPO_URL=\$BASE/$bad ARX_REPO_INSECURE_URL=1 sh /i.sh > /out 2>&1; rc=\$?; cat /out
      [ \$rc = 1 ] && grep -q 'could not verify\|has no arx' /out || rc=20
      dpkg -s arx >/dev/null 2>&1 && rc=21
      [ -e /etc/apt/sources.list.d/arx.sources ] && rc=22
      [ -e /usr/share/keyrings/arx-archive-keyring.gpg ] && rc=23
      echo RESULT=\$rc"
  done
  run "cliente de antes (solo la llave heredada): verifica el Release doble y el paquete le deja la nueva" 0 "
    export DEBIAN_FRONTEND=noninteractive
    (apt-get update -qq && apt-get install -y -qq curl) >/dev/null 2>&1
    curl -fsS \$BASE/legacy.gpg -o /usr/share/keyrings/arx-archive-keyring.gpg
    printf 'Types: deb\nURIs: %s/good/apt\nSuites: stable\nComponents: main\nSigned-By: /usr/share/keyrings/arx-archive-keyring.gpg\n' \$BASE > /etc/apt/sources.list.d/arx.sources
    apt-get update -o Dir::Etc::SourceList=/etc/apt/sources.list.d/arx.sources -o Dir::Etc::SourceParts=/nonexistent \
      -o APT::Get::List-Cleanup=0 > /out 2>&1; cat /out; rc=0
    grep -qE '^(E|W|Err):' /out && rc=30
    apt-get update -qq >/dev/null 2>&1; apt-get install -y -qq arx >/dev/null 2>&1 || rc=31
    cmp -s /usr/lib/arx/keys/arx-archive-keyring.gpg /usr/share/keyrings/arx-archive-keyring.gpg || rc=32
    echo RESULT=\$rc"
else
  run "repositorio bueno: dnf verifica e instala con la llave local; la firma del rpm es la subclave" 0 "$GET
    $GOOD sh /i.sh > /out 2>&1; rc=\$?; cat /out
    rpm -q arx >/dev/null || rc=10
    arx --version >/dev/null || rc=11
    grep -q '^gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-arx' /etc/yum.repos.d/arx.repo || rc=12
    grep -q '^repo_gpgcheck=1' /etc/yum.repos.d/arx.repo || rc=13
    # rpm 4.x enseña el id de la subclave que firmó; rpm 6 (Fedora), la huella de su primaria
    sig=\$(rpm -q --qf '%{SIGPGP:pgpsig}%{RSAHEADER:pgpsig}\n' arx)
    echo \"firma: \$sig\"
    echo \"\$sig\" | grep -qi -e '$(printf '%s' "${ARX_REPO_KEY%%!*}" | tail -c 16)' -e '$NEWPRIMARY' || rc=14
    [ \"\$(cat /usr/lib/arx/keys/arx-archive-keyring.asc)\" = \"\$(cat /etc/pki/rpm-gpg/RPM-GPG-KEY-arx)\" ] || rc=15
    dnf -y -q remove arx >/dev/null 2>&1
    [ ! -e /etc/yum.repos.d/arx.repo ] && [ ! -e /etc/pki/rpm-gpg/RPM-GPG-KEY-arx ] || rc=16
    echo RESULT=\$rc"
  for bad in badsig other; do
    run "repositorio $bad: nada instalado y ningún repositorio roto detrás" 1 "$GET
      ARX_REPO_URL=\$BASE/$bad ARX_REPO_INSECURE_URL=1 sh /i.sh > /out 2>&1; rc=\$?; cat /out
      rpm -q arx >/dev/null 2>&1 && rc=21
      [ -e /etc/yum.repos.d/arx.repo ] && rc=22
      echo RESULT=\$rc"
  done
fi

step "4. paquete de la release, verificado ($IMG)"
if [ "$FAM" = deb ]; then
  run "release buena (gpgv, o sqv en Debian 13)" 0 "$GET
    ARX_FROM=release ARX_DEB_URL=\$BASE/rel/arx_all.deb sh /i.sh > /out 2>&1; rc=\$?; cat /out
    grep -q \"Signed by Arx's key\" /out || rc=10
    dpkg -s arx >/dev/null 2>&1 || rc=11
    [ -e /etc/apt/sources.list.d/arx.sources ] && rc=12
    echo RESULT=\$rc"
  run "release firmada por otra llave: no se instala" 1 "$GET
    ARX_DEB_URL=\$BASE/rel-other/arx_all.deb sh /i.sh > /out 2>&1; rc=\$?; cat /out
    dpkg -s arx >/dev/null 2>&1 && rc=21
    echo RESULT=\$rc"
  run "sin gpgv ni sqv: un .deb nunca se instala sin verificar" 1 "$GET
    rm -f /usr/bin/gpgv /usr/bin/sqv
    ARX_DEB_URL=\$BASE/rel/arx_all.deb sh /i.sh > /out 2>&1; rc=\$?; cat /out
    grep -q 'gpgv or sqv is needed' /out || rc=20
    echo RESULT=\$rc"
else
  run "release buena: SHA256SUMS.asc (si hay gpgv) y la firma del propio .rpm (rpmkeys)" 0 "$GET
    ARX_FROM=release ARX_RPM_URL=\$BASE/rel/arx.noarch.rpm sh /i.sh > /out 2>&1; rc=\$?; cat /out
    rpm -q arx >/dev/null || rc=10
    echo RESULT=\$rc"
  run "release con el .rpm sin firmar: no se instala aunque la suma esté firmada" 1 "$GET
    ARX_RPM_URL=\$BASE/rel-unsigned/arx.noarch.rpm sh /i.sh > /out 2>&1; rc=\$?; cat /out
    rpm -q arx >/dev/null 2>&1 && rc=21
    echo RESULT=\$rc"
  run "release firmada por otra llave: no se instala" 1 "$GET
    ARX_RPM_URL=\$BASE/rel-other/arx.noarch.rpm sh /i.sh > /out 2>&1; rc=\$?; cat /out
    rpm -q arx >/dev/null 2>&1 && rc=21
    echo RESULT=\$rc"
fi

echo
echo "chain-lab $IMG: $PASS ok, $FAIL failed"
[ "$FAIL" = 0 ]
