#!/usr/bin/env bash
# Lab de la cadena de suministro (revisión 0.1.2, 05-A1/A2/A5 y la revisión S-H*/O-H*): lo que hacen los jobs `repos` y
# `release` con la llave de verdad, aquí con llaves de usar y tirar y sin publicar nada, y después install.sh y las
# actualizaciones de punta a punta en un contenedor limpio de una distribución, con apt, dnf, gpgv, sqv y rpmkeys de
# verdad. Los paquetes se construyen aquí con la llave del lab (no la de Arx): lo que el postinst/%post deja en el
# cliente es lo que el cliente usa después (O-H12), y tras cada actualización se vuelve a pedir apt update / dnf
# --refresh.
#   · llaves con la forma de la ceremonia (tools/repo-key/repo-key.sh): la heredada (P1, una primaria que firma) y la
#     nueva (P2: primaria fuera, todas sus subclaves publicadas, solo la de turno en la «CI»);
#   · repositorio bueno, con la firma rota, de otra llave y caducado; release buena, de otra llave, con el .rpm sin
#     firmar y sin gpgv/sqv;
#   · transición: un cliente APT de antes (solo P1) se actualiza; un arx.repo de Pages (gpgkey remoto) se avisa;
#   · revocación (S-H2, S-H5): se revoca la subclave de la CI como «comprometida»; el cliente se actualiza con la
#     siguiente (publicada desde init); en dnf, el servicio (repokeys) pone al día la base de rpm; después, lo firmado con
#     la subclave revocada (la copia del atacante) se rechaza;
#   · S-N1: un llavero con una subclave hermana caducada y otra revocada verifica igual (repositorio y release);
#   · purge (deb) / remove (rpm) quitan lo que puso install.sh.
#
#   bash lab/chain-lab.sh IMAGE
# Requiere en la máquina: docker, git, python3, gpg, gpgv, dpkg-deb, apt-ftparchive (apt-utils), createrepo_c y rpm
# (rpmbuild, rpmsign, rpmkeys). CHAIN_LAB_BUILD_ONLY=1: solo los pasos 1-2 (sin docker). CHAIN_LAB_KEEP=<dir>: si algo
# falla, lo servido y las llaves públicas se copian ahí (la CI lo sube como artefacto).
set -uo pipefail
IMG=${1:?usage: chain-lab.sh IMAGE}
cd "$(dirname "$0")/.."
ROOT=$(pwd)
W=$(mktemp -d)
SRV=""
CTRS=""
PASS=0; FAIL=0
pass() { echo "  ✓ $1"; PASS=$((PASS + 1)); }
fail() { echo "  ✗ $1"; FAIL=$((FAIL + 1)); }
step() { printf '\n▸ %s\n' "$1"; }
cleanup() {
  [ -n "$SRV" ] && kill "$SRV" 2>/dev/null
  # los contenedores vivos de start() (CTRS no sobrevive a la subshell de C=$(start …): por nombre)
  for c in $CTRS $(docker ps -aq --filter "name=chain-$$-" 2>/dev/null); do docker rm -f "$c" >/dev/null 2>&1; done
  if [ -n "${CHAIN_LAB_KEEP:-}" ] && [ "$FAIL" != 0 ]; then
    mkdir -p "$CHAIN_LAB_KEEP" && cp -r "$W/www" "$W"/*.asc "$W"/*.log "$CHAIN_LAB_KEEP/" 2>/dev/null
    rm -f "$CHAIN_LAB_KEEP"/ci*.asc
  fi
  for h in "$W"/g-*; do [ -d "$h" ] && gpgconf --homedir "$h" --kill all >/dev/null 2>&1; done
  [ -n "${CASE_IMG_MADE:-}" ] && docker rmi -f "$CASE_IMG_MADE" >/dev/null 2>&1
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
export ARX_REPO_KEY_ALGO=rsa3072 ARX_REPO_YEARS=2
: > "$W/empty"
export ARX_KEY_PASSPHRASE_FILE="$W/empty"
mkdir -m 700 "$W/g-legacy" "$W/g-other"
gpg --homedir "$W/g-legacy" --batch --pinentry-mode loopback --passphrase '' \
  --quick-gen-key "Arx release signing key (legacy, lab)" rsa3072 sign,cert 7d 2>/dev/null
gpg --homedir "$W/g-legacy" --batch --armor --export > "$W/legacy.asc"
gpg --homedir "$W/g-other" --batch --pinentry-mode loopback --passphrase '' \
  --quick-gen-key "Mallory <m@invalid>" rsa3072 sign,cert 7d 2>/dev/null
rk() {  # rk ORDEN ARGS…: repo-key.sh, y si falla el lab se para con su salida
  bash tools/repo-key/repo-key.sh "$@" > "$W/repo-key.log" 2>&1 || { fail "repo-key.sh $1"; cat "$W/repo-key.log"; exit 1; }
}
rk init "$W/g-primary" "$W/g-legacy"
rk export-ci "$W/g-primary" "$W/ci.asc" "$W/g-legacy"
rk publish "$W/g-primary" "$W/pub.asc" "$W/legacy.asc"
python3 packaging/pgp.py show "$W/pub.asc" | sed 's/^/    /'
python3 packaging/pgp.py show "$W/pub.asc" | grep -q '(modern)' && pass "la llave nueva es moderna (primaria que solo certifica + subclaves)" \
  || fail "la llave nueva no es moderna"
mkdir -m 700 "$W/g-ci"
gpg --homedir "$W/g-ci" --batch --import "$W/ci.asc" 2>/dev/null
signers() {  # signers GNUPGHOME LLAVERO → exporta ARX_REPO_KEY y ARX_REPO_SIGNED_BY
  local out
  out=$(GNUPGHOME="$1" python3 packaging/pgp.py ci-signers "$2" 2>/dev/null) || return 1
  eval "$(printf '%s\n' "$out" | sed -n 's/^\(ARX_REPO_[A-Z_]*\)=\(.*\)$/export \1="\2"/p')"
}
signers "$W/g-ci" "$W/pub.asc" && pass "la CI solo tiene la subclave de turno y la heredada (ci-signers)" || fail "ci-signers"
NEWPRIMARY=$(printf '%s' "${ARX_REPO_SIGNED_BY:-}" | cut -d, -f1)
SIGNERS1=$ARX_REPO_KEY
S1=${SIGNERS1%%!*}
[ "$(printf '%s' "$SIGNERS1" | wc -w)" -eq 2 ] && pass "dos firmantes: $SIGNERS1" || fail "firmantes: $SIGNERS1"
[ "$S1" != "$NEWPRIMARY" ] && pass "firma la subclave, nunca la primaria nueva" || fail "firma la primaria nueva"

step "2. paquetes con la llave del lab, repositorios y releases, como los jobs repos y release"
SRC="$W/src"; mkdir -p "$SRC"
git archive HEAD | tar -x -C "$SRC"
export SOURCE_DATE_EPOCH=1797000000
pkg() {  # pkg NOMBRE VERSIÓN LLAVERO: el .deb y el .rpm de esa versión, con ese llavero dentro
  ( cd "$SRC" && rm -rf dist && ARX_KEYRING_ASC="$3" bash packaging/build-deb.sh "$2" >/dev/null &&
    ARX_KEYRING_ASC="$3" bash packaging/build-rpm.sh "$2" >/dev/null && python3 packaging/build-pyz.py dist/arx.pyz ) \
    > "$W/pkg-$1.log" 2>&1 || { fail "construir $1"; cat "$W/pkg-$1.log"; exit 1; }
  mkdir -p "$W/pkg/$1" && cp "$SRC/dist/arx_all.deb" "$SRC/dist/arx.noarch.rpm" "$SRC/dist/arx.pyz" "$W/pkg/$1/"
}
pkg old 9.0.0 "$W/legacy.asc"
pkg new 9.0.1 "$W/pub.asc"
pass "paquetes 9.0.0 (llave heredada) y 9.0.1 (llave nueva) con la llave del lab"
PORT=${CHAIN_LAB_PORT:-$((20000 + RANDOM % 20000))}
BASE="http://host.docker.internal:$PORT"
mkdir -p "$W/www"
build() {  # build NOMBRE GNUPGHOME FIRMANTES LLAVERO PAQUETES
  GNUPGHOME="$2" ARX_REPO_KEY="$3" ARX_REPO_KEYRING="$4" ARX_REPO_SIGNED_BY="" ARX_REPO_URL="$BASE/$1" \
    ARX_REPO_INSECURE_URL=1 packaging/build-repos.sh "$W/pkg/$5/arx_all.deb" "$W/pkg/$5/arx.noarch.rpm" "$W/www/$1" \
    >"$W/build-$1.log" 2>&1
}
P1=$(gpg --homedir "$W/g-legacy" --batch --with-colons --list-keys | awk -F: '/^fpr/ {print $10; exit}')
build old "$W/g-legacy" "$P1!" "$W/legacy.asc" old || { fail "repositorio de 9.0.0"; cat "$W/build-old.log"; }
build good "$W/g-ci" "$SIGNERS1" "$W/pub.asc" new && pass "build-repos.sh firma y se verifica (llavero publicado)" \
  || { fail "build-repos.sh"; cat "$W/build-good.log"; }
grep -q "^Valid-Until: " "$W/www/good/apt/dists/stable/Release" && pass "Release con Valid-Until" || fail "sin Valid-Until"
grep -q "^Signed-By: " "$W/www/good/apt/dists/stable/Release" && pass "Release con Signed-By" || fail "sin Signed-By"
grep -q "^includepkgs=arx$" "$W/www/good/arx.repo" && grep -q "^priority=10$" "$W/www/good/arx.repo" \
  && grep -q "Pin-Priority: 990" "$W/www/good/arx.pref" \
  && pass "arx.repo solo con arx y priority=10; arx.pref con arx a 990" || fail "includepkgs / priority / pin 990"
OTHER=$(gpg --homedir "$W/g-other" --batch --with-colons --list-keys | awk -F: '/^fpr/ {print $10; exit}')
gpg --homedir "$W/g-other" --batch --armor --export > "$W/other.asc"
build other "$W/g-other" "$OTHER!" "$W/other.asc" new && pass "repositorio de «otra llave» (quien controle el sitio)" \
  || fail "build other"
cp -r "$W/www/good" "$W/www/badsig"
perl -pi -e 's/^Codename: stable$/Codename: stab1e/' "$W/www/badsig/apt/dists/stable/InRelease"
perl -pi -e 's/<revision>/<revision>9/' "$W/www/badsig/rpm/repodata/repomd.xml"
cp -r "$W/www/good" "$W/www/expired"
(
  cd "$W/www/expired/apt" && apt-ftparchive -o APT::FTPArchive::Release::Suite=stable \
    -o APT::FTPArchive::Release::Codename=stable -o APT::FTPArchive::Release::Origin=Arx \
    -o APT::FTPArchive::Release::Label=Arx -o APT::FTPArchive::Release::Components=main \
    -o APT::FTPArchive::Release::Architectures="amd64 arm64 all" -o APT::FTPArchive::Release::ValidTime=1 \
    release dists/stable > "$W/Release" && mv "$W/Release" dists/stable/Release
  users=(); for k in $SIGNERS1; do users+=(--local-user "$k"); done
  GNUPGHOME="$W/g-ci" gpg --batch --yes "${users[@]}" --digest-algo SHA512 --clearsign -o dists/stable/InRelease dists/stable/Release
)
mkrel() {  # mkrel NOMBRE GNUPGHOME FIRMANTE LLAVERO RPM
  mkdir -p "$W/www/$1"
  cp "$W/pkg/new/arx_all.deb" "$W/pkg/new/arx.pyz" packaging/install.sh "$W/www/$1/"
  cp "$5" "$W/www/$1/arx.noarch.rpm"
  GNUPGHOME="$2" ARX_REPO_KEY="$3" ARX_REPO_KEYRING="$4" packaging/sign-release.sh "$W/www/$1" \
    arx_all.deb arx.noarch.rpm arx.pyz install.sh >"$W/rel-$1.log" 2>&1
}
mkrel rel "$W/g-ci" "$SIGNERS1" "$W/pub.asc" "$W/www/good/rpm/arx.noarch.rpm" \
  && pass "sign-release.sh: SHA256SUMS.asc con la subclave" || { fail "sign-release.sh"; cat "$W/rel-rel.log"; }
mkrel rel-other "$W/g-other" "$OTHER!" "$W/other.asc" "$W/www/other/rpm/arx.noarch.rpm" || fail "release otra llave"
mkrel rel-unsigned "$W/g-ci" "$SIGNERS1" "$W/pub.asc" "$W/pkg/new/arx.noarch.rpm" || fail "release rpm sin firmar"

# La revocación (S-H2): la subclave de la CI se filtra. Se revoca como «comprometida», la CI pasa a la siguiente (ya
# publicada) y se publica el llavero con la revocación en 9.0.2. La copia del atacante (g-ci, que aún tiene S1 y no sabe
# de la revocación) firma «rev-bad».
rk revoke-subkey "$W/g-primary" "$S1"
rk export-ci "$W/g-primary" "$W/ci2.asc" "$W/g-legacy"
rk publish "$W/g-primary" "$W/pub2.asc" "$W/legacy.asc"
python3 packaging/pgp.py show "$W/pub2.asc" | grep -q "REVOKED (reason 2)" && pass "revoke-subkey: revocada como comprometida (código 2)" \
  || fail "motivo de la revocación"
mkdir -m 700 "$W/g-ci2"
gpg --homedir "$W/g-ci2" --batch --import "$W/ci2.asc" 2>/dev/null
signers "$W/g-ci2" "$W/pub2.asc" && [ "${ARX_REPO_KEY%%!*}" != "$S1" ] \
  && pass "la CI firma con la siguiente subclave publicada: ${ARX_REPO_KEY%%!*}" || fail "ci-signers tras revocar"
SIGNERS2=$ARX_REPO_KEY
pkg newer 9.0.2 "$W/pub2.asc"
build rev "$W/g-ci2" "$SIGNERS2" "$W/pub2.asc" newer && pass "repositorio 9.0.2 firmado por la siguiente" \
  || { fail "build rev"; cat "$W/build-rev.log"; }
# rev-bad: lo que firmaría el atacante con S1 (solo S1; Valid-Until nuevo); el llavero publicado no se usa para verificar
( GNUPGHOME="$W/g-ci" ARX_REPO_KEY="$S1!" ARX_REPO_KEYRING="$W/pub.asc" ARX_REPO_SIGNED_BY="" ARX_REPO_URL="$BASE/rev-bad" \
    ARX_REPO_INSECURE_URL=1 packaging/build-repos.sh "$W/pkg/newer/arx_all.deb" "$W/pkg/newer/arx.noarch.rpm" "$W/www/rev-bad" \
    >"$W/build-rev-bad.log" 2>&1 ) || { fail "build rev-bad"; cat "$W/build-rev-bad.log"; }

# S-N1: el llavero de dentro de ~15 meses, cuando caduque la subclave del año 1: una llave con una subclave hermana
# caducada y otra revocada; firma la viva. gpgv avisa KEYEXPIRED por la hermana y la firma tiene que valer igual (gpgv
# 2.2/2.4, sqv, apt, rpm 4.16/4.19/6).
mkdir -m 700 "$W/g-sib"
gsib() { gpg --homedir "$W/g-sib" --batch --pinentry-mode loopback --passphrase '' "$@" 2>/dev/null; }
PAST=$(python3 -c 'import time; print(time.strftime("%Y%m%dT%H%M%S", time.gmtime(time.time() - 2 * 365.25 * 86400)))')
gsib --faked-system-time "$PAST!" --quick-gen-key "Arx repository key (lab, siblings)" rsa3072 cert 5y
SIBP=$(gsib --with-colons --list-keys | awk -F: '/^fpr/ {print $10; exit}')
gsib --faked-system-time "$PAST!" --quick-add-key "$SIBP" rsa3072 sign 1y    # caducó hace un año
gsib --faked-system-time "$PAST!" --quick-add-key "$SIBP" rsa3072 sign 5y    # se revoca
gsib --quick-add-key "$SIBP" rsa3072 sign 1y                                  # la viva, la que firma
SIBS=$(gsib --with-colons --list-keys | awk -F: '/^fpr/ {print $10}' | tr '\n' ' ')
set -- $SIBS
printf 'key %s\nrevkey\ny\n1\n\ny\nsave\n' "$3" | gsib --command-fd 0 --edit-key "$SIBP"
SIGNSIB="$4!"
set --
gsib --armor --export > "$W/sib.asc"
[ "$(gsib --with-colons --list-keys | awk -F: '/^sub/ {printf "%s", $2}' | cut -c1-2)" = "er" ] \
  && pass "llave con una subclave caducada y otra revocada (S-N1)" || fail "llave sib: $(gsib --with-colons --list-keys | grep ^sub)"
build sib "$W/g-sib" "$SIGNSIB" "$W/sib.asc" new || { fail "repositorio sib"; cat "$W/build-sib.log"; }
mkrel rel-sib "$W/g-sib" "$SIGNSIB" "$W/sib.asc" "$W/www/sib/rpm/arx.noarch.rpm" \
  || { fail "release sib"; cat "$W/rel-rel-sib.log"; }

# install.sh con la llave del lab (la heredada y la nueva) en lugar de la de Arx; install-sib.sh, con la de S-N1
embed_key() {  # embed_key LLAVERO SALIDA
  python3 - "$ROOT/packaging/install.sh" "$1" "$2" <<'PY'
import sys
sys.path.insert(0, "packaging")
import pgp
armored = pgp.armored_keyring_text(sys.argv[2])
open(sys.argv[3], "w").write(pgp.embed(open(sys.argv[1]).read(), armored, pgp.parse(pgp.dearmor(armored))))
PY
}
embed_key "$W/pub.asc" "$W/install.sh"
embed_key "$W/sib.asc" "$W/www/install-sib.sh"
python3 packaging/pgp.py dearmor "$W/legacy.asc" "$W/www/legacy.gpg"
cp "$W/install.sh" "$W/www/install.sh"
if [ -n "${CHAIN_LAB_BUILD_ONLY:-}" ]; then   # en una máquina sin docker: solo los pasos de la CI
  echo; echo "chain-lab (build only): $PASS ok, $FAIL failed"; [ "$FAIL" = 0 ]; exit; fi
python3 -m http.server "$PORT" --bind 0.0.0.0 --directory "$W/www" >/dev/null 2>&1 &
SRV=$!
sleep 1
# serve NOMBRE: la misma URL, otro contenido (como Pages), y SIEMPRE más nuevo que lo servido antes. apt pide el
# InRelease con If-Modified-Since (la fecha que dio el servidor, en segundos) y http.server contesta 304 si el fichero no
# es de un segundo posterior: con `cp -r` la copia tomaba la hora de copiar, y si el paso anterior duraba menos de un
# segundo (Debian 12 en un runner rápido), apt se quedaba con el índice de antes y no veía 9.0.2 (chain debian12 de
# feat/0.1.2-lim-red, run 49512504516, intento 1). Cada publicación lleva su hora: la del arranque más 10 s por vez.
SERVE_T0=$(date +%s) SERVED=0
serve() {
  rm -rf "$W/www/cur" && cp -r "$W/www/$1" "$W/www/cur" || return 1
  SERVED=$((SERVED + 1))
  python3 -c 'import os, sys
t = float(sys.argv[2])
for d, dirs, files in os.walk(sys.argv[1]):
    for n in files + dirs:
        os.utime(os.path.join(d, n), (t, t), follow_symlinks=False)
os.utime(sys.argv[1], (t, t))' "$W/www/cur" "$((SERVE_T0 + SERVED * 10))"
}

# Reintentos contra los mirrors (revisión de operación, pregunta 3): cada job hace varias transacciones de apt o dnf y un
# mirror que falla una vez no puede dar un rojo. En la configuración del sistema del contenedor, así valen también para
# lo que llama install.sh. (Una imagen por distribución con las dependencias ya puestas se descartó: el lab tiene que ver
# a install.sh resolverlas en la imagen limpia, como en un servidor nuevo.)
PRELUDE='if [ -d /etc/apt/apt.conf.d ]; then echo "Acquire::Retries \"5\";" > /etc/apt/apt.conf.d/80-arx-lab-retries; fi
if [ -f /etc/dnf/dnf.conf ] && ! grep -q "^retries=" /etc/dnf/dnf.conf; then echo "retries=10" >> /etc/dnf/dnf.conf; fi'
# Y en Debian y Ubuntu, el índice de apt del snapshot fijado con los digests (scripts/ci-apt): lo que resuelve install.sh
# es lo mismo cada día, aunque el archivo del día esté a medio publicar.
PRELUDE="$PRELUDE
$(scripts/ci-apt prelude)"
read -r -a APT_ARGS <<< "$(scripts/ci-apt docker-args)"
# La imagen de los casos: la de la distribución más curl, con lo que el usuario se bajó install.sh y con lo que este baja
# la release. Se prepara una vez por job, con reintentos y diciendo por qué si no se puede. Antes cada caso instalaba
# curl desde el archivo de la distribución, en silencio y a mitad de la prueba: un tropiezo del espejo era un rojo que no
# era de Arx (chain ubuntu2204, run 49556684358: «curl: not found»). Las dependencias de Arx las sigue resolviendo
# install.sh en el caso, como en un servidor nuevo.
CASE_IMG=$IMG CASE_IMG_MADE=""
prep_image() {
  docker run --rm --entrypoint sh "$IMG" -c 'command -v curl' >/dev/null 2>&1 && return 0
  local c="chain-$$-prep" try
  for try in 1 2 3 4 5; do
    docker rm -f "$c" >/dev/null 2>&1
    if docker run --name "$c" "${APT_ARGS[@]}" --entrypoint sh "$IMG" -c "$PRELUDE
export DEBIAN_FRONTEND=noninteractive
if command -v apt-get >/dev/null 2>&1; then apt-get update -q && apt-get install -y -q curl; else dnf -y -q install curl; fi
command -v curl" >"$W/prep.log" 2>&1; then
      CASE_IMG="chain-lab-$$:curl"
      docker commit "$c" "$CASE_IMG" >/dev/null && CASE_IMG_MADE=$CASE_IMG
      docker rm -f "$c" >/dev/null 2>&1
      [ -n "$CASE_IMG_MADE" ] && return 0
    fi
    sleep $((try * 15))
  done
  echo "  ✗ no se pudo preparar la imagen de los casos (curl desde el archivo de la distribución):"
  tail -n 30 "$W/prep.log" | sed 's/^/      | /'
  return 1
}
if [ "$FAM" != build ]; then prep_image || exit 1; fi
# run NOMBRE ESPERADO SCRIPT: un contenedor limpio por caso; ESPERADO = el RESULT que tiene que dar
run() {
  local name=$1 want=$2 script=$3 out got
  out=$(docker run --rm --add-host=host.docker.internal:host-gateway "${APT_ARGS[@]}" -e BASE="$BASE" --entrypoint sh \
    "$CASE_IMG" -c "set -u
$PRELUDE
$script" 2>&1)
  got=$(printf '%s\n' "$out" | sed -n 's/^RESULT=//p' | tail -n 1)
  if [ "$got" = "$want" ]; then pass "$name"
  else fail "$name (RESULT=${got:-none}, want $want)"; printf '%s\n' "$out" | tail -n 25 | sed 's/^/      | /'; fi
}
# Un contenedor vivo para los casos de varios pasos: el host cambia lo servido entre paso y paso.
start() {
  local c="chain-$$-$1"
  docker run -d --rm --name "$c" --add-host=host.docker.internal:host-gateway "${APT_ARGS[@]}" -e BASE="$BASE" \
    --entrypoint sh "$CASE_IMG" -c 'sleep 3600' >/dev/null && CTRS="$CTRS $c"
  docker exec "$c" sh -c "$PRELUDE" >/dev/null 2>&1
  echo "$c"
}
cx() {  # cx CONTENEDOR NOMBRE ESPERADO SCRIPT
  local out got
  out=$(docker exec "$1" sh -c "set -u
$4" 2>&1)
  got=$(printf '%s\n' "$out" | sed -n 's/^RESULT=//p' | tail -n 1)
  if [ "$got" = "$3" ]; then pass "$2"
  else fail "$2 (RESULT=${got:-none}, want $3)"; printf '%s\n' "$out" | tail -n 25 | sed 's/^/      | /'; fi
}
GET='command -v curl >/dev/null 2>&1 || echo "la imagen de los casos no trae curl (prep_image)"
curl -fsS "$BASE/install.sh" -o /i.sh'
APTARX='apt-get update -o Dir::Etc::SourceList=/etc/apt/sources.list.d/arx.sources -o Dir::Etc::SourceParts=/nonexistent -o APT::Get::List-Cleanup=0'
# lo que hace el servicio de Arx cada 6 h (arx.modules.repokeys), con el arx instalado
UPKEEP='PY=$(command -v python3.11 || command -v python3.12 || command -v python3); PYTHONPATH=/usr/lib/arx/arx.pyz $PY -c "from arx.modules import repokeys; print(repokeys.upkeep())"'

step "3. repositorio firmado ($IMG)"
if [ "$FAM" = deb ]; then
  run "repositorio bueno: apt verifica e instala; la fuente queda atada a la llave; apt update sigue verificando" 0 "$GET
    ARX_REPO_URL=\$BASE/good ARX_REPO_INSECURE_URL=1 sh /i.sh > /out 2>&1; rc=\$?; cat /out
    apt-cache policy arx | grep -q 'host.docker.internal' || rc=10
    arx --version >/dev/null || rc=11
    grep -q 'Signed-By: /usr/share/keyrings/arx-archive-keyring.gpg' /etc/apt/sources.list.d/arx.sources || rc=12
    cmp -s /usr/lib/arx/keys/arx-archive-keyring.gpg /usr/share/keyrings/arx-archive-keyring.gpg || rc=13
    grep -q 'Pin-Priority: 990' /etc/apt/preferences.d/arx.pref || rc=14
    $APTARX > /u 2>&1; grep -qE '^(E|W|Err):' /u && { cat /u; rc=16; }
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
  serve old
  C=$(start deb-legacy)
  cx "$C" "transición: un cliente con solo la llave heredada instala 9.0.0" 0 "export DEBIAN_FRONTEND=noninteractive
    curl -fsS \$BASE/legacy.gpg -o /usr/share/keyrings/arx-archive-keyring.gpg
    printf 'Types: deb\nURIs: %s/cur/apt\nSuites: stable\nComponents: main\nSigned-By: /usr/share/keyrings/arx-archive-keyring.gpg\n' \$BASE > /etc/apt/sources.list.d/arx.sources
    apt-get update -qq >/dev/null 2>&1; apt-get install -y -qq arx >/dev/null 2>&1; dpkg -s arx | grep -q 'Version: 9.0.0' && echo RESULT=0"
  serve good
  cx "$C" "… verifica el Release doble, se actualiza a 9.0.1 y el paquete le deja la llave nueva; apt update sigue limpio" 0 "
    $APTARX > /u 2>&1; rc=0; grep -qE '^(E|W|Err):' /u && { cat /u; rc=30; }
    apt-get install -y -qq arx >/dev/null 2>&1 || rc=31
    dpkg -s arx | grep -q 'Version: 9.0.1' || rc=32
    cmp -s /usr/lib/arx/keys/arx-archive-keyring.gpg /usr/share/keyrings/arx-archive-keyring.gpg || rc=33
    $APTARX > /u 2>&1; grep -qE '^(E|W|Err):' /u && { cat /u; rc=34; }
    echo RESULT=\$rc"
  serve rev
  cx "$C" "revocación: se actualiza a 9.0.2 con la siguiente subclave y aprende la revocación" 0 "
    $APTARX > /u 2>&1; rc=0; grep -qE '^(E|W|Err):' /u && { cat /u; rc=40; }
    apt-get install -y -qq arx >/dev/null 2>&1 || rc=41
    dpkg -s arx | grep -q 'Version: 9.0.2' || rc=42
    $APTARX > /u 2>&1; grep -qE '^(E|W|Err):' /u && { cat /u; rc=43; }
    echo RESULT=\$rc"
  serve rev-bad
  cx "$C" "… y lo firmado con la subclave revocada (la copia del atacante) se rechaza" 0 "
    $APTARX > /u 2>&1; rc=0; grep -qE '^(E|W|Err):' /u || { cat /u; rc=50; }
    echo RESULT=\$rc"
else
  run "repositorio bueno: dnf verifica e instala con la llave local; la firma del rpm es la subclave; dnf --refresh limpio" 0 "$GET
    ARX_REPO_URL=\$BASE/good ARX_REPO_INSECURE_URL=1 sh /i.sh > /out 2>&1; rc=\$?; cat /out
    rpm -q arx >/dev/null || rc=10
    arx --version >/dev/null || rc=11
    grep -q '^gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-arx' /etc/yum.repos.d/arx.repo || rc=12
    grep -q '^repo_gpgcheck=1' /etc/yum.repos.d/arx.repo && grep -q '^includepkgs=arx' /etc/yum.repos.d/arx.repo || rc=13
    # rpm 4.x enseña el id de la subclave que firmó; rpm 6 (Fedora), la huella de su primaria
    sig=\$(rpm -q --qf '%{RSAHEADER:pgpsig}\n' arx); echo \"firma: \$sig\"
    echo \"\$sig\" | grep -qi -e '$(printf '%s' "$S1" | tail -c 16)' -e '$NEWPRIMARY' || rc=14
    [ \"\$(cat /usr/lib/arx/keys/RPM-GPG-KEY-arx)\" = \"\$(cat /etc/pki/rpm-gpg/RPM-GPG-KEY-arx)\" ] || rc=15
    dnf -y -q --refresh makecache --repo arx > /u 2>&1 || { cat /u; rc=16; }
    dnf -y -q remove arx >/dev/null 2>&1
    [ ! -e /etc/yum.repos.d/arx.repo ] && [ ! -e /etc/pki/rpm-gpg/RPM-GPG-KEY-arx ] || rc=17
    echo RESULT=\$rc"
  for bad in badsig other; do
    run "repositorio $bad: nada instalado y ningún repositorio roto detrás" 1 "$GET
      ARX_REPO_URL=\$BASE/$bad ARX_REPO_INSECURE_URL=1 sh /i.sh > /out 2>&1; rc=\$?; cat /out
      rpm -q arx >/dev/null 2>&1 && rc=21
      [ -e /etc/yum.repos.d/arx.repo ] && rc=22
      echo RESULT=\$rc"
  done
  # El arx.repo del sitio de 0.1.0-0.1.1.1 (gpgkey remoto), con la caché de dnf de la llave de antes. El %post avisa y
  # no lo toca (S-H6: migrarlo dentro de la transacción dejaba dnf sin repositorio en EL9/EL10); el sitio cambia de
  # llave y install.sh lo cambia fuera de la transacción: copia, caché de Arx vacía, --refresh (O-N2, manual 3.2).
  serve old
  C=$(start rpm-pages)
  cx "$C" "un arx.repo del sitio antiguo (gpgkey remoto) en 9.0.0; el %post avisa y no lo toca" 0 "$GET
    printf '[arx]\nname=Arx\nbaseurl=%s/cur/rpm\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=1\ngpgkey=%s/cur/arx-archive-keyring.asc\n' \$BASE \$BASE > /etc/yum.repos.d/arx.repo
    cp /etc/yum.repos.d/arx.repo /before.repo
    rc=0; dnf -y --setopt=retries=10 install arx > /u 2>&1 || { cat /u; rc=90; }
    rpm -q arx | grep -q 9.0.0 || rc=91
    grep -q \"takes Arx's key from the network\" /u || { cat /u; rc=92; }
    [ \"\$(cat /etc/yum.repos.d/arx.repo)\" = \"\$(cat /before.repo)\" ] || rc=93
    echo RESULT=\$rc"
  serve good
  cx "$C" "… el sitio cambia de llave: install.sh cambia el arx.repo a la llave local, vacía la caché y actualiza a 9.0.1" 0 "
    rc=0; ARX_FROM=repo ARX_REPO_URL=\$BASE/cur ARX_REPO_INSECURE_URL=1 sh /i.sh > /out 2>&1 || { cat /out; rc=94; }
    grep -q 'comes from the site' /out || { cat /out; rc=95; }
    rpm -q arx | grep -q 9.0.1 || rc=96
    grep -q '^gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-arx' /etc/yum.repos.d/arx.repo || rc=97
    dnf -y -q --setopt=retries=10 --refresh makecache --repo arx > /u 2>&1 || { cat /u; rc=98; }
    echo RESULT=\$rc"
  # Lo que importa desde 0.1.2: un cliente de install.sh (llave local) pasa por una revocación.
  serve good
  C=$(start rpm-installsh)
  cx "$C" "un cliente de install.sh (llave local) en 9.0.1" 0 "$GET
    ARX_REPO_URL=\$BASE/cur ARX_REPO_INSECURE_URL=1 sh /i.sh > /out 2>&1 || cat /out
    rpm -q arx | grep -q 9.0.1 && echo RESULT=0"
  serve rev
  cx "$C" "revocación: actualiza a 9.0.2 con la siguiente; el %post renueva la llave y el servicio la base de rpm" 0 "
    rc=0; dnf -y -q --refresh upgrade arx > /u 2>&1 || { cat /u; rc=70; }
    rpm -q arx | grep -q 9.0.2 || rc=71
    [ \"\$(cat /usr/lib/arx/keys/RPM-GPG-KEY-arx)\" = \"\$(cat /etc/pki/rpm-gpg/RPM-GPG-KEY-arx)\" ] || rc=74
    $UPKEEP > /k 2>&1; cat /k; grep -q 'imported' /k || rc=72
    dnf -y -q --refresh makecache --repo arx > /u 2>&1 || { cat /u; rc=73; }
    echo RESULT=\$rc"
  serve rev-bad
  cx "$C" "… y lo firmado con la subclave revocada (la copia del atacante) se rechaza" 0 "
    rc=0; dnf -y --refresh --setopt=arx.skip_if_unavailable=0 makecache --repo arx > /u 2>&1 && { cat /u; rc=80; }
    curl -fsS \$BASE/rev-bad/rpm/arx.noarch.rpm -o /tmp/bad.rpm
    rpmkeys --define '_pkgverify_level signature' --checksig /tmp/bad.rpm >/dev/null 2>&1 && rc=81
    echo RESULT=\$rc"
fi

# S-N1, con apt o dnf: el llavero con una hermana caducada y otra revocada sirve para el repositorio
run "llavero con una subclave caducada y otra revocada: el repositorio instala (S-N1)" 0 "$GET
  curl -fsS \$BASE/install-sib.sh -o /is.sh
  ARX_REPO_URL=\$BASE/sib ARX_REPO_INSECURE_URL=1 sh /is.sh > /out 2>&1; rc=\$?; cat /out
  arx --version >/dev/null || rc=10
  echo RESULT=\$rc"

step "4. paquete de la release, verificado ($IMG)"
if [ "$FAM" = deb ]; then SIBURL="ARX_DEB_URL=\$BASE/rel-sib/arx_all.deb"; else SIBURL="ARX_RPM_URL=\$BASE/rel-sib/arx.noarch.rpm"; fi
run "release firmada con una llave con una subclave caducada y otra revocada: se instala (S-N1)" 0 "$GET
  curl -fsS \$BASE/install-sib.sh -o /is.sh
  ARX_FROM=release $SIBURL sh /is.sh > /out 2>&1; rc=\$?; cat /out
  grep -q \"Signed by Arx's key\" /out || rc=10
  arx --version >/dev/null || rc=11
  echo RESULT=\$rc"
if [ "$FAM" = deb ]; then
  run "release buena (sqv en Debian 13, gpgv con su canal de estado en los demás)" 0 "$GET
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
    grep -q 'sqv or gpgv is needed' /out || rc=20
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
