#!/usr/bin/env bash
# Construye los repositorios firmados de Arx (W9): APT para Debian y Ubuntu, dnf para la familia RHEL. Quedan listos
# para servirse como ficheros estáticos por HTTPS (GitHub Pages u otro servidor): nada de este script publica.
#
# Firma con las llaves ARX_REPO_KEY (una o varias huellas separadas por espacios, con «!» para fijar una subclave) del
# gpg de quien lo ejecuta (GNUPGHOME). La primera firma lo que solo admite una firma (el .rpm y repomd.xml: dnf en EL10
# y Fedora rechaza un repomd.xml.asc con dos firmas, comprobado); todas firman el Release de APT, que sí admite varias:
# así un cliente con la llave anterior sigue verificando durante una transición de llave (05-A2).
#
#   ARX_REPO_KEY="<subclave>! [<heredada>!]" ARX_REPO_URL=https://<host>/arx \
#     packaging/build-repos.sh dist/arx_all.deb dist/arx.noarch.rpm out
#
# Opcional:
#   ARX_REPO_KEYRING      el llavero público que se publica y contra el que se verifica todo (por defecto, lo que
#                         exporte este gpg de las llaves firmantes). En la CI, packaging/arx-archive-keyring.asc: así
#                         una llave de la CI que no sea la publicada no llega a firmar nada que verifique.
#   ARX_REPO_VALID_DAYS   días de validez del Release de APT (Valid-Until; 60 por defecto, 05-A5): pasado ese plazo sin
#                         una firma nueva, apt lo rechaza. Una congelación (servir para siempre un Release viejo) deja
#                         de funcionar; a cambio, hay que volver a firmar cuando le quedan menos de 30 días
#                         (.github/workflows/repo-refresh.yml).
#   ARX_REPO_SIGNED_BY    huellas de las primarias para el campo Signed-By del Release (por defecto, las de las firmantes)
#   ARX_RELEASES          versiones con declaración del mantenedor, separadas por espacios: van firmadas en el campo
#                         Arx-Releases del Release (repoindex de Arx; release-statement.py all-from-tags las saca)
#
# Salida (en out/):
#   arx-archive-keyring.gpg   la llave pública, binaria (Signed-By de apt)
#   arx-archive-keyring.asc   la misma, armada
#   RPM-GPG-KEY-arx           para rpm/dnf: sin las subclaves revocadas (rpm 4.16 no la importaría)
#   apt/                      pool/ y dists/stable/ con InRelease y Release.gpg (Valid-Until y Signed-By en el Release)
#   rpm/                      el .rpm firmado y repodata/ con repomd.xml.asc (dnf con gpgcheck y repo_gpgcheck)
#   arx.sources, arx.pref     la fuente de APT (Signed-By) y su prioridad (lo de este origen nunca sustituye a lo de la
#                             distribución: Debian Wiki, DebianRepository/UseThirdParty)
#   arx.repo                  la de dnf (gpgkey local, nunca descargada del mismo sitio que los paquetes)
# Requiere: gpg, gpgv, apt-ftparchive (apt-utils), dpkg-deb, rpmsign y rpmkeys (rpm) y createrepo_c.
set -euo pipefail
DEB=${1:?usage: build-repos.sh ARX_DEB ARX_RPM OUTDIR}
RPM=${2:?usage: build-repos.sh ARX_DEB ARX_RPM OUTDIR}
OUT=${3:?usage: build-repos.sh ARX_DEB ARX_RPM OUTDIR}
KEYS=${ARX_REPO_KEY:?set ARX_REPO_KEY to the fingerprint(s) of the signing key(s)}
URL=${ARX_REPO_URL:?set ARX_REPO_URL to where the repositories will be served from}
VALID_DAYS=${ARX_REPO_VALID_DAYS:-60}
case "$URL" in https://*) ;; *) [ "${ARX_REPO_INSECURE_URL:-}" = 1 ] || { echo "ARX_REPO_URL must be https://"; exit 1; } ;; esac
case "$VALID_DAYS" in ''|*[!0-9]*) echo "ARX_REPO_VALID_DAYS must be a number of days"; exit 1 ;; esac
for tool in gpg gpgv apt-ftparchive dpkg-deb rpmsign rpmkeys createrepo_c; do
  command -v "$tool" >/dev/null || { echo "missing: $tool"; exit 1; }
done
read -r -a SIGNERS <<< "$KEYS"
[ "${#SIGNERS[@]}" -ge 1 ] || { echo "ARX_REPO_KEY is empty"; exit 1; }
FIRST=${SIGNERS[0]}
USERS=()
for k in "${SIGNERS[@]}"; do
  gpg --batch --list-secret-keys "$k" >/dev/null 2>&1 || { echo "no secret key $k in this gpg"; exit 1; }
  USERS+=(--local-user "$k")
done
# la primaria de cada firmante (la huella que va en Signed-By): la primera «fpr» de su llave
primary_of() { gpg --batch --with-colons --list-keys "${1%!}" | awk -F: '/^fpr/ {print $10; exit}'; }
if [ -z "${ARX_REPO_SIGNED_BY:-}" ]; then
  owners=()
  for k in "${SIGNERS[@]}"; do
    p=$(primary_of "$k")
    case " ${owners[*]:-} " in *" $p "*) ;; *) owners+=("$p") ;; esac
  done
  ARX_REPO_SIGNED_BY=$(IFS=,; echo "${owners[*]}" | sed 's/,/, /g')
fi
URL=${URL%/}
HOST=${URL#*://}; HOST=${HOST%%/*}; HOST=${HOST%%:*}
rm -rf "$OUT"
mkdir -p "$OUT/apt" "$OUT/rpm"

# ── la llave pública ──
if [ -n "${ARX_REPO_KEYRING:-}" ]; then
  python3 "$(dirname "$0")/pgp.py" dearmor "$ARX_REPO_KEYRING" "$OUT/arx-archive-keyring.gpg"
  cp "$ARX_REPO_KEYRING" "$OUT/arx-archive-keyring.asc"
else
  gpg --batch --export "${SIGNERS[@]%!}" > "$OUT/arx-archive-keyring.gpg"
  gpg --batch --armor --export "${SIGNERS[@]%!}" > "$OUT/arx-archive-keyring.asc"
fi
# para rpm/dnf, sin las subclaves revocadas (rpm 4.16 no importa una llave con una revocada, S-H5)
python3 "$(dirname "$0")/pgp.py" rpm-key "$OUT/arx-archive-keyring.asc" "$OUT/RPM-GPG-KEY-arx"
chmod 0644 "$OUT/arx-archive-keyring.gpg" "$OUT/arx-archive-keyring.asc" "$OUT/RPM-GPG-KEY-arx"

# ── APT ──
VERSION=$(dpkg-deb -f "$DEB" Version)
POOL="pool/main/a/arx"
mkdir -p "$OUT/apt/$POOL"
cp "$DEB" "$OUT/apt/$POOL/arx_${VERSION}_all.deb"
(
  cd "$OUT/apt"
  for arch in amd64 arm64 all; do  # un paquete «all» sale en la lista de cada arquitectura
    mkdir -p "dists/stable/main/binary-$arch"
    apt-ftparchive packages "$POOL" > "dists/stable/main/binary-$arch/Packages"
    gzip -9nk "dists/stable/main/binary-$arch/Packages"
  done
  # 05-A5: Valid-Until (= Date + ValidTime) contra la congelación y la vuelta atrás; Signed-By con las huellas de las
  # primarias, que apt usa para la siguiente actualización de quien no fijó Signed-By en su fuente (sources.list(5)).
  apt-ftparchive \
    -o APT::FTPArchive::Release::Origin=Arx -o APT::FTPArchive::Release::Label=Arx \
    -o APT::FTPArchive::Release::Suite=stable -o APT::FTPArchive::Release::Codename=stable \
    -o APT::FTPArchive::Release::Architectures="amd64 arm64 all" -o APT::FTPArchive::Release::Components=main \
    -o APT::FTPArchive::Release::Description="Arx - autonomous defensive security agent" \
    -o APT::FTPArchive::Release::ValidTime="$((VALID_DAYS * 86400))" \
    -o APT::FTPArchive::Release::Signed-By="$ARX_REPO_SIGNED_BY" \
    release dists/stable > dists/stable/Release.tmp
  mv dists/stable/Release.tmp dists/stable/Release
  grep -q '^Valid-Until: ' dists/stable/Release || { echo "the Release file has no Valid-Until"; exit 1; }
  # N4: las versiones que tienen declaración del mantenedor, firmadas con el índice (cada Arx dice «no publicada» solo
  # con esto: un 404 de Pages lo puede fingir root). apt no lee campos que no conoce.
  if [ -n "${ARX_RELEASES:-}" ]; then
    case "$ARX_RELEASES" in *[!0-9A-Za-z.~+\ -]*) echo "ARX_RELEASES has characters that are not a version"; exit 1 ;; esac
    printf 'Arx-Releases: %s\n' "$ARX_RELEASES" >> dists/stable/Release
  fi
  gpg --batch --yes "${USERS[@]}" --digest-algo SHA512 --clearsign -o dists/stable/InRelease dists/stable/Release
  gpg --batch --yes "${USERS[@]}" --digest-algo SHA512 --armor --detach-sign -o dists/stable/Release.gpg \
    dists/stable/Release
)
cat > "$OUT/arx.sources" <<EOF
# Arx: signed repository. Signed-By: only Arx's key can sign what apt takes from here.
Types: deb
URIs: $URL/apt
Suites: stable
Components: main
Signed-By: /usr/share/keyrings/arx-archive-keyring.gpg
EOF
cat > "$OUT/arx.pref" <<EOF
# Arx: arx comes from Arx's repository; nothing else from it replaces a package of your distribution.
Package: arx
Pin: origin $HOST
Pin-Priority: 990

Package: *
Pin: origin $HOST
Pin-Priority: 100
EOF

# ── dnf ──
NAME=$(basename "$RPM")
cp "$RPM" "$OUT/rpm/$NAME"
# %__gpg explícito: el rpm de Debian/Ubuntu apunta a /usr/bin/gpg2, que allí no existe. --rpmv4 (rpm ≥ 6): también la
# firma v4 en la cabecera aunque el paquete fuera v6; sin ella, rpm 4.16/4.19 (EL9, AL2023) lo ven «sin firmar».
V4=""; rpmsign --help 2>/dev/null | grep -q -- '--rpmv4' && V4="--rpmv4"
# shellcheck disable=SC2086
rpmsign --addsign $V4 --define "__gpg $(command -v gpg)" --define "_gpg_name $FIRST" --define "_gpg_digest_algo sha512" \
  "$OUT/rpm/$NAME" >/dev/null
createrepo_c --quiet "$OUT/rpm"
gpg --batch --yes --local-user "$FIRST" --digest-algo SHA512 --armor --detach-sign \
  -o "$OUT/rpm/repodata/repomd.xml.asc" "$OUT/rpm/repodata/repomd.xml"
# 05-A5: la llave es un fichero local que pone install.sh (o el administrador tras comprobar la huella): bajarla del
# mismo sitio que los paquetes sería confiar en quien controle ese sitio. metadata_expire corto: un cliente pregunta
# a menudo. skip_if_unavailable: si el repositorio no responde, dnf sigue con los demás (avisa) en vez de fallar entero.
cat > "$OUT/arx.repo" <<EOF
# Arx: signed repository. The key is a local file: never downloaded from where the packages come from.
[arx]
name=Arx
baseurl=$URL/rpm
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-arx
includepkgs=arx
priority=10
metadata_expire=6h
skip_if_unavailable=1
EOF

# ── comprobación: lo firmado verifica con la llave publicada, y cada firmante firmó el Release ──
VERIFY=$(mktemp -d)
trap 'rm -rf "$VERIFY"' EXIT
KR="$OUT/arx-archive-keyring.gpg"
gpgv --keyring "$KR" --status-fd 1 "$OUT/apt/dists/stable/InRelease" > "$VERIFY/inrelease.status" 2>/dev/null
gpgv --keyring "$KR" "$OUT/apt/dists/stable/Release.gpg" "$OUT/apt/dists/stable/Release" 2>/dev/null
for k in "${SIGNERS[@]}"; do
  grep -q "VALIDSIG ${k%!} " "$VERIFY/inrelease.status" || { echo "InRelease is not signed by $k with the published key"; exit 1; }
done
gpgv --keyring "$KR" "$OUT/rpm/repodata/repomd.xml.asc" "$OUT/rpm/repodata/repomd.xml" 2>/dev/null
[ "$(grep -c -- '-----BEGIN PGP SIGNATURE-----' "$OUT/rpm/repodata/repomd.xml.asc")" = 1 ]
mkdir -p "$VERIFY/rpmdb"
rpmkeys --dbpath "$VERIFY/rpmdb" --import "$OUT/RPM-GPG-KEY-arx"
# _pkgverify_level signature: sin él, rpm 4.x da por bueno un paquete SIN firma («digests OK»; comprobado en 4.16/4.19)
rpmkeys --dbpath "$VERIFY/rpmdb" --define '_pkgverify_level signature' --checksig "$OUT/rpm/$NAME" >/dev/null \
  || { echo "the signed .rpm does not verify with the published key"; exit 1; }
# El rpm de quien construye puede ver una firma que los clientes no ven: el de la CI (rpm 6) verificaba la firma v6 de un
# paquete que rpm 4.16 da por no firmado. Lo que cuenta es la firma de cabecera v4 (RSAHEADER), la que leen todos los rpm
# desde 4.14, y tiene que ser de la llave que firma (id de 16 hex). La CI, además, la verifica con rpm 4.16 (Rocky 9).
KEYID=$(printf '%s' "${FIRST%!}" | tail -c 16 | tr 'A-F' 'a-f')
LC_ALL=C rpm -qp --qf '%{RSAHEADER:pgpsig}\n' "$OUT/rpm/$NAME" 2>/dev/null | grep -qi "key id $KEYID" \
  || { echo "the .rpm has no v4 header signature by $FIRST: rpm 4.x (EL9, Amazon Linux 2023) would see it unsigned"; exit 1; }
echo "OK: $OUT (apt $VERSION, rpm $NAME) signed by ${SIGNERS[*]}; Valid-Until in ${VALID_DAYS} d"
