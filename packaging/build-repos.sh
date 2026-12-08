#!/usr/bin/env bash
# Construye los repositorios firmados de Arx (W9): APT para Debian y Ubuntu, dnf para la familia RHEL. Quedan listos
# para servirse como ficheros estáticos por HTTPS (GitHub Pages u otro servidor): nada de este script publica.
#
# Firma con la llave ARX_REPO_KEY (id o huella) del gpg de quien lo ejecuta (GNUPGHOME). Dónde vive esa llave (un
# secreto de la CI o una llave offline) se decide fuera de aquí: el script es el mismo en los dos casos.
#
#   ARX_REPO_KEY=<huella> ARX_REPO_URL=https://<host>/arx packaging/build-repos.sh dist/arx_all.deb dist/arx.noarch.rpm out
#
# Salida (en out/):
#   arx-archive-keyring.gpg   la llave pública, binaria (signed-by de apt)
#   arx-archive-keyring.asc   la misma, armada (gpgkey de dnf)
#   apt/                      pool/ y dists/stable/ con InRelease y Release.gpg (apt rechaza lo que no firme esta llave)
#   rpm/                      el .rpm firmado y repodata/ con repomd.xml.asc (dnf con gpgcheck y repo_gpgcheck)
#   arx.sources, arx.repo     la configuración de cliente para cada familia
# Requiere: gpg, apt-ftparchive (apt-utils), dpkg-deb, rpmsign (rpm) y createrepo_c.
set -euo pipefail
DEB=${1:?usage: build-repos.sh ARX_DEB ARX_RPM OUTDIR}
RPM=${2:?usage: build-repos.sh ARX_DEB ARX_RPM OUTDIR}
OUT=${3:?usage: build-repos.sh ARX_DEB ARX_RPM OUTDIR}
KEY=${ARX_REPO_KEY:?set ARX_REPO_KEY to the id or fingerprint of the signing key}
URL=${ARX_REPO_URL:?set ARX_REPO_URL to where the repositories will be served from}
case "$URL" in https://*) ;; *) [ "${ARX_REPO_INSECURE_URL:-}" = 1 ] || { echo "ARX_REPO_URL must be https://"; exit 1; } ;; esac
for tool in gpg apt-ftparchive dpkg-deb rpmsign createrepo_c; do
  command -v "$tool" >/dev/null || { echo "missing: $tool"; exit 1; }
done
gpg --batch --list-secret-keys "$KEY" >/dev/null 2>&1 || { echo "no secret key $KEY in this gpg"; exit 1; }
URL=${URL%/}
rm -rf "$OUT"
mkdir -p "$OUT/apt" "$OUT/rpm"

# ── la llave pública ──
gpg --batch --export "$KEY" > "$OUT/arx-archive-keyring.gpg"
gpg --batch --armor --export "$KEY" > "$OUT/arx-archive-keyring.asc"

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
  apt-ftparchive \
    -o APT::FTPArchive::Release::Origin=Arx -o APT::FTPArchive::Release::Label=Arx \
    -o APT::FTPArchive::Release::Suite=stable -o APT::FTPArchive::Release::Codename=stable \
    -o APT::FTPArchive::Release::Architectures="amd64 arm64 all" -o APT::FTPArchive::Release::Components=main \
    -o APT::FTPArchive::Release::Description="Arx - autonomous defensive security agent" \
    release dists/stable > dists/stable/Release.tmp
  mv dists/stable/Release.tmp dists/stable/Release
  gpg --batch --yes --local-user "$KEY" --digest-algo SHA512 --clearsign -o dists/stable/InRelease dists/stable/Release
  gpg --batch --yes --local-user "$KEY" --digest-algo SHA512 --armor --detach-sign -o dists/stable/Release.gpg \
    dists/stable/Release
)
cat > "$OUT/arx.sources" <<EOF
Types: deb
URIs: $URL/apt
Suites: stable
Components: main
Signed-By: /usr/share/keyrings/arx-archive-keyring.gpg
EOF

# ── dnf ──
NAME=$(basename "$RPM")
cp "$RPM" "$OUT/rpm/$NAME"
# %__gpg explícito: el rpm de Debian/Ubuntu apunta a /usr/bin/gpg2, que allí no existe.
rpmsign --addsign --define "__gpg $(command -v gpg)" --define "_gpg_name $KEY" --define "_gpg_digest_algo sha512" \
  "$OUT/rpm/$NAME" >/dev/null
createrepo_c --quiet "$OUT/rpm"
gpg --batch --yes --local-user "$KEY" --digest-algo SHA512 --armor --detach-sign \
  -o "$OUT/rpm/repodata/repomd.xml.asc" "$OUT/rpm/repodata/repomd.xml"
cat > "$OUT/arx.repo" <<EOF
[arx]
name=Arx
baseurl=$URL/rpm
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=$URL/arx-archive-keyring.asc
EOF

# ── comprobación: lo firmado verifica con la llave publicada ──
VERIFY=$(mktemp -d)
trap 'rm -rf "$VERIFY"' EXIT
gpgv --keyring "$OUT/arx-archive-keyring.gpg" "$OUT/apt/dists/stable/InRelease" 2>/dev/null
gpgv --keyring "$OUT/arx-archive-keyring.gpg" "$OUT/apt/dists/stable/Release.gpg" "$OUT/apt/dists/stable/Release" 2>/dev/null
gpgv --keyring "$OUT/arx-archive-keyring.gpg" "$OUT/rpm/repodata/repomd.xml.asc" "$OUT/rpm/repodata/repomd.xml" 2>/dev/null
rpm --dbpath "$VERIFY" --import "$OUT/arx-archive-keyring.asc"
rpm --dbpath "$VERIFY" -K "$OUT/rpm/$NAME" | grep -qi "signatures ok\|pgp.*ok" \
  || { echo "the signed .rpm does not verify"; exit 1; }
echo "OK: $OUT (apt $VERSION, rpm $NAME) signed by $KEY"
