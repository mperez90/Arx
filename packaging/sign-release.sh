#!/usr/bin/env bash
# SHA256SUMS y su firma (SHA256SUMS.asc) de lo que se publica en una release (revisión 0.1.2, 05-A1).
#
# Antes, install.sh comparaba el paquete con un SHA256SUMS bajado de la MISMA release: quien pudiera cambiar la release
# (la cuenta, un token con contents: write, el runner) cambiaba los dos. Ahora la suma va firmada con la llave de los
# repositorios (la misma que verifica apt/dnf), e install.sh lleva esa llave dentro y verifica la firma antes de nada.
#
#   ARX_REPO_KEY="<subclave>! [...]" ARX_REPO_KEYRING=packaging/arx-archive-keyring.asc \
#     packaging/sign-release.sh DIR arx_all.deb arx.noarch.rpm arx.pyz install.sh
#
# Firma la primera llave de ARX_REPO_KEY (una firma: gpgv y sqv la verifican igual). Comprueba con gpgv, contra el
# llavero publicado, que la firma verifica y que la hizo esa llave.
set -euo pipefail
DIR=${1:?usage: sign-release.sh DIR FILE...}
shift
[ "$#" -ge 1 ] || { echo "usage: sign-release.sh DIR FILE..."; exit 1; }
KEYS=${ARX_REPO_KEY:?set ARX_REPO_KEY to the signing key(s)}
KEYRING=${ARX_REPO_KEYRING:?set ARX_REPO_KEYRING to the published public keyring}
read -r -a SIGNERS <<< "$KEYS"
FIRST=${SIGNERS[0]}
HERE=$(cd "$(dirname "$0")" && pwd)
cd "$DIR"
for f in "$@"; do
  case "$f" in */*|"") echo "only file names inside $DIR: $f"; exit 1 ;; esac
  [ -f "$f" ] || { echo "missing: $DIR/$f"; exit 1; }
done
sha256sum -- "$@" > SHA256SUMS
gpg --batch --yes --local-user "$FIRST" --digest-algo SHA512 --armor --detach-sign -o SHA256SUMS.asc SHA256SUMS
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
python3 "$HERE/pgp.py" dearmor "$KEYRING" "$T/keyring.gpg"
gpgv --keyring "$T/keyring.gpg" --status-fd 1 SHA256SUMS.asc SHA256SUMS > "$T/status" 2>/dev/null \
  || { echo "SHA256SUMS.asc does not verify with the published key"; exit 1; }
grep -q "VALIDSIG ${FIRST%!} " "$T/status" || { echo "SHA256SUMS.asc is not signed by $FIRST"; exit 1; }
sha256sum -c --quiet SHA256SUMS
cat SHA256SUMS
echo "OK: SHA256SUMS.asc signed by $FIRST"
