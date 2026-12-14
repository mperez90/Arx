#!/usr/bin/env bash
# La llave heredada (P1), fuera de GitHub y cifrada, con su certificado de revocación (revisión 0.1.2, S-H8).
#
# P1 solo existe como secreto de repositorio (ARX_REPO_SIGNING_KEY, sin contraseña): cualquier workflow de cualquier
# rama la puede leer sin pasar por el revisor del environment, y un secreto de GitHub no se puede volver a leer. Esto lo
# ejecuta .github/workflows/legacy-key-escrow.yml, una vez, dentro del environment github-pages (con su aprobación):
#   · comprueba que el secreto es la llave heredada publicada (packaging/arx-archive-keyring.asc) y que la llave del
#     mantenedor es la que se dijo (huella);
#   · deja en OUT, cifrados a la llave del mantenedor: el secreto de P1 y su certificado de revocación (motivo
#     «comprometida»: vivió sin contraseña en GitHub). Nada sale en claro.
# Después: descargar el artefacto (dura un día), guardarlo fuera de línea (el NAS), borrar el secreto de repositorio.
#
#   LEGACY_SECRET=<armada> RECIPIENT_KEY=<pública armada> RECIPIENT_FPR=<40 hex> tools/repo-key/escrow-legacy.sh OUT
set -euo pipefail
OUT=${1:?usage: escrow-legacy.sh OUTDIR}
: "${LEGACY_SECRET:?set LEGACY_SECRET}" "${RECIPIENT_KEY:?set RECIPIENT_KEY}" "${RECIPIENT_FPR:?set RECIPIENT_FPR}"
HERE="$(cd "$(dirname "$0")" && pwd)"
KEYRING=${ARX_REPO_KEYRING:-$HERE/../../packaging/arx-archive-keyring.asc}
RECIPIENT_FPR=$(printf '%s' "$RECIPIENT_FPR" | tr -d ' ' | tr 'a-f' 'A-F')
umask 077
G=$(mktemp -d)
trap 'gpgconf --homedir "$G" --kill gpg-agent >/dev/null 2>&1; rm -rf "$G"' EXIT
g() { gpg --homedir "$G" --batch --pinentry-mode loopback --passphrase '' "$@"; }

printf '%s\n' "$RECIPIENT_KEY" > "$G/recipient.asc"
got=$(g --with-colons --import-options show-only --import "$G/recipient.asc" | awk -F: '/^fpr/ {print $10; exit}')
[ "$got" = "$RECIPIENT_FPR" ] || { echo "the maintainer's key is $got, not $RECIPIENT_FPR"; exit 1; }
g --import "$G/recipient.asc" 2>/dev/null
printf '%s\n' "$LEGACY_SECRET" | g --import 2>/dev/null
# la heredada: una primaria con su secreto (no un «stub») que esté en el llavero publicado y que firme
P1=$(g --with-colons --list-secret-keys | awk -F: '/^sec/ {full = ($15 !~ /^#/)} /^fpr/ && full {print $10; full = 0}' | head -n 1)
[ -n "$P1" ] || { echo "the secret holds no full primary key"; exit 1; }
python3 "$HERE/../../packaging/pgp.py" fingerprints "$KEYRING" | grep -qx "$P1" \
  || { echo "$P1 is not in the published keyring: not the legacy key"; exit 1; }

mkdir -p "$OUT"
g --armor --export-secret-keys "$P1" | g --trust-model always --armor --encrypt -r "$RECIPIENT_FPR" -o "$OUT/legacy-secret-key.asc.gpg"
# La revocación: gpg --gen-revoke exige una terminal (también con --command-fd), así que se revoca P1 en este GNUPGHOME
# temporal, ya exportado su secreto, con edit-key (¿revocar la llave entera? sí; motivo 1 del menú = «comprometida»,
# código OpenPGP 2; descripción; confirmar), y se exporta la pública revocada: importada en cualquier llavero revoca la
# llave igual que un certificado de revocación.
printf 'revkey\ny\n1\nIt lived without a passphrase in a CI secret (Arx 0.1.2, S-H8)\n\ny\nsave\n' \
  | g --command-fd 0 --edit-key "$P1" >"$G/revoke.log" 2>&1 || { cat "$G/revoke.log"; echo "gpg could not revoke $P1"; exit 1; }
g --with-colons --list-keys "$P1" | grep -q '^pub:r:' || { echo "gpg did not revoke $P1"; exit 1; }
g --armor --export "$P1" > "$G/revocation.asc"
g --trust-model always --armor --encrypt -r "$RECIPIENT_FPR" -o "$OUT/legacy-revocation.asc.gpg" "$G/revocation.asc"
(cd "$OUT" && sha256sum legacy-secret-key.asc.gpg legacy-revocation.asc.gpg > SHA256SUMS)
echo "OK: $OUT (legacy key $P1, encrypted to $RECIPIENT_FPR). Next: keep it offline, then delete the repository secret."
