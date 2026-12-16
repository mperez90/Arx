#!/bin/sh
# Vectores de prueba de arx.openpgp (0.1.2 · lim-confianza): llaves SOLO de prueba, generadas con gpg y sin frase.
# Regenerar:  sh tests/vectors/openpgp/gen.sh   (necesita gpg 2.2+). Las firmas cambian en cada ejecución; las pruebas
# solo comprueban lo que debe valer y lo que no.
set -eu
OUT=$(cd "$(dirname "$0")" && pwd)
G=$(mktemp -d)
trap 'rm -rf "$G"' EXIT
export GNUPGHOME="$G"
chmod 700 "$G"
gpgq() { gpg --batch --yes --pinentry-mode loopback --passphrase '' --no-tty -q "$@"; }
T0=20260101T000000   # firmas «del pasado» con --faked-system-time
# 1) RSA: primaria que solo certifica + subclave de firma (como la llave nueva de Arx o la de Debian)
gpgq --faked-system-time "$T0" --quick-gen-key 'Arx test RSA <rsa@test.invalid>' rsa2048 cert never
RSA=$(gpg --list-keys --with-colons rsa@test.invalid | awk -F: '/^fpr/{print $10; exit}')
gpgq --faked-system-time "$T0" --quick-add-key "$RSA" rsa2048 sign 2035-01-01
# 2) Ed25519 (EdDSA v4) que firma con la primaria
gpgq --faked-system-time "$T0" --quick-gen-key 'Arx test Ed <ed@test.invalid>' ed25519 sign,cert never
ED=$(gpg --list-keys --with-colons ed@test.invalid | awk -F: '/^fpr/{print $10; exit}')
# 3) una subclave que caduca pronto (firma cuando aún vale, y otra después)
gpgq --faked-system-time "$T0" --quick-add-key "$ED" ed25519 sign 2026-03-01
SUBEXP=$(gpg --list-keys --with-colons "$ED" | awk -F: '/^fpr/{n++; if(n==2){print $10; exit}}')
gpg --export "$RSA" > "$OUT/rsa.pub"
gpg --export "$ED" > "$OUT/ed.pub"
printf 'Origin: Test\nLabel: Test\nSuite: stable\nDate: Thu, 01 Jan 2026 00:00:00 UTC\nSHA256:\n e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 0 main/binary-amd64/Packages\n-dash line   \ntrailing spaces   \n' > "$G/msg"
gpgq --faked-system-time 20260201T000000 -u "$RSA" --clearsign -o "$OUT/inrelease.rsa" "$G/msg"
gpgq --faked-system-time 20260201T000000 -u "$ED!" --clearsign --digest-algo SHA512 -o "$OUT/inrelease.ed" "$G/msg"
printf 'binary payload\000\001\002' > "$OUT/data.bin"
gpgq --faked-system-time 20260201T000000 -u "$RSA" --detach-sign -o "$OUT/data.rsa.sig" "$OUT/data.bin"
gpgq --faked-system-time 20260201T000000 -u "$SUBEXP!" --detach-sign -o "$OUT/data.subexp-before.sig" "$OUT/data.bin"
gpgq --faked-system-time 20260401T000000 --ignore-time-conflict -u "$SUBEXP!" --detach-sign -o "$OUT/data.subexp-after.sig" "$OUT/data.bin" 2>/dev/null || true
gpgq --faked-system-time 20260201T000000 -u "$RSA" --digest-algo SHA1 --detach-sign -o "$OUT/data.sha1.sig" "$OUT/data.bin"
# 4) la subclave RSA revocada como comprometida (motivo 2) y otra copia como sustituida (motivo 1), después de firmar
RSASUB=$(gpg --list-keys --with-colons "$RSA" | awk -F: '/^fpr/{n++; if(n==2){print $10; exit}}')
cp -r "$G" "$G.b"
printf 'key 1\nrevkey\ny\n1\n\ny\nsave\n' | gpg --batch --faked-system-time 20260301T000000 --command-fd 0 --status-fd 2 --pinentry-mode loopback --passphrase '' --edit-key "$RSA" >/dev/null 2>&1
gpg --export "$RSA" > "$OUT/rsa.revoked-compromised.pub"
GNUPGHOME="$G.b" sh -c "printf 'key 1\nrevkey\ny\n2\n\ny\nsave\n' | gpg --batch --faked-system-time 20260301T000000 --command-fd 0 --status-fd 2 --pinentry-mode loopback --passphrase '' --edit-key $RSA >/dev/null 2>&1; gpg --export $RSA" > "$OUT/rsa.revoked-superseded.pub"
rm -rf "$G.b"
printf '%s\n%s\n%s\n%s\n' "$RSA" "$RSASUB" "$ED" "$SUBEXP" > "$OUT/fingerprints"
echo ok
