#!/usr/bin/env bash
# La llave de los repositorios de Arx: primaria fuera de GitHub, subclaves de firma para la CI (revisión 0.1.2, 05-A2).
#
# Antes: una primaria que firma, sin subclave y sin contraseña, en un secreto del repositorio. Quien pudiera leer ese
# secreto (un administrador, un workflow en un tag) se llevaba la identidad entera, y revocarla obligaba a cada cliente
# a reinstalar la llave. Ahora:
#   · la PRIMARIA solo certifica (crea, alarga y revoca subclaves). Vive en un GNUPGHOME dentro de una imagen de disco
#     cifrada en el Mac del mantenedor; la contraseña de la imagen y la de la llave, en su Llavero. Solo se abre en una
#     ceremonia y nunca llega a GitHub;
#   · la CI tiene solo una SUBCLAVE de firma (export-ci: la primaria va como «stub», sin su secreto). packaging/pgp.py
#     ci-signers se niega a firmar si la CI tiene el secreto de una primaria moderna;
#   · las subclaves se PUBLICAN ANTES DE USARSE: init crea las de toda la vida de la primaria (una por año, la del año
#     i caduca a los 12·i+3 meses) y las publica todas. rpm 4.16 y 4.19 (EL9, EL10, Amazon Linux 2023) no incorporan una
#     subclave nueva a una llave ya importada (comprobado: la reimportación «funciona» y la subclave sigue sin valer;
#     solo rpm 6 la actualiza), así que cualquier cliente ya conoce la que firmará cada año (S-H4). Es el relevo con
#     publicación previa de DNSSEC (RFC 6781). Para revocaciones, el servicio de Arx reimporta la llave en la base de rpm
#     (arx.modules.repokeys).
#
# Órdenes (HOME = el GNUPGHOME de la llave primaria; contraseña: pinentry, o ARX_KEY_PASSPHRASE_FILE para automatizar):
#   init HOME [LEGACY_HOME]      primaria RSA 4096 (certificar, ARX_REPO_YEARS años, 5 por defecto, + 6 meses) + una
#                                subclave de firma por año, todas publicadas + certificado de revocación aparte. Con
#                                LEGACY_HOME, la llave anterior certifica la nueva (un enlace verificable para quien
#                                confiaba en la vieja)
#   export-ci HOME OUT [LEGACY_HOME]   el secreto para ARX_REPO_SIGNING_KEY: solo la subclave actual (y, durante la
#                                transición, la llave heredada completa, que firma también el Release de APT)
#   publish HOME OUT [LEGACY_PUB]      el llavero público (packaging/arx-archive-keyring.asc); después: pgp.py sync
#   rotate HOME                  relevo anual: la siguiente (publicada desde init) pasa a actual y la anterior caduca en
#                                60 días (el tiempo de cambiar el secreto de la CI y publicar); no crea ninguna
#   revoke-subkey HOME FPR       emergencia (una subclave filtrada): revocada como «comprometida»; la CI pasa a la
#                                siguiente publicada; publicar el llavero en una versión de Arx (apt aprende la revocación;
#                                en dnf, el llavero de rpm va sin la subclave y el servicio de Arx reimporta la llave)
#   status HOME                  qué hay, cuál usa la CI y la política (pgp.py check)
#   throwaway CI_HOME PUB_OUT    para la CI sin publicar: una llave desechable con la misma forma (primaria borrada
#                                al acabar, solo la subclave en CI_HOME); nunca se publica
#   vault-create IMAGE | vault-open IMAGE | vault-close   la bóveda cifrada con el GNUPGHOME de la primaria: en macOS una
#                                imagen APFS con la contraseña en el Llavero (arx-repo-key/vault); en Linux (el NAS) un
#                                contenedor LUKS con la contraseña por la entrada estándar. Nunca en la línea de órdenes
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
PGP="$HERE/../../packaging/pgp.py"
UID_TEXT="${ARX_REPO_KEY_UID:-Arx repository signing key (github.com/mperez90/Arx)}"
KC_SERVICE=arx-repo-key
ALGO="${ARX_REPO_KEY_ALGO:-rsa4096}"   # rsa4096 (rpm 4.16, gpgv y sqv lo verifican todos); las pruebas usan rsa3072
MNT=${ARX_VAULT_MNT:-$([ "$(uname)" = Darwin ] && echo /Volumes/ArxRepoKey || echo /mnt/arx-repo-key)}

die() { echo "repo-key: $*" >&2; exit 1; }
g() {  # gpg sobre HOME ($1), con la contraseña de ARX_KEY_PASSPHRASE_FILE si la hay
  local home=$1; shift
  if [ -n "${ARX_KEY_PASSPHRASE_FILE:-}" ]; then
    gpg --homedir "$home" --batch --pinentry-mode loopback --passphrase-file "$ARX_KEY_PASSPHRASE_FILE" "$@"
  else
    gpg --homedir "$home" "$@"
  fi
}
primary() { g "$1" --batch --with-colons --list-secret-keys | awk -F: '/^sec/ {s = 1} s && /^fpr/ {print $10; exit}'; }
# subclaves de firma vivas (no revocadas ni caducadas), de la más antigua a la más nueva: «creación caducidad huella».
# init crea la actual y la siguiente en el mismo segundo: el desempate es la caducidad (la actual caduca antes), nunca
# la huella (con ella, la CI firmaba a veces con la siguiente: lo vio la CI en Alma 10)
live_signing() {
  g "$1" --batch --with-colons --list-keys "$(primary "$1")" | awk -F: '
    /^sub/ {ok = ($2 != "r" && $2 != "e" && $12 ~ /s/); created = $6; expires = ($7 == "" ? 9999999999 : $7); next}
    /^fpr/ && ok {print created, expires, $10; ok = 0}' | sort -n -k1,1 -k2,2
}
current() {
  local f="$1/arx-ci-subkey"
  [ -s "$f" ] || die "no $f: run init first"
  cat "$f"
}
need_home() { [ -d "${1:-}" ] || die "no such GNUPGHOME: ${1:-}"; chmod 700 "$1"; }

cmd=${1:-}; shift || true
case "$cmd" in
  init)
    HOME_DIR=${1:?usage: init HOME [LEGACY_HOME]}; LEGACY=${2:-}
    mkdir -p "$HOME_DIR"; need_home "$HOME_DIR"
    [ -z "$(primary "$HOME_DIR")" ] || die "$HOME_DIR already holds a key: nothing changed"
    # Todas las subclaves de la vida de la primaria, desde el primer día y con caducidades escalonadas (revisión 0.1.2,
    # S-H4): la del año i caduca a los 12·i+3 meses. rpm 4.16/4.19 no aprenden subclaves de una llave ya importada; así
    # cualquier cliente, importe cuando importe, ya conoce la que firmará cada año. Las futuras se quedan en la bóveda
    # (export-ci solo saca la de turno). ARX_REPO_SUBKEY_EXPIRIES fija la lista a mano (la llave desechable de la CI).
    YEARS=${ARX_REPO_YEARS:-5}
    case "$YEARS" in ''|*[!0-9]*|0) die "ARX_REPO_YEARS must be a number of years" ;; esac
    EXPIRIES=${ARX_REPO_SUBKEY_EXPIRIES:-$(i=1; while [ "$i" -le "$YEARS" ]; do printf '%sm ' $((12 * i + 3)); i=$((i + 1)); done)}
    g "$HOME_DIR" --yes --quick-gen-key "$UID_TEXT" "$ALGO" cert "${ARX_REPO_PRIMARY_EXPIRY:-$((12 * YEARS + 6))m}"
    P=$(primary "$HOME_DIR")
    for e in $EXPIRIES; do
      g "$HOME_DIR" --quick-add-key "$P" "$ALGO" sign "$e"
    done
    live_signing "$HOME_DIR" | head -n 1 | awk '{print $3}' > "$HOME_DIR/arx-ci-subkey"
    # el certificado de revocación que gpg deja en openpgp-revocs.d, también aparte: se guarda FUERA de la imagen
    cp "$HOME_DIR/openpgp-revocs.d/$P.rev" "$HOME_DIR/revocation-$P.rev"
    if [ -n "$LEGACY" ]; then
      need_home "$LEGACY"
      L=$(primary "$LEGACY")
      g "$HOME_DIR" --batch --armor --export "$P" | g "$LEGACY" --batch --import
      g "$LEGACY" --batch --yes --default-key "$L" --quick-sign-key "$P"
      g "$LEGACY" --batch --armor --export "$P" | g "$HOME_DIR" --batch --import
      echo "the legacy key $L certified the new one"
    fi
    echo "primary: $P"
    echo "CI subkey (current): $(cat "$HOME_DIR/arx-ci-subkey")"
    echo "revocation certificate: $HOME_DIR/revocation-$P.rev (keep a copy OUTSIDE the vault)"
    ;;
  export-ci)
    HOME_DIR=${1:?usage: export-ci HOME OUT [LEGACY_HOME]}; OUT=${2:?usage: export-ci HOME OUT [LEGACY_HOME]}; LEGACY=${3:-}
    need_home "$HOME_DIR"
    S=$(current "$HOME_DIR")
    live_signing "$HOME_DIR" | awk '{print $3}' | grep -qx "$S" || die "the CI subkey $S is not live: rotate"
    umask 077
    g "$HOME_DIR" --batch --armor --export-secret-subkeys "$S!" > "$OUT.tmp"
    if [ -n "$LEGACY" ]; then
      need_home "$LEGACY"
      g "$LEGACY" --batch --armor --export-secret-keys "$(primary "$LEGACY")" >> "$OUT.tmp"
    fi
    mv "$OUT.tmp" "$OUT"
    # comprobación: lo exportado, en un gpg vacío, es lo que la CI aceptará (y la primaria nueva va sin secreto)
    T=$(mktemp -d); chmod 700 "$T"
    trap 'gpgconf --homedir "$T" --kill gpg-agent >/dev/null 2>&1; rm -rf "$T"' EXIT
    gpg --homedir "$T" --batch --import "$OUT" 2>/dev/null
    PUB=$(mktemp)
    g "$HOME_DIR" --batch --armor --export "$(primary "$HOME_DIR")" > "$PUB"
    [ -n "$LEGACY" ] && g "$LEGACY" --batch --armor --export "$(primary "$LEGACY")" >> "$PUB"
    GNUPGHOME="$T" python3 "$PGP" ci-signers "$PUB" >/dev/null || { rm -f "$PUB"; die "the export would not pass the CI check"; }
    rm -f "$PUB"
    echo "OK: $OUT (subkey $S${LEGACY:+ + the legacy key}). Load it with:"
    echo "  gh secret set ARX_REPO_SIGNING_KEY --env github-pages -R mperez90/Arx < $OUT && rm -P $OUT"
    ;;
  publish)
    HOME_DIR=${1:?usage: publish HOME OUT [LEGACY_PUB]}; OUT=${2:?usage: publish HOME OUT [LEGACY_PUB]}; LEGACY_PUB=${3:-}
    need_home "$HOME_DIR"
    { g "$HOME_DIR" --batch --armor --export "$(primary "$HOME_DIR")"
      if [ -n "$LEGACY_PUB" ]; then echo; cat "$LEGACY_PUB"; fi; } > "$OUT.tmp"
    # un solo bloque armado con todas las llaves (rpm y dnf importan todas de un bloque; comprobado en EL9/EL10/AL2023/
    # Fedora): se vuelve a armar desde el binario
    T=$(mktemp -d); chmod 700 "$T"
    python3 "$PGP" dearmor "$OUT.tmp" "$T/k.gpg"
    gpg --homedir "$T" --batch --import "$T/k.gpg" 2>/dev/null
    gpg --homedir "$T" --batch --armor --export > "$OUT"
    gpgconf --homedir "$T" --kill gpg-agent >/dev/null 2>&1 || true
    rm -rf "$T" "$OUT.tmp"
    python3 "$PGP" show "$OUT"
    python3 "$PGP" check "$OUT"
    ;;
  rotate)
    HOME_DIR=${1:?usage: rotate HOME}; need_home "$HOME_DIR"
    P=$(primary "$HOME_DIR"); OLD=$(current "$HOME_DIR")
    NEXT=$(live_signing "$HOME_DIR" | awk -v old="$OLD" 'seen {print $3; exit} $3 == old {seen = 1}')
    # Ninguna subclave nueva: la siguiente ya estaba publicada desde init (S-H4). Sin siguiente, se acabó la vida de esta
    # primaria: ceremonia nueva (y una versión de Arx que traiga la llave nueva firmada todavía con la de ahora).
    [ -n "$NEXT" ] || die "no published subkey left after $OLD: this primary is at the end of its life (new ceremony)"
    g "$HOME_DIR" --quick-set-expire "$P" "${ARX_REPO_RETIRE_IN:-60d}" "$OLD"
    echo "$NEXT" > "$HOME_DIR/arx-ci-subkey"
    echo "CI subkey: $OLD → $NEXT ($OLD expires in ${ARX_REPO_RETIRE_IN:-60d}; $NEXT was published since init)"
    echo "next: publish, pgp.py sync, export-ci, gh secret set, a release of Arx (it carries the keyring)"
    ;;
  revoke-subkey)
    HOME_DIR=${1:?usage: revoke-subkey HOME FPR}; S=${2:?usage: revoke-subkey HOME FPR}; need_home "$HOME_DIR"
    P=$(primary "$HOME_DIR")
    # gpg no tiene orden «quick» para revocar una subclave: edit-key por la entrada de órdenes (comprobado con 2.4/2.5)
    read -r CREATED EXPIRES < <(g "$HOME_DIR" --batch --with-colons --list-keys "$P" | awk -F: -v s="$S" '
      /^sub/ {c = $6; e = ($7 == "" ? 9999999999 : $7)} /^fpr/ && $10 == s {print c, e}')
    [ -n "${CREATED:-}" ] || die "$S is not a subkey of $P"
    LOGF=$(mktemp)
    # Motivo «comprometida» (en el menú de gpg, la opción 1; en el paquete, el código 2): la revocación dura, que invalida
    # también las firmas fechadas antes de ella. Con «sustituida», sqv (apt en Debian 13) y rpm 6 aceptan una firma
    # antedatada por quien tiene la subclave filtrada (revisión 0.1.2, S-H2).
    printf 'key %s\nrevkey\ny\n1\n\ny\nsave\n' "$S" | g "$HOME_DIR" --batch --command-fd 0 --edit-key "$P" >"$LOGF" 2>&1 \
      || { cat "$LOGF" >&2; rm -f "$LOGF"; die "gpg could not revoke $S"; }
    rm -f "$LOGF"
    g "$HOME_DIR" --batch --with-colons --list-keys "$P" | awk -F: -v s="$S" '/^sub/ {r = $2} /^fpr/ && $10 == s {exit !(r == "r")}' \
      || die "$S was not revoked"
    if [ "$(cat "$HOME_DIR/arx-ci-subkey" 2>/dev/null)" = "$S" ]; then
      # la siguiente publicada (la primera que va detrás de la revocada en el orden creación-caducidad), nunca una que se
      # está retirando. Una nueva no serviría: rpm 4.x no la conoce y no podría verificar la versión que la trae.
      NEXT=$(live_signing "$HOME_DIR" | awk -v c="$CREATED" -v e="$EXPIRES" '$1 > c || ($1 == c && $2 > e) {print $3; exit}')
      [ -n "$NEXT" ] || die "revoked, but no published subkey is left to sign: new ceremony (a new primary)"
      echo "$NEXT" > "$HOME_DIR/arx-ci-subkey"
      echo "the CI subkey was revoked: the CI now uses $NEXT"
    fi
    echo "revoked $S. Now: publish, pgp.py sync, export-ci, gh secret set, and a release (dnf clients: see the procedure)"
    ;;
  status)
    HOME_DIR=${1:?usage: status HOME}; need_home "$HOME_DIR"
    T=$(mktemp)
    g "$HOME_DIR" --batch --armor --export "$(primary "$HOME_DIR")" > "$T"
    python3 "$PGP" show "$T"
    echo "CI subkey: $(cat "$HOME_DIR/arx-ci-subkey" 2>/dev/null || echo '?')"
    rc=0; python3 "$PGP" check "$T" || rc=$?
    rm -f "$T"; exit "$rc"
    ;;
  throwaway)
    CI_HOME=${1:?usage: throwaway CI_HOME PUB_OUT}; PUB_OUT=${2:?usage: throwaway CI_HOME PUB_OUT}
    W=$(mktemp -d); chmod 700 "$W"; : > "$W/empty"
    export ARX_KEY_PASSPHRASE_FILE="$W/empty"
    ARX_REPO_KEY_UID="Arx repository CHECK ONLY (throwaway)" ARX_REPO_PRIMARY_EXPIRY=60d \
      ARX_REPO_SUBKEY_EXPIRIES="45d 50d" "$0" init "$W/primary" >/dev/null 2>&1
    "$0" export-ci "$W/primary" "$W/ci.asc" >/dev/null
    "$0" publish "$W/primary" "$PUB_OUT" >/dev/null
    mkdir -p "$CI_HOME"; chmod 700 "$CI_HOME"
    gpg --homedir "$CI_HOME" --batch --import "$W/ci.asc" 2>/dev/null
    gpgconf --homedir "$W/primary" --kill gpg-agent >/dev/null 2>&1 || true
    rm -rf "$W"
    echo "throwaway key: $(python3 "$PGP" fingerprints "$PUB_OUT" | head -n 1) (its primary was deleted)"
    ;;
  vault-create)
    # La bóveda: una imagen cifrada con el GNUPGHOME de la primaria. La contraseña nunca va en la línea de órdenes (se
    # vería en `ps`, revisión 0.1.2 S-H15).
    #   macOS: imagen APFS cifrada; la contraseña, aleatoria, al Llavero (arx-repo-key/vault) por la entrada de
    #          `security -i`.
    #   Linux (el NAS): contenedor LUKS en un fichero (cryptsetup, como root); la contraseña llega por la entrada
    #          estándar (de un gestor de contraseñas: nunca un argumento) y se guarda donde decida Mauricio.
    IMAGE=${1:?usage: vault-create IMAGE}
    [ ! -e "$IMAGE" ] || die "$IMAGE exists: nothing changed"
    case "$(uname)" in
      Darwin)
        security find-generic-password -s "$KC_SERVICE" -a vault >/dev/null 2>&1 && die "there is already a vault password in the keychain"
        pw=$(LC_ALL=C tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 48)
        # -T "": ninguna aplicación autorizada, cada lectura pide permiso (como la maestra de las vacunas)
        printf 'add-generic-password -s %s -a vault -l ArxRepositoryKeyVault -T "" -w %s\n' "$KC_SERVICE" "$pw" | security -i \
          || die "the keychain refused the vault password"
        security find-generic-password -s "$KC_SERVICE" -a vault >/dev/null 2>&1 || die "the vault password is not in the keychain"
        printf '%s' "$pw" | hdiutil create -size 64m -fs APFS -volname ArxRepoKey -encryption AES-256 -stdinpass "$IMAGE" >/dev/null
        unset pw
        echo "OK: $IMAGE (password in the keychain: $KC_SERVICE/vault)" ;;
      Linux)
        [ "$(id -u)" = 0 ] || die "the LUKS vault needs root"
        command -v cryptsetup >/dev/null || die "cryptsetup is needed"
        [ ! -t 0 ] || die "give the vault passphrase on standard input (from a password manager), never as an argument"
        truncate -s 64M "$IMAGE" && chmod 600 "$IMAGE"
        cryptsetup luksFormat --batch-mode --type luks2 --key-file=- "$IMAGE"
        echo "OK: $IMAGE (LUKS2). Open it with: <passphrase> | $0 vault-open $IMAGE" ;;
      *) die "the vault is for macOS or Linux" ;;
    esac
    ;;
  vault-open)
    IMAGE=${1:?usage: vault-open IMAGE}
    case "$(uname)" in
      Darwin)
        security find-generic-password -s "$KC_SERVICE" -a vault -w | hdiutil attach -stdinpass -nobrowse -mountpoint "$MNT" "$IMAGE" >/dev/null ;;
      Linux)
        [ "$(id -u)" = 0 ] || die "the LUKS vault needs root"
        cryptsetup open --key-file=- "$IMAGE" arx-repo-key
        [ -n "$(blkid -o value -s TYPE /dev/mapper/arx-repo-key 2>/dev/null)" ] || mkfs.ext4 -q /dev/mapper/arx-repo-key
        mkdir -p "$MNT" && mount /dev/mapper/arx-repo-key "$MNT" && chmod 700 "$MNT" ;;
      *) die "the vault is for macOS or Linux" ;;
    esac
    echo "$MNT (GNUPGHOME of the primary: $MNT/gnupg)"
    ;;
  vault-close)
    gpgconf --homedir "$MNT/gnupg" --kill gpg-agent >/dev/null 2>&1 || true
    case "$(uname)" in
      Darwin) hdiutil detach "$MNT" >/dev/null ;;
      Linux) umount "$MNT" && cryptsetup close arx-repo-key ;;
    esac
    echo "closed"
    ;;
  *)
    sed -n '2,40p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
