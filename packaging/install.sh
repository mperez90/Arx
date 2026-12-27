#!/bin/sh
# Arx Core — installer.
#
#   curl -fsSLO https://github.com/mperez90/Arx/releases/latest/download/install.sh
#   less install.sh          # a root installer for a security tool: read it first
#   sudo sh install.sh
#
# Debian and Ubuntu (apt), or the RHEL family: RHEL, Rocky, AlmaLinux, Fedora, Amazon Linux (dnf).
#
# What it trusts: Arx's signing key, written below in this file (ARX_KEY), and nothing it downloads until that key
# has verified it. Compare its fingerprint with the one in the README and the manual:
# Arx signing key: BE32 13E2 D5C9 AF81 6C30  283C D944 3626 F449 916A
#
# By default it sets up Arx's signed repository and installs from it, so apt or dnf verify every download with that
# key and keep Arx updated:
#   apt   /usr/share/keyrings/arx-archive-keyring.gpg, /etc/apt/sources.list.d/arx.sources (Signed-By: that keyring
#         only) and /etc/apt/preferences.d/arx.pref (arx comes from Arx's repository; nothing else there replaces a
#         package of your system)
#   dnf   /etc/pki/rpm-gpg/RPM-GPG-KEY-arx and /etc/yum.repos.d/arx.repo (gpgcheck and repo_gpgcheck, only the arx
#         package; the key is that local file, never downloaded)
# If apt or dnf cannot verify the repository, nothing is installed and those files are taken back out. If Arx's
# repository is already configured in another file, it stops and says so: it never adds a second, conflicting one.
#
# Variables:
#   ARX_FROM       repo (default) or release: the package of the latest GitHub release instead, installed only after
#                  its SHA256SUMS.asc verifies with the key above (sqv or gpgv) and, for the .rpm, its own signature
#                  (rpmkeys). It never installs a version older than the one installed. On a server where Arx is
#                  already installed without the repository, release is the default (adding a repository there is
#                  something Arx itself reports).
#   ARX_REPO_URL   a mirror of the repository (https://; default https://mperez90.github.io/Arx)
#   ARX_DEB_URL    URL of the .deb, verified the same way (SHA256SUMS and SHA256SUMS.asc next to it)
#   ARX_RPM_URL    the same for the .rpm
#   ARX_DEB_PATH   a local .deb (offline or testing): installed as given, NOT verified
#   ARX_RPM_PATH   the same for a local .rpm
#
# Everything runs from main, on the last line: a download cut halfway runs nothing (revisión 0.1.2, S-H14).
set -eu

ARX_REPO_DEFAULT=https://mperez90.github.io/Arx
ARX_RELEASES=https://github.com/mperez90/Arx/releases/latest/download
# Las primarias de Arx que valen (packaging/pgp.py sync): gpgv da por buena una firma de CUALQUIER llave del llavero,
# también de una subclave revocada (REVKEYSIG con rc 0, revisión 0.1.2 S-H1); aquí solo cuenta un VALIDSIG limpio de
# una de estas.
ARX_KEY_FPRS="BE3213E2D5C9AF816C30283CD9443626F449916A"
# S-H7: la versión de este instalador (la de su release; pgp.py sync la pone). Nunca instala una release más vieja,
# tampoco en una instalación nueva (sin Arx instalado no hay otra con la que comparar).
ARX_MIN_VERSION="0.1.1.1"

# La llave de los repositorios de Arx (packaging/arx-archive-keyring.asc, puesta aquí por packaging/pgp.py sync): la
# raíz de confianza de este instalador (05-A1). Entera, con sus revocaciones: apt, gpgv y sqv.
arx_key() {
cat <<'ARX_KEY'
-----BEGIN PGP PUBLIC KEY BLOCK-----

mQINBGsYIDoBEACe22CJGXFklRC7CNCVn0GjqC2aYUIHaW/noMJtGKX9hLOMgGDM
P9wLCEY/ee5p+wdAIqSmkKF+jcpFFGIbq0yl05BLz/7B1TOgwUUdjz2OeG2zceBX
Mk+WaOt1U0Y9N1BHyp3BVlPtTHhWgiHx3/BKS0Sd+sVt+nsqJmN71cr39WjGDAQn
DFEK63dlKMpOcRcyXmNqznJgcMsdQlF3+JUaRIV99mqpvos/cSrt6BpUWTZpj2pg
tTzyE5JtQVgAsaSaFKndJSZV99fCPoda097Wd9mKmWLrDLtpTjSdyxItB0PWjpIX
1fd6ytbp9XHULyPNnKWUM+WxMV5uOAjaA0nZAAru3M4ivL7FIkEmUzb7x46rMWfM
8MiwI3WEttlriff7j64oG0uRZPnZjtqdIVr9FXJ7yd5MBbQ31/Ux+ALitt1FK9ab
oMEOoopfeAKoNBWcavtsYYaVW54JPUoxdX08nT2l5PFS5yFNGG4Vnw68ah3dKrRD
qv0Bl2hcWMmGb/t65WbnJLX9sz7NHvpCa44L0U0JXb9fuPZjSJTmY2bh64GjYOb6
kfWKHBICODBw7S/5UUzaV45z9JZ5kF4R9gqjOJrhf+rAsrMF0pJNd4mcq2xMHAH1
OTSdBGTn+QvhRamU7ZhSne2I9Vg8Lpfo2Djik7IyCaTY6RKH7tlCs8OJGwARAQAB
tDFBcnggcmVsZWFzZSBzaWduaW5nIGtleSAoZ2l0aHViLmNvbS9tcGVyZXo5MC9B
cngpiQJzBBMBCABdFiEEvjIT4tXJr4FsMCg82UQ2JvRJkWoFAmsYIDobFIAAAAAA
BAAObWFudTIsMi41KzEuMTIsMCwzAhsDBQkFo5qABQsJCAcCAiICBhUKCQgLAgQW
AgMBAh4HAheAAAoJENlENib0SZFqk48P/25hiF+Z10H0mQZcKffTP3GCbPsp7Cma
Jr3vn1Nfgen7iUpl4s4oYe2CmlpMS0rk5ViP8G7YG6fSx+zrEnYTxUsnnruvQYwy
icNHRB336WnOzpVKgYNDjJW5StcdDoYAwIfXh4Gy0MGICi/gVdB63mL2hihq4h13
oAMScLdER9V/QX2fw9xzOpXfaR/ZLizZijy9RwnXN8B2aiq3BLucvb4H9dbOAOf3
P2EFlloZ8zjWvnaVk5HPAoCjeH5fLFBpLIjvph+yQ86+QBtqON13zHkVBDC41NQt
eKgQwbIBSs6nPyM+ZKOxXmf86xJIfsonhtGJQ/ke4SFgdsnNUI//Wy/C4K0jpllx
t3yd/zitY60i3S6Q2KuslCCwjluKXSQmucIRMflLQG5FOIlwBF8pohvvZL7MbQzI
KSk2H/BdWZ9l8t8wzzHZPXzAYMw5slRRoBec6Jr7aJPhfPu8Zk+v0JM8R+PnVSWi
k4Hnnm92R7LfckN3oN5YoNAp/0+mmtiy02A1fHYMyWeXQRMU09f0hfwnPP0c7HLD
PRFKnwS2gMsnIP0AVuczSpI6gsSG3oAUUZ4l/dz87PdEGE+0y65MfFuMLpslq5LA
yDoLqyHxm2pbruNVIwUTuf5XwSCcB+Ghx4Z+BG57QY1qSyuT28UtHOk06Ot1oDbm
QPlwvNRPIYjB
=Wvny
-----END PGP PUBLIC KEY BLOCK-----
ARX_KEY
}

# La misma llave sin las subclaves revocadas, para rpm y dnf: rpm 4.16 no importa una llave con una subclave revocada y
# no aprende revocaciones (S-H5); sin la subclave, lo que firmó ya no verifica.
arx_rpm_key() {
cat <<'ARX_RPM_KEY'
-----BEGIN PGP PUBLIC KEY BLOCK-----

mQINBGsYIDoBEACe22CJGXFklRC7CNCVn0GjqC2aYUIHaW/noMJtGKX9hLOMgGDM
P9wLCEY/ee5p+wdAIqSmkKF+jcpFFGIbq0yl05BLz/7B1TOgwUUdjz2OeG2zceBX
Mk+WaOt1U0Y9N1BHyp3BVlPtTHhWgiHx3/BKS0Sd+sVt+nsqJmN71cr39WjGDAQn
DFEK63dlKMpOcRcyXmNqznJgcMsdQlF3+JUaRIV99mqpvos/cSrt6BpUWTZpj2pg
tTzyE5JtQVgAsaSaFKndJSZV99fCPoda097Wd9mKmWLrDLtpTjSdyxItB0PWjpIX
1fd6ytbp9XHULyPNnKWUM+WxMV5uOAjaA0nZAAru3M4ivL7FIkEmUzb7x46rMWfM
8MiwI3WEttlriff7j64oG0uRZPnZjtqdIVr9FXJ7yd5MBbQ31/Ux+ALitt1FK9ab
oMEOoopfeAKoNBWcavtsYYaVW54JPUoxdX08nT2l5PFS5yFNGG4Vnw68ah3dKrRD
qv0Bl2hcWMmGb/t65WbnJLX9sz7NHvpCa44L0U0JXb9fuPZjSJTmY2bh64GjYOb6
kfWKHBICODBw7S/5UUzaV45z9JZ5kF4R9gqjOJrhf+rAsrMF0pJNd4mcq2xMHAH1
OTSdBGTn+QvhRamU7ZhSne2I9Vg8Lpfo2Djik7IyCaTY6RKH7tlCs8OJGwARAQAB
tDFBcnggcmVsZWFzZSBzaWduaW5nIGtleSAoZ2l0aHViLmNvbS9tcGVyZXo5MC9B
cngpiQJzBBMBCABdFiEEvjIT4tXJr4FsMCg82UQ2JvRJkWoFAmsYIDobFIAAAAAA
BAAObWFudTIsMi41KzEuMTIsMCwzAhsDBQkFo5qABQsJCAcCAiICBhUKCQgLAgQW
AgMBAh4HAheAAAoJENlENib0SZFqk48P/25hiF+Z10H0mQZcKffTP3GCbPsp7Cma
Jr3vn1Nfgen7iUpl4s4oYe2CmlpMS0rk5ViP8G7YG6fSx+zrEnYTxUsnnruvQYwy
icNHRB336WnOzpVKgYNDjJW5StcdDoYAwIfXh4Gy0MGICi/gVdB63mL2hihq4h13
oAMScLdER9V/QX2fw9xzOpXfaR/ZLizZijy9RwnXN8B2aiq3BLucvb4H9dbOAOf3
P2EFlloZ8zjWvnaVk5HPAoCjeH5fLFBpLIjvph+yQ86+QBtqON13zHkVBDC41NQt
eKgQwbIBSs6nPyM+ZKOxXmf86xJIfsonhtGJQ/ke4SFgdsnNUI//Wy/C4K0jpllx
t3yd/zitY60i3S6Q2KuslCCwjluKXSQmucIRMflLQG5FOIlwBF8pohvvZL7MbQzI
KSk2H/BdWZ9l8t8wzzHZPXzAYMw5slRRoBec6Jr7aJPhfPu8Zk+v0JM8R+PnVSWi
k4Hnnm92R7LfckN3oN5YoNAp/0+mmtiy02A1fHYMyWeXQRMU09f0hfwnPP0c7HLD
PRFKnwS2gMsnIP0AVuczSpI6gsSG3oAUUZ4l/dz87PdEGE+0y65MfFuMLpslq5LA
yDoLqyHxm2pbruNVIwUTuf5XwSCcB+Ghx4Z+BG57QY1qSyuT28UtHOk06Ot1oDbm
QPlwvNRPIYjB
=Wvny
-----END PGP PUBLIC KEY BLOCK-----
ARX_RPM_KEY
}

# ARX_SYSROOT: solo para las pruebas (tests/test_install_sh.py): un prefijo para los ficheros de sistema que se leen o
# escriben aquí. Lo que dicen esos ficheros (Signed-By, gpgkey) son siempre las rutas reales.
R="${ARX_SYSROOT:-}"
KEYRING=/usr/share/keyrings/arx-archive-keyring.gpg
SOURCES=/etc/apt/sources.list.d/arx.sources
PREF=/etc/apt/preferences.d/arx.pref
RPMKEY=/etc/pki/rpm-gpg/RPM-GPG-KEY-arx
REPOFILE=/etc/yum.repos.d/arx.repo
MARK="# Arx: signed repository"
WROTE=""

die() { echo "✗ $*"; exit 1; }
same() { [ -f "$1" ] && [ -f "$2" ] && [ "$(sha256sum < "$1")" = "$(sha256sum < "$2")" ]; }

fetch() {
  if command -v curl >/dev/null 2>&1; then curl -fsSL "$1" -o "$2"
  elif command -v wget >/dev/null 2>&1; then wget -qO "$2" "$1"
  else echo "curl or wget is needed to download (or install from the signed repository: ARX_FROM=repo)."; exit 1; fi
}

# armada → binaria: el cuerpo base64 de la armadura, sin las cabeceras ni la línea de la suma (=XXXX)
dearmor() {
  awk '/^-----BEGIN PGP PUBLIC KEY BLOCK-----$/ {blk = 1; body = 0; next}
       /^-----END PGP PUBLIC KEY BLOCK-----$/ {blk = 0; next}
       blk && !body {if ($0 == "") body = 1; next}
       blk && body && !/^=/ {print}' "$1" | base64 -d > "$2" 2>/dev/null || return 1
  case "$(od -An -tx1 -N1 "$2" | tr -dc '0-9a-f')" in 99|c6) return 0 ;; *) return 1 ;; esac
}

allowed() {  # allowed FPR: una de las primarias de Arx
  case " $ARX_KEY_FPRS " in *" $1 "*) [ -n "$1" ] ;; *) return 1 ;; esac
}

# verify SIG DATA: 0 si la firma es de la llave de Arx; 2 si no hay con qué comprobarla.
# sqv primero (Debian 13: aplica revocaciones y caducidades como apt). gpgv sale con 0 ante una firma de una subclave
# revocada o caducada, así que con gpgv se lee su canal de estado: un VALIDSIG de una primaria de Arx y ninguna señal
# de firma mala, caducada o revocada (lo mismo que mira apt).
verify() {
  if command -v sqv >/dev/null 2>&1; then
    sqv --keyring "$TMP/arx-archive-keyring.gpg" "$1" "$2" > "$TMP/sqv.out" 2>>"$LOG" || return 1
    cat "$TMP/sqv.out" >> "$LOG"
    for f in $(tr -dc '0-9A-Fa-f\n' < "$TMP/sqv.out" | tr 'a-f' 'A-F'); do allowed "$f" && return 0; done
    return 1
  elif command -v gpgv >/dev/null 2>&1; then
    mkdir -p "$TMP/gpgv" || return 1   # sin el llavero por defecto de root: solo la llave de Arx
    chmod 700 "$TMP/gpgv" || return 1
    gpgv --homedir "$TMP/gpgv" --status-fd 3 --keyring "$TMP/arx-archive-keyring.gpg" "$1" "$2" \
      3>"$TMP/gpgv.status" >>"$LOG" 2>&1 || return 1
    cat "$TMP/gpgv.status" >> "$LOG"
    # Solo lo que dice de LA FIRMA y de la subclave que firmó. KEYEXPIRED/KEYREVOKED hablan de cualquier subclave del
    # llavero (una hermana caducada o revocada): con ellos, toda verificación fallaría ~15 meses después de la
    # ceremonia, al caducar la subclave del año 1 (S-N1). apt tampoco los mira.
    if grep -qE '^\[GNUPG:\] (BADSIG|ERRSIG|EXPSIG|EXPKEYSIG|REVKEYSIG|NO_PUBKEY)( |$)' "$TMP/gpgv.status"; then
      return 1
    fi
    for f in $(awk '$1 == "[GNUPG:]" && $2 == "VALIDSIG" {print $NF}' "$TMP/gpgv.status"); do
      allowed "$f" && return 0
    done
    return 1
  fi
  return 2
}

installed() {
  if [ "$KIND" = deb ]; then [ "$(dpkg-query -W -f='${Status}' arx 2>/dev/null)" = "install ok installed" ]
  else rpm -q arx >/dev/null 2>&1; fi
}
installed_version() {
  installed || return 0
  if [ "$KIND" = deb ]; then dpkg-query -W -f='${Version}' arx 2>/dev/null
  else rpm -q --qf '%{VERSION}-%{RELEASE}' arx 2>/dev/null; fi
}
package_version() {  # package_version FICHERO
  if [ "$KIND" = deb ]; then dpkg-deb -f "$1" Version 2>/dev/null
  else rpm -qp --qf '%{VERSION}-%{RELEASE}' "$1" 2>/dev/null; fi
}
below_min() {  # below_min VERSIÓN-DEL-PAQUETE: anterior a ARX_MIN_VERSION. deb: 0.1.2rc1 → 0.1.2~rc1, como build-deb.sh;
  # rpm: solo la versión, sin el «release» (rpm.vercmp no separa «0.1.1-1» de «0.1.1.1») ni el sufijo de candidata
  if [ "$KIND" = deb ]; then older "$1" "$(printf '%s' "$ARX_MIN_VERSION" | sed -E 's/(a|b|rc)([0-9]+)$/~\1\2/')"
  else older "${1%-*}" "$(printf '%s' "$ARX_MIN_VERSION" | sed -E 's/(a|b|rc)[0-9]+$//')"; fi
}
older() {  # older A B: A es una versión anterior a B
  if [ "$KIND" = deb ]; then dpkg --compare-versions "$1" lt "$2"
  else c=$(rpm --eval "%{lua: print(rpm.vercmp('$1', '$2'))}" 2>/dev/null) || c=""; [ "$c" = "-1" ]; fi
}

# Ficheros de apt o dnf que ya apuntan al repositorio de Arx y que no son los de este instalador (con su marca): uno a
# mano con otro Signed-By hace fallar apt («Conflicting values set for option Signed-By») y uno igual duplica cada
# fuente (O-H5, O-H6). Se respetan: el instalador para y dice cuál.
foreign_sources() {
  where=${REPO#*://}
  if [ "$KIND" = deb ]; then
    set -- "$R/etc/apt/sources.list" "$R"/etc/apt/sources.list.d/*.list "$R"/etc/apt/sources.list.d/*.sources
  else
    set -- "$R"/etc/yum.repos.d/*.repo "$R"/etc/distro.repos.d/*.repo "$R"/usr/share/dnf5/repos.d/*.repo
  fi
  for f in "$@"; do
    [ -f "$f" ] && grep -qsF "$where" "$f" || continue
    if [ "$f" = "$R$SOURCES" ] || [ "$f" = "$R$REPOFILE" ]; then
      head -n 1 "$f" | grep -q "^$MARK" && continue
    fi
    [ "$f" = "$R$REPOFILE" ] && pages_repo && continue
    echo "${f#"$R"}"
  done
}
# El arx.repo que se descargaba del sitio en 0.1.0-0.1.1.1, tal cual: sin la marca y con la llave tomada del sitio
# (gpgkey=https://…). install.sh lo cambia por el suyo (O-N2): put guarda la copia para deshacer, setup_dnf vacía la
# caché de dnf de Arx y, si dnf no puede usar el nuevo, fail_repo deja el de antes. Uno retocado a mano no se toca.
pages_repo() {
  [ "$KIND" = rpm ] && [ -f "$R$REPOFILE" ] || return 1
  want=$(printf '[arx]\nname=Arx\nbaseurl=%s/rpm\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=1\ngpgkey=%s/arx-archive-keyring.asc' "$REPO" "$REPO")
  have=$(sed 's/[[:space:]]*$//' "$R$REPOFILE" | grep -v '^$') || have=""
  [ "$have" = "$want" ]
}
# La caché de dnf del repositorio de Arx, con el llavero de repo_gpgcheck de la llave de antes: con otra llave u otro
# arx.repo y esa caché, dnf --refresh da «Bad GPG signature» (O-N2). Se rehace sola en la siguiente llamada.
clear_dnf_cache() {
  for d in "$R"/var/cache/dnf/arx-* "$R"/var/cache/libdnf5/arx-*; do
    if [ -d "$d" ] && [ ! -L "$d" ]; then rm -rf "$d"; fi
  done
}
repo_configured() {
  if [ "$KIND" = deb ]; then [ -f "$R$SOURCES" ]; else [ -f "$R$REPOFILE" ]; fi || [ -n "$(foreign_sources)" ]
}

put() {   # put SRC DEST: DEST (de sistema) con el contenido de SRC, si es distinto; se apunta para poder deshacerlo
  dest="$R$2"
  same "$1" "$dest" && return 0
  mkdir -p "$(dirname "$dest")"
  if [ -f "$dest" ]; then cp -p "$dest" "$TMP/bak.$(echo "$2" | tr / _)"; fi
  cp "$1" "$dest.arx-new" || return 1
  chmod 0644 "$dest.arx-new" || return 1
  mv -f "$dest.arx-new" "$dest" || return 1
  WROTE="$WROTE $2"
}
undo() {  # lo que escribió put, como estaba
  for f in $WROTE; do
    b="$TMP/bak.$(echo "$f" | tr / _)"
    if [ -f "$b" ]; then cp -p "$b" "$R$f"; else rm -f "$R$f"; fi
  done
  WROTE=""
}
fail_repo() {  # fail_repo MENSAJE [REGISTRO]
  undo
  cat "${2:-$LOG}" >&2
  echo "✗ $1"
  echo "  Nothing was installed and the repository files were taken back out. Without the repository:  sudo ARX_FROM=release sh install.sh"
  exit 1
}

release_package() {  # descarga y verifica el paquete de la release; deja PKG
  PKG="$TMP/$ASSET"
  URL="${URL:-$ARX_RELEASES/$ASSET}"
  SUMS_URL="${URL%/*}/SHA256SUMS"
  echo "Downloading Arx from $URL …"
  fetch "$URL" "$PKG" || die "could not download $URL"
  fetch "$SUMS_URL" "$TMP/SHA256SUMS" || die "could not download $SUMS_URL"
  fetch "$SUMS_URL.asc" "$TMP/SHA256SUMS.asc" || die "could not download $SUMS_URL.asc (a release before 0.1.2 has no signature: NOT installing)"
  rc=0; verify "$TMP/SHA256SUMS.asc" "$TMP/SHA256SUMS" || rc=$?
  SIGNED=0
  if [ "$rc" = 0 ]; then
    SIGNED=1
  elif [ "$rc" = 2 ] && [ "$KIND" = deb ]; then
    die "sqv or gpgv is needed to verify the download (apt-get install gpgv), or install from the signed repository: unset ARX_FROM and ARX_DEB_URL. NOT installing."
  elif [ "$rc" != 2 ]; then
    cat "$LOG" >&2
    die "SHA256SUMS is not signed by Arx's key (the output of the check is above). NOT installing."
  fi
  WANT="$(awk -v a="$ASSET" '$2 == a || $2 == "*" a {print $1}' "$TMP/SHA256SUMS")"
  GOT="$(sha256sum "$PKG" | cut -d' ' -f1)"
  if [ -z "$WANT" ] || [ "$WANT" != "$GOT" ]; then
    die "The package SHA-256 does not match the published one. NOT installing."
  fi
  if [ "$KIND" = rpm ]; then
    # El .rpm lleva su propia firma: rpmkeys la comprueba con la llave de Arx (la de rpm) en una base aparte (la del
    # sistema no se toca). _pkgverify_level signature: sin él, rpm 4.x da por bueno un paquete SIN firma.
    mkdir -p "$TMP/rpmdb"
    if ! rpmkeys --dbpath "$TMP/rpmdb" --import "$TMP/RPM-GPG-KEY-arx" >>"$LOG" 2>&1 \
       || ! rpmkeys --dbpath "$TMP/rpmdb" --define '_pkgverify_level signature' --checksig "$PKG" >>"$LOG" 2>&1; then
      cat "$LOG" >&2
      die "The .rpm is not signed by Arx's key (the output of rpmkeys is above). NOT installing."
    fi
    SIGNED=1
  fi
  [ "$SIGNED" = 1 ] || die "nothing could verify the download. NOT installing."
  # Nunca hacia atrás (S-H7): quien pueda marcar como «latest» una versión vieja y vulnerable no la instala aquí. Bajar
  # de versión es una decisión: sudo arx authorize-upgrade --to <versión> y el paquete a mano.
  NEWV=$(package_version "$PKG") || NEWV=""
  if [ -n "$BEFORE" ] && [ -n "$NEWV" ] && older "$NEWV" "$BEFORE"; then
    die "The release offers Arx $NEWV, older than the installed $BEFORE. NOT installing."
  fi
  if [ -n "$NEWV" ] && below_min "$NEWV"; then
    die "The release offers Arx $NEWV, older than this installer ($ARX_MIN_VERSION). NOT installing. For an older version, use the install.sh of its release."
  fi
  echo "✓ Signed by Arx's key and intact (sha256 $GOT)"
}

setup_apt() {
  export DEBIAN_FRONTEND=noninteractive
  # apt habla HTTPS con las autoridades del sistema; una imagen mínima puede no traerlas
  case "$REPO" in https://*)
    if [ ! -s "$R/etc/ssl/certs/ca-certificates.crt" ]; then
      { apt-get update -qq -o DPkg::Lock::Timeout=120 && apt-get install -y -qq -o DPkg::Lock::Timeout=120 ca-certificates; } >>"$LOG" 2>&1 \
        || fail_repo "ca-certificates could not be installed (the output of apt is above)."
    fi ;;
  esac
  cat > "$TMP/arx.sources" <<EOF
$MARK (written by install.sh). Signed-By: only Arx's key can sign what apt takes from here.
Types: deb
URIs: $REPO/apt
Suites: stable
Components: main
Signed-By: $KEYRING
EOF
  # arx, de aquí (990: por encima de otra fuente que ofreciera un «arx» y por debajo de 1000, nunca hacia atrás); el
  # resto de este origen, 100: nunca sustituye un paquete de la distribución (S-H9)
  cat > "$TMP/arx.pref" <<EOF
# Arx: arx comes from Arx's repository; nothing else from it replaces a package of your distribution.
Package: arx
Pin: origin $HOST
Pin-Priority: 990

Package: *
Pin: origin $HOST
Pin-Priority: 100
EOF
  put "$TMP/arx-archive-keyring.gpg" "$KEYRING"
  put "$TMP/arx.sources" "$SOURCES"
  put "$TMP/arx.pref" "$PREF"
  # Solo la fuente de Arx, con su propio registro: una W: de otro repositorio no la tumba (O-H13). apt no siempre sale
  # con error si una firma no verifica (con listas de antes, avisa y sigue: comprobado), así que cuenta también
  # cualquier E:/W:/Err. LC_ALL=C: lo que se lee de apt no depende del idioma del servidor.
  ALOG="$TMP/apt-arx.log"
  rc=0
  LC_ALL=C apt-get update -o DPkg::Lock::Timeout=120 -o Dir::Etc::SourceList="$SOURCES" -o Dir::Etc::SourceParts=/nonexistent \
    -o APT::Get::List-Cleanup=0 >"$ALOG" 2>&1 || rc=$?
  if [ "$rc" != 0 ] || grep -qE '^(E|W|Err):' "$ALOG"; then
    fail_repo "apt could not verify Arx's repository with Arx's key (the output of apt is above)." "$ALOG"
  fi
  LC_ALL=C apt-cache policy arx > "$TMP/policy" 2>&1 || fail_repo "apt-cache could not read Arx's repository." "$TMP/policy"
  grep -q 'Candidate: [0-9]' "$TMP/policy" || fail_repo "Arx's repository answered, but it has no arx package for this system." "$TMP/policy"
}

setup_dnf() {
  cat > "$TMP/arx.repo" <<EOF
$MARK (written by install.sh). The key is a local file: never downloaded from where the packages come from.
[arx]
name=Arx
baseurl=$REPO/rpm
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=file://$RPMKEY
includepkgs=arx
priority=10
metadata_expire=6h
skip_if_unavailable=1
EOF
  if pages_repo; then
    echo "  $REPOFILE comes from the site and takes Arx's key from it: switching it to the local key file (it is put back if dnf cannot use it)."
  fi
  before=$WROTE
  put "$TMP/RPM-GPG-KEY-arx" "$RPMKEY"
  put "$TMP/arx.repo" "$REPOFILE"
  if [ "$WROTE" != "$before" ]; then clear_dnf_cache; fi
}

main() {
  if [ "$(id -u)" != "0" ]; then
    echo "Arx installs as root:  sudo sh install.sh"
    exit 1
  fi
  if command -v dpkg >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
    KIND=deb ASSET=arx_all.deb LOCAL="${ARX_DEB_PATH:-}" URL="${ARX_DEB_URL:-}"
    # Lo que pide el paquete (python3 >= 3.10), dicho antes de tocar nada y no como una dependencia que apt no resuelve
    pyv=$(dpkg-query -W -f='${Version}' python3 2>/dev/null) || pyv=""
    case "$pyv" in
      2.*|3.[0-9]|3.[0-9][!0-9]*) die "Arx needs Python 3.10 or newer and this system has $pyv: use Debian 12, Ubuntu 22.04 or newer. Nothing was changed." ;;
    esac
  elif command -v dnf >/dev/null 2>&1; then
    KIND=rpm ASSET=arx.noarch.rpm LOCAL="${ARX_RPM_PATH:-}" URL="${ARX_RPM_URL:-}"
  else
    echo "This installer is for Debian/Ubuntu (apt) and the RHEL family: RHEL, Rocky, AlmaLinux, Fedora, Amazon Linux (dnf)."
    echo "On other systems: download arx.pyz and run it with python3 (>= 3.10)."
    exit 1
  fi

  REPO="${ARX_REPO_URL:-$ARX_REPO_DEFAULT}"
  REPO="${REPO%/}"
  case "$REPO" in
    *[!A-Za-z0-9._~:/%-]*) die "ARX_REPO_URL has characters that do not belong in a URL: $REPO" ;;
    https://?*) ;;
    http://?*) [ "${ARX_REPO_INSECURE_URL:-}" = 1 ] || die "ARX_REPO_URL must be https://" ;;
    *) die "ARX_REPO_URL must be https://" ;;
  esac
  HOST=${REPO#*://}; HOST=${HOST%%/*}; HOST=${HOST%%:*}

  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT
  LOG="$TMP/install.log"
  : > "$LOG"

  # ── la llave: armada y binaria (apt, gpgv, sqv) y la de rpm ──
  arx_key > "$TMP/arx-archive-keyring.asc"
  arx_rpm_key > "$TMP/RPM-GPG-KEY-arx"
  dearmor "$TMP/arx-archive-keyring.asc" "$TMP/arx-archive-keyring.gpg" && dearmor "$TMP/RPM-GPG-KEY-arx" "$TMP/rpm.gpg" \
    && [ -n "$ARX_KEY_FPRS" ] || die "the key inside this installer is damaged: download install.sh again"
  chmod 0644 "$TMP/arx-archive-keyring.asc" "$TMP/arx-archive-keyring.gpg" "$TMP/RPM-GPG-KEY-arx"

  BEFORE=$(installed_version) || BEFORE=""
  HINT=""
  if [ -n "$LOCAL" ]; then
    MODE=local
  elif [ -n "$URL" ]; then
    MODE=release
  else
    case "${ARX_FROM:-}" in
      repo|release) MODE=$ARX_FROM ;;
      "")
        MODE=repo
        # Un Arx ya instalado sin el repositorio: se actualiza igual de verificado desde la release, sin añadir una
        # fuente de paquetes que el propio Arx avisaría como crítica. Pasarse al repositorio es una decisión.
        if [ -n "$BEFORE" ] && ! repo_configured; then MODE=release; HINT=1; fi ;;
      *) die "ARX_FROM must be repo or release" ;;
    esac
  fi

  if [ "$MODE" = release ]; then
    release_package
  elif [ "$MODE" = local ]; then
    PKG="$LOCAL"
    [ -f "$PKG" ] || die "ARX_$(echo "$KIND" | tr a-z A-Z)_PATH does not point to a file: $PKG"
    echo "⚠ Installing a local package as given: it is not verified ($PKG)."
  else
    other=$(foreign_sources) || other=""
    if [ -n "$other" ]; then
      if [ "$KIND" = deb ]; then how="sudo apt-get update && sudo apt-get install arx"; else how="sudo dnf --refresh install arx"; fi
      die "Arx's repository is already configured in: $(echo "$other" | tr '\n' ' ')— install or update Arx with:  $how  (or remove that file and run install.sh again)"
    fi
    echo "Setting up Arx's signed repository ($REPO) …"
    if [ "$KIND" = deb ]; then setup_apt; DEB=arx; else setup_dnf; PKG=arx; fi
    echo "✓ Repository set up: apt or dnf verify every download with Arx's key"
  fi

  echo "Installing…"
  if [ "$KIND" = rpm ]; then
    # dnf trae las dependencias (audit, un python3 ≥ 3.10: en EL9, python3.11) y verifica el paquete en un paso. Desde
    # el repositorio: metadatos al día (--refresh: si no, con lo de la caché decía «instalado» sin cambiar nada, O-H2)
    # y sin saltarse un repositorio que no responde (skip_if_unavailable es para el día a día, no para esto).
    if [ "$MODE" = repo ]; then
      sub=install; [ -n "$BEFORE" ] && sub=upgrade
      if ! dnf -y -q --refresh --setopt=arx.skip_if_unavailable=0 "$sub" "$PKG" >>"$LOG" 2>&1; then
        fail_repo "Arx could not be installed from its repository (the output of dnf is above)."
      fi
    elif ! dnf -y -q install "$PKG" >>"$LOG" 2>&1; then
      cat "$LOG" >&2
      echo "✗ Arx could not be installed (the output of dnf is above)." >&2
      exit 1
    fi
  fi
  # Las dependencias (python3, auditd) y el paquete, en un solo paso de apt. Su salida y la del postinst (que ya
  # trae su propio mensaje de pasos) van a un registro que solo se enseña si algo falla: un único mensaje final.
  # apt toma el .deb de un directorio que su usuario de descarga puede leer (si no, avisa de que lo hace como root)
  # y solo trata de «fichero» lo que empieza por «/» o «./». Desde el repositorio, DEB es el nombre del paquete.
  if [ "$KIND" = deb ]; then
    if [ "$MODE" != repo ]; then
      DEB="$PKG"
      chmod 755 "$TMP"
      [ "$DEB" = "$TMP/arx.deb" ] || cp "$DEB" "$TMP/arx.deb"
      DEB="$TMP/arx.deb"
      chmod 644 "$DEB"
    fi
    # DEBIAN_FRONTEND: sin preguntas. NEEDRESTART_MODE=l: instalar Arx no reinicia servicios que no son suyos.
    # DPkg::Lock::Timeout: en una máquina recién creada, cloud-init o unattended-upgrades pueden tener el cerrojo.
    export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
    have() { [ "$(dpkg-query -W -f='${Status}' "$1" 2>/dev/null)" = "install ok installed" ]; }
    if ! have python3 || ! have auditd; then
      apt-get update -qq -o DPkg::Lock::Timeout=120 >>"$LOG" 2>&1 || true  # sin lista de paquetes apt no resuelve las dependencias
    fi
    if ! apt-get install -y -qq -o DPkg::Lock::Timeout=120 "$DEB" >>"$LOG" 2>&1; then
      [ "$MODE" = repo ] && fail_repo "Arx could not be installed from its repository (the output of apt is above)."
      cat "$LOG" >&2
      echo "✗ Arx could not be installed (the output of apt is above)." >&2
      exit 1
    fi
  fi
  AFTER=$(installed_version) || AFTER=""

  # auditd viene siempre con Arx: sin él no hay avisos de ficheros de identidad, señuelos ni lecturas
  # denegadas. En un contenedor el núcleo no deja arrancarlo; se avisa, no se aborta.
  if [ -d /run/systemd/system ] && ! systemctl is-active --quiet auditd 2>/dev/null; then
    systemctl enable --now auditd >/dev/null 2>&1 || \
      echo "⚠ auditd is installed but not running (systemctl status auditd): Arx's identity-file, honeytoken and denied-open alerts stay off until it runs."
  fi

  if [ -n "$HINT" ]; then
    echo "  Updated from the release. To take updates from the signed repository with apt or dnf instead:"
    echo "    sudo ARX_FROM=repo sh install.sh   (Arx reports the new repository once: it is this one)"
  fi

  # Sin cambio de versión no se dice «instalado» (O-H2).
  if [ -n "$BEFORE" ] && [ "$BEFORE" = "$AFTER" ]; then
    echo "✓ Arx $AFTER is already the latest version: nothing changed."
    return 0
  fi

  # Programa de mejora: se pregunta una sola vez y solo con una terminal delante. Sin respuesta, no se envía nada.
  arx telemetry ask || true

  cat <<'MSG'

✓ Arx installed. To put it on guard:
  sudo arx setup            # language, your account (passphrase and authenticator app), AI model, license
  sudo arx recon            # map the server
  sudo arx learn            # learn what is normal (repeat over a few days)
  sudo arx learn --seal     # seal the baseline
  sudo arx service install  # 24/7 defense in observe mode (systemd)
  sudo arx notify test      # check that alerts reach you

  sudo arx shell            # interactive console (colored prompt, history, Tab)
  man arx                   # the full manual
MSG
}

main "$@"
