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
#         only) and /etc/apt/preferences.d/arx.pref (nothing from Arx's repository replaces a package of your system)
#   dnf   /etc/pki/rpm-gpg/RPM-GPG-KEY-arx and /etc/yum.repos.d/arx.repo (gpgcheck and repo_gpgcheck; the key is that
#         local file, never downloaded)
# If apt or dnf cannot verify the repository, nothing is installed and those files are taken back out.
#
# Variables:
#   ARX_FROM       repo (default) or release: the package of the latest GitHub release instead, installed only after
#                  its SHA256SUMS.asc verifies with the key above (gpgv or sqv) and, for the .rpm, its own signature
#                  (rpmkeys). On a server where Arx is already installed without the repository, release is the
#                  default (adding a repository there is something Arx itself reports).
#   ARX_REPO_URL   a mirror of the repository (https://; default https://mperez90.github.io/Arx)
#   ARX_DEB_URL    URL of the .deb, verified the same way (SHA256SUMS and SHA256SUMS.asc next to it)
#   ARX_RPM_URL    the same for the .rpm
#   ARX_DEB_PATH   a local .deb (offline or testing): installed as given, NOT verified
#   ARX_RPM_PATH   the same for a local .rpm
set -eu

ARX_REPO_DEFAULT=https://mperez90.github.io/Arx
ARX_RELEASES=https://github.com/mperez90/Arx/releases/latest/download

# La llave de los repositorios de Arx (packaging/arx-archive-keyring.asc, puesta aquí por packaging/pgp.py sync): la
# raíz de confianza de este instalador (revisión 0.1.2, 05-A1). Lo que se descarga se cree solo si ella lo verifica.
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

if [ "$(id -u)" != "0" ]; then
  echo "Arx installs as root:  sudo sh install.sh"
  exit 1
fi

# ARX_SYSROOT: solo para las pruebas (tests/test_install_sh.py): un prefijo para los ficheros de sistema que se leen o
# escriben aquí. Lo que dicen esos ficheros (Signed-By, gpgkey) son siempre las rutas reales.
R="${ARX_SYSROOT:-}"
KEYRING=/usr/share/keyrings/arx-archive-keyring.gpg
SOURCES=/etc/apt/sources.list.d/arx.sources
PREF=/etc/apt/preferences.d/arx.pref
RPMKEY=/etc/pki/rpm-gpg/RPM-GPG-KEY-arx
REPOFILE=/etc/yum.repos.d/arx.repo

if command -v dpkg >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
  KIND=deb ASSET=arx_all.deb LOCAL="${ARX_DEB_PATH:-}" URL="${ARX_DEB_URL:-}"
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
  *[!A-Za-z0-9._~:/%-]*) echo "✗ ARX_REPO_URL has characters that do not belong in a URL: $REPO"; exit 1 ;;
  https://?*) ;;
  http://?*) [ "${ARX_REPO_INSECURE_URL:-}" = 1 ] || { echo "✗ ARX_REPO_URL must be https://"; exit 1; } ;;
  *) echo "✗ ARX_REPO_URL must be https://"; exit 1 ;;
esac
HOST=${REPO#*://}; HOST=${HOST%%/*}; HOST=${HOST%%:*}

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
LOG="$TMP/install.log"
: > "$LOG"

die() { echo "✗ $*"; exit 1; }
same() { [ -f "$1" ] && [ -f "$2" ] && [ "$(sha256sum < "$1")" = "$(sha256sum < "$2")" ]; }

# ── la llave: armada (dnf, rpmkeys) y binaria (apt, gpgv, sqv) ──
arx_key > "$TMP/arx-archive-keyring.asc"
# el cuerpo base64 de la armadura, sin las cabeceras ni la línea de la suma (=XXXX)
awk '/^-----BEGIN PGP PUBLIC KEY BLOCK-----$/ {blk = 1; body = 0; next}
     /^-----END PGP PUBLIC KEY BLOCK-----$/ {blk = 0; next}
     blk && !body {if ($0 == "") body = 1; next}
     blk && body && !/^=/ {print}' "$TMP/arx-archive-keyring.asc" | base64 -d > "$TMP/arx-archive-keyring.gpg" 2>/dev/null \
  || die "the key inside this installer is damaged: download install.sh again"
case "$(od -An -tx1 -N1 "$TMP/arx-archive-keyring.gpg" | tr -dc '0-9a-f')" in
  99|c6) ;;   # un paquete de llave pública (formato antiguo o nuevo)
  *) die "the key inside this installer is damaged: download install.sh again" ;;
esac
chmod 0644 "$TMP/arx-archive-keyring.asc" "$TMP/arx-archive-keyring.gpg"

installed() {
  if [ "$KIND" = deb ]; then [ "$(dpkg-query -W -f='${Status}' arx 2>/dev/null)" = "install ok installed" ]
  else rpm -q arx >/dev/null 2>&1; fi
}
repo_configured() {   # el repositorio de Arx ya está en la configuración de apt o dnf (por install.sh o a mano)
  if [ "$KIND" = deb ]; then
    [ -f "$R$SOURCES" ] || grep -qsF "$HOST" "$R/etc/apt/sources.list" "$R"/etc/apt/sources.list.d/*.list "$R"/etc/apt/sources.list.d/*.sources
  else
    [ -f "$R$REPOFILE" ] || grep -qsF "$HOST" "$R"/etc/yum.repos.d/*.repo
  fi
}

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
      # Un Arx ya instalado sin el repositorio: se actualiza igual de verificado desde la release, sin añadir una fuente
      # de paquetes que el propio Arx avisaría como crítica. Pasarse al repositorio es una decisión: ARX_FROM=repo.
      if installed && ! repo_configured; then MODE=release; HINT=1; fi ;;
    *) die "ARX_FROM must be repo or release" ;;
  esac
fi

fetch() {
  if command -v curl >/dev/null 2>&1; then curl -fsSL "$1" -o "$2"
  elif command -v wget >/dev/null 2>&1; then wget -qO "$2" "$1"
  else echo "curl or wget is needed to download (or install from the signed repository: ARX_FROM=repo)."; exit 1; fi
}

# verify SIG DATA: 0 si la firma es de la llave de Arx; 2 si no hay con qué comprobarla (gpgv, o sqv en Debian 13)
verify() {
  if command -v gpgv >/dev/null 2>&1; then
    mkdir -p "$TMP/gpgv" && chmod 700 "$TMP/gpgv"   # sin el llavero por defecto de root: solo la llave de Arx
    gpgv --homedir "$TMP/gpgv" --keyring "$TMP/arx-archive-keyring.gpg" "$1" "$2" >>"$LOG" 2>&1
  elif command -v sqv >/dev/null 2>&1; then
    sqv --keyring "$TMP/arx-archive-keyring.gpg" "$1" "$2" >>"$LOG" 2>&1
  else
    return 2
  fi
}

# ── release: el paquete de la release, verificado antes de tocar nada ──
if [ "$MODE" = release ]; then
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
    die "gpgv or sqv is needed to verify the download (apt-get install gpgv), or install from the signed repository: unset ARX_FROM and ARX_DEB_URL. NOT installing."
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
    # El .rpm lleva su propia firma: rpmkeys la comprueba con la llave de Arx en una base de rpm aparte (la del sistema
    # no se toca). _pkgverify_level signature: sin él, rpm 4.x da por bueno un paquete SIN firma.
    mkdir -p "$TMP/rpmdb"
    if ! rpmkeys --dbpath "$TMP/rpmdb" --import "$TMP/arx-archive-keyring.asc" >>"$LOG" 2>&1 \
       || ! rpmkeys --dbpath "$TMP/rpmdb" --define '_pkgverify_level signature' --checksig "$PKG" >>"$LOG" 2>&1; then
      cat "$LOG" >&2
      die "The .rpm is not signed by Arx's key (the output of rpmkeys is above). NOT installing."
    fi
    SIGNED=1
  fi
  [ "$SIGNED" = 1 ] || die "nothing could verify the download. NOT installing."
  echo "✓ Signed by Arx's key and intact (sha256 $GOT)"
elif [ "$MODE" = local ]; then
  PKG="$LOCAL"
  [ -f "$PKG" ] || die "ARX_$(echo "$KIND" | tr a-z A-Z)_PATH does not point to a file: $PKG"
  echo "⚠ Installing a local package as given: it is not verified ($PKG)."
fi

# ── repo: el repositorio firmado; apt y dnf verifican cada descarga ──
WROTE=""
put() {   # put SRC DEST: DEST (de sistema) con el contenido de SRC, si es distinto; se apunta para poder deshacerlo
  dest="$R$2"
  same "$1" "$dest" && return 0
  mkdir -p "$(dirname "$dest")"
  if [ -f "$dest" ]; then cp -p "$dest" "$TMP/bak.$(echo "$2" | tr / _)"; fi
  cp "$1" "$dest.arx-new" && chmod 0644 "$dest.arx-new" && mv -f "$dest.arx-new" "$dest"
  WROTE="$WROTE $2"
}
undo() {  # lo que escribió put, como estaba
  for f in $WROTE; do
    b="$TMP/bak.$(echo "$f" | tr / _)"
    if [ -f "$b" ]; then cp -p "$b" "$R$f"; else rm -f "$R$f"; fi
  done
  WROTE=""
}
fail_repo() {
  undo
  cat "$LOG" >&2
  echo "✗ $1"
  echo "  Nothing was installed and the repository files were taken back out. Without the repository:  sudo ARX_FROM=release sh install.sh"
  exit 1
}

if [ "$MODE" = repo ]; then
  echo "Setting up Arx's signed repository ($REPO) …"
  if [ "$KIND" = deb ]; then
    export DEBIAN_FRONTEND=noninteractive
    # apt habla HTTPS con las autoridades del sistema; una imagen mínima puede no traerlas
    case "$REPO" in https://*)
      if [ ! -s "$R/etc/ssl/certs/ca-certificates.crt" ]; then
        { apt-get update -qq -o DPkg::Lock::Timeout=120 && apt-get install -y -qq -o DPkg::Lock::Timeout=120 ca-certificates; } >>"$LOG" 2>&1 \
          || fail_repo "ca-certificates could not be installed (the output of apt is above)."
      fi ;;
    esac
    cat > "$TMP/arx.sources" <<EOF
# Arx: signed repository (written by install.sh). Signed-By: only Arx's key can sign what apt takes from here.
Types: deb
URIs: $REPO/apt
Suites: stable
Components: main
Signed-By: $KEYRING
EOF
    cat > "$TMP/arx.pref" <<EOF
# Arx: nothing from this origin replaces a package of your distribution (Debian Wiki, DebianRepository/UseThirdParty).
Package: *
Pin: origin $HOST
Pin-Priority: 100
EOF
    put "$TMP/arx-archive-keyring.gpg" "$KEYRING"
    put "$TMP/arx.sources" "$SOURCES"
    put "$TMP/arx.pref" "$PREF"
    # Solo la fuente de Arx: su resultado no se mezcla con el de otros repositorios. apt no siempre sale con error si
    # una firma no verifica (con listas de antes, avisa y sigue: comprobado), así que cuenta también cualquier E:/W:/Err.
    # LC_ALL=C: lo que se lee de apt no puede depender del idioma del servidor («Candidate:» es «Candidato:» en español).
    rc=0
    LC_ALL=C apt-get update -o DPkg::Lock::Timeout=120 -o Dir::Etc::SourceList="$SOURCES" -o Dir::Etc::SourceParts=/nonexistent \
      -o APT::Get::List-Cleanup=0 >>"$LOG" 2>&1 || rc=$?
    if [ "$rc" != 0 ] || grep -qE '^(E|W|Err):' "$LOG"; then
      fail_repo "apt could not verify Arx's repository with Arx's key (the output of apt is above)."
    fi
    LC_ALL=C apt-cache policy arx 2>/dev/null | grep -q 'Candidate: [0-9]' \
      || fail_repo "Arx's repository answered, but it has no arx package for this system."
    DEB=arx
  else
    cat > "$TMP/arx.repo" <<EOF
# Arx: signed repository (written by install.sh). The key is a local file: never downloaded from where the packages come from.
[arx]
name=Arx
baseurl=$REPO/rpm
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=file://$RPMKEY
metadata_expire=6h
skip_if_unavailable=1
EOF
    put "$TMP/arx-archive-keyring.asc" "$RPMKEY"
    put "$TMP/arx.repo" "$REPOFILE"
    PKG=arx
  fi
  echo "✓ Repository set up: apt or dnf verify every download with Arx's key"
fi

echo "Installing…"
if [ "$KIND" = rpm ]; then
  # dnf trae las dependencias (audit, un python3 ≥ 3.10: en EL9, python3.11) y verifica el paquete en un paso. Desde el
  # repositorio: sin saltarse un repositorio que no responde (skip_if_unavailable es para el día a día, no para esto).
  if [ "$MODE" = repo ]; then
    sub=install; installed && sub=upgrade
    if ! dnf -y -q --setopt=arx.skip_if_unavailable=0 "$sub" "$PKG" >>"$LOG" 2>&1; then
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

# Programa de mejora: se pregunta una sola vez y solo con una terminal delante. Sin respuesta, no se envía nada.
arx telemetry ask || true

cat <<'MSG'

✓ Arx installed. To put it on guard:
  sudo arx setup            # language, LLM model, authorization word, license
  sudo arx recon            # map the server
  sudo arx learn            # learn what is normal (repeat over a few days)
  sudo arx learn --seal     # seal the baseline
  sudo arx service install  # 24/7 defense in observe mode (systemd)
  sudo arx notify test      # check that alerts reach you

  sudo arx shell            # interactive console (colored prompt, history, Tab)
  man arx                   # the full manual
MSG
