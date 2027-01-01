#!/usr/bin/env bash
# Construye el paquete .deb de Arx Core.
#
# Requiere dpkg-deb (viene en Ubuntu/Debian y en cualquier runner de CI Ubuntu).
# En macOS/otros: genera el árbol del paquete para inspección y avisa que el
# empaquetado final necesita dpkg-deb — no lo finge.
#
#   packaging/build-deb.sh [version]
#
# Instala:
#   /usr/lib/arx/arx.pyz      el agente (zipapp de un fichero; packaging/build-pyz.py, o ARX_PYZ si ya está hecho)
#   /usr/bin/arx              wrapper de consola
#   /usr/lib/arx/keys/        la llave de los repositorios (para renovar la de /usr/share/keyrings en una rotación)
#
# Reproducible (revisión 0.1.2, 05-A7): mismo código y mismo SOURCE_DATE_EPOCH (por defecto, la fecha del último
# commit) → el mismo .deb byte a byte: fechas fijadas, permisos y propietarios fijos, compresión explícita.
# El unit de systemd NO va en el paquete: lo gestiona `arx service install`
# (única fuente de verdad), tras setup + baseline sellada.
set -euo pipefail
umask 022

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$ROOT" log -1 --format=%ct 2>/dev/null || echo 315532800)}"
# ARX_KEYRING_ASC: solo para los labs (lab/chain-lab.sh: paquetes con la llave del lab, revisión O-H12)
KEYRING_ASC="${ARX_KEYRING_ASC:-$ROOT/packaging/arx-archive-keyring.asc}"
VERSION="${1:-$(python3 -c "import sys; sys.path.insert(0, '$ROOT/src'); import arx; print(arx.__version__)" 2>/dev/null || echo 0.0.1)}"
PYVER="$VERSION"
# 0.0.9rc1 (Python) → 0.0.9~rc1 (Debian): una candidata se ordena antes que su versión final
VERSION="$(printf '%s' "$VERSION" | sed -E 's/(a|b|rc)([0-9]+)$/~\1\2/')"
MAINTAINER="${ARX_MAINTAINER:-Advanced Systems Laboratories <mperez90@users.noreply.github.com>}"
STAGE="$(mktemp -d)"
PKG="$STAGE/pkg"
trap 'rm -rf "$STAGE"' EXIT

# 1) zipapp: el mismo arx.pyz en el .deb, el .rpm, el snap y la release (05-A7)
if [ -n "${ARX_PYZ:-}" ]; then
  cp "$ARX_PYZ" "$STAGE/arx.pyz"
else
  python3 "$ROOT/packaging/build-pyz.py" "$STAGE/arx.pyz"
fi

# 2) árbol del paquete
mkdir -p "$PKG/DEBIAN" "$PKG/usr/lib/arx" "$PKG/usr/bin" "$PKG/usr/share/man/man1"
cp "$STAGE/arx.pyz" "$PKG/usr/lib/arx/arx.pyz"
chmod 0644 "$PKG/usr/lib/arx/arx.pyz"
gzip -9n -c "$ROOT/packaging/arx.1" > "$PKG/usr/share/man/man1/arx.1.gz"  # `man arx`
# 05-A2: la llave de los repositorios viaja con el paquete (como debian-archive-keyring): el postinst renueva con ella
# la de /usr/share/keyrings si install.sh configuró el repositorio, y así una rotación llega a los clientes con una
# actualización firmada por la llave que ya tienen.
mkdir -p "$PKG/usr/lib/arx/keys"
python3 "$ROOT/packaging/pgp.py" dearmor "$KEYRING_ASC" "$PKG/usr/lib/arx/keys/arx-archive-keyring.gpg"
install -m 0644 "$KEYRING_ASC" "$PKG/usr/lib/arx/keys/arx-archive-keyring.asc"
install -m 0644 "$ROOT/packaging/retired-keys.txt" "$PKG/usr/lib/arx/keys/retired-fingerprints"
install -m 0644 "$ROOT/packaging/maintainers.allowed" "$PKG/usr/lib/arx/keys/maintainers"   # L3-4 (relsig)
# revisión A5: si las llaves cambian, la rotación firmada por una de las anteriores viaja con ellas (sin ella, el Arx
# instalado sigue exigiendo las que fijó y avisa en crítico)
[ -f "$ROOT/packaging/maintainers.allowed.sig" ] && \
  install -m 0644 "$ROOT/packaging/maintainers.allowed.sig" "$PKG/usr/lib/arx/keys/maintainers.sig"

cat > "$PKG/usr/bin/arx" <<'EOF'
#!/bin/sh
exec /usr/bin/env python3 /usr/lib/arx/arx.pyz "$@"
EOF
chmod 0755 "$PKG/usr/bin/arx"

# rc14: el gancho de dpkg que no deja instalar un Arx ANTERIOR sin permiso (ni siquiera uno que no sabe de permisos).
# La configuración no es un conffile: se va con el paquete, y si el script falta, la línea no estorba.
# Lleva escrito si este paquete trae llaves de mantenedor (MAINTAINER_KEYS), sin depender después de otro fichero.
KEYS=0
grep -qE '^[[:space:]]*(sk-|ssh-|ecdsa-)' "$ROOT/packaging/maintainers.allowed" && KEYS=1
sed "s/^MAINTAINER_KEYS=.*/MAINTAINER_KEYS=$KEYS/" "$ROOT/packaging/dpkg-guard" > "$PKG/usr/lib/arx/dpkg-guard"
grep -qx "MAINTAINER_KEYS=$KEYS" "$PKG/usr/lib/arx/dpkg-guard" || { echo "dpkg-guard: MAINTAINER_KEYS" >&2; exit 1; }
chmod 0755 "$PKG/usr/lib/arx/dpkg-guard"
mkdir -p "$PKG/etc/dpkg/dpkg.cfg.d"
printf '%s\n' "# Arx: no instalar un Arx anterior sin el permiso de una cuenta (arx authorize-upgrade)" \
  "pre-invoke=test ! -x /usr/lib/arx/dpkg-guard || /usr/lib/arx/dpkg-guard" \
  "# Arx: al terminar, el gate ya tiene los usuarios del TPM de ahora (una actualización de systemd)" \
  "post-invoke=test ! -x /usr/bin/arx || ! { test -e /dev/tpmrm0 || test -e /dev/tpm0; } || timeout -k 5 130 /usr/bin/arx protect tpm-sync || true" \
  > "$PKG/etc/dpkg/dpkg.cfg.d/arx"
chmod 0644 "$PKG/etc/dpkg/dpkg.cfg.d/arx"
# needrestart, tras actualizar bibliotecas, reiniciaría los servicios de Arx; con la autoprotección esa parada se niega.
# Arx los vuelve a arrancar él mismo con su actualización (preinst y postinst): needrestart no los toca
mkdir -p "$PKG/etc/needrestart/conf.d"
printf '%s\n' "# Arx: its services restart with Arx's own updates; needrestart leaves them alone (with Arx's" \
  "# self-protection on, a restart from here would be refused)." \
  '$nrconf{override_rc}->{qr(^arx(-[a-z]+)?\.service$)} = 0;' > "$PKG/etc/needrestart/conf.d/50-arx.conf"
chmod 0644 "$PKG/etc/needrestart/conf.d/50-arx.conf"
# 0.1.2: unix_diag (sock_diag de los sockets unix), con lo que el gate sabe quién tiene de verdad el otro extremo de cada
# conexión: se carga en cada arranque antes que systemd-sysctl (así también con kernel.modules_disabled=1; sin eso, el
# propio núcleo lo pide cuando el gate pregunta). Es del paquete: se va con él
mkdir -p "$PKG/usr/lib/modules-load.d"
printf '%s\n' "# Arx: the gate checks who holds the other end of each of its connections (sock_diag of unix sockets)" \
  "unix_diag" > "$PKG/usr/lib/modules-load.d/arx.conf"
chmod 0644 "$PKG/usr/lib/modules-load.d/arx.conf"

# lo que ocupa en KiB, sin depender del sistema de ficheros de quien construye (du cuenta bloques: 05-A7)
INSTALLED_KB="$(python3 -c 'import os,sys; print(sum((os.lstat(os.path.join(d, f)).st_size + 1023) // 1024 for d, _, fs in os.walk(sys.argv[1]) for f in fs) + 1)' "$PKG")"
cat > "$PKG/DEBIAN/control" <<EOF
Package: arx
Version: $VERSION
Section: admin
Priority: optional
Architecture: all
Depends: python3 (>= 3.10), auditd
Recommends: nftables
Maintainer: $MAINTAINER
Installed-Size: $INSTALLED_KB
Description: Arx - autonomous defensive security agent
 Learns your server's normal and contains threats automatically with actions that
 undo themselves. Human-gated for irreversible actions. Python stdlib only.
EOF

cat > "$PKG/DEBIAN/preinst" <<'EOF'
#!/bin/sh
set -e
# 0.1.2 (W3): la instalación de este paquete, para el paso de lo vigilado a la forma estricta (arx migrate-state): esta
# versión, ahora. La quita el postinst
mkdir -p /run/arx 2>/dev/null && printf '%s\n' "@ARX_PY_VERSION@" > /run/arx/package-transaction 2>/dev/null || true
# 0.1.3: un relevo del gate que quedó a medias en otra transacción se lee y su marca se quita siempre aquí: más abajo se
# decide si el gate de ahora espera. Si esto no sigue adelante, se queda como estaba
arx_pending=""; [ ! -f /run/arx/package-gate-follows ] || arx_pending=1
rm -f /run/arx/package-gate-follows
trap 'arx_end=$?; [ "$arx_end" = 0 ] || [ -z "$arx_pending" ] || : > /run/arx/package-gate-follows; exit "$arx_end"' EXIT
# rc14: bajar de versión solo con el permiso de una cuenta (sudo arx authorize-upgrade --to <versión>). Lo comprueba
# el Arx instalado (aún el anterior); uno anterior a 0.1.0 no sabe de permisos. Solo «negado» (3) aborta.
# 05-A10: con un tope de 20 s; si no contesta (124/137), no estorba, salvo con cuentas (S-H3): entonces es «negado».
# O-N1: el permiso solo cuenta para bajar de versión. A una versión mayor no se pregunta: con cuentas, un Arx colgado
# impediría instalar justo la que lo arregla. Si la sonda (--help) tampoco contesta, cuenta como la consulta.
T=""; command -v timeout >/dev/null 2>&1 && T="timeout -k 5 20"
governed() { grep -qs '"accounts_since"' /etc/arx/config.json || grep -qs '"accounts": *{ *"' /etc/arx/accounts.json ||
  grep -qsE '"governs": *true|"accounts_since": *[0-9]' /var/lib/arx/gate-auth.json; }   # también lo que selló el gate
@ARX_RECOVERY_CHECK@
if [ "$1" = "upgrade" ]; then
  rc=0; arx_recovery_check || rc=$?
  if [ "$rc" = 3 ]; then
    echo "arx: nothing was changed: the installed Arx keeps running" >&2
    rm -f /run/arx/package-transaction
    exit 1
  fi
fi
if [ "$1" = "upgrade" ] && [ -x /usr/bin/arx ] && ! { [ -n "$2" ] && dpkg --compare-versions "@ARX_DEB_VERSION@" gt "$2" 2>/dev/null; }; then
  rc=0; $T /usr/bin/arx authorize-upgrade --help >/dev/null 2>&1 || rc=$?
  if [ "$rc" = 0 ]; then
    $T /usr/bin/arx authorize-upgrade --check upgrade --to "@ARX_DEB_VERSION@" || rc=$?
  elif [ "$rc" != 124 ] && [ "$rc" != 137 ]; then
    rc=0      # un Arx anterior a 0.1.0 (no sabe de permisos) o roto: no estorba
  fi
  if [ "$rc" = 124 ] || [ "$rc" = 137 ]; then
    if governed; then echo "arx: the permit check did not answer in 20 s and this server is governed by Arx accounts: refused (fix Arx: systemctl status arx)" >&2; rc=3
    else echo "arx: the upgrade permit check did not answer in 20 s; not blocking" >&2; fi
  fi
  [ "$rc" = 3 ] && exit 1
fi
# Un zipapp no es un ELF: zipimport vuelve a abrir /usr/lib/arx/arx.pyz en cada import perezoso, así que el
# archive no puede cambiar bajo un guardián vivo. Va en el preinst del paquete NUEVO: dpkg lo ejecuta antes de
# unpack en toda actualización, también desde versiones cuyo prerm no paraba nada (≤ 0.0.8), y si falla la
# actualización se aborta (un prerm fallido lo rescata «new-prerm failed-upgrade» y dpkg seguiría).
MARK=/run/arx/package-upgrade-active
@ARX_PKG_STOP@
# 0.1.2: una actualización que Arx no deja seguir no toca nada: se dice por qué (con la orden que la permite) y lo
# instalado sigue en marcha
refuse() {
  echo "$1" >&2
  echo "arx: nothing was changed: the installed Arx keeps running" >&2
  rm -f /run/arx/package-transaction /run/arx/planned-stop
  exit 1
}
if [ "$1" = "upgrade" ] && [ -d /run/systemd/system ]; then
  # El proceso de permisos (arx-gate, 0.1.0) tampoco corre sobre un archive que cambia: el postinst lo vuelve a
  # arrancar con el código nuevo (service refresh-maintenance); un unpack fallido, el postrm abort-upgrade.
  # 0.1.2 (gatefix): un arx-gate anterior a 0.1.2 podía quedarse colgado al pararlo (un hilo en D en
  # fsnotify_destroy_group, y detrás sudo y systemctl) si alguien esperaba su respuesta a una apertura. Desde esas
  # versiones lo para packaging/gate-rescue.py (aquí en base64: el paquete nuevo aún no está en el disco), que contesta
  # por él o, si no puede, mata solo a quien lo retiene y lo anota.
  guard_left=0
  state=$(systemctl show -p ActiveState --value arx.service 2>/dev/null) || state=""
  case "$state" in
    inactive|failed)
      # Parado. Una marca superviviente solo puede venir de una operación de paquete que lo paró y no llegó a
      # arrancarlo (el guardián la borra al arrancar): se conserva para que el postinst lo arranque.
      ;;
    deactivating)
      # Alguien ya lo está parando: se espera a que termine sin cambiar su intención (y que de verdad se haya ido)
      arx_stop_unit arx.service || refuse "arx: arx.service is being stopped but keeps running: nothing was replaced"
      ;;
    "")
      refuse "arx: cannot read the state of arx.service; not replacing Arx under a possibly running daemon"
      ;;
    *)
      # active, activating (también auto-restart), reloading…: ANTES de parar nada, lo que decidirá el
      # guardián (el Arx instalado lo calcula como él). Lo que va a negar no se le pide: sin esperar a systemd
      rc=0; arx_stop_verdict || rc=$?
      [ "$rc" = 3 ] && refuse "arx: Arx does not stop for this package (the reason is above)"
      # parada planeada y marca para volver a arrancar
      mkdir -p /run/arx
      : > "$MARK"
      : > /run/arx/planned-stop
      # B4: la autoprotección niega `systemctl stop` y su drop-in no se quita nunca: arx_stop_unit para la unidad por
      # un conflicto, y el guardián acepta la parada al ver la marca y la transacción (que avala el gate)
      if ! arx_stop_unit arx.service; then
        rm -f "$MARK"
        refuse "arx: Arx's guardian did not stop for this upgrade and keeps running: nothing was replaced"
      fi
      # stop es síncrono: si ExecStopPost no la consumió (auto-restart), no puede tragarse una parada posterior.
      rm -f /run/arx/planned-stop
      guard_left=1
      ;;
  esac
  # El gate, después del guardián: el guardián que se va por esta transacción (la versión firmada, o el permiso de una
  # cuenta) se lo dice al gate, que se va por la misma. Con la autoprotección puesta y sin eso (el guardián no corría),
  # solo con la ventana (arx protect unlock, que quita el drop-in): sin ella no se sustituye Arx bajo un gate en marcha.
  GD=/etc/systemd/system/arx-gate.service.d/50-arx-protect.conf
  if [ -f "$GD" ]; then
    if [ "$guard_left" != 1 ] && [ "$(systemctl show -p ActiveState --value arx-gate.service 2>/dev/null)" = active ]; then
      refuse "arx: Arx's gate is under self-protection; open the window first:  sudo arx protect unlock"
    fi
  fi
  if { [ "$guard_left" = 1 ] && arx_gate_waits "$2"; } || { [ -n "$arx_pending" ] && arx_gate_has_set; }; then
    # a refusal here leaves the package as it was, and the postrm (abort-upgrade) starts what this stopped
    arx_tree_opens || { rm -f /run/arx/package-transaction; exit 1; }
    : > "$ARX_GATE_FOLLOWS"     # lo releva el postinst, con el guardián nuevo ya en marcha
    exit 0
  fi
  arx_gate_settled
  TR=""; command -v timeout >/dev/null 2>&1 && TR="timeout -k 5 200"
  if [ -n "$2" ] && dpkg --compare-versions "$2" lt 0.1.2 2>/dev/null && command -v python3 >/dev/null 2>&1 \
     && $TR python3 -c 'import base64,sys;exec(compile(base64.b64decode(sys.stdin.read()),"arx-gate-rescue","exec"))' <<'ARXRESCUE'
@ARX_GATE_RESCUE@
ARXRESCUE
  then :
  else
    arx_stop_unit arx-gate.service || true
  fi
  if ! arx_unit_gone arx-gate.service; then
    # el gate sigue (negó su parada): nada se sustituye; el guardián que se paró vuelve con el postrm (abort-upgrade)
    echo "arx: Arx's gate did not stop for this upgrade and keeps running: nothing was replaced" >&2
    rm -f /run/arx/package-transaction
    exit 1
  fi
  arx_tree_opens || { rm -f /run/arx/package-transaction; exit 1; }
fi
exit 0
EOF
sed -i.bak -e "s/@ARX_DEB_VERSION@/$VERSION/" -e "s/@ARX_PY_VERSION@/$PYVER/" "$PKG/DEBIAN/preinst"
rm -f "$PKG/DEBIAN/preinst.bak"
# gatefix: el auxiliar que para un arx-gate anterior a 0.1.2, en base64 (líneas de 76: ni $ ni comillas ni %)
# 0.1.2: y lo que para las unidades de Arx sin fiarse del código de `systemctl stop` (packaging/pkg-stop.sh), y lo que
# dice antes de nada si las cuentas van a necesitar sus 12 palabras (packaging/pkg-recovery.sh y tpm-precheck.py)
python3 - "$PKG/DEBIAN/preinst" "$ROOT/packaging" <<'PY'
import base64, os, sys
path, d = sys.argv[1], sys.argv[2]
def b64(name):
    with open(os.path.join(d, name), "rb") as f:
        return base64.encodebytes(f.read()).decode()
def text_of(name):
    with open(os.path.join(d, name), encoding="utf-8") as f:
        return f.read()
recovery = text_of("pkg-recovery.sh")
assert recovery.count("@ARX_TPM_PRECHECK_B64@\n") == 1
recovery = recovery.replace("@ARX_TPM_PRECHECK_B64@\n", b64("tpm-precheck.py"))
with open(path) as f:
    text = f.read()
for mark in ("@ARX_GATE_RESCUE@\n", "@ARX_PKG_STOP@\n", "@ARX_RECOVERY_CHECK@\n"):
    assert text.count(mark) == 1, mark
text = text.replace("@ARX_GATE_RESCUE@\n", b64("gate-rescue.py")).replace("@ARX_PKG_STOP@\n", text_of("pkg-stop.sh"))
with open(path, "w") as f:
    f.write(text.replace("@ARX_RECOVERY_CHECK@\n", recovery))
PY
chmod 0755 "$PKG/DEBIAN/preinst"

cat > "$PKG/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
# 05-A2: si el repositorio firmado de Arx está configurado con el llavero de /usr/share/keyrings (install.sh), se
# renueva con el que trae este paquete: una rotación de la llave llega con una actualización que verificó la anterior.
# Solo si el fichero ya existe (nadie lo pide sin repositorio) y es distinto; atómico.
KR=/usr/share/keyrings/arx-archive-keyring.gpg
if [ -f "$KR" ] && [ -f /usr/lib/arx/keys/arx-archive-keyring.gpg ] && ! cmp -s /usr/lib/arx/keys/arx-archive-keyring.gpg "$KR"; then
  cp /usr/lib/arx/keys/arx-archive-keyring.gpg "$KR.arx-new" && chmod 0644 "$KR.arx-new" && mv -f "$KR.arx-new" "$KR"
fi
MARK=/run/arx/package-upgrade-active
# Relevo de cuentas 0.1.2: dpkg también llama al postinst con «abort-remove» cuando el prerm se niega a quitar Arx (sin
# permiso). Nada se sustituyó, y refresh-maintenance reiniciaba arx-gate: un reinicio sin explicación (aviso alto) y
# unos segundos en los que el gate no contesta, justo cuando el dueño va a pedir el permiso (lab de systemd, 0.1.2).
case "$1" in abort-remove|abort-deconfigure) exit 0 ;; esac
@ARX_PKG_STOP@
# B1: una bajada que se abortó después de que el gate se fuera (el prerm de esta versión lo paró y algo falló después):
# esta versión sigue instalada, y su gate vuelve (refresh-maintenance repone además los drop-ins que faltaran)
if [ "$1" = "abort-upgrade" ] && [ -d /run/systemd/system ] && [ -f /etc/systemd/system/arx-gate.service ]; then
  systemctl start arx-gate.service 2>/dev/null || true
fi
# 0.1.2 (U1): los ficheros que vigila el gate, a la forma que lee el cargador estricto, ANTES de cualquier otra orden
# de la versión nueva (refresh-maintenance ya lee config.json). Lo que no se pueda pasar se dice aquí.
# Tras un cambio deshecho (abort-upgrade) sigue la misma versión, que ya los dejó en su forma: no hay nada que pasar.
if [ -d /etc/arx ] && [ "$1" != abort-upgrade ]; then
  /usr/bin/arx migrate-state || true
fi
# Actualiza el slice. Si el guardián corría, preinst ya lo detuvo antes de reemplazar
# el zipapp; aquí vuelve a arrancar con un único archive coherente.
if [ -d /run/systemd/system ] && [ -f /etc/systemd/system/arx.service ]; then
  # lo que falle se ve en la salida de apt (nunca en silencio); los drop-ins de la autoprotección siguen puestos (el
  # preinst no los quita), así que lo que no se pudo renovar se queda como estaba
  if ! ARXOUT=$(arx service refresh-maintenance 2>&1); then
    echo "arx: refreshing Arx's units after the upgrade failed (they stay as they were; run  sudo arx service refresh-maintenance  again):" >&2
    printf '%s\n' "$ARXOUT" | tail -n 5 | sed 's/^/arx:   /' >&2
  fi
  if [ -f "$MARK" ] || [ -f "$ARX_GATE_FOLLOWS" ]; then
    # Si no arranca, las marcas se quedan, y el gate de antes si estaba esperando: `dpkg --configure arx` (o la siguiente
    # actualización) lo reintenta.
    systemctl reset-failed arx.service 2>/dev/null || true
    if ! systemctl start arx.service; then
      [ ! -f "$ARX_GATE_FOLLOWS" ] || echo "arx: Arx's gate of the version before keeps running, with its protection" >&2
      echo "arx: arx.service did not start after the upgrade; fix it (journalctl -u arx) and run:  sudo dpkg --configure arx" >&2
      exit 1
    fi
    [ -f "$ARX_GATE_FOLLOWS" ] || rm -f "$MARK"
  fi
  if [ -f "$ARX_GATE_FOLLOWS" ]; then
    rc=0; arx_gate_follow || rc=$?
    case "$rc" in
      0) ;;
      2) echo "arx: to finish, with the window open:  sudo arx protect unlock && sudo systemctl restart arx-gate" >&2 ;;
      *) echo "arx: the upgrade is not finished; fix it (journalctl -u arx) and run:  sudo dpkg --configure arx" >&2
         exit 1 ;;
    esac
  fi
fi
rm -f /run/arx/package-transaction
# 0.1.3: lo que haya que decir de los ficheros que puso dpkg (los que se deshicieron, o alguno de más)
if [ -e /run/arx/package-opened.json ] || [ -e /run/arx/package-mismatch ]; then
  A=""; command -v timeout >/dev/null 2>&1 && A="timeout -k 5 20"
  $A /usr/bin/arx authorize-upgrade --check after || true
fi
# 0.1.2: en una actualización de un Arx ya configurado, una línea (de qué versión a cuál) y lo que quede pendiente;
# la guía de instalación, solo cuando aún no está configurado
NEW=$(/usr/bin/arx --version 2>/dev/null | sed -n 's/^Arx //p')
if [ "$1" = abort-upgrade ] && [ -n "${2:-}" ]; then
  echo "Arx stays at ${NEW:-?}: the change to $2 was undone."
elif [ "$1" = configure ] && [ -n "${2:-}" ] && [ -f /etc/arx/config.json ]; then
  echo "Arx $2 -> ${NEW:-?}: updated."
  [ -f /etc/systemd/system/arx.service ] || echo "  pending: the 24/7 defense is not installed:  sudo arx service install"
else
  cat <<'MSG'

Arx installed. To put it on guard:
  sudo arx setup            # language, your account (passphrase and authenticator app), AI model, license
  sudo arx recon            # map the server
  sudo arx learn            # learn what is normal (repeat over a few days)
  sudo arx learn --seal     # seal the baseline
  sudo arx service install  # 24/7 defense in observe mode (systemd)
  sudo arx notify test      # check that alerts reach you

MSG
fi
exit 0
EOF
python3 - "$PKG/DEBIAN/postinst" "$ROOT/packaging/pkg-stop.sh" <<'PY'
import sys
path, stop = sys.argv[1], sys.argv[2]
with open(stop, encoding="utf-8") as f:
    helpers = f.read()
with open(path) as f:
    text = f.read()
assert text.count("@ARX_PKG_STOP@\n") == 1
with open(path, "w") as f:
    f.write(text.replace("@ARX_PKG_STOP@\n", helpers))
PY
chmod 0755 "$PKG/DEBIAN/postinst"

cat > "$PKG/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
# Una actualización no se gestiona aquí sino en el preinst del paquete nuevo (lo ejecuta siempre).
# Sin Arx no queda nada suyo: lo que confinó recupera la red, y sus units, drop-ins y tabla nft se van.
# rc14: bajar de versión o quitar Arx, solo con el permiso de una cuenta (sudo arx authorize-upgrade). Solo «negado»
# (3) aborta: un Arx roto se puede quitar.
# 05-A10: la consulta del permiso, con un tope de 20 s (si no contesta, no estorba; con cuentas, S-H3, es «negado»)
T=""; command -v timeout >/dev/null 2>&1 && T="timeout -k 5 20"
governed() { grep -qs '"accounts_since"' /etc/arx/config.json || grep -qs '"accounts": *{ *"' /etc/arx/accounts.json ||
  grep -qsE '"governs": *true|"accounts_since": *[0-9]' /var/lib/arx/gate-auth.json; }   # también lo que selló el gate
@ARX_PKG_STOP@
late() {   # 124/137: el tope; con cuentas, «negado»
  if governed; then echo "arx: the permit check did not answer in 20 s and this server is governed by Arx accounts: refused (fix Arx: systemctl status arx)" >&2; return 0; fi
  return 1
}
# 0.1.3: lo que dpkg ha sacado del paquete (tmp.ci), contra lo que dejó pasar el gancho, y se deja apuntado qué ficheros
# trae, para el postrm. Si se niega, no se prueba con el prerm del paquete nuevo: es parte de lo que se niega.
CI="${DPKG_ADMINDIR:-/var/lib/dpkg}/tmp.ci"
refused() { rm -f "$CI/prerm"; exit 1; }
if [ "$1" = "upgrade" ] && [ -n "$2" ]; then
  rm -f "/run/arx/package-files.$PPID" /run/arx/package-files /run/arx/package-mismatch
  if [ -d "$CI" ]; then
    rc=0; $T arx authorize-upgrade --check opened --file "$CI" || rc=$?
    if [ "$rc" = 124 ] || [ "$rc" = 137 ]; then
      if ! dpkg --compare-versions "$2" gt "@ARX_DEB_VERSION@" 2>/dev/null; then
        if late; then rc=3; fi
      elif grep -qsE '^[[:space:]]*(sk-|ssh-|ecdsa-)' /usr/lib/arx/keys/maintainers /var/lib/arx/maintainers.pinned; then
        echo "arx: the package check did not answer in 20 s and a newer Arx has to be one its maintainer signed: refused (fix Arx: systemctl status arx)" >&2; rc=3
      fi
    fi
    if [ "$rc" = 3 ]; then refused; fi
  fi
fi
# O-N1: a una versión mayor que esta (@ARX_DEB_VERSION@) no se pregunta por el permiso
if [ "$1" = "upgrade" ] && [ -n "$2" ] && ! dpkg --compare-versions "$2" gt "@ARX_DEB_VERSION@" 2>/dev/null; then
  rc=0; $T arx authorize-upgrade --check upgrade --to "$2" || rc=$?
  { [ "$rc" = 124 ] || [ "$rc" = 137 ]; } && late && rc=3
  [ "$rc" = 3 ] && refused
  # B1: una bajada autorizada. El preinst de la versión anterior no sabe parar una unidad que niega la parada a mano: el
  # gate se va aquí (lo decide él, con el permiso que acaba de usar esta transacción) y, ya fuera, sus drop-ins
  if [ -d /run/systemd/system ] && dpkg --compare-versions "$2" lt "@ARX_DEB_VERSION@" 2>/dev/null; then
    arx_leave_for_downgrade "$2" || exit 1
  fi
fi
# 0.1.2: «failed-upgrade» (el prerm del instalado falló y dpkg pregunta al de este paquete): lo que se instala es esta
# versión; si no es mayor que la instalada, pide lo mismo que pedía aquel (la negativa no se salta por esta vía)
if [ "$1" = "failed-upgrade" ] && [ -n "$2" ] && ! dpkg --compare-versions "@ARX_DEB_VERSION@" gt "$2" 2>/dev/null; then
  rc=0; $T arx authorize-upgrade --check upgrade --to "@ARX_DEB_VERSION@" || rc=$?
  { [ "$rc" = 124 ] || [ "$rc" = 137 ]; } && late && rc=3
  [ "$rc" = 3 ] && exit 1
fi
if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
  rc=0; $T arx authorize-upgrade --check remove || rc=$?
  { [ "$rc" = 124 ] || [ "$rc" = 137 ]; } && late && rc=3
  [ "$rc" = 3 ] && exit 1
  if [ -d /run/systemd/system ]; then
    rc=0; said=$(ARX_PKG_SCRIPT=1 arx service uninstall 2>&1) || rc=$?
    if [ "$rc" = 3 ]; then
      echo "arx: self-protection is on. Open it with your word first:  sudo arx protect unlock  (or: arx protect off)" >&2
      exit 1
    fi
    if [ "$rc" = 4 ]; then
      printf '%s\n' "$said" | tail -n 1 >&2   # qué unidad sigue
      echo "arx: Arx's guardian did not stop and keeps running: nothing was removed. Open the window first:  sudo arx protect unlock" >&2
      exit 1
    fi
    if [ "$rc" != 0 ]; then
      systemctl disable --now arx arx-dnsearly arx-gate arx-firewall 2>/dev/null || true
      # 0.1.2: sin fiarse del código de systemctl: con un guardián o un gate que siguen, no se quitan sus unidades
      for u in arx.service arx-gate.service arx-dnsearly.service; do
        if ! arx_unit_gone "$u"; then
          for b in arx-gate arx arx-dnsearly arx-firewall; do systemctl enable "$b" 2>/dev/null || true; done
          systemctl start arx-gate arx 2>/dev/null || true
          echo "arx: $u did not stop and keeps running: nothing was removed. Open the window first:  sudo arx protect unlock" >&2
          exit 1
        fi
      done
      systemctl list-units --type=scope --all --plain --no-legend 2>/dev/null \
        | awk '$1 ~ /^arx-maint-.*\.scope$/ {print $1}' | xargs -r systemctl stop 2>/dev/null || true
      systemctl stop arx-down.service 2>/dev/null || true
      rm -f /etc/systemd/system/arx.service /etc/systemd/system/arx-firewall.service \
        /etc/systemd/system/arx-down.service /etc/systemd/system/arx-revive.service \
        /etc/systemd/system/arx-revive.timer /etc/systemd/system/arx-maintenance.slice /etc/systemd/system/arx.slice \
        /etc/systemd/system/arx-gate.service /etc/systemd/system/arx-dnsearly.service
      arx_audit_rules_gone
      systemctl disable --now arx-tpm-lock.service arx-early-custody.service 2>/dev/null || true
      rm -f /etc/systemd/system/arx-tpm-lock.service /etc/systemd/system/arx-early-custody.service
      rm -f "$arx_intents_map" $arx_early_pins 2>/dev/null || true
      arx_early_custody_gone
      rm -f /etc/systemd/system/arx-gate.service.d/50-arx-protect.conf
      rm -f /etc/systemd/system/arx.service.d/60-arx-limits.conf /etc/systemd/system/arx-gate.service.d/60-arx-limits.conf \
        /etc/systemd/system/arx-dnsearly.service.d/60-arx-limits.conf /etc/systemd/system/arx.slice.d/60-arx-limits.conf \
        /etc/systemd/system/arx-maintenance.slice.d/60-arx-limits.conf /etc/systemd/system/arx.service.d/60-arx-proxy.conf
      systemctl disable --now arx-learn.timer 2>/dev/null || true
      rm -f /etc/systemd/system/arx-learn.timer /etc/systemd/system/arx-learn.service
      rmdir /etc/systemd/system/arx.service.d /etc/systemd/system/arx-dnsearly.service.d /etc/systemd/system/arx-gate.service.d \
        /etc/systemd/system/arx.slice.d /etc/systemd/system/arx-maintenance.slice.d 2>/dev/null || true
      rm -f /var/lib/arx/dns_early.json
      systemctl daemon-reload 2>/dev/null || true
    fi
  fi
fi
exit 0
EOF
sed -i.bak "s/@ARX_DEB_VERSION@/$VERSION/g" "$PKG/DEBIAN/prerm"
rm -f "$PKG/DEBIAN/prerm.bak"
python3 - "$PKG/DEBIAN/prerm" "$ROOT/packaging/pkg-stop.sh" <<'PY'
import sys
path, stop = sys.argv[1], sys.argv[2]
with open(stop, encoding="utf-8") as f:
    helpers = f.read()
with open(path) as f:
    text = f.read()
assert text.count("@ARX_PKG_STOP@\n") == 1
with open(path, "w") as f:
    f.write(text.replace("@ARX_PKG_STOP@\n", helpers))
PY
chmod 0755 "$PKG/DEBIAN/prerm"

cat > "$PKG/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
# B71: si el unpack falla después de que preinst parara a Arx, dpkg llama a este postrm con abort-upgrade. Lo
# desempaquetado nunca reemplazó los ficheros viejos (medido: en este punto el zipapp en disco es el anterior),
# así que se vuelve a arrancar el Arx que corría. Al venir de ≤0.0.8, su postinst abort-upgrade no lo haría.
@ARX_PKG_STOP@
case "$1" in abort-upgrade|abort-install) rm -f /run/arx/package-transaction /run/arx/planned-stop "/run/arx/package-files.$PPID" ;; esac
# 0.1.3: los ficheros nuevos ya están en su sitio y dpkg aún puede deshacer: tienen que ser los del paquete que se dejó
# pasar. La lista la deja Arx (el gancho o el prerm) para este dpkg (su pid y su nacimiento) y esta versión; la de otra
# operación no vale. Uno que no cuadra: se sale con error, y dpkg repone los de antes. Se compara el resumen, no lo que
# diga un programa (cambia con el idioma). Un fichero desviado (dpkg-divert) se mira donde está. El postrm del paquete
# nuevo, que dpkg prueba después, es este mismo.
SUMS="/run/arx/package-files.$PPID"
case "$1" in upgrade) to="$2" ;; failed-upgrade) to="$3" ;; *) to="" ;; esac
if [ "$1" = "upgrade" ] || [ "$1" = "failed-upgrade" ]; then
  born=$(sed 's/^.*) /- - /' "/proc/$PPID/stat" 2>/dev/null | cut -d' ' -f22) || born=""
  if [ -s "$SUMS" ] && { read -r _ lv lp lb < "$SUMS" || true; } && \
     { [ "$lp" != "$PPID" ] || [ -z "$born" ] || [ "$lb" != "$born" ] || { [ -n "$to" ] && [ "$lv" != "$to" ]; }; }; then
    rm -f "$SUMS"
  fi
fi
if { [ "$1" = "upgrade" ] || [ "$1" = "failed-upgrade" ]; } && [ -s "$SUMS" ] && command -v sha256sum >/dev/null 2>&1; then
  bad=""
  sum() { if [ -f "$1" ]; then sha256sum < "$1" | cut -d' ' -f1; fi; }
  while read -r want f; do
    [ "$want" = "#" ] && continue
    if [ ! -e "/$f" ] && [ ! -L "/$f" ]; then     # dpkg puede no ponerlo (path-exclude); el programa, siempre
      [ "$f" = usr/bin/arx ] && bad="$bad $f"
      continue
    fi
    [ "$(sum "/$f")" = "$want" ] && continue
    real=$(dpkg-divert --truename "/$f" 2>/dev/null) || real=""
    if [ -n "$real" ] && [ "$real" != "/$f" ]; then
      if [ ! -e "$real" ] || [ "$(sum "$real")" = "$want" ]; then continue; fi
    fi
    bad="$bad $f"
  done < "$SUMS"
  if [ -n "$bad" ]; then
    printf '%s\n' $bad > /run/arx/package-mismatch
    msg="arx: the files dpkg unpacked are not the ones of the package that was checked:$bad. The change is undone"
    echo "$msg" >&2
    command -v logger >/dev/null 2>&1 && logger -t arx -p auth.crit "$msg" 2>/dev/null || true
    CI="${DPKG_ADMINDIR:-/var/lib/dpkg}/tmp.ci"
    [ "$1" = "upgrade" ] && [ -d "$CI" ] && cp -- "$0" "$CI/postrm" 2>/dev/null
    exit 1
  fi
  rm -f "$SUMS"
fi
# B1: tras desempaquetar una versión anterior (este postrm es el de la versión que se va, con «upgrade <anterior>»): lo que
# el prerm empezó (el gate ya fuera), terminado aunque se cortara a mitad
if [ "$1" = "upgrade" ] && [ -n "$2" ] && [ -d /run/systemd/system ] && \
   dpkg --compare-versions "$2" lt "@ARX_DEB_VERSION@" 2>/dev/null; then
  arx_finish_downgrade "$2" || true
fi
# 0.1.2: el Arx que se paró para la actualización, otra vez en marcha (los drop-ins de la autoprotección no se quitan)
if [ "$1" = "abort-upgrade" ] && [ -f /run/arx/package-upgrade-active ] && [ -d /run/systemd/system ]; then
  # el gate antes que el guardián, como al arrancar
  [ -f /etc/systemd/system/arx-gate.service ] && systemctl start arx-gate.service 2>/dev/null || true
  if systemctl start arx.service; then
    rm -f /run/arx/package-upgrade-active "$ARX_GATE_FOLLOWS"
  fi
fi
# purge: también la configuración (claves de API, la palabra) y el estado, y el repositorio que puso install.sh
# (05-A1: solo si es el suyo, con su marca; quitado Arx, una fuente sin su llavero haría fallar apt update)
if [ "$1" = "purge" ]; then
  # alta12: con la marca de un `arx uninstall` a medias, lo que queda es la huella que impide una primera vez libre: no
  # se borra. Se dice cómo acabar
  if [ -e /var/lib/arx/uninstall-unfinished ]; then
    echo "arx: an uninstall of Arx did not finish: /etc/arx and /var/lib/arx are kept. To finish it, install Arx again and run:  sudo arx uninstall  then  sudo apt purge arx" >&2
  else
    # las versiones de ZFS que retuvo un guardián que no llegó a soltarlas se quedan, sin el hold
    if [ -d /sys/module/zfs ] && command -v zfs >/dev/null 2>&1; then
      timeout -k 5 60 sh -c 'zfs list -H -t snapshot -o name,userrefs 2>/dev/null | grep -Ev "[[:space:]]0$" | cut -f1 |
        grep -E "@arx-[0-9]{8}T[0-9]{6}$" |
        while IFS= read -r snap; do zfs release arx "$snap" </dev/null 2>/dev/null || true; done' || true
    fi
    rm -rf /etc/arx /var/lib/arx /run/arx
  fi
  if head -n 1 /etc/apt/sources.list.d/arx.sources 2>/dev/null | grep -q '^# Arx: signed repository'; then
    rm -f /etc/apt/sources.list.d/arx.sources /usr/share/keyrings/arx-archive-keyring.gpg
  fi
  if head -n 1 /etc/apt/preferences.d/arx.pref 2>/dev/null | grep -q '^# Arx:'; then
    rm -f /etc/apt/preferences.d/arx.pref
  fi
fi
exit 0
EOF
python3 - "$PKG/DEBIAN/postrm" "$ROOT/packaging/pkg-stop.sh" <<'PY'
import sys
path, stop = sys.argv[1], sys.argv[2]
with open(stop, encoding="utf-8") as f:
    helpers = f.read()
with open(path) as f:
    text = f.read()
assert text.count("@ARX_PKG_STOP@\n") == 1
with open(path, "w") as f:
    f.write(text.replace("@ARX_PKG_STOP@\n", helpers))
PY
sed -i.bak "s/@ARX_DEB_VERSION@/$VERSION/" "$PKG/DEBIAN/postrm"
rm -f "$PKG/DEBIAN/postrm.bak"
chmod 0755 "$PKG/DEBIAN/postrm"

# 3) empaquetar
mkdir -p "$ROOT/dist"
DEB="$ROOT/dist/arx_${VERSION}_all.deb"
if ! command -v dpkg-deb >/dev/null 2>&1; then
  echo "Package tree ready at: $PKG"
  find "$PKG" -type f | sed "s|$PKG|  |"
  echo ""
  echo "dpkg-deb is not on this system. To build the .deb, run this on Ubuntu/Debian or CI:"
  echo "  packaging/build-deb.sh $VERSION"
  exit 1
fi
# 05-A7: fechas fijas en todo el árbol (dpkg-deb usa SOURCE_DATE_EPOCH para el contenedor ar y recorta las del tar),
# permisos explícitos y la misma compresión para control y datos
find "$PKG" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
dpkg-deb --root-owner-group -Zxz -z6 --uniform-compression --build "$PKG" "$DEB"
# Copia con nombre estable: es la que descarga install.sh desde .../releases/latest/download/
cp "$DEB" "$ROOT/dist/arx_all.deb"
echo "OK: $DEB (+ dist/arx_all.deb)"
