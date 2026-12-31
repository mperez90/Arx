#!/usr/bin/env bash
# Construye el paquete .rpm de Arx Core (noarch) para EL9/EL10, Fedora y Amazon Linux 2023 (W9, 0.1.0).
#
# Requiere rpmbuild (dnf install rpm-build). Mismo contenido que el .deb:
#   /usr/lib/arx/arx.pyz      el agente (zipapp de un fichero)
#   /usr/bin/arx              envoltorio que elige un Python ≥ 3.10 (en EL9 el de sistema es 3.9: python3.11/3.12)
#   /usr/share/man/man1/arx.1.gz
#   /usr/lib/arx/keys/        la llave de los repositorios (renueva la de /etc/pki/rpm-gpg en una rotación, 05-A2)
# El arx.pyz es el de packaging/build-pyz.py (o ARX_PYZ si ya está hecho): el mismo en el .deb, el .rpm y la release, y
# reproducible con el mismo SOURCE_DATE_EPOCH (05-A7: fecha de construcción, fechas de los ficheros y host fijos).
# Las unidades de systemd no van en el paquete: las escribe `arx service install` (fuente única), como en Debian.
#
# Scriptlets con el orden de rpm en una actualización: %pre NUEVO → ficheros nuevos → %post NUEVO → %preun VIEJO →
# borrar los viejos → %postun VIEJO. Como en el .deb: el guardián y el gate no corren sobre un archive que cambia
# (zipimport reabre arx.pyz en cada import perezoso, B63), y al desinstalar no queda nada suyo.
#
#   packaging/build-rpm.sh [version]
set -euo pipefail
umask 022
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$ROOT" log -1 --format=%ct 2>/dev/null || echo 315532800)}"
# ARX_KEYRING_ASC: solo para los labs (lab/chain-lab.sh: paquetes con la llave del lab, revisión O-H12)
KEYRING_ASC="${ARX_KEYRING_ASC:-$ROOT/packaging/arx-archive-keyring.asc}"
PY="${PYTHON:-$(command -v python3.12 || command -v python3.11 || command -v python3)}"
VERSION="${1:-$("$PY" -c "import sys; sys.path.insert(0, '$ROOT/src'); import arx; print(arx.__version__)")}"
# 0.1.0rc2 → Version 0.1.0, Release 0.rc2 (una candidata se ordena antes que su final); 0.1.0 → Release 1
RPMVER="$(printf '%s' "$VERSION" | sed -E 's/(a|b|rc)[0-9]+$//')"
PRE="$(printf '%s' "$VERSION" | sed -nE 's/.*((a|b|rc)[0-9]+)$/\1/p')"
RELEASE="${PRE:+0.$PRE}"; RELEASE="${RELEASE:-1}"
command -v rpmbuild >/dev/null || { echo "rpmbuild is missing: dnf install rpm-build"; exit 1; }
TOP="$(mktemp -d)"
trap 'rm -rf "$TOP"' EXIT
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS,stage}
# el mismo arx.pyz que el .deb y la release (05-A7)
if [ -n "${ARX_PYZ:-}" ]; then
  cp "$ARX_PYZ" "$TOP/stage/arx.pyz"
else
  "$PY" "$ROOT/packaging/build-pyz.py" "$TOP/stage/arx.pyz"
fi
# la llave para rpm: sin subclaves revocadas (rpm 4.16 no importa una llave con una revocada, S-H5)
"$PY" "$ROOT/packaging/pgp.py" rpm-key "$KEYRING_ASC" "$TOP/stage/RPM-GPG-KEY-arx"
install -m 0644 "$ROOT/packaging/retired-keys.txt" "$TOP/stage/retired-fingerprints"
install -m 0644 "$ROOT/packaging/maintainers.allowed" "$TOP/stage/maintainers"   # L3-4 (relsig)
# revisión A5: la rotación firmada, si las llaves cambiaron (vacía si no: rpm necesita el fichero en %files)
if [ -f "$ROOT/packaging/maintainers.allowed.sig" ]; then
  install -m 0644 "$ROOT/packaging/maintainers.allowed.sig" "$TOP/stage/maintainers.sig"
else
  : > "$TOP/stage/maintainers.sig"
fi
gzip -9n -c "$ROOT/packaging/arx.1" > "$TOP/stage/arx.1.gz"
# needrestart (EPEL en las de Red Hat), tras actualizar bibliotecas, reiniciaría los servicios de Arx; con la
# autoprotección esa parada se niega. Arx los vuelve a arrancar él mismo con su actualización: el mismo fichero que el
# .deb (service.NEEDRESTART_TEXT)
"$PY" -c 'import sys; sys.path.insert(0, sys.argv[1]); from arx.modules import service; sys.stdout.write(service.NEEDRESTART_TEXT)' \
  "$ROOT/src" > "$TOP/stage/50-arx.conf"
# 0.1.2: unix_diag en cada arranque (el gate comprueba con él quién tiene el otro extremo de sus conexiones), como el .deb
printf '%s\n' "# Arx: the gate checks who holds the other end of each of its connections (sock_diag of unix sockets)" \
  "unix_diag" > "$TOP/stage/arx-modules.conf"
# 0.1.3: dnf y yum preguntan a Arx antes de instalar un paquete de Arx. El complemento, donde lo busca el dnf de cada
# versión (EL9, con python3.9; EL10, con 3.12; donde quede dnf4, 3.13 y 3.14); el dnf5 de Fedora, por sus acciones (libdnf5-plugin-actions)
install -m 0755 "$ROOT/packaging/rpm-guard" "$TOP/stage/rpm-guard"
install -m 0644 "$ROOT/packaging/dnf-arx.py" "$TOP/stage/dnf-arx.py"
install -m 0644 "$ROOT/packaging/dnf5-arx.actions" "$TOP/stage/dnf5-arx.actions"
install -m 0755 "$ROOT/packaging/dnf5-actions" "$TOP/stage/dnf5-actions"
cat > "$TOP/stage/arx" <<'EOF'
#!/bin/sh
# El primer Python ≥ 3.10 que haya: en EL9 el de sistema (python3) es 3.9 y Arx corre con python3.11 o 3.12.
for py in python3.14 python3.13 python3.12 python3.11 python3.10; do
  p=$(command -v "$py" 2>/dev/null) && exec "$p" /usr/lib/arx/arx.pyz "$@"
done
if python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
  exec python3 /usr/lib/arx/arx.pyz "$@"
fi
echo "arx: needs Python 3.10 or newer (dnf install python3.11)" >&2
exit 1
EOF
chmod 0755 "$TOP/stage/arx"

# gatefix: el auxiliar que para un arx-gate anterior a 0.1.2, en base64 (líneas de 76: ni $ ni comillas ni %)
GATE_RESCUE_B64="$("$PY" -c 'import base64, sys; sys.stdout.write(base64.encodebytes(open(sys.argv[1], "rb").read()).decode().rstrip())' "$ROOT/packaging/gate-rescue.py")"
cat > "$TOP/SPECS/arx.spec" <<EOF
Name:           arx
Version:        $RPMVER
Release:        $RELEASE
Summary:        Arx - autonomous defensive security agent
License:        BUSL-1.1
URL:            https://github.com/mperez90/Arx
BuildArch:      noarch
# un Python ≥ 3.10 (EL9: python3.11 de AppStream; Fedora y EL10: el de sistema)
Requires:       (python3.11 or python3.12 or python3.13 or python3 >= 3.10)
Requires:       audit
Recommends:     nftables
Recommends:     (libdnf5-plugin-actions if libdnf5)
%global __requires_exclude ^/usr/bin/env\$
# el complemento de dnf va en la carpeta de cada python que lo puede leer: no ata el paquete a ninguno ni se compila
%global __requires_exclude_from ^/usr/lib/python3
%global __provides_exclude_from ^/usr/lib/python3
%global __brp_python_bytecompile %{nil}
%global _build_id_links none

%description
Learns your server's normal and contains threats automatically with actions that undo
themselves. Human-gated for irreversible actions. Python stdlib only.

%prep
%build
%install
install -D -m 0644 $TOP/stage/arx.pyz %{buildroot}/usr/lib/arx/arx.pyz
install -D -m 0755 $TOP/stage/arx %{buildroot}/usr/bin/arx
install -D -m 0644 $TOP/stage/arx.1.gz %{buildroot}/usr/share/man/man1/arx.1.gz
install -D -m 0644 $TOP/stage/RPM-GPG-KEY-arx %{buildroot}/usr/lib/arx/keys/RPM-GPG-KEY-arx
install -D -m 0644 $TOP/stage/retired-fingerprints %{buildroot}/usr/lib/arx/keys/retired-fingerprints
install -D -m 0644 $TOP/stage/maintainers %{buildroot}/usr/lib/arx/keys/maintainers
install -D -m 0644 $TOP/stage/maintainers.sig %{buildroot}/usr/lib/arx/keys/maintainers.sig
install -D -m 0644 $TOP/stage/50-arx.conf %{buildroot}/etc/needrestart/conf.d/50-arx.conf
install -D -m 0644 $TOP/stage/arx-modules.conf %{buildroot}/usr/lib/modules-load.d/arx.conf
install -D -m 0755 $TOP/stage/rpm-guard %{buildroot}/usr/lib/arx/rpm-guard
install -D -m 0644 $TOP/stage/dnf-arx.py %{buildroot}/usr/lib/python3.9/site-packages/dnf-plugins/arx.py
install -D -m 0644 $TOP/stage/dnf-arx.py %{buildroot}/usr/lib/python3.12/site-packages/dnf-plugins/arx.py
install -D -m 0644 $TOP/stage/dnf-arx.py %{buildroot}/usr/lib/python3.13/site-packages/dnf-plugins/arx.py
install -D -m 0644 $TOP/stage/dnf-arx.py %{buildroot}/usr/lib/python3.14/site-packages/dnf-plugins/arx.py
install -D -m 0644 $TOP/stage/dnf5-arx.actions %{buildroot}/usr/lib/arx/dnf5-arx.actions
install -D -m 0755 $TOP/stage/dnf5-actions %{buildroot}/usr/lib/arx/dnf5-actions
install -D -m 0644 $TOP/stage/dnf5-arx.actions %{buildroot}/etc/dnf/libdnf5-plugins/actions.d/arx.actions

%files
/usr/lib/arx/rpm-guard
/usr/lib/python3.9/site-packages/dnf-plugins/arx.py
/usr/lib/python3.12/site-packages/dnf-plugins/arx.py
/usr/lib/python3.13/site-packages/dnf-plugins/arx.py
/usr/lib/python3.14/site-packages/dnf-plugins/arx.py
/usr/lib/arx/dnf5-arx.actions
/usr/lib/arx/dnf5-actions
%ghost /etc/dnf/libdnf5-plugins/actions.d/arx.actions
/usr/lib/arx/arx.pyz
/usr/bin/arx
/usr/share/man/man1/arx.1.gz
/usr/lib/arx/keys/RPM-GPG-KEY-arx
/usr/lib/arx/keys/retired-fingerprints
/usr/lib/arx/keys/maintainers
/usr/lib/arx/keys/maintainers.sig
%config(noreplace) /etc/needrestart/conf.d/50-arx.conf
/usr/lib/modules-load.d/arx.conf
%dir /etc/needrestart
%dir /etc/needrestart/conf.d
%dir /usr/lib/arx
%dir /usr/lib/arx/keys

%pre
# 0.1.2 (W3): la instalación de este paquete, para el paso de lo vigilado a la forma estricta (arx migrate-state): esta
# versión, ahora. La quita el %post
mkdir -p /run/arx 2>/dev/null && printf '%s\n' "$VERSION" > /run/arx/package-transaction 2>/dev/null || :
# 0.1.3: un relevo del gate que quedó a medias en otra transacción se lee y su marca se quita siempre aquí: más abajo se
# decide si el gate de ahora espera. Si esto no sigue adelante, se queda como estaba
arx_pending=""; [ ! -f /run/arx/package-gate-follows ] || arx_pending=1
rm -f /run/arx/package-gate-follows
trap 'arx_end=\$?; [ "\$arx_end" = 0 ] || [ -z "\$arx_pending" ] || : > /run/arx/package-gate-follows; exit "\$arx_end"' EXIT
# la versión que había, para la línea del script post (el rpm no se la pasa)
T=""; command -v timeout >/dev/null 2>&1 && T="timeout -k 5 20"
{ mkdir -p /run/arx && \$T /usr/bin/arx --version | sed -n 's/^Arx //p' > /run/arx/pkg-old-version; } 2>/dev/null || :
# \$1 = 1 instalación, ≥ 2 actualización. Antes de sustituir el archive (zipimport lo reabre en cada import perezoso,
# B63): el gate se para y el guardián se para con una parada planeada y una marca para volver a arrancarlo, como el
# preinst del .deb. También en una instalación (\$1 = 1) que sustituye a un Arx instalado a mano que ya corre.
# rc14: bajar de versión solo con el permiso de una cuenta (sudo arx authorize-upgrade --to <versión>). Lo comprueba
# el Arx instalado (aún el anterior); uno anterior a 0.1.0 no sabe de permisos. Solo «negado» (3) aborta.
# 05-A10: con un tope de 20 s; si no contesta (124/137), no estorba, salvo con cuentas (S-H3): entonces es «negado»
# O-N1: el permiso solo cuenta para bajar de versión: a una mayor que la instalada no se pregunta (con cuentas, un Arx
# colgado impediría instalar la que lo arregla). Si no se sabe la instalada, se pregunta. La sonda (--help) que no
# contesta cuenta como la consulta.
governed() { grep -qs '"accounts_since"' /etc/arx/config.json || grep -qs '"accounts": *{ *"' /etc/arx/accounts.json ||
  grep -qsE '"governs": *true|"accounts_since": *[0-9]' /var/lib/arx/gate-auth.json; }   # también lo que selló el gate
@ARX_RECOVERY_CHECK@
if [ "\$1" -ge 2 ]; then
  rc=0; arx_recovery_check || rc=\$?
  if [ "\$rc" = 3 ]; then
    echo "arx: nothing was changed: the installed Arx keeps running" >&2
    rm -f /run/arx/package-transaction
    exit 1
  fi
fi
NEWER=""; OLDGATE=""
if [ "\$1" -ge 2 ]; then
  OLD=\$(\$T rpm -q --qf '%%{VERSION}-%%{RELEASE}\\n' arx 2>/dev/null) || OLD=""
  OLD=\$(printf '%%s\\n' "\$OLD" | tail -n 1)
  # (a una variable primero: dentro de "\$(…)" el sh de bash 3.2 partía las llaves por la coma)
  CMP=\$(rpm --eval "%%{lua: print(rpm.vercmp('$RPMVER-$RELEASE', '\$OLD'))}" 2>/dev/null) || CMP=""
  if [ -n "\$OLD" ] && [ "\$CMP" = "1" ]; then NEWER=1; fi
  # gatefix: ¿desde una versión anterior a 0.1.2? (su arx-gate se para con el auxiliar: ver más abajo)
  C2=\$(rpm --eval "%%{lua: print(rpm.vercmp('\$OLD', '0.1.2'))}" 2>/dev/null) || C2=""
  if [ -n "\$OLD" ] && [ "\$C2" = "-1" ]; then OLDGATE=1; fi
fi
if [ "\$1" -ge 2 ] && [ -z "\$NEWER" ] && [ -x /usr/bin/arx ]; then
  rc=0; \$T /usr/bin/arx authorize-upgrade --help >/dev/null 2>&1 || rc=\$?
  if [ "\$rc" = 0 ]; then
    \$T /usr/bin/arx authorize-upgrade --check upgrade --to "$VERSION" || rc=\$?
  elif [ "\$rc" != 124 ] && [ "\$rc" != 137 ]; then
    rc=0      # un Arx anterior a 0.1.0 (no sabe de permisos) o roto: no estorba
  fi
  if { [ "\$rc" = 124 ] || [ "\$rc" = 137 ]; } && governed; then
    echo "arx: the permit check did not answer in 20 s and this server is governed by Arx accounts: refused (fix Arx: systemctl status arx)" >&2; rc=3
  fi
  [ "\$rc" = 3 ] && exit 1
fi
MARK=/run/arx/package-upgrade-active
@ARX_PKG_STOP@
# 0.1.2: una actualización que Arx no deja seguir no toca nada: se dice por qué (con la orden que la permite) y lo
# instalado sigue en marcha. En rpm un %%pre que falla impide la transacción de este paquete y no hay vuelta atrás que
# lo arranque: lo que se paró aquí se vuelve a arrancar aquí
refuse() {
  echo "\$1" >&2
  echo "arx: nothing was changed: the installed Arx keeps running" >&2
  rm -f /run/arx/package-transaction /run/arx/planned-stop
  exit 1
}
# what this script stopped starts again here, before refusing
arx_back() {
  if [ "\$guard_left" = 1 ]; then
    systemctl start arx-gate.service 2>/dev/null || true
    systemctl start arx.service 2>/dev/null && rm -f "\$MARK"
  fi
  refuse "\${1:-arx: the files of Arx cannot be replaced yet (the reason is above)}"
}
if [ -d /run/systemd/system ] && { [ "\$1" -ge 2 ] || [ -f /etc/systemd/system/arx.service ]; }; then
  # 0.1.2 (gatefix): un arx-gate anterior a 0.1.2 podía quedarse colgado al pararlo (D en fsnotify_destroy_group) si
  # alguien esperaba su respuesta a una apertura: desde esas versiones lo para packaging/gate-rescue.py (en base64), como
  # el preinst del .deb
  guard_left=0
  state=\$(systemctl show -p ActiveState --value arx.service 2>/dev/null) || state=""
  case "\$state" in
    inactive|failed) ;;  # parado; una marca superviviente es de una operación que no llegó a arrancarlo
    deactivating)
      arx_stop_unit arx.service || refuse "arx: arx.service is being stopped but keeps running: nothing was replaced"
      ;;
    "") refuse "arx: cannot read the state of arx.service; not replacing Arx under a possibly running daemon" ;;
    *)
      # ANTES de parar nada, lo que decidirá el guardián (el Arx instalado lo calcula como él): sin esperar a systemd
      rc=0; arx_stop_verdict || rc=\$?
      [ "\$rc" = 3 ] && refuse "arx: Arx does not stop for this package (the reason is above)"
      mkdir -p /run/arx
      : > "\$MARK"
      : > /run/arx/planned-stop
      # la autoprotección niega systemctl stop y su drop-in no se quita nunca: arx_stop_unit para por un conflicto
      if ! arx_stop_unit arx.service; then
        rm -f "\$MARK"
        refuse "arx: Arx's guardian did not stop for this upgrade and keeps running: nothing was replaced"
      fi
      rm -f /run/arx/planned-stop
      guard_left=1
      ;;
  esac
  # el gate, después del guardián (que se lo dice al irse por esta transacción); con la autoprotección puesta y sin
  # eso, solo con la ventana (arx protect unlock): como el preinst del .deb
  GD=/etc/systemd/system/arx-gate.service.d/50-arx-protect.conf
  if [ -f "\$GD" ]; then
    if [ "\$guard_left" != 1 ] && [ "\$(systemctl show -p ActiveState --value arx-gate.service 2>/dev/null)" = active ]; then
      refuse "arx: Arx's gate is under self-protection; open the window first:  sudo arx protect unlock"
    fi
  fi
  if { [ "\$guard_left" = 1 ] && arx_gate_waits "\${OLD:-}"; } || { [ -n "\$arx_pending" ] && arx_gate_has_set; }; then
    arx_tree_opens || arx_back
    : > "\$ARX_GATE_FOLLOWS"     # lo releva el %%post, con el guardián nuevo ya en marcha
    exit 0
  fi
  arx_gate_settled
  TR=""; command -v timeout >/dev/null 2>&1 && TR="timeout -k 5 200"
  if [ -n "\$OLDGATE" ] && command -v python3 >/dev/null 2>&1 \\
     && \$TR python3 -c 'import base64,sys;exec(compile(base64.b64decode(sys.stdin.read()),"arx-gate-rescue","exec"))' <<'ARXRESCUE'
$GATE_RESCUE_B64
ARXRESCUE
  then :
  else
    arx_stop_unit arx-gate.service || true
  fi
  if ! arx_unit_gone arx-gate.service; then
    # el gate sigue (negó su parada): nada se sustituye, y el guardián que se paró aquí vuelve a arrancar aquí
    arx_back "arx: Arx's gate did not stop for this upgrade and keeps running: nothing was replaced"
  fi
  arx_tree_opens || arx_back
fi
exit 0

%post
KR=/etc/pki/rpm-gpg/RPM-GPG-KEY-arx
NEWKEY=/usr/lib/arx/keys/RPM-GPG-KEY-arx
CHANGED=""
# S-H6: un arx.repo de antes de 0.1.2 (el de Pages) toma la llave de https://…/arx-archive-keyring.asc: quien controle
# ese sitio podría colar otra en la próxima importación. NO se migra solo: cambiar el gpgkey de remoto a local dejó dnf
# sin repositorio en el lab (EL9/EL10: tras el cambio solo importaba la llave heredada, «Bad GPG signature»), y una
# actualización no puede dejar al servidor sin su repositorio. Se avisa: install.sh lo cambia fuera de la transacción,
# con copia, la caché vacía y deshacer si dnf no puede (O-N2, manual 3.2); arx doctor lo repite.
RF=/etc/yum.repos.d/arx.repo
if [ -f "\$RF" ] && grep -qE '^gpgkey=https?://' "\$RF"; then
  echo "arx: /etc/yum.repos.d/arx.repo takes Arx's key from the network; install.sh switches it to the local key file (manual, 3.2):" >&2
  echo "     curl -fsSLO https://github.com/mperez90/Arx/releases/latest/download/install.sh && sudo ARX_FROM=repo sh install.sh" >&2
fi
# 05-A2: si el repositorio está configurado con /etc/pki/rpm-gpg/RPM-GPG-KEY-arx, se renueva con la llave que trae este
# paquete. Solo si existe y es distinta (texto armado: sin cmp, que Rocky y Amazon Linux mínimos no traen). La base de
# rpm no se toca aquí (está bloqueada): la pone al día el servicio de Arx (arx.modules.repokeys).
if [ -f "\$KR" ] && [ -f "\$NEWKEY" ] && [ "\$(cat "\$NEWKEY")" != "\$(cat "\$KR")" ]; then
  cp "\$NEWKEY" "\$KR.arx-new" && chmod 0644 "\$KR.arx-new" && mv -f "\$KR.arx-new" "\$KR"
  CHANGED=1
fi
# O-H1: repo_gpgcheck no mira el fichero de la llave cada vez: dnf guarda su propio llavero del repositorio en la caché
# (…/arx-<hash>/) y, con la llave cambiada, seguía con el de antes: «Bad GPG signature» al migrar (comprobado en Rocky
# 9; borrar solo pubring no basta, la caché entera del repositorio sí) y, tras una revocación, seguiría aceptando lo
# firmado por la subclave revocada. Se vacía la caché del repositorio arx (ficheros, no la base de rpm: un paquete que
# rpm aún tenga abierto sigue legible) y dnf la rehace desde el fichero local la próxima vez.
if [ -n "\$CHANGED" ]; then
  for d in /var/cache/dnf/arx-*/ /var/cache/libdnf5/arx-*/; do
    [ -d "\$d" ] && rm -rf "\$d"
  done
fi
MARK=/run/arx/package-upgrade-active
@ARX_PKG_STOP@
# 0.1.2 (U1): los ficheros que vigila el gate, a la forma que lee el cargador estricto, ANTES de cualquier otra orden
# de la versión nueva (refresh-maintenance ya lee config.json). Lo que no se pueda pasar se dice aquí.
if [ -d /etc/arx ]; then
  ARX_PKG_SCRIPT=1 /usr/bin/arx migrate-state || true
fi
if [ -d /run/systemd/system ] && [ -f /etc/systemd/system/arx.service ]; then
  # lo que falle se ve en la salida de dnf (nunca en silencio); los drop-ins de la autoprotección siguen puestos
  if ! ARXOUT=\$(ARX_PKG_SCRIPT=1 /usr/bin/arx service refresh-maintenance 2>&1); then
    echo "arx: refreshing Arx's units after the upgrade failed (they stay as they were; run  sudo arx service refresh-maintenance  again):" >&2
    printf '%s\n' "\$ARXOUT" | tail -n 5 | sed 's/^/arx:   /' >&2
  fi
  if [ -f "\$MARK" ] || [ -f "\$ARX_GATE_FOLLOWS" ]; then
    systemctl reset-failed arx.service 2>/dev/null || true
    if ! systemctl start arx.service; then
      # las marcas se quedan, y el gate de antes si estaba esperando: no se le pide que se vaya
      echo "arx: arx.service did not start after the upgrade; fix it (journalctl -u arx) and start it:  sudo systemctl start arx" >&2
      if [ -f "\$ARX_GATE_FOLLOWS" ]; then
        echo "arx: Arx's gate of the version before keeps running, with its protection. With arx.service running:  sudo arx protect unlock && sudo systemctl restart arx-gate" >&2
      fi
    elif [ -f "\$ARX_GATE_FOLLOWS" ]; then
      arx_gate_follow ||
        echo "arx: to finish, with arx.service running:  sudo arx protect unlock && sudo systemctl restart arx-gate" >&2
    else
      rm -f "\$MARK"
    fi
  fi
fi
rm -f /run/arx/package-transaction
# 0.1.2: en una actualización de un Arx ya configurado, una línea (de qué versión a cuál) y lo que quede pendiente;
# la guía de instalación, solo cuando aún no está configurado (como el postinst del .deb)
OLDV=\$(cat /run/arx/pkg-old-version 2>/dev/null || true); rm -f /run/arx/pkg-old-version
if [ "\$1" -ge 2 ] && [ -f /etc/arx/config.json ]; then
  echo "Arx \${OLDV:-?} -> $VERSION: updated."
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

%preun
# \$1 = 0: se desinstala (no es una actualización). Sin Arx no queda nada suyo: lo que confinó recupera la red, y sus
# unidades, drop-ins y tabla nft se van (como el prerm del .deb)
# rc14: quitar Arx, solo con el permiso de una cuenta (sudo arx authorize-upgrade --remove). Solo «negado» (3) aborta
T=""; command -v timeout >/dev/null 2>&1 && T="timeout -k 5 20"
governed() { grep -qs '"accounts_since"' /etc/arx/config.json || grep -qs '"accounts": *{ *"' /etc/arx/accounts.json ||
  grep -qsE '"governs": *true|"accounts_since": *[0-9]' /var/lib/arx/gate-auth.json; }   # también lo que selló el gate
@ARX_PKG_STOP@
# Antes de que ninguna orden de Arx abra nada: ¿queda algo suyo o ajeno en sus carpetas? Solo no cuentan los candados y
# la marca de versión, que abre hasta la consulta del permiso. Lo lee %postun
rm -f /run/arx-nothing-kept
nothing_kept() {
  for d in /etc/arx /var/lib/arx; do
    [ ! -L "\$d" ] || return 1
    for f in "\$d"/* "\$d"/.[!.]* "\$d"/..?*; do
      [ -e "\$f" ] || [ -L "\$f" ] || continue
      [ ! -L "\$f" ] || return 1
      case "\${f##*/}" in
        .arx-tmp) [ -d "\$f" ] && [ -z "\$(ls -A "\$f")" ] || return 1 ;;
        .*.lock) [ -f "\$f" ] && [ ! -s "\$f" ] || return 1 ;;
        .state-migrated) [ -f "\$f" ] || return 1 ;;
        *) return 1 ;;
      esac
    done
  done
}
if [ "\$1" -eq 0 ] && nothing_kept; then : > /run/arx-nothing-kept; fi
if [ "\$1" -eq 0 ]; then
  rc=0; \$T /usr/bin/arx authorize-upgrade --check remove || rc=\$?
  if { [ "\$rc" = 124 ] || [ "\$rc" = 137 ]; } && governed; then
    echo "arx: the permit check did not answer in 20 s and this server is governed by Arx accounts: refused (fix Arx: systemctl status arx)" >&2; rc=3
  fi
  [ "\$rc" = 3 ] && exit 1
fi
if [ "\$1" -eq 0 ] && [ -d /run/systemd/system ]; then
  rc=0; said=\$(ARX_PKG_SCRIPT=1 /usr/bin/arx service uninstall 2>&1) || rc=\$?
  if [ "\$rc" = 3 ]; then
    echo "arx: self-protection is on. Open it with your word first:  sudo arx protect unlock  (or: arx protect off)" >&2
    exit 1
  fi
  if [ "\$rc" = 4 ]; then
    printf '%s\n' "\$said" | tail -n 1 >&2   # qué unidad sigue
    echo "arx: Arx's guardian did not stop and keeps running: nothing was removed. Open the window first:  sudo arx protect unlock" >&2
    exit 1
  fi
  if [ "\$rc" != 0 ]; then
    systemctl disable --now arx arx-dnsearly arx-gate arx-firewall 2>/dev/null || true
    # 0.1.2: sin fiarse del código de systemctl: con un guardián o un gate que siguen, no se quitan sus unidades
    for u in arx.service arx-gate.service arx-dnsearly.service; do
      if ! arx_unit_gone "\$u"; then
        for b in arx-gate arx arx-dnsearly arx-firewall; do systemctl enable "\$b" 2>/dev/null || true; done
        systemctl start arx-gate arx 2>/dev/null || true
        echo "arx: \$u did not stop and keeps running: nothing was removed. Open the window first:  sudo arx protect unlock" >&2
        exit 1
      fi
    done
    systemctl stop arx-down.service 2>/dev/null || true
    rm -f /etc/systemd/system/arx.service /etc/systemd/system/arx-firewall.service \\
      /etc/systemd/system/arx-down.service /etc/systemd/system/arx-revive.service \\
      /etc/systemd/system/arx-revive.timer /etc/systemd/system/arx-maintenance.slice /etc/systemd/system/arx.slice \\
      /etc/systemd/system/arx-gate.service /etc/systemd/system/arx-dnsearly.service
    arx_audit_rules_gone
    systemctl disable --now arx-tpm-lock.service arx-early-custody.service 2>/dev/null || true
    rm -f /etc/systemd/system/arx-tpm-lock.service /etc/systemd/system/arx-early-custody.service
    rm -f "\$arx_intents_map" \$arx_early_pins 2>/dev/null || true
    arx_early_custody_gone
    rm -f /etc/systemd/system/arx-gate.service.d/50-arx-protect.conf
    rm -f /etc/systemd/system/arx.service.d/60-arx-limits.conf /etc/systemd/system/arx-gate.service.d/60-arx-limits.conf \\
      /etc/systemd/system/arx-dnsearly.service.d/60-arx-limits.conf /etc/systemd/system/arx.slice.d/60-arx-limits.conf \\
      /etc/systemd/system/arx-maintenance.slice.d/60-arx-limits.conf /etc/systemd/system/arx.service.d/60-arx-proxy.conf
    systemctl disable --now arx-learn.timer 2>/dev/null || true
    rm -f /etc/systemd/system/arx-learn.timer /etc/systemd/system/arx-learn.service
    rmdir /etc/systemd/system/arx.service.d /etc/systemd/system/arx-dnsearly.service.d /etc/systemd/system/arx-gate.service.d \\
      /etc/systemd/system/arx.slice.d /etc/systemd/system/arx-maintenance.slice.d 2>/dev/null || true
    rm -f /var/lib/arx/dns_early.json
    systemctl daemon-reload 2>/dev/null || true
  fi
fi
exit 0

%triggerin -- libdnf5-plugin-actions
# 0.1.3: Arx o el complemento de acciones de dnf5 han cambiado: el fichero que entiende el que hay (packaging/dnf5-actions)
/usr/lib/arx/dnf5-actions || :
exit 0

# Al acabar la transacción, otra vez: hasta entonces la base de rpm tiene también la versión que sale (o el que se quita)
%transfiletriggerin -- /usr/lib64/libdnf5/plugins/actions.so /usr/lib/libdnf5/plugins/actions.so
[ -x /usr/lib/arx/dnf5-actions ] && /usr/lib/arx/dnf5-actions
exit 0

%transfiletriggerpostun -- /usr/lib64/libdnf5/plugins/actions.so /usr/lib/libdnf5/plugins/actions.so
[ -x /usr/lib/arx/dnf5-actions ] && /usr/lib/arx/dnf5-actions
exit 0

%triggerprein -- arx
# B1 (0.1.2): una versión anterior de Arx se instala encima de esta (una bajada). Su %pre no sabe parar una unidad que
# niega la parada a mano, y el %preun de esta corre después de él: aquí, antes que nada, la salida en orden si el permiso de
# una cuenta para esa versión vale (la versión, del paquete que tiene abierto este rpm); sin él, nada se toca y se niega
# 0.1.3: también para la misma versión, que se pregunta igual que en el .deb y no se va; y sin systemd, solo la pregunta.
# En una subida rpm llama a este mismo guion del paquete nuevo: no es una bajada, y no hay nada que preguntar
# 0.1.3: el de la instalada se llama también en una subida, y juzga la mayor como lo haría el complemento de dnf (que la
# firme el mantenedor): así vale igual con un gestor que no tiene complemento. Después, la subida la lleva el %pre de la nueva
OLD=\$(rpm -q --qf '%%{VERSION}-%%{RELEASE}\\n' arx 2>/dev/null) || OLD=""
OLD=\$(printf '%%s\\n' "\$OLD" | tail -n 1)
CMP=\$(rpm --eval "%%{lua: print(rpm.vercmp('$RPMVER-$RELEASE', '\$OLD'))}" 2>/dev/null) || CMP=""
[ -n "\$OLD" ] && [ "\$CMP" = 1 ] && exit 0
T=""; command -v timeout >/dev/null 2>&1 && T="timeout -k 5 20"
governed() { grep -qs '"accounts_since"' /etc/arx/config.json || grep -qs '"accounts": *{ *"' /etc/arx/accounts.json ||
  grep -qsE '"governs": *true|"accounts_since": *[0-9]' /var/lib/arx/gate-auth.json; }   # también lo que selló el gate
enforced() { grep -qsE '^[[:space:]]*(sk-|ssh-|ecdsa-)' /usr/lib/arx/keys/maintainers /var/lib/arx/maintainers.pinned; }
# la versión del paquete de Arx que tiene abierto quien llama a este guion (rpm, o el programa que usa su biblioteca)
opened() {
  for f in /proc/\$PPID/fd/*; do
    case "\$(readlink "\$f" 2>/dev/null)" in *.rpm*) ;; *) continue ;; esac
    p=\$(rpm -qp --nosignature --nodigest --qf '%%{NAME} %%{VERSION}-%%{RELEASE}\\n' "\$f" 2>/dev/null) || continue
    case "\$p" in "arx "*) printf '%%s\\n' "\${p#arx }"; return 0 ;; esac
  done
}
newer() {
  case "\$1" in ""|*[!A-Za-z0-9.+~^_-]*) return 1 ;; esac
  higher=\$(rpm --eval "%%{lua: print(rpm.vercmp('\$1', '$RPMVER-$RELEASE'))}" 2>/dev/null) || higher=""
  [ "\$higher" = 1 ]
}
@ARX_PKG_STOP@
rc=0; to=\$(\$T /usr/bin/arx authorize-upgrade --check upgrade) || rc=\$?
[ -n "\$to" ] || to=\$(opened)
if [ "\$rc" = 124 ] || [ "\$rc" = 137 ]; then
  if newer "\$to"; then
    if enforced; then
      echo "arx: the package check did not answer in 20 s and a newer Arx has to be one its maintainer signed: refused (fix Arx: systemctl status arx)" >&2; rc=3
    fi
  elif governed; then
    echo "arx: the permit check did not answer in 20 s and this server is governed by Arx accounts: refused (fix Arx: systemctl status arx)" >&2; rc=3
  fi
fi
[ "\$rc" = 3 ] && exit 1
newer "\$to" && exit 0
[ -d /run/systemd/system ] || exit 0
[ "\$to" = "$RPMVER-$RELEASE" ] && exit 0
arx_leave_for_downgrade "\$to" || exit 1
exit 0

%postun
# \$1 = 0: Arx se va del todo. El repositorio que puso install.sh (con su marca) también: sin Arx no queda nada suyo.
# Su configuración y su estado se quedan (rpm no distingue quitar de purgar): los borra  arx uninstall , antes
# Con la marca de un arx uninstall a medias, nada (dnf no aborta por un fallo aquí): se dice cómo acabar
if [ "\$1" -eq 0 ] && [ -e /var/lib/arx/uninstall-unfinished ]; then
  echo "arx: an uninstall of Arx did not finish: /etc/arx and /var/lib/arx are kept. To finish it, install Arx again and run:  sudo arx uninstall  then  sudo dnf remove arx" >&2
elif [ "\$1" -eq 0 ]; then
  # las versiones de ZFS que retuvo un guardián que no llegó a soltarlas se quedan, sin el hold
  if [ -d /sys/module/zfs ] && command -v zfs >/dev/null 2>&1; then
    timeout -k 5 60 sh -c 'zfs list -H -t snapshot -o name,userrefs 2>/dev/null | grep -Ev "[[:space:]]0\$" | cut -f1 |
      grep -E "@arx-[0-9]{8}T[0-9]{6}\$" |
      while IFS= read -r snap; do zfs release arx "\$snap" </dev/null 2>/dev/null || true; done' || true
  fi
  rm -rf /run/arx
  # Lo que %preun encontró sin nada guardado (después de un arx uninstall) lo han vuelto a abrir las órdenes de esta
  # retirada: se va con el paquete
  if [ -f /run/arx-nothing-kept ]; then rm -rf /etc/arx /var/lib/arx; fi
fi
rm -f /run/arx-nothing-kept
if [ "\$1" -eq 0 ] && head -n 1 /etc/yum.repos.d/arx.repo 2>/dev/null | grep -q '^# Arx: signed repository'; then
  rm -f /etc/yum.repos.d/arx.repo /etc/pki/rpm-gpg/RPM-GPG-KEY-arx
fi
exit 0
EOF

# 0.1.2: lo que para las unidades de Arx sin fiarse del código de `systemctl stop` (packaging/pkg-stop.sh), en %pre,
# %preun y %triggerprein (sin «%» ni comillas invertidas: va tal cual al spec)
"$PY" - "$TOP/SPECS/arx.spec" "$ROOT/packaging" <<'PY'
import base64, os, sys
path, d = sys.argv[1], sys.argv[2]
def text_of(name):
    with open(os.path.join(d, name), encoding="utf-8") as f:
        return f.read()
helpers, recovery = text_of("pkg-stop.sh"), text_of("pkg-recovery.sh")
with open(os.path.join(d, "tpm-precheck.py"), "rb") as f:
    recovery = recovery.replace("@ARX_TPM_PRECHECK_B64@\n", base64.encodebytes(f.read()).decode())
for t in (helpers, recovery):
    assert "%" not in t and "`" not in t
with open(path, encoding="utf-8") as f:
    text = f.read()
assert text.count("@ARX_PKG_STOP@\n") == 4 and text.count("@ARX_RECOVERY_CHECK@\n") == 1
with open(path, "w", encoding="utf-8") as f:
    f.write(text.replace("@ARX_PKG_STOP@\n", helpers).replace("@ARX_RECOVERY_CHECK@\n", recovery))
PY

# 05-A7: el mismo .rpm con el mismo SOURCE_DATE_EPOCH (rpm ≥ 4.14): fecha de construcción y de los ficheros fijas, sin
# el nombre de la máquina que construye.
# _rpmformat 4 (revisión 0.1.2, lab de la cadena): el runner de la CI (ubuntu-26.04, rpm 6.0.1) construía paquetes v6, y
# rpmsign solo les pone la firma v6 (etiqueta OPENPGP), que rpm 4.16 no lee: desde v0.1.0, `dnf install arx` del
# repositorio publicado fallaba en EL9 y Amazon Linux 2023 con «Package arx.noarch.rpm is not signed». Un paquete v4
# lo instala y lo verifica todo rpm desde 4.14; un rpm anterior a 6 no conoce la macro y no cambia nada.
# _binary_payload (0.1.3, A44): la compresión, escrita aquí; la de fábrica cambia con la versión de rpm y la distribución.
# _vendor y MAGIC (0.1.3, A44): rpm apunta en la cabecera la plataforma con el nombre de la distribución que construye y,
# por fichero, la clase que da libmagic, cuyo texto cambia con su versión. Con un nombre fijo y estas reglas, la cabecera
# solo depende del contenido. La de los guiones conserva la forma «… script … executable»: por ella saca rpm lo que
# necesita cada intérprete.
cat > "$TOP/magic" <<'EOF'
0	string	PK\003\004	Zip archive data
0	string	\037\213	gzip compressed data
0	string/t	#!/bin/sh	POSIX shell script text executable
0	string/t	#!/usr/bin/python3	Python script text executable
EOF
if ! MAGIC="$TOP/magic" rpmbuild --define "_vendor pc" --define "_binary_payload w9.gzdio" --define "_topdir $TOP" --define "_buildhost reproducible" --define "use_source_date_epoch_as_buildtime 1" \
     --define "clamp_mtime_to_source_date_epoch 1" --define "_rpmformat 4" -bb "$TOP/SPECS/arx.spec" >"$TOP/build.log" 2>&1; then
  cat "$TOP/build.log" >&2
  exit 1
fi
mkdir -p "$ROOT/dist"
OUT="$(find "$TOP/RPMS" -name '*.rpm' | head -1)"
cp "$OUT" "$ROOT/dist/"
cp "$OUT" "$ROOT/dist/arx.noarch.rpm"
echo "OK: $ROOT/dist/$(basename "$OUT") (+ dist/arx.noarch.rpm)"
