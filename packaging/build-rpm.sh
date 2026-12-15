#!/usr/bin/env bash
# Construye el paquete .rpm de Arx Core (noarch) para EL9/EL10, Fedora y Amazon Linux 2023 (W9, 0.1.0).
#
# Requiere rpmbuild (dnf install rpm-build). Mismo contenido que el .deb:
#   /usr/lib/arx/arx.pyz      el agente (zipapp de un fichero)
#   /usr/bin/arx              envoltorio que elige un Python ≥ 3.10 (en EL9 el de sistema es 3.9: python3.11/3.12)
#   /usr/share/man/man1/arx.1.gz
# Las unidades de systemd no van en el paquete: las escribe `arx service install` (fuente única), como en Debian.
#
# Scriptlets con el orden de rpm en una actualización: %pre NUEVO → ficheros nuevos → %post NUEVO → %preun VIEJO →
# borrar los viejos → %postun VIEJO. Como en el .deb: el guardián y el gate no corren sobre un archive que cambia
# (zipimport reabre arx.pyz en cada import perezoso, B63), y al desinstalar no queda nada suyo.
#
#   packaging/build-rpm.sh [version]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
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
# sin __pycache__ (de quien construye) y comprimido
"$PY" - "$ROOT/src" "$TOP/stage/arx.pyz" <<'PYEOF'
import sys, zipapp
zipapp.create_archive(sys.argv[1], sys.argv[2], interpreter="/usr/bin/env python3", main="arx.cli:entry",
                      filter=lambda p: "__pycache__" not in p.parts and p.suffix != ".pyc", compressed=True)
PYEOF
gzip -9n -c "$ROOT/packaging/arx.1" > "$TOP/stage/arx.1.gz"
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
%global __requires_exclude ^/usr/bin/env\$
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

%files
/usr/lib/arx/arx.pyz
/usr/bin/arx
/usr/share/man/man1/arx.1.gz
%dir /usr/lib/arx

%pre
# \$1 = 1 instalación, ≥ 2 actualización. Antes de sustituir el archive (zipimport lo reabre en cada import perezoso,
# B63): el gate se para y el guardián se para con una parada planeada y una marca para volver a arrancarlo, como el
# preinst del .deb. También en una instalación (\$1 = 1) que sustituye a un Arx instalado a mano que ya corre.
# rc14: bajar de versión solo con el permiso de una cuenta (sudo arx authorize-upgrade --to <versión>). Lo comprueba
# el Arx instalado (aún el anterior); uno anterior a 0.1.0 no sabe de permisos. Solo «negado» (3) aborta.
if [ "\$1" -ge 2 ] && [ -x /usr/bin/arx ] && /usr/bin/arx authorize-upgrade --help >/dev/null 2>&1; then
  rc=0; /usr/bin/arx authorize-upgrade --check upgrade --to "$VERSION" || rc=\$?
  [ "\$rc" = 3 ] && exit 1
fi
MARK=/run/arx/package-upgrade-active
if [ -d /run/systemd/system ] && { [ "\$1" -ge 2 ] || [ -f /etc/systemd/system/arx.service ]; }; then
  systemctl stop arx-gate.service 2>/dev/null || true
  state=\$(systemctl show -p ActiveState --value arx.service 2>/dev/null) || state=""
  case "\$state" in
    inactive|failed) ;;  # parado; una marca superviviente es de una operación que no llegó a arrancarlo
    deactivating) systemctl stop arx.service ;;
    "")
      echo "arx: cannot read the state of arx.service; not replacing Arx under a possibly running daemon" >&2
      exit 1
      ;;
    *)
      mkdir -p /run/arx
      : > "\$MARK"
      : > /run/arx/planned-stop
      if [ -f /etc/systemd/system/arx.service.d/50-arx-protect.conf ]; then
        rm -f /etc/systemd/system/arx.service.d/50-arx-protect.conf
        systemctl daemon-reload 2>/dev/null || true
      fi
      if ! systemctl stop arx.service; then
        rm -f "\$MARK" /run/arx/planned-stop
        echo "arx: arx.service could not be stopped; not replacing Arx under a running daemon" >&2
        exit 1
      fi
      rm -f /run/arx/planned-stop
      ;;
  esac
fi
exit 0

%post
MARK=/run/arx/package-upgrade-active
if [ -d /run/systemd/system ] && [ -f /etc/systemd/system/arx.service ]; then
  /usr/bin/arx service refresh-maintenance >/dev/null 2>&1 || true
  if [ -f "\$MARK" ]; then
    if systemctl start arx.service; then rm -f "\$MARK"; else
      echo "arx: arx.service did not start after the upgrade; fix it and start it" >&2
    fi
  fi
fi
if [ "\$1" -eq 1 ]; then
  cat <<'MSG'

Arx installed. To put it on guard:
  sudo arx setup            # language, LLM model, authorization word, license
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
if [ "\$1" -eq 0 ]; then
  rc=0; /usr/bin/arx authorize-upgrade --check remove || rc=\$?
  [ "\$rc" = 3 ] && exit 1
fi
if [ "\$1" -eq 0 ] && [ -d /run/systemd/system ]; then
  rc=0; ARX_PKG_SCRIPT=1 /usr/bin/arx service uninstall >/dev/null 2>&1 || rc=\$?
  if [ "\$rc" = 3 ]; then
    echo "arx: self-protection is on. Open it with your word first:  sudo arx protect unlock  (or: arx protect off)" >&2
    exit 1
  fi
  if [ "\$rc" != 0 ]; then
    systemctl disable --now arx arx-gate arx-firewall 2>/dev/null || true
    rm -f /etc/systemd/system/arx.service /etc/systemd/system/arx-firewall.service \\
      /etc/systemd/system/arx-down.service /etc/systemd/system/arx-revive.service \\
      /etc/systemd/system/arx-revive.timer /etc/systemd/system/arx-maintenance.slice \\
      /etc/systemd/system/arx-gate.service /etc/audit/rules.d/50-arx.rules
    systemctl daemon-reload 2>/dev/null || true
  fi
fi
exit 0
EOF

if ! rpmbuild --define "_topdir $TOP" -bb "$TOP/SPECS/arx.spec" >"$TOP/build.log" 2>&1; then
  cat "$TOP/build.log" >&2
  exit 1
fi
mkdir -p "$ROOT/dist"
OUT="$(find "$TOP/RPMS" -name '*.rpm' | head -1)"
cp "$OUT" "$ROOT/dist/"
cp "$OUT" "$ROOT/dist/arx.noarch.rpm"
echo "OK: $ROOT/dist/$(basename "$OUT") (+ dist/arx.noarch.rpm)"
