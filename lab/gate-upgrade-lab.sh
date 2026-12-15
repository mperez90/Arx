#!/usr/bin/env bash
# Lab de actualización real desde v0.1.1.1 (revisión 0.1.2, gatefix, segunda pasada), en una VM de Lima con el LSM bpf
# (Debian 13). Un arx-gate anterior a 0.1.2 podía quedarse colgado al pararlo (D en fsnotify_destroy_group) si alguien
# esperaba su respuesta a una apertura; el preinst del paquete nuevo lo para con packaging/gate-rescue.py.
#   1. el .deb de la release v0.1.1.1 (GitHub, comprobado con su SHA256SUMS) y el de este árbol, construido en la VM
#      con la versión ARX_UPGRADE_TO (0.1.2: mayor que la instalada, como una actualización de verdad);
#   2. ARX_UPGRADE_ROUNDS (4) vueltas: v0.1.1.1 desde cero, en guardia, gate observando, cebos y (según
#      ARX_UPGRADE_PROTECT, «1 1 1 0»: una por vuelta) la autoprotección; con sudo y cat /etc/shadow abriendo sin parar
#      lo que el gate retiene, `dpkg -i` del paquete nuevo. Pasa si dpkg acaba bien, el gate viejo nunca se queda en
#      fsnotify_destroy_group, nada espera a fanotify después, guardián y gate nuevos activos, el auxiliar anotó cómo lo
#      paró (A: pidfd_getfd; B: con la autoprotección de 0.1.1.1, que lo impide) y sudo responde. Además, otro
#      producto con grupo de permiso (lab/gate-upgrade/other-product.py) contesta a los 3 s y alguien lo espera sin
#      parar: el auxiliar nunca lo mata (revisión de gatefix2).
# Deja la VM sin Arx.
#   bash lab/gate-upgrade-lab.sh        ARX_LIMA_VICTIM=cobk-d13 bash lab/gate-upgrade-lab.sh
set -uo pipefail
cd "$(dirname "$0")/.."
VM=${ARX_LIMA_VICTIM:-cobk-d13}
FROM=${ARX_UPGRADE_FROM:-v0.1.1.1}
TO=${ARX_UPGRADE_TO:-0.1.2}
ROUNDS=${ARX_UPGRADE_ROUNDS:-4}
read -r -a PROTECT <<<"${ARX_UPGRADE_PROTECT:-1 1 1 0}"
vb() { limactl shell "$VM" sudo bash -c "$1"; }
limactl list --format '{{.Status}}' "$VM" 2>/dev/null | grep -q Running || limactl start "$VM" >/dev/null 2>&1

echo "▸ $FROM (release) y este árbol como $TO"
DL=$(mktemp -d)
trap 'rm -rf "$DL"' EXIT
gh release download "$FROM" --repo mperez90/Arx --pattern arx_all.deb --pattern SHA256SUMS --dir "$DL" >/dev/null || {
    echo "  ✗ no se pudo bajar $FROM"; exit 1; }
(cd "$DL" && grep ' arx_all.deb$' SHA256SUMS | shasum -a 256 -c - >/dev/null) || { echo "  ✗ SHA256 de $FROM"; exit 1; }
vb "rm -rf /tmp/arxsrc /var/tmp/arxlab-up; mkdir -p /tmp/arxsrc /var/tmp/arxlab-up"
# lo que piden los dos paquetes (Depends: auditd; Recommends: nftables)
vb "dpkg -s nftables auditd >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 \
    install -y -qq nftables auditd >/dev/null 2>&1; systemctl enable --now auditd >/dev/null 2>&1; true"
# con nombre de paquete de Arx (arx_<versión>_all.deb): el guardián viejo solo acepta pararse durante una transacción
# cuyos argumentos nombran un paquete de Arx, como hace apt con /var/cache/apt/archives/arx_…_all.deb
OLDDEB=/var/tmp/arxlab-up/arx_${FROM#v}_all.deb
NEWDEB=/var/tmp/arxlab-up/arx_${TO}_all.deb
limactl copy "$DL/arx_all.deb" "$VM:/tmp/arx-old.deb" && vb "mv /tmp/arx-old.deb $OLDDEB"
git archive HEAD src packaging lab/gate-restart/acct.sh lab/gate-upgrade | limactl shell "$VM" sudo tar xf - -C /tmp/arxsrc
vb "cp /tmp/arxsrc/lab/gate-restart/acct.sh /tmp/arxsrc/lab/gate-upgrade/* /var/tmp/arxlab-up/
    cd /tmp/arxsrc && sed -i 's/^__version__ = .*/__version__ = \"$TO\"/' src/arx/__init__.py \
    && packaging/build-deb.sh >/tmp/arxlab-up-build.log 2>&1 && cp dist/arx_all.deb $NEWDEB" \
    || { echo "  ✗ no se construyó el paquete"; exit 1; }
vb "dpkg-deb -f $OLDDEB Version; dpkg-deb -f $NEWDEB Version" | sed 's/^/  versión: /'

echo "▸ $ROUNDS actualizaciones reales"
limactl shell "$VM" sudo env ARX_UPGRADE_LOOPS="${ARX_UPGRADE_LOOPS:-1}" timeout 7200 bash /var/tmp/arxlab-up/upgrade.sh \
    "$OLDDEB" "$NEWDEB" "$ROUNDS" "${PROTECT[@]}"
RC=$?
vb "rm -rf /tmp/arxsrc /var/tmp/arxlab-up /tmp/arxlab-up-*.log /var/tmp/arxlab-lastwin"
echo "gate-upgrade-lab: $([ "$RC" = 0 ] && echo "todo limpio" || echo "FALLOS")"
exit "$RC"
