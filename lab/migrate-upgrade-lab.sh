#!/usr/bin/env bash
# Lab de actualización con ficheros editados a mano (U1, cuentasfix4): desde la versión anterior (ARX_MIG_FROM, la rama
# de 0.1.2rc3) al paquete de este árbol (como ARX_MIG_TO, mayor), con un .deb en Debian 13 y un .rpm en AlmaLinux 10, en
# VMs de Lima. En cada una: la versión anterior en guardia y con cuentas; config.json pasado a mano a UTF-16 con una
# clave repetida, su copia .bak con una clave repetida y accounts.json con la marca BOM y una clave repetida; después,
# el paquete nuevo. Pasa si la actualización dice que los pasó, los tres quedan en forma estricta diciendo lo mismo, los
# originales se guardan aparte, nada se aparta como dañado y arx y arx-gate arrancan con las cuentas. En el .deb, además,
# la bajada con permiso al paquete publicado de ARX_MIG_DOWN (0.1.1.1), un cambio allí y la vuelta; y en los dos, la
# autoprotección apagada a mano con el gate parado. En tres arranques de la VM (lo que deja un arranque en bpffs no pasa
# al siguiente): la actualización y la purga; una instalación de cero (con TPM, uno que Arx nunca usó), quitar con permiso
# y volver en el mismo arranque (una primera vez) y lo demás; y una instalación de cero (con TPM, la anterior se ve por su
# contador) y quitar sin permiso (no es una primera vez). ARX_MIG_TPM=1: con un TPM simulado (swtpm).
# Las VMs se crean si no están y se borran al terminar (ARX_LAB_KEEP=1 para dejarlas).
#   bash lab/migrate-upgrade-lab.sh            ARX_MIG_ONLY=deb bash lab/migrate-upgrade-lab.sh
set -uo pipefail
cd "$(dirname "$0")/.."
FROM=${ARX_MIG_FROM:-ab05a016}
FROMV=${ARX_MIG_FROMV:-0.1.2rc3}
TO=${ARX_MIG_TO:-0.1.2rc4}
DOWNV=${ARX_MIG_DOWN:-0.1.1.1}
HOSTW=$(mktemp -d); trap 'rm -rf "$HOSTW"' EXIT
VMS=("${ARX_MIG_DEB:-cf4-d13}:deb:debian-13" "${ARX_MIG_RPM:-cf4-a10}:rpm:almalinux-10")
RC=0

for spec in "${VMS[@]}"; do
    IFS=: read -r VM KIND TPL <<<"$spec"
    [ -n "${ARX_MIG_ONLY:-}" ] && [ "$ARX_MIG_ONLY" != "$KIND" ] && continue
    echo "━━ $KIND en $VM ($TPL)"
    # limactl list falla a veces un momento (otras VMs arrancando a la vez): se mira otra vez antes de crearla
    exists() { test -d "${LIMA_HOME:-$HOME/.lima}/$VM" && return 0
               for _ in 1 2 3 4 5; do limactl list --format '{{.Name}}' 2>/dev/null | grep -qx "$VM" && return 0; sleep 3
               done; return 1; }
    if ! exists; then
        limactl create --name "$VM" --tty=false --cpus 2 --memory 2 --disk "${ARX_MIG_DISK:-8}" "template://$TPL" \
            >/dev/null 2>&1 || exists \
            || { echo "  ✗ no se creó $VM"; RC=1; continue; }
    fi
    limactl list --format '{{.Status}}' "$VM" | grep -q Running || limactl start "$VM" >/dev/null 2>&1 \
        || { echo "  ✗ no arrancó $VM"; RC=1; continue; }
    vb() { limactl shell "$VM" sudo bash -c "$1"; }
    if vb "test -e /usr/lib/arx || systemctl list-unit-files 'arx*' 2>/dev/null | grep -q arx"; then
        # una VM reusada con Arx de antes: sin él y en un arranque nuevo (sin conjuntos fijados que queden de antes)
        vb "systemctl disable --now arx arx-gate arx-firewall >/dev/null 2>&1; true"
        limactl stop "$VM" >/dev/null 2>&1; limactl start "$VM" >/dev/null 2>&1 \
            || { echo "  ✗ no volvió $VM"; RC=1; continue; }
    fi
    if [ "$KIND" = deb ]; then
        vb "DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 update -qq >/dev/null 2>&1
            DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq nftables auditd \
            >/dev/null 2>&1; systemctl enable --now auditd >/dev/null 2>&1; true"
    else
        vb "dnf -y -q install rpm-build nftables audit python3 >/dev/null 2>&1; systemctl enable --now auditd \
            >/dev/null 2>&1; true"
    fi
    if [ "${ARX_MIG_TPM:-0}" = 1 ]; then
        # un TPM simulado (swtpm, por el proxy vTPM del núcleo): /dev/tpm0 y /dev/tpmrm0 como los de un TPM de verdad
        vb "command -v swtpm >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq \
                swtpm swtpm-tools >/dev/null 2>&1; true"
        vb "test -e /dev/tpmrm0 || { modprobe tpm_vtpm_proxy && mkdir -p /var/lib/arxlab-swtpm \
                && swtpm chardev --vtpm-proxy --tpm2 --tpmstate dir=/var/lib/arxlab-swtpm --daemon >/dev/null 2>&1; }
            for _ in 1 2 3 4 5; do test -e /dev/tpmrm0 && break; sleep 1; done; test -e /dev/tpmrm0" \
            || { echo "  ✗ sin TPM simulado"; RC=1; continue; }
        echo "  TPM simulado: /dev/tpmrm0"
    fi
    vb "rm -rf /tmp/arxold /tmp/arxnew /var/tmp/arxlab-mig; mkdir -p /tmp/arxold /tmp/arxnew /var/tmp/arxlab-mig"
    git archive "$FROM" src packaging | limactl shell "$VM" sudo tar xf - -C /tmp/arxold
    git archive HEAD src packaging lab/migrate-upgrade | limactl shell "$VM" sudo tar xf - -C /tmp/arxnew
    build="build-$KIND.sh"
    vb "cd /tmp/arxold && sed -i 's/^__version__ = .*/__version__ = \"$FROMV\"/' src/arx/__init__.py \
        && packaging/$build >/tmp/arxlab-mig-build-old.log 2>&1" || { echo "  ✗ no se construyó $FROMV"; RC=1; continue; }
    vb "cd /tmp/arxnew && sed -i 's/^__version__ = .*/__version__ = \"$TO\"/' src/arx/__init__.py \
        && packaging/$build >/tmp/arxlab-mig-build-new.log 2>&1" || { echo "  ✗ no se construyó $TO"; RC=1; continue; }
    if [ "$KIND" = deb ]; then
        # con nombre de paquete de Arx (arx_<versión>_all.deb, «~» para rc): el guardián anterior solo acepta pararse
        # durante una transacción que nombra un paquete de Arx
        vb "cp \$(ls /tmp/arxold/dist/arx_*_all.deb | grep -v '/arx_all.deb') /var/tmp/arxlab-mig/
            cp \$(ls /tmp/arxnew/dist/arx_*_all.deb | grep -v '/arx_all.deb') /var/tmp/arxlab-mig/"
        OLD=/var/tmp/arxlab-mig/arx_${FROMV/rc/~rc}_all.deb; NEW=/var/tmp/arxlab-mig/arx_${TO/rc/~rc}_all.deb
        DOWN=""
        for _ in 1 2 3; do   # la descarga, con reintento (una red que falla un momento)
            [ -z "$DOWNV" ] || [ -s "$HOSTW/arx_${DOWNV}_all.deb" ] && break
            gh release download "v$DOWNV" -p arx_all.deb -O "$HOSTW/arx_${DOWNV}_all.deb" --clobber >/dev/null 2>&1 \
                || sleep 10
        done
        if [ -n "$DOWNV" ] && [ -s "$HOSTW/arx_${DOWNV}_all.deb" ]; then
            for _ in 1 2; do
                limactl copy "$HOSTW/arx_${DOWNV}_all.deb" "$VM:/tmp/arx_${DOWNV}_all.deb" >/dev/null 2>&1 \
                    && vb "mv /tmp/arx_${DOWNV}_all.deb /var/tmp/arxlab-mig/" \
                    && DOWN=/var/tmp/arxlab-mig/arx_${DOWNV}_all.deb && break
                sleep 5
            done
        fi
        [ -n "$DOWNV" ] && [ -z "$DOWN" ] && { echo "  ✗ sin el paquete publicado de $DOWNV"; RC=1; }
    else
        # con su nombre de paquete de Arx (arx-<versión>…rpm): así se reconoce la instalación del paquete
        vb "mkdir -p /var/tmp/arxlab-mig/old /var/tmp/arxlab-mig/new
            cp \$(ls /tmp/arxold/dist/*.rpm | grep -v src.rpm | head -1) /var/tmp/arxlab-mig/old/
            cp \$(ls /tmp/arxnew/dist/*.rpm | grep -v src.rpm | head -1) /var/tmp/arxlab-mig/new/"
        OLD=$(vb "ls /var/tmp/arxlab-mig/old/*.rpm"); NEW=$(vb "ls /var/tmp/arxlab-mig/new/*.rpm"); DOWN=""
    fi
    vb "cp /tmp/arxnew/lab/migrate-upgrade/upgrade.sh /var/tmp/arxlab-mig/"
    # tres fases, cada una en un arranque de la VM (lo que depende del arranque: los conjuntos fijados de bpffs se van
    # al reiniciar; el TPM simulado conserva su estado)
    # ARX_MIG_PHASES: las fases (por omisión las tres; «protect-loop»: arx protect off/on repetido, con la CPU ocupada;
    # «protect-loop-es»: lo mismo con el servidor en español; «fresh-unlock»: una instalación de cero y la ventana de la
    # cuenta al poco; «perm-X-Y-Z»: de cero en ese orden de g (gate on), a (setup), s (service install --enforce) y
    # p (protect on); con «-es», en español; con «-sin», sin guardián)
    for phase in ${ARX_MIG_PHASES:-main rest after-boot}; do
        if [ "$phase" != main ]; then
            echo "  ▸ otro arranque de $VM"
            limactl stop "$VM" >/dev/null 2>&1; limactl start "$VM" >/dev/null 2>&1 \
                || { echo "  ✗ no volvió $VM"; RC=1; break; }
            if [ "${ARX_MIG_TPM:-0}" = 1 ]; then
                vb "modprobe tpm_vtpm_proxy && swtpm chardev --vtpm-proxy --tpm2 --tpmstate dir=/var/lib/arxlab-swtpm \
                        --daemon >/dev/null 2>&1; for _ in 1 2 3 4 5; do test -e /dev/tpmrm0 && break; sleep 1; done
                    test -e /dev/tpmrm0" || { echo "  ✗ sin TPM simulado tras el arranque"; RC=1; break; }
            fi
        fi
        limactl shell "$VM" sudo timeout "${ARX_MIG_PHASE_TIMEOUT:-1800}" bash /var/tmp/arxlab-mig/upgrade.sh "$KIND" "$OLD" "$NEW" "$DOWN" "$phase" \
            || RC=1
    done
    vb "rm -rf /tmp/arxold /tmp/arxnew /var/tmp/arxlab-mig /tmp/arxlab-mig-*.log"
    if [ "${ARX_LAB_KEEP:-0}" != 1 ]; then
        limactl stop "$VM" >/dev/null 2>&1; limactl delete "$VM" >/dev/null 2>&1
    fi
done
echo "migrate-upgrade-lab: $([ "$RC" = 0 ] && echo "todo bien" || echo "FALLOS")"
exit "$RC"
