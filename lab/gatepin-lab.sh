#!/usr/bin/env bash
# Lab de gatepin (0.1.2): el backend bpf-lsm del gate fijado en el conjunto de la autoprotección, con paquetes de verdad,
# en una VM de Lima con `bpf` en lsm= (Ubuntu 24.04 o Debian 13). Dos vueltas:
#   · v0.1.1.1 (release, comprobada con su SHA256SUMS) → este árbol; SIGKILL al gate; el gate que no vuelve (plazo del
#     latido, 5 min); desinstalar con el permiso de retirada;
#   · 0.1.2rc3 (ARX_GATEPIN_RC3=ruta del .deb) → este árbol; SIGKILL; arx protect off y arx gate observe.
# Este árbol se construye en la VM con la versión ARX_GATEPIN_TO (0.1.2+gatepin: mayor que las dos de partida).
#   ARX_LIMA_VICTIM=imp-u24 ARX_GATEPIN_RC3=…/arx_all.deb bash lab/gatepin-lab.sh
set -uo pipefail
cd "$(dirname "$0")/.."
VM=${ARX_LIMA_VICTIM:?la VM}
TO=${ARX_GATEPIN_TO:-0.1.2+gatepin}
vb() { limactl shell "$VM" sudo bash -c "$1"; }
DL=$(mktemp -d); trap 'rm -rf "$DL"' EXIT
gh release download v0.1.1.1 --repo mperez90/Arx --pattern arx_all.deb --pattern SHA256SUMS --dir "$DL" >/dev/null || exit 1
(cd "$DL" && grep ' arx_all.deb$' SHA256SUMS | shasum -a 256 -c - >/dev/null) || { echo "✗ SHA256 de v0.1.1.1"; exit 1; }
# lab14: sin los temporizadores de apt (un apt-daily a mitad de pasada coge el cerrojo de dpkg)
vb "systemctl disable --now apt-daily.timer apt-daily-upgrade.timer >/dev/null 2>&1; true"
# y cada pasada desde un arranque limpio (lo fijado en bpffs de la anterior no pasa a la siguiente)
fresh() { limactl stop "$VM" >/dev/null 2>&1; limactl start "$VM" >/dev/null 2>&1; }
vb "rm -rf /tmp/arxsrc /var/tmp/gp; mkdir -p /tmp/arxsrc /var/tmp/gp
    dpkg -s nftables auditd >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nftables auditd >/dev/null 2>&1; true"
limactl copy "$DL/arx_all.deb" "$VM:/tmp/a.deb" && vb "mv /tmp/a.deb /var/tmp/gp/arx_0.1.1.1_all.deb"
if [ -n "${ARX_GATEPIN_RC3:-}" ]; then
    limactl copy "$ARX_GATEPIN_RC3" "$VM:/tmp/b.deb" && vb "mv /tmp/b.deb /var/tmp/gp/arx_0.1.2rc3_all.deb"
fi
git archive HEAD src packaging lab/gatepin | limactl shell "$VM" sudo tar xf - -C /tmp/arxsrc
# revisión gatepin N3: el paquete del lab (solo aquí, nunca en el repo) cuelga el bucle del relevo si existe
# /run/arxlab-relay-stall, para probar su vigía y el apagado con el relevo colgado
vb "cp /tmp/arxsrc/lab/gatepin/* /var/tmp/gp/
    cd /tmp/arxsrc && sed -i 's/^__version__ = .*/__version__ = \"$TO\"/' src/arx/__init__.py \
    && python3 - <<'PY'
p = 'src/arx/modules/gaterelay.py'
s = open(p).read()
mark = '        \"\"\"Un repaso: latido, lo negado, su cgroup y el gate nuevo. «done» si lo pasó.\"\"\"\n'
assert mark in s
s = s.replace(mark, mark + '        if os.path.exists(\"/run/arxlab-relay-stall\"):\n            time.sleep(86400)\n', 1)
open(p, 'w').write(s)
PY
    packaging/build-deb.sh >/tmp/gp-build.log 2>&1 && cp dist/arx_all.deb /var/tmp/gp/arx_${TO}_all.deb" \
    || { echo "✗ no se construyó el paquete"; exit 1; }
RC=0
if [ "${ARX_GATEPIN_ONLY_HOLD:-0}" = 1 ]; then ARX_GATEPIN_ONLY_RC3=1; fi
if [ "${ARX_GATEPIN_ONLY_ORPHAN:-0}" = 1 ]; then   # solo la pasada del huérfano
    ARX_GATEPIN_ONLY_RC3=1; ARX_GATEPIN_ONLY_HOLD=1; ARX_GATEPIN_HOLD=0; ARX_GATEPIN_STALL=0
fi
if [ "${ARX_GATEPIN_ONLY_RC3:-0}" != 1 ]; then
    fresh; limactl shell "$VM" sudo env GRACE=1 timeout 3600 bash /var/tmp/gp/run.sh /var/tmp/gp/arx_0.1.1.1_all.deb \
        "/var/tmp/gp/arx_${TO}_all.deb" v0.1.1.1 remove || RC=1
fi
if [ -n "${ARX_GATEPIN_RC3:-}" ] && [ "${ARX_GATEPIN_ONLY_HOLD:-0}" != 1 ]; then
    fresh; limactl shell "$VM" sudo timeout 3600 bash /var/tmp/gp/run.sh /var/tmp/gp/arx_0.1.2rc3_all.deb \
        "/var/tmp/gp/arx_${TO}_all.deb" 0.1.2rc3 off || RC=1
fi
# revisión gatepin M5 y M4: el gate nuevo no arranca y el relevo se queda (run.sh … hold); con él sujetando, un
# reinicio que se cancela al momento (lo lanza una unidad sin dependencias por defecto y deja lo que ve en /var/lib:
# el agente de Lima no vuelve a conectar en ese arranque), y después un apagado de verdad (limactl stop)
if [ "${ARX_GATEPIN_HOLD:-1}" = 1 ] && [ -n "${ARX_GATEPIN_RC3:-}" ]; then
    fresh; limactl shell "$VM" sudo timeout 3600 bash /var/tmp/gp/run.sh /var/tmp/gp/arx_0.1.2rc3_all.deb \
        "/var/tmp/gp/arx_${TO}_all.deb" "0.1.2rc3 (relevo sin gate)" hold || RC=1
    RP=$(vb "systemctl show -p MainPID --value arx-gate-relay" | tr -d '[:space:]')
    limactl shell "$VM" sudo tee /var/lib/arxlab-relay-cancel.sh >/dev/null <<'SH'
#!/bin/sh
systemctl start --no-block reboot.target
sleep 1
systemctl cancel
sleep 30
{
  systemctl is-active arx-gate-relay
  systemctl show -p MainPID --value arx-gate-relay
  python3 -c 'import json; print(json.load(open("/run/arx/gate-relay.json")).get("phase"))'
} > /var/lib/arxlab-relay-cancel.txt
sync
SH
    vb "chmod 755 /var/lib/arxlab-relay-cancel.sh; rm -f /var/lib/arxlab-relay-cancel.txt; \
        systemd-run --unit=arxlab-cancel -p DefaultDependencies=no --collect /bin/sh /var/lib/arxlab-relay-cancel.sh" \
        >/dev/null 2>&1
    sleep 45
    # revisión gatepin N3: el apagado con el bucle del relevo colgado (lo latido y el final del apagado van aparte)
    vb "touch /run/arxlab-relay-stall"; sleep 5
    T0=$(date +%s); limactl stop "$VM" >/dev/null 2>&1; T1=$(date +%s); limactl start "$VM" >/dev/null 2>&1
    GOT=$(vb "cat /var/lib/arxlab-relay-cancel.txt 2>/dev/null" | tr '\n' ' ')
    echo "── M4: relevo $RP; tras el reinicio cancelado: $GOT; apagar la VM con el relevo vivo: $((T1 - T0)) s"
    set -- $GOT
    if [ "${1:-}" = active ] && [ "${2:-}" = "$RP" ] && [ "${3:-}" = holding ]; then
        echo "  ✓ M4: el reinicio cancelado no saca al relevo (sigue el mismo, sujetando)"
    else echo "  ✗ M4: el reinicio cancelado sacó al relevo"; RC=1; fi
    # al final del apagado (PID 1 ya es systemd-shutdown, el diario ya no escribe) el relevo sale con el SIGTERM; si lo
    # negara, systemd-shutdown esperaría su plazo (90 s) antes de seguir
    if [ "$((T1 - T0))" -lt 80 ]; then echo "  ✓ M4/N3: un apagado de verdad con el relevo vivo (y su bucle colgado) no se queda esperando"
    else echo "  ✗ M4: el apagado tardó $((T1 - T0)) s"; RC=1; fi
    vb "bash /var/tmp/gp/run.sh --clean" >/dev/null 2>&1
fi
# lab14: el conjunto huérfano tras purgar con un relevo colgado (run.sh … orphan), sin reiniciar entre medias
if [ "${ARX_GATEPIN_ORPHAN:-1}" = 1 ] && [ -n "${ARX_GATEPIN_RC3:-}" ]; then
    fresh; limactl shell "$VM" sudo timeout 3600 bash /var/tmp/gp/run.sh /var/tmp/gp/arx_0.1.2rc3_all.deb \
        "/var/tmp/gp/arx_${TO}_all.deb" "0.1.2rc3 (huérfano)" orphan || RC=1
    vb "bash /var/tmp/gp/run.sh --clean" >/dev/null 2>&1
fi
# revisión gatepin N3: el vigía del relevo (run.sh … stall)
if [ "${ARX_GATEPIN_STALL:-1}" = 1 ] && [ -n "${ARX_GATEPIN_RC3:-}" ]; then
    fresh; limactl shell "$VM" sudo timeout 3600 bash /var/tmp/gp/run.sh /var/tmp/gp/arx_0.1.2rc3_all.deb \
        "/var/tmp/gp/arx_${TO}_all.deb" "0.1.2rc3 (relevo colgado)" stall || RC=1
    vb "bash /var/tmp/gp/run.sh --clean" >/dev/null 2>&1
fi
vb "rm -rf /tmp/arxsrc /var/tmp/gp /var/tmp/arxlab-lastwin /tmp/gp-*.log /root/lab-totp-* /var/lib/arxlab-relay-cancel.*"
echo "gatepin-lab: $([ "$RC" = 0 ] && echo "todo en orden" || echo "FALLOS")"
exit "$RC"
