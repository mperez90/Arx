#!/bin/bash
# Lab de imposibles/08 desde el anfitrión: imapast contra el IMA de un núcleo real (Ubuntu 24.04) y la cita de swtpm.
#   lab/imposibles/ima-lab.sh <vm-lima>
# Fases: 1) política propuesta en /etc/ima/ima-policy (la carga systemd) y escenarios; 2) ima_policy=tcb en la línea
# de arranque (tmpfs sin medir); 3) cita del TPM sobre el PCR 10 rehecho con el registro real (swtpm, ECC y RSA) y un
# reinicio del TPM. Cada comprobación imprime OK/FAIL; al final, el recuento.
set -u
VM=${1:?vm}
HERE=$(cd "$(dirname "$0")/../.." && pwd)
OK=0; FAIL=0
sh_vm() { limactl shell "$VM" -- sudo bash -c "$1"; }
check() { if [ "$2" = "$3" ]; then echo "OK   $1"; OK=$((OK+1)); else echo "FAIL $1 (esperado $3, visto $2)"; FAIL=$((FAIL+1)); fi; }
jq_vm() { python3 -c "import json,sys; d=json.load(open('$1')); print(eval(sys.argv[1]))" "$2"; }
reboot_vm() { limactl stop "$VM" >/dev/null 2>&1; limactl start "$VM" >/dev/null 2>&1; }
OUT=$(mktemp -d)

# código de Arx dentro de la VM
tar -C "$HERE" -czf "$OUT/src.tgz" src lab/imposibles/ima_lab.py
limactl copy "$OUT/src.tgz" "$VM:/tmp/arxsrc.tgz"
sh_vm 'rm -rf /root/arx && mkdir -p /root/arx && tar -C /root/arx -xzf /tmp/arxsrc.tgz'
H="cd /root/arx && PYTHONPATH=/root/arx/src python3 lab/imposibles/ima_lab.py"

# ── fase 1: la política propuesta, cargada por systemd ───────────────────────────────────────────────────────────
sh_vm 'DEBIAN_FRONTEND=noninteractive apt-get -qq update >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y swtpm swtpm-tools tpm2-tools >/dev/null'
sh_vm "rm -f /etc/default/grub.d/99-arxlab.cfg; update-grub >/dev/null 2>&1; mkdir -p /etc/ima && cd /root/arx && PYTHONPATH=src python3 -c 'from arx.modules import imapast; open(\"/etc/ima/ima-policy\",\"w\").write(imapast.proposed_policy())'"
reboot_vm
sh_vm "$H log" > "$OUT/log1.json"; cat "$OUT/log1.json"
check "fase1: la política sale de /etc/ima/ima-policy" "$(jq_vm "$OUT/log1.json" 'd["source"]')" "file"
check "fase1: el registro binario es coherente (resumen de plantilla)" "$(jq_vm "$OUT/log1.json" 'd["template_hashes_ok"]==d["entries"]')" "True"
check "fase1: el binario y el de texto dicen lo mismo" "$(jq_vm "$OUT/log1.json" 'd["ascii_agrees"]')" "True"
check "fase1: sin TPM, el registro no tiene ancla" "$(jq_vm "$OUT/log1.json" 'd["anchor"]["anchor"]')" "no tpm"

scen_setup='set -e
systemctl stop arxlab-pkg arxlab-local arxlab-shm arxlab-memfd arxlab-mod arxlab-rep 2>/dev/null || true
systemctl reset-failed "arxlab-*" 2>/dev/null || true
cp /usr/bin/sleep /usr/local/bin/arxlab-sleep
cp /usr/bin/sleep /dev/shm/arxlab-shm && chmod 755 /dev/shm/arxlab-shm
cp /usr/bin/sleep /usr/local/bin/arxlab-rep
[ -f /root/tail.orig ] || cp -p /usr/bin/tail /root/tail.orig
cp -p /root/tail.orig /usr/bin/tail.arxlab && printf "\0" >> /usr/bin/tail.arxlab && mv -f /usr/bin/tail.arxlab /usr/bin/tail
systemd-run -q --unit arxlab-pkg /usr/bin/sleep 9999
systemd-run -q --unit arxlab-local /usr/local/bin/arxlab-sleep 9999
systemd-run -q --unit arxlab-shm /dev/shm/arxlab-shm 9999
systemd-run -q --unit arxlab-memfd /usr/bin/python3 -c "import os; fd=os.memfd_create(\"arxlab\"); os.write(fd, open(\"/usr/bin/sleep\",\"rb\").read()); os.execve(fd, [\"sleep\", \"9999\"], {})"
systemd-run -q --unit arxlab-mod /usr/bin/tail -f /dev/null
systemd-run -q --unit arxlab-rep /usr/local/bin/arxlab-rep 9999
sleep 1
cp /usr/bin/true /usr/local/bin/arxlab-rep.new && mv -f /usr/local/bin/arxlab-rep.new /usr/local/bin/arxlab-rep
cp -p /root/tail.orig /usr/bin/tail.arxlab && mv -f /usr/bin/tail.arxlab /usr/bin/tail'
UNITS="arxlab-pkg arxlab-local arxlab-shm arxlab-memfd arxlab-mod arxlab-rep"
sh_vm "$scen_setup"
sh_vm "$H scen $UNITS" > "$OUT/scen1.json"; cat "$OUT/scen1.json"
check "fase1: un binario del paquete, medido: explicado" "$(jq_vm "$OUT/scen1.json" 'd["arxlab-pkg"]["verdict"]')" "explained"
check "fase1: y judge lo deja en medio" "$(jq_vm "$OUT/scen1.json" 'd["arxlab-pkg"]["judged_sev"]')" "med"
check "fase1: PID 1, de antes de la política, no cuenta" "$(jq_vm "$OUT/scen1.json" 'd["arxlab-pkg"]["chain"][-1]["state"] in ("before_policy", "explained")')" "True"
check "fase1: copia en /usr/local: de ningún paquete" "$(jq_vm "$OUT/scen1.json" 'd["arxlab-local"]["verdict"]')" "unpackaged"
check "fase1: y judge la sube a alto" "$(jq_vm "$OUT/scen1.json" 'd["arxlab-local"]["judged_sev"]')" "high"
check "fase1: desde /dev/shm (tmpfs), medido por la política propuesta" "$(jq_vm "$OUT/scen1.json" 'd["arxlab-shm"]["chain"][0]["measured"]')" "True"
check "fase1: desde /dev/shm: de ningún paquete" "$(jq_vm "$OUT/scen1.json" 'd["arxlab-shm"]["verdict"]')" "unpackaged"
check "fase1: desde un memfd: medido" "$(jq_vm "$OUT/scen1.json" 'd["arxlab-memfd"]["chain"][0]["measured"]')" "True"
check "fase1: desde un memfd: de ningún paquete" "$(jq_vm "$OUT/scen1.json" 'd["arxlab-memfd"]["verdict"]')" "unpackaged"
check "fase1: ruta de paquete con otro contenido (aunque ya se restauró)" "$(jq_vm "$OUT/scen1.json" 'd["arxlab-mod"]["verdict"]')" "not_package_copy"
check "fase1: sustituido en disco tras arrancar: medido por su resumen" "$(jq_vm "$OUT/scen1.json" 'd["arxlab-rep"]["chain"][0]["measured"] and d["arxlab-rep"]["chain"][0]["deleted"]')" "True"

# ── fase 3 (antes de reiniciar): la cita de un TPM sobre el PCR 10 rehecho con el registro real ────────────────────
quote_once() {   # $1 = ecc|rsa, $2 = dir; deja q.msg q.sig ak.pub nonce y el número de medidas usadas
  sh_vm "set -e; D=$2; mkdir -p \$D; cd \$D; export TPM2TOOLS_TCTI=swtpm:host=127.0.0.1,port=2321
    tpm2_createek -Q -c ek.ctx -G rsa -u ek.pub
    tpm2_flushcontext -t; tpm2_flushcontext -s
    tpm2_createak -Q -C ek.ctx -c ak.ctx -G $1 -g sha256 -s $( [ "$1" = ecc ] && echo ecdsa || echo rsassa ) -u ak.pub -n ak.name
    tpm2_flushcontext -t; tpm2_flushcontext -s
    python3 -c 'import os; n=os.urandom(32); open(\"nonce\",\"wb\").write(n); print(n.hex())' > nonce.hex
    $H extends \$D/ext.txt > \$D/n.txt
    cd \$D
    xargs -a ext.txt -n 64 sh -c 'a=; for v; do a=\"\$a 10:sha256=\$v\"; done; tpm2_pcrextend \$a' _
    tpm2_quote -Q -c ak.ctx -l sha256:10 -q \$(cat nonce.hex) -m q.msg -s q.sig -g sha256
    tpm2_flushcontext -t >/dev/null 2>&1 || true"
}
sh_vm 'pkill -x swtpm; rm -rf /root/tpmst && mkdir -p /root/tpmst && (setsid swtpm socket --tpmstate dir=/root/tpmst --tpm2 --server type=tcp,port=2321 --ctrl type=tcp,port=2322 --flags not-need-init,startup-clear </dev/null >/dev/null 2>&1 &) ; sleep 1'
quote_once ecc /root/q-ecc
N=$(sh_vm 'cat /root/q-ecc/n.txt')
sh_vm "$H verify /root/q-ecc $N" > "$OUT/q-ecc.json"; cat "$OUT/q-ecc.json"
R1=$(jq_vm "$OUT/q-ecc.json" 'd["good"]["reset_count"]')
check "cita ECC: buena con el registro real" "$(jq_vm "$OUT/q-ecc.json" 'd["good"]["ok"]')" "True"
check "cita ECC: registro truncado" "$(jq_vm "$OUT/q-ecc.json" 'd["log_truncated"]["why"]')" "pcr digest"
check "cita ECC: una medida quitada" "$(jq_vm "$OUT/q-ecc.json" 'd["log_entry_removed"]["why"]')" "pcr digest"
check "cita ECC: dos medidas cambiadas de orden" "$(jq_vm "$OUT/q-ecc.json" 'd["log_reordered"]["why"]')" "pcr digest"
check "cita ECC: el firmante es la AK hija de esa EK" "$(jq_vm "$OUT/q-ecc.json" 'd["other_signer"]["why"]')" "signer"
check "cita ECC: otro nonce" "$(jq_vm "$OUT/q-ecc.json" 'd["other_nonce"]["why"]')" "nonce"
check "cita ECC: firma alterada" "$(jq_vm "$OUT/q-ecc.json" 'd["sig_flipped"]["why"]')" "signature"
check "cita ECC: cita alterada" "$(jq_vm "$OUT/q-ecc.json" 'd["attest_flipped"]["why"]')" "signature"
# reinicio del TPM (apagado y Startup(CLEAR)): resetCount sube y el testigo lo ve
sh_vm 'pkill -x swtpm; sleep 1; (setsid swtpm socket --tpmstate dir=/root/tpmst --tpm2 --server type=tcp,port=2321 --ctrl type=tcp,port=2322 --flags not-need-init,startup-clear </dev/null >/dev/null 2>&1 &) ; sleep 1'
quote_once rsa /root/q-rsa
N=$(sh_vm 'cat /root/q-rsa/n.txt')
sh_vm "$H verify /root/q-rsa $N $R1" > "$OUT/q-rsa.json"; cat "$OUT/q-rsa.json"
check "cita RSA: buena con el registro real" "$(jq_vm "$OUT/q-rsa.json" 'd["good"]["ok"]')" "True"
check "cita RSA: el testigo ve el reinicio del TPM" "$(jq_vm "$OUT/q-rsa.json" 'd["good"]["rebooted"]')" "True"
check "cita RSA: una medida quitada" "$(jq_vm "$OUT/q-rsa.json" 'd["log_entry_removed"]["why"]')" "pcr digest"
check "cita RSA: firma alterada" "$(jq_vm "$OUT/q-rsa.json" 'd["sig_flipped"]["why"]')" "signature"
sh_vm 'pkill -x swtpm; true'

# ── fase 2: ima_policy=tcb en la línea de arranque, sin /etc/ima/ima-policy ─────────────────────────────────────────
sh_vm 'rm -f /etc/ima/ima-policy; echo "GRUB_CMDLINE_LINUX_DEFAULT=\"\$GRUB_CMDLINE_LINUX_DEFAULT ima_policy=tcb\"" > /etc/default/grub.d/99-arxlab.cfg; update-grub >/dev/null 2>&1'
reboot_vm
sh_vm 'cat /proc/cmdline'
sh_vm "$H log" > "$OUT/log2.json"; cat "$OUT/log2.json"
check "fase2: la política sale de la línea de arranque" "$(jq_vm "$OUT/log2.json" 'd["source"]')" "cmdline:tcb"
check "fase2: el registro binario es coherente" "$(jq_vm "$OUT/log2.json" 'd["template_hashes_ok"]==d["entries"]')" "True"
sh_vm "$scen_setup"
sh_vm "$H scen $UNITS" > "$OUT/scen2.json"; cat "$OUT/scen2.json"
check "fase2: un binario del paquete: explicado (PID 1 medido desde el arranque)" "$(jq_vm "$OUT/scen2.json" 'd["arxlab-pkg"]["verdict"]+"/"+d["arxlab-pkg"]["chain"][-1]["state"]')" "explained/explained"
check "fase2: desde /dev/shm: tcb no mide tmpfs" "$(jq_vm "$OUT/scen2.json" 'd["arxlab-shm"]["chain"][0]["policy_measures"]')" "False"
check "fase2: desde /dev/shm: no medido" "$(jq_vm "$OUT/scen2.json" 'd["arxlab-shm"]["verdict"]')" "unmeasured"
check "fase2: y judge lo sube a alto" "$(jq_vm "$OUT/scen2.json" 'd["arxlab-shm"]["judged_sev"]')" "high"
check "fase2: desde un memfd: no medido (tmpfs)" "$(jq_vm "$OUT/scen2.json" 'd["arxlab-memfd"]["verdict"]')" "unmeasured"
check "fase2: copia en /usr/local: de ningún paquete" "$(jq_vm "$OUT/scen2.json" 'd["arxlab-local"]["verdict"]')" "unpackaged"

sh_vm 'systemctl stop arxlab-pkg arxlab-local arxlab-shm arxlab-memfd arxlab-mod arxlab-rep 2>/dev/null; rm -f /etc/default/grub.d/99-arxlab.cfg; update-grub >/dev/null 2>&1; true'
echo "== $OK OK, $FAIL FAIL"
rm -rf "$OUT"
[ "$FAIL" = 0 ]
