#!/bin/bash
# Lab C1/C4/W2 (root, con swtpm y tpm2-tools): lo que el TPM puede hacer por Arx, con un TPM simulado.
#   1. El secreto TOTP como llave HMAC importada en el TPM: el código sale del TPM y coincide con el del autenticador;
#      lo que queda en disco (pub/priv envueltos) no sirve sin ESE TPM.
#   2. Sello por fase: un secreto atado al valor actual de un PCR se abre; tras extender el PCR («Arx ya arrancó»),
#      nada en ese arranque lo vuelve a abrir.
#   3. Contador NV monotónico: solo sube (lo que daría la retención contada del registro).
#   4. Llave de firma no exportable (el testigo): firma dentro del TPM; la privada nunca sale.
set -u
D=$(mktemp -d /tmp/imp-tpm.XXXX); chmod 755 "$D"; cd "$D"
swtpm socket --tpmstate dir="$D" --tpm2 --server type=tcp,port=2321 --ctrl type=tcp,port=2322 --flags not-need-init,startup-clear >/dev/null 2>&1 &
P1=$!
sleep 1.5
export TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=2321"
ok=0; bad=0
fl() { tpm2_flushcontext -t >/dev/null 2>&1; tpm2_flushcontext -s >/dev/null 2>&1; }   # sin gestor de recursos: soltar lo cargado
check() { if [ "${2:-1}" = 0 ]; then echo "✓ $1"; ok=$((ok+1)); else echo "✗ $1"; bad=$((bad+1)); fi; }
tpm2_createprimary -Q -C o -g sha256 -G ecc -c prim.ctx
fl
# 1. TOTP en el TPM
head -c 20 /dev/urandom > secret.bin
AUTH=$(head -c 16 /dev/urandom | xxd -p)
tpm2_import -Q -C prim.ctx -G hmac:sha1 -i secret.bin -u totp.pub -r totp.priv -p "hex:$AUTH"
fl
tpm2_load -Q -C prim.ctx -u totp.pub -r totp.priv -c totp.ctx
fl
T=$(( $(date +%s) / 30 )); printf '%016x' $T | xxd -r -p > counter.bin
TPM_MAC=$(tpm2_hmac -c totp.ctx -g sha1 -p "hex:$AUTH" --hex counter.bin)
fl
PY_MAC=$(python3 -c "import hmac,hashlib,sys; print(hmac.new(open('secret.bin','rb').read(), open('counter.bin','rb').read(), hashlib.sha1).hexdigest())")
check "el HMAC del TOTP sale del TPM y es el del autenticador" $([ "$TPM_MAC" = "$PY_MAC" ] && echo 0 || echo 1)
CODE=$(python3 -c "m=bytes.fromhex('$TPM_MAC'); o=m[-1]&15; print('%06d' % ((int.from_bytes(m[o:o+4],'big')&0x7fffffff)%1000000))")
echo "  código de ahora: $CODE"
tpm2_hmac -c totp.ctx -g sha1 -p "hex:00" --hex counter.bin >/dev/null 2>&1; R=$?
fl
check "sin el valor de autorización, el TPM no calcula el código" $([ $R != 0 ] && echo 0 || echo 1)
grep -q -F "$(xxd -p secret.bin | tr -d '\n')" <(xxd -p totp.priv | tr -d '\n') 2>/dev/null
check "el secreto no está en claro en lo que queda en disco" $([ $? != 0 ] && echo 0 || echo 1)
# otro TPM (otra máquina, el disco copiado) no carga el envoltorio
mkdir -p "$D/otro"; chmod 755 "$D/otro"
swtpm socket --tpmstate dir="$D/otro" --tpm2 --server type=tcp,port=2331 --ctrl type=tcp,port=2332 --flags not-need-init,startup-clear >/dev/null 2>&1 &
P2=$!
sleep 1.5
sleep 1.5
TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=2331" tpm2_createprimary -Q -C o -g sha256 -G ecc -c prim2.ctx
TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=2331" tpm2_flushcontext -t >/dev/null 2>&1
TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=2331" tpm2_load -Q -C prim2.ctx -u totp.pub -r totp.priv -c x.ctx >/dev/null 2>&1; R=$?
TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=2331" tpm2_flushcontext -t >/dev/null 2>&1
check "el envoltorio copiado a otra máquina no se carga" $([ $R != 0 ] && echo 0 || echo 1)
# 2. sello por fase (PCR 16 en el simulador; en producción un PCR no reiniciable: 11 con systemd-pcrphase, o 15)
echo -n "llave-de-arx" > seal.in
tpm2_pcrread -Q sha256:16 -o pcr.bin
tpm2_startauthsession -Q -S s.ctx
tpm2_policypcr -Q -S s.ctx -l sha256:16 -f pcr.bin -L pol.dat
tpm2_flushcontext -Q s.ctx
tpm2_create -Q -C prim.ctx -L pol.dat -i seal.in -u seal.pub -r seal.priv
fl
tpm2_load -Q -C prim.ctx -u seal.pub -r seal.priv -c seal.ctx
fl
OUT=$(tpm2_unseal -c seal.ctx -p pcr:sha256:16 2>/dev/null)
fl
check "antes de la fase, Arx abre lo sellado" $([ "$OUT" = "llave-de-arx" ] && echo 0 || echo 1)
tpm2_pcrextend 16:sha256=$(echo -n "arx: ya arrancó" | sha256sum | cut -d' ' -f1)
tpm2_unseal -c seal.ctx -p pcr:sha256:16 >/dev/null 2>&1; R=$?
fl
check "tras extender el PCR, nadie lo vuelve a abrir en este arranque" $([ $R != 0 ] && echo 0 || echo 1)
# 3. contador NV monotónico
tpm2_nvdefine -Q 0x1500016 -C o -s 8 -a "ownerread|ownerwrite|nt=counter|authread|authwrite"
tpm2_nvincrement -Q 0x1500016 -C o; A=$(tpm2_nvread -C o 0x1500016 2>/dev/null | xxd -p)
tpm2_nvincrement -Q 0x1500016 -C o; B=$(tpm2_nvread -C o 0x1500016 2>/dev/null | xxd -p)
check "el contador NV solo sube ($A → $B)" $([ $((16#$B)) -gt $((16#$A)) ] && echo 0 || echo 1)
tpm2_nvwrite -Q 0x1500016 -C o -i counter.bin >/dev/null 2>&1
check "no se puede escribir hacia atrás" $([ $? != 0 ] && echo 0 || echo 1)
# 4. llave de firma no exportable (testigo)
tpm2_create -Q -C prim.ctx -G ecc256:ecdsa -a "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|sign" -u w.pub -r w.priv
fl
tpm2_load -Q -C prim.ctx -u w.pub -r w.priv -c w.ctx
fl
echo "latido 42" > hb.txt
tpm2_sign -Q -c w.ctx -g sha256 -o hb.sig hb.txt && tpm2_verifysignature -Q -c w.ctx -g sha256 -m hb.txt -s hb.sig; R=$?
fl
check "el latido se firma dentro del TPM y se verifica con la pública" $R
tpm2_duplicate -Q -C prim.ctx -c w.ctx -G null -r dup.priv -s dup.seed >/dev/null 2>&1
check "la llave del testigo no se puede sacar (fixedtpm)" $([ $? != 0 ] && echo 0 || echo 1)
kill $P1 $P2 2>/dev/null; cd /; rm -rf "$D"
echo "RESULTADO: $ok bien, $bad mal"; [ $bad = 0 ]
