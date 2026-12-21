#!/bin/bash
# Dentro de la VM, como root: `arx …` con la cuenta del lab (su clave y un código TOTP nuevo por stdin). El secreto se
# guarda al dar de alta la cuenta en /root/lab-totp-<cuenta> (desde 0.1.2 el gate se lo queda y sale de secrets.json).
# Cada código vale una vez: si ya se usó el de esta ventana de 30 s, se espera a la siguiente.
ACCT=${ARX_LAB_ACCT:-labadmin}
KEY=${ARX_LAB_KEY:-una clave larga del laboratorio}
LAST=/var/tmp/arxlab-lastwin
S=/root/lab-totp-$ACCT
if [ ! -s "$S" ]; then
    python3 -c "import json; print((json.load(open('/etc/arx/secrets.json')).get('accounts_totp') or {})['$ACCT'])" > "$S" \
        2>/dev/null && chmod 600 "$S"
fi
w=$(( $(date +%s) / 30 )); last=$(cat "$LAST" 2>/dev/null); last=${last:-0}
if [ "$w" -le "$last" ]; then sleep $(( 30 - $(date +%s) % 30 + 1 )); w=$(( $(date +%s) / 30 )); fi
echo "$w" > "$LAST"
c=$(python3 -c "import base64, hashlib, hmac, struct
h = hmac.new(base64.b32decode(open('$S').read().strip()), struct.pack('>Q', $w), hashlib.sha1).digest(); o = h[-1] & 15
print(str((struct.unpack('>I', h[o:o + 4])[0] & 0x7FFFFFFF) % 10 ** 6).zfill(6))")
printf '%s\n%s\n' "$KEY" "$c" | ARX_ACCOUNT=$ACCT arx "$@"
