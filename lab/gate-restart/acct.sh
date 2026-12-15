#!/bin/bash
# Dentro de la VM, como root: `arx …` con la cuenta del lab (su clave y un código TOTP nuevo por stdin, como cualquier
# script sin terminal). Cada código vale una sola vez: si ya se usó el de esta ventana de 30 s, se espera a la siguiente.
ACCT=${ARX_LAB_ACCT:-labadmin}
KEY=${ARX_LAB_KEY:-una clave larga del laboratorio}
LAST=/var/tmp/arxlab-lastwin
w=$(( $(date +%s) / 30 ))
if [ "$w" = "$(cat "$LAST" 2>/dev/null)" ]; then sleep $(( 30 - $(date +%s) % 30 + 1 )); w=$(( $(date +%s) / 30 )); fi
echo "$w" > "$LAST"
c=$(python3 -c "import base64, sys, time
sys.path.insert(0, '/usr/lib/arx/arx.pyz')
from arx import config, totp
print(totp._code(base64.b32decode(config.load_secrets()['accounts_totp']['$ACCT']), int(time.time() // 30)))")
printf '%s\n%s\n' "$KEY" "$c" | ARX_ACCOUNT=$ACCT arx "$@"
