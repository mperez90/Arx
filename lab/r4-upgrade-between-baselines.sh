#!/usr/bin/env bash
# Pista Q · R4 — actualización ENTRE BASES POR FICHERO (bloquea 0.0.9). Verificación REAL en contenedores.
#
# Piloto A: una base sellada por 0.0.9rc3 (ya por fichero) no vigilaba rc.local, el inicio de shells ni ld.so.conf.
# Al actualizar a rc4, cada fichero que ya estaba en esos grupos salió como «línea nueva»: 16 high + Tier 2 en
# u24, 8 en d13. Fix dev/0.0.9 1f16ed9 (meta.integrity_groups + adopción med). Este lab lo demuestra en real:
#
#   1) instala el .deb de rc3 (OLD_REF=b0ebc77) → setup → recon → learn ×2 → learn --seal
#   2) actualiza al .deb de dev/0.0.9 HEAD (NEW_REF)                    ← dpkg reemplaza el zipapp
#   3) una pasada de guardia:  ESPERADO  0 high/crit  ·  1 med integrity_watch_added
#   4) cambia /etc/profile.d (grupo shell_init, ya conocido):  ESPERADO  high  ← lo vigilado de verdad
#
# En contenedor no hay systemd: el preinst/postinst del .deb saltan su parte de systemd (se prueban en Lima con
# install-containers / idle-budget); aquí se fuerza la pasada con `arx guard --once`, que es donde ocurre la
# adopción. Dos distros, como el piloto. Requiere docker con red. No toca el host: todo vive en contenedores.
#
#   bash lab/r4-upgrade-between-baselines.sh
#   OLD_REF=b0ebc77 NEW_REF=dev/0.0.9 IMAGES="debian:13 ubuntu:24.04" bash lab/r4-upgrade-between-baselines.sh
set -uo pipefail
cd "$(dirname "$0")/.."
OLD_REF=${OLD_REF:-b0ebc77}                 # 0.0.9rc3: primera base por fichero, sin los 3 grupos nuevos
NEW_REF=${NEW_REF:-dev/0.0.9}               # HEAD con el fix 1f16ed9
IMAGES=${IMAGES:-"debian:13 ubuntu:24.04"}
WORD=palabra-del-lab
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
FAILED=0
pass() { echo "  [PASS] $1"; }
fail() { echo "  [FAIL] $1"; FAILED=1; }

OLD_SHA=$(git rev-parse --short "$OLD_REF"); NEW_SHA=$(git rev-parse --short "$NEW_REF")
echo "# R4 actualización entre bases por fichero · rc3 $OLD_SHA → $NEW_SHA · ${IMAGES}"

# ── construir los dos .deb en un builder debian:13 (el Mac no tiene dpkg-deb) ──────────────────────────
mkdir -p "$WORK/old" "$WORK/new" "$WORK/dist"
git archive --format=tar "$OLD_REF" src packaging | tar -x -C "$WORK/old"
git archive --format=tar "$NEW_REF" src packaging | tar -x -C "$WORK/new"
echo; echo "══ construir los .deb (debian:13) ══"
docker run --rm -v "$WORK:/w" debian:13 sh -c '
  apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq python3 >/dev/null 2>&1 &&
  cd /w/old && bash packaging/build-deb.sh >/dev/null 2>&1 && cp dist/arx_all.deb /w/dist/arx_old.deb &&
  cd /w/new && bash packaging/build-deb.sh >/dev/null 2>&1 && cp dist/arx_all.deb /w/dist/arx_new.deb' \
  && [ -s "$WORK/dist/arx_old.deb" ] && [ -s "$WORK/dist/arx_new.deb" ] \
  || { echo "[FAIL] no se pudieron construir los .deb"; exit 1; }
ls -l "$WORK/dist"/*.deb | awk '{print "  " $NF " " $5 " bytes"}'

# El veredicto sobre incidents.jsonl vive en python (se puede comprobar sin contenedor). Cada pasada se mide sobre
# un incidents.jsonl recién vaciado, así que lee el fichero entero. El tipo de hallazgo va en `finding_kind` (el
# `kind` del registro siempre es «incident»).
read -r -d '' VERDICT <<'PY'
import json, sys
inc = sys.argv[1]
rows = []
try:
    for ln in open(inc, encoding="utf-8", errors="replace"):
        if ln.strip():
            try: rows.append(json.loads(ln))
            except ValueError: pass
except OSError: pass
sev = lambda s: sum(1 for r in rows if r.get("sev") == s)
fkind = lambda r: r.get("finding_kind") or r.get("kind")
added = [r for r in rows if fkind(r) == "integrity_watch_added"]
print(json.dumps({"n": len(rows), "crit": sev("crit"), "high": sev("high"), "med": sev("med"),
                  "watch_added": len(added),
                  "watch_items": (added[0].get("item", "") if added else ""),
                  "highs": [f'{r.get("sev")}:{fkind(r)}:{(r.get("item") or (r.get("target") or {}).get("path") or "")[:60]}'
                            for r in rows if r.get("sev") in ("high", "crit")][:12]}))
PY

for IMG in $IMAGES; do
  echo; echo "══ $IMG ══"
  NAME="arx-r4-$$-$(echo "$IMG" | tr -c 'a-z0-9' '-')"
  docker run -d --name "$NAME" -v "$WORK/dist:/dist:ro" "$IMG" sleep 3600 >/dev/null
  run() { docker exec "$NAME" bash -c "$1" 2>&1; }
  rm_c() { docker rm -f "$NAME" >/dev/null 2>&1; }

  # dependencias + .deb de rc3 (apt resuelve python3/auditd desde el propio .deb)
  run 'export DEBIAN_FRONTEND=noninteractive; apt-get update -qq >/dev/null 2>&1 &&
       apt-get install -y -qq /dist/arx_old.deb >/dev/null 2>&1; dpkg -s arx >/dev/null 2>&1' \
    && pass "$IMG: rc3 instalado" || { fail "$IMG: no instaló rc3"; rm_c; continue; }
  echo "    versión rc3: $(run 'arx --version' | tr -d '\r')"

  # setup no interactivo (stdin por tubería; _ask tolera EOF con defaults) + base sellada
  run "printf '%s\n' en '' '' '' '$WORD' '$WORD' '' '' 7 '' core '' '' high block | arx setup >/dev/null 2>&1;
       arx recon >/dev/null 2>&1; arx learn >/dev/null 2>&1; arx learn >/dev/null 2>&1; arx learn --seal >/dev/null 2>&1;
       test -f /var/lib/arx/baseline.json" \
    && pass "$IMG: base sellada por rc3" || { fail "$IMG: no selló la base rc3"; echo "$(run 'arx status 2>&1 | head -5')"; rm_c; continue; }

  # sanidad: la base de rc3 NO conoce los 3 grupos nuevos (no guarda meta.integrity_groups o le faltan)
  run 'python3 - <<"EOF"
import json
m = json.load(open("/var/lib/arx/baseline.json")).get("meta", {})
g = set(m.get("integrity_groups") or [])
print("PREGROUPS", "ok" if not ({"rc_local","shell_init","ld_conf"} & g) else "has:"+",".join(sorted({"rc_local","shell_init","ld_conf"}&g)))
EOF' | grep -q "PREGROUPS ok" \
    && pass "$IMG: base rc3 sin los 3 grupos nuevos (como el piloto)" || fail "$IMG: la base rc3 ya tenía los grupos (escenario inválido)"

  # el log de incidentes se vacía justo antes de actualizar: así la pasada posterior se mide limpia
  run ': > /var/lib/arx/incidents.jsonl'

  # 2) ACTUALIZAR al .deb nuevo (reemplaza el zipapp)
  run 'export DEBIAN_FRONTEND=noninteractive; apt-get install -y -qq --allow-downgrades /dist/arx_new.deb >/dev/null 2>&1;
       dpkg -s arx | grep -q "install ok installed"' \
    && pass "$IMG: actualizado a $NEW_SHA" || { fail "$IMG: no actualizó"; rm_c; continue; }
  echo "    versión nueva: $(run 'arx --version' | tr -d '\r')"

  # 3) una pasada de guardia tras actualizar
  run 'arx guard --once >/dev/null 2>&1; true'
  V=$(run "python3 - /var/lib/arx/incidents.jsonl <<'EOF'
$VERDICT
EOF")
  echo "    tras actualizar: $V"
  python3 -c "import json,sys; d=json.loads(sys.argv[1]); sys.exit(0 if d['crit']==0 and d['high']==0 else 1)" "$V" \
    && pass "$IMG: 0 high/crit al actualizar (el fix adopta lo que ya estaba)" \
    || fail "$IMG: salieron high/crit al actualizar → $(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["highs"])' "$V")"
  python3 -c "import json,sys; d=json.loads(sys.argv[1]); sys.exit(0 if d['watch_added']==1 else 1)" "$V" \
    && pass "$IMG: exactamente 1 med integrity_watch_added" \
    || fail "$IMG: watch_added=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["watch_added"])' "$V") (esperado 1)"

  # 4) un cambio REAL en un grupo recién adoptado (shell_init) debe ser high
  run ': > /var/lib/arx/incidents.jsonl; printf "export EVIL=1\n" > /etc/profile.d/zz-arx-r4.sh; arx guard --once >/dev/null 2>&1; true'
  V2=$(run "python3 - /var/lib/arx/incidents.jsonl <<'EOF'
$VERDICT
EOF")
  echo "    tras tocar /etc/profile.d: $V2"
  python3 -c "import json,sys; d=json.loads(sys.argv[1]); sys.exit(0 if (d['high']+d['crit'])>=1 else 1)" "$V2" \
    && pass "$IMG: un cambio en /etc/profile.d = high (lo adoptado se vigila de verdad)" \
    || fail "$IMG: un cambio en un grupo nuevo NO se detectó (adopción demasiado permisiva)"

  rm_c
done

echo
[ "$FAILED" = 0 ] && echo "RESULT: ok" || echo "RESULT: FAIL"
exit "$FAILED"
