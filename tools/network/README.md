# La autoridad de la red de Arx (rc11)

`authority.py` es la autoridad: lleva el registro de nodos, firma cada hora la foto de la piscina, sortea los jurados
con drand, cuenta los votos y publica el canal «red». El relevo (el Worker) no sortea ni cuenta; desde la 0.1.3 firma
también, con su propia llave, lo que sus datos sostienen, y lo apunta en un registro público (ver «La segunda firma»).
Solo la biblioteca estándar; el mismo código en el NAS (contenedor) y en un VPS (systemd).

## La llave y su delegación

1. **La llave «red»**, en la máquina que la va a usar (nunca sale de ella):

       python3 tools/vaccines/feed.py network-keygen --out /ruta/segura      # imprime solo la pública

2. **El relevo** tiene que saber a quién exportar: la pública va en la variable `NAS_PUBKEY` del Worker.
3. **La delegación** de la maestra (≤ 30 días) la renueva el Mac junto a la de los señuelos, con un solo «Permitir».
   En `~/Library/Application Support/arx-vaccines/renew.conf`:

       NETWORK_PUB=<la pública del paso 1>
       NETWORK_PATH=<ruta de network-delegation.json en el servidor>
       NETWORK_SSH="…"                      # solo si no es el NAS

## La segunda firma y el registro público (0.1.3)

Cada índice lo firman dos llaves que la maestra delega por separado: la «red» (aquí) y la del relevo (secreto del
Worker). El relevo repite el sorteo con sus propios datos —latidos, días vistos, la foto de esa hora, los votos que
pasaron por él— y solo entonces firma. Cada firma es una entrada de una cadena de resúmenes: cada Arx guarda las cabezas
que ha visto y comprueba que la nueva las continúa, y la autoridad comprueba cada hora que todo lo apuntado salió de ella.

**Orden de despliegue** de esta parte, la identidad y el eco (cada paso funciona solo; hasta el último, nadie exige nada nuevo):

1. El relevo: migración `0007_cosign.sql` en staging y en producción, y después `wrangler deploy`. Sin su secreto sigue
   sirviendo lo mismo que antes, y empieza a contar los días que ve a cada nodo.
2. La autoridad: copiar `src/` y `tools/` (ficheros nuevos: `tools/network/publiclog.py` y
   `attest_roots.py`) y reiniciar. Tiene que poder salir a `cacerts.digicert.com`, a los servidores de certificados de los
   fabricantes de TPM y a `auth.<región>.oraclecloud.com`.
3. La llave del relevo, en el Mac: `python3 tools/vaccines/feed.py relay-keygen --out /ruta/segura` (imprime la pública)
   y, desde `tools/network-worker`, `wrangler secret put RELAY_SIGN_KEY < /ruta/segura/arx-relay.key`.
4. Su delegación: `RELAY_PUB=<la pública>` en `renew.conf` y una renovación (`renew-delegation.sh`), que la entrega al
   relevo. Comprobar que `status` de la autoridad enseña `public_log.entry` y que `/vaccines/network.json` trae `relay`.
5. La versión de Arx con la segunda firma, publicada.
6. La exigencia: `RELAY_FROM=<fecha>` en `renew.conf`, al menos 14 días después del paso 1 (antes, el relevo no ha visto
   a los jurados el tiempo que piden las reglas). También puede ir en la lista de revocaciones
   (`feed.py revocations --relay-from`), que llega aunque la autoridad no responda. **No tiene vuelta atrás**: cada Arx
   se queda con la fecha más temprana que haya visto firmada por la maestra. Desde esa misma
   fecha la piscina publicada nombra también a los nodos verificados por Azure, Oracle, Alibaba o un TPM (un Arx o un
   relevo anteriores calcularían otra raíz); hasta entonces la autoridad los cuenta y no los publica. Antes de ponerla,
   comprobar que varios días seguidos el registro de la autoridad no dice `the relay does not back it` ni `leaves out`.

**Si algo pasa:**

- `status` trae `public_log`: `entry` y `head` (lo último comprobado), `not_ours` (entradas que no publicó esta
  autoridad) y `other_histories` (cabezas distintas para una misma entrada, y cuántos las ven). Lo mismo sale en el
  registro como `ALERT public log …`, una vez por caso. Un nodo puede mentir: una cabeza que trae uno solo pide mirar, no
  prueba nada; la del relevo, sí.
- `not_ours` sin haber restaurado este estado de una copia: otra persona publica con la llave «red». Retirarla
  (`feed.py revocations --revoke-network-key`) y crear otra.
- **Cambiar la llave del relevo** (perdida, o tras rehacer o restaurar su base D1, porque su registro ya no continúa el
  de antes): crear otra, ponerla como secreto, su pública en `RELAY_PUB`, renovar, retirar la anterior
  (`feed.py revocations --revoke-relay-key`) y `authority.py forget-log --state DIR`. Los Arx empiezan un registro nuevo
  con la llave nueva sin avisar de nada.

## La identidad de los servidores (0.1.3)

`attest_x509.py` juzga Azure, Alibaba Cloud, Oracle Cloud y la llave de fábrica de un TPM; Google y AWS siguen en
`attest.py`. El índice firmado dice qué pruebas admite la autoridad (`attest_more`) y los nodos solo mandan esas, así
que la autoridad se despliega antes que la versión de Arx. No hace falta ninguna llave nueva.

- `attest_roots.py` lleva las raíces fijadas (Azure, Alibaba y los fabricantes de TPM). Lo escribe `make_roots.py`, que
  dice de dónde sale cada una y comprueba su huella: volver a ejecutarlo si un proveedor anuncia una raíz nueva.
- Las autoridades intermedias que falten las baja la autoridad de los servidores de cada emisor (lista cerrada, cuatro por
  ciclo) y solo guarda las que acaban en una raíz fijada.
- Oracle no publica sus raíces: su servicio las da a una petición firmada por una instancia de esa región. La autoridad
  la pide en el índice (`oci_roots_want`), un nodo de allí la manda firmada y la autoridad la presenta en sus cinco
  minutos. La primera vez, los nodos de una región tardan dos latidos en verificarse.
- Un TPM recibe un reto en el índice (`ek`), lo abre y lo contesta en su latido; se renueva cada 30 días.
- `status` cuenta los nodos por estado y proveedor (`attest`).

## En el NAS (Docker)

    /volume2/docker/services/arx-red/    compose.yml, src/, tools/, arx-network.key (chmod 400, chown 1001)
    /volume2/docker/volumes/arx-red/     state/ y public/ (del 1001) y delegation/ (donde escribe la renovación; legible)

A los hosts se los sirve el relevo (`/vaccines/network*.json`): la autoridad los sube en cada cambio, así que ni el NAS
ni el VPS aceptan conexiones. `--no-publish` solo los deja en `--out`.

    docker compose -f compose.yml up -d
    docker logs --tail 20 arx-red
    docker exec arx-red python3 -I /app/tools/network/authority.py status --state /state

## En un VPS (systemd)

    useradd --system --home-dir /var/lib/arx-authority --shell /usr/sbin/nologin arx-authority
    install -d /opt/arx-authority && cp -r src tools /opt/arx-authority/
    install -d -m 0755 /etc/arx-authority /srv/arx-delegation
    install -d -o arx-authority -m 0755 /srv/arx-network
    python3 /opt/arx-authority/tools/vaccines/feed.py network-keygen --out /etc/arx-authority
    chown arx-authority /etc/arx-authority/arx-network.key && chmod 400 /etc/arx-authority/arx-network.key
    cp tools/network/arx-authority.{service,timer} /etc/systemd/system/
    systemctl daemon-reload && systemctl enable --now arx-authority.timer
    journalctl -u arx-authority -n 20

## El día a día

    authority.py status --state DIR               # lo que espera revisión humana, con veredictos y señales
    authority.py approve CASO --state DIR          # se publica en el ciclo siguiente
    authority.py reject CASO --reason "…" --state DIR   # también retira uno ya publicado
    authority.py pool --state DIR [--source DIR|URL]   # resumen de la foto y auditoría de lo publicado (ver abajo)
    authority.py rewind --state DIR               # si se reconstruye el relevo: volver a tirar de todo
    authority.py forget-log --state DIR           # y, con su llave nueva, volver a leer su registro desde el principio

- **Qué se publica:** tres índices firmados (`network.json`, `network-panels.json`, `network-pool.json`) y las páginas
  de los dos últimos (`network-panels-<b>.json`, `network-pool-<k>.json`). Las páginas no van firmadas: el índice firma
  el sha256 de sus bytes exactos. El relevo guarda cada fichero en una fila de ≤ 1,9 MB; las páginas, de menos de 1,5 MB.
  - **Paneles:** `B` cubos (potencia de 2 de 1 a 256, la menor con la que todas las páginas caben). Cada caso va a la
    página de cada uno de sus jurados y a la de su `case_id` (`jury.bucket`): cada Arx baja la de su llave y las de sus
    informes. Si ni con 256 caben, se retienen los casos de plazo más lejano y el registro dice `panels overflow: N
    case(s) held`; la publicación nunca se salta.
  - **Orden:** primero el feed; luego las páginas de los paneles y, solo si subieron todas, su índice; luego lo mismo
    con la piscina. Un fallo en una familia se registra (`publish … failed`), se repite en el ciclo siguiente y no
    detiene a las demás.
  - **Si un índice no sube:** el relevo se queda con páginas nuevas bajo el índice viejo. Cada página se comprueba
    contra el hash que firma el índice, así que el cliente que lo baje en ese hueco ve que no cuadra, lo trata como
    «no disponible este ciclo» y reintenta en el siguiente: es un hueco de disponibilidad, nunca una mezcla de
    versiones. Las páginas pesan **menos** de 1 500 000 bytes (estricto).
  - **Refresco:** el relevo borra lo que lleva más de 7 días sin subirse; lo que cita el índice vigente se vuelve a
    subir cada 6 h aunque no cambie.
  - **Entradas de la piscina:** cada una se valida acotada (los campos de `POOL_FIELDS`, ASN, país de hasta 8
    caracteres, prefijo de hasta 128) y tiene que caber sola en una página. El nodo cuya entrada no vale se queda
    fuera de la foto con una línea en el registro (`left out of the pool`): la foto firmada y la publicada son
    siempre lo mismo, y nunca hay una página fuera de tope. La admisión no cambia por ello: ese nodo sigue contando
    como miembro (o conserva su plaza en la cola de altas) aunque no salga en la foto.
  - **Piscina (solo auditoría):** `pool` baja el índice y todas las páginas (por defecto, lo que este estado publicó en
    `--out`; con `--source https://…/vaccines`, lo que sirve el relevo), comprueba delegación, firma, hashes, orden de
    llaves, tamaño y `pool_root`. Sale con código 1 si algo no cuadra
    o si no hay qué auditar (sin `--source` y sin nada publicado todavía: «not audited»).
- **Red estable:** un jurado necesita 14 días con su ASN y su país sin cambiar (7 quien informa), y el informe tiene que
  llegar del ASN y el país de sus latidos (si no, `network`). El /16 puede variar. En un estado anterior, `net_since`
  se rellena con el alta de cada nodo al abrirlo.
- **Nunca bloquear:** `never-block.txt` (global) y `<estado>/never-block.local.txt` (a mano, una dirección o red por
  línea). Una errata para la publicación hasta que se corrija: no se pierde la protección en silencio.
- **Arranque:** con menos de 200 elegibles o 15 ASN, todo lo aprobado espera `approve`.
- **Laboratorio:** `--net lab` (10 minutos de antigüedad) con la llave y la delegación de laboratorio
  (`--master` y `delegate --net lab`). Un estado de laboratorio nunca sirve a `prod`, ni al revés.

## Canarios con eco externo (0.1.2, preparado y sin desplegar)

    authority.py run … --canary-zone <ZONA>                         # publica canary.json y sus páginas
    authority.py run … --canary-zone <ZONA> --cf-dns-token FILE --cf-zone-tag <ID>   # y los ecos DNS (opcional)

- El relevo sella cada eco para la caja de su canario al recibirlo: la autoridad exporta los sobres
  (`/canary/v1/export`, cursor), no puede abrir ninguno, los guarda 7 días y publica `canary.json` (índice firmado con
  la llave «red» bajo la misma delegación de siempre, con `zone`: la zona del eco no va en el código de Arx) y
  `canary-<b>.json` (páginas por cubo del tid, cotejadas por sha256 desde el índice). El serial solo cambia si cambia el
  contenido. Si ni con 256 cubos cabe, fuera los más viejos (`canary echoes overflow`).
- Eco DNS (opcional): cada 5 min consulta `dnsAnalyticsAdaptive` de la zona (token de API de **solo lectura de
  Analytics** de esa zona, en un fichero 0600), saca el token de cada nombre (los nombres no se guardan), y manda cada
  tid al relevo (`/canary/v1/dns`, firmado), que lo sella como los demás. Comprobar en el despliegue, con la
  introspección de GraphQL, que la zona admite el filtro `queryName_like`.
- **Cebos con un nombre del dominio del cliente** (0.1.3): los oye su testigo, no el relevo. Aquí y en el Worker no hay
  nada que desplegar ni llaves nuevas; lo pone cada cliente, en este orden: Arx al día en el testigo y en los servidores;
  en el testigo, `arx witness echo on` y abrir los puertos que dice en su cortafuegos; en su DNS, `*.<zona>` → el
  testigo; en cada servidor, `sudo arx canaries own-zone <zona>` (lo comprueba antes de cambiar nada).
- Sin `--canary-zone`, nada de esto corre. Diseño: `DevelopDocs/coord/0.1.2-canarios-diseno.md`.

## Comprobar lo publicado como un host

    python3 - <<'PY'
    import json, sys, urllib.request
    sys.path.insert(0, "src")
    from arx import consensus
    from arx.modules.vaccines import ASL_PUBKEY
    doc = json.load(urllib.request.urlopen("https://telemetry.adsyslabs.com/vaccines/network.json"))
    key = consensus.unseal(doc["delegation"], ASL_PUBKEY)["network_key"]
    feed = consensus.unseal(doc["feed"], key)
    print(feed["serial"], feed["issued"], len(feed["items"]), "item(s)")
    PY
