-- 0.1.2 · canarios con eco externo (DevelopDocs/coord/0.1.2-canarios-diseno.md). Numerada 0005: la 0003 (anclas) y la 0004
-- (génesis) son de la pista lim-confianza. Ni nodos ni IP. Un canario es su tid (SHA-256 del token: lo que el Worker calcula de un
-- disparo), su pubid (lo que se publica: no se deduce del token, así quien tiene el fichero no reconoce su eco en el
-- canal) y la caja X25519 para la que se sella su eco. Fechas al día: no agrupan los canarios dados de alta juntos.

CREATE TABLE canary_tokens (
  tid      TEXT PRIMARY KEY,   -- sha256("arx-canary-id-v1|" ‖ token)
  pubid    TEXT NOT NULL UNIQUE,   -- sha256("arx-canary-pub-v1|" ‖ r): solo lo sabe quien tiene r (el host)
  box      TEXT NOT NULL,      -- pública X25519 de la caja de ESE canario; no cambia (estado «conflict»)
  exp_day  INTEGER NOT NULL,   -- caducidad, en días desde 1970; el host la renueva con variación aleatoria
  born_day INTEGER NOT NULL
);
CREATE INDEX canary_tokens_exp ON canary_tokens (exp_day);

CREATE TABLE canary_hits (
  pubid   TEXT NOT NULL,
  hid     TEXT NOT NULL,       -- 128 bits aleatorios del Worker: antirrepetición en el host (va en el AAD)
  sealed  TEXT NOT NULL,       -- base64 del eco sellado para la caja (sealbox.seal_to): nunca en claro
  rx_at   INTEGER NOT NULL,    -- a la hora: retención y orden de exportación, nada más fino
  src_h   TEXT,                -- prefijo HMAC de quien disparó (o «dns:<tid>»): un origen nuevo por canario y día;
                               -- la purga lo borra a los dos días
  seq     INTEGER NOT NULL,    -- cursor de exportación del NAS
  PRIMARY KEY (pubid, hid)
);
CREATE UNIQUE INDEX canary_hits_seq ON canary_hits (seq);
CREATE INDEX canary_hits_rx ON canary_hits (rx_at);

-- Contadores O(1) por clave y periodo (revisión 0.1.2 de la pista, H4): un tope ya no lee las filas del día en cada
-- escritura (D1 cobra filas leídas: 5 M/día en el plan gratuito para toda la cuenta). `INSERT … ON CONFLICT … WHERE
-- n < tope RETURNING n` suma y comprueba en una sentencia. Los usan también los topes de la red (index.js).
CREATE TABLE counters (
  k   TEXT PRIMARY KEY,
  n   INTEGER NOT NULL,
  exp INTEGER NOT NULL
);
CREATE INDEX counters_exp ON counters (exp);

-- R1: tickets ciegos (RFC 9474). La autoridad firma a ciegas lo que los nodos con latido piden en su latido y deja
-- aquí la respuesta para ese nodo, que la recoge (y se borra) con una petición firmada. El relevo no ve el mensaje.
CREATE TABLE canary_tickets (
  node   TEXT NOT NULL,          -- la llave del nodo que la pidió
  h      TEXT NOT NULL,          -- sha256 del mensaje cegado (para que el nodo la case con su petición)
  sig    TEXT NOT NULL,          -- la firma ciega (base64)
  rx_at  INTEGER NOT NULL,
  PRIMARY KEY (node, h)
);
CREATE INDEX canary_tickets_rx ON canary_tickets (rx_at);
