-- Red de Arx (rc11). El Worker guarda sobres firmados tal cual y lo que solo él ve (ASN, país, prefijo HMAC, hora de
-- llegada). `seq` crece por tabla y es el cursor de exportación del NAS. Índices mínimos: D1 cuenta cada
-- actualización de índice como una escritura más.

CREATE TABLE nodes (
  node     TEXT PRIMARY KEY,      -- pública Ed25519 (hex)
  x25519   TEXT NOT NULL,
  env      TEXT NOT NULL,         -- el último latido firmado: JSON {node, payload, sig}
  last_at  INTEGER NOT NULL,      -- su `at` firmado
  rx_at    INTEGER NOT NULL,      -- hora de llegada (Worker)
  asn      INTEGER,
  country  TEXT,
  prefix_h TEXT,
  born_at     INTEGER NOT NULL,   -- alta (no cambia): topes de nodos nuevos por día
  born_prefix TEXT,               -- prefijo del alta (no cambia)
  seq      INTEGER NOT NULL
);
CREATE UNIQUE INDEX nodes_seq ON nodes (seq);
CREATE INDEX nodes_born ON nodes (born_at);                       -- tope global de altas
CREATE INDEX nodes_born_prefix ON nodes (born_prefix, born_at);   -- tope de altas por prefijo

CREATE TABLE reports (
  case_id  TEXT PRIMARY KEY,      -- sha256("arx-case-v1" ‖ bytes del payload)
  node     TEXT NOT NULL,
  payload  TEXT NOT NULL,         -- base64, como llegó
  sig      TEXT NOT NULL,         -- hex
  rx_at    INTEGER NOT NULL,
  asn      INTEGER,
  country  TEXT,
  prefix_h TEXT,
  seq      INTEGER NOT NULL
);
CREATE UNIQUE INDEX reports_seq ON reports (seq);
CREATE INDEX reports_node ON reports (node, rx_at);     -- tope por nodo y día
CREATE INDEX reports_prefix ON reports (prefix_h, rx_at); -- tope por prefijo y día
CREATE INDEX reports_rx ON reports (rx_at);              -- tope global por día, purga y stats

CREATE TABLE samples (
  case_id TEXT NOT NULL,
  sha256  TEXT NOT NULL,          -- del claro (lo comprueba el jurado al descifrar)
  node    TEXT NOT NULL,
  blob    BLOB NOT NULL,          -- cifrado (ChaCha20-Poly1305)
  wraps   TEXT NOT NULL,          -- JSON {jurado_pk: {eph, key}}
  rx_at   INTEGER NOT NULL,
  prefix_h TEXT,                  -- de quien la subió: tope por prefijo y día
  seq     INTEGER NOT NULL,
  PRIMARY KEY (case_id, sha256)
);
CREATE UNIQUE INDEX samples_seq ON samples (seq);
CREATE INDEX samples_prefix ON samples (prefix_h, rx_at);
CREATE INDEX samples_rx ON samples (rx_at);

CREATE TABLE votes (
  case_id TEXT NOT NULL,
  juror   TEXT NOT NULL,
  sealed  TEXT NOT NULL,          -- el voto firmado: JSON {node, payload, sig}
  rx_at   INTEGER NOT NULL,
  seq     INTEGER NOT NULL,
  PRIMARY KEY (case_id, juror)
);
CREATE UNIQUE INDEX votes_seq ON votes (seq);
CREATE INDEX votes_juror ON votes (juror, rx_at);       -- tope por jurado y día

-- Lo que publica la autoridad (firmado por ella dentro de `body`): el Worker solo lo sirve en /vaccines/<name>, para
-- que el NAS no tenga que aceptar conexiones de nadie
CREATE TABLE published (
  name   TEXT PRIMARY KEY,        -- network.json, network-panels.json o network-pool.json
  body   TEXT NOT NULL,           -- el JSON tal cual (≤ 1,9 MB)
  sha256 TEXT NOT NULL,
  at     INTEGER NOT NULL,        -- `at` firmado del sobre: uno más viejo no pisa lo publicado
  rx_at  INTEGER NOT NULL
);

-- El `seq` más alto de cada tabla antes de cada purga: un `seq` nunca se reutiliza aunque se borre su fila
CREATE TABLE floors (
  t TEXT PRIMARY KEY,
  v INTEGER NOT NULL
);
