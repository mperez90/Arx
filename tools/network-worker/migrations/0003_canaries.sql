-- 0.1.2 · canarios con eco externo (DevelopDocs/coord/0.1.2-canarios-diseno.md). Ni nodos ni IP: un canario es su tid
-- (SHA-256 del token) y la caja X25519 para la que se sella su eco. Cada tope tiene su índice.

CREATE TABLE canary_tokens (
  tid         TEXT PRIMARY KEY,   -- sha256("arx-canary-id-v1|" ‖ token): el token no se guarda nunca
  box         TEXT NOT NULL,      -- pública X25519 de la caja de ESE canario (hex); no cambia (409 «conflict»)
  exp_at      INTEGER NOT NULL,   -- caducidad; el host la renueva cada semana con la misma caja
  born_at     INTEGER NOT NULL,   -- alta: tope de altas por día
  born_prefix TEXT                -- prefijo HMAC del alta (tope por prefijo y día); la purga lo borra a las 24 h
);
CREATE INDEX canary_tokens_born ON canary_tokens (born_at);
CREATE INDEX canary_tokens_born_prefix ON canary_tokens (born_prefix, born_at);
CREATE INDEX canary_tokens_exp ON canary_tokens (exp_at);

CREATE TABLE canary_hits (
  tid     TEXT NOT NULL,
  hid     TEXT NOT NULL,          -- 128 bits aleatorios del Worker: antirrepetición en el host (va en el AAD)
  sealed  TEXT NOT NULL,          -- base64 del eco sellado para la caja (sealbox.seal_to): nunca en claro
  rx_at   INTEGER NOT NULL,
  src_h   TEXT,                   -- prefijo HMAC de quien disparó («dns» por el NAS): topes; la purga lo borra a las 24 h
  seq     INTEGER NOT NULL,       -- cursor de exportación del NAS
  PRIMARY KEY (tid, hid)
);
CREATE UNIQUE INDEX canary_hits_seq ON canary_hits (seq);
CREATE INDEX canary_hits_tid ON canary_hits (tid, rx_at);       -- tope por canario y día, y un eco por minuto
CREATE INDEX canary_hits_src ON canary_hits (src_h, rx_at);     -- tope por origen y día
CREATE INDEX canary_hits_rx ON canary_hits (rx_at);             -- tope global y purga
