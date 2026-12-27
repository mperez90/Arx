-- 0.1.3 · segunda firma: lo que el relevo recuerda por su cuenta para firmar lo que publica la autoridad, y el registro
-- encadenado de lo publicado. Ningún índice nuevo sobre `nodes`: un latido sigue costando las mismas escrituras.

ALTER TABLE nodes ADD COLUMN day INTEGER NOT NULL DEFAULT 0;     -- día UTC del último latido
ALTER TABLE nodes ADD COLUMN days INTEGER NOT NULL DEFAULT 0;    -- días vistos: bit 0 = `day`, bit 1 = la víspera… (14)
ALTER TABLE nodes ADD COLUMN juror INTEGER NOT NULL DEFAULT 0;   -- 1: su último latido se ofrecía como jurado
ALTER TABLE nodes ADD COLUMN pooled INTEGER NOT NULL DEFAULT 0;  -- 1: ya estuvo en una foto de la piscina

CREATE TABLE pools (             -- las fotos de la piscina, con la hora a la que llegaron
  h       INTEGER PRIMARY KEY,
  root    TEXT NOT NULL,
  entries TEXT NOT NULL,         -- JSON, en orden de llave
  bad     TEXT NOT NULL,         -- JSON: las llaves que los datos del relevo no sostienen
  why     TEXT,                  -- '' si la sostiene; si no, el motivo; NULL sin cotejar todavía
  tried   INTEGER NOT NULL DEFAULT 0,   -- cuándo se cotejó
  rx_at   INTEGER NOT NULL
);

CREATE TABLE held (              -- casos cuyo jurado sostienen los datos del relevo
  case_id TEXT PRIMARY KEY,
  digest  TEXT NOT NULL,         -- sha256 de la entrada del panel ya comprobada
  draw    TEXT NOT NULL,         -- JSON: caso y sorteo (ronda, aleatoriedad, foto, quiénes corroboran)
  panel   TEXT NOT NULL,         -- JSON: el jurado, [llave, red] cada uno
  item    TEXT,                  -- sha256 del resultado ya comprobado
  expires INTEGER,               -- la caducidad con la que se vio el resultado por primera vez
  at      INTEGER NOT NULL
);
CREATE INDEX held_at ON held (at);

CREATE TABLE doubts (            -- lo que se miró hace poco sin que los datos del relevo lo sostuvieran: se repite luego
  digest TEXT PRIMARY KEY,       -- sha256 de la entrada (de un panel o de un resultado)
  at     INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE netlog (            -- el registro público de lo publicado: cada entrada encadena la anterior
  n    INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  doc  TEXT NOT NULL,            -- sha256 de los bytes que firmó la autoridad
  at   INTEGER NOT NULL,
  h    TEXT NOT NULL
);
