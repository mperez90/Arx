-- 0.1.3 · llave de vida: lo que el relevo recuerda del último contacto de cada servidor, y a quién avisa si calla.
-- Nada de esto dice quién es: la llave de red (pseudónima), el prefijo HMAC de siempre y resúmenes. El canal de aviso
-- va cifrado con el secreto ALERT_KEY.

CREATE TABLE life (
  node     TEXT PRIMARY KEY,
  chain    TEXT NOT NULL,      -- id del registro al darse de alta aquí; no cambia
  read_h   TEXT NOT NULL,      -- sha256 de la clave con la que el dueño consulta (`arx witness life`)
  owner    TEXT,               -- HMAC del canal de aviso: une a los servidores del mismo dueño
  prefix_h TEXT,
  seen     INTEGER NOT NULL,
  quiet    INTEGER NOT NULL,   -- nivel de silencio ya dicho (0, 1, 2)
  due      INTEGER NOT NULL,   -- cuándo se mira si calla; 0: no se le espera
  tok      INTEGER NOT NULL,   -- cambia con cada escritura: dos contactos a la vez no se pisan
  ping     INTEGER NOT NULL DEFAULT 0,   -- 1: su canal quiere una llamada en cada contacto (healthchecks)
  rec      TEXT NOT NULL       -- lo que usa judge() (src/life.js), con los últimos sucesos
);
-- solo columnas que un contacto no cambia: cada contacto escribe una fila y ningún índice
CREATE INDEX life_chain ON life (chain);
CREATE INDEX life_owner ON life (owner) WHERE owner IS NOT NULL;

CREATE TABLE life_alerts (
  node  TEXT PRIMARY KEY,
  owner TEXT NOT NULL,
  box   TEXT NOT NULL,         -- AES-GCM: tipo, destino, idioma y nombre que le puso el dueño
  at    INTEGER NOT NULL
);

CREATE TABLE life_codes (      -- enlaces de un uso para el bot de Telegram
  code_h TEXT PRIMARY KEY,
  node   TEXT NOT NULL,
  box    TEXT NOT NULL,
  exp    INTEGER NOT NULL
);

CREATE TABLE life_out (        -- avisos que no salieron a la primera
  id    INTEGER PRIMARY KEY,
  node  TEXT NOT NULL,
  kind  TEXT NOT NULL,         -- el suceso; al volver un servidor se quitan los de su silencio
  body  TEXT NOT NULL,         -- AES-GCM
  tries INTEGER NOT NULL,
  at    INTEGER NOT NULL
);

CREATE TABLE life_run (        -- la última pasada del relevo, y desde cuándo escucha sin huecos
  id    INTEGER PRIMARY KEY CHECK (id = 1),
  last  INTEGER NOT NULL,
  up    INTEGER NOT NULL,
  mass  INTEGER NOT NULL,
  every INTEGER NOT NULL
);
