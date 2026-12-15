-- Arx 0.1.2 · lim-confianza (L3-2): el ancla externa del registro de incidentes de cada Arx. La primera línea de una
-- cadena nueva trae la pública de su sello público (pk0); el Worker la guarda la primera vez y nunca la cambia
-- (primero que escribe, gana), con la hora a la que llegó. Después, puntos de control (seq, cabeza) que solo crecen.
-- Quien empareje un testigo tarde, o quiera comprobar el registro de un servidor sin fiarse de él, compara con esto.
CREATE TABLE anchor_chains (
  chain    TEXT PRIMARY KEY,      -- id de la cadena (32 hex)
  node     TEXT NOT NULL,         -- la llave de red del nodo que la registró
  pk0      TEXT NOT NULL,         -- la pública con la que empieza el sello público
  seq0     INTEGER NOT NULL,
  head0    TEXT NOT NULL,
  rx_at    INTEGER NOT NULL,      -- llegada (hora del Worker, no la del nodo)
  prefix_h TEXT
);
CREATE INDEX anchor_chains_node ON anchor_chains (node, rx_at);
CREATE INDEX anchor_chains_prefix ON anchor_chains (prefix_h, rx_at);

CREATE TABLE anchor_points (
  chain TEXT NOT NULL,
  seq   INTEGER NOT NULL,
  head  TEXT NOT NULL,
  rx_at INTEGER NOT NULL,
  PRIMARY KEY (chain, seq)
);
CREATE INDEX anchor_points_rx ON anchor_points (rx_at);
