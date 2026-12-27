-- 0.1.3 · la copia diaria del relevo: por dónde va la que se está sacando y cuál fue la última que se puso (src/backup.js).

CREATE TABLE IF NOT EXISTS copies (
  k TEXT PRIMARY KEY,            -- 'copy' o 'restore'
  v TEXT NOT NULL                -- JSON: la copia, su hora y la página siguiente
);
