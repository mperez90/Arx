-- Red de Arx 0.1.2 (02-H12): el prefijo HMAC de quien vota, para el tope de votos por prefijo y día (100), con su
-- índice (cada tope tiene el suyo). Las filas anteriores quedan con NULL: cuentan juntas, nunca sin tope.
ALTER TABLE votes ADD COLUMN prefix_h TEXT;
CREATE INDEX votes_prefix ON votes (prefix_h, rx_at);
