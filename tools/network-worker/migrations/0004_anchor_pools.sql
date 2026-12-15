-- Arx 0.1.2 · lim-confianza · revisión M6: el tope global de génesis por día (MAX_ANCHORS_DAY) lo agotaba cualquiera con
-- llaves nuevas, y entonces ningún Arx podía anclar su registro. Dos cupos: el de nodos con historia (su primer latido
-- tiene más de ANCHOR_ESTABLISHED_DAYS días) y el de los demás; una avalancha de llaves nuevas solo agota el suyo.
ALTER TABLE anchor_chains ADD COLUMN est INTEGER NOT NULL DEFAULT 0;
CREATE INDEX anchor_chains_est ON anchor_chains (est, rx_at);
