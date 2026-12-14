-- PROXY64 1.58.3: Ziel eines Streams nicht auf Erreichbarkeit pruefen (wie advanced.no_probe bei Proxy-Hosts)
ALTER TABLE cdn_streams ADD COLUMN no_probe INTEGER NOT NULL DEFAULT 0;
