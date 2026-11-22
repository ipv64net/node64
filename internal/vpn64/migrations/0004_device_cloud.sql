-- VPN64, Hybrid: Geraete mit zwei Wegen. way sagt, wie ein Geraet nach Hause kommt: direkt (Peer am lokalen
-- VPN-Server), ueber den Cloud Router (eigener Peer am VPN Gateway der Cloud-Verbindung) oder beides - dann hat es zwei
-- Profile. cloud_peer ist die Kennung des Peers am Gateway, cloud4/cloud6 seine Adressen dort (fuer die Regeln der Node).
ALTER TABLE vpn64_devices ADD COLUMN way TEXT NOT NULL DEFAULT 'direct'; -- direct | cloud | both
ALTER TABLE vpn64_devices ADD COLUMN cloud_peer TEXT NOT NULL DEFAULT '';
ALTER TABLE vpn64_devices ADD COLUMN cloud4 TEXT NOT NULL DEFAULT '';
ALTER TABLE vpn64_devices ADD COLUMN cloud6 TEXT NOT NULL DEFAULT '';
