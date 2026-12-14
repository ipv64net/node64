-- VPN64, VPN-Client: Keepalive je Verbindung einstellbar (Sekunden, 0 = aus). Bisher fest 25.
ALTER TABLE vpn64_links ADD COLUMN keepalive INTEGER NOT NULL DEFAULT 25;
