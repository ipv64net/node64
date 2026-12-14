-- VPN64, VPN-Client: Verbindungen aus einer eingefuegten WireGuard-Konfiguration nutzen vpn64_links (ohne Abgleich:
-- secret leer, sync_port 0). Neu: eigene Netze im Tunnel hinter der Tunnel-Adresse der Node (NAT), damit die
-- Gegenstelle keine Route zurueck braucht.
ALTER TABLE vpn64_links ADD COLUMN hide INTEGER NOT NULL DEFAULT 0;
