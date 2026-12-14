-- VPN64, Hybrid: die Cloud-Verbindung - Node64 als Peer an einem VPN Gateway des Cloud Router 64 (Schnittstelle n64cr0).
-- Je Node genau eine. config ist die Konfiguration, die der Cloud Router fuer diesen Peer liefert (mit privatem
-- Schluessel, verschluesselt) - die einzige Konfiguration vom Cloud Router, die Node64 speichert.
CREATE TABLE vpn64_uplinks (
	id        INTEGER PRIMARY KEY CHECK (id = 1),
	router    TEXT NOT NULL,              -- Kennung des Cloud Routers
	gateway   TEXT NOT NULL,              -- Kennung des VPN Gateways
	peer      TEXT NOT NULL,              -- Kennung des Peers, der diese Node ist
	gw4       TEXT NOT NULL DEFAULT '',   -- Adresse des Gateways im Tunnel (CIDR), Absender von Portmappings
	gw6       TEXT NOT NULL DEFAULT '',
	nat       INTEGER NOT NULL DEFAULT 1, -- Verkehr aus der Cloud-Verbindung ins Heimnetz mit der Adresse der Node
	mtu       INTEGER NOT NULL DEFAULT 1420,
	config    TEXT NOT NULL,              -- verschluesselt
	config_at INTEGER NOT NULL,
	created   INTEGER NOT NULL
);
