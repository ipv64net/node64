-- VPN64: lokale VPN-Server (je eine WireGuard-Schnittstelle im Kernel) und ihre Geraete (Peers). Private Schluessel
-- und Preshared Keys liegen verschluesselt (secrets.Box). Zeiten in Unix-Sekunden. Nie im Cluster abgeglichen: VPN-
-- Server gehoeren zur einzelnen Node.
CREATE TABLE vpn64_servers (
	uid         TEXT PRIMARY KEY,
	name        TEXT NOT NULL,
	iface       INTEGER NOT NULL UNIQUE,    -- Nummer der Schnittstelle (n64vpn<iface>)
	port        INTEGER NOT NULL UNIQUE,    -- UDP-Port
	net4        TEXT NOT NULL,              -- VPN-Netz IPv4, z. B. 10.8.0.0/24
	net6        TEXT NOT NULL,              -- VPN-Netz IPv6 (/64)
	mtu         INTEGER NOT NULL DEFAULT 1420,
	nat         INTEGER NOT NULL DEFAULT 1, -- Verkehr ins Heimnetz mit der Adresse der Node
	local       INTEGER NOT NULL DEFAULT 1, -- Geraete gelten fuer die Oberflaeche als eigenes Netz
	enabled     INTEGER NOT NULL DEFAULT 1,
	endpoint    TEXT NOT NULL DEFAULT '',   -- Name bzw. Adresse fuer die Geraete (leer = Vorgabe der Node)
	dns         TEXT NOT NULL DEFAULT '',   -- DNS fuer die Geraete (leer = automatisch)
	access      TEXT NOT NULL DEFAULT 'home', -- Vorgabe fuer neue Geraete: home | all | inet | vpn
	private_key TEXT NOT NULL,              -- verschluesselt
	public_key  TEXT NOT NULL,
	created     INTEGER NOT NULL,
	updated     INTEGER NOT NULL
);

CREATE TABLE vpn64_devices (
	uid         TEXT PRIMARY KEY,
	server      TEXT NOT NULL,              -- uid des VPN-Servers
	name        TEXT NOT NULL,
	host        INTEGER NOT NULL,           -- Nummer im VPN-Netz (10.8.0.<host>, <Netz>::<host>)
	access      TEXT NOT NULL DEFAULT 'home',
	private_key TEXT NOT NULL DEFAULT '',   -- verschluesselt; leer = Schluessel bleibt auf dem Geraet
	public_key  TEXT NOT NULL UNIQUE,
	psk         TEXT NOT NULL,              -- verschluesselt
	enabled     INTEGER NOT NULL DEFAULT 1,
	expires     INTEGER NOT NULL DEFAULT 0, -- 0 = laeuft nicht ab
	created     INTEGER NOT NULL,
	updated     INTEGER NOT NULL,
	UNIQUE (server, host)
);
CREATE INDEX vpn64_devices_server ON vpn64_devices(server);
