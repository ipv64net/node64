-- VPN64, Standorte direkt verbinden (ohne Cloud Router). Auf der erreichbaren Seite ist der andere Standort ein Peer
-- an einem VPN-Server - ein Eintrag bei den Geraeten mit kind = 'site' und den Netzen dahinter. Auf der Seite, die
-- sich verbindet, ist er eine eigene Schnittstelle (n64s2s<n>) in vpn64_links.
ALTER TABLE vpn64_devices ADD COLUMN kind TEXT NOT NULL DEFAULT 'device';  -- device | site
ALTER TABLE vpn64_devices ADD COLUMN nets TEXT NOT NULL DEFAULT '';        -- site: Netze hinter der Gegenstelle, wie gemeldet bzw. eingetragen
ALTER TABLE vpn64_devices ADD COLUMN sync_hash TEXT NOT NULL DEFAULT '';   -- site mit Node64 als Gegenstelle: Pruefsumme des Geheimnisses fuer den Abgleich
ALTER TABLE vpn64_devices ADD COLUMN pending INTEGER NOT NULL DEFAULT 0;   -- Einladung noch nicht eingeloest
ALTER TABLE vpn64_devices ADD COLUMN synced INTEGER NOT NULL DEFAULT 0;    -- letzter Abgleich mit der Gegenstelle

CREATE TABLE vpn64_links (
	uid         TEXT PRIMARY KEY,
	name        TEXT NOT NULL,
	iface       INTEGER NOT NULL UNIQUE,     -- Nummer der Schnittstelle (n64s2s0, n64s2s1 ...)
	private_key TEXT NOT NULL,               -- verschluesselt
	next_key    TEXT NOT NULL DEFAULT '',    -- eigener neuer Schluessel, solange die Gegenstelle ihn noch nicht bestaetigt hat (verschluesselt)
	peer_key    TEXT NOT NULL,               -- oeffentlicher Schluessel der Gegenstelle
	psk         TEXT NOT NULL,               -- verschluesselt
	endpoint    TEXT NOT NULL,               -- Gegenstelle (Name bzw. Adresse mit Port)
	addrs       TEXT NOT NULL,               -- eigene Adressen im Tunnel
	peer_addrs  TEXT NOT NULL,               -- Adressen der Gegenstelle im Tunnel (dort laeuft der Abgleich)
	nets        TEXT NOT NULL DEFAULT '',    -- Netze hinter der Gegenstelle, wie gemeldet
	secret      TEXT NOT NULL,               -- Geheimnis fuer den Abgleich (verschluesselt)
	sync_port   INTEGER NOT NULL,
	fresh       INTEGER NOT NULL DEFAULT 1,  -- laeuft noch mit dem Schluessel aus der Einladung
	nat         INTEGER NOT NULL DEFAULT 1,  -- Verkehr vom anderen Standort ins Heimnetz mit der Adresse der Node
	enabled     INTEGER NOT NULL DEFAULT 1,
	mtu         INTEGER NOT NULL DEFAULT 1420,
	synced      INTEGER NOT NULL DEFAULT 0,
	error       TEXT NOT NULL DEFAULT '',    -- letzter Fehler des Abgleichs
	created     INTEGER NOT NULL,
	updated     INTEGER NOT NULL
);
