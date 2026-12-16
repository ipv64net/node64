-- VPN64: dauerhafte Summen des Verkehrs. Die Zaehler von WireGuard beginnen neu, sobald ein Peer oder eine
-- Schnittstelle neu entsteht (Geraet aus und an, VPN-Server gestoppt, Cloud-Verbindung getrennt, Neustart des Hosts).
-- id: dev/<uid> | link/<uid> | up | gone/<server> (geloeschte Geraete eines VPN-Servers) | gone
CREATE TABLE vpn64_traffic (
	id      TEXT PRIMARY KEY,
	iface   TEXT NOT NULL DEFAULT '',   -- Schnittstelle und oeffentlicher Schluessel, zu denen last_* gehoert
	peer    TEXT NOT NULL DEFAULT '',
	rx      INTEGER NOT NULL DEFAULT 0, -- Summe in Bytes, aus Sicht dieser Node
	tx      INTEGER NOT NULL DEFAULT 0,
	last_rx INTEGER NOT NULL DEFAULT 0, -- Stand des Kernels, bis zu dem gezaehlt ist
	last_tx INTEGER NOT NULL DEFAULT 0,
	since   INTEGER NOT NULL            -- seit wann gezaehlt wird (Unix-Sekunden)
);
