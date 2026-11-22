-- VPN64, Cloud Router 64: Auftraege. Der Cloud Router uebernimmt Aenderungen nicht sofort; jede Aenderung ist deshalb
-- ein Auftrag mit Schritten, die nacheinander laufen und nach einem Neustart von Node64 an derselben Stelle
-- weitermachen. Der Stand des Cloud Routers selbst liegt nicht in der Datenbank - er kommt immer von ipv64.
CREATE TABLE vpn64_jobs (
	id      INTEGER PRIMARY KEY AUTOINCREMENT,
	kind    TEXT NOT NULL,            -- Art des Auftrags (Schluessel fuer den Titel), z. B. peer_add
	subject TEXT NOT NULL DEFAULT '', -- worum es geht (Name), fuer die Anzeige
	state   TEXT NOT NULL,            -- queued | running | done | failed | canceled
	data    TEXT NOT NULL,            -- JSON: Schritte mit Zustand, gemerkte Kennungen
	error   TEXT NOT NULL DEFAULT '',
	code    TEXT NOT NULL DEFAULT '', -- Kurzcode des Fehlers (timeout, limit_reached ...)
	actor   TEXT NOT NULL DEFAULT '',
	created INTEGER NOT NULL,
	updated INTEGER NOT NULL
);
CREATE INDEX vpn64_jobs_state ON vpn64_jobs(state);
