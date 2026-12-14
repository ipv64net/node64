-- Forum 5349: Dienst auf der Kachel der Uebersicht zeigen (z. B. Toner beim Drucker). Hat ein Host solche Dienste,
-- zeigt seine Kachel deren Werte statt CPU, RAM und Datentraeger. 0 = nein.
ALTER TABLE m64_services ADD COLUMN tile INTEGER NOT NULL DEFAULT 0;
