-- #303: zuletzt erkannter Name eines Dienstes (z. B. Proxmox-Gast). Aendert sich der erkannte Name und hat der Nutzer
-- den Dienst nicht umbenannt (name = found_name), uebernimmt die Erkennung den neuen. Leer = noch nicht gemerkt.
ALTER TABLE m64_services ADD COLUMN found_name TEXT NOT NULL DEFAULT '';
