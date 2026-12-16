-- Zugriffsliste je Stream (nur IP-Regeln, TCP und UDP)
ALTER TABLE cdn_streams ADD COLUMN access_list_id INTEGER NOT NULL DEFAULT 0; -- 0 = keine
