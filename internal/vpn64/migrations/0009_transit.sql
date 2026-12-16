-- VPN64, VPN-Client: Verkehr zwischen zwei Client-Verbindungen weiterleiten. Gilt nur, wenn beide den Schalter haben.
ALTER TABLE vpn64_links ADD COLUMN transit INTEGER NOT NULL DEFAULT 0;
