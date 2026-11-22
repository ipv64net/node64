# VPN64 – Änderungen

## 0.2.0 – unveröffentlicht

- VPN-Server laufen: Node64 legt je Server eine WireGuard-Schnittstelle im Kernel an (`n64vpn0`, `n64vpn1` …), mit eigenem Netz (Vorschlag `10.8.0.0/24` und ein eigenes IPv6-Netz, je Server frei wählbar), eigenem UDP-Port und beliebig vielen Geräten.
- Zugriff je Gerät: Heimnetz, alles (Heimnetz und Internet), nur Internet (Gäste – Heimnetz, andere VPN-Netze und die Node selbst sind gesperrt) oder nur das VPN-Netz. Die Regeln stehen in einer eigenen nftables-Tabelle; im Host-Netz gibt Node64 die Weiterleitung zusätzlich in Dockers Kette `DOCKER-USER` frei.
- Geräte-Konfiguration mit privatem Schlüssel, Pre-Shared Key, MTU 1420 und Keepalive 25 s jederzeit wieder abrufbar; Schlüssel liegen verschlüsselt in der Node und lassen sich erneuern. Der Abruf steht im Audit-Log.
- Änderungen wirken sofort und ohne Abriss: Geräte hinzufügen, ausschalten oder umstellen trennt die anderen nicht. Ein Neustart von Node64 lässt die Tunnel stehen; erst das Ausschalten des Moduls räumt Schnittstellen und Regeln weg.
- Prüfungen beim Anlegen: Netze dürfen sich nicht mit dem Heimnetz, anderen VPN-Servern oder Netzen an der Node überschneiden; der UDP-Port muss frei sein (steht auch in der Port-Übersicht).
- Zustand je Gerät (verbunden, letzter Handshake, Gegenstelle, Verkehr) und Schnittstelle für Skripte unter `/api/vpn64/…`. Ist IPv6 im Container abgeschaltet, laufen VPN-Server nur mit IPv4 – die Voraussetzungen nennen das. Die Oberfläche folgt.

## 0.1.0 – unveröffentlicht

- Erster Stand: Modul (Standard aus), Prüfung der Voraussetzungen (Recht NET_ADMIN, WireGuard im Kernel, Weiterleitung für IPv4 und IPv6, Bridge- oder Host-Netz) und die Datenhaltung für VPN-Server und Geräte. Das Anlegen von VPN-Servern und Geräten folgt.
