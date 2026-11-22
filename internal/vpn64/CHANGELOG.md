# VPN64 – Änderungen

## 0.4.0 – unveröffentlicht

- Neuer Reiter *Cloud Router 64*: den Cloud Router von ipv64.net vollständig in Node64 verwalten – Cloud Router, VPN Gateways (Name, Netze, stoppen und starten, Schlüssel, OSPF), Peers (anlegen, einstellen, AllowedIPs, stoppen und starten, Schlüssel), Routen, Portmapping und öffentliche IPs. Braucht nur den ipv64-API-Key, keinen lokalen VPN-Server und kein `NET_ADMIN`.
- Aufträge: Der Cloud Router übernimmt Änderungen nicht sofort. Node64 führt jede Änderung als Auftrag mit Schritten, wartet zwischen den Schritten, zeigt den Fortschritt und macht nach einem Neustart an derselben Stelle weiter. Dauert ein Schritt zu lange, bleibt der Auftrag stehen: fortsetzen oder abbrechen (räumt weg, was er schon angelegt hat).
- Seite eines Peers: QR-Code und Konfiguration (frisch von ipv64 geholt, in Node64 nicht gespeichert, nur für Administratoren, jeder Abruf im Audit-Log), Einstellungen und eine Routing-Hilfe – was der Cloud Router zu diesem Peer schickt und was der Peer in den Tunnel schickt.
- Routen mit Prüfung: Als Gateway setzt Node64 die Tunnel-Adresse des Peers; kein Ziel doppelt, keine Überschneidung mit dem Netz eines Gateways. Neue Peers bekommen als AllowedIPs das Netz des Gateways und alle gemeldeten Netze vorgeschlagen.
- Grenzen der Account-Klasse: Stand und Grenzen (Cloud Router, Gateways, Peers, Traffic, Bandbreite) stehen oben; ist eine Grenze erreicht, bietet Node64 das Anlegen nicht mehr an.
- Übersicht: Karte mit den VPN Gateways am Cloud Router. Lokale API `GET /api/vpn64/cloud` (Stand und Aufträge, nur lesen).

## 0.3.0 – unveröffentlicht

- Oberfläche: Übersicht mit verbundenen Karten (Geräte – VPN-Server – Heimnetz und Internet) und pulsierenden Punkten für den Zustand, der sich von selbst aktualisiert.
- Assistent für den ersten VPN-Server: Name und die Adresse der Node aus dem Internet reichen (DynDNS-Namen der Node werden vorgeschlagen); Netz, Port und Schlüssel wählt Node64.
- Seite *VPN-Server*: Geräte je Server mit Adressen, Zugriff, letzter Verbindung und Verkehr; Server starten und stoppen, erweiterte Einstellungen (Netz, Port, MTU, DNS, NAT), weitere Server mit dem nächsten freien Netz.
- Seite eines Geräts: QR-Code für die WireGuard-App, Konfiguration als Datei oder Text, Zugriff, Ablaufdatum, Schlüssel erneuern. QR-Code und Konfiguration sehen nur Administratoren; jeder Abruf steht im Audit-Log.
- Einstellungen: Adresse der Node aus dem Internet, Heimnetze (im Bridge-Netz einzutragen), Voraussetzungen.
- Hinweis je VPN-Server, welcher UDP-Port im Router wohin weiterzuleiten ist. Dashboard-Karte, Logo.

## 0.2.0 – unveröffentlicht

- VPN-Server laufen: Node64 legt je Server eine WireGuard-Schnittstelle im Kernel an (`n64vpn0`, `n64vpn1` …), mit eigenem Netz (Vorschlag `10.8.0.0/24` und ein eigenes IPv6-Netz, je Server frei wählbar), eigenem UDP-Port und beliebig vielen Geräten.
- Zugriff je Gerät: Heimnetz, alles (Heimnetz und Internet), nur Internet (Gäste – Heimnetz, andere VPN-Netze und die Node selbst sind gesperrt) oder nur das VPN-Netz. Die Regeln stehen in einer eigenen nftables-Tabelle; im Host-Netz gibt Node64 die Weiterleitung zusätzlich in Dockers Kette `DOCKER-USER` frei.
- Geräte-Konfiguration mit privatem Schlüssel, Pre-Shared Key, MTU 1420 und Keepalive 25 s jederzeit wieder abrufbar; Schlüssel liegen verschlüsselt in der Node und lassen sich erneuern. Der Abruf steht im Audit-Log.
- Änderungen wirken sofort und ohne Abriss: Geräte hinzufügen, ausschalten oder umstellen trennt die anderen nicht. Ein Neustart von Node64 lässt die Tunnel stehen; erst das Ausschalten des Moduls räumt Schnittstellen und Regeln weg.
- Prüfungen beim Anlegen: Netze dürfen sich nicht mit dem Heimnetz, anderen VPN-Servern oder Netzen an der Node überschneiden; der UDP-Port muss frei sein (steht auch in der Port-Übersicht).
- Zustand je Gerät (verbunden, letzter Handshake, Gegenstelle, Verkehr) und Schnittstelle für Skripte unter `/api/vpn64/…`. Ist IPv6 im Container abgeschaltet, laufen VPN-Server nur mit IPv4 – die Voraussetzungen nennen das. Die Oberfläche folgt.

## 0.1.0 – unveröffentlicht

- Erster Stand: Modul (Standard aus), Prüfung der Voraussetzungen (Recht NET_ADMIN, WireGuard im Kernel, Weiterleitung für IPv4 und IPv6, Bridge- oder Host-Netz) und die Datenhaltung für VPN-Server und Geräte. Das Anlegen von VPN-Servern und Geräten folgt.
