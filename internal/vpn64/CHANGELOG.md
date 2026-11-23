# VPN64 – Änderungen

## 0.8.0 – unveröffentlicht

- Routen im Router prüfen: Im Reiter *Standorte* zeigt *Routen prüfen* je Netz, ob der Router zu Hause die Route zu dieser Node hat – „Route sitzt“ oder „keine Antwort“. Die Prüfung fragt nur den Router, ändert nichts und schickt nichts in einen Tunnel. Nicht prüfbar sind IPv6 und Node64 im Bridge-Netz von Docker.
- Die Liste *Routen im Router zu Hause* nennt jetzt auch die VPN-Netze der VPN-Server ohne *NAT ins Heimnetz*; am VPN-Server führt ein Verweis dorthin.
- Übersicht: Standorte, zu denen diese Node die Verbindung selbst aufbaut, stehen als Karten in der Übersicht (Standort mit seinen Netzen, Verbindung, Linie ins Heimnetz) – auch ohne eigenen VPN-Server.
- Direkt verbundene Standorte im selben gerouteten Netz (ohne NAT dazwischen): Ein gemeldetes Netz, in dem die Adresse der Gegenstelle selbst liegt, wird nicht mehr angenommen – mit der Route dorthin riss die Verbindung ab. Der Reiter *Standorte* nennt den Grund.
- Lokale API `GET /api/vpn64/sites/routes` und `POST /api/vpn64/sites/routes/check`.

## 0.7.0 – unveröffentlicht

- Standorte direkt verbinden, ohne Cloud Router: An der Node64, die aus dem Internet erreichbar ist, eine Einladung erstellen und an der anderen einfügen – fertig. Die andere Seite braucht keine Portweiterleitung und keinen VPN-Server; der Verkehr läuft direkt zwischen den Standorten.
- Die Einladung gilt 24 Stunden, lässt sich einmal einlösen und wird nur beim Erstellen angezeigt. Nach dem Verbinden ersetzt die Gegenstelle den Schlüssel aus der Einladung durch einen eigenen.
- Beide Node64 gleichen ihre Netze jede Minute durch den Tunnel ab (neuer VPN-Server, anderes IPv6-Präfix, weiteres Heimnetz). Netze der Gegenstelle werden nie blind übernommen: privat und ohne Überschneidung automatisch, öffentliche Adressen nach Bestätigung, eine Standardroute oder eigene Netze nie.
- Router ohne Node64 (FRITZ!Box, OPNsense, UniFi …) als Standort: Netze dahinter eintragen, Node64 zeigt die WireGuard-Konfiguration für den Router.
- Gleiches Heimnetz an beiden Standorten oder ein VPN-Netz, das sich mit dem Tunnel überschneidet, erkennt Node64 beim Einfügen der Einladung und sagt, was zu ändern ist.
- Reiter *Standorte* mit dem Bereich *Direkt verbunden* (Zustand, Netze, NAT, trennen); Standorte stehen beim VPN-Server zwischen den Geräten. Lokale API `/api/vpn64/sites/direct`.

## 0.6.0 – unveröffentlicht

- Neuer Reiter *Standorte*: Hängen mehrere Node64 am selben Cloud Router, erreichen sich ihre Netze gegenseitig – ohne Portweiterleitung, auch hinter DS-Lite oder CGNAT. Jede Node meldet ihre Netze und nimmt die der anderen an; neue Standorte und Netze kommen innerhalb einer Minute von selbst dazu.
- Je Standort wählbar, ob seine Netze angenommen werden. Öffentliche Adressen nimmt Node64 nur nach Bestätigung an, eine Standardroute oder ein eigenes Netz nie.
- Neue Auswahl *Heimnetz und alle Standorte* für Geräte: erreicht zusätzlich die Netze der anderen Standorte und des Gateways.
- Gleiches Heimnetz an zwei Standorten: Node64 erkennt es vor dem Verbinden und richtet nicht ein. Gleiches VPN-Netz: bleibt ungemeldet, die Geräte dort erreichen die anderen Standorte mit der Adresse ihrer Node. Neue VPN-Server bekommen ein Netz vorgeschlagen, das kein anderer Standort nutzt.
- Liste *Routen im Router zu Hause*, damit auch Geräte im Heimnetz die anderen Standorte erreichen. Die Übersicht zeigt andere Standorte mit ihren Netzen. Lokale API `/api/vpn64/sites`.

## 0.5.0 – unveröffentlicht

- Hybrid – Cloud-Verbindung: Node64 verbindet sich als Peer mit einem VPN Gateway des Cloud Router 64 (neuer Cloud Router oder vorhandenes Gateway). Der Tunnel wird von innen aufgebaut und braucht keine Portweiterleitung – auch hinter DS-Lite oder CGNAT.
- Node64 meldet Heimnetze, das wechselnde IPv6-Präfix und die VPN-Netze als Routen am Cloud Router und zieht sie nach, wenn sich etwas ändert (neues Präfix, neuer oder gestoppter VPN-Server).
- Geräte mit zwei Wegen: je Gerät direkt, über den Cloud Router oder beides – dann gibt es zwei Profile („Zuhause“ und „Zuhause über Cloud“) mit je einem QR-Code. Das Cloud-Profil legt Node64 am Cloud Router an und hält es aktuell (Name, an/aus, Zugriff).
- Schutz: Aus der Cloud-Verbindung kommt nur durch, was von angenommenen Netzen stammt, und nur zu Heimnetzen und VPN-Netzen. Für eigene Geräte gilt ihre Auswahl auch auf diesem Weg. Verkehr aus dem Internet über ein Portmapping wird verworfen. Netze anderer Standorte nimmt Node64 nur an, wenn sie privat sind und sich mit nichts Eigenem überschneiden.
- Übersicht mit vier Spalten: direkt verbunden – diese Node64 (VPN-Server und Cloud-Verbindung) – Cloud Router 64 – über den Cloud Router. Im Reiter *Cloud Router 64* ist gekennzeichnet, was Node64 selbst angelegt hat.
- Trennen räumt auf: gemeldete Routen, der Peer der Node und die Cloud-Profile der Geräte verschwinden am Cloud Router; der Cloud Router selbst bleibt. Lokale API `/api/vpn64/uplink`, Geräte mit `way`.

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
