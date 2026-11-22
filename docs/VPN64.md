# VPN64 – eigene VPN-Server mit WireGuard

VPN64 ist das Node64-Modul für VPN-Server im eigenen Netz: Server anlegen, Gerät hinzufügen, QR-Code scannen. Node64
erzeugt Schlüssel, Adressen und die passende Konfiguration und setzt die Regeln, wer was erreichen darf. Plan und
Entscheidungen: [PLAN-NODE64-VPN64.md](PLAN-NODE64-VPN64.md).

Stand: lokale VPN-Server (Stufe V1). Die Verwaltung des Cloud Router 64 und das Verbinden von Standorten folgen.

## Voraussetzungen

VPN64 nutzt WireGuard im Linux-Kernel (ab Kernel 5.6 fest enthalten). Node64 braucht dafür das Recht `NET_ADMIN`:

```yaml
services:
  node64:
    cap_add: [NET_ADMIN]
    sysctls:
      - net.ipv4.ip_forward=1
      - net.ipv6.conf.all.forwarding=1   # nur Bridge-Netz; fuer IPv6 im Tunnel
    ports:
      - "51820:51820/udp"                # nur Bridge-Netz: je VPN-Server ein UDP-Port
```

- **Bridge-Netz:** Weiterleitung per `sysctls` am Container einschalten, jeden UDP-Port mit `-p` veröffentlichen und
  unter *VPN64 → Einstellungen* das Heimnetz eintragen (Node64 sieht dort nur das Netz von Docker).
- **Host-Netz und direkt auf Linux (.deb):** Die Weiterleitung gehört dem Host: `net.ipv4.ip_forward=1` (und für IPv6
  `net.ipv6.conf.all.forwarding=1` plus `accept_ra=2` an der LAN-Schnittstelle, sonst verliert der Host seine
  IPv6-Route). Node64 ändert diese Werte nicht selbst. Die nötige Freigabe in Dockers Kette `DOCKER-USER` setzt VPN64
  von sich aus.
- Was fehlt, zeigt *VPN64 → Einstellungen → Voraussetzungen* mit der passenden Abhilfe. Ohne Linux (Windows, macOS)
  gibt es keine lokalen VPN-Server.

## Einrichten

1. *Einstellungen → Module → VPN64* einschalten (Standard aus).
2. *VPN64*: Name und die **Adresse dieser Node64 aus dem Internet** eingeben (DynDNS-Name oder feste IP, ohne Port –
   die DynDNS-Namen der Node werden vorgeschlagen). Netz (`10.8.0.0/24` und ein eigenes IPv6-Netz), Port (UDP 51820)
   und Schlüssel wählt Node64; unter *Erweitert* ist alles änderbar.
3. Im Router den UDP-Port an die Node weiterleiten – welcher Port wohin, steht beim VPN-Server.
4. *Gerät hinzufügen* → QR-Code in der WireGuard-App scannen (oder die `.conf`-Datei importieren).

Weitere VPN-Server (z. B. *Gäste*) bekommen das nächste freie Netz und den nächsten Port; beides ist frei wählbar,
solange es sich mit keinem Netz der Node und keinem anderen VPN-Server überschneidet.

## Was ein Gerät erreichen darf

| Auswahl | Erreicht | Im Tunnel (AllowedIPs des Geräts) |
|---|---|---|
| **Heimnetz** | Heimnetz, diese Node, andere Geräte des VPN-Servers | VPN-Netz und Heimnetze |
| **Alles über Zuhause** | wie Heimnetz, dazu das ganze Internet über den Anschluss zu Hause | `0.0.0.0/0, ::/0` |
| **Nur Internet (Gäste)** | Internet über Zuhause; Heimnetz, andere VPN-Geräte und die Node sind gesperrt (nur DNS) | `0.0.0.0/0, ::/0` |
| **Nur das VPN-Netz** | diese Node und die anderen Geräte des VPN-Servers | VPN-Netz |

Die Grenze zieht Node64 selbst (eigene nftables-Tabelle `inet node64_vpn64`), nicht nur die Konfiguration des Geräts.
Nach einer Änderung der Auswahl den QR-Code neu scannen, damit das Gerät die passenden Ziele in den Tunnel schickt.

Weitere Angaben je Gerät: *Gültig bis* (danach trennt Node64 das Gerät von selbst) und der Schalter *Gerät darf sich
verbinden*. Ein ausgeschaltetes Gerät ist sofort getrennt, die anderen merken nichts.

## Einstellungen eines VPN-Servers

- **Netz IPv4 / IPv6, Port, MTU** (Vorgabe 1420; bei DS-Lite oder PPPoE mit Problemen 1380 oder kleiner).
- **NAT ins Heimnetz** (Vorgabe an): Geräte treten im Heimnetz mit der Adresse der Node auf, im Router ist nichts
  einzutragen. Ohne NAT braucht der Router eine Route für das VPN-Netz zur Node.
- **DNS für die Geräte:** leer = automatisch. Läuft DNS64, nutzen die Geräte die Node als DNS – Filter und lokale
  Namen gelten dann auch unterwegs.
- **Eigene Adresse:** falls dieser Server unter einem anderen Namen erreichbar ist als die Node sonst.
- Jedes Gerät hat einen eigenen Preshared Key und sendet alle 25 Sekunden ein Keepalive (hält die Verbindung hinter
  NAT offen).

Ändern sich Netz, Port, Adresse oder DNS, brauchen die Geräte einen neuen QR-Code. *Schlüssel erneuern* gibt es je
Gerät und für den Server (dann brauchen alle Geräte dieses Servers einen neuen QR-Code).

## Sicherheit

- Private Schlüssel und Preshared Keys liegen verschlüsselt in der Datenbank der Node. QR-Code und Konfiguration
  zeigt nur die Seite des Geräts, nur Administratoren, und jeder Abruf steht im Audit-Log.
- Wer den privaten Schlüssel nicht in Node64 haben möchte, legt das Gerät über die API mit seinem öffentlichen
  Schlüssel an (`public_key`); dann gibt es keinen QR-Code.
- Ein Neustart von Node64 lässt die Tunnel stehen. Erst das Ausschalten des Moduls entfernt Schnittstellen
  (`n64vpn0`, `n64vpn1` …) und Regeln wieder.

## API

Alle Funktionen gibt es unter `/api/vpn64/…` (API-Key wie überall):

| Aufruf | Zweck |
|---|---|
| `GET /api/vpn64/status` | Voraussetzungen, Einstellungen, alle VPN-Server mit Geräten und Zustand |
| `PUT /api/vpn64/settings` | `endpoint`, `home_nets` |
| `GET` / `POST /api/vpn64/servers`, `PUT` / `DELETE /api/vpn64/servers/{uid}` | VPN-Server (fehlende Felder beim Anlegen = Vorschlag) |
| `POST /api/vpn64/servers/{uid}/rotate-key` | Schlüssel des Servers erneuern |
| `POST /api/vpn64/servers/{uid}/devices`, `PUT` / `DELETE /api/vpn64/devices/{uid}` | Geräte |
| `POST /api/vpn64/devices/{uid}/rotate-keys` | Schlüssel des Geräts erneuern |
| `GET /api/vpn64/devices/{uid}/config` | Konfiguration (nur Administratoren; `Accept: text/plain` liefert die Datei) |
