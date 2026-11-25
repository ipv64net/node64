# VPN64 – eigene VPN-Server mit WireGuard

VPN64 ist das Node64-Modul für VPN-Server im eigenen Netz: Server anlegen, Gerät hinzufügen, QR-Code scannen. Node64
erzeugt Schlüssel, Adressen und die passende Konfiguration und setzt die Regeln, wer was erreichen darf. Plan und
Entscheidungen: [PLAN-NODE64-VPN64.md](PLAN-NODE64-VPN64.md).

Stand: lokale VPN-Server, die Verwaltung des CloudRouter64 und der Hybrid aus beidem – Node64 am CloudRouter, mit
Routen in beide Richtungen.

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
| **Heimnetz und Netze am CloudRouter** | wie Heimnetz, dazu das Netz des Gateways und die Netze hinter den Peers am CloudRouter (siehe *Lokale Routen*) | VPN-Netz, Heimnetze, Netze hinter der Cloud-Verbindung |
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
  einzutragen. Ohne NAT braucht der Router eine Route für das VPN-Netz zur Node; sie steht dann unter *Einstellungen ›
  Routen im Router zu Hause*, und *Routen prüfen* zeigt, ob sie sitzt (siehe
  [Routen im Router prüfen](#routen-im-router-prüfen)).
- **DNS für die Geräte:** leer = automatisch. Läuft DNS64, nutzen die Geräte die Node als DNS – Filter und lokale
  Namen gelten dann auch unterwegs.
- **Eigene Adresse:** falls dieser Server unter einem anderen Namen erreichbar ist als die Node sonst.
- Jedes Gerät hat einen eigenen Preshared Key und sendet alle 25 Sekunden ein Keepalive (hält die Verbindung hinter
  NAT offen).

Ändern sich Netz, Port, Adresse oder DNS, brauchen die Geräte einen neuen QR-Code. *Schlüssel erneuern* gibt es je
Gerät und für den Server (dann brauchen alle Geräte dieses Servers einen neuen QR-Code).

## CloudRouter64 verwalten

Der Reiter *CloudRouter64* verwaltet den CloudRouter von ipv64.net – erreichbar ohne Portweiterleitung, auch hinter
DS-Lite oder CGNAT. Er braucht **nur den ipv64-API-Key** der Node (*Einstellungen → ipv64-API*), keinen lokalen
VPN-Server und kein `NET_ADMIN`.

- **Konto:** Account-Klasse, Stand und Grenzen von CloudRoutern, VPN Gateways und Peers, Traffic und Bandbreite. Ist
  eine Grenze erreicht, bietet Node64 das Anlegen nicht mehr an.
- **CloudRouter:** anlegen über den Knopf *Neuer CloudRouter* oben rechts (ipv64 legt ein VPN Gateway und einen ersten
  Peer gleich mit an), umbenennen, eigene öffentliche IPv6. Ein CloudRouter verschwindet mit seinem letzten Gateway.
- **VPN Gateway:** Name, Netze, stoppen und starten, Schlüssel erneuern, Zähler zurücksetzen, löschen.
- **Peers:** anlegen mit Name, AllowedIPs, Keepalive, DNS und „Standort“; ändern, stoppen und starten, Schlüssel und
  Preshared Key erneuern, löschen (Routen zum Peer gehen mit). Schlüssel erzeugt der CloudRouter; QR-Code und
  Konfiguration holt Node64 bei jedem Aufruf frisch von ipv64 und speichert sie nicht.
- **Routen:** Ziel und Peer wählen – als Gateway setzt Node64 die Tunnel-Adresse des Peers. Geprüft wird: kein Ziel
  doppelt, keine Überschneidung mit dem Netz eines Gateways. System-Routen sind nur zu sehen. Hängt diese Node64 am
  CloudRouter, zeigt die Spalte *Diese Node64* dazu die [lokalen Routen](#lokale-routen-die-andere-richtung).
- **Routing-Hilfe** auf der Seite eines Peers: links, was der CloudRouter zu ihm schickt (Routen), rechts, was er in
  den Tunnel schickt (AllowedIPs). Damit zwei Netze sich erreichen, braucht es beide Seiten.

**Aufträge:** Der CloudRouter übernimmt Änderungen nicht sofort (wenige Sekunden bis etwa eine halbe Minute). Node64
führt jede Änderung als Auftrag mit Schritten, wartet dazwischen und zeigt „Schritt 2 von 3“. Nach einem Neustart von
Node64 geht es an derselben Stelle weiter. Dauert ein Schritt länger als zwei Minuten, bleibt der Auftrag stehen:
*Fortsetzen* wartet weiter, *Abbrechen* räumt weg, was der Auftrag schon angelegt hat. Lehnt ipv64 ab, weil die Grenze
der Account-Klasse erreicht ist, versucht Node64 es nicht erneut.

Im Portal von ipv64.net bleiben: Firewall, Portmapping, OSPF und die Live-Routing-Tabelle des CloudRouters.

## Hybrid: Node64 am CloudRouter

Im Reiter *CloudRouter64* verbindet der Knopf **Node64 verbinden** (oben rechts) die Node mit einem VPN Gateway – mit
einem neuen CloudRouter oder einem vorhandenen Gateway. Steht die Verbindung, zeigt derselbe Knopf als
*Cloud-Verbindung* ihren Zustand; ein Klick öffnet gemeldete und angenommene Netze, den Schalter *NAT ins Heimnetz*
und *Trennen*. Node64 richtet beim Verbinden als einen Auftrag ein:

1. einen Peer für die Node am Gateway (bei einem neuen CloudRouter den mitgelieferten), als Standort mit Keepalive,
2. Routen am CloudRouter für Heimnetze, das wechselnde IPv6-Präfix und die VPN-Netze der laufenden Server,
3. die AllowedIPs dieses Peers (Netz des Gateways und die lokalen Routen zu Netzen hinter anderen Peers),
4. die Verbindung selbst: Node64 holt die fertige Konfiguration beim CloudRouter ab und baut den Tunnel **von innen** auf
   (Schnittstelle `n64cr0`). Das braucht keine Portweiterleitung und geht auch hinter DS-Lite oder CGNAT.

Braucht `NET_ADMIN` wie lokale VPN-Server, aber keinen lokalen VPN-Server. Ändert sich etwas (neues Präfix, neuer
oder gestoppter VPN-Server), zieht Node64 die Routen von selbst nach. *Trennen* entfernt die Routen, den Peer der
Node und die Cloud-Profile der Geräte; der CloudRouter bleibt.

**Wer sein Heimnetz meldet, öffnet es für die Peers dieses CloudRouters.** Node64 filtert deshalb selbst:

- Aus der Cloud-Verbindung kommt nur durch, was von *angenommenen Netzen* stammt (Netz des Gateways, Netze hinter
  anderen Peers) – und nur zu Heimnetzen und VPN-Netzen.
- Netze hinter anderen Peers nimmt Node64 nur an, wenn sie privat sind und sich mit nichts Eigenem überschneiden.
  Öffentliche Adressen brauchen eine Bestätigung; eine Standardroute oder ein Netz dieser Node werden immer
  abgelehnt und so angezeigt (Spalte *Diese Node64* bei den Routen).
- Verkehr aus dem Internet über ein Portmapping des CloudRouters wird verworfen.
- *NAT ins Heimnetz* (Vorgabe an): Verkehr aus der Cloud-Verbindung tritt im Heimnetz mit der Adresse der Node auf.

### Geräte mit zwei Wegen

Sobald die Cloud-Verbindung steht, hat jedes Gerät die Auswahl **Wege nach Hause**:

| Weg | Bedeutung |
|---|---|
| **Direkt** | Peer am lokalen VPN-Server; braucht die Portweiterleitung im Router |
| **Beide** | zusätzlich ein Peer am CloudRouter: zwei Profile („Zuhause“ und „Zuhause über Cloud“), zwei QR-Codes; am Gerät schaltet man um |
| **Nur über den CloudRouter** | kein Peer am lokalen Server – z. B. hinter DS-Lite, wo der direkte Weg nicht geht |

- Das Cloud-Profil erreicht das Netz des Gateways, das VPN-Netz des Geräts und die Heimnetze (bei „Nur das VPN-Netz“
  ohne Heimnetze). Internet läuft dabei weiter direkt am Gerät – der CloudRouter ist kein Ausgang ins Internet.
  Gäste („Nur Internet“) können deshalb nicht über den CloudRouter kommen.
- Die Auswahl *Darf erreichen* setzt Node64 auch auf diesem Weg durch; ein ausgeschaltetes oder abgelaufenes Gerät
  kommt nicht mehr durch und wird am CloudRouter gestoppt.
- Je Gerät mit Cloud-Profil zählt ein Peer gegen die Grenze der Account-Klasse; Verkehr zählt gegen Traffic und
  Bandbreite.
- Die Übersicht zeigt links, was direkt verbunden ist, und rechts, was über den CloudRouter kommt.

## Lokale Routen: die andere Richtung

Eine Route am CloudRouter sagt, **zu welchem Peer der CloudRouter ein Netz schickt**. Damit auch diese Node64 und das
Netz zu Hause ein Netz hinter einem Peer erreichen, muss Node64 den Verkehr dorthin selbst in die Cloud-Verbindung
schicken – das ist die lokale Route. Bei den Routen des CloudRouters, an dem die Node hängt, zeigt die Spalte
**Diese Node64**, was sie mit jeder Route macht:

| Anzeige | Bedeutung |
|---|---|
| *routet dorthin* | lokale Route aktiv: Verkehr zu diesem Netz geht in die Cloud-Verbindung, Verkehr von dort kommt ins Heimnetz und in die VPN-Netze. *Aus* schaltet sie ab |
| *routet nicht dorthin* | abgeschaltet; *An* schaltet sie wieder ein |
| *öffentliche Adressen*, *Trotzdem routen* | öffentliche Netze nimmt Node64 nur nach Bestätigung |
| rot, mit Grund | nie: Standardroute oder ein Netz, das dieser Node gehört |
| *meldet diese Node64* | das Netz liegt hinter dieser Node (Heimnetz, VPN-Netz) |
| *Netz des Gateways – immer* | die Peers selbst sind immer erreichbar |
| *nur lokal* | von Hand gesetzte lokale Route (siehe unten); fehlt am CloudRouter der Weg dorthin, steht das dabei |

Beide Richtungen lassen sich setzen:

- **CloudRouter → Peer** (*Route hinzufügen*): Ziel-Netz und Peer wählen. Node64 schickt Verkehr zu diesem Netz danach
  von selbst in die Cloud-Verbindung (private Netze, innerhalb einer Minute) – die Route wirkt in beide Richtungen.
- **Node64 → CloudRouter** (*Lokale Route hinzufügen*): ein Ziel-Netz eintragen, zu dem Node64 Verkehr in die
  Cloud-Verbindung schicken soll – auch wenn der CloudRouter (noch) keine Route zu einem Peer dafür hat, etwa für
  das Netz eines zweiten Gateways oder für öffentliche Adressen. Verkehr von dort lässt Node64 ins Heimnetz und in
  die VPN-Netze. Kennt der CloudRouter den Weg nicht, steht das an der Route. Die Standardroute und Netze dieser
  Node lassen sich nicht eintragen.
- **CloudRouter → diese Node64** (*Route hinzufügen*, als Peer **diese Node64** wählen): Heimnetze und die VPN-Netze
  der laufenden Server meldet die Node von selbst. Jedes weitere Netz gibst du hier frei an – es muss nicht im
  Heimnetz liegen, die Node muss es nur erreichen (ein zweites Netz hinter dem Router zu Hause, ein Netz hinter einem
  anderen VPN). Node64 legt die Route über ihre Tunnel-Adresse an (z. B. `10.7.0.2`), hält sie gemeldet und lässt
  Verkehr aus der Cloud-Verbindung zu diesem Netz durch. In der Liste steht es mit *meldet diese Node64 · von Hand*;
  der Papierkorb nimmt es zurück. Nicht möglich: ein Netz, das schon ein anderer Peer meldet, und das Netz eines
  Gateways.

Der Peer selbst braucht die Netze von zu Hause in seinen AllowedIPs (Routing-Hilfe auf seiner Seite).

**Wer erreicht diese Netze?**

- Geräte an den VPN-Servern mit der Auswahl **Heimnetz und Netze am CloudRouter** (oder *Alles über Zuhause*). Kommt
  ein Netz dazu, braucht das Gerät die Konfiguration neu (QR-Code).
- Geräte im Heimnetz (PC, NAS), sobald der Router zu Hause je Netz eine statische Route zur Node hat. Die Liste steht
  unter *Einstellungen › Routen im Router zu Hause* (FRITZ!Box: *Heimnetz › Netzwerk › Netzwerkeinstellungen ›
  Statische Routingtabelle*). Dafür muss Node64 im Host-Netz laufen.

**Gleiche Netze:** Meldet ein anderer Peer schon ein Netz dieser Node (zwei Mal `192.168.178.0/24`), verbindet Node64
nicht und sagt es – an einer Seite muss das Netz umgestellt werden. Ein VPN-Netz, das schon ein anderer Peer meldet,
bleibt ungemeldet; seine Geräte kommen dann mit der Adresse der Node hinaus. Abhilfe: dem VPN-Server ein anderes Netz
geben.

Das direkte Verbinden zweier Node64 ohne CloudRouter (per Einladung) und der eigene Reiter *Standorte* sind vorerst
nicht Teil der Oberfläche.

## Routen im Router prüfen

Unter *Einstellungen › Routen im Router zu Hause* steht, welche Routen der Router braucht: die Netze hinter der
Cloud-Verbindung und die VPN-Netze der VPN-Server ohne *NAT ins Heimnetz* – Gateway ist jeweils die Node. **Routen prüfen** fragt den Router
(das Standard-Gateway der Node) je Netz einmal so, wie es ein Gerät aus diesem Netz täte: ein TCP-Verbindungsversuch
mit einer Absender-Adresse aus dem Netz. Die Antwort findet nur zurück, wenn der Router das Netz zur Node schickt.

- **Route sitzt** – die Antwort kam an.
- **keine Antwort** – die Route fehlt. Manche Firewalls antworten Absendern aus fremden Netzen grundsätzlich nicht;
  dann bleibt die Prüfung auch mit Route ohne Antwort.
- **nicht prüfbar**, jeweils mit Grund: IPv6 (wird nicht geprüft), Bridge-Netz von Docker (das Gateway ist dort der
  Docker-Host, nicht der Router), kein Router gefunden, oder der Router antwortet auf keinem der TCP-Ports 53, 80,
  443 und 22.

Die Prüfung ändert nichts und schickt nichts in einen Tunnel; sie dauert wenige Sekunden. Das Ergebnis bleibt in der
Liste stehen, bis neu geprüft wird oder Node64 neu startet.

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
| `GET` / `POST` / `PUT` / `DELETE /api/vpn64/uplink` | Cloud-Verbindung: Zustand; verbinden (`{"new_router": "Name"}` oder `{"gateway": "Kennung"}`); `{"nat": false}`; trennen |
| `GET` / `PUT /api/vpn64/uplink/networks` | lokale Routen: je Route des CloudRouters `network`, `peer` und `local` (`self`, `always`, `on`, `off`, `paused`, `confirm`, `rejected` mit `reason`); `{"network": "192.168.50.0/24", "enabled": false}` schaltet eine lokale Route ab, `{"network": "203.0.113.0/24", "confirmed": true}` bestätigt ein öffentliches Netz, `{"network": "172.20.5.0/24", "manual": true}` setzt eine lokale Route von Hand (`false` entfernt sie; in der Liste mit `manual` und `routed`), `{"network": "192.168.99.0/24", "announce": true}` meldet ein Netz am CloudRouter über den Peer dieser Node (`false` nimmt es zurück; in der Liste mit `"announced": "manual"`) |
| `GET /api/vpn64/routes`, `POST /api/vpn64/routes/check` | Routen, die der Router im Heimnetz braucht (`network`, `gateway`, bei VPN-Netzen `server`), mit dem Ergebnis der letzten Prüfung (`state`: `ok`, `missing` oder `unknown` mit `reason`; dazu `checked`, `router`, `port`); `check` prüft neu und liefert dieselbe Liste |
| Geräte: Feld `way` | `direct`, `both` oder `cloud`; `GET /api/vpn64/devices/{uid}/config?way=cloud` liefert das Cloud-Profil |
| `GET /api/vpn64/cloud` | CloudRouter64: Konto, CloudRouter mit Gateways, Peers, Routen und die Aufträge (nur lesen; `?fresh=1` liest neu bei ipv64). Ändern geht über die Oberfläche oder die API von ipv64. |
