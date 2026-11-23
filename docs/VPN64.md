# VPN64 – eigene VPN-Server mit WireGuard

VPN64 ist das Node64-Modul für VPN-Server im eigenen Netz: Server anlegen, Gerät hinzufügen, QR-Code scannen. Node64
erzeugt Schlüssel, Adressen und die passende Konfiguration und setzt die Regeln, wer was erreichen darf. Plan und
Entscheidungen: [PLAN-NODE64-VPN64.md](PLAN-NODE64-VPN64.md).

Stand: lokale VPN-Server (Stufe V1), die Verwaltung des Cloud Router 64 (V2) und der Hybrid aus beidem (V3). Das Verbinden von
Standorten folgt.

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
| **Heimnetz und alle Standorte** | wie Heimnetz, dazu die Netze der anderen Standorte und des Gateways am Cloud Router (siehe *Standorte verbinden*) | VPN-Netz, Heimnetze, Netze hinter der Cloud-Verbindung |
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
  einzutragen. Ohne NAT braucht der Router eine Route für das VPN-Netz zur Node; sie steht dann im Reiter *Standorte*
  unter *Routen im Router zu Hause*, und *Routen prüfen* zeigt, ob sie sitzt (siehe
  [Routen im Router prüfen](#routen-im-router-prüfen)).
- **DNS für die Geräte:** leer = automatisch. Läuft DNS64, nutzen die Geräte die Node als DNS – Filter und lokale
  Namen gelten dann auch unterwegs.
- **Eigene Adresse:** falls dieser Server unter einem anderen Namen erreichbar ist als die Node sonst.
- Jedes Gerät hat einen eigenen Preshared Key und sendet alle 25 Sekunden ein Keepalive (hält die Verbindung hinter
  NAT offen).

Ändern sich Netz, Port, Adresse oder DNS, brauchen die Geräte einen neuen QR-Code. *Schlüssel erneuern* gibt es je
Gerät und für den Server (dann brauchen alle Geräte dieses Servers einen neuen QR-Code).

## Cloud Router 64 verwalten

Der Reiter *Cloud Router 64* verwaltet den Cloud Router von ipv64.net – erreichbar ohne Portweiterleitung, auch hinter
DS-Lite oder CGNAT. Er braucht **nur den ipv64-API-Key** der Node (*Einstellungen → ipv64-API*), keinen lokalen
VPN-Server und kein `NET_ADMIN`.

- **Konto:** Account-Klasse, Stand und Grenzen von Cloud Routern, VPN Gateways und Peers, Traffic und Bandbreite. Ist
  eine Grenze erreicht, bietet Node64 das Anlegen nicht mehr an.
- **Cloud Router:** anlegen (ipv64 legt ein VPN Gateway und einen ersten Peer gleich mit an), umbenennen, eigene
  öffentliche IPv6. Ein Cloud Router verschwindet mit seinem letzten Gateway.
- **VPN Gateway:** Name, Netze, stoppen und starten, Schlüssel erneuern, Zähler zurücksetzen, OSPF, Portmapping, löschen.
- **Peers:** anlegen mit Name, AllowedIPs, Keepalive, DNS und „Standort“; ändern, stoppen und starten, Schlüssel und
  Preshared Key erneuern, löschen (Routen zum Peer gehen mit). Schlüssel erzeugt der Cloud Router; QR-Code und
  Konfiguration holt Node64 bei jedem Aufruf frisch von ipv64 und speichert sie nicht.
- **Routen:** Ziel und Peer wählen – als Gateway setzt Node64 die Tunnel-Adresse des Peers. Geprüft wird: kein Ziel
  doppelt, keine Überschneidung mit dem Netz eines Gateways. System-Routen sind nur zu sehen.
- **Routing-Hilfe** auf der Seite eines Peers: links, was der Cloud Router zu ihm schickt (Routen), rechts, was er in
  den Tunnel schickt (AllowedIPs). Damit zwei Netze sich erreichen, braucht es beide Seiten.

**Aufträge:** Der Cloud Router übernimmt Änderungen nicht sofort (wenige Sekunden bis etwa eine halbe Minute). Node64
führt jede Änderung als Auftrag mit Schritten, wartet dazwischen und zeigt „Schritt 2 von 3“. Nach einem Neustart von
Node64 geht es an derselben Stelle weiter. Dauert ein Schritt länger als zwei Minuten, bleibt der Auftrag stehen:
*Fortsetzen* wartet weiter, *Abbrechen* räumt weg, was der Auftrag schon angelegt hat. Lehnt ipv64 ab, weil die Grenze
der Account-Klasse erreicht ist, versucht Node64 es nicht erneut.

Im Portal von ipv64.net bleiben: die Firewall des Cloud Routers, die Live-Routing-Tabelle und die Live-Daten von OSPF.

## Hybrid: Node64 am Cloud Router

Im Reiter *Cloud Router 64* verbindet die Karte **Cloud-Verbindung dieser Node64** die Node mit einem VPN Gateway – mit
einem neuen Cloud Router oder einem vorhandenen Gateway. Node64 richtet dafür als einen Auftrag ein:

1. einen Peer für die Node am Gateway (bei einem neuen Cloud Router den mitgelieferten), als Standort mit Keepalive,
2. Routen am Cloud Router für Heimnetze, das wechselnde IPv6-Präfix und die VPN-Netze der laufenden Server,
3. die AllowedIPs dieses Peers (Netz des Gateways und angenommene Netze anderer Standorte),
4. die Verbindung selbst: Node64 holt die fertige Konfiguration beim Cloud Router ab und baut den Tunnel **von innen** auf
   (Schnittstelle `n64cr0`). Das braucht keine Portweiterleitung und geht auch hinter DS-Lite oder CGNAT.

Braucht `NET_ADMIN` wie lokale VPN-Server, aber keinen lokalen VPN-Server. Ändert sich etwas (neues Präfix, neuer
oder gestoppter VPN-Server), zieht Node64 die Routen von selbst nach. *Trennen* entfernt die Routen, den Peer der
Node und die Cloud-Profile der Geräte; der Cloud Router bleibt.

**Wer sein Heimnetz meldet, öffnet es für die Peers dieses Cloud Routers.** Node64 filtert deshalb selbst:

- Aus der Cloud-Verbindung kommt nur durch, was von *angenommenen Netzen* stammt (Netz des Gateways, Netze anderer
  Standorte) – und nur zu Heimnetzen und VPN-Netzen.
- Netze anderer Standorte nimmt Node64 nur an, wenn sie privat sind und sich mit nichts Eigenem überschneiden.
  Öffentliche Adressen brauchen eine Bestätigung (Reiter *Standorte*); eine Standardroute oder ein Netz dieser Node
  werden immer abgelehnt und so angezeigt.
- Verkehr aus dem Internet über ein Portmapping des Cloud Routers wird verworfen.
- *NAT ins Heimnetz* (Vorgabe an): Verkehr aus der Cloud-Verbindung tritt im Heimnetz mit der Adresse der Node auf.

### Geräte mit zwei Wegen

Sobald die Cloud-Verbindung steht, hat jedes Gerät die Auswahl **Wege nach Hause**:

| Weg | Bedeutung |
|---|---|
| **Direkt** | Peer am lokalen VPN-Server; braucht die Portweiterleitung im Router |
| **Beide** | zusätzlich ein Peer am Cloud Router: zwei Profile („Zuhause“ und „Zuhause über Cloud“), zwei QR-Codes; am Gerät schaltet man um |
| **Nur über den Cloud Router** | kein Peer am lokalen Server – z. B. hinter DS-Lite, wo der direkte Weg nicht geht |

- Das Cloud-Profil erreicht das Netz des Gateways, das VPN-Netz des Geräts und die Heimnetze (bei „Nur das VPN-Netz“
  ohne Heimnetze). Internet läuft dabei weiter direkt am Gerät – der Cloud Router ist kein Ausgang ins Internet.
  Gäste („Nur Internet“) können deshalb nicht über den Cloud Router kommen.
- Die Auswahl *Darf erreichen* setzt Node64 auch auf diesem Weg durch; ein ausgeschaltetes oder abgelaufenes Gerät
  kommt nicht mehr durch und wird am Cloud Router gestoppt.
- Je Gerät mit Cloud-Profil zählt ein Peer gegen die Grenze der Account-Klasse; Verkehr zählt gegen Traffic und
  Bandbreite.
- Die Übersicht zeigt links, was direkt verbunden ist, und rechts, was über den Cloud Router kommt.

## Standorte verbinden

Zwei Wege, beide im Reiter **Standorte**, auch gemischt:

| | **Über den Cloud Router** | **Direkt** |
|---|---|---|
| Passt, wenn | zwei oder mehr Standorte; auch wenn alle hinter DS-Lite oder CGNAT sitzen | zwei Standorte, von denen einer aus dem Internet erreichbar ist |
| Verkehr läuft | über ipv64 (Traffic und Bandbreite der Account-Klasse) | direkt zwischen den Standorten |
| Einrichten | an jedem Standort *Mit Cloud Router 64 verbinden*, dasselbe Gateway | Einladung an der erreichbaren Node64 erstellen, an der anderen einfügen |

### Über den Cloud Router

Hängen mehrere Node64 am selben Cloud Router, erreichen sich ihre Netze gegenseitig – ohne Portweiterleitung, auch wenn
alle Standorte hinter DS-Lite oder CGNAT sitzen:

1. An jedem Standort *Mit Cloud Router 64 verbinden* und **dasselbe Gateway** wählen (derselbe ipv64-Account).
2. Jede Node meldet ihre Netze als Routen und nimmt die der anderen an. Kommt ein Standort dazu oder ändert sich ein
   Netz, ziehen alle innerhalb einer Minute nach – niemand tippt Routen.

Der Reiter **Standorte** zeigt die anderen Standorte mit ihren Netzen:

| Anzeige | Bedeutung |
|---|---|
| grün | angenommen: Verkehr dorthin geht über die Cloud-Verbindung, von dort kommt er ins Heimnetz und in die VPN-Netze |
| gelb, *Trotzdem annehmen* | öffentliche Adressen – nimmt Node64 nur nach Bestätigung an |
| rot | abgelehnt: Standardroute oder ein Netz, das dieser Node gehört |
| grau | Standort abgewählt (*Abwählen* / *Annehmen* je Standort) oder Route am Cloud Router ausgeschaltet |

Als Standort gilt jeder Peer am Cloud Router, hinter dem Netze liegen – auch ein Router ohne Node64, den du im Reiter
*Cloud Router 64* als Peer mit Route anlegst.

### Direkt, per Einladung

1. **An der erreichbaren Node64** (sie braucht einen VPN-Server und die Portweiterleitung wie für Geräte): *Standorte ›
   Einladung erstellen*, Name des anderen Standorts und VPN-Server wählen. Node64 zeigt die Einladung **einmal** – eine
   Zeile Text, 24 Stunden gültig, einmal einlösbar, wie ein Passwort zu behandeln.
2. **An der anderen Node64:** *Standorte › Einladung einfügen*. Sie prüft die Netze, legt eine eigene Schnittstelle an
   (`n64s2s0` …) und baut die Verbindung auf. Eine Portweiterleitung braucht sie nicht, auch keinen VPN-Server.
3. **Der Rest läuft von selbst:** Durch den Tunnel tauscht die verbindende Node den Schlüssel aus der Einladung gegen
   einen eigenen (den privaten Schlüssel kennt danach nur sie) und beide gleichen jede Minute ihre Netze ab – neuer
   VPN-Server, anderes IPv6-Präfix, weiteres Heimnetz kommen ohne Zutun an.

Der Abgleich ist ein kleiner Dienst, den es nur im Tunnel gibt (TCP 51819 auf der Adresse des VPN-Servers, z. B.
`10.8.0.1`); er antwortet nur der Tunnel-Adresse des Standorts mit dem Geheimnis aus der Einladung. Netze der
Gegenstelle werden wie beim Cloud Router nie blind übernommen (grün, gelb, rot wie oben). Auf der erreichbaren Seite
steht der Standort beim VPN-Server zwischen den Geräten; getrennt wird auf jeder Seite für sich. Die Seite, die sich
verbindet, zeigt den Standort in der Übersicht: links der Standort mit seinen Netzen, daneben die Verbindung – auch
ohne eigenen VPN-Server.

**Router ohne Node64** (FRITZ!Box, OPNsense, UniFi …): *Standorte › Router ohne Node64 verbinden* – Name und die Netze
hinter dem Router eintragen. Node64 legt den Standort an und zeigt die WireGuard-Konfiguration für den Router (unter
`AllowedIPs` stehen die Netze dieser Node). Einen automatischen Abgleich gibt es nur zwischen zwei Node64.

### Wer erreicht die anderen Standorte?


- Geräte an den VPN-Servern mit der Auswahl **Heimnetz und alle Standorte** (oder *Alles über Zuhause*). Kommt ein
  Standort dazu, braucht das Gerät die Konfiguration neu (QR-Code).
- Geräte im Heimnetz (PC, NAS), sobald der Router zu Hause je fremdem Netz eine statische Route zur Node hat. Die
  Liste steht im Reiter unter *Routen im Router zu Hause* (FRITZ!Box: *Heimnetz › Netzwerk › Netzwerkeinstellungen ›
  Statische Routingtabelle*). Dafür muss Node64 im Host-Netz laufen. Mit *NAT ins Heimnetz* (Vorgabe an) reicht das
  für Verbindungen **von** zu Hause; ohne NAT brauchen beide Seiten die Routen.

### Routen im Router prüfen

Unter *Routen im Router zu Hause* steht, welche Routen der Router braucht: die Netze der anderen Standorte und die
VPN-Netze der VPN-Server ohne *NAT ins Heimnetz* – Gateway ist jeweils die Node. **Routen prüfen** fragt den Router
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

### Gleiche Netze an zwei Standorten

- *Gleiches Heimnetz* (zwei Router mit `192.168.178.0/24`): Node64 verbindet nicht und sagt es – an einem Standort
  muss das Heimnetz umgestellt werden.
- *Gleiches VPN-Netz* (zwei frische VPN64 mit `10.8.0.0/24`): Der hinzukommende Standort meldet sein VPN-Netz nicht.
  Seine VPN-Geräte erreichen die anderen Standorte trotzdem (mit der Adresse ihrer Node), sind von dort aber nicht
  erreichbar. Abhilfe: dem VPN-Server ein anderes Netz geben. Wer schon verbunden ist, bekommt für neue VPN-Server
  gleich ein Netz vorgeschlagen, das kein anderer Standort nutzt.
- *Direkt:* Die Verbindung braucht Adressen aus dem VPN-Netz der einladenden Node. Hat die andere Node dasselbe
  VPN-Netz (zwei frische VPN64), lehnt sie die Einladung mit Hinweis ab – dort zuerst dem VPN-Server ein anderes Netz
  geben, dann dieselbe Einladung noch einmal einfügen.
- *Direkt, beide Standorte im selben gerouteten Netz* (ohne NAT dazwischen, z. B. zwei VLANs): Erreichen sich die
  beiden Node64 unter Adressen, die in einem gemeldeten Netz liegen, nimmt Node64 dieses Netz nicht an (rot: „darin
  liegt die Adresse der Gegenstelle“) – mit der Route dorthin liefe der Tunnel durch sich selbst. Die übrigen Netze
  laufen weiter. Über das Internet tritt das nicht auf: dort sehen sich die Node64 unter ihren öffentlichen Adressen.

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
| `GET /api/vpn64/sites`, `PUT /api/vpn64/sites/{peer}`, `PUT /api/vpn64/sites/networks` | Standorte am Cloud Router mit ihren Netzen; `{"enabled": false}` wählt einen Standort ab; `{"network": "203.0.113.0/24", "confirmed": true}` bestätigt ein öffentliches Netz |
| `GET /api/vpn64/sites/direct`, `POST …/direct/invite`, `POST …/direct/join`, `POST …/direct/manual`, `PUT` / `DELETE …/direct/{uid}` | direkt verbundene Standorte: Liste mit Zustand; Einladung erstellen (`{"name", "server"}`, nur Administratoren, liefert `invitation` einmal); einlösen (`{"invitation"}`); Router ohne Node64 (`{"name", "server", "networks"}`); `{"enabled"}` / `{"nat"}`; trennen |
| `GET /api/vpn64/sites/routes`, `POST /api/vpn64/sites/routes/check` | Routen, die der Router im Heimnetz braucht (`network`, `gateway`, bei VPN-Netzen `server`), mit dem Ergebnis der letzten Prüfung (`state`: `ok`, `missing` oder `unknown` mit `reason`; dazu `checked`, `router`, `port`); `check` prüft neu und liefert dieselbe Liste |
| Geräte: Feld `way` | `direct`, `both` oder `cloud`; `GET /api/vpn64/devices/{uid}/config?way=cloud` liefert das Cloud-Profil |
| `GET /api/vpn64/cloud` | Cloud Router 64: Konto, Cloud Router mit Gateways, Peers, Routen, Portmapping und die Aufträge (nur lesen; `?fresh=1` liest neu bei ipv64). Ändern geht über die Oberfläche oder die API von ipv64. |
