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
  unter *VPN64 → Routing → Route hinzufügen* das Heimnetz eintragen (Node64 sieht dort nur das Netz von Docker; das
  eingetragene ersetzt es).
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
| **Heimnetz und Netze am CloudRouter** | wie Heimnetz, dazu die Netze aller Gateways des CloudRouters und die Netze hinter den Peers am CloudRouter (siehe *Routing*) | VPN-Netz, Heimnetze, Netze hinter der Cloud-Verbindung |
| **Alles über Zuhause** | wie Heimnetz, dazu das ganze Internet über den Anschluss zu Hause | `0.0.0.0/0, ::/0` |
| **VPN-Netz und Internet (ohne Heimnetz)** | diese Node, die anderen Geräte des VPN-Servers und das Internet über den Anschluss zu Hause; Heimnetz und Netze am CloudRouter sind gesperrt. Passt, wenn du einzelne Dienste über PROXY64 auf der VPN-Adresse der Node freigibst | `0.0.0.0/0, ::/0` |
| **Nur Internet (Gäste)** | Internet über Zuhause; Heimnetz, andere VPN-Geräte und die Node sind gesperrt (nur DNS) | `0.0.0.0/0, ::/0` |
| **Nur das VPN-Netz** | diese Node und die anderen Geräte des VPN-Servers | VPN-Netz |

Die Grenze zieht Node64 selbst (eigene nftables-Tabelle `inet node64_vpn64`), nicht nur die Konfiguration des Geräts.
Nach einer Änderung der Auswahl den QR-Code neu scannen, damit das Gerät die passenden Ziele in den Tunnel schickt.

Weitere Angaben je Gerät: *Gültig bis* (danach trennt Node64 das Gerät von selbst) und der Schalter *Gerät darf sich
verbinden*. Ein ausgeschaltetes Gerät ist sofort getrennt, die anderen merken nichts.

## Einstellungen eines VPN-Servers

- **Netz IPv4 / IPv6, Port, MTU** (Vorgabe 1420; bei DS-Lite oder PPPoE mit Problemen 1380 oder kleiner).
- **NAT ins Heimnetz** (Vorgabe an): Geräte treten im Heimnetz mit der Adresse der Node auf, im Router ist nichts
  einzutragen. Ohne NAT braucht der Router eine Route für das VPN-Netz zur Node; sie steht dann im Reiter *Routing* unter
  *Routen im Router zu Hause*, und *Routen prüfen* zeigt, ob sie sitzt (siehe
  [Routen im Router zu Hause](#routen-im-router-zu-hause)).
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
- **Routen:** stehen im Reiter [Routing](#routing) – dort auch die Routen dieser Node selbst.
- **Routing-Hilfe** auf der Seite eines Peers: links, was der CloudRouter zu ihm schickt (Routen), rechts, was er in
  den Tunnel schickt (AllowedIPs). Damit zwei Netze sich erreichen, braucht es beide Seiten.

**Aufträge:** Der CloudRouter übernimmt Änderungen nicht sofort (wenige Sekunden bis etwa eine halbe Minute). Node64
führt jede Änderung als Auftrag mit Schritten, wartet dazwischen und zeigt „Schritt 2 von 3“. Nach einem Neustart von
Node64 geht es an derselben Stelle weiter. Dauert ein Schritt länger als zwei Minuten, bleibt der Auftrag stehen:
*Fortsetzen* wartet weiter, *Abbrechen* räumt weg, was der Auftrag schon angelegt hat. Lehnt ipv64 ab, weil die Grenze
der Account-Klasse erreicht ist, versucht Node64 es nicht erneut.

Solange etwas übertragen wird, dreht sich an der betroffenen Stelle ein Spinner mit *wird übertragen* – am
CloudRouter, am Gateway, am Peer oder an der Route, auch im Reiter *Routing*. Die Seite sieht dann alle zwei Sekunden
nach und aktualisiert sich von selbst: Ist der Auftrag fertig, steht dort wieder *bereit*; scheitert er, steht er rot
in der Liste der Aufträge.

Im Portal von ipv64.net bleiben: Firewall, Portmapping, OSPF und die Live-Routing-Tabelle des CloudRouters.

## Hybrid: Node64 am CloudRouter

Diese Node64 wird mit einem Knopfdruck selbst zum Client am CloudRouter. Drei Einstiege, alle im Reiter
*CloudRouter64*:

- **Node64 verbinden** oben rechts – mit einem neuen CloudRouter oder einem vorhandenen Gateway zur Auswahl. Auf den
  Reitern *Übersicht* und *VPN-Server* führt der Knopf *Mit CloudRouter64 verbinden* dorthin.
- **Node64 verbinden** an einem VPN Gateway – Node64 legt dort einen Peer für sich an.
- **Das ist diese Node64** in der Zeile eines vorhandenen Peers – Node64 übernimmt diesen Peer: Sie holt seine
  Konfiguration und verbindet sich als er. Ein anderes Gerät mit derselben Konfiguration verliert die Verbindung;
  Routen zu dem Peer, die Node64 nicht selbst meldet, werden entfernt.

Steht die Verbindung, hat die Node eine Tunnel-Adresse am Gateway (z. B. `10.7.0.4`). Der Knopf oben rechts zeigt als
*Cloud-Verbindung* ihren Zustand (auch auf den anderen Reitern); ein Klick öffnet gemeldete und angenommene Netze,
die Schalter *NAT ins Heimnetz* und *Portmapping durchlassen* und *Trennen*. In der Zeile des eigenen Peers steht
*diese Node64*. Node64 richtet beim Verbinden als einen Auftrag ein:

1. einen Peer für die Node am Gateway (bei einem neuen CloudRouter den mitgelieferten), als Standort mit Keepalive,
2. Routen am CloudRouter für Heimnetze, das wechselnde IPv6-Präfix und die VPN-Netze der laufenden Server,
3. die AllowedIPs dieses Peers (Netze aller Gateways und die Routen der Node zu Netzen hinter anderen Peers),
4. die Verbindung selbst: Node64 holt die fertige Konfiguration beim CloudRouter ab und baut den Tunnel **von innen** auf
   (Schnittstelle `n64cr0`). Das braucht keine Portweiterleitung und geht auch hinter DS-Lite oder CGNAT.

Braucht `NET_ADMIN` wie lokale VPN-Server, aber keinen lokalen VPN-Server. Ändert sich etwas (neues Präfix, neuer
oder gestoppter VPN-Server), zieht Node64 die Routen von selbst nach. *Trennen* entfernt die Routen, den Peer der
Node und die Cloud-Profile der Geräte; der CloudRouter bleibt.

**Wer sein Heimnetz meldet, öffnet es für die Peers dieses CloudRouters.** Node64 filtert deshalb selbst:

- Aus der Cloud-Verbindung kommt nur durch, was von *angenommenen Netzen* stammt (Netze der Gateways, Netze hinter
  anderen Peers) – und nur zu Heimnetzen und VPN-Netzen.
- Netze hinter anderen Peers nimmt Node64 nur an, wenn sie privat sind und sich mit nichts Eigenem überschneiden.
  Öffentliche Adressen brauchen eine Bestätigung; eine Standardroute oder ein Netz dieser Node werden immer
  abgelehnt und so angezeigt (Reiter *Routing*).
- Verkehr aus dem Internet über ein Portmapping des CloudRouters wird verworfen – außer mit dem Schalter
  **Portmapping durchlassen**: Solcher Verkehr kommt mit der Adresse des Gateways an; eingeschaltet lässt Node64 ihn
  zur Node selbst (ihre Tunnel-Adresse), ins Heimnetz und in die VPN-Netze, je nachdem, wohin das Portmapping zeigt.
  So lässt sich ein Dienst der Node über die öffentliche Adresse des CloudRouters erreichen. Portmappings selbst
  legst du im Portal von ipv64.net an.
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

## VPN-Client: mit einem anderen WireGuard-Server verbinden

Im Reiter *VPN-Client* verbindet sich diese Node64 als Client mit einem anderen WireGuard-Server – einer zweiten
Node64, einer FRITZ!Box, einem Server im Rechenzentrum. *Verbindung hinzufügen* nimmt eine WireGuard-Konfiguration
(Text einfügen oder Datei wählen) mit `[Interface]` (PrivateKey, Address) und genau einem `[Peer]` (PublicKey,
Endpoint mit Port, AllowedIPs, optional PresharedKey). Node64 legt dafür eine eigene Schnittstelle an (`n64s2s0`,
`n64s2s1` …), baut die Verbindung von innen auf und hält sie offen. Der private Schlüssel aus der Konfiguration wird
verschlüsselt gespeichert und nie wieder angezeigt. Braucht wie die VPN-Server das Recht `NET_ADMIN`, aber keine
Portweiterleitung auf dieser Seite.

Aus der Konfiguration übernimmt Node64 auch `PersistentKeepalive` (ohne Angabe 25 s) und `MTU` (ohne Angabe 1420).

**Von Hand eintragen:** Ohne fertige Konfiguration legt *Von Hand eintragen* im selben Dialog eine Verbindung aus
einzelnen Angaben an – Gegenstelle (`host:port`), eigene Adresse im Tunnel, öffentlicher Schlüssel der Gegenstelle,
optional Preshared Key und Netze. Bleibt der private Schlüssel leer, erzeugt Node64 ein Schlüsselpaar; der eigene
öffentliche Schlüssel steht danach an der Verbindung und gehört in den Eintrag bei der Gegenstelle.

**Nachträglich ändern**

- *Bearbeiten:* Name, Gegenstelle, eigene Adresse im Tunnel (IPv4 und/oder IPv6), Keepalive (0–3600 s, 0 = aus), MTU
  (1280–1500) und die beiden Schalter.
- *Schlüssel:* eigener privater Schlüssel (leer = bleibt), öffentlicher Schlüssel der Gegenstelle, Preshared Key (leer =
  bleibt, oder entfernen) und *Neues Schlüsselpaar erzeugen*. Gespeicherte Schlüssel zeigt Node64 nie an, nur den
  eigenen öffentlichen Schlüssel.
- *Als Text:* die Verbindung als WireGuard-Konfiguration. An der Stelle des privaten Schlüssels und des Preshared Keys
  steht `********` – bleibt das stehen, bleibt der Schlüssel. Ohne die Zeile `PresharedKey` gibt es danach keinen, ohne
  `PersistentKeepalive` ist Keepalive aus.
- *Netze hinter der Gegenstelle:* als Liste – einzeln hinzufügen, je Netz ein Löschknopf.

**Netze hinter der Gegenstelle** sind anfangs die `AllowedIPs` der Konfiguration.
Node64 übernimmt sie nie blind:

- eine Standardroute (`0.0.0.0/0`, „alles in den Tunnel“) nie – die Node und dein Heimnetz gehen weiter direkt ins Internet,
- nichts, was dieser Node selbst gehört (Heimnetz, eigene VPN-Netze),
- kein Netz, in dem die Adresse der Gegenstelle liegt (der Tunnel liefe durch sich selbst),
- Netze mit öffentlichen Adressen erst nach Bestätigung.

Was angenommen ist, steht an der Verbindung, im Reiter *Routing* (Art *VPN-Client*), an den Karten der Übersicht und –
für Geräte in deinem Heimnetz – unter *Routen im Router zu Hause*.

**Schalter je Verbindung**

- *NAT ins Heimnetz* (Standard an): Verkehr von der Gegenstelle tritt im Heimnetz mit der Adresse der Node auf. Aus:
  Der Router zu Hause braucht die Routen.
- *Eigene Netze hinter der Tunnel-Adresse* (Standard an): Geräte aus deinem Heimnetz und deinen VPN-Netzen treten bei
  der Gegenstelle mit der Tunnel-Adresse der Node auf – die Gegenstelle braucht keine Route zurück, so wie bei einem
  Handy. Ausschalten, wenn die Gegenstelle eine Route zu deinem Netz hat und die echten Adressen sehen soll. Geräte an
  einem VPN-Server mit NAT treten unabhängig davon immer mit der Adresse der Node auf.

- *Verkehr zu anderen Gegenstellen weiterleiten* (Standard aus): siehe unten.

Was aus dem Tunnel kommt, darf nur von den angenommenen Netzen stammen und nur ins Heimnetz, in die eigenen VPN-Netze
und auf die Node selbst; alles andere verwirft Node64 – auch Verkehr zu einer anderen Gegenstelle, solange die
Weiterleitung nicht an ist.

### Zwischen zwei Gegenstellen weiterleiten

Ist die Node als Client mit mehreren Gegenstellen verbunden, kann sie zwischen deren Netzen vermitteln. Dafür an
**beiden** Verbindungen unter *Bearbeiten* den Schalter *Verkehr zu anderen Gegenstellen weiterleiten* einschalten. Bei
mehr als zwei Verbindungen gilt er zwischen allen, die ihn haben.

- Weitergeleitet wird nur zwischen den Netzen, die an den beiden Verbindungen stehen und geroutet werden. Die
  Weiterleitung steht als eigene Zeile im Reiter *Routing*.
- **Die Gegenstellen müssen mitmachen:** Jede muss die Netze der anderen Seite zu dieser Node schicken, also in den
  AllowedIPs ihres Eintrags für diese Node haben. Sonst kommt trotz Schalter nichts an. Die Seite *VPN-Client* nennt je
  Verbindung die Netze. Ist die Gegenstelle eine Node64: dort im Reiter *Routing* je Netz eine Route zum Gerät für diese
  Node setzen. Geräte im Netz der Gegenstelle brauchen wie immer einen Router, der das fremde Netz dorthin schickt.
- *Eigene Netze hinter der Tunnel-Adresse* gilt auch hier, und zwar der Schalter der Verbindung, **in** die der Verkehr
  geht: an = die Gegenstelle sieht die Tunnel-Adresse der Node, aus = die echte Adresse aus dem Netz der anderen Seite.
  *NAT ins Heimnetz* spielt dafür keine Rolle.
- Haben beide Seiten dasselbe Netz (oder eines, das sich überschneidet), nimmt Node64 es nur an der ersten Verbindung an;
  zu dem anderen wird nicht weitergeleitet. Ein Netz muss dann umgestellt werden.
- Der CloudRouter64 ist nicht beteiligt: Zwischen einer Client-Verbindung und der Cloud-Verbindung leitet Node64 nicht
  weiter.

### Zwei Node64 verbinden (Site-to-Site)

Eine der beiden Nodes muss von außen erreichbar sein (Portweiterleitung UDP, Name per DynDNS) – sie ist der Server.

1. **Node A (erreichbar):** *VPN-Server* → Gerät hinzufügen, z. B. „Node64 Büro“, *Darf erreichen: Heimnetz*.
   Konfiguration herunterladen.
2. **Node B:** *VPN-Client* → *Verbindung hinzufügen*, Konfiguration einfügen. B erreicht jetzt das Heimnetz von A.
3. **Auch A soll das Heimnetz von B erreichen:** auf Node A im Reiter *Routing* eine Route zum Gerät „Node64 Büro“
   setzen, mit dem Heimnetz von B (die Seite *VPN-Client* auf B nennt die Netze). Sollen bei A die echten Adressen aus
   dem Netz von B ankommen, auf B *Eigene Netze hinter der Tunnel-Adresse* ausschalten.
4. **Geräte in den Heimnetzen** (nicht nur die Nodes) erreichen die andere Seite, wenn ihr Router das fremde Netz zur
   jeweiligen Node schickt – *Routing* → *Routen im Router zu Hause* nennt und prüft die Routen.

**Mehrere Standorte:** Jede weitere Node bekommt auf A ein eigenes Gerät und fügt dessen Konfiguration ein (Stern über
A). Mit *Darf erreichen: Heimnetz und Netze am CloudRouter* enthält die Konfiguration eines Geräts auch die Netze
hinter den anderen Geräten; kommt später ein Standort dazu, trägst du sein Netz an den vorhandenen Client-Verbindungen
nach. Eine Node kann auch mehrere Client-Verbindungen haben (höchstens 16).

**Verschiedene Netze:** Jede Seite braucht ein eigenes Heimnetz und ein eigenes VPN-Netz. Node64 schlägt überall
`10.8.0.0/24` vor – haben beide Nodes einen VPN-Server mit demselben Netz, lehnt *Verbindung hinzufügen* ab; dann auf
einer Seite das Netz des VPN-Servers ändern und die Konfiguration neu erzeugen. Hat keine der beiden Seiten eine
Portweiterleitung (DS-Lite, CGNAT), bleibt der Weg über den CloudRouter64.

**Gerät mit eigenem Schlüsselpaar:** Beim Hinzufügen eines Geräts lässt sich unter *Das Gerät hat ein eigenes
Schlüsselpaar* dessen öffentlicher Schlüssel eintragen – für Gegenstellen, die ihren privaten Schlüssel nicht
herausgeben (Router, Firewalls). Node64 zeigt dann keinen QR-Code; in der Konfiguration des Geräts steht ein
Platzhalter, an dessen Stelle die Gegenstelle ihren privaten Schlüssel einsetzt.

## Routing

Der Reiter **Routing** fasst alles zum Routing dieser Node64 zusammen – drei Tabellen, von oben nach unten.

### Routing-Tabelle dieser Node64

Wohin die Node welches Netz schickt. Die Spalte **Gateway** nennt den nächsten Halt, also die Adresse, an die die Node das
Paket schickt: für alles hinter der Cloud-Verbindung das eigene VPN Gateway (auch für die Netze anderer Gateways und
Peers), für ein Netz hinter einem Gerät dessen Tunnel-Adresse, für ein weiteres Heimnetz den Router. *direkt* heißt: Das
Netz liegt an der Node an. Die Spalte *Über* sagt, wohin das Netz gehört:

| Über | Woher die Zeile kommt |
|---|---|
| Heimnetz | von selbst – das Netz an der Schnittstelle mit der Standardroute; weitere **von Hand** |
| VPN-Server | von selbst – das VPN-Netz jedes VPN-Servers |
| Gerät an einem VPN-Server | **von Hand**: ein Netz hinter einem Gerät |
| Cloud-Verbindung – Netz des Gateways | von selbst, je Gateway des CloudRouters eine Zeile mit seinem Namen; andere als das eigene an- und abschaltbar |
| Cloud-Verbindung › Peer | von selbst aus den Routen des CloudRouters; je Route an- und abschaltbar |
| Cloud-Verbindung | **von Hand**: ein Netz in die Cloud-Verbindung, auch ohne Route am CloudRouter |

*Route hinzufügen* fragt nach dem Ziel-Netz und worüber es laufen soll:

- **Heimnetz** – „dieses Netz liegt hinter dieser Node“, z. B. ein weiteres VLAN am Router. Geräte mit der Auswahl
  *Heimnetz* erreichen es (nach dem Eintragen die Konfiguration neu einlesen), und mit einer Cloud-Verbindung meldet
  Node64 es am CloudRouter. Das ermittelte Heimnetz bleibt daneben bestehen; nur im Bridge-Netz von Docker ersetzt das
  eingetragene es. Der Papierkorb nimmt ein Heimnetz heraus. Nimmst du ein ermitteltes heraus, ermittelt Node64 keine
  mehr, bis du *Heimnetz wieder ermitteln* wählst. Das einzige Heimnetz lässt sich nicht entfernen.
- **Gerät an einem VPN-Server** – „schick `192.168.100.0/24` zu diesem Gerät“: Der VPN-Server schickt das Netz durch
  den Tunnel zum Gerät und nimmt Verkehr aus dem Netz von ihm an (AllowedIPs und Route setzt Node64). Das Gerät muss
  das Netz selbst weiterleiten – ein Router oder ein Rechner mit Weiterleitung. Für Verkehr aus dem Netz gilt die
  Auswahl *Darf erreichen* des Geräts. Geht nur bei Geräten mit direktem Weg. Ist die Node mit einem CloudRouter
  verbunden, meldet sie das Netz dort von selbst (Route zum Peer der Node), damit es auch die Peers am CloudRouter
  erreichen. In der Konfiguration des Geräts selbst steht sein eigenes Netz nie.
- **Peer am CloudRouter** – Node64 legt die Route am CloudRouter an (Netz → Peer) und schickt Verkehr dorthin selbst
  in die Cloud-Verbindung. Die AllowedIPs der Peers zieht Node64 nach (siehe unten).
- **Cloud-Verbindung – nur diese Node64** – ein Netz in die Cloud-Verbindung, zu dem der CloudRouter (noch) keine
  Route zu einem Peer hat. Fehlt am CloudRouter der Weg, steht das an der Zeile. Netze anderer Gateways brauchen das
  nicht, sie kommen von selbst.

Netze hinter einem Peer nimmt Node64 nie blind: private von selbst, öffentliche Adressen erst nach *Trotzdem routen*,
eine Standardroute oder ein Netz dieser Node nie (rot, mit Grund). Die Standardroute und eigene Netze lassen sich auch
von Hand nicht eintragen; ein Netz kann nur über einen Weg laufen.

**Mehrere VPN Gateways:** Hat der CloudRouter mehrere Gateways, leitet er zwischen ihnen von selbst weiter. Node64 nimmt
deshalb die Netze aller Gateways ins Routing auf (IPv4 und IPv6) und trägt sie bei den Peers nach, die dem Routing folgen.
Kommt ein Gateway dazu, fällt eines weg oder ändert sich sein Netz, zieht die Node innerhalb einer Minute nach; Geräte
brauchen danach die Konfiguration neu. Ein gestopptes Gateway ist nicht erreichbar, die Node schickt dann nichts mehr
dorthin (*Gateway gestoppt*). Für die Netze gelten dieselben Regeln wie für Netze hinter einem Peer, eine Überschneidung
steht mit Grund an der Zeile. Alle Peers an diesen Gateways erreichen das Heimnetz, das die Node meldet – wer das für ein
Gateway nicht will, schaltet dessen Netz in der Tabelle aus.

**Wer erreicht diese Netze?** Geräte an den VPN-Servern mit der Auswahl **Heimnetz und Netze am CloudRouter** (oder
*Alles über Zuhause*) – kommt ein Netz dazu, braucht das Gerät die Konfiguration neu (QR-Code). Geräte im Heimnetz
über die Routen im Router zu Hause (unten).

### Routen am CloudRouter64

Wohin der CloudRouter welches Netz schickt – je CloudRouter eine Tabelle. *Route hinzufügen*: Ziel-Netz und Peer
wählen; als Gateway setzt Node64 die Tunnel-Adresse des Peers. System-Routen sind nur zu sehen.

- **Peer = diese Node64:** Heimnetze, die VPN-Netze der laufenden Server und die Netze hinter Geräten an den
  VPN-Servern meldet die Node von selbst (ohne Knöpfe in der Liste). Jedes weitere Netz gibst du frei an – es muss nicht im Heimnetz liegen, die Node muss es nur
  erreichen. Node64 legt die Route über ihre Tunnel-Adresse an (z. B. `10.7.0.2`), hält sie gemeldet und lässt Verkehr
  aus der Cloud-Verbindung dorthin durch; in der Liste steht sie mit *von Hand*, der Papierkorb nimmt sie zurück.
- **Anderer Peer:** Die Node übernimmt die Route von selbst in ihre eigene Tabelle (oben).
- Nicht möglich: ein Ziel doppelt, eine Überschneidung mit dem Netz eines Gateways.

**AllowedIPs folgen dem Routing:** Eine Route allein reicht nicht – jeder Peer schickt nur in den Tunnel, was in
seinen AllowedIPs steht. Am CloudRouter, mit dem die Node verbunden ist, hält Node64 sie deshalb auf dem Stand der
Routen (Netze aller Gateways und alle Routen, ohne die Netze hinter dem Peer selbst):

- beim **eigenen Peer** der Node und bei den **Cloud-Profilen** ihrer Geräte immer,
- bei **anderen Peers**, die in Node64 mit der vorgeschlagenen Liste angelegt wurden. Auf der Seite des Peers steht
  dann *Folgen dem Routing*.
- Wer die Liste von Hand ändert – in Node64 oder im Portal –, behält sie; dort steht *Von Hand gesetzt*, und
  **Dem Routing folgen** stellt wieder um. Peers aus dem Portal (Vorgabe dort: alles in den Tunnel) bleiben ebenso,
  wie sie sind.

Kommt eine Route dazu oder fällt eine weg, läuft dafür ein Auftrag *AllowedIPs ans Routing angleichen*; das dauert
ein bis drei Minuten. Solange zeigen die Seiten der betroffenen Peers und Geräte einen Spinner statt QR-Code und
Konfiguration – sie erscheinen von selbst, sobald sie stimmen. Geht es nicht voran, steht die Konfiguration mit einem
Hinweis da. Die Konfiguration auf dem Gerät ändert sich nicht von selbst: Sie muss dort neu eingelesen werden (QR-Code
bzw. Datei).

**Gleiche Netze:** Meldet ein anderer Peer schon ein Netz dieser Node (zwei Mal `192.168.178.0/24`), verbindet Node64
nicht und sagt es – an einer Seite muss das Netz umgestellt werden. Ein VPN-Netz, das schon ein anderer Peer meldet,
bleibt ungemeldet; seine Geräte kommen dann mit der Adresse der Node hinaus.

### Routen im Router zu Hause

Damit auch Geräte im Heimnetz (PC, NAS) die Netze hinter einem Gerät oder hinter der Cloud-Verbindung erreichen,
braucht der Router zu Hause je Netz eine statische Route zur Node (FRITZ!Box: *Heimnetz › Netzwerk ›
Netzwerkeinstellungen › Statische Routingtabelle*); dafür muss Node64 im Host-Netz laufen. Die Karte *Routen im Router
zu Hause* nennt sie – dazu die VPN-Netze der VPN-Server ohne *NAT ins Heimnetz*; Gateway ist jeweils die Node. **Routen prüfen** fragt den Router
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

### Auf dem Dashboard und im Menü

Die Karte von VPN64 auf dem Dashboard zeigt laufende VPN-Server, Geräte und Verbundene, dazu – mit ipv64-Key – ob diese
Node mit dem CloudRouter64 verbunden ist, die Anzahl der CloudRouter des Kontos und deren Verkehr mit der Grenze der
Account-Klasse (wie im Reiter *CloudRouter64*). *Empfangen gesamt* und *Gesendet gesamt* sind die Summen dieser Node über
alle Tunnel. Im Menü pulsiert neben *VPN64* ein grüner Punkt, solange an dieser Node etwas verbunden ist: ein Gerät mit
direktem Weg, eine VPN-Client-Verbindung oder die Cloud-Verbindung. Geräte, die nur am CloudRouter hängen, zählen nicht.

### In der Übersicht

Rechts unten an einer Karte steht der übertragene Verkehr, sobald etwas geflossen ist: am Gerät und am Peer aus seiner
Sicht (↓ zu ihm, ↑ von ihm), am VPN-Server und an der Cloud-Verbindung aus Sicht der Node (↓ empfangen, ↑ gesendet), am
VPN Gateway die Werte des CloudRouters. Die Zähler eines VPN-Servers beginnen mit seinem Start neu; an *Heimnetz* und
*Internet* wird nicht gezählt.

Die Übersicht zeigt, wohin welches Netz fließt: An der Karte eines Geräts und eines Peers am CloudRouter stehen die
Netze, die die Node dorthin schickt; an der Cloud-Verbindung steht, was die Node am CloudRouter meldet.

Zwei Node64 verbindest du direkt über den Reiter *VPN-Client* (siehe oben); das frühere Verbinden per Einladung ist nicht Teil der Oberfläche.

## Verkehr und Gesamtsumme

WireGuard zählt den Verkehr je Peer nur, solange es den Peer im Kernel gibt. Ein Verbindungsabbruch ändert daran nichts;
Gerät aus- und einschalten, VPN-Server stoppen, Cloud-Verbindung trennen, neue Schlüssel oder ein Neustart des Hosts
beginnen aber bei 0. VPN64 zählt deshalb selbst mit und speichert die Summen: je Gerät, je Client-Verbindung und für die
Cloud-Verbindung. Alle Seiten zeigen diese Summen. Gezählt wird ab VPN64 0.21.0.

- Die Übersicht zeigt **Empfangen gesamt** und **Gesendet gesamt** mit dem Datum, seit dem gezählt wird – aus Sicht der
  Node, über alle ihre Tunnel. Was von einem Tunnel in einen anderen läuft (ein Gerät am VPN-Server erreicht ein Netz
  hinter der Cloud-Verbindung), zählt in beiden. Die Zahlen des CloudRouters sind nicht eingerechnet.
- Wird ein Gerät, ein VPN-Server oder eine Client-Verbindung gelöscht, bleibt ihr Verkehr in der Gesamtsumme.
- Stürzt die Node ab, während der Host mit neu startet, können bis zu fünf Minuten fehlen.
- Lokale API: `rx_total_bytes` und `tx_total_bytes` neben `rx_bytes`/`tx_bytes` (diese weiter direkt aus dem Kernel),
  Gesamtsumme unter `traffic` in `GET /api/vpn64/status`. Die Summen gehören zur Node und stehen nicht im Export.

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
| `PUT /api/vpn64/settings` | `endpoint`, `home_nets` (Liste; leer = ermitteln, `auto` darin = die ermittelten dazu) |
| `GET` / `POST /api/vpn64/servers`, `PUT` / `DELETE /api/vpn64/servers/{uid}` | VPN-Server (fehlende Felder beim Anlegen = Vorschlag) |
| `POST /api/vpn64/servers/{uid}/rotate-key` | Schlüssel des Servers erneuern |
| `POST /api/vpn64/servers/{uid}/devices`, `PUT` / `DELETE /api/vpn64/devices/{uid}` | Geräte |
| `POST /api/vpn64/devices/{uid}/rotate-keys` | Schlüssel des Geräts erneuern |
| `GET /api/vpn64/devices/{uid}/config` | Konfiguration (nur Administratoren; `Accept: text/plain` liefert die Datei) |
| `GET` / `POST` / `PUT` / `DELETE /api/vpn64/uplink` | Cloud-Verbindung: Zustand; verbinden (`{"new_router": "Name"}`, `{"gateway": "Kennung"}` oder `{"peer": "Kennung"}` – einen vorhandenen Peer übernehmen); `{"nat": false}` bzw. `{"portmap": true}` (Portmapping durchlassen); trennen |
| `GET` / `POST` / `DELETE /api/vpn64/routing` | Routing-Tabelle dieser Node (`network`, `kind`: `home`, `vpn`, `device`, `gateway`, `peer`, `cloud`; `via`, `next_hop` bzw. `direct`, `state`, `manual`); Route von Hand setzen bzw. entfernen: `{"network": "192.168.100.0/24", "device": "UID"}` zu einem Gerät, `{"network": "…", "peer": "Kennung"}` über einen Peer am CloudRouter (legt dort die Route an), ohne beides in die Cloud-Verbindung |
| `GET` / `PUT /api/vpn64/uplink/networks` | lokale Routen: je Route des CloudRouters `network`, `peer` und `local` (`self`, `always`, `on`, `off`, `paused`, `confirm`, `rejected` mit `reason`); `{"network": "192.168.50.0/24", "enabled": false}` schaltet eine lokale Route ab, `{"network": "203.0.113.0/24", "confirmed": true}` bestätigt ein öffentliches Netz, `{"network": "172.20.5.0/24", "manual": true}` setzt eine lokale Route von Hand (`false` entfernt sie; in der Liste mit `manual` und `routed`), `{"network": "192.168.99.0/24", "announce": true}` meldet ein Netz am CloudRouter über den Peer dieser Node (`false` nimmt es zurück; in der Liste mit `"announced": "manual"`) |
| `GET /api/vpn64/routes`, `POST /api/vpn64/routes/check` | Routen, die der Router im Heimnetz braucht (`network`, `gateway`, bei VPN-Netzen `server`), mit dem Ergebnis der letzten Prüfung (`state`: `ok`, `missing` oder `unknown` mit `reason`; dazu `checked`, `router`, `port`); `check` prüft neu und liefert dieselbe Liste |
| Geräte: Feld `way` | `direct`, `both` oder `cloud`; `GET /api/vpn64/devices/{uid}/config?way=cloud` liefert das Cloud-Profil |
| `GET /api/vpn64/cloud` | CloudRouter64: Konto, CloudRouter mit Gateways, Peers, Routen und die Aufträge (nur lesen; `?fresh=1` liest neu bei ipv64). Ändern geht über die Oberfläche oder die API von ipv64. |
| `GET` / `POST /api/vpn64/clients`, `PUT` / `DELETE /api/vpn64/clients/{uid}` | Client-Verbindungen (Reiter *VPN-Client*): Liste mit Zustand, Verkehr und Netzen; anlegen mit `{"name": "…", "config": "[Interface]…"}`; von Hand ohne `config` mit `endpoint`, `address`, `peer_public_key`; ändern (`name`, `endpoint`, `address`, `keepalive`, `mtu`, `private_key`, `peer_public_key`, `preshared_key`, `new_key`, `networks`, `add_network`, `remove_network`, `enabled`, `nat`, `hide_own_networks`, `confirm`, `config`); entfernen; `GET …/{uid}/config` liefert die Verbindung als Text mit verdeckten Schlüsseln |
| `POST /api/vpn64/cloud/jobs/{id}/{action}` | Auftrag fortsetzen (`retry`), abbrechen (`cancel`) oder aus der Liste nehmen (`dismiss`) |
| `POST /api/vpn64/cloud/peers/{id}/follow` | AllowedIPs eines Peers dem Routing folgen lassen; `GET /api/vpn64/cloud` nennt unter `peer_follow` je Peer `auto` oder `manual` |

Alle Wege stehen mit Feldern und Fehlercodes in der API-Beschreibung (Seite *API* der Node, `/api/openapi.json`, Tag
*VPN64*). CloudRouter, VPN Gateways, Peers und Portmappings selbst legt die lokale API nicht an: Das macht die
Oberfläche bzw. die API von ipv64.net (v2).

## KI-Schnittstelle (MCP)

Bereich *VPN64* eines MCP-Schlüssels (*Einstellungen → KI-Schnittstelle*), nur lesen:

| Werkzeug | liefert |
|---|---|
| `vpn64_overview` | Voraussetzungen, Adresse von außen, Heimnetze, VPN-Server mit Geräten (Adresse, Zugriff, verbunden, letzter Handshake, Verkehr) und die Cloud-Verbindung; Filter `server`, `connected_only` |
| `vpn64_routing` | Routing-Tabelle dieser Node, was sie mit den Routen des CloudRouters macht, Routen für den Router zu Hause mit dem Ergebnis der Prüfung |
| `vpn64_cloud` | CloudRouter64: Konto und Grenzen, CloudRouter mit Gateways, Peers (verbunden, Verkehr, ob ihre AllowedIPs dem Routing folgen), Routen, öffentliche IPs, Aufträge; `fresh` liest neu bei ipv64 |

Schlüssel und die Konfiguration eines Geräts gibt es über MCP nie. CloudRouter, Gateways und Peers nennt die
KI-Schnittstelle beim Namen; ihre Kennungen (32 Zeichen) lässt der Filter für Geheimnisse nicht durch – wer sie für
eine Änderung braucht, liest sie über `GET /api/vpn64/cloud`. Vorhandene MCP-Schlüssel bekommen den Bereich nicht von
selbst: neuen Schlüssel mit dem Bereich *VPN64* anlegen.

## Prometheus

Unter `/api/metrics` (siehe [PROMETHEUS.md](PROMETHEUS.md)) liefert VPN64 `node64_vpn64_*`: je VPN-Server und Gerät
Zustand, Verkehr und letzter Handshake, dazu die Cloud-Verbindung, Routen, Aufträge und der zuletzt gelesene Stand des
CloudRouter64. Eine Abfrage löst nie einen Aufruf bei ipv64 aus. Die Zähler des Verkehrs beginnen neu, wenn eine
Schnittstelle neu entsteht (Start der Node, VPN-Server aus und an).

## Oberfläche der Node über das VPN

Node64 lauscht auf allen Adressen der Node (solange `NODE64_BIND_ADDR` nicht gesetzt ist) – also auch auf der Adresse
eines VPN-Servers. Ein verbundenes Gerät erreicht die Oberfläche unter der Adresse der Node im VPN-Netz und dem Port
der Oberfläche, z. B. `https://10.8.0.1:8443`. Das gilt für Geräte mit *Heimnetz*, *Heimnetz und Netze am CloudRouter*,
*alles* und *nur VPN-Netz*; Gäste (*nur Internet*) erreichen auf der Node nur DNS. Über die Cloud-Verbindung erreichen
Peers aus dem Netz des Gateways und aus angenommenen Netzen die Oberfläche unter der Tunnel-Adresse der Node. Ist
*Portmapping durchlassen* eingeschaltet und zeigt am CloudRouter ein Portmapping auf diesen Port, ist die Anmeldeseite
aus dem Internet erreichbar.

## Export, Import und Zurücksetzen

Der Export der Node (*Einstellungen → Daten & Sicherung*, `POST /api/export`) enthält das lokale VPN64: Adresse von
außen, eingestellte Heimnetze, die VPN-Server und ihre Geräte samt den Netzen dahinter.

- **Mit Export-Passwort** gehen die Schlüssel der VPN-Server und Geräte verschlüsselt mit. Nach dem Import – auch auf
  einer anderen Node – laufen die Geräte ohne neuen QR-Code weiter, solange die Adresse von außen dieselbe ist. Mit
  einem falschen Passwort übernimmt VPN64 nichts.
- **Ohne Passwort** fehlen die Schlüssel. Auf einer Node, die den VPN-Server noch nicht hat, entstehen neue; die Geräte
  brauchen dann einen neuen QR-Code (Geräte, deren privater Schlüssel ohnehin auf dem Gerät liegt, behalten ihren
  öffentlichen Schlüssel, bekommen aber einen neuen Preshared Key). Auf derselben Node bleiben die Schlüssel, wie sie sind.
- **Gleiche Kennung ersetzt**, alles andere wird angelegt. Was nicht passt – Port belegt, Netz überschneidet sich mit
  einem anderen – lässt der Import aus und nennt es in der Meldung; der Rest kommt an.
- **Client-Verbindungen** (Reiter *VPN-Client*) stehen nur in einem Export mit Passwort – ohne ihren privaten Schlüssel
  sind sie nichts wert.
- **Nicht im Export:** alles, was am CloudRouter64 hängt – die Cloud-Verbindung dieser Node, Cloud-Profile von Geräten,
  lokale Routen, von Hand gemeldete Netze. Der CloudRouter liegt bei ipv64; nach einem Import verbindet man die Node
  dort neu (*Node64 verbinden* bzw. am alten Peer *Das ist diese Node64*). Importierte Geräte haben den direkten Weg.

Das vollständige Backup der Node (Datenbank) enthält VPN64 ohnehin ganz.

**Node zurücksetzen:** Der CloudRouter64 bleibt bei ipv64, wie er ist – CloudRouter, Gateways, Peers und Routen werden
nicht entfernt, auch der Peer der Node nicht. Wer ihn nicht mehr braucht, trennt vorher die Cloud-Verbindung oder
löscht den Peer im Reiter *CloudRouter64* einer anderen Node bzw. im Portal.
