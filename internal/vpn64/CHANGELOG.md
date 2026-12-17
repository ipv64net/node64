# VPN64 – Änderungen

## 0.25.0 – unveröffentlicht

- *Darf erreichen*: neue Auswahl *VPN-Netz und Internet (ohne Heimnetz)* – das Gerät erreicht diese Node, die anderen Geräte des VPN-Servers und das Internet über Zuhause; Heimnetz und Netze am CloudRouter bleiben gesperrt (#342). Damit lassen sich einzelne Dienste über PROXY64 freigeben, ohne das Heimnetz zu öffnen. Über den CloudRouter64 gibt es kein Internet, dort gilt die Auswahl wie *Nur das VPN-Netz*.
- *Nur Internet (Gäste)* sperrt jetzt auch von Hand eingetragene Heimnetze mit öffentlichen Adressen.
- Lokale API: `vpn_inet` bei `access`.

## 0.24.0 – 2026-12-16

- Dashboard: Die Karte von VPN64 zeigt zusätzlich, ob diese Node64 mit dem CloudRouter64 verbunden ist, die Anzahl der CloudRouter, deren Verkehr (mit der Grenze der Account-Klasse), verbundene VPN-Client-Verbindungen und die Gesamtsumme des Verkehrs über alle Tunnel dieser Node64.
- Menü: Neben *VPN64* pulsiert ein grüner Punkt, sobald an dieser Node64 etwas verbunden ist – ein Gerät, eine VPN-Client-Verbindung oder die Cloud-Verbindung. Ist nichts verbunden, gibt es keinen Punkt.

## 0.23.2 – 2026-12-16

- Routing: Die Routing-Tabelle dieser Node64 hat eine eigene Spalte *Gateway* mit dem nächsten Halt – der Adresse, an die die Node das Paket schickt. Für alles hinter der Cloud-Verbindung ist das das eigene VPN Gateway, auch für die Netze anderer Gateways und Peers; *direkt* steht bei Netzen, die an der Node anliegen.
- Lokale API und KI-Schnittstelle: `next_hop` und `direct` an `/api/vpn64/routing`.

## 0.23.0 – 2026-12-16

- CloudRouter64: Hat der CloudRouter mehrere VPN Gateways, nimmt Node64 die Netze aller Gateways von selbst ins Routing auf (IPv4 und IPv6) – bisher nur das Netz des Gateways, an dem die Node hängt. Kommt ein Gateway dazu, fällt eines weg oder ändert es sein Netz, zieht die Node nach. Damit erreichen auch Peers an den anderen Gateways das gemeldete Heimnetz.
- CloudRouter64: Peers, die dem Routing folgen, Cloud-Profile mit *Heimnetz und Netze am CloudRouter* und die Vorgabe für neue Peers enthalten ebenfalls die Netze aller Gateways. Geräte brauchen danach ihre Konfiguration neu. Von Hand gesetzte Listen bleiben, wie sie sind.
- Routing: je Gateway eine Zeile mit seinem Namen, einzeln abschaltbar. Öffentliche Netze gelten erst nach Bestätigung, eine Überschneidung steht mit Grund da. Wer ein solches Netz bisher von Hand eingetragen hatte, sieht nur noch diese Zeile.
- Verkehr aus dem Internet über ein Portmapping bleibt auch dann gesperrt, wenn er mit der Adresse eines anderen Gateways ankommt.
- Behoben: Bei vielen Anfragen in kurzer Zeit lehnte ipv64.net ab („HTTP 429“), ein neuer Peer oder eine Route kam dann nicht an. Node64 hält bei CloudRouter-Anfragen jetzt selbst ein Tempo unter der Grenze ein (höchstens 35 in 10 Sekunden) und wartet nach einer Ablehnung kurz, statt einen Fehler zu zeigen. Mit vielen CloudRoutern dauert das Lesen des Standes dadurch länger.
- Behoben: Beim Trennen der Cloud-Verbindung konnte ein Auftrag *Cloud-Verbindung nachziehen* gescheitert stehen bleiben („Peer not found“), wenn der Abgleich gerade lief.
- Lokale API: `gateway` an `/api/vpn64/routing` und `/api/vpn64/uplink/networks`.

## 0.22.0 – 2026-12-16

- VPN-Client: Die Node kann zwischen den Netzen zweier Gegenstellen vermitteln. Dafür gibt es je Verbindung den Schalter *Verkehr zu anderen Gegenstellen weiterleiten* (Standard aus); er gilt, wenn beide Verbindungen ihn haben, und nur zwischen den dort eingetragenen und gerouteten Netzen (#337).
- VPN-Client: An der Verbindung steht, welche Netze die Gegenstelle dafür in ihren AllowedIPs braucht. Im Reiter *Routing* hat die Weiterleitung eine eigene Zeile.
- Lokale API und KI-Schnittstelle: `transit` an `/api/vpn64/clients` und `/api/vpn64/routing`.

## 0.21.0 – 2026-12-16

- Verkehr: Node64 zählt den Verkehr jetzt dauerhaft – je Gerät, je Client-Verbindung und für die Cloud-Verbindung. Bisher stand er wieder auf 0, sobald der Peer im Kernel neu entstand (Gerät aus und an, VPN-Server gestoppt, Cloud-Verbindung getrennt, Neustart des Hosts). Gezählt wird ab dieser Version.
- Übersicht: zwei neue Karten *Empfangen gesamt* und *Gesendet gesamt* über alle Tunnel dieser Node64, mit dem Datum, seit dem gezählt wird. Gelöschte Geräte und Verbindungen bleiben in der Summe. Was von einem Tunnel in einen anderen läuft, zählt in beiden.
- Lokale API und KI-Schnittstelle: `rx_total_bytes`, `tx_total_bytes` und `traffic`; Prometheus: `node64_vpn64_traffic_receive_bytes_total` und `node64_vpn64_traffic_transmit_bytes_total`.

## 0.20.0 – 2026-12-16

- Routing: Heimnetze stehen jetzt in der Routing-Tabelle. *Route hinzufügen* kennt als Weg auch *Heimnetz – liegt hinter dieser Node64*, z. B. für ein weiteres VLAN. Das ermittelte Heimnetz bleibt daneben bestehen; *Heimnetz wieder ermitteln* holt es zurück, wenn es herausgenommen wurde. Bisher ersetzte die Liste in den Einstellungen das ermittelte Netz. Vorhandene Listen gelten unverändert weiter.
- Einstellungen: Das Feld für die Heimnetze entfällt; *Erreichbarkeit* und *Voraussetzungen* stehen nebeneinander.
- CloudRouter64: Läuft dort noch eine Änderung, zeigen die betroffenen Peers und Geräte einen Spinner statt QR-Code und Konfiguration, bis diese stimmen – auch zwischen zwei Aufträgen. Geht es nicht voran, erscheint die Konfiguration mit einem Hinweis. Die Übersicht zeigt die laufende Änderung am VPN Gateway.
- CloudRouter64: Nach einer geänderten Route zieht Node64 den eigenen Peer und die AllowedIPs der anderen Peers sofort nach statt erst beim nächsten Minutentakt.
- Lokale API: `home` an `/api/vpn64/routing`, `home_nets_manual` in `/api/vpn64/status`, `pending` an der Konfiguration eines Geräts. Eine schon vorhandene Route meldet die API jetzt mit 409 `route_exists` statt 500, ein eigenes Netz mit 409 `own_network`.

## 0.19.1 – 2026-12-14

- Behoben: Die Übersicht zeigte das Schaubild nicht, wenn es nur die Cloud-Verbindung zum CloudRouter64 gab – ohne lokalen VPN-Server und ohne Client-Verbindung stand dort nur die Liste der Gateways. Jetzt erscheinen diese Node64, das VPN Gateway und die Peers am CloudRouter mit Linien und Verkehr.

## 0.19.0 – 2026-12-14

- VPN-Client: Eine Verbindung lässt sich jetzt nachträglich vollständig bearbeiten – eigene Adresse im Tunnel, Keepalive (0 = aus) und MTU unter *Bearbeiten*; unter *Schlüssel* der eigene private Schlüssel, der öffentliche Schlüssel der Gegenstelle und der Preshared Key (auch entfernen) sowie *Neues Schlüsselpaar erzeugen*. Der eigene öffentliche Schlüssel steht an der Verbindung.
- VPN-Client: Netze hinter der Gegenstelle stehen als Liste – einzeln hinzufügen, je Netz ein Löschknopf (statt eines Felds mit Kommas).
- VPN-Client: *Als Text* – die Verbindung als WireGuard-Konfiguration ansehen und bearbeiten. Schlüssel zeigt Node64 dabei nicht an: Wo `********` steht, bleibt der gespeicherte Schlüssel.
- VPN-Client: *Von Hand eintragen* – eine Verbindung ohne fertige Konfiguration anlegen (Gegenstelle, eigene Adresse, öffentlicher Schlüssel der Gegenstelle); ohne privaten Schlüssel erzeugt Node64 ein Schlüsselpaar.
- Aus einer eingefügten Konfiguration übernimmt Node64 jetzt auch `PersistentKeepalive` und `MTU` (bisher fest 25 s und 1420).
- Lokale API: die neuen Angaben und Funktionen an `/api/vpn64/clients` (`address`, `keepalive`, `mtu`, Schlüssel, `add_network`, `remove_network`, `config`, von Hand anlegen) und `GET /api/vpn64/clients/{uid}/config`.
- Behoben: Ein entfernter Preshared Key blieb im Kernel stehen.

## 0.18.0 – 2026-12-14

- Neuer Reiter *VPN-Client*: Diese Node64 verbindet sich als Client mit einem anderen WireGuard-Server – mit einer zweiten Node64, einer FRITZ!Box oder einem Server. Konfiguration einfügen (oder Datei wählen), fertig: eigene Schnittstelle, Zustand, Verkehr und die Netze hinter der Gegenstelle. So lassen sich zwei oder mehr Node64 direkt verbinden (Site-to-Site): Auf der erreichbaren Node ein Gerät anlegen, seine Konfiguration auf der anderen einfügen.
- Netze der Gegenstelle übernimmt Node64 nie blind: keine Standardroute (*alles in den Tunnel* gilt nicht für die Node selbst), nichts, was dieser Node gehört, öffentliche Netze erst nach Bestätigung. Sie stehen im Reiter *Routing*, an den Karten der Übersicht und in *Routen im Router zu Hause*.
- Schalter je Verbindung: *NAT ins Heimnetz* und *Eigene Netze hinter der Tunnel-Adresse* (NAT in den Tunnel, Standard an – die Gegenstelle braucht dann keine Route zurück).
- Gerät hinzufügen: optional der öffentliche Schlüssel des Geräts (*Das Gerät hat ein eigenes Schlüsselpaar*), bisher nur über die API.
- Client-Verbindungen in der lokalen API (`/api/vpn64/clients`), in der KI-Schnittstelle (`vpn64_overview`), in Prometheus (`node64_vpn64_client_*`) und – mit Export-Passwort – im Export der Node.

## 0.17.0 – 2026-12-14

- Export und Import der Node (*Einstellungen → Daten & Sicherung*): Die lokalen VPN-Server und ihre Geräte sind jetzt dabei – samt Adresse von außen, eingestellten Heimnetzen und den Netzen hinter einem Gerät. Mit Export-Passwort gehen die Schlüssel verschlüsselt mit: Nach dem Import laufen die Geräte ohne neuen QR-Code weiter. Ohne Passwort fehlen die Schlüssel; auf einer neuen Node entstehen dann neue, und die Geräte brauchen einen neuen QR-Code. Was am CloudRouter64 hängt (Cloud-Verbindung, Cloud-Profile, lokale Routen), gehört nicht in den Export – die Node verbindet man danach mit einem Knopf neu.
- Beim Zurücksetzen der Node bleibt der CloudRouter64 bei ipv64, wie er ist (auch der Peer der Node).

## 0.16.0 – 2026-12-14

- KI-Schnittstelle (MCP): neuer Bereich *VPN64* mit drei lesenden Werkzeugen – `vpn64_overview` (VPN-Server, Geräte, Cloud-Verbindung), `vpn64_routing` (Routing-Tabelle, Routen für den Router zu Hause) und `vpn64_cloud` (CloudRouter64 mit Gateways, Peers, Routen, Aufträgen). Schlüssel und Konfigurationen von Geräten gibt es dort nie. Vorhandene MCP-Schlüssel bekommen den Bereich nicht von selbst.
- Prometheus unter `/api/metrics`: `node64_vpn64_*` – VPN-Server und Geräte (verbunden, Verkehr, letzter Handshake), Cloud-Verbindung, Routen, Aufträge und der zuletzt gelesene Stand des CloudRouter64. Eine Abfrage löst nie einen Aufruf bei ipv64 aus.
- Lokale API: Alle Wege unter `/api/vpn64/…` stehen jetzt in der API-Beschreibung (Seite *API*, Tag VPN64). Neu: `portmap` an `PUT /api/vpn64/uplink` (Portmapping durchlassen), `POST /api/vpn64/cloud/jobs/{id}/{retry|cancel|dismiss}` (Aufträge) und `POST /api/vpn64/cloud/peers/{id}/follow` (AllowedIPs dem Routing folgen lassen); `GET /api/vpn64/cloud` nennt unter `peer_follow`, welche Peers dem Routing folgen.

## 0.15.0 – 2026-12-14

- Übersicht: An den Karten steht rechts unten der übertragene Verkehr, sobald etwas geflossen ist – am Gerät und am Peer aus seiner Sicht (zu ihm, von ihm), am VPN-Server und an der Cloud-Verbindung aus Sicht der Node (empfangen, gesendet), am VPN Gateway laut CloudRouter. Die Zähler eines VPN-Servers beginnen mit seinem Start neu.

## 0.14.0 – 2026-12-14

- Spinner, solange der CloudRouter arbeitet: An CloudRouter, Gateway, Peer und Route dreht sich *wird übertragen*, bis die Änderung angekommen ist – auch schon, während der Auftrag noch wartet. Die Liste der Aufträge steht jetzt auch im Reiter *Routing*; die Seiten aktualisieren sich dabei alle zwei Sekunden von selbst.
- AllowedIPs folgen dem Routing: Am CloudRouter der Cloud-Verbindung zieht Node64 die AllowedIPs der Peers nach, wenn eine Route dazukommt oder wegfällt – bei den Cloud-Profilen der eigenen Geräte immer, bei anderen Peers, solange ihre Liste von Node64 stammt (mit der Vorgabe angelegt). Von Hand gesetzte Listen und Peers aus dem Portal bleiben unangetastet; auf der Seite des Peers stellt *Dem Routing folgen* um. Das Gerät muss seine Konfiguration danach neu einlesen.
- Netze hinter einem Gerät an einem VPN-Server (Route zu einem Gerät) meldet die Node jetzt von selbst am CloudRouter und lässt Verkehr aus der Cloud-Verbindung dorthin durch. Bisher waren sie von den Peers am CloudRouter aus nicht erreichbar.
- Behoben: In der Konfiguration eines Geräts mit *Heimnetz und Netze am CloudRouter* stand sein eigenes Netz dahinter – es hätte sein eigenes Netz in den Tunnel geschickt.
- Cloud-Profile von Geräten enthalten jetzt auch die Netze hinter anderen Geräten.

## 0.13.0 – 2026-12-14

- Diese Node64 mit einem Knopfdruck als Client am CloudRouter verbinden: *Das ist diese Node64* in der Zeile eines vorhandenen Peers übernimmt diesen Peer, *Node64 verbinden* an einem VPN Gateway legt einen eigenen an. Auf den Reitern *Übersicht* und *VPN-Server* führt der Knopf *Mit CloudRouter64 verbinden* dorthin; steht die Verbindung, zeigt er ihren Zustand.
- In der Zeile des eigenen Peers: *Cloud-Verbindung* (Zustand, Netze, Schalter) und *Trennen*.
- Neuer Schalter *Portmapping durchlassen* an der Cloud-Verbindung: Verkehr, den der CloudRouter über ein Portmapping aus dem Internet schickt, erreicht damit die Tunnel-Adresse der Node, das Heimnetz und die VPN-Netze. Vorgabe aus – wie bisher wird solcher Verkehr sonst verworfen.

## 0.12.0 – 2026-12-14

- Neuer Reiter *Routing*: alles zum Routing dieser Node64 an einer Stelle. Oben die Routing-Tabelle der Node (wohin sie welches Netz schickt), darunter die Routen jedes CloudRouters (wohin er welches Netz schickt), darunter die Routen, die der Router zu Hause braucht, samt *Routen prüfen*.
- Route zu einem Gerät an einem VPN-Server: *Route hinzufügen* schickt ein Netz (z. B. `192.168.100.0/24`) durch den Tunnel zu einem verbundenen Gerät – Node64 setzt AllowedIPs und Route am VPN-Server. Für Verkehr aus dem Netz gilt die Auswahl *Darf erreichen* des Geräts.
- Dasselbe Formular setzt Routen über einen Peer am CloudRouter (legt die Route dort an) und Routen nur in die Cloud-Verbindung.
- Übersicht: An den Karten steht, wohin welches Netz fließt – am Gerät und am Peer die Netze dahinter, an der Cloud-Verbindung die gemeldeten Netze.
- Der Reiter *CloudRouter64* zeigt die Routen nicht mehr selbst, sondern verweist auf den Reiter *Routing*; die Karte *Routen im Router zu Hause* ist von den Einstellungen dorthin umgezogen.
- Lokale API `/api/vpn64/routing` (Tabelle lesen, Route von Hand setzen und entfernen).

## 0.11.0 – 2026-12-14

- Netze frei am CloudRouter melden: *Route hinzufügen* mit dieser Node64 als Peer legt eine Route über ihre Tunnel-Adresse an – für jedes Netz, das die Node erreicht, auch außerhalb des Heimnetzes. Node64 hält die Route gemeldet und lässt Verkehr aus der Cloud-Verbindung dorthin durch. In der Liste steht sie mit „von Hand“ und lässt sich dort zurücknehmen.
- Routen, die die Node von selbst meldet (Heimnetz, VPN-Netze), haben in der Liste keine Knöpfe mehr: Ausschalten oder Löschen hätte der nächste Abgleich rückgängig gemacht.

## 0.10.0 – 2026-12-14

- Lokale Routen lassen sich frei setzen: *Lokale Route hinzufügen* bei den Routen des CloudRouters trägt ein Netz ein, zu dem Node64 Verkehr in die Cloud-Verbindung schickt – auch ohne Route am CloudRouter (z. B. das Netz eines zweiten Gateways oder öffentliche Adressen). Fehlt am CloudRouter der Weg dorthin, steht das an der Route. Damit lassen sich beide Richtungen setzen: CloudRouter → Peer und Node64 → CloudRouter.

## 0.9.0 – 2026-12-14

- Schreibweise: CloudRouter64 und CloudRouter in einem Wort.
- Reiter *CloudRouter64*: Die Cloud-Verbindung dieser Node64 ist keine eigene Karte mehr, sondern ein Knopf oben rechts – *Node64 verbinden* bzw. *Cloud-Verbindung* mit Zustand; ein Klick öffnet Zustand, Netze, NAT und Trennen. Daneben *Neuer CloudRouter*.
- Lokale Routen: Bei den Routen des CloudRouters zeigt die neue Spalte *Diese Node64*, ob Node64 Verkehr zu einem Netz hinter einem Peer selbst in die Cloud-Verbindung schickt. Private Netze routet sie von selbst, jede Route lässt sich einzeln ab- und anschalten, öffentliche Netze brauchen eine Bestätigung. Damit wirkt eine Route in beide Richtungen.
- *Erweitert* am VPN Gateway ist aufgeräumt: OSPF und Portmapping gibt es in Node64 nicht mehr; beides bleibt im Portal von ipv64.net.
- Der Reiter *Standorte* und das direkte Verbinden zweier Node64 per Einladung sind vorerst nicht mehr Teil der Oberfläche. Die Liste *Routen im Router zu Hause* samt *Routen prüfen* steht jetzt unter *Einstellungen*.
- Die Auswahl am Gerät heißt jetzt *Heimnetz und Netze am CloudRouter*.
- Übersicht: ruhigerer Hover-Effekt der Karten (Rahmen statt unterstrichenem Text).
- Lokale API: `/api/vpn64/uplink/networks` (lokale Routen), `/api/vpn64/routes` und `/api/vpn64/routes/check`; die Endpunkte unter `/api/vpn64/sites` entfallen.

## 0.8.0 – 2026-12-14

- Routen im Router prüfen: Im Reiter *Standorte* zeigt *Routen prüfen* je Netz, ob der Router zu Hause die Route zu dieser Node hat – „Route sitzt“ oder „keine Antwort“. Die Prüfung fragt nur den Router, ändert nichts und schickt nichts in einen Tunnel. Nicht prüfbar sind IPv6 und Node64 im Bridge-Netz von Docker.
- Die Liste *Routen im Router zu Hause* nennt jetzt auch die VPN-Netze der VPN-Server ohne *NAT ins Heimnetz*; am VPN-Server führt ein Verweis dorthin.
- Übersicht: Standorte, zu denen diese Node die Verbindung selbst aufbaut, stehen als Karten in der Übersicht (Standort mit seinen Netzen, Verbindung, Linie ins Heimnetz) – auch ohne eigenen VPN-Server.
- Direkt verbundene Standorte im selben gerouteten Netz (ohne NAT dazwischen): Ein gemeldetes Netz, in dem die Adresse der Gegenstelle selbst liegt, wird nicht mehr angenommen – mit der Route dorthin riss die Verbindung ab. Der Reiter *Standorte* nennt den Grund.
- Lokale API `GET /api/vpn64/sites/routes` und `POST /api/vpn64/sites/routes/check`.

## 0.7.0 – 2026-12-14

- Standorte direkt verbinden, ohne CloudRouter: An der Node64, die aus dem Internet erreichbar ist, eine Einladung erstellen und an der anderen einfügen – fertig. Die andere Seite braucht keine Portweiterleitung und keinen VPN-Server; der Verkehr läuft direkt zwischen den Standorten.
- Die Einladung gilt 24 Stunden, lässt sich einmal einlösen und wird nur beim Erstellen angezeigt. Nach dem Verbinden ersetzt die Gegenstelle den Schlüssel aus der Einladung durch einen eigenen.
- Beide Node64 gleichen ihre Netze jede Minute durch den Tunnel ab (neuer VPN-Server, anderes IPv6-Präfix, weiteres Heimnetz). Netze der Gegenstelle werden nie blind übernommen: privat und ohne Überschneidung automatisch, öffentliche Adressen nach Bestätigung, eine Standardroute oder eigene Netze nie.
- Router ohne Node64 (FRITZ!Box, OPNsense, UniFi …) als Standort: Netze dahinter eintragen, Node64 zeigt die WireGuard-Konfiguration für den Router.
- Gleiches Heimnetz an beiden Standorten oder ein VPN-Netz, das sich mit dem Tunnel überschneidet, erkennt Node64 beim Einfügen der Einladung und sagt, was zu ändern ist.
- Reiter *Standorte* mit dem Bereich *Direkt verbunden* (Zustand, Netze, NAT, trennen); Standorte stehen beim VPN-Server zwischen den Geräten. Lokale API `/api/vpn64/sites/direct`.

## 0.6.0 – 2026-12-14

- Neuer Reiter *Standorte*: Hängen mehrere Node64 am selben CloudRouter, erreichen sich ihre Netze gegenseitig – ohne Portweiterleitung, auch hinter DS-Lite oder CGNAT. Jede Node meldet ihre Netze und nimmt die der anderen an; neue Standorte und Netze kommen innerhalb einer Minute von selbst dazu.
- Je Standort wählbar, ob seine Netze angenommen werden. Öffentliche Adressen nimmt Node64 nur nach Bestätigung an, eine Standardroute oder ein eigenes Netz nie.
- Neue Auswahl *Heimnetz und alle Standorte* für Geräte: erreicht zusätzlich die Netze der anderen Standorte und des Gateways.
- Gleiches Heimnetz an zwei Standorten: Node64 erkennt es vor dem Verbinden und richtet nicht ein. Gleiches VPN-Netz: bleibt ungemeldet, die Geräte dort erreichen die anderen Standorte mit der Adresse ihrer Node. Neue VPN-Server bekommen ein Netz vorgeschlagen, das kein anderer Standort nutzt.
- Liste *Routen im Router zu Hause*, damit auch Geräte im Heimnetz die anderen Standorte erreichen. Die Übersicht zeigt andere Standorte mit ihren Netzen. Lokale API `/api/vpn64/sites`.

## 0.5.0 – 2026-12-14

- Hybrid – Cloud-Verbindung: Node64 verbindet sich als Peer mit einem VPN Gateway des CloudRouter64 (neuer CloudRouter oder vorhandenes Gateway). Der Tunnel wird von innen aufgebaut und braucht keine Portweiterleitung – auch hinter DS-Lite oder CGNAT.
- Node64 meldet Heimnetze, das wechselnde IPv6-Präfix und die VPN-Netze als Routen am CloudRouter und zieht sie nach, wenn sich etwas ändert (neues Präfix, neuer oder gestoppter VPN-Server).
- Geräte mit zwei Wegen: je Gerät direkt, über den CloudRouter oder beides – dann gibt es zwei Profile („Zuhause“ und „Zuhause über Cloud“) mit je einem QR-Code. Das Cloud-Profil legt Node64 am CloudRouter an und hält es aktuell (Name, an/aus, Zugriff).
- Schutz: Aus der Cloud-Verbindung kommt nur durch, was von angenommenen Netzen stammt, und nur zu Heimnetzen und VPN-Netzen. Für eigene Geräte gilt ihre Auswahl auch auf diesem Weg. Verkehr aus dem Internet über ein Portmapping wird verworfen. Netze anderer Standorte nimmt Node64 nur an, wenn sie privat sind und sich mit nichts Eigenem überschneiden.
- Übersicht mit vier Spalten: direkt verbunden – diese Node64 (VPN-Server und Cloud-Verbindung) – CloudRouter64 – über den CloudRouter. Im Reiter *CloudRouter64* ist gekennzeichnet, was Node64 selbst angelegt hat.
- Trennen räumt auf: gemeldete Routen, der Peer der Node und die Cloud-Profile der Geräte verschwinden am CloudRouter; der CloudRouter selbst bleibt. Lokale API `/api/vpn64/uplink`, Geräte mit `way`.

## 0.4.0 – 2026-12-14

- Neuer Reiter *CloudRouter64*: den CloudRouter von ipv64.net vollständig in Node64 verwalten – CloudRouter, VPN Gateways (Name, Netze, stoppen und starten, Schlüssel, OSPF), Peers (anlegen, einstellen, AllowedIPs, stoppen und starten, Schlüssel), Routen, Portmapping und öffentliche IPs. Braucht nur den ipv64-API-Key, keinen lokalen VPN-Server und kein `NET_ADMIN`.
- Aufträge: Der CloudRouter übernimmt Änderungen nicht sofort. Node64 führt jede Änderung als Auftrag mit Schritten, wartet zwischen den Schritten, zeigt den Fortschritt und macht nach einem Neustart an derselben Stelle weiter. Dauert ein Schritt zu lange, bleibt der Auftrag stehen: fortsetzen oder abbrechen (räumt weg, was er schon angelegt hat).
- Seite eines Peers: QR-Code und Konfiguration (frisch von ipv64 geholt, in Node64 nicht gespeichert, nur für Administratoren, jeder Abruf im Audit-Log), Einstellungen und eine Routing-Hilfe – was der CloudRouter zu diesem Peer schickt und was der Peer in den Tunnel schickt.
- Routen mit Prüfung: Als Gateway setzt Node64 die Tunnel-Adresse des Peers; kein Ziel doppelt, keine Überschneidung mit dem Netz eines Gateways. Neue Peers bekommen als AllowedIPs das Netz des Gateways und alle gemeldeten Netze vorgeschlagen.
- Grenzen der Account-Klasse: Stand und Grenzen (CloudRouter, Gateways, Peers, Traffic, Bandbreite) stehen oben; ist eine Grenze erreicht, bietet Node64 das Anlegen nicht mehr an.
- Übersicht: Karte mit den VPN Gateways am CloudRouter. Lokale API `GET /api/vpn64/cloud` (Stand und Aufträge, nur lesen).

## 0.3.0 – 2026-12-14

- Oberfläche: Übersicht mit verbundenen Karten (Geräte – VPN-Server – Heimnetz und Internet) und pulsierenden Punkten für den Zustand, der sich von selbst aktualisiert.
- Assistent für den ersten VPN-Server: Name und die Adresse der Node aus dem Internet reichen (DynDNS-Namen der Node werden vorgeschlagen); Netz, Port und Schlüssel wählt Node64.
- Seite *VPN-Server*: Geräte je Server mit Adressen, Zugriff, letzter Verbindung und Verkehr; Server starten und stoppen, erweiterte Einstellungen (Netz, Port, MTU, DNS, NAT), weitere Server mit dem nächsten freien Netz.
- Seite eines Geräts: QR-Code für die WireGuard-App, Konfiguration als Datei oder Text, Zugriff, Ablaufdatum, Schlüssel erneuern. QR-Code und Konfiguration sehen nur Administratoren; jeder Abruf steht im Audit-Log.
- Einstellungen: Adresse der Node aus dem Internet, Heimnetze (im Bridge-Netz einzutragen), Voraussetzungen.
- Hinweis je VPN-Server, welcher UDP-Port im Router wohin weiterzuleiten ist. Dashboard-Karte, Logo.

## 0.2.0 – 2026-12-14

- VPN-Server laufen: Node64 legt je Server eine WireGuard-Schnittstelle im Kernel an (`n64vpn0`, `n64vpn1` …), mit eigenem Netz (Vorschlag `10.8.0.0/24` und ein eigenes IPv6-Netz, je Server frei wählbar), eigenem UDP-Port und beliebig vielen Geräten.
- Zugriff je Gerät: Heimnetz, alles (Heimnetz und Internet), nur Internet (Gäste – Heimnetz, andere VPN-Netze und die Node selbst sind gesperrt) oder nur das VPN-Netz. Die Regeln stehen in einer eigenen nftables-Tabelle; im Host-Netz gibt Node64 die Weiterleitung zusätzlich in Dockers Kette `DOCKER-USER` frei.
- Geräte-Konfiguration mit privatem Schlüssel, Pre-Shared Key, MTU 1420 und Keepalive 25 s jederzeit wieder abrufbar; Schlüssel liegen verschlüsselt in der Node und lassen sich erneuern. Der Abruf steht im Audit-Log.
- Änderungen wirken sofort und ohne Abriss: Geräte hinzufügen, ausschalten oder umstellen trennt die anderen nicht. Ein Neustart von Node64 lässt die Tunnel stehen; erst das Ausschalten des Moduls räumt Schnittstellen und Regeln weg.
- Prüfungen beim Anlegen: Netze dürfen sich nicht mit dem Heimnetz, anderen VPN-Servern oder Netzen an der Node überschneiden; der UDP-Port muss frei sein (steht auch in der Port-Übersicht).
- Zustand je Gerät (verbunden, letzter Handshake, Gegenstelle, Verkehr) und Schnittstelle für Skripte unter `/api/vpn64/…`. Ist IPv6 im Container abgeschaltet, laufen VPN-Server nur mit IPv4 – die Voraussetzungen nennen das. Die Oberfläche folgt.

## 0.1.0 – 2026-12-14

- Erster Stand: Modul (Standard aus), Prüfung der Voraussetzungen (Recht NET_ADMIN, WireGuard im Kernel, Weiterleitung für IPv4 und IPv6, Bridge- oder Host-Netz) und die Datenhaltung für VPN-Server und Geräte. Das Anlegen von VPN-Servern und Geräten folgt.
