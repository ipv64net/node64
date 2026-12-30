# Changelog – Node64

Kurz, was sich je Version ändert. Einzelheiten je Modul stehen in der Node unter Einstellungen → Module.

## Unveröffentlicht

## 1.7.31 – 2026-12-30

- Sicherheit: `github.com/coder/websocket` 1.8.15 → 1.8.17 – schließt GHSA-33vc-2298-wqj8 (eine präparierte Gegenstelle konnte beim Aufbau einer WebSocket-Verbindung sehr viel Arbeitsspeicher belegen). Betrifft die Verbindung zu den Messstellen von ipv64.net, die Abfrage von TrueNAS in Monitor64 und die hubs.
- Monitor64: Linux in einem Container (Proxmox-LXC, Docker) zeigte die CPU-Last und Kernzahl des ganzen Hosts. Jetzt zählen die CPU-Zeit des Containers und die Kerne, die er nutzen darf – mit dem Agenten ab 0.1.14 und über SSH.
- Healthchecks auf ipv64.net: Eine abgewählte Messstelle zählte noch bis zu 15 Minuten mit, ein Push-Check blieb so „Teilweise gestört“. Abgewählte Messstellen zählen sofort nicht mehr.

## 1.7.30 – 2026-12-17

- VPN64: Neue Auswahl bei *Darf erreichen*: *VPN-Netz und Internet (ohne Heimnetz)* – diese Node, andere VPN-Geräte und Internet über Zuhause, das Heimnetz bleibt gesperrt (#342).
- VPN64: *Nur Internet (Gäste)* sperrt jetzt auch von Hand eingetragene Heimnetze mit öffentlichen Adressen.
- IPAM64: Rechnernamen behalten ihre Groß- und Kleinschreibung, wie sie der DHCP-Server anzeigt.

## 1.7.29 – 2026-12-16

- VPN64: Die Dashboard-Karte zeigt jetzt auch Cloud-Verbindung, Anzahl und Verkehr der CloudRouter64 und den Gesamtverkehr. Im Menü pulsiert ein grüner Punkt neben VPN64, solange etwas verbunden ist.
- VPN64: Behoben – bei vielen CloudRouter-Anfragen in kurzer Zeit lehnte ipv64.net einzelne ab (HTTP 429); Node64 hält jetzt selbst Abstand zur Grenze.
- VPN64: Hat der CloudRouter64 mehrere VPN Gateways, stehen die Netze aller Gateways von selbst im Routing – je Gateway eine Zeile mit seinem Namen, einzeln abschaltbar. Eine neue Spalte *Gateway* nennt für jedes Netz den nächsten Halt.
- VPN64: Die Node kann Verkehr zwischen zwei VPN-Client-Verbindungen weiterleiten – je Verbindung ein Schalter, Standard aus (#337).
- VPN64: Gesamtsumme des Verkehrs, die nach einem Neuaufbau der Verbindung nicht wieder bei 0 beginnt – zwei Karten in der Übersicht und die Summen je Gerät und Verbindung.
- PROXY64: Zugriffslisten gibt es jetzt auch für Streams (TCP und UDP, auch über CDN64) – es gelten die IP-Regeln samt DNS-Namen und `self`.
- PROXY64: Für https-Ziele mit einem Zertifikat der eigenen CA lässt sich deren CA-Zertifikat am Proxy-Host hinterlegen, dazu der Name im Zertifikat, falls das Ziel als IP eingetragen ist.
- PROXY64: „Kopfzeilen an das Ziel“ kennen die Platzhalter `{tls_version}`, `{tls_cipher}` und `{http_version}` (#336).
- VPN64: Heimnetze trägst du jetzt direkt in der Routing-Tabelle ein (*Route hinzufügen* → *Heimnetz*), zusätzlich zum ermittelten Netz; in den Einstellungen entfällt das Feld.
- VPN64: Läuft am CloudRouter64 noch eine Änderung, zeigen betroffene Peers und Geräte einen Spinner statt einer veralteten Konfiguration. Nach einer neuen Route sind die Peers schneller auf dem neuen Stand.
- Monitor64: Behoben – bei Proxmox VE, PBS und Mail Gateway fiel die CPU-Last im Graphen immer wieder kurz auf 0 % (#338).
- DynDNS: Der Hinweis bei DS-Lite und CGNAT verweist jetzt auf CDN64 statt auf den bisherigen Portmapper.
- DNS64: Ganze TLDs sperren (`||zip^`, `*.zip`) in eigenen Regeln und Blocklisten; Blocklisten verstehen `$denyallow` (Ausnahmen nur für diese Sperre, auch uBlock `$doc,domain=~…`) und `$important` wie AdGuard Home – damit laufen z. B. die TLD-Listen von HaGeZi (#340).
- DNS64: Freigabe-Listen lassen sich umbenennen (Stift wie bei eigenen Blocklisten).

## 1.7.28 – 2026-12-15

- Node64: Antwortet der DNS-Server des Hosts nicht – etwa weil DNS64 derselben Node noch startet –, erreicht die Node ipv64.net trotzdem: DynDNS, Blocklisten, Update-Prüfung und ipv64-API fragen dann Cloudflare oder Quad9 direkt. Das gilt nur für Namen von ipv64.net und nicht für Healthchecks (DynDNS 1.7.3, PROXY64 1.59.1, #334).
- Monitor64: Nach einem Neustart der Node zeigen die Hosts sofort den letzten Stand samt Werten („Stand vor dem Neustart“), statt bis zur ersten Abfrage leer zu sein.

## 1.7.27 – 2026-12-14

- VPN64: Behoben – die Übersicht zeigt das Schaubild jetzt auch, wenn die Node nur über die Cloud-Verbindung am CloudRouter64 hängt (ohne lokalen VPN-Server).
- VPN64: Client-Verbindungen (Reiter *VPN-Client*) lassen sich nachträglich vollständig bearbeiten – Schlüssel, eigene Tunnel-Adresse, Keepalive, MTU, Netze einzeln mit Löschknopf, die ganze Verbindung als Text – und auch von Hand ohne fertige Konfiguration anlegen.

## 1.7.26 – 2026-12-14

- VPN64: neuer Reiter *VPN-Client* – Node64 verbindet sich als Client mit einem anderen WireGuard-Server (zweite Node64, FRITZ!Box, Server): Konfiguration einfügen, fertig. Damit lassen sich zwei oder mehr Node64 direkt verbinden (Site-to-Site). Beim Anlegen eines Geräts lässt sich jetzt auch dessen eigener öffentlicher Schlüssel eintragen.

## 1.7.25 – 2026-12-14

- VPN64 (neues Modul, Standard aus): eigene VPN-Server auf Basis von WireGuard – Server anlegen, Gerät hinzufügen, QR-Code scannen. Mehrere Server mit eigenem Netz (IPv4 und IPv6) und Port, Zugriff je Gerät (Heimnetz, alles über Zuhause, nur Internet für Gäste, nur VPN-Netz), Ablaufdatum, Übersicht mit verbundenen Karten und Zustand in Echtzeit. Braucht Linux mit WireGuard im Kernel und das Recht `NET_ADMIN`.
- VPN64: Reiter *CloudRouter64* – den CloudRouter von ipv64.net in Node64 verwalten (VPN Gateways, Peers mit QR-Code, Routen, öffentliche IPs). Änderungen laufen als Aufträge mit Fortschritt; Grenzen der Account-Klasse werden angezeigt und eingehalten.
- VPN64: VPN-Server und Geräte sind im Export und Import der Node enthalten (mit Export-Passwort samt Schlüsseln; der CloudRouter64 bleibt außen vor).
- VPN64: in der KI-Schnittstelle (MCP, neuer Bereich *VPN64* mit drei lesenden Werkzeugen), in Prometheus (`node64_vpn64_*`) und vollständig in der API-Beschreibung; die lokale API kann jetzt auch Portmapping durchlassen, Aufträge fortsetzen oder abbrechen und Peers dem Routing folgen lassen.
- VPN64: Die Übersicht zeigt an den Karten den übertragenen Verkehr (Geräte, VPN-Server, Cloud-Verbindung, Peers am CloudRouter).
- VPN64: Solange der CloudRouter eine Änderung überträgt, dreht sich an der betroffenen Stelle ein Spinner; die Seiten aktualisieren sich von selbst. Die AllowedIPs der Peers am CloudRouter folgen dem Routing, und Netze hinter einem Gerät am VPN-Server meldet die Node von selbst am CloudRouter.
- VPN64: Diese Node64 lässt sich mit einem Knopf als Client am CloudRouter verbinden – am Gateway oder direkt an einem vorhandenen Peer („Das ist diese Node64“). Mit *Portmapping durchlassen* erreicht ein Portmapping des CloudRouters die Node.
- VPN64: Hybrid – Node64 verbindet sich von innen mit dem CloudRouter64 (keine Portweiterleitung, geht hinter DS-Lite und CGNAT) und meldet Heimnetz und VPN-Netze. Geräte bekommen wahlweise zwei Wege nach Hause: direkt und über den CloudRouter, mit je einem QR-Code.
- VPN64: Reiter *Routing* – die Routing-Tabelle dieser Node64, die Routen des CloudRouters und die Routen für den Router zu Hause an einer Stelle. Ein Netz lässt sich von Hand zu einem Gerät an einem VPN-Server schicken; die Übersicht zeigt, wohin welches Netz fließt.
- VPN64: Routen in beide Richtungen – zu Netzen hinter einem Peer des CloudRouters schickt Node64 Verkehr selbst in die Cloud-Verbindung (lokale Routen, je Route abschaltbar und frei setzbar). Umgekehrt meldet Node64 am CloudRouter auch frei angegebene Netze über ihren Peer. Geräte mit der Auswahl *Heimnetz und Netze am CloudRouter* erreichen sie ebenfalls.
- VPN64: Routen im Router prüfen – Node64 nennt die Routen, die der Router zu Hause braucht, und prüft auf Knopfdruck, ob sie sitzen.

## 1.7.24 – 2026-12-14

- PROXY64: Ist das Ziel eines Proxy-Hosts nicht erreichbar (502) oder ausgelastet (503), zeigt die Fehlerseite jetzt den Weg der Anfrage als Schaubild (Du → CDN64 → Node64 → Dienst) mit einer kurzen Erklärung für Besucher und Betreiber – auch in CDN64 Modus 1. Eine eigene Fehlerseite des Hosts geht weiter vor.
- CDN64: Die Fehlerseiten der CDN64-Server zeigen jetzt den Weg der Anfrage als Schaubild (Du → CDN64-Server → Node64 → Dienst) und markieren, wo es hängt – mit einer kurzen Erklärung, was passiert ist und was Besucher und Betreiber tun können (cdn64-edge 0.24.0). Wer über eine Zugriffs- oder Sperrliste abgewiesen wird, bekommt in Modus 1 auf Port 80 jetzt 403 statt 503. Ab cdn64-edge 0.24.2 unterscheidet die Seite, ob die Node64 gar nicht verbunden ist oder verbunden ist und nicht antwortet.
- Sicherheit: Go 1.27.4 → 1.27.5 und aktualisierte Pakete (`golang.org/x/net` 0.63.0 → 0.64.0, `x/crypto` 0.60.0 → 0.61.0, `x/sys` 0.50.0 → 0.51.0, `x/text` 0.44.0 → 0.45.0) – schließt sechs Schwachstellen der Go-Standardbibliothek (GO-2026-7037, -7038, -7039, -7049, -7051, -7052; u. a. hohe CPU- und Speicherlast durch präparierte Anfragen an Reverse Proxy und HTTP-Server). Betrifft Node64, den Monitor64-Agenten (ab 0.1.13), Sonar64, die CDN64-Server (ab cdn64-edge 0.24.1) und die hubs.
- Monitor64: Unter Linux misst Monitor64 jetzt, ob der Swap wirklich benutzt wird – „Swap einlagern“ und „Swap auslagern“ (Seiten/s) am Dienst Swap sowie den „Speicherdruck“ (PSI, Anteil der Zeit, in der Prozesse auf Speicher warten) am Dienst RAM, über den Agenten (ab 0.1.13) und den SSH-Zugang. Standard: Einlagern warnt ab 50 und meldet kritisch ab 500 Seiten/s nach 10 Minuten, Speicherdruck ab 10 % bzw. 30 % nach 5 Minuten (#327).
- Monitor64: Geänderter Standard – liefert ein Host Swap-Aktivität oder Speicherdruck, ist ein voller Swap allein nur noch eine Warnung ab 80 %. Für alle anderen Quellen (Windows, FreeBSD, SNMP, ältere Agenten) bleibt es bei Warnung ab 50 % und kritisch ab 80 %; selbst gesetzte Schwellen bleiben. In Containern gibt es die Swap-Aktivität nur, wenn der Kernel sie je Container zählt (#327).
- Zertifikate: Neue Schlüsselart ECDSA P-384 für selbst signierte und Let's-Encrypt-Zertifikate, beim Anlegen und per Wechsel; ECDSA P-256 bleibt Standard. Im Cluster ist P-384 erst wählbar, wenn alle Nodes, die Zertifikate abgleichen, mindestens 1.7.24 haben – ältere erneuern ein solches Zertifikat sonst unbemerkt mit P-256 (#326).
- Monitor64: Lehnt der Agent ein eigenes Skript in `local.d` ab (z. B. wegen des Besitzers oder der Dateiendung), steht der Grund jetzt am Zugang, bei „Verbindung testen“ und im `agent.log` – bisher ging der Hinweis verloren. Neuer Agent 0.1.13 (#328).
- PROXY64: Blocklisten, die beim Start nicht geladen werden konnten, werden nach 30 Sekunden und dann in wachsenden Abständen erneut versucht statt erst nach 30 Minuten; die Karte zeigt solange „noch nicht geladen“ (#330).

## 1.7.23 – 2026-12-10

- DynDNS: „Ziel hinzufügen“ – bei Accounts mit sehr vielen Domains endete die Auswahl aus dem Account mit „Too many requests (429)“; sie kommt jetzt mit einer einzigen Anfrage.

## 1.7.22 – 2026-12-10

- Selbst-Update: Hängt das Beenden vor dem Neustart, startet Node64 nach 90 Sekunden trotzdem neu; scheitert der Neustart, endet der Dienst mit einem Fehler, damit systemd bzw. Docker ihn wieder starten – auch bei älteren Paket-Installationen (Forum 5422).
- Monitor64: SNMP – antwortet ein Gerät auf die Printer- oder UPS-MIB gar nicht (z. B. QNAP-NAS), fehlen die Werte des Geräteprofils nicht mehr wegen „context deadline exceeded“ (#320).
- DNS64: „IPv6: DNS per Router Advertisement“ kündigt bei mehreren globalen Adressen einer Schnittstelle die aus dem Netz dieser Schnittstelle an (#321).
- Healthchecks: Abstand der Leiste „Ausgewählte“ zur Tabelle und zur Kontingent-Karte (#323).
- Honeypot64: Köder mit nachgebildeter API – offene Docker-API, Kubelet und Elasticsearch zeigen einen erfundenen Bestand; was ein Bot starten, ausführen oder löschen will, wird bestätigt und nur erfasst (Image, Befehl, Lösegeld-Notiz). Neue Fallen SMB, LDAP und MongoDB im Profil „full“.
- Honeypot64: mehr Köder-Dateien (`docker-compose.yml`, `.git-credentials`, `.kube/config`, `backup.zip` …), ein Köder-SSH-Schlüssel und eine Adresse, die nur kennt, wer eine Köder-Datei gelesen hat; Geräte-Rollen als Vorlage (NAS, Router, Web-Server …); über 200 bekannte Lücken; Fingerabdruck auch bei HTTP ohne TLS.

## 1.7.21 – 2026-12-08

- CDN64: Die CDN64-Server können Besucher, die auf der v64 Blocklist der Honeypot64-Community stehen, schon am Server abweisen – bevor sie den Tunnel oder das Ziel erreichen (cdn64-edge 0.23.0). ipv64 schaltet das zentral für alle Namen: aus, nur zählen oder sperren – zum Start wird nur gezählt. Die Freigabeliste aus PROXY64 geht vor.
- CDN64: Ein CDN64-Server beendet sich bei einem Update jetzt binnen 20 Sekunden sauber (cdn64-edge 0.23.1); der Neustart je Server ist dadurch rund 10 Sekunden kürzer.
- Monitor64: Eine entfernte oder ausgefallene Platte, die nicht mehr in der Liste steht, meldet jetzt kritisch („Platte nicht mehr vorhanden“) statt nur „Unbekannt“; andere verschwundene Dienste warnen, statt auf „Unbekannt“ zu stehen.

## 1.7.20 – 2026-12-08

- PROXY64, Honeypot64: Die v64 Blocklist wird nur noch angeboten, wenn der ipv64-Account sie bekommt (Klasse ab Home / Supporter oder ein Honeypot64-Sensor, der in den letzten 7 Tagen gemeldet hat); ohne Berechtigung erscheint sie nicht mehr, der Hinweis „Nicht verfügbar“ entfällt. Behoben: „Nicht verfügbar (HTTP 404)“ trotz berechtigtem Account, wenn das Listen-Token im Account neu erzeugt wurde (Forum 5406).
- DNS64: Sperren einer Gerätegruppe gelten auch für eigene Einträge, lokale Zonen, lokale Namen und Rückwärtssuchen (PTR, SOA) – ein abgeschottetes Netz erfährt die Gerätenamen eines anderen nicht mehr (Forum 4974).
- KI-Schnittstelle (MCP): Die Honeypot64-Art `token:used` kam als `token:***` an – Arten bleiben jetzt unverändert, dazu der Name der benutzten Köder-Zugangsdaten. Neu lesbar: angegriffene Lücken (`by_cve`), Köder-Dateien, „Befehle annehmen“ und Dienst-Profile von Honeypot64, der Zugang zur v64 Blocklist in PROXY64 (nie das Listen-Token), gehaltene Werte in Monitor64, weitere Felder bei DNS64, DynDNS und Streams.
- API: Beschreibung (`/api/docs`) um fehlende Felder ergänzt, u. a. die neuen Honeypot64-Einstellungen, `split` bei DNS64, Docker-Angaben an Proxy-Hosts, CDN64-Verbindungen, Zertifikate im Cluster und Monitor64-Werte; `node.base_url` wird wie in der Oberfläche geprüft.
- API: Was bisher nur die Oberfläche konnte, geht jetzt auch über die API – Web-Ports und „HTTP auf HTTPS umleiten“ (`GET`/`PUT /api/web`), bei IPAM64 Einstellungen, ignorierte Geräte, Übergabe an DNS64, Prüfung dynamischer Präfixe, CSV-Import und der Assistent, bei DNS64 das Umbenennen einer eigenen Blockliste und eine neue Heimnetz-CA.

## 1.7.19 – 2026-12-07

- Monitor64: Proxmox Backup Server – „Letztes Backup zu alt“ bleibt nicht mehr stehen, obwohl das Backup gelaufen ist: Die Backup-Gruppen großer oder beschäftigter Datastores haben mehr Zeit zum Antworten, und aus einem veralteten Stand entsteht keine Meldung mehr.
- Honeypot64: neue Fallen ohne Login – offene Proxys (SOCKS 1080, HTTP 3128/8888), fremde Webshells (leere Erfolgsantwort, Befehle werden nur notiert) und offener KI-Server (Ollama-API auf 11434); im Katalog schaltbar, im Profil „full“ enthalten.
- Honeypot64: Köder-Dateien – auf `/.env`, `/.git/config`, `/backup.sql` u. ä. liefern die Web-Fallen eine erfundene Datei mit Köder-Zugangsdaten; wird ein Wert später an einer Falle benutzt, erscheint das Ereignis `token:used` (Standard an, abschaltbar).
- Honeypot64: „SSH und Telnet: Befehle annehmen“ (Standard aus) – ein Teil der Anmeldungen gelingt scheinbar, die Befehle der Bots und die Adressen ihrer Schadsoftware werden notiert; ausgeführt und geladen wird nichts.
- Honeypot64: bekannte Lücken beim Namen – Versuche auf über 120 häufig angegriffene Lücken (u. a. PHP2Shell, React2Shell, Log4Shell) tragen die CVE-Nummer im Ereignis und stehen in der Übersicht unter „Angegriffene Lücken“; die Liste ist fest im Programm.

## 1.7.18 – 2026-12-07

- PROXY64, Honeypot64 (Firewall-Helfer): Die v64 Blocklist gibt es nur noch für ipv64-Accounts ab Home / Supporter oder mit einem Honeypot64-Sensor, der in den letzten 7 Tagen gemeldet hat. Node64 holt sie wie bisher von selbst; ohne Berechtigung ist die Liste nicht verfügbar und sperrt nichts (bisher: Tagesstand).

## 1.7.17 – 2026-12-07

- Healthchecks auf ipv64.net: Push-Checks – ein Heartbeat wurde gelegentlich angenommen (`OK`), aber nicht gewertet, der Check meldete „Push ausgeblieben“ (#309). Online-Checks: Antwortet der DNS-Resolver der Messstelle nicht, gibt es einen zweiten Versuch über öffentliche Resolver statt „DNS lookup failed: i/o timeout“ (#315). Beides ist seit 2026-12-07 auf den Messstellen aktiv.
- DNS64: DoH-Upstreams sind nach einer kurzen Zwangstrennung sofort wieder da statt rund 15 Minuten „gestört“ (#310); `resolver.arpa` wird nicht mehr an den Upstream gereicht, Geräte gehen nicht mehr an DNS64 vorbei (Forum 5314); DHCP-Status im Cluster ohne Kennung einer entfernten Node (Forum 5391).
- DynDNS: Bei DS-Lite und CGNAT keine Meldung mehr, wenn sich die IPv4 ändert (Forum 4974).
- Abhängigkeiten aktualisiert (Krypto-, DNS- und Komprimierungsbibliothek); die Prüfung auf bekannte Schwachstellen ist ohne Befund.

## 1.7.16 – 2026-12-03

- Healthchecks auf ipv64.net: Ein Check blieb gelegentlich „Gestört“, obwohl alle aktuellen Messstellen OK meldeten (Neubewertung beim Zustandswechsel gescheitert bzw. die gestörte Messstelle misst nicht mehr). Das wird jetzt jede Minute nachgeprüft und neu bewertet (seit 2026-12-03 aktiv).
- PROXY64: Zertifikate „Alias über ipv64“ mit ipv64-Namen und eigener Domain gemischt funktionieren (#307); Proxy-Hosts lassen sich duplizieren (Forum 4974).
- DNS64: CDN64-Namen im Heimnetz direkt zur Node jetzt abschaltbar und im Abfrage-Log erkennbar (Forum 5361); keine Upstream-Meldungen mehr nach kurzer Zwangstrennung, gleichzeitige Ausfälle in einer Meldung (#289).
- Monitor64: SNMP-Aussetzer einzelner Werte (QNAP) führen nicht mehr zu „Unbekannt“ (#306); Regel für alle ausstehenden Updates, Standard aus (#302); eigene Werte auf der Kachel der Übersicht, z. B. Toner (Forum 5349).

## 1.7.15 – 2026-11-30

- Statusseiten: neue Ansicht „Kacheln mit Details“ mit CPU, RAM, Datenträger und 24-Stunden-Verlauf der Monitor64-Systeme bzw. den Messwerten einzelner Dienste, auch in status.json (#218).
- PROXY64: Bei Streams lässt sich die Erreichbarkeitsprüfung des Ziels abschalten, wie bei den Proxy-Hosts.
- Monitor64: Proxmox-Gäste mit wiederverwendeter VMID zeigen den neuen Namen, auch nach Node-Wechsel im Cluster (#303); kopierte Fingerabdrücke (z. B. „SHA256 Fingerprint=…“) werden als Pin angenommen, Fehler beim Speichern stehen im Dialog (#301).
- DNS64: Die Suche nach einer IP-Adresse im Abfrage-Log zeigt nur diesen Client (nicht auch 10.0.2.178 bei 10.0.2.17).
- Monitor64: Eigenen SSH-Schlüssel verwenden statt des von Node64 erzeugten (Einstellungen › Agent, Forum 5321).

## 1.7.14 – 2026-11-28

- PROXY64: Adressen mit Semikolon in der Abfrage (z. B. Znuny/OTRS) kommen wieder vollständig beim Ziel an (Forum 5298); ebenso über CDN64 (Modus 3 und TLS am CDN-Server; CDN64-Server mit cdn64-edge 0.22.8).
- IPAM64: Sortieren der Adressliste nach Name & Co. sortiert die ganze Liste, nach IP numerisch richtig (#295).
- Healthchecks: Die stündliche Verdichtung liest nicht mehr jede Stunde die ganze Aufbewahrung – keine minutenlange Plattenlast mehr (#294).
- DNS64: Verschlüsselung mit Wildcard-Zertifikat nutzt den eingestellten Namen für Geräte und Profil; ein neu hochgeladenes Zertifikat gilt sofort; Profil mit Adressen der Node; Hinweis auf Apples 825-Tage-Grenze (#287). Gruppen-Regeln bleiben zugeklappt bzw. wie zuletzt (#291).
- Oberfläche: `/favicon.ico` ist ohne Anmeldung erreichbar, z. B. für das Icon in Bitwarden (#297).

## 1.7.13 – 2026-11-25

- PROXY64: Die PROXY64-Seite und Einstellungen › Ports laden wieder sofort, statt jede Minute bis zu 3 s zu warten (#276).
- Monitor64: „In Ordnung, bis sich der Zustand ändert“ bei systemd- bzw. Windows-Diensten meldet wieder, wenn ein weiterer Dienst ausfällt (#283).
- Healthchecks: Meldungen über ipv64.net nennen die messende Node statt „ipv64.net Healthchecks“ (#278); API-Doku zur Frist bei Push-Checks (#280).
- Monitor64: Ist ein Host nicht erreichbar, bleiben seine letzten Messwerte sichtbar („letzter Wert, vor …“) – CPU, RAM und Co. lassen sich weiter anklicken, Diagramme und Verlauf bleiben erreichbar.

## 1.7.12 – 2026-11-23

- Monitor64: keine „Unbekannt“-Meldung mit Entwarnung mehr nach dem Einschalten eines Hosts (Anlaufzeit, #275, #274); fehlende Daten heißen „keine Daten“; nach dem Löschen eines Hosts keine Meldung mehr (#263); UniFi-Bestätigungen überstehen einen kurz offline gemeldeten Switch (#272); SNMP-Geräte ohne GETBULK (z. B. Brother, HP) werden wieder vollständig abgefragt (#269).
- Healthchecks: „Jetzt prüfen“ im Cluster ohne ipv64-Konto (#271); Sortierung bleibt beim Aktualisieren (#261); pausierte Checks ohne Erinnerungen; Node-Namen statt IDs bei „teilweise gestört“ (#273).

## 1.7.11 – 2026-11-22

- PROXY64: Let’s-Encrypt-Prüfungen (HTTP-01) scheitern nicht mehr an Blocklisten, Honeypot-Sperre oder Ländersperre – auch hinter Proxy-Hosts mit „HTTPS erzwingen“ (z. B. Mailcow).
- PROXY64: keine falsche Warnung „Port 80/443 nicht veröffentlicht“ im Docker-Bridge-Netz ohne Hairpin-NAT (#243).
- Monitor64: Proxmox VE/PBS ohne „SMART-Werte abfragen“ wecken schlafende Festplatten nicht mehr (#215); OPNsense/FreeBSD nennt Funde von `pkg audit` „Pakete mit bekannter Sicherheitslücke“ statt „Sicherheitsupdates“.
- Konfigurations-Export: Wer ein Passwort eingibt, wählt damit „Geheimnisse mit Passwort verschlüsselt“ – vorher blieb „ohne Geheimnisse“ gewählt.
- DNS64: Die Texte sagen klar, dass globale Freigaben auch für alle Gerätegruppen gelten (nur Blocklisten, nicht Sperren, Kategorien und Dienste einer Gruppe).
- Oberfläche: Web-Port und HTTPS-Port lassen sich unter *Einstellungen › Allgemein › Erreichbarkeit dieser Node* ändern (gilt vor `NODE64_HTTP_PORT`/`NODE64_HTTPS_PORT`); Node64 startet dann neu und die Seite wechselt automatisch auf den neuen Port. Gleicher Port in beiden Feldern ist erlaubt (der Web-Port spricht HTTP und HTTPS), dazu der Schalter „HTTP auf HTTPS umleiten“ für Seitenaufrufe – **standardmäßig an**: Die Oberfläche läuft damit über HTTPS mit selbst signiertem (oder gewähltem) Zertifikat; API, Healthcheck, Cluster, DoH, Statusseiten und Agent-Downloads bleiben ohne Umleitung. Die Karte trennt jetzt „Direkt über die eigenen Ports“ und „Über den gemeinsamen Eingang (PROXY64)“.
- PROXY64: Über den CDN64-Tunnel ist ein nicht veröffentlichter Host nicht mehr per Host-Kopf erreichbar (auch mit Wildcard-Zertifikat); Limits, Ländersperre bei „TLS durchreichen“ und DoH beachten ausdrückliche Freigaben fürs Docker-Gateway; der Tunnel wechselt nach einer UDP-Störung zuverlässig zurück auf QUIC.
- Benutzer im Cluster: Eigene Aktionen eines Benutzers (2FA-Anmeldung, Einstellungen, LDAP-Abgleich) nehmen keine Sperre, Herabstufung, Passwort-Rücksetzung oder Löschung einer anderen Node mehr zurück; umbenannte Gruppen verschmelzen nicht mehr falsch; LDAP-Einrichtung und 2FA-Pflicht überschreiben sich nicht mehr gegenseitig.
- Anmeldung: Abgelaufene AD-Konten und im LDAP gesperrte Konten verlieren ihre Gruppenrolle auch bei Passkey und API-Key; SSO-Gruppen verknüpfter lokaler Konten verfallen nach 7 Tagen; LDAP-Abgleich mit eigenem Benutzerfilter und vielen Benutzern; „Verbindung testen“ behält die Eingaben.
- Environment: Erneutes Öffnen einer Node scheitert nicht mehr mit „Formular abgelaufen“; Widerruf eines Zugangs beendet dessen Sitzungen; keine Zugangsdaten aus Environment-Sitzungen; ungültige Tickets fluten das Audit-Log nicht mehr.
- IPAM64: Pool-Ausnahmen fester Adressen bleiben im Cluster erhalten; Speichern, Einrichtung und CSV-Import löschen keine Reservierungen oder Namen mehr und legen keine falschen Ausnahmen an; weniger Fehlalarme bei Konflikten und neuen Geräten.
- Monitor64: „In Ordnung, bis der Wert schlechter wird“ endet auch nahe 100 %; „Darf ausgeschaltet sein“ meldet Anmelde- und Schlüsselfehler; Quittierungen im Cluster und bestätigte SMART-Regeln bleiben erhalten; „Dienst verschwunden“ lässt sich bestätigen; Agent 0.1.12.
- DNS64: Listen werden nach Adresse statt Position gelöscht; Rebinding-Schutz und Gerätegruppen-Freigaben unabhängig vom gemeinsamen Cache.
- Healthchecks: „Nur lesen“ sieht keinen Request-Body mehr; das Zertifikats-Ablaufdatum verschwindet nicht mehr nach einigen Fehlmessungen.
- Debian-Paket: Nach Wiederherstellen und Zurücksetzen startet der Dienst wieder; ein Update aktiviert keinen deaktivierten Dienst mehr.
- Oberfläche: Browser-Meldungen erkennen Störungen aller Module; Meldungen nach dem SSO-Verknüpfen und beim Schalten von Modulen; Design-Umschalter bleibt auf „Mein Konto“.
- Prometheus: Node64 liefert jetzt auch die Werte des eigenen Prozesses (CPU-Zeit, Arbeitsspeicher, Threads, offene Dateien) und den Speicherplatz des Datenverzeichnisses – ein Dashboard für Node64 selbst braucht dafür kein cAdvisor mehr.

## 1.7.10 – 2026-11-19

- Healthchecks: pulsierender Zustandspunkt neben „Healthchecks“ in der Navigation (grün, gelb-orange, rot) wie bei Monitor64.
- Account-Klassen und Startseite: neue Zeile „CDN-Subdomains“ (Free 2, Home/Supporter 5, ab Business unbegrenzt); die Startseite zeigt den Verbrauch.
- PROXY64: Bei einem erreichten Kontingent steht die richtige Grenze da (CDN-Domains, -Subdomains, Portmapper oder Tunnel) statt immer „CDN-Domains belegt“; Karte und Assistent zeigen die Subdomains.
- Prometheus: neue Werte für den Cluster (ausgesetzte Mitglieder mit Grund, offene Benutzer- und ACME-Konflikte), den Gruppenabgleich mit AD/LDAP (gelungen, letzter Erfolg) und offene Probleme in Monitor64.
- Monitor64: Schalter „Darf ausgeschaltet sein“ am Host – für Geräte, die nur ab und zu laufen, wird „nicht erreichbar“ nicht gemeldet (#229).
- Monitor64: „Dauerhaft nicht melden“ und „In Ordnung“ zeigen nach dem Speichern gleich den neuen Zustand statt erst nach der nächsten Abfrage (#225).
- DNS64: Eigene Blocklisten lassen sich umbenennen (#224); IPv6-Adressen ohne Namen bekommen den Namen der IPv4-Adresse desselben Geräts (#223).
- DNS64: Meldungen nach dem Speichern stehen direkt über dem Abschnitt, zu dem die Seite springt – ein gescheitertes Löschen eines Upstreams sah vorher aus wie „es passiert nichts“ (#231).
- Healthchecks: Website-Adressen ohne `http://`/`https://` gelten als `https://` (mit Zertifikatsprüfung); mit Zertifikatswarnung gilt eine Umleitung auf unverschlüsseltes HTTP als gestört (#234).
- PROXY64: Der CDN64-Tunnel bleibt nach einem Ausfall der Internetverbindung nicht mehr auf dem TCP-Ausweichweg hängen, wechselt von selbst zurück auf QUIC und schließt abgebrochene Verbindungen (z. B. WebSockets) sofort auch zum Dienst.
- Startseite: Der ganze Kopf einer Karte führt zur Seite, nicht nur der Pfeil (#228).
- Navigation: Die Versionsnummer unten links führt zu den Änderungen auf GitHub (#147).
- Monitor64: Mehrfachauswahl der Dienste auf der Host-Seite – gemeinsam nicht melden, wieder melden oder ignorieren, ignorierte gemeinsam übernehmen (#182).
- Healthchecks, Monitor64, IPAM64: Beim Eingeben von Tags werden die schon vergebenen vorgeschlagen (#193).
- IPAM64: Adressen ohne Namen bekommen den Rechnernamen vom Router (über DNS64), z. B. bei DHCP über die FRITZ!Box.
- Startseite: Störungen pausierter Checks stehen unter „Letzte Störungen“ grau als „Pausiert“ statt rot.
- KI-Schnittstelle (MCP): IPAM64 in der Beschreibung und in `api_reference`, dazu die Benutzerverwaltung; mehr Felder bei Monitor64, DNS64 (Hinweise zu Listen, Einträge aus IPAM64) und PROXY64-Streams (CDN64).
- Lokale API: Beschreibung (`openapi.json`) für Monitor64, DNS64, IPAM64, CDN64, AD/LDAP, Environment und Cluster vervollständigt; `GET /api/group` liefert bei Benutzer-Konflikten auch Rolle, gesperrt und Herkunft.

## 1.7.9 – 2026-11-18

- Monitor64: Schalter „SMART-Werte abfragen“ an den Zugängen Proxmox VE, PBS, TrueNAS und Agent – aus bleiben schlafende Festplatten im Ruhezustand (Proxmox VE weckte sie etwa alle 30 Minuten, #215).
- Monitor64: Erinnerungen gehen an die aktuell eingestellten Kanäle statt an die der ersten Meldung (nach dem Umstellen von SMS auf die App kam die Erinnerung weiter per SMS).
- Monitor64: kleiner pulsierender Zustandspunkt neben „Monitor64“ in der Navigation (grün, gelb-orange, rot).
- Monitor64: Messwerte lassen sich als „in Ordnung“ bestätigen (z. B. SSD-Verschleiß 100 %) – bis der Wert schlechter wird oder dauerhaft; bisher nur bei Zustandsregeln.
- Monitor64: Übersicht zeigt die Hosts direkt unter den Zählern (Karten „Probleme“ und „Zuletzt“ entfallen, neue Zähler-Karte „Probleme“); die Mini-Kurve der Kacheln ist als CPU · 24 Std. beschriftet.
- Monitor64: Klick auf einen Dienst öffnet einen Dialog mit großem Verlauf und allen Werten als Tabelle (auch SMART); Einstellungen und Schwellen über das Zahnrad in der Zeile, ebenfalls als Dialog.
- Monitor64: „Als gelöst markieren“ erscheint bei Problemen nur noch, wo es wirkt – bei einem Wert, der weiter nicht passt, öffnete die nächste Abfrage das Problem sofort neu (Quittierung weg); dort hilft Quittieren, gelöst wird automatisch.
- DNS64: Die Grenze für Blocklisten-Regeln richtet sich nach dem Arbeitsspeicher statt fest 4 Millionen – 4 bis 32 Millionen, z. B. rund 16 Millionen bei 8 GB.
- Healthchecks: Statusseiten laden sofort – nach Ablauf des Zwischenspeichers wird im Hintergrund neu gerechnet statt den Besucher 1–2 s warten zu lassen.
- Benachrichtigungen: SMTP-Absender mit Anzeigenamen („Monitoring <monitoring@example.com>“) funktionieren – vorher brach der Versand mit „501 Invalid domain name“ ab; der Name erscheint jetzt als Absender (#209).
- Benachrichtigungen: Matrix-Räume ab Raumversion 12 (Raum-ID ohne „:server“) lassen sich eintragen (#212).

## 1.7.8 – 2026-11-17

- Monitor64: SNMP-Werte (z. B. Platten eines QNAP-NAS) springen nicht mehr sporadisch für einige Minuten auf „Unbekannt“, wenn das Gerät eine Tabelle kurz unvollständig liefert – der letzte Stand gilt bis zu 10 Minuten (#204).
- Monitor64: Linux-Agent 0.1.11 startet auch auf Raspberry Pi OS 32 Bit mit 64-Bit-Kernel (z. B. Raspberry Pi 3B+, vorher „status=31/SYS“); bestehende Installationen den Installationsbefehl erneut ausführen (Forum 5205).
- PROXY64: Das CDN64-Kontingent zählt jetzt Domains und Subdomains getrennt (Free 1 Domain und 2 Subdomains, Home/Supporter 5 und 5, Business und Company 10 bzw. 25 Domains mit unbegrenzt vielen Subdomains); die Kachel zeigt beides.
- DNS64: Die Gerätetabelle unter Gerätegruppen sortiert die Spalte „Gruppe“ nach der gewählten Gruppe (#207).
- PROXY64: Ländersperre „nur diese Länder zulassen“ – Netze auf der Freigabeliste gelten jetzt auch, wenn Docker die Herkunft verdeckt (Forum 5189, #187).
- Healthchecks: Übersicht, Detailseite und `/api/metrics` öffnen bei großen Datenbanken wieder sofort statt nach rund 13 s (#197).
- Healthchecks: HTTPS- und Zertifikats-Checks vertrauen den eigenen CAs der Zertifikatsverwaltung (#190).
- Healthchecks: Eine neu beigetretene Cluster-Node bekommt auch die schon vorhandenen Checks (#194).
- Healthchecks: Der Statusseiten-Editor scrollt beim Verschieben per Maus am Rand mit (#196).
- Benachrichtigungen: SMTP meldet sich bei Servern, die nur `AUTH LOGIN` anbieten (z. B. Hosted Exchange), mit LOGIN an statt mit „5.7.4 Unrecognized authentication type“ abzubrechen (#205).
- Einstellungen: Unter „Mein Konto“ erscheint der Knopf „Passkey anlegen“ wieder (#206).
- Environment: Hilfe-Symbol mit Link zur Doku auf den Seiten Environment, Zugänge und Node hinzufügen (Forum 5193).

## 1.7.7 – 2026-11-17

- PROXY64: Live-Anzeigen hingen seit 1.7.6 (z. B. Dockhand-Live-Status und -Logs, Server-Sent Events und Streams über HTTP/2) – behoben (Forum 5202; CDN64 Modus 2 und 3 mit cdn64-edge 0.22.7).
- CDN64-Server (cdn64-edge 0.22.6, schon ausgerollt): UDP-Portmapper (z. B. WireGuard) – Downloads kamen in allen Modi oft gar nicht oder nur mit wenigen Mbit/s in Gang (Forum 5110); der Reflexionsschutz würgt den Anlauf nicht mehr ab.
- Monitor64: Windows-Agent 0.1.10 – „Neustart nötig“ steht nicht mehr dauerhaft auf „ja“, nur weil Windows beim nächsten Start Dateireste löschen will (PendingFileRenameOperations); der Grund ist lesbar.
- Monitor64: Zustand gewollt – meldet z. B. „Port ohne Link“ an einem ungenutzten Port, lässt sich im Dienst-Dialog bestätigen, dass das in Ordnung ist: bis sich der Zustand ändert oder dauerhaft. Gilt für alle Zustandsregeln.
- Monitor64: Der UniFi-Zugang überwacht jetzt auch UniFi Drive, z. B. eine UNAS Pro mit API-Schlüssel – Pools, Platten (Zustand, Temperatur, Sektoren), CPU, RAM, Netz-Ports und System. Monitor64 erkennt selbst, ob Network, Drive oder beides läuft.

## 1.7.6 – 2026-11-16

- PROXY64: Uploads über CDN64 brachen im Speedtest nach kurzer Zeit bis auf fast null ein (z. B. OpenSpeedTest hinter nginx, in Chrome und Firefox, über HTTP/2 und HTTP/3) – behoben. HTTP/3 über CDN64 läuft außerdem in beide Richtungen gleichmäßiger.

## 1.7.5 – 2026-11-16

- Einstellungen: neue Seite „Mein Konto“ für jeden Benutzer mit Sprache, Zeitzone, Passwort, Darstellung, Zwei-Faktor-Anmeldung, Passkeys und SSO-Verknüpfungen (vorher unter „Allgemein“; erreichbar auch über den Benutzernamen oben rechts). Die Update-Einstellungen stehen wieder in einer Zeile.
- DNS64: DHCP-Netz einfacher anlegen – Schnittstelle aus einer Liste, das Netz wird vorbelegt, Adressbereich und Router wandern mit dem Netz mit.
- Installation ohne Docker: Debian-Paket (`.deb`) für amd64, arm64 und armhf – Systemdienst `node64` unter eigenem Benutzer, Daten in `/var/lib/node64`, Einstellungen in `/etc/default/node64`; Download am GitHub-Release (`releases/latest/download/node64_amd64.deb`) und unter ipv64.net/node64/deb/.

## 1.7.4 – 2026-11-16

- Monitor64: Unter RHEL, Oracle Linux und anderen Systemen mit dnf steht „Neustart nötig“ nicht mehr dauerhaft auf „ja“, und die Updates scheitern nicht mehr an „Read-only file system“ (Agent 0.1.9, auch per SSH, #169).
- Healthchecks: Whois-Check für .ch- und .li-Domains funktioniert (Blockformat der Registry SWITCH, RDAP-Server ohne IANA-Eintrag, #170).
- DNS64: Umschreiben mit einer IP-Adresse als Ziel liefert wieder die Adresse statt NXDOMAIN (IPv4 für A, IPv6 für AAAA, #174).
- IPAM64: eigenes Logo in der Übersicht, auf dem Dashboard und unter Einstellungen → Module.
- PROXY64 1.56.6 (Sicherheit): Anfragen über das Docker-Gateway (Bridge-Netz) gelten nicht mehr als Heimnetz – Zugriffslisten mit privaten Netzen, „nur eigenes Netz“ und die Heimnetz-Ausnahme der Limits greifen für sie nicht; ein Hinweis empfiehlt `network_mode: host`.

## 1.7.3 – 2026-11-15

- DNS64: Schutz vor DNS-Rebinding (Standard an; zeigt die eigene Domain öffentlich auf Geräte im Heimnetz, in den Einstellungen als Ausnahme eintragen); neue Heimnetz-CAs gelten nur für lokale und eigene Namen, eine vorhandene CA lässt sich per Knopf durch eine beschränkte ersetzen.
- DNS64 (Sicherheit): Im Docker-Bridge-Netz werden Anfragen über das Docker-Gateway abgewiesen (Herkunft unbekannt); Hinweis auf den Seiten, network_mode: host empfohlen, Gateway bei Bedarf als Client-Netz eintragbar.
- Honeypot64 (Sicherheit): Im Docker-Bridge-Netz gilt die Gateway-Adresse nicht mehr als lokal – Info-Seite und `/metrics` brauchen von dort das Token, Syslog nimmt sie nur einzeln eingetragen an.
- PROXY64 1.56.4 (Sicherheit): Über CDN64 mit HTTP/3 durchgereichte Verbindungen gelten nur noch für ihren Namen (wie über TCP); Verbindungen ohne SNI halten die TLS-Vorgaben des Proxy-Hosts ein.
- PROXY64 1.56.5: HTTP/3 über CDN64 (Modus 1) bricht bei manchen Clients nicht mehr nach etwa 10 Sekunden ab; Streams über CDN64 leiten UDP nicht mehr zu bekannten Verstärker-Diensten (z. B. DNS, NTP).
- CDN64-Server (mit deren Update): Der Portmapper in Modus 3 leitet UDP nicht mehr zu bekannten Verstärker-Diensten weiter (z. B. DNS, NTP, memcached); strengere Grenzen für UDP-Antworten, durchgereichtes HTTP/3 und Anmeldungen am Tunnel-Port; der Cache trennt HTTP und HTTPS.
- Honeypot64 (Sicherheit): Gefälschte Absender führen nicht mehr zu Sperren; Syslog nimmt standardmäßig nur noch private Netze an (nicht mehr 100.64.0.0/10); der Firewall-Helfer sperrt nie das eigene IPv6-/64 und lässt bestehende Verbindungen weiterlaufen.
- Sicherheit: „Nur lesen“ sieht den Code zur ipv64.net-Verknüpfung nicht mehr (Seite und API); das Selbst-Update nimmt im Kanal „Stabil“ nur noch Manifeste dieses Kanals an.
- Monitor64-Agent 0.1.8 (Sicherheit): Ein auf Adressen beschränkter Schlüssel (`from=`) behält seine Einschränkung beim Schlüsselwechsel – wer `from=` mit Cluster-Schlüsseln nutzt, trägt die Adressen der anderen Nodes ein. Die Installation prüft die Agent-Datei vor dem Start: Der Befehl im Assistenten nennt die Prüfsumme der Prüfsummen-Datei, ohne sie prüft `install.sh` deren neue Signatur (OpenSSL ab 3.0). Stille Verbindungen aus fremden Netzen blockieren die Erstanmeldung einer Node nicht mehr.
- Healthchecks: Die Meldung „private oder reservierte Adresse“ nennt die aufgelöste IP nicht mehr; strengere Prüfung der Node-Daten auf den ipv64-Servern (mit deren Update).
- DNS64 (Sicherheit): Namen aus Docker-Labels nur noch mit lokaler Endung, in lokalen Zonen oder unter freigegebenen Endungen (neue Einstellung „Weitere Endungen“ – eigene Domain dort eintragen); CSV-Export eigener Einträge mit Formelschutz; unverschlüsselte Upstreams nehmen nur noch passende Antworten an; Blocklisten zusammen höchstens 4 Millionen Regeln.

## 1.7.2 – 2026-11-15

- Environment (Sicherheit): In einer über Environment geöffneten Sitzung lassen sich keine Zugangsdaten mehr anlegen oder ändern (API- und MCP-Keys, Passkeys, 2FA, SSO-Verknüpfung, Passwort) – sie galten danach ohne die Begrenzung der Sitzung; stehen auf der Ziel-Node noch Pflichten aus (neues Passwort, 2FA), geht es zur Anmeldeseite. Kennt die Ziel-Node die Adresse der öffnenden Node nicht (z. B. Zugriff über einen anderen Namen, hinzugefügte Nodes), muss die Anmeldung dort einmal bestätigt werden. Der Schalter „Environment → Anmeldung“ gilt auch auf der Ziel-Node. Widerrufene Zugangsschlüssel zählen nicht mehr bei jedem Seitenaufruf als Fehlversuch und bremsen keine anderen Schlüssel; der Status hinzugefügter Nodes wird kurz gemerkt statt bei jedem Aufruf neu abgefragt.
- Healthchecks: Gleicher Kanal auf mehreren verknüpften Nodes – die Meldung kann nicht mehr ganz ausbleiben, bevorzugt sendet eine erreichbare Node, die Zusammenfassung nach der Ruhezeit kommt nur einmal (Forum 5172). Entwarnung während einer Wartung, nachgeholtes „wird nicht geprüft“ und Erinnerung erst nach der Ausfallmeldung (mit dem Update der ipv64-Server).
- IPAM64-Import und eigene DNS64-Filterregeln: Dateien bzw. Regeln über 1 MB scheitern nicht mehr am allgemeinen Größenlimit (vorher 403 bzw. „invalid JSON“).
- PROXY64: Zugriffs-Log als Datei von Anfang an mit gekürzten Adressen; PROXY-Kopf von Cluster-Nodes hinter einem NAT liefert keine private Absenderadresse mehr (Zugriffslisten „nur Heimnetz“), kurze DNS-Fehler leeren die Liste der Node-Adressen nicht mehr (#138).
- Benutzerverwaltung: Rollen aus AD/LDAP-Gruppen werden stündlich und bei Passkey-Anmeldungen im Verzeichnis nachgeprüft (gelöscht, deaktiviert, keine Gruppe = Rolle weg). Ein abgelehnter LDAP- oder SSO-Login nimmt die Gruppen weg, und ohne frische Prüfung gelten sie höchstens 24 Stunden (LDAP) bzw. 7 Tage (SSO). Ändern sich Server, Dienstkonto oder TLS, muss das Bind-Passwort neu eingegeben werden. Ist das Verzeichnis nicht erreichbar, erscheint ein eigener Hinweis statt eines Fehlversuchs. Fehlgeschlagene Anmeldungen antworten gleich spät.
- IPAM64 (neu, Modul, Standard aus): IP-Adressverwaltung für IPv4 und IPv6 – Präfixe mit Hierarchie, Status, VLAN und Tags, feste Adressen und Adressbereiche, zusammengeführt mit DHCP und lokalem DNS von DNS64, Monitor64, Healthchecks, PROXY64 und der Nachbartabelle; Raster und Liste auf einer Seite (Blockübersicht für große Netze und IPv6), freie Blöcke, „Nächste freie Adresse“, begrenzter Netz-Scan, Abgleich im Cluster, API `/api/ipam64`. Feste Adressen bekommen auf Wunsch gleich einen lokalen DNS-Eintrag (A/AAAA, PTR) und eine DHCP-Reservierung in DNS64; Adressen im DHCP-Adressbereich werden dort automatisch ausgenommen. Ein Assistent übernimmt den Bestand aus DNS64; dynamische IPv6-Präfixe vom Provider werden beim Wechsel samt AAAA-Einträgen nachgezogen. „Scan & Konflikte“ zeigt doppelte Adressen, fremde Geräte, Leases gegen feste Adressen und unbekannte Geräte (mit Hersteller) und meldet neue Konflikte über die Benachrichtigungen. Dazu CSV-Import mit Vorschau, Prometheus (`node64_ipam64_*`) und MCP-Bereich IPAM64 (lesend). Grundlage ist ein Entwurf aus der Community (UlrichSchwarz).
- IPAM64: Fehler aus dem Code-Review behoben – u. a. Kind-Präfixe in DHCP-Netzen (Pool, Zone, freie Adressen), Prüfung vor dem Schreiben nach DNS64, „An DNS64 übergeben“ im ganzen Cluster, Abgleich ohne Hin und Her, Fund bei doppelter Vergabe im Cluster, IPv6-Präfixwechsel nur über die eigene Schnittstelle und am Stück, keine Fehlalarme beim Gerätetausch.
- DNS64: Feste Adressen, Ausnahmen im DHCP-Adressbereich und A/AAAA-Einträge aus IPAM64 sind gekennzeichnet und bei laufendem IPAM64 nur dort änderbar; neu sind Ausnahmen im DHCP-Adressbereich (Adressen, die der DHCP-Server nie vergibt).
- DNS64: Mullvad ist keine Upstream-Vorlage mehr (Mullvad hat sein öffentliches DNS eingestellt; eingeschaltet bleibt es als eigener Upstream, #162); Blocklisten mit IP-Adressen statt Domains bekommen einen Hinweis statt „0“ Einträge (#164).
- DNS64: Ein Router-Dienst auf demselben Host (radvd, odhcpd) wird schon vor dem ersten eigenen RA erkannt – nach einem Neustart verlieren die Geräte die IPv6-Default-Route nicht mehr; RS von „::“ werden beantwortet. Dazu: IPv4-Vergabe zählt für Gerätenamen auch neben IPv6-Nachbarn, hosts-Zeilen mit Tab in den eigenen Listen bleiben erhalten, eigene Regeln lesen hosts-Zeilen wie die Blocklisten, IP-Adressen zählen in Blocklisten nicht als Domain, nachträglich angehängte Docker-Netze gelten nicht als „von außen“, die Reserve-Node hält beim DHCP-Failover nicht mehr an.
- Monitor64: Funde aus dem Code-Review – Geheimnis neu verlangt beim Wechsel zu SNMP und bei neuer Host-Adresse (sonst ging es an das neue Ziel), Schutz gegen wiederholte SNMPv3-Traps wieder ohne Verfall; „Fingerabdruck übernehmen“ geht wieder, SMART-Dialog im Cluster, Quittierung im Cluster, fehlender Wert bei laufendem Dienst „unbekannt“ statt grün, UniFi-Erkennung, SNMP-Profile, mailcow, FRITZ!OS-Version nach Update, Hostnamen nach RFC 1123; Updates nach `pkg upgrade` bzw. per SSH nach etwa einer Minute aktuell (Agent 0.1.7, #159).
- Monitor64: Proxmox-Cluster – migrierte VMs und Container gelten nicht mehr als verschwunden; sie ziehen samt Einstellungen und Verlauf zum Host der neuen Node um bzw. werden weitergeführt, wenn die Node nicht eingetragen ist. Bei HA-Ressourcen gilt der Soll-Zustand aus der HA-Konfiguration (#165).
- DynDNS: IPv6 „nur Präfix“ und „Präfix + Interface-ID“ können das Präfix von einem bestimmten Interface nehmen statt von der von außen gesehenen IPv6, z. B. bei zwei Anschlüssen (#154).
- Benutzerverwaltung: „Nur lesen“ ändert mit der eigenen Zeitzone nicht mehr die Zeitzone der Node (die setzen nur Administratoren) und sieht bei Sync-Konflikten mit ipv64.net nur noch Name, Art, Zeit und Grund, nicht mehr beide Fassungen (darin stehen Check-Parameter und Einstellungen der Kanäle; API: `local`/`server` sind `null`).
- Benutzerverwaltung: Zwei gleichzeitige Änderungen (auch über den Cluster) können nicht mehr beide den letzten aktiven lokalen Administrator sperren, herabstufen oder löschen.
- Cluster: Ein Code der Authenticator-App gilt im Benutzer-Abgleich nur noch einmal im ganzen Cluster. Die Wahl der eigenen Benutzerversion, deren 2FA-Geheimnis sich auf der Node nicht entschlüsseln lässt, wird abgelehnt, statt die 2FA auf allen Nodes unbrauchbar zu machen.

## 1.7.0 – 2026-11-14

- Benutzerverwaltung (neu, Einstellungen → Benutzerverwaltung): mehrere lokale Benutzer mit den Rollen „Administrator“ und „Nur lesen“, Gruppen mit Rolle, Sperren, Passwort setzen oder beim ersten Anmelden setzen lassen, 2FA zurücksetzen, Sitzungen beenden; Schalter „2FA für alle Pflicht“. Der letzte lokale Administrator bleibt immer. Die frühere Seite „Anmeldung“ (SSO, Forward-Auth) ist jetzt ein Reiter dort; eigene Passkeys und SSO-Verknüpfungen stehen unter Einstellungen → Allgemein.
- Benutzerverwaltung: Anmeldung über AD/LDAP (Active Directory, OpenLDAP u. a.) mit Verbindungstest – Benutzer werden beim ersten Anmelden angelegt, wenn sie in einer zugeordneten Gruppe sind. SSO kann Benutzer optional über den Gruppen-Claim anlegen (Standard aus).
- Benutzerverwaltung: „Nur lesen“ sieht alle Seiten, ändert aber nur das eigene Konto; Backups, Exporte, private Schlüssel, Passwörter und Tokens bekommen nur Administratoren. API-Keys haben die Rolle ihres Benutzers. API: `/api/users`, `/api/groups`, `/api/auth/2fa-required`, `/api/auth/ldap`, `/api/auth/oidc-groups`.
- Benutzerverwaltung: „2FA zurücksetzen“ entfernt auch die Passkeys des Benutzers. Anmeldungen über Forward-Auth sind von der 2FA-Pflicht und „Passwort beim ersten Anmelden setzen“ ausgenommen (2FA beim vorgeschalteten Dienst); das steht jetzt in der Oberfläche.
- PROXY64: Werte eigener Request-Header (z. B. `Authorization`) sieht „Nur lesen“ nicht mehr – nur die Namen, Wert `***`.
- Cluster: Der Benutzer-Abgleich überträgt Rolle, Sperre und Gruppen; neue Bereiche Benutzergruppen und AD/LDAP (samt 2FA-Pflicht). Das 2FA-Geheimnis wird jetzt verschlüsselt gespeichert. `node64 reset-password` macht den Benutzer wieder zum aktiven lokalen Administrator.
- Environment (neu, unter System neben Cluster): diese Node und die Mitglieder des Clusters mit Status und Version an einer Stelle. „Öffnen“ meldet dich auf der anderen Node mit deinem Benutzer an (gleiche Kennung über den Benutzer-Abgleich, einmaliges Ticket, deine Rolle wird nie größer), sonst geht es zu ihrer Anmeldeseite. Neuer Cluster-Bereich „Environment → Anmeldung“ (Standard an). Ein Ticket gilt nur aus der öffnenden Node heraus und ersetzt keine bestehende Anmeldung eines anderen Benutzers.
- Environment: Nodes außerhalb des Clusters hinzufügen („Node hinzufügen“, Adresse und optional Zugangsschlüssel). Ohne Schlüssel zeigt die Liste Status und Version, mit dem Schlüssel der anderen Node meldet dich „Öffnen“ dort an (nur dich als den Benutzer, der den Schlüssel eingetragen hat; Rolle nie größer). Zugänge erstellst und widerrufst du auf der anderen Node unter „Zugänge für andere Nodes“; der Schlüssel wird nur einmal angezeigt. Die Verbindung ist an TLS gebunden wie im Cluster, ein Mittelsmann bekommt weder Schlüssel noch Anmeldung. Neuer Cluster-Bereich „Environment → Hinzugefügte Nodes“ (Standard an), API `/api/environment`.
- Monitor64: Redfish mit HPE iLO 4 auch über einen DNS-Namen (#141).
- Monitor64: FRITZ!Box-Zugang ohne Fingerabdruck – fällt nach einem FRITZ!OS-Update (neues Zertifikat) nicht mehr aus (Forum 5134).
- Monitor64: macOS-Hilfsvolumes, Time-Machine- und temporäre Mounts im Prometheus-Zugang nicht mehr vorausgewählt; lange Mountpfade brechen um (#114).
- Monitor64: Host-Adresse wie „10.0.0.2.16“ (Tippfehler) wird abgelehnt statt als Hostname angenommen (Forum 5175).
- Cluster: Beitritt einer kopierten Node (geklonte VM, kopierter Datenordner) nennt die Ursache statt „HTTP 400 cannot pair with itself“ (Forum 5174).
- PROXY64: Mit HTTP/3 liefert z. B. die OPNsense-Oberfläche kein `400 Bad Request` mehr (GET kam beim Ziel mit Inhalt unbekannter Länge an, #157).
- Monitor64: Linux-Agent 0.1.6 – Updates nach `apt upgrade` & Co. nach etwa einer Minute aktuell statt bis zu einer Stunde später (#159); „Neustart nötig“ wieder richtig trotz Dienst-Härtung, Hinweis auf pacman-contrib unter Arch (#158).
- Einstellungen: Link „Changelog“ zum GitHub-Release beim angebotenen Node64-Update.
- Healthchecks: Gleicher eigener Kanal (z. B. ntfy) auf mehreren verknüpften Nodes – Störung und Entwarnung kommen von ipv64.net nur noch einmal statt einmal je Node (Forum 5172; mit dem Update der ipv64-Server).
- MCP: alle Module lesbar (Konfiguration von Node, Healthchecks, Monitor64, DNS64, PROXY64, DynDNS, Zertifikaten, Honeypot64, Benachrichtigungen, neu Sonar64) – weiterhin nur lesend und ohne Geheimnisse; Änderungen über die REST-API, das neue Werkzeug `api_reference` zeigt der KI die passenden Endpunkte (#152, #153).

## 1.6.0 – 2026-11-14

- Monitor64: Redfish mit HPE iLO 4 (Weiterleitung 308) und Adressen mit Pfad (#141); getrennte Mounts mit Quelle „none“ (virtiofs) einzeln (#140); kurze SNMP-Aussetzer (QNAP) überbrückt statt „Unbekannt“ (#136); Firmware-Updates von FRITZ!Box, MikroTik und UniFi warnen sofort (Forum 5134).
- Monitor64: Probleme von Hosts im Wartungsfenster eingeklappt am Ende der Problemliste (#142); „Neustart nötig“ auch bei neuerem installiertem Kernel (#130); smartctl_exporter und node_exporter unter macOS (RAM/Swap) im Prometheus-Zugang (#135, #114).
- Monitor64-Agent 0.1.5: Mounts mit Quelle „none“ einzeln (#140), Kernel-Vergleich für „Neustart nötig“ (#130).
- Healthchecks: „Messende Nodes“ zeigt beim Anlegen und in den Details die aktuellen Namen der Nodes statt alter Namen (#134).
- Healthchecks: Statusseiten – Einträge frei sortieren (Pfeile oder Ziehen), dazu Überschriften und Trenner als eigene Einträge; bestehende Seiten bleiben, wie sie sind (#131, #102).
- Honeypot64: Neue Rangliste der angefragten Domains bzw. Subdomains (Host/SNI) an Web-Falle und PROXY64-Köder, Top 20 im Zeitraum (#113).
- Zertifikate: Schlüssel auch RSA 4096; die Schlüsselart (ECDSA P-256, RSA 2048/4096) lässt sich bei bestehenden Zertifikaten ändern und gilt ab der nächsten Erneuerung (#62).
- Zertifikate: Neuer DNS-Anbieter „netcup CloudDNS (REST-API)“ für Domains auf den neuen netcup-Nameservern (netcup.firstns.cc …), nur mit API-Key (#108).
- DNS64: Eigene Filterregeln im AdGuard/Adblock-Stil (`||example.com^`, `@@||example.com^`, Domains, hosts-Zeilen) direkt in der Oberfläche; Regeln je Gerät über Gerätegruppen (#70).
- DNS64: Gesperrte Anfragen nennen im Abfrage-Log (auch live) die Blockliste bzw. Regel; neue Suche „Domain prüfen“: in welcher Liste steht eine Domain (#122).
- DNS64: Die Bezeichnung eigener PTR- bzw. A-Einträge erscheint als Client-Name im Abfrage-Log und bei den Top-Clients (#119).
- DNS64: Kein falscher Hinweis „Ports nicht veröffentlicht“ mehr, wenn Port 53 nur an eine Host-IP gebunden ist (#137).
- DNS64: Eigene klassische Upstreams (z. B. lokaler Unbound) erscheinen wieder in der Upstream-Übersicht.
- PROXY64: Ländersperre entscheidet nach dem Standort der Adresse (DB-IP) statt nach dem Land, in dem das Netz registriert ist – AWS/Azure Frankfurt und Firmennetze mit US-Registrierung gelten so als DE (#139). Neu: `GET /api/cdn64/geo/lookup` zeigt, welches Land gilt.
- PROXY64: Verbindungen mit PROXY-Kopf von einer nicht freigegebenen Quelle stehen im Container-Log und im Zugriffs-Log; neuer Schalter „PROXY protocol auch von den Nodes des eigenen Clusters annehmen“ zieht bei Adresswechseln mit (#138).
- PROXY64: Kein „421 Misdirected Request“ mehr bei HTTP/2 mit Wildcard-Zertifikat (Safari), wenn das Zertifikat den Host abdeckt (#132).
- PROXY64: Zugriffs-Log zusätzlich als Datei `/data/cdn64/access.log` (nginx combined mit Host, z. B. für CrowdSec), mit Größenbegrenzung (#74).
- PROXY64: Haken „Nextcloud: /.well-known/caldav und carddav weiterleiten“ unter Erweitert (#101).
- PROXY64: Locations eingeklappt mit „+ Location hinzufügen“ (#78); Eingabe der Ländersperre schlägt nach jedem Komma Länder vor und zeigt Ländernamen (#54).

## 1.5.9 – 2026-11-13

- Oberfläche: Neues Design als Standard – Seitenleiste mit Gruppen (Übersicht, Module, System), Orange als Akzent, Schriften Inter und JetBrains Mono, Hell und Dunkel gleichwertig (Entwurf aus der Community). Das bisherige Aussehen bleibt unter Einstellungen → Darstellung → Design → „Klassisch“ wählbar.
- Healthchecks: Das Bild der leeren Check-Liste läuft auf dem Handy nicht mehr über den Rand.
- Monitor64: Neuer Zugang UniFi (API der Network Application, API-Schlüssel oder Nur-Lese-Admin) – Geräte, Ports mit PoE, Internetverbindung, Clients, Alarme, Updates.
- Monitor64: Neuer Zugang MikroTik (RouterOS ab 7, REST-API, nur lesend) – System, Sensoren, Schnittstellen, WLAN-Clients, BGP/OSPF, Update-Stand.
- Monitor64: Platten zeigen auf Knopfdruck alle SMART-Werte als Dialog (Attribut-Tabelle bzw. NVMe-/SAS-Werte, Modell, Seriennummer, Firmware) – vollständig mit Agent 0.1.4, per SSH und über Proxmox VE/PBS.

## 1.5.8 – 2026-11-13

- PROXY64: Vom Besucher abgebrochene Anfragen zählen als 499 statt als Fehler 5xx (#120); der Asset-Cache legt Antworten auf Anfragen mit Cookies nur noch ab, wenn das Ziel sie ausdrücklich als öffentlich kennzeichnet.
- Honeypot64: Die eingestellte Startseite der Web-Falle gilt auch für Anfragen ohne passenden Proxy-Host.
- DNS64: MAC-Adressen auch ohne MAC-Gruppe (#79); Sortierung nach Zeit in Abfrage-Log, Geräten und Blocklisten (#80, #123); Hinweis „Ports nicht veröffentlicht“ nennt die Host-Firewall.
- Healthchecks: Meldungen der Module erreichen auch Portal-Kanäle wie Discord, Webhook oder die IPv64 App (#95, #127); Statusseiten ohne Störungen, die ganz in einer Wartung lagen (#75); Tags der Monitor64-Hosts im Filter der Statusseiten (#102); Wartungsfenster gelten auch für Meldungen der ipv64-Server im Hybrid-Modus (#129).
- Oberfläche: Bei Farbschema „System“ blitzt beim Laden keine helle Seite mehr auf (#124); Modul-Logos im Dashboard führen zum Modul (#110); Platzhalter in Eingabefeldern sind blasser und kursiv.
- Anmeldung: Ersteinrichtung, Zwei-Faktor-Codes und Wiederherstellungscodes sind gegen gleichzeitige Anfragen abgesichert; ein Einmalcode gilt nur noch einmal, und das Limit für Fehlversuche greift auch beim zweiten Faktor zuverlässig.
- Image: Go 1.27.4 (Sicherheitskorrektur in net/http), go-jose 4.1.6.
- Start: Mit `user: "0:0"` bleibt der Zugriff auf den Docker-Socket nach dem Wechsel zum Benutzer 65532 erhalten (#121).
- Monitor64: Fehler behoben – „Abweichung speichern“ unter Schwellen (#107), stehenbleibende Warnung bei „GB frei“ (#109), leere SNMP-Tabelle als fehlgeschlagene Teilabfrage (#98), zweite Platte am gleichen USB-Adapter fehlte (#84), Kategorie „Proxmox“ bei Unraid-VMs (#87); ein geändertes Zertifikat (z. B. FRITZ!Box) lässt sich beim Test neu übernehmen (#121).
- Monitor64: Der Hinweis zum Proxmox-Token erklärt die Privilegientrennung – mit ihr (Standard in der Oberfläche) braucht auch das Token selbst die Rolle PVEAuditor.
- Monitor64: „Bearbeiten“ als eigener Knopf auf der Host-Seite (#126); Höchstalter der Backups beim Proxmox Backup Server einstellbar; „Verbindung testen“ zeigt die verbundene Adresse und die Art des Hostschlüssels; im Docker-Bridge-Netz nennt der SSH-Assistent bei `from=` nicht mehr die Adresse des Containers.
- Monitor64-Agent 0.1.3: Dateisysteme nicht mehr alle „nur lesbar“ (#97), Start auf UGREEN-NAS/UGOS (#96), automatisches Update unter SELinux (#100).

## 1.5.7 – 2026-11-12

- Start: Host-Ordner als `/data` ohne Rechte-Ärger (Synology, UGREEN …) – mit `user: "0:0"` übergibt Node64 den Ordner dem Benutzer 65532 und läuft danach nicht als root weiter (anderer Benutzer über `NODE64_UID`/`NODE64_GID`); ist `/data` nicht beschreibbar, nennt die Meldung Besitzer und Abhilfe.

## 1.5.6 – 2026-11-11

- Monitor64: Neuer Zugang FRITZ!Box (TR-064) – Internetverbindung, DSL-Werte, Durchsatz, FRITZ!OS-Update.

## 1.5.5 – 2026-11-11

- Monitor64: Raspberry Pi – die Stromversorgung wird jetzt über `vcgencmd` bzw. den Alarm des Kernels gelesen; die bisherige Abfrage schrieb auf dem Pi eine Warnung ins Kernel-Log und lief auf Raspberry Pi OS 13 ins Leere (Agent 0.1.2).

## 1.5.4 – 2026-11-11

- Monitor64: Neuer Zugang Proxmox Mail Gateway – Dienste, Mail-Warteschlange (mit Schwelle), Durchsatz, Quarantäne, ClamAV-Signaturen, Cluster und Updates; Anmeldung mit einem Benutzer der Rolle „Auditor“.
- Monitor64: Neuer Zugang mailcow – Container, Mail-Speicher, Mail-Warteschlange und Quarantäne über die mailcow-API (Nur-Lese-Schlüssel).
- Monitor64: Inodes werden beim Dateisystem mit überwacht (eigene Schwelle, Warnung ab 80 %, kritisch ab 90 %).
- Monitor64: Btrfs – fehlende Geräte und Gerätefehler je Dateisystem; ZFS – Fragmentierung des Pools.
- Monitor64: Raspberry Pi – eigene Kachel, Dienst „Stromversorgung“ (Unterspannung, Drosselung); der Agent (0.1.1) läuft jetzt auch auf Pi Zero und Pi 1.
- Monitor64-Agent 0.1.1: Fehlversuche vor der Anmeldung zählen auch je IPv6-/48 (ein Angreifer mit vielen /64 hält nicht mehr alle Plätze); Agents aktualisieren sich automatisch.

## 1.5.3 – 2026-11-11

- Monitor64: Hängende Zugänge melden „nicht erreichbar“ statt still auf OK zu bleiben; ausdrücklich gewählte Standardkanäle bekommen alle Meldungen; Erinnerung für nicht erreichbare Hosts; nach einem Neustart kein „unbekannt“ bei Push-Hosts; Pausieren sofort sichtbar; Prometheus-Label `service` mit Namen; Cluster-Abgleich robuster (Quittierungen, Verlauf, Zuständigkeit, Schlüssel).
- Monitor64: Sicherheit – neues Ziel eines Zugangs verlangt das Geheimnis neu; Push-Token nicht mehr im Klartext im Export; Grenzen für Agent-Berichte; SNMP-Traps je Absender; PVE/PBS mit IPv6-Zone; Podman-CPU auf 2 Kernen; mehrere Korrekturen der Oberfläche (Assistent, Probleme, Dialoge); schneller (ETag, Indizes).
- Monitor64: Karte im Dashboard; Probleme stehen unter „Letzte Störungen“ zusammen mit den Healthchecks.
- Monitor64: Host-Seite und Listenansicht auf Tablet und Smartphone gut lesbar (Dienste-Tabelle passt auf den Bildschirm).
- Monitor64: IPv6 durchgängig – Host-Adresse auch als `[2001:db8::1]:2222`, IPv6 ohne Klammern beim Prometheus-Exporter und bei Docker (`tcp://`, `ssh://`), Link-Local-Adressen mit Zone (`fe80::1%eth0`) auch bei Proxmox VE, PBS, TrueNAS, Unraid und Server-BMC.
- PROXY64: Bei abgeschalteter Erreichbarkeitsprüfung bleibt der Host nicht mehr rot („nicht erreichbar“) in der Übersicht stehen; Healthchecks aufs Ziel gehen trotzdem.
- PROXY64: Sicherheit – Location-Zugriffslisten nicht mehr per `/%5Cadmin` umgehbar (IIS/Windows-Ziele); Kopfzeilen des Hosts überschreiben auf Seiten der Node nichts mehr (no-store, X-Frame-Options, Anmeldung); gRPC-Kopf hebelt die Begrenzung ans Ziel nicht mehr aus.
- PROXY64: `;jsessionid=`-Adressen (Tomcat/Jetty) gehen wieder; Upgrades außer WebSocket (kubectl, Docker-API) im automatischen Protokoll; 1xx nicht mehr als Status im Log; Traefik-Kopfzeilen folgen Label-Änderungen.
- DNS64: Sicherheit – DHCP vergibt keine Gerätenamen von Zonen mehr (gefälschte MAC), DECLINE nur für die eigene Adresse, RA-Liste begrenzt; DHCP verteilt die Node nur als DNS, wenn DNS64 läuft, und übernimmt geänderte Einstellungen sofort; neue Schnittstellen und Adressen ohne Neustart; Cluster ohne doppelte Vergaben bei getrennter Verbindung; keine eigenen RAs neben radvd/odhcpd.
- Healthchecks: Statusseiten-Editor – nach Sortieren der Liste entfernte „entfernen“ den falschen Eintrag.
- Healthchecks: Im Cluster mit älteren Nodes löscht das Update keine Docker-/Proxmox-Checks mehr auf den älteren Nodes.
- Benachrichtigungen: Im Protokoll führen Monitor64-Meldungen zum Host (bisher ins Leere).
- Anmeldung per SSO: geänderte eigene CAs gelten sofort auch für die Schlüssel des Anbieters (JWKS); keine offenen Verbindungen je Anmeldung mehr.

## 1.5.2 – 2026-11-11

- Monitor64: PBS-Befehle im Assistenten vergeben `Audit` auch an den Benutzer.
- Monitor64: eigenes Logo.
- Monitor64: Knöpfe „alle“/„keine“ bei neuen Diensten; Container auch mit Podman überwachen (Docker-kompatible API über `podman.socket`).
- Monitor64: SNMP-Ports von MikroTik-Switches und -Routern (RouterOS, z. B. CRS305) erscheinen jetzt.
- PROXY64: Erreichbarkeitsprüfung je Host abschaltbar (Ziele ohne Weboberfläche); Ländersperre mit Kürzel `EU` und Vorschlägen auch nach dem ersten Land (#54).
- Healthchecks: gestörte Messpunkte sind zusätzlich gestreift – auch bei Rot-Grün-Schwäche von OK unterscheidbar.
- Statusseiten: Healthchecks und Monitor64-Systeme als getrennte Abschnitte („Dienste“, „Systeme“), auch im Editor.
- Zertifikate: Let's-Encrypt-Zertifikate wahlweise mit RSA-Schlüssel (RSA 2048) – z. B. für ältere Geräte wie Synology DSM 6, die kein ECDSA importieren (#62).
- Anmeldung per SSO: Die Node vertraut beim SSO-Anbieter auch ihren eigenen CAs – z. B. authentik mit einem Zertifikat der eigenen CA (bisher „Der SSO-Anbieter ist nicht erreichbar …“).
- Honeypot64: Live-Karte mit Schalter „nur neue Angriffe“ (#51).
- KI-Schnittstelle (MCP): Monitor64 als eigener Bereich mit vier lesenden Werkzeugen – Übersicht, Host mit Diensten und Messwerten, Probleme, Wartungen.
- KI-Schnittstelle (MCP): weitere lesende Werkzeuge für DNS64-DHCP (Vergaben, feste Adressen, fremde DHCP-Server), Statusseiten (Zustand je Eintrag) und den Cluster.
- API: Monitor64 in der API-Doku (OpenAPI, Seite API) – alle Endpunkte unter `/api/monitor64/…` mit Anfragen und Antworten.
- Dashboard zeigt einen Hinweis, wenn eine neue Version verfügbar ist.

## 1.5.1 – 2026-11-10

- PROXY64: Zugriffslisten und Sperren einer Location lassen sich nicht mehr über Schreibvarianten des Pfads umgehen (`/SECURE`, `/secure.`, `/secure%20` …) – wichtig bei Zielen wie IIS oder Windows.
- Monitor64: In der Listenansicht der Übersicht stehen die Hosts nach Gruppen zusammen; ein Klick auf eine Spalte sortiert innerhalb jeder Gruppe, und die Sortierung bleibt beim automatischen Auffrischen erhalten.

## 1.5.0 – 2026-11-10

- **Monitor64 (neues Modul, standardmäßig aus):** Systeme überwachen mit Schwellen und Verlauf – Linux, Windows und FreeBSD über den Monitor64-Agent (auch hinter NAT im Push-Betrieb, mit Symbol in der Windows-Taskleiste und automatischen Updates), Linux ohne Agent per SSH, Proxmox VE, Proxmox Backup Server, Docker, TrueNAS, Unraid, Server-BMC (Redfish), USV (NUT), Prometheus-Exporter und SNMP-Geräte samt Traps. Dienste werden erkannt und nie automatisch übernommen; Schwellen in drei Stufen, Probleme mit Ablauf und Quittieren, Wartungsfenster, Benachrichtigung über die Kanäle der Node, Einträge auf den Statusseiten, Prometheus-Export. Im Cluster überwacht je Host eine Node, eine Ersatz-Node übernimmt bei Ausfall. Einschalten unter Einstellungen → Module.
- Healthchecks: **Achtung:** Proxmox VE und Docker sind ins Modul Monitor64 umgezogen. Beim Update werden die bisherigen Proxmox-/Docker-Checks und -Systeme samt Daten gelöscht (auch bei ipv64 und im Cluster) und nicht übernommen – bitte in Monitor64 neu einrichten.
- Healthchecks: Ein dauerhaft gestörter Online-Check verbraucht das Tageskontingent nicht mehr im 20-Sekunden-Takt – bei bestätigter Störung gilt wieder das normale Intervall.
- DNS64: Blocklisten über 64 MB werden sichtbar gekürzt (Hinweis an der Liste) statt still abgeschnitten.
- DNS64: Geräteprofile für Apple (`.mobileconfig`) lassen sich auf macOS und iOS installieren (#60).
- Zertifikate: Eigene Zertifikate als PKCS#12 (`.p12`/`.pfx`) lassen sich zuverlässig hochladen – bisher scheiterte etwa jede fünfzigste Datei mit „data truncated“.
- Zertifikate: Bei Domains von ipv64 (und anderen Anbietern) prüft die Node den TXT-Eintrag wieder bei den richtigen Nameservern, auch wenn der Container eine Suchdomain mit Wildcard-CNAME hat (z. B. eigene Domain bei Cloudflare) – bisher scheiterte die Ausstellung mit „not visible on … ns.cloudflare.com“. Gleiche Korrektur für DynDNS und den DNS-Healthcheck.
- PROXY64: Sicherheits-Header aus „Erweitert“ und HSTS gelten für jede Antwort des Hosts, auch Sperr-, Fehler- und Anmeldeseiten; headers-Middlewares aus Traefik-Labels werden übernommen.
- DNS64: DHCP-Server als eigener Menüpunkt (opt-in, Standard aus, ohne Einschalten kein Port) – Netze je Schnittstelle/VLAN, feste Adressen, Probelauf, Erkennung fremder DHCP-Server, ARP-Prüfung, PXE/Netboot; nur mit Host-Netz oder macvlan (#59).
- DNS64 DHCP: Kennzahlen in Prometheus (Belegung je Netz, Anfragen, Ergebnisse, fremde DHCP-Server).
- DNS64: IPv6-DNS per Router Advertisement (opt-in, auf der DHCP-Seite) – die Node kündigt sich als DNS-Server an, auch für Android; Adressen kommen weiter vom Router. Dazu eine Anzeige der Router im Netz mit Hinweis, wenn der Router einen anderen DNS-Server nennt (#59).
- DNS64 DHCP: Geräte bekommen Namen wie `laptop.home.lan`, feste Adressen gleich in eine Gerätegruppe, Netze hinter einem DHCP-Relay, Abgleich im Cluster (Netze, feste Adressen, Vergaben) und Reserve-Node, die nur einspringt, wenn die Haupt-Node wirklich weg ist (#59).
- PROXY64: Weiterleitung bei verweigertem Zugriff je Location – wer von der Zugriffsliste abgewiesen wird, landet mit 302 auf einer einstellbaren Adresse statt auf der Fehlerseite (z. B. Vaultwarden `/admin` nur aus dem LAN); Anmeldungen bleiben unverändert (#55).
- DNS64: Block- und Freigabe-Listen verstehen AdGuard-Regeln mit einem Strich – `@@|name^` nimmt genau diesen Namen aus, `|name^` sperrt genau ihn (bisher still ignoriert).
- Zertifikate: Wildcards wie `*.lab.domain.tld` bei Cloudflare und anderen DNS-Anbietern klappen auch, wenn ein Wildcard-CNAME alle Subdomains nach Hause zeigt (z. B. auf eine DynDNS-Domain).
- PROXY64: HTTP/2 zum Ziel – automatisch bei https-Zielen, h2c für gRPC (z. B. NetBird), Nur HTTP/1.1 als Ausweg (#53). **Achtung:** https-Ziele, die HTTP/2 anbieten, bekommen jetzt HTTP/2; bei Problemen mit NTLM/Exchange den Host unter Erweitert auf „Nur HTTP/1.1“ stellen.
- PROXY64: PROXY-Protokoll zum Ziel (v1/v2) für „TLS durchreichen“ und TCP-Streams, auch über CDN64 – das Ziel sieht die echte Besucher-Adresse, z. B. mailcow (Postfix/Dovecot) oder ein weiterer Reverse Proxy (#52).
- PROXY64: Weiterleitungen beim Pfad beim Ziel und die Rücksprung-Adresse der Zugriffslisten-Anmeldung führen nicht mehr auf fremde Seiten (gefunden von CodeQL/gosec, #27).

## 1.4.0 – 2026-11-08

- DNS64: Mehrere Blocklisten auf einmal und die eigene Sperrliste als Textfeld (#19); Freigabe-Listen aus dem Netz, die jede Blockliste schlagen.
- DNS64: Dienste per Klick sperren – rund 40 Dienste wie TikTok, YouTube, Discord oder ChatGPT, je Gruppe und im Zeitplan (#19).
- DNS64: Bezeichnung und Tags je Gerät in Gruppen, mit Filter und Suche (#24).
- DNS64: Eigene Einträge aus Docker-Labels (`node64.dns.name`), folgen Adressänderungen und verschwinden mit dem Container (#18).
- DNS64: Eigene Sperrliste und Freigabe-Import verstehen hosts-Zeilen; höchstens 64 eingeschaltete Blocklisten, darüber gibt es eine Meldung.
- DNS64: Abfrage-Log zeigt bei eigenen Einträgen die Antwort bzw. NODATA (#50); Client-Namen kommen aus Gruppe, dann eigenen PTR-/A-Einträgen, dann vom Router (#49).
- PROXY64: Pfad beim Ziel (#43), Locations können sperren oder fest antworten, „nur Locations erlauben“ (#11), „Erweitert“ je Location.
- PROXY64: Eigene Fehlerseite je Host, optional auch für 5xx des Ziels (#38); Zugriffslisten mit `allow self` und DNS-Namen (#32); Wartungs- und Fehlerseite kommen in CDN64 Modus 2 an; Tabellen im Dark Mode lesbar.
- Healthchecks: Gerät aus DNS64 als Check übernehmen (#20); Statusseiten mit 24 h, 7, 30, 60 oder 90 Tagen.
- Zertifikate: 8 weitere DNS-Anbieter, u. a. LuaDNS, hosting.de, Netlify – jetzt 35 (#39).
- Honeypot64: Web-Profil FortiGate (SSL-VPN), Standard auf Port 10443 (#36).
- Sicherheit: aktualisierte Abhängigkeiten und Go 1.27.3 (Schwachstellen in klauspost/compress, crypto/x509 und go-pkcs12 behoben); Sicherheitsprüfungen im Build mit govulncheck, gosec, CodeQL und Trivy (#27).

## 1.3.0 – 2026-11-08

- PROXY64: Block Common Exploits sperrt keine Anmeldungen mehr – OAuth/OIDC (Home Assistant, Keycloak, Authelia, Nextcloud) und WebDAV gehen durch, echte Angriffe werden weiter geblockt; Adressen der Freigabeliste sind ausgenommen.
- PROXY64: Hinter einem anderen Proxy (z. B. Traefik, HAProxy) kommt die echte Besucher-Adresse per PROXY protocol v1/v2 an – nur von eingetragenen Adressen.
- Anmeldung: SSO nimmt ID-Tokens mit allen Signaturverfahren an, die der Anbieter nennt – RSA, EC, EdDSA und HS256 mit dem Client-Secret (z. B. Authentik ohne Signing Key) (#46).
- Zertifikate: Wildcards wie `*.sub.domain.tld` bei Cloudflare und anderen DNS-Anbietern klappen auch mit eigener interner Zone für die Subdomain (Split-DNS) – die Zone beim Anbieter wird über öffentliche Resolver bestimmt (#45).
- Healthchecks: Weist das Ziel-Netz eine Verbindung ab (z. B. keine IPv6-Freigabe im Router), sagt die Meldung das jetzt statt nur „permission denied“. Der Tooltip einer roten Pille flackert nicht mehr.

## 1.2.0 – 2026-11-08

- PROXY64: Der CDN64-Selbsttest zeigt je Server Laufzeit und Paketverlust deiner Leitung und warnt ab 0,5 %, dass die Leitung den Download über CDN64 bremst; die Node meldet die Werte an die CDN64-Server.
- DNS64: Keine falsche Warnung mehr über fehlende Portfreigaben (`-p`) bei Docker mit Macvlan oder IPvlan, z. B. Unraid `br0`/`bond0` (#23, danke an @sangandi).
- DNS64: Im Modus „der Reihe nach“ wird ein ausgefallener Upstream übersprungen statt bei jeder Anfrage erneut gefragt und im Hintergrund wieder aufgenommen; REFUSED führt zum nächsten Upstream (#37).
- PROXY64: Im Wartungsmodus greift die Zugriffsliste jetzt vor der Wartungsseite – eigenes HTML ist nicht mehr ohne Anmeldung abrufbar (#33).
- Anmeldung: SSO-Konto (z. B. Authentik, Pocket ID) verknüpfen funktioniert wieder in Chrome und Safari – der Browser blockierte die Weiterleitung zum Anbieter (Content Security Policy `form-action`, #40, #41).
- MCP und API-Keys: Neuladen der Seite nach dem Anlegen legt keinen weiteren Schlüssel mehr an (#44).
- Benachrichtigungen: Beim Anlegen eines E-Mail- oder SMS-Kanals über ipv64 kommt der Bestätigungscode gleich von selbst; „Code erneut senden“ holt bei Bedarf einen neuen. Der Code gilt nur noch für genau diesen Kanal und diese Adresse bzw. Nummer.
- Zertifikate: DNS-01 bei anderen DNS-Anbietern wartet so lange, wie der Anbieter braucht (mindestens 10 Minuten, z. B. netcup und IONOS 15, Gandi 20); Domain und Wildcard scheitern nicht mehr am festen 20-Minuten-Limit. Zeigt `_acme-challenge` per CNAME auf eine andere Zone, prüft Node64 das Ziel. Beim Warten steht jede Minute der Stand im Log, ein Zeitlimit nennt den Schritt.

## 1.1.0 – 2026-11-07

- DNS64: mDNS-Brücke – Namen wie drucker.local und Gerätenamen aus dem eigenen Netz kommen per mDNS, auch für Geräte im VPN und in anderen Netzen (Schalter in den Einstellungen, Standard aus). Mit dem Schalter erkennt DNS64 auch eine eigene Endung des Routers.
- PROXY64: Der Knopf für Server und Verbindungen von CDN64 öffnet seinen Dialog jetzt auch unter Statusseiten und Weiterleitungen.
- Lokale API: Alles, was die Oberfläche kann, geht jetzt auch über die API – u. a. CDN64-Schutz, CDN64-Server und Verbindungen, lokales DNS und Docker-Abgleich (PROXY64), „Alle als Check“, Docker-Verbindungstest und SSH-Schlüssel (Healthchecks), dynamische Zonen mit TSIG (DNS64), bevorzugte Node (DynDNS), Frühwarnung und Köder-Zertifikat (Honeypot64), DNS-Prüfung (Zertifikate), Update-Einstellungen, MCP, Benutzer, E-Mail/SMS über ipv64 und Verknüpfen per Code. Anmeldewege (Passwort, 2FA, Passkeys, SSO, Forward-Auth) bleiben bewusst in der Oberfläche.
- PROXY64: Ändern der Freigabeliste über die API schaltet die Blocklisten nicht mehr aus; fehlende Felder bleiben unverändert.
- PROXY64: Schnellerer Upload über HTTP/3 in CDN64 Modus 1 – Besucher-Pakete gehen als QUIC-Datagramme durch den Tunnel, ein verlorenes Paket hält die anderen nicht mehr auf (mit CDN64-Servern ab cdn64-edge 0.21.0).

## 1.0.1 – 2026-11-05

- Zertifikate: neuer DNS-Anbieter do.de (API-Token), jetzt 27 Anbieter.
- Cluster: Die Schalter „Was wird abgeglichen“ gelten jetzt für den ganzen Cluster – ein- oder ausschalten auf einer Node übernehmen alle anderen automatisch, eine neue Node übernimmt die Schalter der Node, bei der sie beitritt (die anderen Mitglieder behalten ihre).
- Cluster: Änderungen (z. B. Benachrichtigungskanäle) kommen schneller bei den anderen Nodes an; ein Anstoß während eines laufenden Abgleichs ging bisher bis zur nächsten Runde verloren.
- Updates: Nach einem Update zeigen Seite und API die eben installierte Version nicht mehr als „neu verfügbar“. „Jetzt installieren“ lädt im Hintergrund (kein Abbruch nach 60 s hinter einem Reverse Proxy), ein Fehler steht danach in den Einstellungen und im Log. Neu beim Kanal: „Automatisch“ (folgt der laufenden Version). Der Kanal „Release-Candidate“, der aus der Alpha-Zeit ungewollt gespeichert war, gilt auf stabilen Versionen nicht mehr.
- Healthchecks: Fehler beim eigenen SMTP-Server nennen Server und Schritt („timeout“ statt „context deadline exceeded“) und geben einen Hinweis bei gesperrtem Port, Port 465 ohne TLS bzw. TLS gegen einen Server ohne TLS.

## 1.0.0 – 2026-11-04

- Erste stabile Version: Node64 ist öffentlich. Ab jetzt keine alpha/beta mehr, neue Versionen kommen als Release-Candidate und danach stabil.
- Updates: Der Kanal „Vorschau (alpha/beta)“ heißt jetzt „Release-Candidate“. Das Image-Tag `latest` zeigt nur noch auf stabile Versionen, Release-Candidates bekommen `rc`.

## 0.12.0-alpha.39.1 – 2026-11-03

- Healthchecks: Anleitung für Proxmox Backup Server nennt die Rolle Audit für Benutzer und Token (nur einer reicht nicht).

## 0.12.0-alpha.39 – 2026-11-03

- Healthchecks: Ist ipv64 kurz nicht erreichbar, behalten Online-Checks den letzten Zustand mit Hinweis (!) statt „Nicht überwacht“.
- PROXY64: CDN64-Server und Verbindungen je Proxy-Host statt je Tunnel wählbar (Business und Company, Knopf in der Spalte CDN64).

## 0.12.0-alpha.38.1 – 2026-11-03

- Healthchecks: E-Mail-, SMS- und App-Kanäle des ipv64-Accounts sind auch ohne Healthchecks-Sync in der Alarmierung eines Checks wählbar.

## 0.12.0-alpha.38 – 2026-11-03

- Healthchecks: Proxmox-Nodes in Wartung („Offline ist richtig“) machen das System nicht mehr „teilweise gestört“; die Bestätigung lässt sich per Knopf zurücknehmen.
- Oberfläche: Links mit Schrägstrich am Ende (z. B. aus einer Benachrichtigung) führen auf die Seite statt auf „nicht gefunden“.
- DNS64: Top-Listen der Übersicht als ganze Liste mit Seiten, Suche und Sortierung (Knopf „Alle“ in den Karten).
- Oberfläche: Tabellen lassen sich per Klick auf die Spaltenüberschrift sortieren (Pfeil zeigt die Richtung).
- Cluster: Ein Eintrag, den eine Node nicht lesen kann, hält den Abgleich der übrigen Einträge nicht mehr an.
- Healthchecks: Pausierte Online-Checks, etwa eine frische Kopie, stehen als „Pausiert“ statt „Wartet“ da.
- v64 Blocklist: Eine Adresse wird erst ab drei unabhängigen Accounts gelistet, für jede Art von Angriff (vorher
  reichten bei wenigen Accounts zwei mit Anmeldeversuchen); ab 151 meldenden Accounts 2 % ohne Sprung.
- v64 Blocklist: Ein Sensor, der anonym und mit Key gemeldet hat, zählt nicht mehr doppelt; Forschungs-Scanner gelten in der
  IP-Auskunft nicht mehr als gelistet.

## 0.12.0-alpha.37 – 2026-11-02

- Oberfläche: Healthchecks, Honeypot64 und PROXY64 zeigen ihre eigenen Logos (Menü, Dashboard, Seitenköpfe), hell und
  dunkel.
- PROXY64: Business und Company wählen in der Spalte CDN64 je Tunnel, über wie viele CDN64-Server er läuft und mit
  wie vielen Verbindungen je Server; Änderungen laufen ohne Unterbrechung der bleibenden Verbindungen.
- PROXY64: Ein Failover der CDN64-Server ist sichtbar: Dashboard, Spalte CDN64 („srv08 → srv09“) und Log.
- PROXY64: Lastausgleich der CDN64-Server ohne Unterbrechung; das Log nennt den Umzug.
- PROXY64: Knöpfe der Spalte CDN64 zeigen beim Speichern einen Spinner; die Spalte selbst zeigt einen Spinner, bis alle
  Verbindungen zu den CDN64-Servern stehen.
- PROXY64: Ändert sich die Liste der CDN64-Server, laufen die Tunnel zu den bleibenden Servern ohne Unterbrechung
  weiter.
- Oberfläche: Hinweistexte deutlich kürzer (Einzelheiten stehen in der Doku); die API-Seite zeigt statt der langen
  Beschreibung einen kurzen Satz, Details der Endpunkte als Tooltip.
- Honeypot64: An ipv64 melden geht jetzt auch ohne API-Key – anonym, ohne Account; ohne Key nur, wenn ausdrücklich
  eingeschaltet.

## 0.12.0-alpha.36 – 2026-10-30

- Honeypot64: Neue Fallen für ADB, Modbus, Siemens S7 und BACnet (nur lesen, Antwort nie größer als die Anfrage).
- Benachrichtigungen: SecNtfy heißt jetzt „IPv64 App“; nur noch der Geräte-Token wird eingetragen, der Server ist fest.
- Healthchecks: Eigene Kanäle für eine einzelne VM, einen Container oder Node werden wieder gespeichert, auch wenn das
  Feld noch auf „erben“ stand.
- Honeypot64: Fallen können „verwundbar wirken“ und zeigen dann ältere, bekannt verwundbare Versionen (z. B. Apache
  2.4.49, OpenSSH 8.2p1); zieht mehr gezielte Angriffe an.
- Healthchecks: Bei Proxmox VE lässt sich auch ein Node als „offline ist richtig“ markieren (Wartung); wieder online,
  wird er wieder normal überwacht.
- Healthchecks: Bei Proxmox VE und Docker nimmt ein Knopf alle Gäste bzw. Container eines Systems auf einmal als
  Check auf.
- PROXY64: Mit Log-Level Debug steht im Zugriffs-Log alles ungebremst – auch Hosts ohne Einzel-Log, unbekannte
  Namen, TLS-Fehler und Stream-Verbindungen.
- Honeypot64: Zugriffe von der eigenen öffentlichen IP werden nicht mehr gemeldet; eigenes Ausprobieren landet so
  nicht mehr in den Ranglisten oder der JA4-Liste.

## 0.12.0-alpha.35 – 2026-10-30

- Healthchecks: Proxmox- und Docker-Checks lassen sich beim Bearbeiten von Hand einer anderen Untergruppe zuordnen,
  z. B. wenn zwei Proxmox-Cluster gleich heißen.

## 0.12.0-alpha.34 – 2026-10-30

- IPv6: Durchgehende Prüfung auf gleiche Behandlung von IPv4 und IPv6. Sperren und Limits zählen IPv6 je /64
  (Honeypot-Sperren in PROXY64, Passwortsperre der Statusseiten, Honeypot-Sensoren SIP/SNMP); IPv4-gemappte Netze
  (`::ffff:…/N`) in Sperr-, Freigabe- und Zugriffslisten greifen jetzt; X-Forwarded-For mit `[IPv6]:Port` wird erkannt.
- PROXY64: Bei voller Adresstabelle zählt der DoS-Schutz gröber statt ohne Limit; Heimnetz-Geräte mit globaler
  IPv6-Adresse gelten als Heimnetz; Docker-Container in reinen IPv6-Netzen sind erreichbar.
- Healthchecks: IPv6-Adressen ohne Klammern bei Proxmox VE/PBS, Docker und HTTP-Checks werden richtig erkannt;
  Namen wie `fcbayern.com` gelten nicht mehr als privates Ziel, `::ffff:10.0.0.1` und ähnliche dagegen schon.
- DNS64: Upstreams mit Link-Local-Adresse (`fe80::1%eth0`), Geräte-Einrichtung über eine IPv6-Adresse, PTR für das
  eigene IPv6-Netz und AAAA-Einträge verbessert; Hinweis, wenn eine feste Bind-Adresse nur IPv4 oder IPv6 abdeckt.
- DynDNS: Eine feste IPv6-Adresse in anderer Schreibweise (z. B. Großbuchstaben) löst keine unnötigen Updates mehr aus.
- Honeypot64: Der eigene Standort wird ohne IPv4 über IPv6 ermittelt.
- v64 Blocklist: IPv6 wird je /64 bewertet und gelistet; ein Adresswechsel im eigenen Netz entgeht der Liste nicht.

## 0.12.0-alpha.33 – 2026-10-30

- PROXY64: Neuer Reiter „Sicherheit“ für Blocklisten, DoS-Schutz und Honeypot64. Unter „Zugriffslisten“ gibt es
  jetzt eine Freigabeliste und eine eigene Sperrliste für alle Namen; Sperren des Honeypots lassen sich dort
  aufheben oder dauerhaft freigeben. Die Sperrliste gilt auch auf den CDN64-Servern.
- Healthchecks: Proxmox VE und Docker zeigen in der Übersicht ein kleines Badge, wenn es eine neuere Version gibt
  (nur Hinweis, keine Meldung).
- Healthchecks: Proxmox Backup Server überwachen – Host-System wie ein Proxmox-Node, dazu Datastores (Belegung,
  geschätzt voll), Backups und fehlgeschlagene Tasks zur Information.
- Healthchecks: Proxmox Backup Server – Alarm, wenn ein Datastore voll wird („belegt ab“, Standard 90 %) bzw.
  laut Schätzung bald voll ist („voll in weniger als … Tagen“, Standard aus).
- Healthchecks: Proxmox VE zeigt alle Speicher (lokale je Node, gemeinsame einmal) mit Belegung und meldet volle
  Speicher („Speicher belegt ab“, Standard 90 %).

## 0.12.0-alpha.32 – 2026-10-29

- Cluster: Beim Koppeln gewinnt kein veralteter API-Key mehr gegen einen neueren im Cluster, und ein Entfernen des
  Keys erreicht auch Mitglieder, die beim Koppeln einer neuen Node gerade nicht erreichbar waren. Abgelehnte Einträge
  werden mit wachsendem Abstand (bis 6 h) erneut versucht und gehen bei einem Abbruch des Abholens nicht mehr verloren.
- PROXY64: Bandbreite je Proxy-Host, „TLS durchreichen“ und Stream – Download und Upload in Mbit/s begrenzen (Standard unbegrenzt),
  darüber wird gebremst statt getrennt.
- PROXY64: Streams in einer Tabelle – Namen nur für Streams mit CDN64-Stand und ihren Ports zusammen.
- Zertifikate: Domain und Wildcard über DuckDNS, Hurricane Electric oder RFC2136 klappen wieder (diese Anbieter
  halten nur einen TXT-Wert und werden wieder nacheinander geprüft). Die DNS-01-Prüfung verlangt auch über
  öffentliche Resolver mehrere stabile Runden, und ein Wert, der kurz vor der Frist stabil wird, gilt noch.
- Healthchecks/Cluster: Nodes ohne eigene Verknüpfung prüfen bei Online- und Hybrid-Checks die Grenzen des Accounts
  und reichen Pushes direkt an ipv64 weiter; die zuständige weiterreichende Node wird überall gleich bestimmt.
- API-Log: Check-Tokens im Pfad werden gekürzt.
- Healthchecks: Nach einer Änderung von Ruhezeiten, Grenzen oder Name an einer verknüpften Node blieb ihr Stand bis
  zum Neuverbinden stehen; einmaliger voller Abgleich nach dem Update.

## 0.12.0-alpha.31 – 2026-10-29

- Datenbank: Vor Migrationen bleiben die letzten drei Backups liegen statt fünf (spart je Node mehrere Hundert MB).
- PROXY64: Namen nur für Streams – ein Stream (TCP/UDP) geht über CDN64 ins Internet, ohne Proxy-Host und ohne Ziel;
  unter dem Namen antwortet weder HTTP noch HTTPS.
- Sicherheit: Datenbanken (Node, DNS64-Abfrageprotokoll, PROXY64-Statistik) und ihre Backups sind nur noch für den
  Node-Benutzer lesbar (vorher 0644, auf dem Host für jeden Benutzer lesbar); bestehende Dateien werden beim Start
  angepasst.
- Zertifikate: Domain und Wildcard zusammen (`example.ipv64.de` + `*.example.ipv64.de`) über DNS-01 scheiterten an
  Let's Encrypt („Incorrect TXT record“); beide Prüfwerte werden jetzt gleichzeitig gesetzt, und Node64 wartet, bis
  alle Nameserver den Wert mehrmals hintereinander liefern (die ipv64-Nameserver liefern kurz nach dem Anlegen
  abwechselnd alt und neu).
- Healthchecks: Eine Änderung aus dem Portal, die gleichzeitig mit einer Änderung an der Node entstand, ging auf der
  Node verloren; sie kommt jetzt an (braucht auch die neuen hubs).
- Healthchecks/Cluster: Änderungen einer nicht verknüpften Node aus der Zeit außerhalb des Clusters kommen nach dem
  Wiederkoppeln sofort ins Portal (vorher erst nach einem Neustart).
- Einstellungen → Logging: „API-Anfragen protokollieren“ (Opt-in: aus, nur per API-Key oder alle). Jede Anfrage an
  /api/ steht dann als Zeile im Log mit Methode, Pfad, Status, Dauer, IP, Benutzer und Name des API-Keys – ohne
  Inhalte, Geheimnisse maskiert. Auch über `PUT /api/logging` (`api_log`).
- Healthchecks/Cluster: Nodes ohne eigene ipv64-Verknüpfung können Online- und Hybrid-Checks anlegen und ändern,
  wenn eine verknüpfte Node im Cluster erreichbar ist.
- Cluster: Tritt eine Node mit API-Key einem Cluster bei, in dem der Key vorher entfernt wurde, übernehmen die
  anderen ihren Key – vorher verlor die beitretende Node ihn. Wechselt eine Node ohne Key in einen anderen Cluster,
  entfernt sie dort keinen Key mehr.
- Cluster: Ein abgelehnter Eintrag (z. B. Statusseite mit gleichem Slug, Benutzer zur Wahl) wird alle 5 Minuten
  erneut versucht und kommt an, sobald der Konflikt auf einer Seite gelöst ist – vorher erst, wenn er sich drüben
  wieder änderte.
- Healthchecks: Proxmox VE und Docker – „Gestoppt ist richtig“ an einem gestoppten bzw. beendeten Gast, der als
  Störung gilt: ein Klick, und der Zustand ist in Ordnung (ohne Entwarnung). Ein Backup, das einen gestoppten Gast
  kurz startet, macht ihn nicht mehr zum „soll laufen“ (vorher Fehlalarm „gestoppt“ nach dem Backup).

## 0.12.0-alpha.30 – 2026-10-28

- Healthchecks: Proxmox-VE- und Docker-Checks zeigen eine echte Latenz (Ping zu Node, Gast bzw. Container, sonst die
  Antwortzeit der API) statt 0 ms.
- Zertifikate/Cluster: Beim Beitritt gleiche Einträge (Zertifikat mit Schlüssel, ACME-Stelle mit EAB, DNS-Zugang,
  CA) werden einmal zusammengeführt, nur Ähnliches bleibt getrennt; verschiedene ACME-Konten werden nicht mehr
  überschrieben, sondern auf der Seite Cluster zur Wahl gestellt.
- Cluster: neue Bereiche „Statusseiten“ und „Kanäle“ (Benachrichtigungen, vor allem für Nodes ohne ipv64.net),
  standardmäßig aus; vorher auf zwei Nodes exakt gleich angelegte Einträge werden zusammengeführt statt doppelt.
- Cluster: neues Modul „Node“ (standardmäßig aus) – ipv64-API-Key nur einmal eintragen (gleicher Account oder die
  Node hat noch keinen, nie ein anderer; Übernahme im Audit-Log) und allgemeine Einstellungen (Zeitzone,
  Selbst-Update, MCP an/aus) abgleichen.
- Cluster: Nodes ohne ipv64-Account können einem Cluster mit Account beitreten; bekommt eine Node den Account des
  Clusters (z. B. durch den API-Key) oder verliert sie ihn, wird nichts mehr ausgesetzt. Zwei verschiedene Accounts
  in einem Cluster gibt es weiterhin nie.
- Cluster: neuer Bereich „Benutzer & Anmeldung“ (Benutzer mit Passwort, 2FA und SSO-Verknüpfungen, SSO-Einrichtung),
  standardmäßig aus; Passkeys, Sitzungen und Forward-Auth bleiben je Node, gleichnamige verschiedene Benutzer stehen
  auf der Seite Cluster zur Wahl, der letzte Benutzer einer Node wird nie gelöscht. Unter Anmeldung lassen sich andere
  Benutzer der Node löschen.
- DynDNS/Cluster: neuer Bereich „DynDNS“ (standardmäßig aus) gleicht Namen und Einstellungen ab; es aktualisiert immer
  nur eine Node, fällt sie aus, übernimmt automatisch eine andere (bevorzugte Node auf der Seite DynDNS wählbar).

## 0.12.0-alpha.29 – 2026-10-28

- Interne Verbesserungen.

## 0.12.0-alpha.28 – 2026-10-28

- Interne Verbesserungen.

## 0.12.0-alpha.27 – 2026-10-28

- Sicherheit: Ergebnisse eines großen Code-Reviews behoben – u. a. Location-Zugriffslisten in PROXY64, Hosts über
  CDN64 nur noch unter dem freigegebenen Namen, Abstürze durch präparierte Pakete (Honeypot64 auf arm/v7, DNS64),
  Anmeldung (Speicher, Weiterleitung, X-Forwarded-For, CSRF), Backups ohne Programmdateien.
- Healthchecks: Störungen, Wartungsfenster, abhängige Checks und Flattern melden zuverlässig; Statusseiten beachten
  „Verfügbarkeit/Verlauf zeigen“ auch in JSON.
- Sync und Cluster: große Datenmengen werden geteilt, der Abgleich bleibt nicht mehr hängen.
- Selbst-Update und Zertifikate: sicherer Rückfall, Mindestversion gegen das Image, öffentliche Zertifikate vor eigener CA.
- PROXY64: Docker/Traefik-Labels mit nicht abbildbarem Schutz ergeben einen ausgeschalteten Host statt eines
  ungeschützten; Korrekturen an Forward-Auth und API-Keys.
- DynDNS: Sicherheitsabfrage, wenn mehrere Namen aus dem Account auf einmal übernommen werden.
- Healthchecks: Checks, die nur diese Node misst, meldet sie auch verknüpft selbst (ipv64-Mail/-SMS/App über die
  API, eigene Kanäle direkt); andere Portal-Kanäle sendet weiter ipv64.

## 0.12.0-alpha.26 – 2026-10-28

- PROXY64: Die CDN64 Statistik erklärt, wenn es im Zeitraum noch keine Schutz-Zahlen gibt.
- PROXY64: TLS nach BSI TR-02102-2 je Proxy-Host wählbar.
- PROXY64: Zugriffslisten mit authentik, Authelia, oauth2-proxy oder eigenem Anmeldedienst (Forward-Auth), API-Keys für
  Apps und Skripte, Benutzername auf Wunsch an das Ziel. Traefik-Middlewares mit forwardAuth werden übernommen.
- PROXY64: Proxy-Hosts aus Docker-Labels (`node64.proxy.host`/`port`, auf Wunsch auch Traefik-Labels), neuer Reiter
  Docker, standardmäßig aus.
- PROXY64: neue Standardwerte beim Schutz vor Überlastung (weniger Verbindungen je IP und insgesamt), Hinweis zur
  passenden Gerätegröße.
- Anmeldung: SSO mit authentik funktioniert, die Issuer-URL darf mit „/“ enden (#6).
- Honeypot64: Die Zahlen der Übersicht bleiben vollständig, auch wenn die Obergrenze gespeicherter Ereignisse erreicht
  ist; dazu ein Hinweis (#7).

## 0.12.0-alpha.25 – 2026-10-27

- PROXY64: Die Liste der Proxy-Hosts passt auch auf schmaleren Bildschirmen.
