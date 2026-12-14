# Änderungen – Honeypot64

## 0.28.0 – 2026-12-10

### Neu
- Köder mit nachgebildeter API, im Dienste-Katalog schaltbar und im Profil „full“ enthalten:
  - **Offene Docker-API** (2375): Versions- und Bestandsabfragen bekommen feste, erfundene Antworten. Will ein Bot ein Image holen, einen Container anlegen, starten oder darin etwas ausführen, wird das bestätigt und nur erfasst – Image, Befehl und die auffälligen Schalter stehen im Ereignis (`docker=create,image=…,privileged,bind=…,cmd=…`). Es gibt keinen Container und keine Verbindung zur Docker-Anbindung der Node.
  - **Kubelet mit anonymem Zugriff** (10250): `/pods` und `/healthz` antworten wie ein falsch eingestellter Knoten; Befehle in Pods (`/run`, `/exec`) werden nur erfasst (`kubelet=run,pod=…,cmd=…`).
  - **Elasticsearch mit Indizes** (9200): Der Knoten zeigt drei erfundene Indizes. Löschen und das Hinterlegen einer Notiz werden bestätigt und erfasst (`es=delete,index=…`, die Notiz als Anfang der Nutzlast); gespeichert wird nichts.
- Neue Fallen im Profil „full“ (statt der bloßen TCP-Ports 445 und 27017):
  - **SMB** (445): Aushandlung und NTLM-Anmeldung. Erfasst werden Benutzer, Domain und Rechnername (neue Art `smb:bruteforce`); die Antwort auf die Challenge wird nicht gespeichert, jede Anmeldung abgelehnt. Keine Freigaben, kein Dateisystem.
  - **LDAP** (389, nur TCP): Anmeldung mit Zugangsdaten (neue Art `ldap:bruteforce`) und Suchanfragen.
  - **MongoDB** (27017): wirkt wie eine Datenbank ohne Zugriffsschutz. Lösch-Befehle und die hinterlegte Notiz der Lösegeld-Bots werden bestätigt und erfasst (`db:exploit`), nichts wird gespeichert.
- Mehr Köder-Dateien: `docker-compose.yml`, `.git-credentials`, `.npmrc`, `.docker/config.json`, `config/database.yml`, `.kube/config`, `terraform.tfstate`, `backup.sql.gz`, `backup.zip`, `www.tar.gz`. Dazu ein Köder-SSH-Schlüssel (`id_rsa`, `id_ed25519`) – bietet ihn jemand an der SSH-Falle an, entsteht `token:used` mit `token=sshkey` – und eine Adresse (`ADMIN_URL` in `.env`), die nur in den Köder-Dateien steht: Wer sie aufruft, hat eine Köder-Datei gelesen (`token=adminurl`).
- Geräte-Rollen als Vorlage im Dienste-Katalog (NAS, Virtualisierungs-Host, Web- und Entwickler-Server, Router, Smart Home, Büro): eine stimmige Auswahl für ein Gerät statt aller Dienste auf einer Adresse.
- Fingerabdruck auch bei HTTP ohne TLS (`h1:…`, aus der Reihenfolge der Kopfzeilen) und ein Hash der gesendeten Daten im Ereignis (`sha=…`). In der Meldung an ipv64 steht je Quelle ein Fingerabdruck des Werkzeugs.

### Geändert
- Liste der bekannten Lücken von 126 auf über 200 erweitert (u. a. Netgear, Four-Faith, GeoVision, Edimax, FortiOS, SonicWall, Ivanti, Citrix, OFBiz, CyberPanel, CrushFTP, Telerik, Jenkins, GitLab, XWiki, mehrere WordPress-Plugins, Ray, Ollama).
- Die Anmeldeseiten der Köder sehen wie übliche Anmeldeseiten aus (weiterhin ohne Logos und ohne nachgebaute Herstellerseiten).

### Hinweis
- SMB, MongoDB und die Docker-API wirken nach außen wie offene Dienste. Solche Anschlüsse tauchen in Suchmaschinen für offene Dienste auf, und der Provider kann einen Hinweis schicken. Die Fallen stehen deshalb nur im Profil „full“ und in den passenden Rollen.

## 0.27.1 – 2026-12-08

### Geändert
- Sensor ohne Oberfläche, Firewall-Helfer: Die Info-Seite führt die v64 Blocklist nur noch auf, wenn der ipv64-Account sie bekommt (Klasse ab Home / Supporter oder ein Sensor, der in den letzten 7 Tagen gemeldet hat); der Hinweis „nicht verfügbar“ entfällt. Kennt ipv64 das Listen-Token nicht (z. B. im Account neu erzeugt), steht das weiter dort.

## 0.27.0 – 2026-12-07

### Neu
- Bekannte Lücken beim Namen: Sieht eine Anfrage an eine Web-Falle nach einem Versuch auf eine bekannte, häufig angegriffene Lücke aus, steht die Nummer im Ereignis (`cve=CVE-…`) und es zählt als `http:exploit`. Die Liste (über 120 Lücken, darunter PHP2Shell, React2Shell, Log4Shell, SharePoint, Exchange, Fortinet, Ivanti, viele Router und Kameras) ist fest im Programm, kommt also nicht von einem Server; neue Einträge kommen mit einem Update. Es wird weiterhin nichts ausgeführt.
- Übersicht: unter „Was wurde angegriffen“ die Zeile „Angegriffene Lücken“ (häufigste zuerst); API: `by_cve` in `GET /api/honeypot/stats`.

### Behoben
- Ruft ein Forschungs-Scanner (z. B. Censys, LeakIX) eine Köder-Datei ab, bleibt das Ereignis `scanner:research` statt `http:exploit`.

## 0.26.0 – 2026-12-07

### Neu
- „SSH und Telnet: Befehle annehmen“ (Einstellungen, Standard aus; ohne Oberfläche `NODE64_HONEYPOT_COMMANDS=1`): Ein fester Teil der Zugangsdaten gelingt an den SSH- und Telnet-Fallen scheinbar, dazu jeder Wert aus einer Köder-Datei. Die Falle notiert die Befehle des Bots (neue Arten `ssh:exploit`, `telnet:exploit`; Adressen aus `wget`/`curl`/`tftp` als `url=…`) und trennt nach wenigen Zeilen. Ausgeführt und geladen wird nichts; SSH-Weiterleitungen und SFTP werden abgelehnt und nur erfasst (Weiterleitung als `proxy:abuse`). Hinweis: Der Server wirkt damit wie ein übernommenes Gerät und zieht mehr Verkehr an.

## 0.25.0 – 2026-12-07

### Neu
- Köder-Dateien: Auf Pfaden wie `/.env`, `/.git/config`, `/wp-config.php.bak`, `/backup.sql`, `/config.json` und `/.vscode/sftp.json` liefern die Web-Fallen eine kleine erfundene Datei mit Köder-Zugangsdaten statt 403 bzw. 404 (`bait=<datei>`). Die Werte gibt es nur an diesem Sensor und sie wechseln täglich. Benutzt jemand einen Wert in den folgenden 30 Tagen an einer Falle des Sensors (Passwort oder Bearer-Token), entsteht zusätzlich das Ereignis `token:used`. Standard an; abschalten unter Einstellungen „Köder-Dateien ausliefern“ bzw. `NODE64_HONEYPOT_BAIT=0`.

### Geändert
- Der PROXY64-Köder antwortet unter den echten Namen und bleibt deshalb neutral: keine Köder-Dateien und keine Erfolgsantwort auf Webshell-Pfade (dort wieder 404 wie vor 0.24.0); erfasst wird wie bisher.

## 0.24.0 – 2026-12-07

### Neu
- Fallen ohne Login, alle im Dienste-Katalog einzeln schaltbar und im Profil „full“ enthalten:
  - **Offene Proxys:** SOCKS-Falle (1080, SOCKS4/4a/5) und Köder „Offener HTTP-Proxy“ (3128, 8888). Jede Anfrage wird abgelehnt, das gewünschte Ziel steht im Ereignis (neue Art `proxy:abuse`, Zugangsdaten als `proxy:bruteforce`). Zum Ziel wird nie eine Verbindung aufgebaut.
  - **Fremde Webshells:** Auf Pfade verbreiteter Webshells (`/shell.php`, `/wso.php`, `/alfa.php` …) antworten die Web-Fallen mit einer leeren Erfolgsseite statt 404 – Bots schicken darauf ihre Befehle, die erfasst (`webshell=<datei>`) und nie ausgeführt werden.
  - **Offener KI-Server:** Köder „Offener KI-Server (Ollama-API)“ auf 11434. Versuche, ein Modell zu laden oder rechnen zu lassen, sind `http:exploit` mit `ai=<endpunkt>`; die Pfade von Ollama, der OpenAI-kompatiblen Schnittstelle und Jupyter zählen auf allen Web-Fallen als Exploit-Pfad.

## 0.23.3 – 2026-12-07

### Geändert
- Firewall-Helfer (Sensor-Modus): Die v64 Blocklist gibt es nur noch mit Listen-Token eines berechtigten ipv64-Accounts (aktiver Honeypot64-Sensor oder Klasse ab Home / Supporter). Mit `NODE64_IPV64_KEY` holt Node64 das Token wie bisher selbst. Ohne Token oder ohne Berechtigung wird die Liste nicht mehr geladen (bisher der Tagesstand) und sperrt nichts; die Info-Seite nennt den Grund.

## 0.23.2 – 2026-11-15

### Sicherheit
- Docker-Bridge-Netz: Die Adresse des Gateways (z. B. 172.17.0.1) gilt nicht mehr als lokal – Docker setzt sie je nach Einrichtung auch für Zugriffe aus dem Internet ein. Info-Seite und `/metrics` brauchen dann das Token; der Syslog-Empfänger nimmt sie nur an, wenn sie unter „Erlaubte Absender“ einzeln eingetragen ist.

## 0.23.1 – 2026-11-15

### Sicherheit
- Gefälschte Absender führen nicht mehr zu Sperren: Ereignisse, deren Quelle sich ohne Verbindungsaufbau fälschen lässt (UDP-Fallen, verworfene Pakete aus Firewall-Logs, IPsec), und Syslog-Meldungen sperren nicht mehr sofort in PROXY64; gemeldet werden sie weiter.
- Syslog-Empfänger: Standard-Absender sind nur noch private Netze und localhost, nicht mehr 100.64.0.0/10 (Tailscale, CGNAT) – bei Bedarf unter „Erlaubte Absender“ eintragen.
- Firewall-Helfer: Das eigene IPv6-/64 des Hosts wird nie gesperrt (bisher nur die eigene Adresse); bestehende Verbindungen des Hosts laufen weiter, gesperrt werden neue Verbindungen.

## 0.23.0 – 2026-11-14

### Neu
- Rangliste „Angefragte Domains (Host, SNI)“: welche Domains bzw. Subdomains an der Web-Falle und am PROXY64-Köder angefragt werden, Top 20 im gewählten Zeitraum (ohne Port, reine IP-Adressen zählen nicht); API: `top_hosts` in `/api/honeypot/stats` (#113).

## 0.22.1 – 2026-11-13

### Behoben
- Die eingestellte „Startseite der Web-Falle“ gilt jetzt auch für den PROXY64-Köder (Anfragen ohne passenden Host); bisher kam dort immer die Matrix-Seite.

## 0.22.0 – 2026-11-11

- Live-Karte: Wiederholungen älterer Angriffe lassen sich ausblenden (Knopf neben „Live“, die Wahl merkt sich der Browser) – dann zeigt die Karte nur neue Angriffe (#51).

## 0.21.0 – 2026-11-08

### Neu
- Web-Profil FortiGate (SSL-VPN): Pfade, Kopfzeilen und Antworten wie FortiOS, erfasst Anmeldungen an SSL-VPN und Verwaltung. Auf Port 10443 ist es jetzt Standard – bestehende Sensoren antworten dort als FortiGate statt wie nginx (#36).

## 0.20.0 – 2026-11-06

### Neu
- Lokale API für die Frühwarnung: eigene Netze auflisten, eintragen und entfernen, Treffer sofort abrufen (`/api/honeypot/watch`, `…/watch/check`, `…/watch/{id}`).
- Lokale API: `POST /api/honeypot/cert` legt wie die Seite ein Zertifikat für Köder-Namen an, wählt es aus und legt auf Wunsch die DNS-Records bei ipv64 an.

## 0.19.0 – 2026-11-02

### Neu
- Eigenes Logo (hell und dunkel) in Menü, Dashboard und Seitenkopf; kürzere Hinweistexte.
- Meldung an ipv64 auch ohne API-Key: anonym, ohne Account, nur mit der Sensor-Kennung (ohne Node-Kennung). Ohne Key
  meldet die Node erst, wenn „An ipv64 melden“ dort ausdrücklich angehakt wird; mit Key bleibt es wie bisher. Alle
  anonymen Meldungen zählen bei ipv64 zusammen wie ein Account mit halbem Vertrauen (bestätigen, aber nie allein
  listen). Ohne Oberfläche: `NODE64_HONEYPOT_REPORT=anon` ohne `NODE64_IPV64_KEY` meldet anonym
  (`1` bleibt ohne Key aus, damit bestehende Sensoren nicht ungefragt melden).

## 0.18.0 – 2026-10-30

### Neu
- Neue Fallen (Dienste-Katalog, Gruppe Router/IoT, im Profil „full“): ADB 5555 (offene Android-Boxen, Ziel von
  Botnetzen), Modbus/TCP 502, Siemens S7 102 und BACnet/IP 47808/udp. Die Industrie-Fallen lesen nur und erfassen die
  Anfrage (lesen = `ics:scan`, schreiben oder steuern = `ics:exploit`); Antworten sind nie größer als die Anfrage,
  BACnet antwortet gar nicht. ADB nimmt die Verbindung an, notiert angeforderte Befehle als `iot:exploit` und schließt
  sofort – ausgeführt oder geladen wird nichts.

## 0.17.0 – 2026-10-30

### Neu
- „Verwundbar wirken“ je Falle (Dienste-Katalog, Spalte „Verwundbar“; ohne Oberfläche `NODE64_HONEYPOT_VULNERABLE`):
  http, https, ssh und mysql zeigen dann ältere, bekannt verwundbare Versionen – z. B. Apache 2.4.49/2.4.50, nginx
  1.18/1.14 mit PHP 7.4, OpenSSH 8.2p1/7.9p1, Webmin 1.890–1.920, Grafana 8.0–8.3, MySQL 5.7 bzw. MariaDB 10.3.
  Standard aus. Zieht mehr gezielte Scanner und Exploit-Versuche an; erfasst wird gleich, niemand kommt hinein.

## 0.16.3 – 2026-10-30

### Behoben
- Zugriffe von der eigenen öffentlichen IPv4 bzw. aus dem eigenen IPv6-/64 werden nicht mehr an ipv64 gemeldet, wie
  schon Zugriffe aus dem LAN: weder als Quelle noch mit ihren Proben. Eigenes Ausprobieren (z. B. mit dem Browser)
  zählt so nicht mehr als Beitrag zu den Ranglisten und zur JA4-Liste.

## 0.16.2 – 2026-10-30

### Behoben
- SIP und SNMP: Das Limit je Quelle gilt bei IPv6 jetzt wirklich je /64; wechselnde Adressen aus einem Netz füllen die
  Tabelle nicht mehr und machen die Sensoren für alle anderen blind.
- Live-Karte: Ohne öffentliche IPv4 (reiner IPv6-Anschluss) wird der Standort über die öffentliche IPv6 erkannt.

## 0.16.1 – 2026-10-28

### Behoben
- Sensor: Absturz durch manipulierte Längen bei MikroTik-API und SNMP auf 32-Bit-Systemen (arm/v7) behoben; Fehler beim
  Zerlegen einer Verbindung beenden den Dienst nicht mehr.
- Log-Regeln: Firewall-Regeln gelten nur für Syslog-Zeilen des Geräts; Text von Angreifern (User-Agent, Benutzername,
  Disconnect-Text, HELO) bestimmt bei sshd und Postfix keine IP mehr.
- SNMP und SIP (UDP, Absender fälschbar) sperren nicht mehr sofort über PROXY64; Limit je Quelle bei IPv6 je /64.
- Meldung an ipv64: Ging der gespeicherte Stand verloren, fehlen keine Ereignisse mehr.
- Live-Karte zeigt auch nachgemeldete Ereignisse; Log-Sensor übergeht FIFOs und andere Sonderdateien.

## 0.16.0 – 2026-10-28

### Behoben
- Übersicht: Die Zahlen (Ereignisse, Quell-IPs, Login-Versuche für 24 Stunden und 7 Tage) und der Verlauf sanken nach
  dem Aufräumen, sobald die Obergrenze der gespeicherten Ereignisse erreicht war (Issue #7). Sie kommen jetzt aus Zählern
  je Minute und je Quell-IP, die nur nach der Aufbewahrung gelöscht werden, und bleiben vollständig. Bestehende Ereignisse
  werden beim Update übernommen.

### Geändert
- Hinweis in der Übersicht, wenn die Obergrenze erreicht ist: Ranglisten, Karte und Ereignisliste reichen dann nur bis zum
  ältesten gespeicherten Ereignis zurück.
- Die Obergrenze wird alle 10 Minuten statt stündlich durchgesetzt, damit die Datenbank nicht darüber hinauswächst.

## 0.15.2 – 2026-10-27

### Geändert
- Live-Karte im Vollbild: Die Seitenleiste steht unten links über dem Pazifik statt oben rechts (sie verdeckte China
  und Japan), das Logo oben links. Gilt im Container und auf ipv64.net.

## 0.15.1 – 2026-10-27

### Geändert
- Live-Karte: Die Angabe „Bögen gerade“ in der Leiste unter der Karte entfällt (Container und ipv64.net).

## 0.15.0 – 2026-10-27

### Neu
- Lokale Sperrliste: Neuer Haken „Erkannte Angreifer in PROXY64 sperren“, im einfachen und im Expertenmodus,
  Standard an. IPs, die der Honeypot als Angreifer erkennt (Login-Versuche, Exploits, Port-Scans, Scanner), sperrt
  PROXY64 sofort für alle Hosts und Streams. Das wirkt auch ohne Meldung an ipv64, so schützt der Honeypot den eigenen
  Proxy direkt. Private Adressen und Ausnahmen werden nie gesperrt; Dauer (Standard 24 Stunden) und Liste mit
  „Freigeben“ stehen unter PROXY64 → Zugriffslisten. Läuft PROXY64 nicht, weist die Einstellung darauf hin.

## 0.14.6 – 2026-10-27

### Behoben
- Meldung an ipv64: Mit der Vorlage „Nur über PROXY64“ (`proxy`, Voreinstellung) lehnte ipv64.net die Meldung ab
  („sensor.profile must be one of …“, 422). Das Portal nimmt `proxy` jetzt an (Portal-Datei `api_v2_honeypot.php`).
- Log-Sensor: Jede eingetragene Datei bzw. jedes Muster hat jetzt einen Knopf „Entfernen“ (Papierkorb), der die Zeile
  entfernt und gleich speichert. Bisher ging das nur, indem man die Zeile leerte.
- Der letzte Fehler der Meldung steht in der Übersicht und den Einstellungen nur noch, solange danach keine Meldung
  angenommen wurde.

## 0.14.5 – 2026-10-27

### Neu
- Firewall-Helfer (Modus ohne Oberfläche): Ohne `NODE64_IPV64_LIST_TOKEN` holt Node64 das Listen-Token beim Start über
  `NODE64_IPV64_KEY`. Berechtigte Accounts (Beitragende und alle Klassen außer Standard) bekommen so automatisch die
  Live-Fassung der v64 Blocklist, sonst den Tagesstand.

## 0.14.4 – 2026-10-27

### Geändert
- Firewall-Helfer (Modus ohne Oberfläche): Die v64 Blocklist ist nur noch eine Liste; frühere Teillisten in
  `NODE64_FIREWALL_LISTS` (z. B. `v64_ssh`) gelten als `v64`.

## 0.14.3 – 2026-10-27

### Behoben
- Live-Karte: Der feste Bogen eines ausgewählten Herkunftslands war nur eine Haarlinie; jetzt in voller Breite.
- Beschriftungskästen fangen keine Klicks mehr ab – der Klick auf ein Land (Filter der Ereignisse) geht wieder durch.
- „Anhalten“ stoppt auch Bögen, die gerade erst geplant waren; nach schnellem Fortsetzen bleibt die Hervorhebung des
  eigenen Lands richtig. Bei einem Wechsel des Standorts bleibt das alte Land nicht mehr hervorgehoben.
- Die Beschriftung des eigenen Lands bleibt stehen, solange noch Bögen ankommen (vorher flackerte sie).
- Wiederholungen älterer Angriffe nur in einem Takt ohne neue Angriffe (wie beschrieben), nie doppelt.
- Kleinstaat als Standort (z. B. Singapur): Der Zielpunkt leuchtet, solange Bögen ankommen.
- Tuvalu lag rechts außerhalb der Karte.
- Einstellungen: Die Länderauswahl ist nach Sprache sortiert (Österreich bei O, nicht hinter Zypern), und die Seite
  wartet nicht mehr bis zu 6 Sekunden, während die Node ihre öffentliche IPv4 abfragt.
- Modus ohne Oberfläche: Hinweis „IP-Länderdaten: DB-IP.com“ an Karte und Länderliste der Info-Seite.

## 0.14.2 – 2026-10-26

### Verbessert
- Live-Karte: Beschriftung kleiner und in einem dunkelgrauen, halbtransparenten Kasten; Schrift immer 10 px, egal
  wie groß die Karte gerade ist (vorher im Vollbild sehr groß).

## 0.14.1 – 2026-10-26

### Verbessert
- Live-Karte beschriftet: Flagge und Ländercode an Quelle und Ziel jedes Bogens (blendet aus, wenn sie sich
  überdecken würden), schwache Ländernamen der aktiven Länder, das eigene Land leuchtet, solange Bögen ankommen.
- Kompakte Zahlen unter der Karte auch ohne Vollbild: Angriffe der letzten Stunde, Herkunftsländer, Top-3-Herkunft
  mit Flagge, häufigste Art und Bögen gerade.

## 0.14.0 – 2026-10-26

### Neu
- Live-Karte im Vollbild (Knopf neben „Live“, Esc beendet): Karte über den ganzen Bildschirm, Seitenleiste mit den
  Bögen, die gerade zu sehen sind, und den häufigsten Herkunftsländern der letzten Stunde. Ein Klick auf ein Land
  zeigt den Bogen fest und die Arten der Angriffe von dort. Node64-Logo in der Kartenecke.
- Mehrere Bögen gleichzeitig (bis zu drei neue je Takt, höchstens zwölf auf der Karte), nur aus echten Angriffen;
  Wiederholungen bleiben blasser und als Wiederholung markiert.
- Standort des Sensors einstellbar („Standort des Sensors“: automatisch oder Land wählen; ohne Oberfläche
  `NODE64_HONEYPOT_COUNTRY`), z. B. für Server eines Hosters im Ausland. Ziel der Bögen hier und – mit der Meldung an
  ipv64 – auf der Live-Karte von ipv64.net. Nur Anzeige, nicht für die Bewertung.
- Kleine Länder ohne Fläche auf der Karte (Singapur, Hongkong, Malta, Liechtenstein, Monaco u. a.) bekommen einen
  festen Punkt: Bögen von und nach dort werden jetzt gezeichnet.
- Länderdaten nach Standort: ipv64.net liefert die Länder jetzt aus DB-IP (Standort der Adresse statt Firmensitz des
  Inhabers, Lücken aus den RIR-Daten). Hinweis „IP-Länderdaten: DB-IP.com“ an der Karte.

## 0.13.0 – 2026-10-26

### Neu
- Einfacher Modus und Expertenmodus (Umschalter oben in den Einstellungen). Der einfache Modus ist Standard: Vorlage
  wählen (empfohlen: „Nur über PROXY64“), dazu die Liste der Ports, die im Router an die Node weiterzuleiten sind
  (z. B. 22/tcp, 161/udp), Startseite der Web-Falle, Benachrichtigung und Meldung an ipv64. Alle bisherigen
  Einstellungen (einzelne Dienste und Ports, Profile, Zertifikat, Limits, Log-Sensor, Syslog, Anmeldung) stehen im
  Expertenmodus.
- Handy: „Letzte Ereignisse“ zeigt je Ereignis eine Karte statt einer breiten Tabelle.
- Frühwarnung mit Details: Jeder Treffer sagt, warum die Adresse aufgefallen ist – je Herkunft (Honeypot, Log, Syslog),
  Dienst, Port, Art und Regel mit Anzahl, dazu Sensoren, Accounts, Ereignisse und Listen (letzte 14 Tage, nie
  Sensoren oder Inhalte). In der Liste der letzten Treffer und in der Benachrichtigung (braucht den aktuellen Stand
  von ipv64.net; ältere Treffer ohne Details).
- Startseite der Web-Falle wählbar: Gateway-Terminal im Matrix-Stil (Standard) oder schlichtes Anmeldeformular. Gilt
  auch für Bots, die PROXY64 an den Honeypot gibt.

- Live-Karte: Auf der Länderkarte der Übersicht fliegen Bögen von der Quelle eines Angriffs zu deinem Sensor (Farbe
  je Art, Ziel pulsiert, Infos beim Überfahren), darunter die letzten Angriffe als Liste. Neue Angriffe zuerst; ist
  gerade nichts Neues da, werden ältere aus der letzten Stunde blasser wiederholt (nur auf der Karte). Knopf „Live“
  zum Anhalten, ohne Animation bei „Bewegung reduzieren“. Ziel ist das Land der öffentlichen IPv4 der Node. API
  `GET /api/honeypot/live`.

### Geändert
- „An ipv64 melden“ ist für neue Einrichtungen standardmäßig an (wirkt, sobald der zentrale API-Key eingetragen ist;
  gemeldet wird ab dem ersten Durchlauf, nichts von vorher). Ohne Key bleibt der Schalter beim Speichern unverändert.


## 0.12.0 – 2026-10-26

### Geändert
- Neue Startseite der Web-Falle (`/`, auch für Bots, die PROXY64 an den Köder gibt): ein fiktives Gateway-Terminal
  („NODE-07 // Gateway“) statt des schlichten Formulars. Das Formular sendet echt (POST username/password), die
  Zugangsdaten werden wie bisher erfasst; nach einem Versuch erscheint „ACCESS DENIED“. Keine fremden Marken, keine
  externen Quellen. Die übrigen Köder (WordPress, phpMyAdmin, Admin) bleiben schlicht.

## 0.11.0 – 2026-10-25

### Neu
- Vorlage „Nur über PROXY64“ neben Minimal, Standard und Voll: Der Honeypot öffnet keine eigenen Ports und bekommt nur,
  was PROXY64 weitergibt – Anfragen, die keinem Host zuzuordnen sind, und als schädlich erkannte (Blocklisten, gemeldete
  Angreifer, Exploit-Muster, KI-Bots). Welche Arten, stellt man bei PROXY64 unter Zugriffslisten → Honeypot64 ein.

### Geändert
- „Nur über PROXY64“ ist die neue Voreinstellung. Wer schon eine Vorlage oder eigene Auswahl gespeichert hat, behält sie.

## 0.10.0 – 2026-10-22

### Neu
- Optional zeigen die HTTPS-Fallen mit Webserver-Profil und die neuen Mail-Fallen mit TLS (SMTPS 465, IMAPS 993,
  POP3S 995) ein gültiges Zertifikat aus der Zertifikatsverwaltung. Es lässt sich direkt für glaubwürdige Köder-Namen
  anlegen (DNS-01 über ipv64, auf Wunsch mit A/AAAA- oder CNAME-Records). Profile, die im Original selbst signiert
  sind (Proxmox, Webmin, NAS …), bleiben selbst signiert. Der angefragte Name (SNI) steht an jedem Ereignis.
- Überwachung der eigenen Node64-Anmeldung (Regel `node64/login@1`): ab 5 Fehlversuchen in 10 Minuten je öffentlicher
  IP (einstellbar) ein Ereignis ohne Zugangsdaten, mit Benachrichtigung, Sofort-Sperre über PROXY64 (mit deren Opt-in)
  und Meldung an ipv64. Gezählt werden Passwort, TOTP, Passkey, SSO, API- und MCP-Key. Neue Zeile in der Übersicht.
- Modus ohne Oberfläche: `NODE64_HONEYPOT_PERSONAS`, `NODE64_HONEYPOT_HOSTNAME`, `NODE64_NAME`.

## 0.9.0 – 2026-10-22

### Neu
- Dienst-Profile je Port: SSH als OpenSSH Debian 12, Ubuntu 24.04 oder Dropbear (Banner, Algorithmen und
  Host-Schlüssel RSA/ECDSA/Ed25519 passend), Telnet als BusyBox- oder Linux-Login, MySQL 8.0 (caching_sha2_password)
  oder MariaDB 10.11/11.4, Web als nginx, Apache, Proxmox VE, Webmin, Home Assistant, Grafana, NAS oder Elasticsearch
  (Kopfzeilen, Status, API-Antworten ohne Anmeldung, Zertifikat wie das Original, ohne Logos).
- Standard je Port (8006 Proxmox, 10000 Webmin, 8123 Home Assistant, 3000 Grafana, 5000/5001 NAS, 9200 Elasticsearch,
  sonst nginx), Auswahl in der Tabelle der Fallen-Dienste, Hostname der Fallen einstellbar.
- Hostname, Versionen und Zertifikatsdaten variieren stabil je Sensor (aus der Sensor-Kennung), damit nicht alle
  Sensoren denselben Fingerabdruck haben. Geräte-Logins mit eigenem Profil antworten nur noch auf dessen Port.

## 0.8.1 – 2026-10-21

### Behoben
- Port-Übersicht (Einstellungen › Ports): Fallen-Dienste und Syslog-Empfänger melden, warum ein Port nicht offen ist; ein Syslog-Port, den inzwischen ein anderer Teil belegt, erscheint als eingestellt mit Fehler statt gar nicht.

## 0.8.0 – 2026-10-20

### Neu
- Länderkarte auf der Übersicht: Weltkarte, Länder nach Ereignissen im gewählten Zeitraum in fünf Stufen eingefärbt (logarithmisch, hell/dunkel), Tooltip mit Flagge, Name, Ereignissen und Quell-IPs, Legende. Klick auf ein Land filtert die Ereignisliste nach diesem Land (ohne JavaScript). Kartendaten Natural Earth 1:110m (public domain) eingebettet, kein Nachladen aus dem Netz. Dieselbe Karte (7 Tage) auf der Info-Seite des Modus ohne Oberfläche.
- Filter nach Land: `GET /api/honeypot/events?country=DE`, in der Oberfläche `/honeypot?country=DE`.
- Startseiten-Karte mit mehr Informationen: Ereignisse 24 Std. mit Trend gegenüber den 24 Std. davor, Top-3-Länder als Flaggen, meistangegriffener Dienst, Meldung an ipv64 (aus/ok/Fehler mit Zeitpunkt), fehlerhafte Fallen-Dienste mit Hinweis, Anfragen über PROXY64.

## 0.7.0 – 2026-10-20

### Neu
- Flaggen auch unter Windows: kleine Flaggen-Schrift (Twemoji, CC-BY 4.0) in der Oberfläche, die nur für Länderflaggen greift.
- Herkunft der Angreifer: Flagge (Emoji), Ländercode und Name im Tooltip an jeder IP in Ereignisliste und Top-Quellen, in der Benachrichtigung über neue Angreifer und auf der Info-Seite des Modus ohne Oberfläche. Neue Rangliste „Herkunft nach Land“ mit farbigen Balken (Ereignisse und Quell-IPs je Land). Länderdaten von ipv64.net (`country_ranges.txt.gz`, täglich, nur bei Änderung geladen, Zwischenspeicher `/data/geoip/`), nur solange Honeypot64 läuft; ohne Daten läuft alles ohne Länder weiter.
- „Was wurde angegriffen“ farbig: Balken je Dienst, Port und Art, aufgeteilt nach Login/Bruteforce, Exploit, Scan, Sondierung und Log/Syslog; Köder und erkannte Geräte als eigene kleine Rangliste.
- API: `country` an Ereignissen und Top-Quellen, `by_country`, `country_unknown` und `by_decoy` in der Statistik. Prometheus `node64_honeypot_events_by_country_total{country}`.

## 0.6.0 – 2026-10-20

### Neu
- Dienste-Auswahl als Katalog: alle Fallen-Dienste mit Schalter, änderbarem Port, Köder-Auswahl und Zustand („frei“, „belegt von …“, „offen“); Vorlagen Minimal/Standard/Voll, „Alle freien einschalten“, „Alle aus“, weitere Einträge für Mehrfach-Dienste; die Textliste bleibt unter „Erweitert“. API `GET /api/honeypot/catalog`. Doppelte Ports werden je Protokoll geprüft (161/udp und 161/tcp sind kein Konflikt).
- Zusammenarbeit mit PROXY64 (Opt-in in PROXY64): Köder für Anfragen ohne passenden Host, Auswertung der Zugriffe mit Regeln `proxy64/*@1`, Sofort-Sperre auffälliger IPs in PROXY64. Zeile in der Übersicht und Prometheus `node64_honeypot_proxy_*`.

## 0.5.0 – 2026-10-20

Phase H6.

### Neu
- Login-Fallen für Datenbanken und Fernzugriff: PostgreSQL (5432, Passwort im Klartext), MySQL (3306, Wechsel auf Klartext-Passwort, sonst nur Benutzer), MSSQL (1433), Redis (6379, dazu Befehle, die die Konfiguration ändern würden, als Angriff), RDP (3389, Benutzername aus dem Verbindungsaufbau), VNC (5900, Anmeldeversuch).
- MikroTik-API (8728, mit TLS 8729), SNMP (UDP 161, Community-Strings, antwortet nie) und SIP (UDP 5060, Scanner und Digest-Anmeldungen, kurze Antworten nie größer als die Anfrage).
- Fingerabdrücke der Angriffswerkzeuge: JA4 (HTTPS und TLS am TCP-Port) und HASSH (SSH) in Ereignisliste, Rangliste und Meldung an ipv64.
- Profile nutzen die neuen Fallen statt einfacher TCP-Ports; UDP-Dienste werden in der Port-Verwaltung als UDP geführt.

## 0.4.0 – 2026-10-20

### Neu
- Login-Fallen für FTP (21), SMTP (25/587, AUTH PLAIN/LOGIN, kein Relay, Relay-Versuche werden gemeldet), POP3 (110), IMAP (143) und MQTT (1883): erfassen Benutzername und Passwort und lehnen jede Anmeldung ab. Auch als eigene Dienste wählbar (`ftp 21`, `smtp 587`, …) und im Modus ohne Oberfläche per `NODE64_HONEYPOT_SERVICES`.
- Profile: `standard` mit FTP, SMTP, IMAP, MQTT und weiteren Ports (3306, 6379, 8006, 8123, 8291), `full` mit vielen weiteren Ports gängiger Web-Oberflächen und Dienste.
- Web-Köder erkennen die Login-Aufrufe verbreiteter Geräte und Oberflächen (Router wie FRITZ!Box, Speedport und OpenWrt, Firewalls und SSL-VPN, NAS, UniFi, Home Assistant, Proxmox, Grafana, Jenkins, Webmin, Portainer) und antworten mit einer schlichten Ablehnung im passenden Format; Benutzername und Passwort werden erfasst, das Gerät steht im Detail (`device=…`).
- Zugangsdaten aller Login-Fallen gehen in die Meldung an ipv64 (bisher nur SSH, Telnet, HTTP/HTTPS).

## 0.3.0 – 2026-10-20

Log-Sensor, Syslog-Empfänger und Frühwarnung für eigene Netze (Phase H5).

### Neu
- Frühwarnung (Reiter „Frühwarnung“): eigene Netze verwalten (gespeichert bei ipv64), DynDNS-IPs des Accounts automatisch überwacht; Treffer werden alle 30 Minuten abgeholt und gebündelt gemeldet. Netze ohne Nachweis melden nur IPs, die auf der v64 Blocklist stehen, DynDNS-IPs jede Sichtung. Braucht den zentralen API-Key, nicht die Meldung an ipv64.
- Log-Sensor: liest Logs echter Dienste (sshd, nginx/Apache/Caddy, Postfix/Dovecot, Proxmox, Nextcloud, Vaultwarden, Gitea/Forgejo, Home Assistant) und erkennt Angriffe mit mitgelieferten, versionierten Regeln ab einer Schwelle. Dateien mit Format unter Einstellungen › „Log-Sensor und Syslog“, Vorschläge für gängige Pfade per Knopf; erlaubt sind Pfade unter `/host/log`, `/var/log` und `/data/logs` (Mount `-v /var/log:/host/log:ro`, für `auth.log` zusätzlich `--group-add 4`).
- Syslog-Empfänger auf UDP und TCP (ein Port, z. B. 514) für Router und Firewalls (MikroTik, OPNsense/pfSense, FortiGate, Sophos, UniFi); nur erlaubte Absender (Standard private Netze und localhost). Der Port wird wie die Fallen über die Port-Verwaltung geprüft (UDP und TCP).
- Aus echten Logs werden nur IP, Art, Dienst, Port, Anzahl und Regel gespeichert und gemeldet – keine Benutzernamen, Passwörter, Pfade, User-Agents oder Inhalte. Proben in der Meldung an ipv64 stammen nur aus dem Honeypot; Quellen tragen `source` (`honeypot`, `log`, `syslog`) und die Regel.
- Zustand je Datei (z. B. „keine Leserechte – Container braucht --group-add 4“) und des Syslog-Empfängers in den Einstellungen, auf der Übersicht und unter `GET /api/honeypot/status` (`logs`).
- Ereignisliste mit Sensor (Honeypot, Log, Syslog) und Regel, Filter nach Sensor (auch `GET /api/honeypot/events?source=`); Statistik mit Rangliste der Sensoren (`by_source`).
- Prometheus: `node64_honeypot_events_total{kind,source}` mit echter Quelle, `node64_honeypot_log_lines_total`, `node64_honeypot_log_file_ok{path}`, `node64_honeypot_syslog_messages_total`, `node64_honeypot_syslog_denied_total`.
- Modus ohne Oberfläche: `NODE64_HONEYPOT_LOGS`, `NODE64_HONEYPOT_SYSLOG_PORT`, `NODE64_HONEYPOT_SYSLOG_ALLOW`; Zustand auf der Info-Seite. Kein Profil schaltet den Log-Sensor von selbst ein.
- Export/Import der Einstellungen mit Log-Sensor und Syslog; ist der Syslog-Port auf der Ziel-Node belegt, bleibt Syslog aus.

## 0.2.1 – 2026-10-20

### Behoben
- Beim ersten Einschalten öffnete das Modul kurz die Ports des Standardprofils, bevor eine eigene Auswahl galt. Jetzt
  bleibt alles zu, bis die Einstellungen einmal gespeichert sind.

## 0.2.0 – 2026-10-20

Meldung an ipv64 (Phase H2).

### Neu
- Schalter „An ipv64 melden“ (Standard aus, braucht den zentralen ipv64-API-Key): alle 10 Minuten gehen Quell-IPs mit Art, Dienst, Port und Anzahl sowie Proben (Zugangsdaten aus dem Honeypot, Pfade, User-Agents, Payload-Anfang mit SHA-256) im Format `schema: 1` an ipv64. Die Daten fließen in die v64 Blocklist ein, sobald die Auswertung bei ipv64 läuft.
- Nie gemeldet werden die eigene IP und Quellen aus privaten oder reservierten Netzen (RFC 1918, CGNAT, Loopback, Link-Local, ULA, Doku-Netze); sie bleiben lokal sichtbar.
- Gemeldet wird der Zeitraum seit der letzten erfolgreichen Meldung (höchstens 7 Tage, in Stücken zu höchstens einer Stunde, beim Nachholen von mehr als einem Tag zu sechs Stunden, gzip, höchstens eine Meldung je 2 Minuten); nach einem Ausfall wird nachgeholt, bei Fehlern mit Backoff (Retry-After wird beachtet). Ohne Ereignisse geht ein kurzes Lebenszeichen, damit ipv64 aktive Sensoren zählen kann. Beim Einschalten beginnt der Zeitraum neu.
- Feste Sensor-Kennung je Installation (UUID); Version, Profil und Modus werden mitgeschickt.
- Zustand (letzte Meldung, letzter Fehler, nächster Versuch, gemeldete Quell-IPs heute/seit Start, zuletzt von ipv64 abgelehnte Quellen mit Grund) auf der Übersicht, in den Einstellungen und unter `GET /api/honeypot/status` (`report`).
- Prometheus: `node64_honeypot_report_last_success_timestamp`, `node64_honeypot_report_errors_total`, `node64_honeypot_report_sources_total`.
- Modus ohne Oberfläche: Meldung an, wenn `NODE64_IPV64_KEY` gesetzt ist (abschalten mit `NODE64_HONEYPOT_REPORT=0`); Zustand auf der Info-Seite und unter `/metrics`.

## 0.1.0 – 2026-10-20

Erste Fassung (Phase H1): leichter Low-Interaction-Honeypot als Modul mit Oberfläche.

### Neu
- Fallen-Dienste SSH, Telnet, HTTP/HTTPS (neutrale Login-Köder) und beliebige TCP-Ports: Logins werden angenommen und immer abgelehnt, nichts wird ausgeführt, keine ausgehenden Verbindungen.
- Profile `minimal`, `standard` und `full` oder eigene Auswahl (Dienst, Port, Köder); Port-Scan-Erkennung und Limits je Quell-IP.
- Port-Prüfung über die Port-Verwaltung der Node: Ports, die PROXY64, DNS64, Streams oder die Oberfläche offen haben, sind bei eigener Auswahl ein Fehler am Feld; ein Profil lässt sie weg und weist darauf hin.
- Seite Honeypot64: Zustand der Dienste, Zahlen 24 Stunden und 7 Tage (Ereignisse, Quell-IPs, Logins), Verlauf, Ranglisten (Quell-IPs, Arten, Ports, Dienste, Benutzernamen, Passwörter, Zugangsdaten, Pfade, User-Agents) und die letzten Ereignisse mit Payload als Text und Hex.
- Speicherung in der Datenbank der Node: Aufbewahrung (Standard 7 Tage) und Obergrenze einstellbar, Daten löschen.
- Benachrichtigung bei neuen Angreifern (Standard aus): höchstens eine gebündelte Meldung je Stunde mit Anzahl und den ersten IPs.
- API `/api/honeypot/status`, `/stats`, `/events`, `/config` (GET/PUT), `DELETE /api/honeypot/events`; Änderungen im Audit-Log.
- Prometheus: `node64_honeypot_connections_total{service,port}`, `node64_honeypot_logins_total{service}`, `node64_honeypot_events_total{kind,source}`, `node64_honeypot_unique_sources`, `node64_honeypot_listen_errors{port}`, `node64_honeypot_buffer_events`, `node64_honeypot_dropped_total`.
- Export/Import der Einstellungen; Dashboard-Karte.
- Ist das Modul aus, ist kein Port offen und es läuft nichts.
