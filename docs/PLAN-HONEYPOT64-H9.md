# Honeypot64 H9 – mehr Fallen ohne Login, aktuelle CVEs erkennen

Auftrag von Dennis vom 07.12.2026, über die Honeypot-Sitzung. Gewählt sind die Punkte 1 bis 5. Punkt 6 (aktuelle
CVEs) ist seine Nachfrage dazu; gebaut ist davon Stufe A (feste Liste), siehe Stand.

Es gilt der Rahmen aus `PLAN-NODE64-HONEYPOT64.md` und `PLAN-HONEYPOT64-H8.md`: nichts ausführen, nichts herunterladen
(nur Adressen notieren), keine ausgehenden Verbindungen, keine Antwort größer als die Anfrage bei UDP, keine
Verstärker-Dienste, keine Hersteller-Oberflächen. **Eine Ausnahme, von Dennis entschieden:** Punkt 5 lässt einen Teil
der SSH- und Telnet-Logins scheinbar gelingen.

Keine neuen UDP-Fallen: Ihre Absender sind fälschbar und zählen seit Honeypot64 0.23.1 nicht für die v64 Blocklist.

Jede neue Falle ist im Katalog einzeln schaltbar und in die Profile einsortiert („full“ alle, „standard“ nur die
häufigsten). Ausgerollt wird nur auf Dennis' Wort.

Reihenfolge: 2, 3, 4 (klein, nur Node64), dann 1, 5, zuletzt 6.

## 1 – Köder-Dateien mit Köder-Zugangsdaten (lokal)

Die kleine Fassung von H8 Phase 3, ohne Portal und ohne SQL.

- Die Web-Fallen liefern auf `/.env`, `/.git/config`, `/backup.sql`, `/wp-config.php.bak`, `/config.json` u. ä. eine
  kleine erfundene Datei statt 403. Schaltbar; aus = wie bisher 403.
- Werte je Sensor eindeutig und stabil (aus dem Seed), eigene Muster mit kurzer Kennung, keine gültig aussehenden
  Schlüssel großer Anbieter (wie in H8 Phase 3 festgelegt).
- Der Sensor erkennt seine eigenen Werte wieder: Taucht ein ausgegebenes Passwort oder Token später an einer seiner
  Fallen auf (SSH, Telnet, FTP, MySQL, Web-Login …), entsteht `token:used` mit Verweis auf den Abruf (`token:fetched`).
- Gemeldet werden nur Kennungen der Werte, nie die Werte selbst. Die Verknüpfung über mehrere Sensoren (Portal,
  Tabelle, Gewichtung) bleibt H8 Phase 3 und ist hier nicht enthalten.

## 2 – Fremde Webshells vortäuschen

- Die Pfade erkennt `sensorOWASP` schon (`/shell.php`, `/wso.php`, `/alfa.php` …). Neu: Auf einen solchen Pfad
  antwortet die Falle mit einer leeren Erfolgsseite (200, wenige Bytes), damit der Bot seine Befehle nachschickt.
- Parameter und Body werden wie bisher erfasst und klassifiziert; nichts wird ausgeführt, auf Befehle kommt immer
  dieselbe leere Antwort.
- Detail `webshell=<datei>`, Art wie bisher (`http:exploit:upload` bzw. `:rce` bei Befehlen).

## 3 – Offene Proxys

- HTTP-Proxy auf 3128 und 8888: `CONNECT` und Anfragen mit vollständiger Adresse werden mit 407 abgelehnt, das
  gewünschte Ziel (Host und Port, ohne Abfrage) steht im Detail. Erkennung gibt es schon (`sensor_classify.go`), es
  fehlen die Ports im Katalog.
- SOCKS auf 1080 (SOCKS4 und SOCKS5): Handshake lesen, mit „abgelehnt“ antworten, Ziel im Detail. Zugangsdaten
  (SOCKS5-Anmeldung) wie bei den anderen Login-Fallen.
- Neue Art `proxy:abuse` (Klasse wie Scan). Nie wird eine Verbindung zum Ziel aufgebaut.

## 4 – Offene KI-Server

- Web-Köder `ollama` auf 11434: kleine JSON-Antworten auf die Lese-Endpunkte (Version, leere Modellliste). Aufrufe, die
  ein Modell laden, starten oder Text erzeugen wollen, sind `http:exploit` mit Detail `ai=<endpunkt>`; die Antwort ist
  eine schlichte Ablehnung im Format der API.
- Dazu die Pfade der OpenAI-kompatiblen Schnittstelle (`/v1/models`, `/v1/chat/completions`) und von Jupyter
  (`/api/kernels`, `/api/terminals`) auf den vorhandenen Web-Fallen.
- Keine Inhalte erzeugen, keine Prompts beantworten; Prompts werden wie jeder Body gekürzt erfasst.

## 5 – SSH und Telnet: den ersten Befehl notieren

Grundsatzentscheidung von Dennis: Die Falle darf einen Login scheinbar annehmen.

- Schaltbar je Falle, Standard aus (wie „Verwundbar“). An = ein kleiner Teil der Logins „gelingt“ (z. B. der dritte
  Versuch einer Verbindung oder bekannte Standard-Zugangsdaten); Zugangsdaten werden weiter immer erfasst.
- SSH: `exec`-Anfrage bzw. die ersten Zeilen einer Shell lesen (Größe und Zeit begrenzt), notieren, Verbindung
  schließen. Kein Pseudo-Terminal mit Antworten, keine Weiterleitungen (`direct-tcpip`, `tcpip-forward`, `sftp` werden
  abgelehnt und als Versuch erfasst).
- Telnet: nach dem Login einen Prompt zeigen, die ersten Zeilen lesen, schließen.
- Ausgeführt wird nichts. Adressen aus `wget`/`curl`/`tftp` stehen im Detail (`url=…`), geladen wird nichts.
- Art `iot:exploit` wie bei ADB bzw. `ssh:command`/`telnet:command`, falls die Trennung für die Statistik gewünscht
  ist – beim Bau festlegen und im Portal nach Muster annehmen.
- Warnhinweis in der Oberfläche und in der Doku: Der Server wirkt danach wie ein übernommenes Gerät und zieht mehr
  Verkehr an.

## 6 – Aktuelle CVEs erkennen (gebaut als Stufe A, siehe Stand)

Stand der Recherche vom 07.12.2026: Die Angriffe auf frische Lücken kommen an den Web-Fallen ohnehin an, sie werden nur
nicht beim Namen genannt. Laut einer Auswertung von 27 Tagen Honeypot-Verkehr sind nur etwa 0,07 % der Ereignisse
echte Exploit-Anfragen, der Rest Verbindungen und Login-Versuche – genau diese wenigen sollen ein Etikett bekommen.

- **Etiketten:** kleine Liste von Erkennungsmerkmalen je Lücke (Methode, Pfad, Name einer Kopfzeile oder eines
  Formularfelds, Teil des User-Agents). Treffer = `http:exploit` mit Detail `cve=<Nummer>` und Kurzname. Nur
  veröffentlichte Merkmale zur Erkennung, keine Exploits im Code oder in der Doku.
- **Stufe A (klein, nur Node64):** feste Liste im Code mit den derzeit meistangegriffenen Lücken. Recherchiert sind:
  - PHP2Shell (CVE-2026-109618, CVE-2026-109619, PHP-Kern, seit 21.10.2026): POST auf `/` oder `/index.php`,
    `multipart/form-data` mit dem Feld `PHP_SESSION_UPLOAD_PROGRESS`, oft tief verschachtelte Feldnamen, sehr große
    Bodys, Werkzeug-User-Agents `php2shell-*`. Die Bots prüfen laut den Berichten vorher keine Version.
  - WordPress-Kern CVE-2026-87902 (seit 22.09.2026): Einbinden von `pearcmd.php` über die Seitenvorlage.
  - Sangoma Switchvox CVE-2026-9586: POST auf `/pa` mit XML-Feld `PhoneIP`.
  - Node2Shell (CVE-2026-111497, Brotli-Decoder): Merkmale nicht veröffentlicht; nur „Anfrage mit
    `Content-Encoding: br`“ als Verdacht notieren (kein Etikett).
  - Beim Bau ergänzen (Merkmale nachschlagen): Oracle WebLogic CVE-2026-21962, ShowDoc CVE-2025-0520, ProxyLogon,
    GitLab CVE-2023-7028, Next.js `/_next/data/`.
- **Stufe B (der eigentliche Hebel):** Die Liste kommt als Datei von ipv64.net (wie die JA4-Liste der Edges), die
  Sensoren laden sie regelmäßig. Eine neue Lücke ist dann eine Zeile auf dem Server statt eines Releases.
  - Nur Vergleiche „enthält“ auf festen Feldern, keine regulären Ausdrücke aus dem Netz; Anzahl und Länge begrenzt.
  - Gilt nur für Verkehr an den Fallen, nie für echte Zugriffe aus PROXY64-Logs (sonst könnte eine falsche Zeile
    echte Besucher sperren).
  - Portal: eine Datei im Webroot, gepflegt von Hand; kein SQL. Übergabe über `deploy/upload`.
- **Anzeige:** Rangliste „Aktuell angegriffene Lücken“ in Honeypot64 und auf der Informationsseite bei ipv64.net.
- **Verwundbar wirken:** Der Schalter „Verwundbar“ (H8 Phase 5) zeigt für PHP eine Version vor dem Fix.
- **Grenze:** Die Falle sieht den Versuch, nicht die Folgestufen (nichts wird ausgeführt). Für die Blocklist reicht
  das.

## Stand

- Punkte 2, 3, 4: Honeypot64 0.24.0 (`36e865b2`). Neue Arten `proxy:abuse`, `proxy:bruteforce`; Dienst `socks`, Köder `proxy`
  und `ollama`. Nur im Profil „full“, „standard“ bleibt unverändert (keine neuen Ports bei bestehenden Nutzern).
- Punkt 1: Honeypot64 0.25.0 (`9ab77ab5`). Abweichungen vom Plan: Der Abruf ist kein eigenes Ereignis `token:fetched`,
  sondern `http:exploit` mit `bait=<datei>`; Werte wechseln täglich und werden 30 Tage wiedererkannt; Standard an. Der
  PROXY64-Köder liefert keine Köder-Dateien und keine Webshell-Antwort, weil er unter den echten Namen antwortet.
- Punkt 5: Honeypot64 0.26.0. Abweichungen: ein Schalter für alle SSH- und Telnet-Fallen statt je Falle; es gelingt
  ein festes Viertel der Zugangsdaten (aus dem Seed, damit dieselben Daten immer wieder gelingen) und jeder Köder-Wert;
  Arten `ssh:exploit` und `telnet:exploit`.
- Punkt 6: Honeypot64 0.27.0, nur Stufe A. Dennis' Entscheidung vom 07.12.2026: Die Liste bleibt fest im Programm und
  kommt nie von einem Server (Stufe B entfällt); wichtige neue Lücken kommen mit einem Update. Liste in
  `sensor_cve.go` (über 120 Lücken, nur „enthält“-Vergleiche), Detail `cve=<Nummer>`, Art `http:exploit` (Forschungs-
  Scanner bleiben `scanner:research`), Rangliste „Angegriffene Lücken“ in der Übersicht, `by_cve` in der Statistik.
  Node2Shell (CVE-2026-111497) hat kein Etikett, weil keine Merkmale veröffentlicht sind. „Verwundbar wirken“ zeigt
  schon PHP 7.4 (vor dem Fix). Die Rangliste auf der Informationsseite von ipv64.net ist nicht gebaut.
- Portal: keine Änderung nötig. Die neuen Arten folgen dem Muster der API; `proxy:bruteforce` zählt als stark, die
  übrigen wie ein Scan. Wer einen Befehl schickt oder einen Köder-Wert benutzt, hat im selben Bericht ohnehin ein
  Login-Ereignis.
