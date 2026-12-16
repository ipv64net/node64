# Plan: VPN64 (WireGuard in Node64, Cloud Router 64 verwalten, Standorte verbinden)

Stand 2026-11-20, **Plan v12 nach den Vorgaben von Dennis und einer Selbstprüfung (2026-11-22). Die Ergänzung der API (P1) ist live, die Versuche (V0) sind erledigt: Kernel
([Abschnitt 17](#17-ergebnisse-v0--kernel-teil-2026-11-22)) und Cloud Router
([Abschnitt 18](#18-ergebnisse-v0--teil-cloud-router-2026-11-22)). **V1 (lokale VPN-Server), V2 (Cloud Router 64 verwalten) und V3 (Hybrid) sind gebaut** – im Zweig `vpn64`, noch nicht in `main`
([Abschnitt 19](#19-stand-des-baus)).** Alle Entscheidungen sind getroffen; was
technisch noch zu belegen ist, steht in [Abschnitt 15](#15-validitätsprüfung).

Grundlagen: [PLAN-NODE64-DNS64.md](PLAN-NODE64-DNS64.md), [PLAN-NODE64-DYNDNS.md](PLAN-NODE64-DYNDNS.md), Doku des Cloud Routers unter ipv64.net/docs (Seiten
*Cloud Router* und *VPN Gateway*), API v2 des Portals (`/cloud-routers`, `/gateways`, `/peers`).

## Entschieden (Dennis, 2026-11-20)

- **Nur Kernel-WireGuard mit `NET_ADMIN`** – im Container und bei Node64 direkt auf Linux.
- **Standardnetz `10.8.0.0/24`** für den ersten VPN-Server (wie wg-easy), weitere daneben.
- **IPv4 und IPv6 gleichberechtigt von Anfang an.**
- **Hybrid ist Opt-in.** Node64 richtet den Cloud Router 64 **vollständig über die ipv64-API** ein.
- **Node64 baut die Verbindung zum VPN Gateway auf** (als Peer) und betreibt daneben eigene VPN-Server.
- **Node64 meldet die Heimnetze an den Cloud Router** (Routen); dieselben Netze stehen in den AllowedIPs der Geräte,
  sofern dort nicht ohnehin `0.0.0.0/0, ::/0` steht. Geräte im Heimnetz brauchen keine Konfiguration.
- **Zwei Wege = zwei Konfigurationen am Gerät:** eine für VPN64 lokal, eine für den Cloud Router 64. Keine
  Durchleitung eines Tunnels durch den Cloud Router.
- **Site-to-Site muss einfach sein:** zwischen zwei VPN64-Standorten direkt und zwischen zwei oder mehr
  VPN64-Standorten über das VPN Gateway – beides automatisch eingerichtet durch Node64.
- **Der Cloud Router braucht Zeit:** Jede Änderung über die API wird auf dem Server erst nach einer Weile wirksam.
  Node64 muss warten und den Stand zeigen.
- **Reine Verwaltung:** Der Cloud Router 64 lässt sich über das Modul auch dann verwalten, wenn lokal kein VPN-Dienst
  läuft.
- Für den Bau gibt es ein **Testkonto**, in dem Cloud Router frei angelegt werden dürfen.
- **Der Cloud Router bleibt, wie er ist.** Node64 bedient ihn nur über die vorhandene API; am Portal und am Cloud
  Router wird nichts geändert. **Schlüssel für Peers am Cloud Router erzeugt der Cloud Router selbst**, Node64 holt
  die fertige Konfiguration ab.
- **Lokale Schlüssel entstehen in Node64:** VPN-Server, Geräte am lokalen Server, direkte Standort-Verbindungen.
- **NAT:** für Geräte Standard an; bei Standorten fragt Node64 beim Einrichten
  ([6.6](#66-nat-oder-routen-im-router-davor)).
- **So klein wie möglich.** Keine Integration in IPAM64 (vorerst); alles Weitere steht unter
  [Nicht im Umfang](#14-nicht-im-umfang-vorerst).
- **Jede Einsatzart muss für sich laufen:** nur ein lokaler VPN-Server; lokaler Server mit Cloud Router; nur den
  Cloud Router über Node64 verwalten ([Abschnitt 2](#2-umfang-drei-teile-einzeln-nutzbar)).
- **Lokal ohne Grenzen:** beliebig viele VPN-Server und Geräte; **das Netz je Server ist frei einstellbar**
  (`10.8.0.0/24` ist nur der Vorschlag, `10.9.0.0/24` oder jedes andere geht genauso).
- **Schlüssel der lokalen Geräte werden in Node64 gespeichert** (verschlüsselt), damit der QR-Code jederzeit wieder
  gezeigt werden kann.
- **Wörter:** „VPN-Server“, „Geräte“, „Standorte“ statt Interface und Peer.
- **Gegenstellen ohne Node64** (FRITZ!Box, OPNsense …) brauchen keine Sonderbehandlung: VPN64 richtet seine Seite ein
  und gibt eine normale WireGuard-Konfiguration aus.
- **Cloud Router verwalten heißt vollständig:** alle Funktionen der API, auch Starten und Stoppen. Die Firewall des
  Cloud Routers gehört nicht dazu; das Routing muss stimmen.
- **Grenzen der Kontoklasse** (Cloud Router, Gateways, Peers, Traffic) werden eingehalten; Node64 zeigt den Stand, soweit die API ihn nennt (8.4).
- **Reihenfolge der Stufen** legt der Plan fest ([Abschnitt 13](#13-stufen)).
- **Oberfläche im Stil von Node64 mit verbundenen Karten:** Man sieht, was womit verbunden ist; pulsierende Punkte
  zeigen, ob eine Verbindung steht – auch je Gerät ([2.1](#21-oberfläche-verbundene-karten-und-zustandspunkte)).
- **WireGuard-Best-Practices überall:** passende MTU, Keepalive, Preshared Key
  ([6.7](#67-wireguard-vorgaben-mtu-keepalive-preshared-key)).
- **Grenzen der Kontoklasse soll Node64 kennen.** Die Grenzen liefert `GET /plans` schon; die API wird um den
  Stand des Kontos und die Bandbreite ergänzt ([8.4](#84-grenzen-der-kontoklasse)). Fehlt sonst etwas in der API,
  wird es Dennis gemeldet.
- **Ein Cloud Router wird von ipv64 automatisch gelöscht, wenn sein letztes VPN Gateway entfernt wird.** Den Server
  wählt ipv64 beim Anlegen selbst. Beides bleibt so.
- **Design:** modern, nicht überladen, intuitiv – die klickbare Vorschau (Stand 2) ist von Dennis so abgenommen.
- **Getestet wird in einem eigenen, weiteren Testcontainer auf der agentbox (192.168.10.30)** mit dem
  ipv64-Testaccount.

## 1. Ziel in einem Satz

VPN64 ist die eine Stelle in Node64 für WireGuard: **lokale VPN-Server** für die eigenen Geräte, **Verwaltung des
Cloud Router 64** und **Verbindungen zwischen Standorten** – einfach bedienbar, mit Adressen, AllowedIPs und Routen, die
Node64 selbst errechnet und einrichtet.

## 2. Umfang: drei Teile, einzeln nutzbar

| Teil | Was | Braucht |
|---|---|---|
| **A – VPN-Server (lokal)** | WireGuard-Server in Node64, Geräte mit QR-Code, mehrere Server | `NET_ADMIN`, Kernel-WireGuard, UDP-Port von außen |
| **B – Cloud Router 64 verwalten** | Router, Gateways, Peers (mit QR-Code), Routen, Portmapping usw. über die ipv64-API – wie im Portal, nur in Node64 | nur den ipv64-Key der Node; **kein** lokaler VPN-Dienst, kein `NET_ADMIN` |
| **C – Verbinden** | Node64 als Peer am VPN Gateway (Cloud-Verbindung), Heimnetze melden, Geräte mit zwei Wegen, Site-to-Site direkt und über das Gateway | A bzw. B, je nach Vorhaben; `NET_ADMIN` |

Das Modul ist Standard aus. Eingeschaltet zeigt es nur die Teile, deren Voraussetzungen erfüllt sind, und sagt bei
den anderen, was fehlt.

Daraus ergeben sich vier Einsatzarten; jede funktioniert ohne die anderen:

| Einsatzart | Teile | ipv64-Key | `NET_ADMIN` |
|---|---|---|---|
| Nur lokales VPN (wie wg-easy) | A | nein | ja |
| Nur Cloud Router verwalten | B | ja | nein |
| Lokales VPN mit Cloud Router (Hybrid, zwei Profile je Gerät) | A, B, C | ja | ja |
| Standorte verbinden – direkt (A, C) oder über das Gateway (B, C); auch ohne lokalen VPN-Server | C | nur über das Gateway | ja |

### 2.1 Oberfläche: verbundene Karten und Zustandspunkte

Klickbare Vorschau mit Beispieldaten: https://claude.ai/artifact/QJLNxz4onXZGHc6DyNh3jj

- **Übersicht als verbundene Karten** in vier Spalten: „Direkt verbunden“ (Geräte, direkte Standorte) → „Diese
  Node64“ (VPN-Server, Cloud-Verbindung) → „Cloud Router 64“ (VPN Gateway) → „Über den Cloud Router“ (Geräte,
  Standorte, weitere Peers). Zwischen den Karten laufen Linien; auf jeder Linie sitzt ein Punkt.
- **Zustandspunkt** – überall derselbe (Linien, Karten, Tabellen, Menüpunkt), technisch der vorhandene pulsierende
  Punkt aus dem Menü von Node64:

| Punkt | Bedeutung | Wann |
|---|---|---|
| grün, pulsiert | verbunden | letzter Handshake jünger als 3 Minuten |
| grün, ruhig | bereit | Server läuft, gerade niemand verbunden |
| orange, pulsiert | wird eingerichtet | ein Auftrag am Cloud Router läuft |
| grau | getrennt oder ausgeschaltet | kein aktueller Handshake, gestoppt |
| rot | Fehler | z. B. Port lässt sich nicht öffnen, Auftrag gescheitert |

- Linien: durchgezogen grün bei Verbindung, sonst gestrichelt grau. Ein Klick auf eine Karte führt zu den Einzelheiten.
- Am Menüpunkt VPN64 pulsiert der Punkt, sobald irgendein Gerät, ein Standort oder die Cloud-Verbindung verbunden ist.
- Auf dem Handy stehen die Karten untereinander ohne Linien; der Punkt in der Karte bleibt. Wer Bewegung im System
  abgeschaltet hat, sieht die Punkte ohne Pulsieren.
- Reiter: Übersicht, VPN-Server, Cloud Router 64, Standorte. Karten, Tabellen, Knöpfe und Farben wie im übrigen
  Node64 (beide Designs, hell und dunkel).

## 3. Leitlinien

1. **Einfach zuerst.** Assistenten mit wenigen Schritten, danach Tabellen. Alles andere unter „Erweitert“. Vorbild für
   die Bedienung des lokalen Teils ist wg-easy.
2. **Niemand tippt AllowedIPs oder Routen von Hand.** Node64 errechnet sie aus wenigen Fragen, richtet sie auf allen
   beteiligten Seiten ein und zeigt das Ergebnis. Von Hand ändern geht unter „Erweitert“ und wird geprüft.
3. **Eine Wahrheit über Netze.** Jedes Netz hat genau eine Stelle, die es routet ([6.5](#65-wer-routet-was)).
   Überschneidungen werden vor dem Einrichten abgelehnt und erklärt.
4. **Cloud Router ist Zusatz, nie Pflicht.** Ohne ipv64-Key ist der lokale Teil vollständig.
5. **Warten gehört dazu.** Jede Änderung am Cloud Router ist ein Auftrag mit sichtbarem Stand, nie ein stiller
   Aufruf, der „irgendwann“ wirkt ([8.3](#83-aufträge-und-wartezeiten)).
6. **Node64 fasst nur an, was es selbst angelegt hat.** Fremde Einträge im Cloud Router zeigt es an und ändert sie
   nur auf ausdrücklichen Befehl.
7. **Sicher.** Schlüssel verschlüsselt (`secrets.Box`), Preshared Key als Standard, QR-Code nur für
   Administratoren, alles im Audit-Log.

### 3.1 Sicherheit im Überblick

**Schlüssel und Zugangsdaten**

- Private Schlüssel und Preshared Keys liegen verschlüsselt in der Datenbank (`secrets.Box`). Ein Backup enthält sie
  samt `secret.key` – Backups sind damit so schützenswert wie die Schlüssel selbst (Hinweis in der Oberfläche).
- Ein QR-Code ist ein vollständiger Zugang. Anzeigen dürfen ihn nur Administratoren; jede Anzeige steht im Audit-Log
  („QR-Code von Gerät X angezeigt“). Nie über MCP, nie für API-Keys mit Rolle „Nur lesen“, nie in einer
  Environment-Sitzung von einer anderen Node aus.
- Kein Download-Link ohne Anmeldung, keine Schlüssel in Logs, auch nicht auf Stufe debug.
- Einladungen für Standorte: einmal verwendbar, 24 Stunden gültig, in der Datenbank nur als Prüfsumme.
- Wiederherstellen eines Backups auf einem zweiten Rechner dupliziert die Server-Schlüssel. Node64 weist darauf hin
  und bietet „Schlüssel erneuern“ an.

**Was aus dem Tunnel erreichbar ist**

- Weitergeleitet wird nur, was die Auswahl des Geräts erlaubt (nftables, Standard „verwerfen“ für alles aus einem
  VPN-Netz, das keine Regel trifft).
- „Nur Internet“ (Gäste) sperrt alle privaten und lokalen Ziele: RFC 1918, ULA, link-local, `100.64.0.0/10` und alle
  Netze, die an den Schnittstellen der Node anliegen – **auch das öffentliche IPv6-Präfix des Heimnetzes**, das sich
  ändern kann (die Liste wird laufend nachgeführt).
- Auch der Zugriff **auf Node64 selbst** ist geregelt: Gäste erreichen nur DNS; die Oberfläche und die Ports der
  anderen Module nur Geräte von Servern, bei denen „eigenes Netz“ an ist.
- Geräte desselben Servers sehen sich untereinander; bei „Gäste“ ist das aus.
- Das Netz des VPN Gateways gilt nie als „eigenes Netz“ der Oberfläche.

**Cloud Router und Standorte**

- **Wer sein Heimnetz an den Cloud Router meldet, öffnet es für alle Peers dieses Cloud Routers** (die Firewall dort
  steht ab Werk auf „alles erlaubt“) und für Portmappings, die dorthin zeigen. Node64 zeigt vor dem Verbinden, welche
  Peers es gibt, und filtert zusätzlich selbst: Aus der Cloud-Verbindung kommt nur durch, was von erlaubten Absendern
  stammt (Standard: Netz des Gateways und die Netze der verbundenen Standorte). Verkehr aus dem Internet über ein
  Portmapping lässt Node64 nur zu einem Ziel durch, das ausdrücklich freigegeben wurde. Solcher Verkehr kommt mit der
  Adresse des Gateways selbst als Absender an (in V0 gemessen) – daran erkennt ihn Node64.
- **Gemeldete Netze werden nie blind übernommen** – weder aus den Routen des Cloud Routers noch von einem direkt
  verbundenen Standort. Automatisch gilt nur ein privates Netz (RFC 1918, ULA), das sich mit nichts Eigenem
  überschneidet. Alles andere (öffentliche Adressen, `0.0.0.0/0`, ein Netz, das Node64 selbst gehört) braucht eine
  Bestätigung oder wird abgelehnt. Sonst könnte eine Gegenstelle z. B. den Verkehr zu einem DNS-Server an sich ziehen.
- Der Abgleichsdienst zwischen zwei Node64 lauscht nur auf der Tunnel-Adresse, nimmt nur die eine Gegenstelle an und
  kann nichts außer Netzlisten austauschen.
- Vor dem Anlegen eines Cloud Routers zeigt Node64 dieselben Hinweise wie das Portal: Es gelten AGB und
  Datenschutzerklärung von IPv64.net, und der Cloud Router führt keine „No-Log-Policy“.

**Rechte des Programms**

- `NET_ADMIN` im Host-Netz heißt: Node64 darf Schnittstellen, Routen und Firewall **des Hosts** ändern. Das ist für
  ein Programm mit Weboberfläche ein großes Recht. Deshalb: Das Recht ist nur wirksam, solange VPN64 oder der
  Firewall-Helfer eingeschaltet ist; Node64 fasst nur eigene Schnittstellen (`n64…`) und die eigene Tabelle
  `inet node64_vpn64` an. Wer das nicht will, bleibt im Bridge-Netz – dort gilt das Recht nur im Container.
- Schaltet Node64 die Weiterleitung selbst ein (.deb), sperrt es zugleich jede Weiterleitung, die nichts mit VPN64 zu
  tun hat. Der Rechner wird so nicht nebenbei zum Router zwischen all seinen Netzen.

**Datenschutz**

- WireGuard selbst protokolliert nichts. Node64 merkt sich je Gerät nur die letzte Gegenstelle (öffentliche IP) und
  den letzten Handshake. Ein Verlauf „verbunden/getrennt“ ist aus und hat, eingeschaltet, eine Aufbewahrungsfrist
  wie die anderen Module. `docs/DATENSCHUTZ-NEUE-DIENSTE.md` wird ergänzt.

## 4. Begriffe (in der Oberfläche)

| Begriff | Bedeutung | WireGuard |
|---|---|---|
| **VPN-Server** | WireGuard-Server in Node64 mit eigenem Port, Netz und Schlüssel | Interface |
| **Gerät** | ein Zugang: Handy, Laptop | Peer |
| **Standort** | ein ganzes Netz hinter einer Gegenstelle (andere Node64, Router) | Peer mit Netzen dahinter |
| **VPN-Netz** | Adressen im Tunnel, z. B. `10.8.0.0/24` und `fd64:a1b2:c3d4::/64` | Address |
| **Erreichbar über VPN** | Netze, die das Gerät in den Tunnel schickt | AllowedIPs beim Gerät |
| **Weg** | wie ein Gerät ins Heimnetz kommt: direkt (VPN64) oder über den Cloud Router | Endpoint |
| **Cloud-Verbindung** | Node64 als Peer eines VPN Gateways im Cloud Router 64 | eigenes Interface |
| **Auftrag** | eine Änderung am Cloud Router, die noch übertragen wird | – |

## 5. Technik: Kernel-WireGuard

Das Image ist `scratch` (keine Shell, kein `wg`, kein `ip`, kein `iptables`), der Prozess läuft als Benutzer 65532.
`CAP_NET_ADMIN` liegt schon als Datei-Capability am Programm. Node64 steuert alles selbst über Netlink:

| Aufgabe | Weg |
|---|---|
| Schnittstellen anlegen (`n64vpn0` … für VPN-Server, `n64cr0` … für Cloud-Verbindungen, `n64s2s0` … für Standorte), Adressen, Routen | rtnetlink |
| Schlüssel, Peers, AllowedIPs, Zähler, letzter Handshake | WireGuard-Netlink (`wgctrl`) |
| NAT (IPv4 und IPv6), Regeln je Gerät, MSS-Anpassung | nftables, eigene Tabelle `inet node64_vpn64` |
| Beim Stoppen und Ausschalten | Schnittstellen und Tabelle wieder entfernen |

### 5.1 Voraussetzungen je Umgebung (Teile A und C)

| Umgebung | Nötig | Was geht |
|---|---|---|
| **Node64 direkt auf Linux (.deb)** | Rechte hat der Dienst schon. Die Weiterleitung für IPv4 und IPv6 muss an sein: Der Dienst darf sie heute nicht selbst schalten (Härtung `ProtectKernelTunables`), obwohl es mit `NET_ADMIN` technisch ginge – in V1 entscheiden, ob die Unit das erlaubt oder Node64 den einen Befehl nennt | alles |
| **Docker, Host-Netz** | `--cap-add NET_ADMIN`; Weiterleitung auf dem Host (IPv4 schaltet Docker ein, IPv6 `net.ipv6.conf.all.forwarding=1` und `accept_ra=2` an der LAN-Schnittstelle, siehe 5.4) | alles |
| **Docker, Bridge-Netz** | `--cap-add NET_ADMIN`, `-p 51820:51820/udp`, `--sysctl net.ipv4.ip_forward=1`, `--sysctl net.ipv6.conf.all.forwarding=1`; für IPv6 ein Docker-Netz mit IPv6 | Geräte → Heimnetz und Internet mit NAT; Cloud-Verbindung und Standorte nur in Richtung Heimnetz; **kein** Routing ohne NAT |
| **macvlan/ipvlan** | wie Bridge, aber eigene LAN-Adresse | wie Host-Netz |
| Kernel ohne WireGuard (älter als 5.6, manche NAS) | – | nur Teil B |

Empfehlung: **Host-Netz oder direkt auf Linux**, sobald Standorte verbunden werden sollen.

### 5.2 Zu prüfen in V0 (Annahmen, nicht belegt)

- Legt der Prozess als Benutzer 65532 mit `CAP_NET_ADMIN` eine WireGuard-Schnittstelle an, und lädt der Kernel das
  Modul dabei von selbst? (Sonst Hinweis `modprobe wireguard` auf dem Host.)
- Host-Netz mit Docker: Docker setzt die FORWARD-Kette auf DROP. Reicht eine eigene nftables-Tabelle, oder braucht es
  Einträge in `DOCKER-USER` (iptables-nft und iptables-legacy)?
- Kann Node64 im .deb die Weiterleitung selbst einschalten (systemd-Härtung der Unit)?
- NAT66 und IPv6-Weiterleitung im Bridge-Netz.
- Wirkt `NET_ADMIN` für den Benutzer 65532 auch mit `security_opt: no-new-privileges` und mit `cap_drop: ALL` plus
  `cap_add`? (Datei-Capabilities greifen unter `no-new-privileges` nicht.)
- Host mit ufw oder firewalld: Was braucht es dort, damit Weiterleitung und der UDP-Port durchgehen?
- Unprivilegierter LXC (Proxmox) und rootless Docker bzw. Podman: Schnittstelle anlegen, wenn das Modul auf dem Host
  geladen ist.
- Bleibt IPv6 des Hosts erhalten, wenn die Weiterleitung an ist (`accept_ra`)?

### 5.3 WireGuard-Version

- **WireGuard steckt im Linux-Kernel** (seit 5.6, März 2020; von vielen Distributionen auch in ältere Kernel
  übernommen). Node64 bringt kein eigenes WireGuard mit und kann deshalb auch keine veraltete Fassung ausliefern:
  Fehlerbehebungen kommen mit den Kernel-Updates des Hosts.
- Das Protokoll hat **keine Versionen und keine Aushandlung** – jede WireGuard-App und jeder Router mit WireGuard
  passt dazu, unabhängig vom Alter.
- Node64 braucht nur Go-Bibliotheken, die mit dem Kernel sprechen: `golang.zx2c4.com/wireguard/wgctrl` (vom
  WireGuard-Projekt selbst, ohne Versionsnummern, letzter Stand vom 2024-12-31) und ein rtnetlink-Paket.
  `wg`, `wg-quick` und `iptables` werden nicht gebraucht und nicht mitgeliefert.
- Die Voraussetzungs-Prüfung zeigt Kernel-Version und ob WireGuard verfügbar ist. Auf der agentbox (Debian 12, Kernel
  6.1, Docker 29) ist das Modul vorhanden, aber nicht geladen – genau der Fall, den V0 prüft.
- Nicht unterstützt: Kernel ohne WireGuard (ältere Synology-Geräte u. Ä.). Ein WireGuard im Prozess bleibt
  ausgeschlossen (Vorgabe).

### 5.4 Hinweise für den Betrieb im Container

Diese Punkte stehen in der Doku und, wo Node64 sie erkennen kann, als Hinweis in der Voraussetzungs-Prüfung:

| Thema | Hinweis |
|---|---|
| Rechte | `cap_add: NET_ADMIN` genügt. Auf Docker 29 geprüft: funktioniert auch mit `security_opt: no-new-privileges` und mit `cap_drop: ALL` plus `cap_add: NET_ADMIN`, als Benutzer 65532 wie als root. Ohne `NET_ADMIN` meldet der Kernel „operation not permitted“. Kein `privileged`, kein `SYS_MODULE` nötig. Ältere Docker-Versionen nicht geprüft |
| Kernel-Modul | Wird beim ersten Anlegen meist von selbst geladen. Im unprivilegierten LXC (Proxmox), bei rootless Docker und Podman muss es auf dem Host geladen sein (`modprobe wireguard` bzw. `/etc/modules`) |
| Host-Netz | VPN64 legt Schnittstellen, Routen und Regeln **auf dem Host** an (Namen `n64…`). Nach einem Absturz räumt Node64 beim nächsten Start auf |
| Bridge-Netz | Jeder VPN-Server braucht seinen UDP-Port als `-p`. Für später gleich einen Bereich freigeben, z. B. `-p 51820-51829:51820-51829/udp`; sonst muss der Container für jeden weiteren Server neu angelegt werden |
| IPv6 im Bridge-Netz | Braucht ein Docker-Netz mit IPv6 und die Freigabe des Ports auch für IPv6; sonst ist der Server von außen nur über IPv4 erreichbar. **Achtung: Docker schaltet beim Anlegen eines IPv6-Netzes die IPv6-Weiterleitung des Hosts ein** – siehe die nächste Zeile (im Versuch verlor die Box dadurch ihre IPv6-Standardroute) |
| Weiterleitung IPv6 im Host-Netz | Mit `net.ipv6.conf.all.forwarding=1` nimmt Linux keine Router Advertisements mehr an – der Host verliert nach einiger Zeit seine IPv6-Adresse und Route. Abhilfe: `net.ipv6.conf.<LAN-Schnittstelle>.accept_ra=2`. Node64 prüft das und warnt |
| Firewall des Hosts | ufw, firewalld und Docker selbst verwerfen weitergeleitete Pakete ab Werk. Eine eigene Tabelle von Node64 hebt ein Verwerfen an anderer Stelle nicht auf. **Für Docker gelöst:** Node64 trägt im Host-Netz eine Freigabe für seine Schnittstellen in Dockers Kette `DOCKER-USER` ein (über Netlink, bei iptables-nft geprüft) und nimmt sie beim Stoppen wieder heraus. Für ufw und firewalld nennt Node64 die nötige Freigabe; der UDP-Port muss dort ebenfalls offen sein |
| sysctls | Im Container kann Node64 keine Kernel-Einstellungen setzen (nur lesen). Bridge-Netz: `--sysctl …` am Container; Host-Netz: auf dem Host |
| Neustart und Update | Im Host-Netz und im .deb **bleiben die Schnittstellen bei einem Neustart von Node64 stehen** und werden danach nur abgeglichen – so merkt kein Gerät etwas. Verliert der Server doch seinen Zustand (Container im Bridge-Netz neu angelegt, Host neu gestartet), verbinden sich Geräte von selbst wieder: mit laufendem Verkehr nach etwa 15 Sekunden, ohne Verkehr erst beim nächsten Schlüsselwechsel (bis zu 2 Minuten); im Versuch waren es rund 35 Sekunden |
| Uhrzeit | Geht die Uhr der Node nach einem Neustart nach (Raspberry Pi ohne Uhr, bevor die Zeit gestellt ist), lehnen Gegenstellen den Verbindungsaufbau ab. Cloud-Verbindung und Standort-Verbindungen startet Node64 deshalb erst mit plausibler Uhrzeit |
| NAS | Unraid und neuere QNAP bringen WireGuard im Kernel mit; viele Synology-Geräte nicht – dort bleibt nur das Verwalten des Cloud Routers |

### 5.5 Ports

| Port | Richtung | Wozu | Anmerkung |
|---|---|---|---|
| `51820/udp` (Vorschlag), je weiterer Server der nächste | eingehend | lokaler VPN-Server | frei wählbar; im Router als UDP-Weiterleitung (IPv4) und als IPv6-Freigabe für die Node |
| Port des VPN Gateways (vergibt ipv64) | ausgehend, UDP | Cloud-Verbindung zum Server von ipv64 | keine Freigabe nötig; ausgehendes UDP muss erlaubt sein |
| `51820/udp` der Gegenstelle bzw. der eigene | ein- oder ausgehend | Standort direkt | Freigabe nur auf der erreichbaren Seite |
| Abgleich zwischen zwei Node64 | nur im Tunnel | Netzlisten | von außen nicht erreichbar |

- Den UDP-Port öffnet der Kernel, nicht der Prozess. Er erscheint trotzdem in der Port-Übersicht von Node64 (Teil
  „VPN64“) samt Prüfung „wirklich offen?“ und Konfliktprüfung gegen die anderen Module (DNS64 `853/udp`, PROXY64
  `443/udp` …) sowie mit dem passenden `-p` für Docker.
- Die Cloud-Verbindung und direkte Standorte stehen unter „ausgehende Verbindungen“.
- **„Von außen erreichbar“ kann Node64 allein nicht prüfen** – dafür bräuchte es eine Gegenstelle im Internet, die
  einen echten Verbindungsaufbau versucht; ein unbekannter Absender bekommt von WireGuard keine Antwort. Die Anzeige
  lautet deshalb „unbekannt“, bis sich das erste Gerät von einer öffentlichen Adresse verbunden hat, danach „ja,
  zuletzt am …“. Eine echte Prüfung über einen hub (eigenes Prüf-Gerät) ist eine spätere Möglichkeit.
- WireGuard antwortet nicht auf Pakete ohne gültigen Schlüssel. Der offene Port ist für Portscans unsichtbar; ein
  eigener Schutz davor ist nicht nötig.
- Ändert man Port oder Namen eines Servers, brauchen seine Geräte einen neuen QR-Code (wie beim Netz).
- Automatische Portfreigabe im Router (UPnP/PCP) ist nicht vorgesehen.

## 6. Adressplan und Regeln

### 6.1 Beispielnetze (gelten für alle Beispiele und Zeichnungen)

| Netz | IPv4 | IPv6 | Wer |
|---|---|---|---|
| Standort A, Heimnetz | `192.168.178.0/24` | `fd00:0:0:178::/64` (ULA des Routers) und das wechselnde Präfix des Anbieters | FRITZ!Box `.1`, Node64 A `.10`, NAS `.20` |
| Standort A, VPN-Server „Familie“, UDP 51820 | `10.8.0.0/24` | `fd64:a1b2:c3d4::/64` | Node64 `.1`, Handy `.2`, Laptop `.3` |
| Standort A, VPN-Server „Gäste“, UDP 51821 | `10.8.1.0/24` | `fd64:a1b2:c3d4:1::/64` | nur Internet |
| Standort B, Heimnetz | `192.168.50.0/24` | `fd00:0:0:50::/64` | Node64 B `.10` |
| Standort B, VPN-Server | `10.8.10.0/24` | `fd64:b1b2:b3b4::/64` | Node64 B `.1` |
| Standort C, Heimnetz | `192.168.60.0/24` | `fd00:0:0:60::/64` | Node64 C `.10` |
| Cloud Router, VPN Gateway | `10.7.0.0/24` | `fd64::/64` | Gateway `.1`, Node64 A `.2`, Node64 B `.3`, Node64 C `.4`, Handy über Cloud `.10` |

Vorschlag beim Anlegen: erster VPN-Server `10.8.0.0/24`, weitere `10.8.1.0/24`, `10.8.2.0/24` …; Ports ab 51820.
**Netz und Port sind je Server frei einstellbar** – jedes private IPv4-Netz in passender Größe (Vorschlag /24, möglich
von /30 bis /16) und ein IPv6-/64. Wird das Netz eines Servers später geändert, bekommen seine Geräte neue Adressen
und brauchen einen neuen QR-Code; Node64 sagt das vorher. Lokal gibt es keine Obergrenze für Server und Geräte außer
der Größe des Netzes. Für IPv6 erzeugt
Node64 einmal ein zufälliges ULA-Präfix (/48, RFC 4193) und nimmt je Server ein /64 daraus. Das Netz des Gateways gibt
ipv64 vor (Beispiele der API: `10.7.0.1/24`, `fd64::1/64`); Node64 liest es aus und kann es über die API ändern.

Vor jedem Vorschlag prüft Node64 gegen: eigene Schnittstellen und Routen, DHCP-Netze von DNS64, Docker-Netze, vorhandene VPN-Server, Netz des Gateways und die Netze aller bekannten Standorte. Ist `10.8.0.0/24`
belegt (wg-easy auf demselben Host, ein anderer Standort desselben Kontos), schlägt Node64 das nächste freie vor.

### 6.2 IPv4 und IPv6 nebeneinander

- **Endpoint:** Der Server lauscht auf IPv4 und IPv6. Der Name in der Konfiguration hat A und AAAA.
- **Tunnel:** Jedes Gerät bekommt eine IPv4- und eine IPv6-Adresse. DNS im Tunnel: `10.8.0.1` und `fd64:a1b2:c3d4::1`.
- **Internet über Zuhause:** IPv4 mit NAT, IPv6 mit NAT66 (wie wg-easy). Ein eigenes öffentliches IPv6-Präfix für
  Geräte ist eine spätere Option.
- **Heimnetz über IPv6:** Das Präfix des Anbieters wechselt. In die AllowedIPs der Geräte kommt das feste ULA-Netz
  des Routers, falls vorhanden (die FRITZ!Box vergibt es in der Werkseinstellung nur ohne IPv6-Internet; sonst
  erreichen Geräte das Heimnetz über IPv4 oder mit „Alles über Zuhause“). Das wechselnde Präfix meldet Node64 an Cloud Router und Standorte und zieht es bei
  jedem Wechsel nach; in Geräte-Konfigurationen steht es nicht, weil die sonst nach jedem Wechsel falsch wären.
- **Regeln, NAT, Routen und Prüfungen** gelten immer für beide Familien.

### 6.3 Was Node64 je Gerät erzeugt

| „Was darf das Gerät erreichen?“ | AllowedIPs in der Geräte-Konfiguration |
|---|---|
| **Heimnetz** (Standard) | VPN-Netz und Heimnetze: `10.8.0.0/24, 192.168.178.0/24, fd64:a1b2:c3d4::/64, fd00:0:0:178::/64` |
| **Heimnetz und alle Standorte** | zusätzlich die Netze der verbundenen Standorte und des Gateways |
| **Alles über Zuhause** (auch Internet) | `0.0.0.0/0, ::/0` |
| **Nur Internet** (Gast) | `0.0.0.0/0, ::/0`; Node64 sperrt private Netze für dieses Gerät |
| **Nur andere VPN-Geräte** | nur das VPN-Netz |

Auf der Server-Seite steht je Gerät **immer nur seine eigene Adresse** (`10.8.0.2/32, fd64:a1b2:c3d4::2/128`), bei
einem Standort zusätzlich dessen Netze.

Beispiel Handy am Server „Familie“, Auswahl „Heimnetz“ (Profil „Zuhause“):

```ini
[Interface]
PrivateKey = <Schlüssel des Handys>
Address = 10.8.0.2/32, fd64:a1b2:c3d4::2/128
DNS = 10.8.0.1, fd64:a1b2:c3d4::1
MTU = 1420

[Peer]
PublicKey = <Schlüssel des VPN-Servers>
PresharedKey = <PSK>
Endpoint = zuhause.home64.de:51820
AllowedIPs = 10.8.0.0/24, 192.168.178.0/24, fd64:a1b2:c3d4::/64, fd00:0:0:178::/64
PersistentKeepalive = 25
```

Kommt später ein Standort dazu, ändern sich die AllowedIPs der Geräte mit Auswahl „… und alle Standorte“. Node64
markiert diese Geräte als **„Konfiguration veraltet“**, bis der neue QR-Code gescannt wurde. Geräte mit
`0.0.0.0/0, ::/0` betrifft das nie.

### 6.4 Prüfungen vor dem Einrichten (hart)

- Adresse des Geräts liegt im VPN-Netz und ist frei; Node64 vergibt die nächste freie (IPv4 und IPv6 mit gleicher
  Endnummer).
- Kein Netz doppelt: VPN-Netze, Heimnetze, Netz des Gateways und Netze aller Standorte dürfen sich nicht
  überschneiden. WireGuard nimmt bei doppelten AllowedIPs still den letzten Eintrag.
- `0.0.0.0/0, ::/0` nur über die Auswahl, nie gemischt mit Einzelnetzen; immer beide Familien zusammen.
- Node64 schickt seinen eigenen Verkehr nie ungefragt in einen Tunnel.
- Warnung: Heimnetz ist ein Allerweltsnetz (`192.168.178.0/24`, `192.168.0.0/24`, `192.168.1.0/24`) – unterwegs im
  fremden WLAN mit demselben Netz erreicht das Gerät zuhause nichts; **zwischen Standorten ist dasselbe Netz ein
  Fehler** ([10.4](#104-gleiche-netze-an-zwei-standorten)).

### 6.5 Wer routet was

| Netz | gehört | Node64 A | Cloud Router | Router an Standort A (nur ohne NAT) |
|---|---|---|---|---|
| Heimnetz A `192.168.178.0/24`, ULA, Präfix | Router A | direkt angeschlossen | Route über `10.7.0.2` (von Node64 A gemeldet) | – |
| VPN-Netz A `10.8.0.0/24`, `fd64:a1b2:c3d4::/64` | Node64 A | Schnittstelle `n64vpn0` | Route über `10.7.0.2` (gemeldet) | Route → `192.168.178.10` |
| Netz des Gateways `10.7.0.0/24`, `fd64::/64` | Cloud Router | über `n64cr0` | direkt | Route → `192.168.178.10` |
| Standort B `192.168.50.0/24`, `10.8.10.0/24` | Node64 B | über `n64cr0` bzw. `n64s2s0` | Route über `10.7.0.3` (von Node64 B gemeldet) | Route → `192.168.178.10` |

### 6.6 NAT oder Routen im Router davor

Je VPN-Server, Cloud-Verbindung und Standort gibt es den Schalter **„NAT ins Heimnetz“**:

- **An:** Verkehr aus dem Tunnel kommt im Heimnetz mit der Adresse von Node64 an. Keine Route im Router nötig. Geräte
  im Heimnetz können die andere Seite nicht von sich aus ansprechen.
- **Aus:** echte Adressen, beide Richtungen. Node64 zeigt die Liste „Diese Routen im Router eintragen“ (rechte Spalte
  in 6.5) mit Anleitung für FRITZ!Box (*Heimnetz → Netzwerk → Netzwerkeinstellungen → Statische Routingtabelle*, IPv4
  und IPv6) und UniFi (*Settings → Routing → Static Routes*) und prüft mit einem Test durch den Tunnel, ob sie sitzt.

Standard (entschieden): **Geräte** – am lokalen Server und über den Cloud Router – **NAT an**, niemand muss eine Route
eintragen. Bei **Standorten** fragt Node64 beim Einrichten: „Sollen Geräte im Heimnetz den anderen Standort
erreichen?“ Ja = NAT aus mit Routen-Liste, Nein = NAT an.

### 6.7 WireGuard-Vorgaben: MTU, Keepalive, Preshared Key

**MTU.** Regel: Tunnel-MTU = kleinste MTU der Strecke − 60 (außen IPv4) bzw. − 80 (außen IPv6).

| Strecke nach außen | übliche MTU | Tunnel-MTU |
|---|---|---|
| Kabel, Glasfaser, Ethernet ohne PPPoE | 1500 | **1420** (reicht für IPv4 und IPv6 außen) |
| DSL bzw. Glasfaser mit PPPoE | 1492 | 1412 |
| DS-Lite (IPv4 im IPv6-Tunnel des Anbieters) | 1460 | 1400 |
| PPPoE und DS-Lite | 1452 | 1392 |
| unbekannt bzw. Mobilfunk mit Problemen | – | 1280 (kleinster zulässiger Wert für IPv6, geht immer) |

- Vorschlag je VPN-Server: 1420. Beim Einrichten misst Node64 die Strecke nach außen und nimmt die Erkennung von
  DS-Lite aus DynDNS dazu; passt 1420 nicht, schlägt es den kleineren Wert vor. Die MTU ist je Server einstellbar und
  steht als `MTU =` in jeder Geräte-Konfiguration.
- Für weitergeleiteten TCP-Verkehr passt Node64 die MSS immer an die Tunnel-MTU an. Damit funktionieren Webseiten
  auch, wenn eine Strecke unterwegs kleiner ist als gedacht.
- Die eigene Cloud-Verbindung und direkte Standort-Verbindungen bekommen dieselbe gemessene MTU. Profile, die der
  Cloud Router liefert, bleiben, wie er sie liefert.

**Keepalive.**

| Verbindung | Wer sendet | Wert |
|---|---|---|
| Gerät → lokaler VPN-Server | das Gerät (steht in seiner Konfiguration) | 25 s |
| lokaler VPN-Server → Gerät | niemand | aus (schont den Akku, der Server ist ohnehin erreichbar) |
| Node64 → VPN Gateway (Cloud-Verbindung) | Node64 | 25 s, hält den von innen aufgebauten Tunnel hinter NAT und DS-Lite offen |
| Peers am Cloud Router | laut Einstellung des Peers | 25 s (`keepalive` = `00:00:25` über die API) |
| Standort direkt | die Seite, die sich verbindet | 25 s; die erreichbare Seite aus |

**Preshared Key und Schlüssel.**

- Lokal bekommt **jedes Gerät und jeder Standort einen eigenen Preshared Key**, immer. Er steckt im QR-Code.
- Am Cloud Router erzeugt der Cloud Router den Preshared Key. Hat ein Peer, den Node64 anlegt, keinen, lässt Node64
  ihn über die vorhandene API erzeugen (`POST /peers/{id}/rotate-preshared-key`).
- Jedes Gerät, jeder Standort und jeder VPN-Server hat ein eigenes Schlüsselpaar; nichts wird doppelt verwendet. Es
  gibt „Schlüssel erneuern“ je Eintrag.
- Private Schlüssel und Preshared Keys liegen verschlüsselt in der Datenbank und erscheinen nie in Logs, im
  Audit-Log, in API-Antworten für „Nur lesen“ oder im Export ohne Passwort.

**Weitere Vorgaben.**

- AllowedIPs so eng wie möglich: am Server je Gerät nur dessen eigene Adressen.
- `0.0.0.0/0` und `::/0` immer zusammen, DNS im Tunnel – sonst läuft IPv6 oder DNS am Tunnel vorbei.
- „Verbunden“ heißt: letzter Handshake jünger als 3 Minuten (WireGuard erneuert ihn bei Verkehr etwa alle 2 Minuten;
  mit Keepalive also laufend).
- Ein Gerät ausschalten entfernt es sofort aus dem Kernel; Löschen ist endgültig.
- Je VPN-Server ein eigener UDP-Port, der auf IPv4 und IPv6 lauscht; keine Ports, die Node64 selbst schon nutzt.

## 7. Teil A: Lokale VPN-Server

### 7.1 Einrichtung (Assistent)

1. **Voraussetzungen und Adresse:** Prüfung von `NET_ADMIN`, Kernel-Modul und Weiterleitung. Name, unter dem Node64
   von außen erreichbar ist (Vorschlag aus DynDNS), Port 51820/UDP, Hinweis „Im Router UDP 51820 auf 192.168.178.10
   weiterleiten, für IPv6 die Freigabe für Node64“. Erkennt DynDNS DS-Lite oder CGNAT: Hinweis auf IPv6 und auf den
   Cloud Router.
2. **Zugriff:** Was dürfen Geräte erreichen? – Standard für neue Geräte.
3. **Erstes Gerät:** Name → QR-Code und Datei.

### 7.2 Oberfläche

- **Übersicht:** je VPN-Server eine Karte (Name, Port, Netze, NAT, von außen erreichbar), darunter die Tabelle der
  Geräte: Name, Adressen, Zugriff, Wege, zuletzt verbunden, Verkehr, an/aus, „Konfiguration veraltet“.
- **Gerät:** QR-Code, Datei, Text je Weg; Zugriff ändern; Schlüssel erneuern; Ablaufdatum (Gast); löschen.
- **Mehrere Server** von Anfang an: Tabelle, jeder mit eigenem Port, Netz und Schlüssel („Familie“, „Gäste“).
- **Erweitert je Server:** Netze, Port, MTU, Keepalive, DNS, NAT, eigene AllowedIPs, Regeln.

### 7.3 Zusammenspiel mit den anderen Modulen

| Modul | Nutzen |
|---|---|
| DynDNS | Name für den Endpoint (A und AAAA); Erkennung DS-Lite/CGNAT; Wechsel des IPv6-Präfixes |
| DNS64 | DNS für die Geräte (Filter auch unterwegs); läuft DNS64 nicht, der Router bzw. ein einstellbarer Resolver |
| Ports | UDP-Ports in der Übersicht, Konfliktprüfung, Docker-Hinweis |
| Benachrichtigungen | Gerät verbunden/lange nicht gesehen, Cloud-Verbindung oder Standort getrennt, Auftrag fehlgeschlagen |
| Prometheus, API, MCP | Zustand und Verkehr; alles, was die Oberfläche kann |

### 7.4 Sicherheit

- Private Schlüssel verschlüsselt in der Datenbank; wahlweise „Schlüssel bleibt auf dem Gerät“.
- Preshared Key je Gerät als Standard.
- QR-Code, Datei und Schlüssel nur für Administratoren. Kein Download-Link ohne Anmeldung.
- Regeln je Gerät in nftables; weitergeleitet wird nur, was die Auswahl des Geräts erlaubt.

## 8. Teil B: Cloud Router 64 verwalten

Läuft **ohne lokalen VPN-Dienst** und ohne `NET_ADMIN`; es braucht nur den ipv64-Key der Node.

### 8.1 Umfang: alles, was die API kann – außer der Firewall

| Bereich | Funktionen (API v2) |
|---|---|
| Cloud Router | anzeigen, anlegen, umbenennen; Traffic-Stand und „gedrosselt“; löschen = sein letztes VPN Gateway entfernen (ipv64 löscht den Cloud Router dann selbst) |
| VPN Gateways | anlegen, Name, Netze IPv4/IPv6, **stoppen und starten**, Server und Port anzeigen, Schlüssel erneuern, Traffic-Zähler zurücksetzen, löschen (mit allen Peers) |
| Peers | anlegen, Name, Adressen IPv4/IPv6, DNS, Keepalive, fester Endpoint, Site-to-Site, **stoppen und starten**, Schlüssel und Preshared Key erneuern, **Konfiguration mit QR-Code**, Zustand (letzter Handshake, aktuelle Gegenstelle, Verkehr), löschen |
| AllowedIPs je Peer („Client Site“) | anzeigen, hinzufügen, entfernen |
| **Routen** | anzeigen (auch System-Routen), anlegen (Ziel, Gateway, Peer, Distanz), **aus- und einschalten**, löschen |
| Portmapping | anzeigen, anlegen (TCP/UDP, Adresse des Servers oder eigene), aus- und einschalten, löschen |
| Öffentliche IPs | anzeigen, eigene IPv6 hinzufügen, aus- und einschalten, löschen |
| OSPF je Gateway | einschalten, Area, Version, Kosten, ausschalten |

**Routing-Hilfe:** Bei Routen prüft Node64 vor dem Anlegen: Ziel und Gateway gleiche Familie, Gateway ist die
Tunnel-Adresse des gewählten Peers, kein Ziel doppelt, keine Überschneidung mit dem Netz des Gateways. Bei jedem Peer
zeigt es nebeneinander, welche Netze der Cloud Router **zu ihm** routet und welche Netze **er** in den Tunnel schickt
(AllowedIPs) – daran sieht man sofort, wenn eine Seite fehlt.

**Was Node64 bewusst nicht anbietet:** die Firewall des Cloud Routers. Was die API nicht hergibt und deshalb im
Portal bleibt: die Live-Routing-Tabelle, die Liste der letzten Verbindungen und die Live-Daten von OSPF. Eine Route
lässt sich nicht ändern, nur löschen und neu anlegen – das erledigt Node64 als einen Auftrag. Den Server eines neuen
Cloud Routers weist ipv64 zu.

### 8.2 Oberfläche

- Baum wie im Portal, aber aufgeräumt: **Cloud Router → VPN Gateways → Peers**; Routen, Portmapping, öffentliche IPs
  und OSPF als Reiter bzw. unter „Erweitert“.
- Jeder Eintrag zeigt seinen Zustand: bereit, wird übertragen, gestoppt, wird gelöscht.
- Was Node64 selbst angelegt hat (Cloud-Verbindung, Geräte, Standorte), ist gekennzeichnet und verweist auf die
  Stelle in Teil A bzw. C; alles andere ist „im Portal angelegt“ und genauso bedienbar.
- Schlüssel der Peers erzeugt der Cloud Router, wie im Portal. Node64 holt die fertige Konfiguration bei Bedarf über
  die API (`GET /peers/{id}/config`) und zeigt sie als QR-Code, Text und Datei; gespeichert wird sie in Node64 nicht.
  Einzige Ausnahme ist die eigene Cloud-Verbindung (9.1).

### 8.3 Aufträge und Wartezeiten

Der Cloud Router übernimmt Änderungen nicht sofort. Die API antwortet mit „angenommen“ (202) und führt Zustände:
Gateway `creating` → `applying` → `ready`, Peer `applying` → `ready`, Routen und Portmapping „wird übertragen“. Solange
etwas läuft, lehnt die API weitere Änderungen am selben Gateway bzw. Peer ab (409, „später erneut“).

Node64 führt deshalb **Aufträge**:

- Jede Änderung wird ein Auftrag mit Schritten, die **nacheinander** laufen (je Gateway immer nur einer); zwischen den
  Schritten fragt Node64 den Zustand ab, bis `ready`.
- Aufträge sind **gespeichert**: Nach einem Neustart von Node64 laufen sie an der richtigen Stelle weiter. Jeder
  Schritt lässt sich gefahrlos wiederholen (erst prüfen, was schon da ist).
- Die Oberfläche zeigt je Eintrag „wird bei ipv64 eingerichtet … Schritt 3 von 6“ und aktualisiert sich selbst. Ein
  QR-Code erscheint erst, wenn der Peer auf dem Server bereit ist.
- Dauert ein Schritt ungewöhnlich lange, bleibt der Auftrag stehen und meldet das (Oberfläche und Benachrichtigung),
  statt halb fertig weiterzumachen. Abbrechen räumt auf, was der Auftrag angelegt hat.
- Welche Zeiten üblich sind, messen wir in V0 mit dem Testkonto und stellen die Wartegrenzen danach ein.

### 8.4 Grenzen der Kontoklasse

Die Grenzen stehen in der Kontoklasse (`user_class`): Anzahl Cloud Router (`cloud_router`), VPN Gateways
(`vpn_gateways`), Peers (`vpn_peers`), Bandbreite (`vpn_queue`) und Traffic (`vpn_traffic`).

**Was die API v2 dazu liefert** (Stand vor P1, nach genauer Prüfung beider API-Dateien):

| Aufruf | Liefert |
|---|---|
| `GET /plans` (ohne Anmeldung) | je Kontoklasse `cloud_routers`, `vpn_gateways`, `vpn_peers`, `vpn_traffic_gb` – Node64 liest das schon und zeigt es unter „Account-Klassen“ |
| `GET /me` | die Kontoklasse des Kontos (`plan.id`) und den Traffic (`vpn_traffic_gb`: verbraucht, Grenze, gedrosselt) |

Die Grenzen waren also schon abrufbar. Es fehlten nur **der Stand des Kontos** (wie viel angelegt ist) und die
**Bandbreite**.

**P1 – vorbereitet am 2026-11-22** (Portal-Commit `cbe4d8b`, Übergabe in `deploy/upload/`, Doku ipv64.net
`49ece3a`):

| Aufruf | Neu | Quelle |
|---|---|---|
| `GET /me` → `usage.cloud_routers` | `used`, `limit` | Anzahl in `virtual_router`, `user_class.cloud_router` |
| `GET /me` → `usage.vpn_gateways` | `used`, `limit` | Anzahl in `vpn_gateways`, `user_class.vpn_gateways` |
| `GET /me` → `usage.vpn_peers` | `used`, `limit` | Anzahl in `vpn_gw_wg_peers`, `user_class.vpn_peers` |
| `GET /plans` → `limits.vpn_bandwidth_mbit` | Zahl je Kontoklasse | `user_class.vpn_queue` |

Gezählt wird genau wie im Portal vor dem Anlegen (alle Einträge des Accounts). Auf eigenen (privaten) Servern darf
weiter über die Grenze hinaus angelegt werden; `used` kann dann größer sein als `limit`. Nur zusätzliche Felder,
keine Änderung an der Datenbank oder am Cloud Router. Geprüft mit `php -l` und einem Funktionstest gegen die
Test-Datenbank.

Node64 hält sich so an die Grenzen:

- Es zeigt Kontoklasse, Traffic, Bandbreite und „3 von 10 Peers“, „1 von 2 Gateways“, „1 von 1 Cloud Router“.
- **Vor** jedem Anlegen prüft es gegen die Grenze und bietet den Knopf gar nicht erst an, wenn sie erreicht ist; dazu
  der Verweis auf die Preisseite.
- Aufträge mit mehreren Schritten (Hybrid einrichten, Standort verbinden, Gerät mit Cloud-Weg) rechnen vorher aus,
  was sie anlegen müssen, und starten nur, wenn alles hineinpasst.
- Lehnt ipv64 trotzdem ab (`limit_reached`, z. B. weil gleichzeitig im Portal etwas angelegt wurde), erscheint eine
  klare Meldung, Node64 versucht es nicht erneut, und ein laufender Auftrag räumt auf.
- Trifft Node64 auf eine API ohne die neuen Einträge in `GET /me`, zählt es selbst aus `GET /cloud-routers` und
  nimmt die Grenzen aus `GET /plans`.
- Ist der Traffic aufgebraucht, zeigt Node64 „gedrosselt“ an Cloud-Verbindung, Geräten und Standorten.

Lokale VPN-Server und ihre Geräte sind davon nie betroffen.

### 8.5 Lücken der API

Stand der Prüfung am Code vom 2026-11-20, mit den Antworten von Dennis:

| Thema | Ergebnis |
|---|---|
| Grenzen der Kontoklasse | Cloud Router, Gateways, Peers, Traffic stehen in `GET /plans`; Stand des Kontos und Bandbreite fehlten → **mit P1 ergänzt** (8.4) |
| Einen Cloud Router löschen | keine Lücke: ipv64 löscht ihn mit dem letzten VPN Gateway |
| Server beim Anlegen wählen | keine Lücke: ipv64 wählt den Server |
| Live-Routing-Tabelle, letzte Verbindungen eines Peers, Live-Daten von OSPF | nicht in der API; bleiben im Portal, für VPN64 nicht nötig |
| Eine Route ändern | nicht in der API; Löschen und neu Anlegen reicht |

Für alles Weitere (Gateways, Peers, AllowedIPs, Routen, Portmapping, öffentliche IPs, OSPF, Stoppen und Starten)
ist die API vollständig.

## 9. Teil C: Hybrid – Node64 am Cloud Router

### 9.1 Einrichtung („Mit Cloud Router 64 verbinden“)

Node64 zeigt vorher, was es anlegen wird und was im Konto schon vorhanden ist (8.4), und erledigt dann alles als einen Auftrag:

| Schritt | API | Ergebnis |
|---|---|---|
| Cloud Router und Gateway wählen oder neu anlegen | `GET/POST /cloud-routers`, `POST /cloud-routers/{id}/gateways` | Server, Port, Netz des Gateways |
| Netz des Gateways bei Überschneidung ändern | `PATCH /gateways/{id}` | keine Überschneidung mit lokalen Netzen |
| Peer für Node64: den Peer übernehmen, den ein neuer Cloud Router schon mitbringt, sonst einen anlegen; Name, Site-to-Site, Keepalive 25 s | `POST /gateways/{id}/peers`, `PATCH /peers/{id}` | Adressen `10.7.0.2`, `fd64::2`; Schlüssel und Preshared Key erzeugt der Cloud Router |
| **Heimnetze und VPN-Netze melden** (IPv4 und IPv6) | `POST /cloud-routers/{id}/routes` | Cloud Router routet zu Node64 |
| AllowedIPs des Peers setzen: **die Vorgabe `0.0.0.0/0, ::/0` entfernen**, dann Netz des Gateways und Netze der anderen Standorte eintragen | `POST/DELETE /peers/{id}/allowed-ips` | stehen danach in der Konfiguration; ohne das Entfernen würde Node64 seinen ganzen Verkehr in den Tunnel schicken |
| **Fertige Konfiguration abholen** | `GET /peers/{id}/config` | Schlüssel, Endpoint und AllowedIPs kommen vom Cloud Router; Node64 speichert sie verschlüsselt |
| Cloud-Verbindung lokal starten, Handshake abwarten | – | „verbunden“ |

**Vor dem Verbinden** zeigt Node64, was es anlegen wird, welche Peers der gewählte Cloud Router schon hat (sie
erreichen danach das Heimnetz) und die Hinweise von IPv64.net zu AGB, Datenschutz und Protokollierung
([3.1](#31-sicherheit-im-überblick)).

**Abgleich:** Node64 vergleicht regelmäßig und bei jeder lokalen Änderung (neues Heimnetz, neues IPv6-Präfix, neuer
VPN-Server) und zieht nach. Im Portal von Hand Geändertes zeigt Node64 als Abweichung. Beim Trennen räumt es auf.

Die Cloud-Verbindung auf Node64 (Schnittstelle `n64cr0`) – genau die Konfiguration, die der Cloud Router liefert.
Ändern sich die Netze, setzt Node64 die AllowedIPs über die API neu und holt die Konfiguration erneut ab:

```ini
[Interface]
PrivateKey = <vom Cloud Router erzeugt>
Address = 10.7.0.2/32, fd64::2/128

[Peer]
PublicKey = <Schlüssel des VPN Gateways>
PresharedKey = <PSK>
Endpoint = <vpn-server>.ipv64.net:<Port des Gateways>
AllowedIPs = 10.7.0.0/24, fd64::/64, <Netze der anderen Standorte>
PersistentKeepalive = 25
```

Der Tunnel wird von innen aufgebaut und funktioniert hinter DS-Lite und CGNAT ohne Portfreigabe.

### 9.2 Geräte mit zwei Wegen = zwei Profile

Je Gerät wählbar: **„Direkt“, „Cloud Router“ oder „Beide“.**

- **Direkt:** Profil „Zuhause“ wie in 6.3 (Peer am lokalen VPN-Server).
- **Cloud Router:** Node64 legt für das Gerät einen Peer am Gateway an (Auftrag), setzt Name, DNS und AllowedIPs
  über die API und holt das fertige Profil „Zuhause über Cloud“ vom Cloud Router ab:

```ini
[Interface]
PrivateKey = <vom Cloud Router erzeugt>
Address = 10.7.0.10/32, fd64::10/128
DNS = 10.8.0.1

[Peer]
PublicKey = <Schlüssel des VPN Gateways>
PresharedKey = <PSK>
Endpoint = <vpn-server>.ipv64.net:<Port des Gateways>
AllowedIPs = 10.7.0.0/24, fd64::/64, 10.8.0.0/24, fd64:a1b2:c3d4::/64, 192.168.178.0/24, fd00:0:0:178::/64
PersistentKeepalive = 25
```

- **Beide:** zwei QR-Codes nebeneinander, mit klaren Namen. Am Gerät schaltet man um. Node64 zeigt je Gerät, über
  welchen Weg es zuletzt verbunden war. Ob der direkte Weg von außen gerade funktioniert, kann Node64 allein nicht
  prüfen (5.5).
- Der Weg „Cloud Router“ geht auch **ohne lokalen VPN-Server** (nur Cloud-Verbindung): Dann ist der Cloud Router der
  einzige Eingang, z. B. hinter DS-Lite.
- DNS im Cloud-Profil: Der Cloud Router kennt je Peer genau **eine** DNS-Adresse. Node64 setzt seine VPN-Adresse
  (`10.8.0.1`), ohne lokalen VPN-Server seine Adresse im Heimnetz (`192.168.178.10`).
- Zu beachten: je Gerät ein Peer (Grenze der Kontoklasse); Verkehr zählt gegen Traffic und Bandbreite des Kontos.

Eine einzige Konfiguration für beide Wege ist nicht geplant. Sie ginge nur, wenn das VPN Gateway denselben Schlüssel
und Port hätte wie der lokale VPN-Server; das kann die API heute nicht, und dasselbe Netz läge an zwei Orten.

## 10. Teil C: Standorte verbinden (Site-to-Site)

### 10.1 Zwei Wege

| | **Direkt** (VPN64 ↔ VPN64) | **Über das VPN Gateway** |
|---|---|---|
| Passt, wenn | zwei Standorte, mindestens einer ist von außen erreichbar | zwei oder mehr Standorte; auch wenn alle hinter DS-Lite/CGNAT sitzen |
| Verkehr läuft | direkt zwischen den Standorten | über ipv64 (Traffic und Bandbreite des Kontos) |
| Einrichtung | Einladung von Node64 A, einfügen in Node64 B | an jedem Standort „Mit Cloud Router verbinden“ und denselben Cloud Router wählen |
| Weitere Standorte | je Paar eine Verbindung | einfach dazunehmen |

Node64 schlägt den Weg vor: direkt, wenn ein Standort von außen erreichbar ist und es nur zwei sind; sonst über das
Gateway. Beides lässt sich mischen.

### 10.2 Direkt zwischen zwei VPN64-Standorten

1. **Standort A:** „Standort verbinden → Einladung erstellen“. Node64 A legt an seinem VPN-Server einen Eintrag vom
   Typ Standort an und erzeugt eine **Einladung** (ein Text bzw. eine Datei, wie ein Passwort zu behandeln, kurze
   Gültigkeit): Endpoint, öffentlicher Schlüssel, PSK, Tunnel-Adressen, die Netze von A und ein Einmal-Geheimnis.
2. **Standort B:** „Standort verbinden → Einladung einfügen“. Node64 B prüft die Netze auf Überschneidung, zeigt, was
   eingerichtet wird, und baut die Verbindung auf (Schnittstelle `n64s2s0`).
3. **Abgleich durch den Tunnel:** Beide Nodes tauschen danach ihre Netzlisten selbst aus (kleiner, mit dem
   Einmal-Geheimnis gesicherter Dienst nur auf der Tunnel-Adresse) und halten sie aktuell: neues VPN-Netz, anderes
   IPv6-Präfix, weiteres Heimnetz. B erzeugt dabei ein eigenes Schlüsselpaar und ersetzt das aus der Einladung.
4. Beide Seiten zeigen den Standort mit Zustand, Netzen und – bei „NAT aus“ – der Routen-Liste für den Router.

Ergebnis im Beispiel (B verbindet sich mit A):

| Wo | AllowedIPs |
|---|---|
| Node64 A, Eintrag „Standort B“ | Tunnel-Adresse von B, `192.168.50.0/24`, `10.8.10.0/24`, `fd00:0:0:50::/64`, `fd64:b1b2:b3b4::/64` |
| Node64 B, Verbindung zu A | Tunnel-Adresse von A, `192.168.178.0/24`, `10.8.0.0/24`, `fd00:0:0:178::/64`, `fd64:a1b2:c3d4::/64` |

Die Gegenstelle muss keine Node64 sein. Für jeden Router mit WireGuard (FRITZ!Box, OPNsense, UniFi) legt man den
Standort an, trägt die Netze dahinter einmal ein und bekommt eine normale WireGuard-Konfiguration. VPN64 richtet nur
seine Seite ein; eine Sonderbehandlung einzelner Hersteller gibt es nicht. Der automatische Abgleich der Netze läuft
nur zwischen zwei Node64.

### 10.3 Mehrere Standorte über das VPN Gateway

- Jeder Standort führt „Mit Cloud Router 64 verbinden“ aus (9.1) und wählt **denselben Cloud Router** – möglich, weil
  alle Nodes denselben ipv64-Account nutzen.
- Jeder Standort **meldet** seine Netze als Routen über seine eigene Tunnel-Adresse.
- Jeder Standort **lernt** die Netze der anderen aus der API (Routen und Peers des Cloud Routers) und trägt sie in die
  AllowedIPs seiner Cloud-Verbindung ein. Kommt ein Standort dazu oder ändert sich ein Netz, ziehen alle beim
  nächsten Abgleich nach – niemand tippt etwas.
- Welche fremden Netze ein Standort übernimmt, ist wählbar („alle Standorte“ als Standard, einzelne abwählbar).
- Automatisch übernommen werden nur private Netze ohne Überschneidung; alles andere braucht eine Bestätigung
  ([3.1](#31-sicherheit-im-überblick)). Dasselbe gilt für Netze, die ein direkt verbundener Standort meldet.

Ergebnis im Beispiel mit drei Standorten:

| Wo | Eintrag |
|---|---|
| Cloud Router, Routen | A: `192.168.178.0/24`, `10.8.0.0/24` über `10.7.0.2` · B: `192.168.50.0/24`, `10.8.10.0/24` über `10.7.0.3` · C: `192.168.60.0/24` über `10.7.0.4` (IPv6 entsprechend) |
| Node64 A, Cloud-Verbindung | `10.7.0.0/24, fd64::/64` und die Netze von B und C |
| Node64 B, Cloud-Verbindung | `10.7.0.0/24, fd64::/64` und die Netze von A und C |
| Node64 C, Cloud-Verbindung | `10.7.0.0/24, fd64::/64` und die Netze von A und B |
| Router je Standort (nur „NAT aus“) | Routen für alle fremden Netze → eigene Node64 |

### 10.4 Gleiche Netze an zwei Standorten

Der häufigste Stolperstein: Zwei FRITZ!Boxen haben beide `192.168.178.0/24`, zwei frische VPN64 beide `10.8.0.0/24`.

- **Gleiches Heimnetz:** Node64 erkennt es vor dem Einrichten (beim Einfügen der Einladung bzw. am Cloud Router an
  der schon vorhandenen Route) und richtet **nicht** ein. Meldung mit Abhilfe: an einem Standort das Heimnetz
  umstellen.
- **Gleiches VPN-Netz:** Node64 schlägt vor, das VPN-Netz des hinzukommenden Standorts auf das nächste freie
  umzustellen (z. B. `10.8.10.0/24`); die Geräte dort brauchen dann einen neuen QR-Code. Wer das nicht will, lässt das
  VPN-Netz dieses Standorts ungemeldet – dann erreichen dessen VPN-Geräte den anderen Standort mit der Adresse ihrer
  Node64 (NAT), sind aber von dort nicht erreichbar.
- Damit das selten nötig ist: Ein Standort, der schon mit einem Cloud Router verbunden ist, wählt beim Anlegen eines
  VPN-Servers gleich ein Netz, das kein anderer Standort nutzt.

## 11. Übersicht: Was geht wo

| Vorhaben | Ohne `NET_ADMIN` | Bridge-Netz | Host-Netz / Linux, NAT an | Host-Netz / Linux, NAT aus |
|---|---|---|---|---|
| Cloud Router verwalten (Teil B) | ja | ja | ja | ja |
| Handy → Heimnetz, Internet | nein | ja | ja | ja (Routen im Router) |
| Cloud-Verbindung, Netze melden | nein | ja | ja | ja |
| Gerät über Cloud Router → Heimnetz | nein | ja | ja | ja |
| Anderer Standort → dieses Heimnetz | nein | ja | ja | ja |
| Dieses Heimnetz → anderer Standort | nein | nein | nein | ja (Routen im Router) |
| Heimnetz → VPN-Gerät | nein | nein | nein | ja |

Für ein vollwertiges Site-to-Site (beide Richtungen) braucht jeder Standort Host-Netz oder Linux und „NAT aus“.

## 12. Technik im Code

- Neues Modul `internal/vpn64` (Name `vpn64`, Standard aus, eigene Version 0.x, Changelogs DE/EN, Texte zweisprachig),
  im Menü nach IPAM64. Reiter: Übersicht, VPN-Server, Cloud Router 64, Standorte.
- Tabellen (eigener Migrations-Scope): `vpn64_servers`, `vpn64_devices`, `vpn64_sites`, `vpn64_nets` (Netze je
  Standort und Quelle), `vpn64_uplinks` (Cloud-Verbindungen samt Kennungen im Portal), `vpn64_jobs` und
  `vpn64_job_steps` (Aufträge), `vpn64_rules`.
- Vier Schichten: **Rechenlogik** (Adressen, AllowedIPs, Routen, Prüfungen – ohne Netzwerk, vollständig getestet; dort
  liegen die Fehler, die Nutzer treffen), **Kernel** (Netlink, nftables; nur Linux), **Cloud** (API-Client, Aufträge,
  Abgleich), **Standort-Abgleich** (Dienst im Tunnel).
- Neue Abhängigkeiten: `wgctrl`, ein rtnetlink-Paket; `google/nftables` ist schon da.
- `internal/ipv64api` um Cloud Router erweitern (Router, Gateways, Peers, Schlüssel, AllowedIPs, Routen, Portmapping).
- QR-Code im Server erzeugen, keine externe Stelle.
- README, Compose-Beispiel und .deb: `cap_add: NET_ADMIN`, `51820/udp`, sysctls; Ports in `ports.Registry`.
- Tests gegen den Cloud Router: ein nachgebauter API-Server mit einstellbaren Wartezeiten und Zuständen für die
  Aufträge; dazu Läufe gegen das Testkonto.

## 13. Stufen

Die Reihenfolge steht fest. Jede Stufe ist für sich nutzbar und kann veröffentlicht werden.

| Stufe | Inhalt | Ergebnis | Warum an dieser Stelle |
|---|---|---|---|
| **V0** | **Erledigt am 2026-11-22 (Abschnitte 17 und 18); die Reste stehen dort.** Versuche: Kernel-WireGuard aus dem scratch-Image, NAT und Weiterleitung IPv4/IPv6 in Bridge-Netz, Host-Netz und .deb, MTU; im eigenen Testcontainer auf der agentbox mit dem Testkonto: Wartezeiten, Konfiguration abholen, Routen IPv4/IPv6, Heimnetz über das Gateway erreichbar | Annahmen aus Abschnitt 15 belegt | verhindert, dass V1 und V3 auf falschen Annahmen stehen |
| **P1** | Portal: `GET /me` um den Stand des Kontos (Cloud Router, Gateways, Peers) und `GET /plans` um die Bandbreite ergänzen (8.4), OpenAPI, Übergabe, Doku ipv64.net – **live seit 2026-11-22, geprüft** | Node64 kennt Stand und Grenzen | klein und unabhängig; sollte vor V2 live sein |
| **V1** | Modul; **Teil A**: VPN-Server (beliebig viele, Netz frei, IPv4/IPv6), Geräte, QR-Code/Datei, NAT, MSS-Anpassung, Zugriffsauswahl, DNS, Zustand, Prüfung der Voraussetzungen, API, Doku | lokales VPN wie wg-easy | Hauptzweck des Moduls; legt Kernel-Schicht und Rechenlogik, auf denen alles aufbaut |
| **V2** | **Teil B**: Cloud Router vollständig verwalten (8.1), Aufträge mit Warten und Fortsetzen, Grenzen der Kontoklasse | Cloud Router in Node64, auch ohne lokalen Dienst | braucht nur den API-Teil; der wird in V3 und V4 wiederverwendet |
| **V3** | **Teil C, Hybrid**: Cloud-Verbindung, Netze melden, Abgleich, Geräte mit zwei Profilen, Filter für Verkehr aus der Cloud-Verbindung | Hybrid | setzt V1 (Kernel) und V2 (Aufträge) zusammen |
| **V4** | **Teil C, Standorte**: mehrere Standorte über das Gateway (melden und lernen), direkt per Einladung, „NAT aus“ mit Routen-Liste und Test, Prüfung gleicher Netze | Site-to-Site | braucht die Cloud-Verbindung aus V3 und ist der anspruchsvollste Teil beim Routing |
| **V5** | nur bei Bedarf: Regeln je Gerät, Gast mit Ablauf, Benachrichtigungen, Prometheus, MCP | Abrundung | – |

Der API-Teil von V2 hängt nicht am Kernel und kann schon während V1 entstehen.

## 14. Nicht im Umfang (vorerst)

- **Änderungen am Cloud Router selbst.** Node64 nutzt die API v2, wie sie ist. Einzige Ergänzung der API: der
  Stand des Kontos in `GET /me` und die Bandbreite in `GET /plans` (8.4, P1).
- **Die Firewall des Cloud Routers** und alles, was die API nicht anbietet (siehe 8.1).
- **Eigene Schlüssel für Peers am Cloud Router.** Die erzeugt der Cloud Router.
- **Integration in IPAM64** (VPN-Netze als Präfixe, Geräte als Adressen).
- **Eine einzige Konfiguration für beide Wege** und jede Art von Durchleitung.
- Routen per DHCP verteilen, Übersetzung gleicher Netze (1:1-NAT), Cluster, Cloud Router als Ausgang ins Internet,
  eigenes öffentliches IPv6-Präfix für Geräte.

## 15. Validitätsprüfung

### 15.1 Gegen den Code der API v2 geprüft (Stand des Portals vom 2026-11-20)

| Annahme im Plan | Befund |
|---|---|
| Cloud Router, Gateways, Peers anlegen; Peers und Gateways stoppen/starten; löschen | vorhanden (`POST`, `PATCH … disabled`, `DELETE`); ein Cloud Router verschwindet mit seinem letzten Gateway |
| Netz des Gateways und Adressen der Peers änderbar | ja (`PATCH`, IPv4 und IPv6 in CIDR) |
| Schlüssel erzeugt der Cloud Router, fertige Konfiguration abholbar | ja (`GET /peers/{id}/config`, auch als Text); solange der Peer noch entsteht: „später erneut“ |
| AllowedIPs je Peer setzen | ja, einzeln hinzufügen und entfernen |
| Routen mit Ziel, Gateway, Peer, Distanz; IPv4 und IPv6 | ja; ändern nur als Löschen und neu Anlegen; aus- und einschaltbar; System-Routen nicht löschbar |
| Andere Standorte aus den Routen lernen | ja: jede Route nennt Ziel, Gateway und Peer |
| Alles läuft asynchron | ja: Antwort 202, Zustände `creating`/`applying`/`ready`/`deleting`, Ablehnung 409 solange etwas läuft |
| Grenzen der Kontoklasse vorab abfragbar | ja über `GET /plans` (Cloud Router, Gateways, Peers, Traffic); der Stand des Kontos und die Bandbreite kommen mit P1 (8.4) |
| Zwei DNS-Adressen im Cloud-Profil | **nein**, genau eine – berücksichtigt in 9.2 |
| Server beim Anlegen wählbar | nein, ipv64 weist ihn zu – so gewollt |
| Portmapping, öffentliche IPs, OSPF | vorhanden |

### 15.2 Technisch schlüssig (WireGuard und Routing)

- **Nur lokal:** Server lauscht auf IPv4/IPv6, je Gerät nur dessen eigene Adressen als AllowedIPs, NAT ins Heimnetz –
  entspricht dem Aufbau von wg-easy und braucht außer der Portfreigabe nichts am Router.
- **Gerät über den Cloud Router:** Der Rückweg stimmt, weil Node64 Heimnetz und VPN-Netz als Routen meldet und der
  Verkehr im Heimnetz mit der Adresse von Node64 ankommt (NAT). DNS `10.8.0.1` ist über die gemeldete Route erreichbar.
- **Standorte über das Gateway:** Jeder Standort hat die Netze der anderen in den AllowedIPs seiner Cloud-Verbindung
  und meldet die eigenen; kein Netz steht bei zwei Peers. Für beide Richtungen braucht jeder Standort „NAT aus“ und die
  Routen im Router – sonst geht nur die Richtung zum Heimnetz.
- **Standorte direkt:** Die Netze von B stehen am VPN-Server von A beim Eintrag „Standort B“, die Netze von A an der
  Verbindung von B; Überschneidungen sind vorher ausgeschlossen.
- **Zwei Profile** je Gerät sind zwei unabhängige Tunnel mit eigenen Schlüsseln und Adressen; sie stören sich nicht,
  solange nur einer aktiv ist.
- **Ohne `NET_ADMIN`** bleibt nur die Verwaltung des Cloud Routers – sie fasst das Netz der Node nicht an.

### 15.3 Noch nicht belegt – klärt V0

1. Legt der Prozess als Benutzer 65532 mit `CAP_NET_ADMIN` eine WireGuard-Schnittstelle an, und lädt der Kernel das
   Modul von selbst?
2. Weiterleitung im Host-Netz, obwohl Docker dort standardmäßig sperrt (FORWARD DROP).
3. Weiterleitung selbst einschalten im .deb; NAT66 und IPv6 im Bridge-Netz.
4. *Beantwortet (Abschnitt 18): ja, für IPv4 und IPv6.* **Nimmt das VPN Gateway Pakete aus dem Heimnetz vom Peer Node64 an, sobald die Route gesetzt ist?** (Hinweis aus
   dem Aufbau der Datenbank: Ein Peer hat auf der Serverseite ab Werk `0.0.0.0/0, ::/0` als erlaubte Adressen – das
   spricht dafür, ersetzt aber den Test nicht.) Davon hängen
   Hybrid und Standorte über das Gateway ab. Falls nicht, braucht es doch eine Änderung am Cloud Router – das wäre
   dann vor V3 zu entscheiden.
5. *Beantwortet (Abschnitt 18).* Übliche Wartezeiten je Auftragsart.
6. MTU-Werte aus 6.7 an echten Anschlüssen (PPPoE, DS-Lite) und die Messung der Strecke.
7. `NET_ADMIN` mit `no-new-privileges` bzw. `cap_drop: ALL`; ufw und firewalld; unprivilegierter LXC und rootless.
8. IPv6 des Hosts bei eingeschalteter Weiterleitung (`accept_ra=2`).
9. *Beantwortet (Abschnitt 18): nein, mit der Adresse des Gateways.* Kommt Verkehr aus einem Portmapping des Cloud Routers mit der öffentlichen Absender-Adresse bei Node64 an (davon
   hängt der Filter aus 3.1 ab)?

### 15.4 Von mir festgelegt, jederzeit änderbar

- Ob VPN-Geräte für die Oberfläche von Node64 als „eigenes Netz“ gelten, ist je VPN-Server einstellbar; Standard an
  bei Servern mit Zugriff aufs Heimnetz, aus bei „nur Internet“.

## 16. Risiken

- **Docker im Host-Netz und Weiterleitung** (FORWARD DROP, iptables-legacy, ufw, firewalld) – in V0 klären.
- **`NET_ADMIN` im Host-Netz** – ein Fehler in Node64 hätte dann Zugriff auf das Netz des Hosts; das Recht nur
  wirksam halten, solange es gebraucht wird (3.1).
- **Heimnetz am Cloud Router** – für alle Peers dort offen, wenn Node64 nicht selbst filtert (3.1).
- **IPv6 des Hosts** kann mit eingeschalteter Weiterleitung ausfallen (5.4).
- **Kernel ohne WireGuard** (ältere NAS) – nur Teil B nutzbar; klar melden.
- **Wartezeiten und hängende Aufträge** am Cloud Router – Aufträge müssen sauber fortsetzen und aufräumen.
- **Gleiche Netze an Standorten** – nur durch Prüfung und Umstellen lösbar.
- **Veraltete Geräte-Konfigurationen**, wenn Standorte dazukommen – Kennzeichnung und neuer QR-Code.
- **Wechselndes IPv6-Präfix** – Abgleich mit Cloud Router und Standorten muss zuverlässig nachziehen.
- **Grenzen der Kontoklasse** – ohne P1 muss Node64 den Stand des Kontos selbst zusammenzählen (8.4).
- **Annahme 4 aus 15.3** (Gateway nimmt Heimnetz-Verkehr an) – ohne sie funktionieren Hybrid und Standorte über das
  Gateway nicht; früh mit dem Testkonto prüfen.
- **Lernen fremder Netze über die API** – Node64 übernimmt nur Routen desselben Cloud Routers und zeigt sie vor dem
  Übernehmen an; ein falscher Eintrag im Portal darf kein Netz kapern (Prüfung gegen eigene Netze).

## 17. Ergebnisse V0 – Kernel-Teil (2026-11-22)

Versuchsprogramm (nicht im Repo): legt wie später das Modul eine WireGuard-Schnittstelle über Netlink an, stellt sie
über `wgctrl` ein und setzt NAT über nftables – gebaut als Image wie Node64 (`scratch`, Benutzer 65532, `NET_ADMIN`
nur als Datei-Capability). Getestet auf der agentbox (Debian 12, Kernel 6.1, Docker 29.8.1, iptables-nft) mit einem
zweiten Container als Gerät. Die Box ist danach wieder im Ausgangszustand.

| Frage | Ergebnis |
|---|---|
| Schnittstelle anlegen als Benutzer 65532 mit `--cap-add NET_ADMIN` | **geht** (Netlink, `wgctrl`, Kernel-Gerät) |
| Lädt der Kernel das Modul von selbst? | **ja** – vorher nicht geladen, nach dem Anlegen geladen |
| Ohne `NET_ADMIN` | „operation not permitted“ – daran erkennt Node64 die fehlende Freigabe |
| `no-new-privileges`, `cap_drop: ALL` + `cap_add`, als root | **geht alles** (Docker 29) |
| Bridge-Netz: Tunnel IPv4 und IPv6, Preshared Key, Handshake | **geht** |
| Bridge-Netz: Gerät erreicht das Netz hinter der Node (NAT über nftables, Tabelle `inet`) | **geht** |
| Host-Netz: Tunnel zur Node selbst (IPv4 und IPv6) | **geht** |
| Host-Netz: Weiterleitung ins LAN neben Docker | **wird verworfen** (Dockers `FORWARD` steht auf DROP) – wie erwartet |
| … mit Freigabe in `DOCKER-USER`, von Node64 über Netlink gesetzt | **geht**; `iptables` liest die Regeln sauber, Docker arbeitet normal weiter |
| Aufräumen beim Stoppen (Schnittstelle, Tabelle, Freigabe) | **vollständig** |
| Direkt auf dem Host als Benutzer 65532 mit `NET_ADMIN` (wie das .deb): Schnittstelle, nftables, Weiterleitung schreiben | **geht**; die Unit des .deb verbietet das Schreiben heute aber (`ProtectKernelTunables`) |
| NAT66 (IPv6 aus dem Tunnel ins Internet) | die Regel greift; **bis zum Ziel nicht belegt**, weil die Box in diesem Versuch keine IPv6-Route mehr hatte (siehe unten) |
| Wiederverbinden nach Verlust des Server-Zustands | von selbst, im Versuch nach rund 35 Sekunden |

**Zwei Folgen für den Bau:**

- **Docker und IPv6:** Schon das Anlegen eines Docker-Netzes mit IPv6 hat auf der Box die IPv6-Weiterleitung des
  Hosts eingeschaltet. Mit `accept_ra=1` nahm der Host danach keine Router Advertisements mehr an und verlor seine
  IPv6-Standardroute; nach dem Zurückstellen kam sie sofort wieder. Das trifft jeden, der unserer Empfehlung „Docker-Netz
  mit IPv6“ folgt, und genauso das Host-Netz mit eingeschalteter Weiterleitung. Die Voraussetzungs-Prüfung muss
  `accept_ra` der Schnittstelle mit der Standardroute prüfen und die Abhilfe (`accept_ra=2`) nennen.
- **Schnittstellen über einen Neustart behalten** (Host-Netz, .deb): Der Kernel hält den Tunnel auch ohne den
  Prozess. Node64 soll beim Start vorhandene `n64…`-Schnittstellen übernehmen und abgleichen, statt sie neu
  anzulegen; entfernt werden sie nur beim Ausschalten des Moduls oder Löschen des Servers.

**Noch offen aus V0:** NAT66 bis ins Internet, MTU an echten Anschlüssen, ufw und firewalld, unprivilegierter LXC und
rootless Docker/Podman, ältere Docker-Versionen, und der ganze Teil am Cloud Router (Wartezeiten, Routen, Heimnetz
über das Gateway) – dafür braucht es das Testkonto.

## 18. Ergebnisse V0 – Teil Cloud Router (2026-11-22)

Mit dem ipv64-Testaccount (Kontoklasse Company) über die API v2, zwei Container auf der agentbox als „Node64“ (Peer
A mit einem Testnetz `192.168.77.0/24`, `fd77::/64` dahinter) und „Handy“ (Peer B), verbunden mit genau den
Konfigurationen, die der Cloud Router liefert (`wg-quick`). Danach alles gelöscht; das Konto ist wieder leer.

**Die tragende Annahme stimmt:**

| Frage | Ergebnis |
|---|---|
| Handy → Gateway, Handy → Node64 (Peer zu Peer über das Gateway) | **geht**, IPv4 und IPv6 |
| Handy → Netz hinter Node64, nachdem es als Route gemeldet ist | **geht**, IPv4 und IPv6 |
| Node64 mit Absender aus dem gemeldeten Netz → Handy | **geht**, IPv4 und IPv6 – das Gateway nimmt solche Pakete an |
| Route ausschalten | danach kein Durchkommen; wieder einschalten: geht wieder |
| Portmapping (TCP) auf eine Adresse hinter Node64 | **geht** bis zum Ziel; der Absender ist dort die Adresse des Gateways (`10.7.0.1`), nicht der Aufrufer |
| Cloud Router verschwindet mit dem letzten Gateway | **ja**, sofort |
| `GET /me` zählt mit (P1) | **ja**: 1/1/1 nach dem Anlegen, 0/0/0 nach dem Löschen |

**Wartezeiten** (bis die API „bereit“ meldet, Abfrage alle 2–3 Sekunden):

| Vorgang | Dauer |
|---|---|
| Cloud Router mit Gateway anlegen | 6 s |
| Peer anlegen | 4 s |
| Peer ändern (Name, Standort, Keepalive), stoppen, starten | 2–4 s |
| AllowedIPs eines Peers ändern | sofort (kein Warten) |
| Route anlegen | **34 s** (der längste Vorgang); aus- und einschalten 2–6 s; löschen 6 s |
| Portmapping anlegen | 4 s; löschen 2 s |
| Gateway stoppen und starten | je 2 s; die Verbindung war 13 s nach dem Starten wieder da |
| Gateway mit Peer löschen | 13 s |

Als Wartegrenze je Schritt reichen damit 2 Minuten; danach gilt ein Auftrag als hängend.

**Was der Cloud Router von sich aus tut – wichtig für den Bau:**

- Ein neuer Cloud Router bringt **ein Gateway und einen Peer** schon mit (`10.7.0.1/24`, `fd64::1/64`; Peer
  `10.7.0.2`, `fd64::2`). Diesen Peer nimmt Node64 als seine Cloud-Verbindung, statt einen zweiten zu verbrauchen.
- Jeder neue Peer hat als AllowedIPs **`0.0.0.0/0, ::/0`**, als DNS den Resolver von ipv64, **einen Preshared Key**
  und **kein Keepalive**. Node64 muss also immer AllowedIPs, DNS und Keepalive setzen.
- „Site-to-Site“ ändert die Adresse in der Konfiguration von `/32` und `/128` auf das Netz des Gateways (`/24`,
  `/64`).
- Die gelieferte Konfiguration enthält **keine MTU**. Für die eigene Cloud-Verbindung setzt Node64 sie selbst an
  der Schnittstelle; bei Geräten gilt die Vorgabe der App (1420).
- Den Zustand eines Peers meldet die API mit Verzögerung und den letzten Handshake als Text („22s“). Für die
  eigene Cloud-Verbindung liest Node64 den Zustand deshalb aus dem Kernel; für fremde Peers zeigt es den Stand der
  API mit Zeitpunkt.
- Nach Stoppen und Starten eines Peers oder des Gateways kommt die Verbindung von selbst wieder, braucht aber bis zu
  etwa einer Minute (ohne Keepalive erst beim nächsten Verkehr). Die Oberfläche sagt das dazu.
- Ab Werk gibt es keine Firewall-Regel (alles erlaubt) und zwei System-Routen (Standardrouten des Servers).

**Noch offen:** Portmapping mit UDP und über IPv6, Verhalten bei erreichter Grenze der Kontoklasse (das Testkonto
ist Company), mehrere Gateways in einem Cloud Router, OSPF und öffentliche IPs. Nichts davon blockiert V1 bis V3.

## 19. Stand des Baus

Gebaut wird im Zweig `vpn64` (eigener Arbeitsordner `.claude/worktrees/vpn64`, weil mehrere Sitzungen denselben
Baum teilen). Testnode: Container `node64-vpn64` auf der agentbox, Port 8094, Host-Netz, `NET_ADMIN`, eigenes Volume
`node64-vpn64-data`.

| Datum | Stand | Commit |
|---|---|---|
| 2026-11-22 | **V1 Teil 1 – Modulgerüst.** Rechenlogik (`calc.go`: Netze frei wählbar, nächste freie Adresse, Überschneidungen, AllowedIPs je Zugriff, Konfiguration der Geräte mit MTU, Keepalive 25 s und Preshared Key), Datenhaltung (`store.go`, zwei Tabellen, Schlüssel verschlüsselt), Prüfung der Voraussetzungen, Seite `/vpn64`. Auf der Testnode eingeschaltet; die Prüfung erkennt dort `NET_ADMIN`, Kernel 6.1, IPv4-Weiterleitung an, IPv6-Weiterleitung aus, Host-Netz. | `6d7d180c` |
| 2026-11-22 | **V1 Teil 2 – VPN-Server laufen im Kernel (VPN64 0.2.0).** `engine_linux.go` (Netlink, `wgctrl`: Schnittstellen `n64vpn<n>`, Abgleich je Gerät ohne Abriss, Tabelle `inet node64_vpn64`, Freigabe in `DOCKER-USER`, Aufräumen), `rules.go` (Zugriff je Gerät als reine Regeln), `service.go` (Vorschläge, Prüfungen, Abgleich jede Minute, Zustand), `api.go` (`/api/vpn64/…`, Audit), UDP-Ports in der Ports-Übersicht, Hinweis bei abgeschaltetem IPv6. | `384350c4` |
| 2026-11-22 | **V1 Teil 3 – Oberfläche (VPN64 0.3.0).** `ui.go` mit den Seiten Übersicht (verbundene Karten Geräte – VPN-Server – Heimnetz/Internet, Assistent für den ersten Server), VPN-Server (Geräte, Erweitert, Dialoge), Einstellungen (Adresse von außen, Heimnetze, Voraussetzungen) und der Seite eines Geräts (QR-Code, Datei, Zugriff, Ablauf, Schlüssel erneuern); `vpn64.js` (Linien, Zustand alle 5 s nachladen), Stile in `node64.css`, Dashboard-Karte (`card.go`), Logo `vpn64.svg`, DynDNS-Namen als Vorschlag für die Adresse, Doku `docs/VPN64.md`, README, öffentlicher Changelog. | siehe `git log` |
| 2026-11-22 | **V2 Teil 1 – API-Client.** `internal/ipv64api/cloudrouter.go` (Cloud Router, Gateways, Peers, AllowedIPs, Routen, Portmapping, öffentliche IPs, OSPF, Stand des Kontos) und `crfake`, ein nachgebauter Cloud Router für Tests mit Zuständen, Wartezeiten, Ablehnungen und einer Uhr zum Vorstellen. | `d7439a34` |
| 2026-11-22 | **V2 Teil 2 – Aufträge und Dienstlogik.** `cloudjobs.go` (gespeicherte Aufträge mit Schritten, Warten, Fortsetzen nach Neustart, Wartegrenze, Abbrechen mit Aufräumen), `cloud.go` (Stand mit Zwischenspeicher, Grenzen, Prüfungen, alle Aktionen als Aufträge). | `00997a49`, `28c5757e` |
| 2026-11-22 | **V2 Teil 3 – Oberfläche (VPN64 0.4.0).** Reiter *Cloud Router 64* (`cloudui.go`, `cloud.html`), Seite eines Peers mit QR-Code und Routing-Hilfe (`cloudpeer.html`), Karte der Aufträge, Karte in der Übersicht, `GET /api/vpn64/cloud`, Doku. | siehe `git log` |
| 2026-11-22 | **V3 Teil 1 – Cloud-Verbindung.** `uplink.go` (Datenmodell `vpn64_uplinks`, Konfiguration lesen, was melden und was annehmen, Abgleich, Auftragsschritte `uplink.*`), Kernel: Schnittstelle `n64cr0` als WireGuard-Client mit Routen, Regeln für Verkehr aus der Cloud-Verbindung, API `/api/vpn64/uplink`. | `f9f7f75c` |
| 2026-11-22 | **V3 Teil 2 – Geräte mit zwei Wegen.** `devcloud.go` (Weg je Gerät, Peer am Gateway als Auftrag, Nachziehen, Regeln je Gerät vor der allgemeinen Freigabe, Cloud-Profil bei Bedarf von ipv64). | `7faf5758` |
| 2026-11-22 | **V3 Teil 3 – Oberfläche (VPN64 0.5.0).** Karte *Cloud-Verbindung* im Reiter Cloud Router 64, Übersicht mit vier Spalten wie in der Vorschau, Wege und zweiter QR-Code am Gerät, Kennzeichnung „diese Node64“ und „Gerät von Node64“, Doku. | siehe `git log` |
| 2026-11-22 | **V4 Teil 1 – Standorte über das VPN Gateway (VPN64 0.6.0).** Reiter *Standorte*, Auswahl „Heimnetz und alle Standorte“, Annahme fremder Netze mit Auswahl und Bestätigung, gleiche Netze an zwei Standorten, API `/api/vpn64/sites`. Einzelheiten in 19.8. | siehe `git log` |
| 2026-11-22 | **V4 Teil 2 – Standorte direkt, per Einladung (VPN64 0.7.0).** Einladung erstellen und einfügen, eigene Schnittstelle `n64s2s<n>`, Abgleich der Netze durch den Tunnel, Router ohne Node64, Bereich *Direkt verbunden*, API `/api/vpn64/sites/direct`. Einzelheiten in 19.9. | siehe `git log` |
| 2026-11-23 | **Reste aus V4 (VPN64 0.8.0).** Routen im Router prüfen (`routecheck.go`: Liste, Proben mit Marke und `snat`, Ergebnis je Route, Knopf im Reiter *Standorte*, API `/api/vpn64/sites/routes`), Karten für selbst aufgebaute Verbindungen in der Übersicht. Beim Prüfen gefunden und behoben: Abgleiche laufen nacheinander; ein Netz mit der Adresse der Gegenstelle wird nicht angenommen. Einzelheiten in 19.10. | siehe `git log` |
| 2026-11-25 | **Umbau der Oberfläche nach der ersten Durchsicht von Dennis (VPN64 0.9.0).** Schreibweise CloudRouter64; Reiter *Standorte* und direktes Verbinden ohne Oberfläche und API; OSPF und Portmapping ohne Oberfläche; Cloud-Verbindung als Knopf oben rechts mit Dialog; lokale Routen (Spalte *Diese Node64*); Routen-Karte unter *Einstellungen*; neuer Hover der Karten. Einzelheiten in 19.11. | siehe `git log` |
| 2026-12-14 | **Reiter Routing (VPN64 0.12.0).** Eigener Reiter für alles zum Routing: Routing-Tabelle der Node (`routing.go`), Routen zu einem Gerät an einem VPN-Server (Netze hinter jedem Gerät, bisher nur bei den ruhenden Standorten), Routen des CloudRouters und Routen für den Router zu Hause dorthin umgezogen, Netze an den Karten der Übersicht. Einzelheiten in 19.12. | siehe `git log` |

### 19.1 Prüfung von Teil 2 auf der Testnode (Host-Netz, echte WireGuard-Clients in Containern)

Skript `/root/vpn64/v1b_test.py` auf der agentbox, 35 Prüfungen, alle bestanden:

- **Tunnel:** IPv4 und IPv6 zur Node, Heimnetz (`192.168.10.1`) über NAT und die Freigabe in `DOCKER-USER`.
- **Zugriff:** „Heimnetz“ verwirft Internet-Ziele auf der Node (auch wenn der Client alles in den Tunnel schickt);
  Umstellen auf „alles“ wirkt sofort, ohne neu zu verbinden. Gast („nur Internet“) auf einem zweiten Server mit
  eigenem Netz `10.9.0.0/24`: Internet geht, Heimnetz, anderes VPN-Netz, Ping und Oberfläche der Node sind gesperrt.
- **Neustart von Node64:** Schnittstellen werden übernommen, die Verbindung bleibt dieselbe, während des Neustarts
  läuft der Verkehr weiter.
- **Gerät aus/an:** sofort getrennt; nach dem Einschalten verbindet sich der Client von selbst (12–15 s).
- **Modul aus/an:** Schnittstellen, Tabelle und `DOCKER-USER`-Regeln verschwinden vollständig und kommen wieder;
  der Client ist nach 15–18 s wieder da.

Nicht geprüft (bleibt offen): Bridge-Netz mit dem fertigen Modul (in V0 nur der Kern), DNS für Gäste (DNS64 lief
auf der Testnode nicht), NAT66 ins Internet (IPv6-Weiterleitung der Box ist aus), echte Leitungen (MTU).

### 19.2 Prüfung von Teil 3

- **Tests:** `ui_test.go` fährt Seiten und Formulare über den echten Webserver (Assistent, Server und Geräte anlegen,
  ändern, löschen, Fehlermeldungen, Einstellungen) und prüft, dass kein Text fehlt und Schlüssel nur auf der Seite
  eines Geräts stehen – nie in Listen, Übersicht oder beim Nachladen des Zustands.
- **Testnode (8094):** Assistent über das echte Formular; Beispiel mit zwei VPN-Servern, vier Geräten und zwei
  verbundenen WireGuard-Clients; Seiten im Browser angesehen (hell, dunkel, schmal): Linien und Punkte stimmen mit
  dem Zustand, das Nachladen tauscht Karten und Linien aus, keine Fehler in der Konsole.
- **QR-Code:** aus der Seite gelesen und dekodiert – ergibt Zeichen für Zeichen die Konfiguration, auch auf 150 px
  verkleinert lesbar.

Nicht geprüft: Scannen mit einem echten Handy über das Internet (braucht die Portweiterleitung im Router von
Dennis), Rolle „Nur lesen“ im Browser, das klassische Design im Browser.

### 19.3 Entscheidungen beim Bau von V1

- **Weiterleitung (sysctl):** Node64 schreibt `ip_forward` und `forwarding` nie selbst – weder im Container noch im
  `.deb` (dort bleibt `ProtectKernelTunables`). Die Voraussetzungen nennen die Abhilfe je Betriebsart.
- **Seiten statt Einzelseiten-Anwendung:** Die Seiten kommen fertig vom Server (wie im restlichen Node64, mit
  Formularen und CSRF); das Skript zeichnet nur Linien und lädt den Zustand nach. So greifen Rollen, Audit und
  Tests wie überall.
- **Schlüssel nur auf der Seite des Geräts:** jeder Aufruf ist ein Abruf im Audit-Log; das Nachladen des Zustands
  (`?live=1`) liefert keine Schlüssel und schreibt keinen Eintrag.
- **Dritte Spalte „Erreichbar“** (Heimnetz, Internet) statt der Cloud-Router-Spalte der Vorschau: zeigt, wohin
  die Geräte über die Node kommen. Die Spalten für Cloud Router und Standorte kommen mit V2 bis V4 dazu.
- **Menü:** Node64 zeigt im Menü nur Symbole; das Logo steht im Seitenkopf, in der Modulliste und auf dem Dashboard.

### 19.4 Prüfung von V2

- **Nachgebauter Cloud Router (`crfake`):** Client, Aufträge (ganzer Weg, Fortsetzen nach „verlorener“ Antwort,
  Wartegrenze mit Fortsetzen und Abbrechen, Ablehnung an der Grenze, fehlender Key) und die Seiten über den echten
  Webserver; auch mit dem Race-Detector.
- **Echtes Testkonto:** `TestCloudLive` (nur mit `VPN64_LIVE_KEY_FILE`) fährt den ganzen Ablauf gegen ipv64 – Cloud
  Router anlegen, Peer als Standort mit Keepalive und AllowedIPs, Routen IPv4/IPv6, Route ändern, Peer stoppen und
  starten, Portmapping, alles löschen. Danach dasselbe über die Formulare der Testnode (8094). Das Konto ist danach
  wieder leer.
- **Gemessene Zeiten (zwei Läufe):** Cloud Router anlegen 6–11 s, Peer mit Einstellungen (drei Schritte) 11 s, Route
  4–6 s, Route ändern (löschen und neu anlegen) 29 s, Peer stoppen bzw. starten 4–6 s, Portmapping 4–6 s, Gateway
  löschen 8–13 s. Die Wartegrenze von zwei Minuten je Schritt passt.

**Was der Lauf gegen das Original gezeigt hat** (über Abschnitt 18 hinaus):

- Die Antwort auf das Anlegen eines Cloud Routers enthält den mitgelieferten Peer **noch nicht**; ipv64 legt ihn an,
  wenn das Gateway fertig ist. Der Auftrag wartet darauf und merkt sich dann seine Kennung. In einem Lauf blieb ein
  neues Gateway über 20 s im Zustand „creating“ – Schwankungen sind also normal.
- Adressen der Peers liefert die API mit Maske (`10.7.0.2/32`), die Konfiguration trennt Listen ohne Leerzeichen
  (`AllowedIPs = 10.7.0.0/24,fd64::/64`). Node64 liest beides.
- System-Routen zeigen als Gateway die Adresse des Servers bzw. `fe80::1%ether1`.

Nicht geprüft: OSPF und öffentliche IP gegen das Original (nur gegen den Nachbau), Verhalten an der Grenze der
Account-Klasse gegen das Original (Testkonto ist Company), ein zweites Gateway im selben Cloud Router, Rolle „Nur
lesen“ im Browser.

### 19.5 Entscheidungen beim Bau von V2

- **Ein Auftrag zur Zeit** für die ganze Node (nicht je Gateway): einfache Reihenfolge, ruhige API. Reicht bei 4–30 s
  je Auftrag; Parallelität je Cloud Router ließe sich später ergänzen.
- **Schritte als JSON** im Auftrag (`vpn64_jobs.data`) statt einer zweiten Tabelle `vpn64_job_steps`.
- **Kein Abbild des Cloud Routers in der Datenbank:** Der Stand kommt immer von ipv64, mit 15 s Zwischenspeicher; die
  Übersicht wartet nie auf ipv64 (zuletzt gelesener Stand, Abfrage im Hintergrund).
- **Lokale API nur lesend** (`GET /api/vpn64/cloud`): Wer den Cloud Router per Skript ändern will, nimmt die API von
  ipv64 selbst.
- **Aufklappbare Formulare statt Dialoge** für Peer, Gateway, Route und Portmapping – ohne Skript bedienbar.
- **Noch nicht drin:** „von dieser Node64 angelegt“ als Kennzeichen (kommt mit V3, wenn es eine eigene
  Cloud-Verbindung gibt) und die Benachrichtigung bei stehenden Aufträgen (Liste und Log gibt es; Benachrichtigung
  gehört zu V5).

### 19.6 Prüfung von V3

Nachgeholt am 2026-11-22 (die Box war beim ersten Lauf wegen voller Platte ausgefallen): ganze Testreihe unter Linux
sauber (`gofmt`, `go vet`, `go test ./...`). Der Race-Detektor fand bei wiederholten Läufen ein Rennen – in der
Test-Uhr (`cloud_test.go`: die Abfrage im Hintergrund las die Uhr, während der Test sie vorstellte), nicht im Modul;
behoben mit V4 Teil 1.

- **Nachbau und Tests:** Rechenlogik (melden, annehmen, ablehnen), Regeln, der ganze Weg der Cloud-Verbindung
  (verbinden, nachziehen, verlorener Cloud Router, trennen), Geräte mit zwei Wegen und die Seiten über den echten
  Webserver.
- **Echt, Testnode 8094 gegen das Testkonto, im Kernel** (`/root/vpn64/v3_test.py`, 30 Prüfungen): Node64 verbindet
  sich in 17–24 s, Handshake mit dem Gateway, Routen für Heimnetz, IPv6-Präfix und VPN-Netze stehen. Ein zweiter
  Peer („Handy“ in einem Container) erreicht über den Cloud Router Node64 (IPv4 und IPv6), das Heimnetz dahinter und
  die Adresse der Node im VPN-Netz; ein nicht gemeldetes Netz kommt nicht durch. NAT aus: ohne Route im Router keine
  Antwort – wie erwartet. Neustart von Node64: die Cloud-Verbindung bleibt stehen. Trennen: lokal sofort, danach
  Routen und Peer am Cloud Router weg, der Cloud Router bleibt.
- **Gerät mit beiden Wegen** (`v3b_test.py`): Peer am Gateway in 9 s; verbunden über das Cloud-Profil erreicht es
  Node64 und das Heimnetz; „Nur das VPN-Netz“ sperrt das Heimnetz, obwohl das Gerät sein altes Profil behält (die Node
  setzt es durch); Ausschalten wirkt sofort und stoppt den Peer; Löschen entfernt ihn.
- **Im Browser** (Seiten der Testnode mit echten Daten): Übersicht mit vier Spalten, Tablet direkt und Handy über
  den Cloud Router verbunden, Karte der Cloud-Verbindung, Seite eines Geräts mit beiden QR-Codes.

Nicht geprüft: IPv6 ins Heimnetz über die Cloud-Verbindung (die IPv6-Weiterleitung der Box ist aus), Bridge-Netz,
ein Gateway mit fremden Peers anderer Standorte am Original (nur am Nachbau), Wechsel des IPv6-Präfixes am Original.

### 19.7 Entscheidungen beim Bau von V3

- **Cloud-Profil ohne Internet über Zuhause:** Der Cloud Router ist kein Ausgang ins Internet (Abschnitt 14). „Alles
  über Zuhause“ heißt auf dem Cloud-Weg deshalb wie „Heimnetz“; Gäste gehen nicht über den Cloud Router.
- **Eine Cloud-Verbindung je Node.** Beim neuen Cloud Router nimmt Node64 den mitgelieferten Peer; an einem
  vorhandenen Gateway legt es einen eigenen an.
- **Das Netz des Gateways wird nicht automatisch geändert.** Überschneidet sich ein eigenes Netz damit, meldet Node64
  es nicht und zeigt das an; ändern lässt sich das Netz des Gateways im Reiter (Erweitert).
- **Eingang zur Node selbst:** Angenommene Absender erreichen auch Node64 (DNS, Oberfläche) – eigene Geräte brauchen
  das. Portmapping-Verkehr (Absender = Gateway) nie. Freigaben für Portmapping-Ziele kommen bei Bedarf mit V5.
- **Aus V4 vorgezogen:** Die Prüfung fremder Netze („nie blind übernehmen“) ist schon drin; in V4 kommen die
  Auswahl „Heimnetz und Standorte“ für Geräte, NAT aus mit Routen-Liste und der direkte Weg zwischen zwei Node64 dazu.

### 19.8 V4 Teil 1 – Standorte über das VPN Gateway (VPN64 0.6.0)

Gebaut: `sites.go` (Auswahl je Standort, Bestätigung öffentlicher Netze, Standorte mit Netzen und Zustand, ungemeldete
eigene Netze), `sitesui.go` und `sites.html` (Reiter *Standorte*), Auswahl „Heimnetz und alle Standorte“ für Geräte
(Konfiguration, Regeln, Cloud-Profil), API `/api/vpn64/sites`, andere Standorte in der Übersicht mit ihren Netzen.

Entscheidungen:

- **Wer zuerst meldet, behält das Netz.** Meldet schon ein anderer Standort ein überschneidendes Netz, meldet diese
  Node es nicht („meldet schon ein anderer Standort“). Was sie selbst schon meldet, bleibt gemeldet, auch wenn später
  ein anderer dasselbe meldet – sonst würden beide abwechselnd zurückziehen.
- **Gleiches Heimnetz:** Verbinden wird abgelehnt (Meldung mit Abhilfe). **Gleiches VPN-Netz:** bleibt ungemeldet;
  Verkehr von dort geht mit der Tunnel-Adresse der Node in die Cloud-Verbindung (NAT), wie in 10.4 vorgesehen.
- **Kein eigener NAT-Schalter je Standort:** Es gilt der Schalter der Cloud-Verbindung. Die Routen-Liste für den
  Router steht immer da; mit NAT braucht man sie nur, damit Geräte im Heimnetz die anderen Standorte erreichen.
- **Auswahl und Bestätigungen** liegen als Einstellungen der Node (`vpn64.sites_off`, `vpn64.sites_ok`), nicht in
  einer eigenen Tabelle – die Standorte selbst stehen am Cloud Router. Beim Trennen der Cloud-Verbindung werden
  beide gelöscht: eine Bestätigung gilt nur für diese Verbindung.
- **Neue VPN-Server** weichen den Netzen aller Standorte aus, auch denen, die diese Node nicht annimmt.

Geprüft:

- **Nachbau** (`TestSites`, `TestSitesPages`, `TestWantUplink`): annehmen, abwählen, bestätigen, Geräte mit
  Standorten, gleiches Heimnetz, gleiches VPN-Netz, Vorschlag für neue Server, Seiten und API. Ganze Testreihe unter
  Linux und Race-Detektor (mehrfach wiederholt) sauber.
- **Echt, Testnode 8094 gegen das Testkonto, im Kernel** (`/root/vpn64/v4_test.py`, 34 Prüfungen): „Standort B“ ist
  ein WireGuard-Client im Container, als Standort-Peer am selben Gateway, mit `192.168.50.0/24` dahinter. Die Node
  nimmt das Netz 12 s nach dem Anlegen der Route von selbst an (AllowedIPs und Route an `n64cr0`). Node → Standort B,
  Standort B → Heimnetz und VPN-Netz der Node (Absender aus seinem Netz). Ein Gerät am VPN-Server mit „Heimnetz und
  alle Standorte“ erreicht Standort B über Node und Cloud Router; eines mit „Heimnetz“ nicht (die Node setzt es
  durch) – nach dem Umstellen sofort, ohne neu zu verbinden. Öffentliches Netz (`198.51.100.0/24`): erst nach
  Bestätigung angenommen (4 s). Abwählen: Netz verschwindet aus dem Kernel, Standort B kommt mit seinem Netz nicht
  mehr ins Heimnetz; wieder annehmen: geht wieder. VPN-Server im Netz eines Standorts wird abgelehnt.
- **Im Browser** (Seiten der Testnode mit echten Daten): Reiter *Standorte* hell, dunkel und schmal; Übersicht mit
  Standort B als Karte mit seinen Netzen.

Nicht geprüft: zwei echte Node64 am selben Gateway (der zweite Standort war ein WireGuard-Client), Routen im Router
zu Hause (Geräte im Heimnetz → anderer Standort), gleiches Heimnetz und gleiches VPN-Netz am Original (nur am
Nachbau), IPv6 zwischen Standorten.

### 19.9 V4 Teil 2 – Standorte direkt, per Einladung (VPN64 0.7.0)

Gebaut: `direct.go` (Einladung, Verbindung der Seite, die sich verbindet, Einordnen der Netze, Abgleich beider Seiten),
`directsync.go` (der Abgleich als kleiner HTTP-Dienst nur im Tunnel), Migration `0005_direct.sql`, Kernel: mehrere
selbst aufgebaute Verbindungen (`n64cr0`, `n64s2s<n>`) und Routen für Netze hinter Standorten an VPN-Servern, Regeln,
Bereich *Direkt verbunden* im Reiter *Standorte*, API `/api/vpn64/sites/direct`.

Entscheidungen:

- **Erreichbare Seite = Eintrag bei den Geräten** (`kind = site`) mit Netzen dahinter: Adresse, Schlüssel, Zustand und
  Seite kommen von den Geräten, nichts doppelt. **Seite, die sich verbindet = eigene Schnittstelle** (`vpn64_links`),
  im Kernel wie die Cloud-Verbindung (derselbe Code, andere Schnittstelle).
- **Einladung:** eine Zeile Text (`n64site1-…`) mit Endpoint, Schlüsseln, Tunnel-Adressen, Netzen und einem Geheimnis;
  24 Stunden gültig (der Eintrag läuft sonst ab), nur beim Erstellen sichtbar, in der Datenbank nur die Prüfsumme des
  Geheimnisses und der öffentliche Schlüssel.
- **Eigener Schlüssel:** Beim ersten Abgleich meldet die verbindende Node einen eigenen öffentlichen Schlüssel. Die
  erreichbare Seite antwortet erst und stellt 1,5 s später um; die andere wartet und wechselt dann. Geht die Antwort
  verloren, versucht sie es einmal mit dem neuen Schlüssel und fällt sonst auf den alten zurück. Danach wird kein
  Schlüssel mehr über den Abgleich getauscht.
- **Abgleich:** TCP 51819 auf der Tunnel-Adresse des VPN-Servers, nur solange dort ein Standort mit Node64 hängt; es
  antwortet nur der Tunnel-Adresse des Standorts mit dem richtigen Geheimnis. Die verbindende Seite fragt jede Minute.
- **Netze nie blind:** wie beim Cloud Router; wer zuerst da war, behält ein Netz (Standorte an VPN-Servern, dann
  Verbindungen). Kein Durchgang: Verkehr von einem Standort kommt ins VPN-Netz und ins Heimnetz, nicht zu einem
  dritten Standort.
- **Gleiche Netze:** gleiches Heimnetz → Einfügen wird abgelehnt; VPN-Netz der eingeladenen Node überschneidet sich mit
  dem Tunnel → abgelehnt mit Hinweis (dort das VPN-Netz ändern, dieselbe Einladung noch einmal einfügen).
- **Router ohne Node64:** derselbe Eintrag ohne Abgleich, Netze von Hand, Konfiguration auf der Seite des Eintrags.
- **NAT:** erreichbare Seite = Schalter des VPN-Servers, verbindende Seite = Schalter an der Verbindung.

Geprüft:

- **Nachbau, zwei Module gegeneinander** (`TestInvite`, `TestDirectSites`, `TestDirectLostAnswer`, `TestSiteManual`,
  `TestDirectPages`): Einladung, Ablehnungen, eigener Schlüssel, verlorene Antwort, abgelaufene Einladung, Abgleich
  neuer Netze, Einordnen, Seiten und API.
- **Echt, zwei Node64 im Kernel** (`/root/vpn64/v4d_test.py`, 39 Prüfungen): A und B als Container in getrennten
  Docker-Netzen (`192.168.70.0/24`, `192.168.60.0/24`), je mit einem „PC“ im Heimnetz. Nach dem Einfügen der Einladung
  stehen Tunnel, eigener Schlüssel und Netze nach 12 s. Verkehr in beide Richtungen: Node ↔ Node, Node → PC des
  anderen Standorts, PC ↔ PC (mit Route zur Node), Gerät am VPN-Server von A → PC bei B (und nicht mehr mit „Heimnetz“).
  Neuer VPN-Server bei B weicht dem Netz von A aus; A kennt sein Netz 28 s später. Neustart von B: nach 3 s wieder
  verbunden, Schlüssel unverändert. Ausschalten entfernt die Schnittstelle; Trennen räumt Peer, Route und den
  Abgleich weg. Keine Fehler in den Logs.

Nicht geprüft: IPv6 zwischen direkt verbundenen Standorten (die Test-Netze hatten kein IPv6), ein echter Router ohne
Node64 als Gegenstelle (nur Konfiguration und Kernel-Seite), Einladung über das Internet statt im selben Host.

Die Reste aus V4 – der Test „sitzt die Route im Router?“ (6.6) und die Karte für selbst aufgebaute Verbindungen in
der Übersicht – stehen in 19.10.

### 19.10 Reste aus V4 – Routen prüfen, Karten in der Übersicht (VPN64 0.8.0)

Gebaut: `routecheck.go` (Liste der Routen für den Router, Proben, Prüfung), `routedial_linux.go` (Verbindungsversuch
mit Marke), Regeln mit Marke und `snat` in der Kette `postrouting`, Knopf *Routen prüfen* im Reiter *Standorte*, API
`/api/vpn64/sites/routes`, Karten *Standort* und *Standort-Verbindung* in der Übersicht (`directTopo`).

Entscheidungen:

- **Was geprüft wird:** die Liste *Routen im Router zu Hause* – die Netze der anderen Standorte und, neu, die
  VPN-Netze der VPN-Server ohne NAT (am VPN-Server führt ein Verweis dorthin). Nur IPv4; IPv6 steht als „wird nicht
  geprüft“ in der Liste.
- **Wie:** Node64 fragt den Router (das Standard-Gateway) je Netz so, wie es ein Gerät aus diesem Netz täte: ein
  TCP-Verbindungsversuch an einen Port, auf dem der Router antwortet (53, 80, 443 oder 22 – vorher mit der eigenen
  Adresse ermittelt), der Absender per `snat` auf eine Adresse aus dem Netz gesetzt. Die Regel trifft nur Pakete
  mit der Marke der Probe (`SO_MARK`, `0x6e36…`) an den Router und steht vor allen anderen NAT-Regeln. Antwort
  (verbunden oder abgelehnt) = Route sitzt; keine Antwort in 2,5 s = fehlt. Die Antwort übersetzt conntrack zurück,
  sie landet am eigenen Socket; kein Paket geht in einen Tunnel.
- **Der Absender ist nie eine eigene Adresse der Node** (gemessen): Mit der Adresse des VPN-Servers (`10.8.0.1`)
  als Absender antwortete der Router im Testnetz (UniFi) auch ohne Route – die Node beantwortet für ihre eigenen
  Adressen ARP-Anfragen im Heimnetz. Mit einer fremden Adresse aus demselben Netz kam keine Antwort. Die Probe
  nimmt deshalb die letzte Adresse des Netzes, die keine eigene ist.
- **Nicht prüfbar, mit Grund:** Bridge-Netz (das Gateway ist der Docker-Host), kein Standard-Gateway, der Router
  antwortet auf keinem der Ports, `NET_ADMIN` fehlt, die Regel der Probe steht noch nicht.
- **Auf Knopfdruck**, nicht laufend; das Ergebnis steht bis zum Neustart in der Liste.
- **Übersicht:** Ein Standort, zu dem diese Node die Verbindung selbst aufbaut, steht links (mit seinen Netzen),
  die Verbindung in der Spalte der Node, von dort die Linie ins Heimnetz. Ohne eigenen VPN-Server stehen die Karten
  über dem Assistenten für den ersten Server. Standorte an einem VPN-Server stehen wie bisher bei dessen Geräten.

Beim Prüfen gefunden und behoben:

- **Abgleiche nacheinander:** Liefen zwei Abgleiche mit dem Kernel im selben Augenblick (Schleife und eine
  Änderung), konnte der mit dem älteren Stand zuletzt schreiben – ein eben angelegter VPN-Server galt bis zum
  nächsten Takt als nicht laufend. `Sync` läuft jetzt unter einer eigenen Sperre.
- **Netz mit der Adresse der Gegenstelle:** Sehen sich zwei direkt verbundene Node64 unter Adressen, die in einem
  gemeldeten Netz liegen (beide im selben gerouteten Netz, ohne NAT dazwischen – so auch zwei Test-Nodes auf der
  agentbox), legte die annehmende Seite die Route zu diesem Netz in den Tunnel; damit liefen auch ihre
  WireGuard-Pakete an die Gegenstelle in den Tunnel, und die Verbindung riss beim ersten Abgleich ab. Ein solches
  Netz wird jetzt abgelehnt (Grund `endpoint`, in der Oberfläche „darin liegt die Adresse der Gegenstelle“); die
  Adresse kommt aus dem Kernel, vor dem ersten Handshake aus der Einladung, nach einem Schlüsselwechsel gilt die
  zuletzt bekannte weiter. Über das Internet tritt das nicht auf.

Geprüft:

- **Nachbau** (`TestProbes`, `TestCheckRoutes`, `TestRoutesPage`, `TestOverviewLinks`, `TestDirectEndpointNet`):
  Liste, Proben und Regeln, Ergebnisse je Zustand, Seite, API, Karten und Linien, Ablehnung samt Grund.
- **Echt, Routenprüfung im Kernel** (`/root/vpn64/v4r_test.py`, 22 Prüfungen): Node64 und ein Linux-„Router“ als
  Container an einem macvlan-Netz. Ohne Route „keine Antwort“, mit Route „Route sitzt“ – für das eigene VPN-Netz
  und für das Netz eines Standorts –, nach dem Entfernen wieder „keine Antwort“; mit NAT am VPN-Server verdeckt
  dessen NAT nichts; Router aus = nicht prüfbar. Eine Prüfung dauert 2,5 bis 4 s. Am VPN-Server ging dabei kein
  Paket hinaus.
- **Echt, am Router des Testnetzes** (UniFi, keine Routen eingetragen): beide Netze „keine Antwort“ – richtig.
- **Echt, Testnode 8094 mit einer zweiten Node64 auf derselben Box** (`routesui.py`): Verbindung per Einladung
  steht nach 4 s und bleibt stehen; das Heimnetz der Testnode lehnt die zweite Node mit dem Grund `endpoint` ab.
- **Wiederholt:** `v4d_test.py` (zwei Node64 direkt) und `v4_test.py` (Standorte über das Testkonto) laufen mit
  dem neuen Stand durch; ganze Testreihe und Race-Detektor (dreimal) unter Linux sauber.
- **Sichtprüfung** (hell, dunkel, schmal): Übersicht mit den neuen Karten, Reiter *Standorte* vor und nach der
  Prüfung, Verweis am VPN-Server.

Nicht geprüft: „Route sitzt“ an einem echten Router mit eingetragener Route (FRITZ!Box, UniFi) – nur am
Linux-Router im Container; ein Router, der Absendern aus fremden Netzen grundsätzlich nicht antwortet (dann bleibt
es bei „keine Antwort“, der Hinweis in der Oberfläche nennt das); IPv6.

Offen (nicht gebaut): Nach einem Neustart einer Node64 **im Container** kennt sie die Adresse der Gegenstelle erst
nach deren nächstem Handshake; liegt diese Adresse in einem gemeldeten Netz, kann die Verbindung bis zum nächsten
Takt (höchstens eine Minute) stocken. Wer das ganz ausschließen will, braucht eigene Routing-Regeln für die
WireGuard-Pakete (Marke und eigene Tabelle wie bei `wg-quick`) – bisher nicht nötig.

### 19.11 Umbau der Oberfläche nach der ersten Durchsicht (VPN64 0.9.0)

Dennis hat VPN64 am 2026-11-25 auf der Testnode 8094 angesehen. Seine Punkte und was daraus wurde:

- **„Den Menüpunkt Standorte entfernen, das direkte Verbinden kann erstmal raus.“** Der Reiter *Standorte*, seine
  Formulare und die API unter `/api/vpn64/sites` sind weg. Der Code für das direkte Verbinden (`direct.go`,
  `directsync.go`, Tabelle `vpn64_links`, Schnittstellen `n64s2s<n>`) **ruht**: Er bleibt samt Tests im Modul, ist
  aber von außen nicht mehr erreichbar – es lässt sich keine Einladung erstellen oder einlösen. Kommt das Thema
  zurück, braucht es nur wieder Oberfläche und API (der Stand davor steht in Commit `82abbf0e`).
- **„CloudRouter wird zusammengeschrieben.“** Überall in Oberfläche, Doku und Changelogs: *CloudRouter64*,
  *CloudRouter*. Die zwei Texte der Seite Account-Klassen („Cloud-Router“) gehören nicht zu VPN64 und sind noch
  unverändert.
- **„Unter Erweitert können Version, OSPF und Portmapping weg.“** Die Formulare und ihre Routen sind entfernt. Die
  Dienstfunktionen dahinter (`CloudSetOSPF`, `CloudAddForward` …) bleiben für den Fall, dass sie wieder gebraucht
  werden; `GET /api/vpn64/cloud` liefert die Werte weiter. Die öffentliche IP des CloudRouters ist geblieben.
- **„Routen müssen auch in die andere Richtung gesetzt werden können.“** Das gab es der Sache nach schon (Netze
  hinter anderen Peers werden angenommen), stand aber im Reiter *Standorte*. Jetzt steht es dort, wo die Routen
  stehen: Spalte *Diese Node64* bei den Routen des CloudRouters, an dem die Node hängt – je Route an- und
  abschaltbar (`vpn64.routes_off`), öffentliche Netze nach Bestätigung, Gründe für Ablehnungen sichtbar. Eine
  Route zu einem Peer wirkt so in beide Richtungen. Eine lokale Route ohne Route am CloudRouter gibt es nicht: Der
  CloudRouter wüsste nicht, zu welchem Peer das Netz gehört.
- **„Cloud-Verbindung dieser Node als Knopf rechts oben, nicht als Karte.“** Knopf *Node64 verbinden* bzw.
  *Cloud-Verbindung* (mit Zustandspunkt) in der Kopfzeile des Reiters, daneben *Neuer CloudRouter*; beide öffnen
  einen Dialog. Der Dialog der Cloud-Verbindung lädt seinen Zustand weiter nach, auch wenn er offen ist.
- **„Der Hover-Effekt der Karten in der Übersicht ist komisch.“** Ursache: Das neue Design unterstreicht Links beim
  Überfahren – damit den ganzen Text der Karte. Jetzt: farbiger Rahmen mit weichem Ring, kein Unterstrich.

**Nachfrage von Dennis am selben Tag: „Ich muss in beide Richtungen Routen setzen können.“** (VPN64 0.10.0) Bis dahin
ließ sich die lokale Seite nur je vorhandener Route an- und abschalten. Jetzt gibt es *Lokale Route hinzufügen*:
ein frei eingetragenes Netz (`vpn64.routes_local`), das Node64 in die AllowedIPs der Cloud-Verbindung aufnimmt –
auch öffentliche Netze (ausdrücklich gewollt) und Netze, zu denen der CloudRouter keine Route zu einem Peer hat
(dann mit Hinweis). Nie: Standardroute und eigene Netze. Trifft das Netz genau eine vorhandene Route, wird nur deren
lokale Seite angeschaltet.

**Zweite Nachfrage: gemeint war das Melden.** (VPN64 0.11.0) Dennis: „Über unseren Peer hier, also 10.7.0.2, sendet
man zum Gateway 10.7.0.1 auch Netze, die ich hier angebe – nicht nur Zielnetze in meinem lokalen Netzwerk.“ Also
Routen am CloudRouter, die auf den Peer dieser Node zeigen, für frei angegebene Netze. Das ging der Form nach
schon (*Route hinzufügen*, Peer = diese Node), nur räumte der Abgleich solche Routen als „nicht gemeldet“ nach
einer Minute wieder weg, und Node64 ließ Verkehr dorthin nicht durch. Jetzt: Wer als Peer diese Node wählt, trägt
das Netz in `vpn64.routes_announce` ein. Der Abgleich legt die Route an und hält sie; Verkehr aus der
Cloud-Verbindung darf zu diesem Netz (`UplinkRules.Extra`); die Liste zeigt „von Hand“ mit Papierkorb. Routen, die
die Node von selbst meldet, haben keine Knöpfe mehr. Abgelehnt werden Netze, die ein anderer Peer schon meldet,
und Netze eines Gateways. Die freie lokale Route aus 0.10.0 bleibt – sie ist die Gegenrichtung.

Dazu von mir entschieden: Die Liste *Routen im Router zu Hause* mit *Routen prüfen* (19.10) ist mit dem Reiter
*Standorte* nicht verschwunden, sondern steht unter *Einstellungen*; sie nennt die Netze hinter der Cloud-Verbindung
und die VPN-Netze ohne NAT. Die Auswahl am Gerät heißt *Heimnetz und Netze am CloudRouter* (Wert weiter `sites`).

Geprüft: `TestLocalRoutesPage` (Seite, Formulare, API, Kernel-Seite der Cloud-Verbindung), `TestRoutesPage`,
`TestOverviewLinks`, `TestCloudPages`, `TestHybridPages`; ganze Testreihe und Race-Detektor unter Linux; Seiten auf
der Testnode angesehen.

### 19.12 Reiter Routing (VPN64 0.12.0)

Dennis am 2026-12-14: Lokale VPN-Server und die Verwaltung des CloudRouters sind je für sich klar; unübersichtlich
war nur das Routing. Deshalb ein eigener Reiter, in dem „das globale Routing dieser Instanz“ steht: eine
Routing-Tabelle, in der sich Routen definieren lassen – ein entferntes Netz über ein Gateway weiterleiten, die
Routen des CloudRouters bearbeiten, und vom lokalen VPN-Server aus „schick dem verbundenen Client bitte
192.168.100.0/24“. Dazu soll die grafische Übersicht zeigen, wohin welches Netz fließt.

Gebaut:

- **Reiter *Routing*** (`routingui.go`, `routing.html`) mit drei Teilen: Routing-Tabelle dieser Node, Routen je
  CloudRouter, Routen im Router zu Hause (mit *Routen prüfen*). Die Routen-Tabelle im Reiter *CloudRouter64* und die
  Karte unter *Einstellungen* sind dorthin umgezogen; der Reiter *CloudRouter64* verweist nur noch darauf.
- **Routing-Tabelle dieser Node** (`routing.go`, `RoutingTable`): eine Zeile je Netz mit „Über“ – Heimnetz,
  VPN-Server, Gerät an einem VPN-Server, Netz des Gateways, Peer am CloudRouter, Cloud-Verbindung – und „von
  selbst“ bzw. „von Hand“. Ein Formular für alle Routen von Hand (Ziel-Netz, Über).
- **Route zu einem Gerät:** Die Netze hinter einem Eintrag (`nets` der Geräte, bisher nur für die ruhenden
  Standorte) gelten jetzt für jedes Gerät mit direktem Weg: AllowedIPs und Route am VPN-Server, Regeln mit
  derselben Auswahl wie das Gerät selbst, Einordnung wie bei den Standorten (nie eigene Netze, nie doppelt).
- **Übersicht:** Zeile mit Wegweiser an den Karten – am Gerät und am Peer die Netze dahinter, an der
  Cloud-Verbindung die gemeldeten Netze.

Entscheidungen: Ein Netz läuft nur über einen Weg (kein zweites Gerät, nicht zugleich hinter der
Cloud-Verbindung). Die Standardroute lässt sich nicht verlegen. „Über ein anderes Gateway“ heißt hier: ein Gerät
am VPN-Server oder ein Peer am CloudRouter – **ein Gateway im Heimnetz (eine IP-Adresse im LAN als nächster
Sprung) gibt es nicht**; das würde die Routing-Tabelle des Hosts selbst ändern und ist bewusst nicht gebaut.

Geprüft: `TestDeviceRoutes`, `TestRoutingPage`; ganze Testreihe und Race-Detektor unter Linux; Seiten angesehen.
Nicht geprüft: eine Route zu einem echten Gerät, das ein Netz dahinter weiterleitet (nur Kernel-Seite der Node im
Nachbau).

### 19.13 Diese Node als Client verbinden, Portmapping (VPN64 0.13.0)

Dennis am 2026-12-14: Im Reiter *CloudRouter64* fehlte ihm der einfache Knopf, die Node selbst als Client zu
verbinden – „in der Zeile, wo die Peers stehen, muss ich sagen können: dieser Peer ist diese Node“; dasselbe vom
lokalen VPN-Server aus; und auf die zugewiesene Adresse (z. B. `10.7.0.4`) soll sich Portmapping machen lassen.

- **Peer übernehmen** (`UplinkInput.Peer`): Knopf *Das ist diese Node64* an jedem Peer, der keinem Gerät der Node
  gehört. Auftrag: Peer als Standort mit Keepalive einstellen und starten (Name bleibt), Netze melden, Konfiguration
  abholen. Routen zu dem Peer, die die Node nicht meldet, räumt der Abgleich weg; das sagt die Rückfrage. Beim
  Trennen wird der Peer wie bisher gelöscht.
- **Am Gateway:** Knopf *Node64 verbinden* je Gateway (eigener Peer). Den Knopf oben rechts gibt es weiter.
- **Von den anderen Reitern:** *Mit CloudRouter64 verbinden* im Kopf von *Übersicht* und *VPN-Server*, sobald der
  ipv64-Key hinterlegt ist; verbunden steht dort der Zustand der Cloud-Verbindung.
- **Portmapping:** Bisher verwarf Node64 allen Verkehr mit der Adresse des Gateways als Absender (so kommt ein
  Portmapping an) – ein Portmapping auf die Tunnel-Adresse der Node wäre nie angekommen. Neuer Schalter
  *Portmapping durchlassen* (`vpn64.uplink_portmap`, Vorgabe aus): Die Sperre entfällt, die Adresse des Gateways
  zählt dann wie jedes angenommene Netz. Die Portmappings selbst bleiben im Portal (die Oberfläche dafür hat Dennis
  am 2026-11-25 aus Node64 herausgenommen).

Geprüft: `TestUplinkAdopt` (Knöpfe, Übernehmen, Routen, Schalter im Kernel, Trennen, Verbinden am Gateway); ganze
Testreihe und Race-Detektor unter Linux. Nicht geprüft: ein echtes Portmapping des CloudRouters auf die Node.

### 19.14 Spinner, Gegenkontrolle des Routings (VPN64 0.14.0)

Dennis am 2026-12-14: Portmapping bleibt draußen (keine Oberfläche in Node64). Dafür zwei Aufträge: an jeder Stelle,
an der der CloudRouter noch arbeitet, ein drehender Spinner mit automatischem Nachladen – und eine Gegenkontrolle, ob
lokaler VPN-Server und CloudRouter64 zusammen sauber routen und „an allen Stellen die Einträge bei den Peers mit den
Allowed-Netzen und mit den Routing-Einträgen“ stimmen, auch nach einer Änderung am Routing.

**Spinner:** `vpn64-cstate` zeigt für alles, was nicht bereit ist, einen Spinner (`data-vpn64-busy`, die Seite sieht
dann alle 2 s nach). Neu ist `jobTargets`: Woran ein offener Auftrag noch arbeitet (CloudRouter, Gateway, Peer,
Route), gilt als „wird übertragen“, auch solange ipv64 noch „bereit“ meldet. Die Auftragsliste steht auch im Reiter
*Routing*; Zeilen der Routing-Tabelle der Node drehen mit, solange ihre Route am CloudRouter übertragen wird.

**Gegenkontrolle – was nicht stimmte:**

1. *Netze hinter einem Gerät am VPN-Server wurden am CloudRouter nicht gemeldet.* Peers am CloudRouter erreichten sie
   nicht, und Verkehr von dort kam nicht zurück. Jetzt: `SiteSel.Behind` (aus `behindNets`, über `wantSel`) geht in
   `WantUplink` wie ein eigenes Netz; die Regeln lassen Verkehr aus der Cloud-Verbindung dorthin durch.
2. *AllowedIPs der anderen Peers folgten dem Routing nicht.* Eine neue Route (oder ein neu gemeldetes Netz) stand in
   keiner Liste der vorhandenen Peers; die Cloud-Profile der eigenen Geräte wurden nur beim Ändern des Geräts gesetzt.
   Jetzt `follow.go`: Nach dem eigenen Peer zieht `uplinkDrift` die anderen nach (`peersDrift`, Auftrag
   `peers_follow`). Cloud-Profile immer; andere Peers nur, solange ihre Liste von Node64 stammt (`vpn64.peers_auto`:
   mit der Vorgabe angelegt, oder *Dem Routing folgen*). Von Hand gesetzte Listen und Peers aus dem Portal (dort ist
   die Vorgabe `0.0.0.0/0, ::/0`) bleiben. Abgefragt wird ein Peer nur, wenn sich sein Soll geändert hat.
3. *Ein Gerät mit Netz dahinter bekam sein eigenes Netz in die Konfiguration* (Auswahl „Heimnetz und Netze am
   CloudRouter“). Jetzt `sitesFor`: nie die eigenen Netze; dieselbe Liste gilt für Cloud-Profile (dort fehlten die Netze
   hinter anderen Geräten).

Was stimmte: AllowedIPs und Routen im Kernel (VPN-Server, Cloud-Verbindung), der eigene Peer am CloudRouter, die
Regeln je Auswahl, das An und Aus lokaler Routen.

**Geprüft:** `TestRoutingEverywhere` (alle Stellen nach jeder Änderung; scheitert ohne die Korrekturen),
`TestCloudBusy`; ganze Testreihe und Race-Detektor unter Linux. Dazu ein echter Durchlauf mit Paketen
(`/root/vpn64/e2e.py` auf der agentbox): eigene Testnode in eigenen Docker-Netzen (nicht im Netz des Hosts) gegen das
Testkonto, CloudRouter „n64-pruef“ (danach wieder entfernt), Geräte als WireGuard-Clients mit genau den
Konfigurationen, die Node64 bzw. der CloudRouter liefern. Ergebnis: 66 von 66 Prüfungen in Ordnung – Erreichbarkeit
in alle Richtungen (Laptop, Tablet am CloudRouter, Büro mit Netz dahinter, Werkstatt hinter einem Gerät am VPN-Server,
Rechner im Heimnetz), Sperre für das Gerät mit „nur Heimnetz“ (Gegenprobe mit erzwungenem Weg durch den Tunnel), und
nach jeder Änderung die Einträge im Kernel, am CloudRouter und in den Konfigurationen. Am echten CloudRouter folgten die
AllowedIPs der Peers nach 37 bis 54 s.

Nicht geprüft: IPv6 mit Paketen (nur die Einträge), ein Peer mit Cloud-Profil eines eigenen Geräts im echten Durchlauf
(nur im Nachbau), mehr als ein Gateway je CloudRouter.

**Als Nächstes:** Dennis sieht sich den Reiter auf der Testnode 8091 an; dann nach `main` übernehmen (Ansage von
Dennis) und der Sitzung „Node64 Webseite“ den Commit für die Doku auf node64.de nennen.

### 19.15 Verkehr an den Karten, Gegenkontrolle ohne ipv64 (VPN64 0.15.0)

Ansage von Dennis (2026-12-14): In der Übersicht soll rechts unten an den Karten der Verkehr stehen, wenn etwas
geflossen ist; und nachprüfen, dass der lokale VPN-Server ohne Verbindung zur ipv64-API einwandfrei läuft.

**Verkehr an den Karten:** letzte Zeile jeder Karte = Zustand links, Verkehr rechts (bricht in eine eigene Zeile um,
wenn der Platz nicht reicht; Vorlage `vpn64-traf`, Stile `.vpn-cf`, `.vpn-tr`). Nur wenn etwas geflossen ist. Sicht je
Karte: Gerät und Peer am CloudRouter aus ihrer Sicht (↓ zu ihm, ↑ von ihm – wie in den Listen), VPN-Server (Summe seiner
Geräte) und Cloud-Verbindung aus Sicht der Node (↓ empfangen, ↑ gesendet), VPN Gateway die Werte des CloudRouters.
Die Zähler eines VPN-Servers kommen aus WireGuard und beginnen mit der Schnittstelle neu (Neustart der Node). An
*Heimnetz* und *Internet* steht nichts: Dafür müsste Node64 die Zähler der Regeln auslesen, das tut sie nicht.

**Ohne ipv64 (kein Key hinterlegt):** nichts zu ändern. Echter Durchlauf mit Paketen (`/root/vpn64/e2e_local.py` auf
der agentbox; liest keinen ipv64-Key, ruft ipv64.net nie auf): eigene Testnode in eigenen Docker-Netzen, fünf Geräte
als WireGuard-Clients mit den Konfigurationen von Node64, ein Rechner im Heimnetz, einer als „Internet“
(198.51.100.10). Ergebnis: 60 von 60 Prüfungen in Ordnung –

- Reiter CloudRouter64 meldet „nicht verbunden“, keine Aufträge, keine Cloud-Verbindung; alle Seiten von VPN64 laden;
  im Log keine Fehler oder Warnungen.
- Konfigurationen je Auswahl richtig (alles, Heimnetz, nur Internet, nur VPN-Netz).
- Erreichbarkeit: Heimnetz, Internet (mit NAT), Geräte untereinander, Rechner im Heimnetz → Gerät.
- Sperren, jeweils mit erzwungenem Weg durch den Tunnel: Gast kommt nicht ins Heimnetz, nicht zu anderen Geräten und
  nicht auf die Node; „Heimnetz“ nicht ins Internet; „nur VPN-Netz“ weder ins Heimnetz noch ins Internet.
- Route zu einem Gerät (Netz dahinter) setzen und entfernen, zweites Heimnetz nachtragen, Gerät aus und an.
- Neustart der Node: Schnittstelle, Regeln und Verbindungen kommen von selbst wieder, Geräte lesen nichts neu ein.

Der erste Anlauf war ungültig und ist verworfen: Dem Test-Client fehlte `ip6tables` für „alles in den Tunnel“
(wg-quick), und ohne Tunnel gingen Pings über den Docker-Host, der selbst ein Netz 10.8.0.0/24 hat (VPN-Server der
8091). Seitdem haben die Test-Clients keine Standardroute mehr – was nicht in den Tunnel geht, geht nirgends hin.

Nicht geprüft: IPv6 mit Paketen, DNS über die Node, eine Node ohne jeden Weg ins Internet, echte Handys.

### 19.16 MCP, Prometheus, API-Beschreibung (VPN64 0.16.0)

Ansage von Dennis (2026-12-14): nachsehen, ob VPN64 vollständig im lesenden MCP, in der lokalen API und in Prometheus
ist. Befund: MCP und Prometheus fehlten ganz (im Plan als V5 „bei Bedarf“ vorgesehen), die 24 Wege der lokalen API
standen nicht in `openapi.json`, und drei Dinge konnte nur die Oberfläche. Nachgezogen:

- **Lokale API:** `portmap` an `PUT /api/vpn64/uplink` (und in `GET`), `POST /api/vpn64/cloud/jobs/{id}/{action}`
  (`retry`, `cancel`, `dismiss`), `POST /api/vpn64/cloud/peers/{id}/follow`; `GET /api/vpn64/cloud` nennt
  `peer_follow`. Bewusst weiter nicht in der lokalen API (Entscheidung aus 19.5): CloudRouter, Gateways, Peers,
  öffentliche IPs anlegen und ändern – das macht die Oberfläche bzw. die API von ipv64.
- **API-Beschreibung:** Tag *VPN64* mit 17 Pfaden, 26 Operationen, 13 Schemas (`u2_openapi.py` schreibt die Datei
  verlustfrei, nur Ergänzungen). `openapi_test.go` gleicht Routen im Code und Beschreibung in beide Richtungen ab.
- **MCP:** Bereich `vpn64` (`mcp.AreaVPN64`), Werkzeuge `vpn64_overview`, `vpn64_routing`, `vpn64_cloud`
  (`internal/mcp/tools_vpn64.go`). Die Kennungen des CloudRouters (32 Zeichen, gemischt) schwärzt der zentrale Filter
  als Token – die Werkzeuge geben deshalb Namen aus (auch an Routen und der Cloud-Verbindung) und verweisen für
  Kennungen auf `GET /api/vpn64/cloud`. Öffentliche Schlüssel bleiben weg; die Konfiguration eines Geräts steht in
  `notCovered` und in der Liste der Wege, die kein Werkzeug aufrufen darf. Vorhandene MCP-Schlüssel bekommen den
  Bereich nicht von selbst. 51 Werkzeuge.
- **Prometheus:** `internal/vpn64/metrics.go` (`module.MetricsProvider`, wird nur für das laufende Modul gefragt):
  `node64_vpn64_*` für VPN-Server, Geräte, Cloud-Verbindung, Routen, Aufträge und den zuletzt gelesenen Stand des
  CloudRouters (`cloudCached` – nie ein Aufruf bei ipv64 durch eine Abfrage).

**Geprüft:** `TestAPICloudExtrasAndMetrics`, `TestOpenAPIVPN64`, `TestVPN64Tools` und die allgemeinen MCP-Tests (jede
GET-Route gelesen oder begründet ausgenommen, keine Geheimnisse); ganze Testreihe und Race-Detektor (VPN64, MCP) unter
Linux. Echter Durchlauf ohne ipv64-Key (`e2e_local.py`, jetzt mit Abfrage von `/api/metrics`, `/api/openapi.json` und
den neuen Wegen): 67 von 68 in Ordnung; die eine Abweichung war eine falsche Erwartung im Skript (`follow` ohne
ipv64-Key antwortet richtig mit 409 `no_api_key`, das Skript erwartete 404) und ist dort berichtigt.

**Oberfläche über die VPN-Adresse (Frage von Dennis):** Node64 lauscht ohne `NODE64_BIND_ADDR` auf allen Adressen, also
auch auf der Adresse des VPN-Servers (z. B. `10.8.0.1`) und der Cloud-Verbindung. Mit Paketen geprüft: Geräte mit
„alles“ und „Heimnetz“ erreichen den Port der Oberfläche über die VPN-Adresse, Gäste („nur Internet“) nicht. Über die
Cloud-Verbindung erreichen ihn Peers aus dem Netz des Gateways und aus angenommenen Netzen; mit „Portmapping
durchlassen“ auch Verkehr aus dem Internet, wenn am CloudRouter ein Portmapping dorthin zeigt. Einen Schalter, der die
Oberfläche für VPN bzw. Cloud-Verbindung sperrt, gibt es nicht – offen, ob Dennis ihn will.

Nicht geprüft: MCP gegen eine laufende Node (nur über die Tests des MCP-Servers), Prometheus mit Cloud-Verbindung an
einem echten CloudRouter (nur im Nachbau), Grafana-Dashboard für VPN64 (gibt es nicht).

### 19.17 Export und Import, Reihenfolge der Releases (VPN64 0.17.0)

Ansagen von Dennis (2026-12-14):

- **Export/Import:** nur das lokale VPN64. `export.go` (`module.Exporter`): Adresse von außen, eingestellte Heimnetze,
  VPN-Server, Geräte (ohne Gegenstellen direkter Verbindungen), Netze hinter Geräten. Schlüssel nur mit Export-Passwort
  (`module.SecretSealerOf`), sonst fehlen sie. Import: gleiche Kennung ersetzt (Schlüssel, Weg und Cloud-Profil eines
  vorhandenen Geräts bleiben, wenn der Export keine Schlüssel hat), sonst anlegen – mit den Prüfungen wie beim Speichern
  (Werte, Überschneidung, freier Port); was nicht passt, wird ausgelassen und gemeldet. Der Kern erkennt ein falsches
  Passwort nur an Kanälen und Zertifikaten – VPN64 prüft deshalb selbst und übernimmt dann nichts (sonst entstünden
  still neue Schlüssel). Nicht im Export: Cloud-Verbindung, Cloud-Profile, lokale Routen, gemeldete Netze, Aufträge.
- **Zurücksetzen der Node:** kein `module.Resetter` – der CloudRouter bleibt bei ipv64 stehen, auch der Peer der Node.
- **Releases:** erst die nächste Version von Node64 ohne VPN64, VPN64 als Modul (Standard aus) in die Version danach.
  Die Zusammenführung nach `main` vom selben Tag (`d14ad038`) ist deshalb wieder herausgenommen (`main` zurück auf
  `5a2a5c8b`, nichts war gepusht); die Sitzungen „IPv64.net Allgemein“ und „Node64 Webseite“ sind informiert. Nach dem
  Release: `main` in den Zweig holen, ganze Testreihe, Zusammenführen auf Ansage von Dennis.

**Geprüft:** `TestExportImport` (mit und ohne Passwort, falsches Passwort, dieselbe Node, Konflikte, nichts vom
CloudRouter im Export) und `TestExportImportViaNode` (über `POST /api/export` und `/api/import` mit dem echten
Export-Passwort von einer Node auf eine andere; die Konfiguration des Geräts bleibt Zeichen für Zeichen gleich).

### 19.18 VPN-Client: als Client verbinden, zwei Node64 direkt (VPN64 0.18.0)

Ansage von Dennis (2026-12-14, nach dem Release 1.7.25): Zwei Node64 müssen sich direkt verbinden lassen; dafür ein
neuer Reiter *VPN-Client* (Site-to-Site und mehrere Standorte zwischen Node64-Knoten).

**Umsetzung:** Der Unterbau der früher ausgeblendeten direkten Verbindungen (`Link`, Schnittstellen `n64s2s<n>`,
Regeln, `directNets`) bleibt, nur ohne Einladung und ohne Abgleich durch den Tunnel: `client.go` legt einen `Link` aus
einer eingefügten WireGuard-Konfiguration an (`ParseWGConf`), `Secret` bleibt leer (`IsClient`), `linkSyncAll`
überspringt solche Verbindungen. Die AllowedIPs werden die Netze hinter der Gegenstelle und laufen durch `directNets`
(nie Standardroute, nichts Eigenes, nichts mit der Adresse der Gegenstelle, Öffentliches erst nach Bestätigung).
Neu an der Verbindung: `hide` (Migration `0006_client.sql`, Vorgabe an) – eigene Netze gehen mit der Tunnel-Adresse
in den Tunnel (`UplinkRules.Hidden`), damit die Gegenstelle keine Route zurück braucht. Die eigene Adresse im Tunnel
muss auf der Node frei sein: dasselbe VPN-Netz auf beiden Seiten (Vorschlag ist überall 10.8.0.0/24) wird mit
`network_overlap` und Hinweis abgelehnt.

Dazu: Reiter und Seite (`clientui.go`, `client.html`, Datei wählen liest im Browser ins Textfeld), Art `client` in
der Routing-Tabelle, Karten in der Übersicht (mit Verkehr), `GET/POST /api/vpn64/clients`, `PUT/DELETE …/{uid}`,
API-Beschreibung, `vpn64_overview` (`client_connections`), `node64_vpn64_client_*`, Export nur mit Passwort
(`exportClient`), Feld *Das Gerät hat ein eigenes Schlüsselpaar* beim Hinzufügen eines Geräts.

**Geprüft:** `TestClientConnection`, `TestClientPages`, `TestClientAPIMetricsExport`; ganze Testreihe und
Race-Detektor unter Linux. Echter Durchlauf mit zwei Testnodes und Paketen (`/root/vpn64/e2e_s2s.py`, ohne ipv64-Key):
47 von 47 – gleiches VPN-Netz wird abgelehnt; nach dem Einfügen der Konfiguration erreichen Node B, ein Rechner im
Heimnetz von B und ein Handy am VPN-Server von B das Heimnetz von A; nach der Route zum Gerät auf A auch umgekehrt;
echte Adressen ohne NAT in den Tunnel; Netze nie blind (auch im Kernel); aus und an; Neustart beider Nodes; Verkehr,
Routing-Tabelle, Kennzahlen, Seiten; keine Fehler im Log. Der erste Lauf hatte eine falsche Erwartung im Skript
(Geräte an einem VPN-Server mit NAT treten immer mit der Adresse der Node auf, unabhängig vom Schalter) – Skript und
Doku berichtigt.

Nicht geprüft: IPv6 durch die Client-Verbindung mit Paketen, eine FRITZ!Box oder ein fremder WireGuard-Server als
Gegenstelle (nur Node64 ↔ Node64), drei und mehr Standorte mit Paketen, ein Name statt einer Adresse als Gegenstelle
im echten Lauf (im Test ja), die Datei-Auswahl im Browser von Hand.

### 19.19 VPN-Client nachträglich bearbeiten (VPN64 0.19.0)

Rückmeldung von Dennis nach 1.7.26 (über die Sitzung „Allgemein“ und direkt): An einer Client-Verbindung müssen sich
die Schlüssel, Keepalive, MTU und die eigene Tunnel-Adresse nachträglich ändern lassen; die Netze hinter der
Gegenstelle einzeln mit Löschknopf statt mit Kommas; dazu die Konfiguration als Text bearbeiten.

- `ClientEdit` um Adresse, Keepalive, MTU, Schlüssel, „neues Schlüsselpaar“ erweitert; `ClientAddNet`,
  `ClientRemoveNet`; `ClientAddManual` (von Hand, setzt den Text zusammen und geht den Weg von `ClientAdd`);
  `ClientConfig`/`ClientSetConfig` (Text mit `********` an der Stelle gespeicherter Schlüssel – bleibt der
  Platzhalter, bleibt der Schlüssel). Keepalive je Verbindung: Migration `0007_client_keepalive.sql` (Vorgabe 25);
  `ParseWGConf` liest jetzt auch `MTU`.
- Die eigene Adresse wird beim Ändern nur gegen die Netze der Node geprüft (Schnittstellen, VPN-Server), nicht gegen
  die Netze hinter der Verbindung selbst – sonst lehnte jede Adresse im VPN-Netz der Gegenstelle ab.
- Behoben im Kernel-Teil: Ein entfernter Preshared Key blieb stehen (`applyUplink` setzte ihn nur, löschte ihn nie).
- Seite: Netze als Liste mit Löschknopf und Feld zum Hinzufügen; drei aufklappbare Bereiche *Bearbeiten*, *Schlüssel*,
  *Als Text*; zweiter Dialog *Von Hand eintragen*. API, API-Beschreibung, MCP (`keepalive`, `mtu`,
  `has_preshared_key`), Export (`keepalive`).

**Geprüft:** `TestClientPages`, `TestClientAPIMetricsExport` (erweitert), ganze Testreihe und Race-Detektor unter Linux;
die Seite im Browser mit Beispieldaten. Echter Durchlauf mit zwei Testnodes (`e2e_s2s.py`, erweitert): 61 von 61 –
Keepalive und MTU kommen im Kernel an; nach dem Erneuern der Schlüssel auf A reißt die Verbindung ab und steht mit den
auf B eingetragenen neuen Schlüsseln wieder; als Text geändert bleiben die Schlüssel (Platzhalter); von Hand: B erzeugt
das Schlüsselpaar, A trägt den öffentlichen Schlüssel am Gerät ein, B übernimmt Adresse und Preshared Key – verbunden.
Eine zweite Verbindung, deren Adresse in einem Netz hinter einer vorhandenen Verbindung liegt, wird abgelehnt.

Nicht geprüft: das Entfernen eines Preshared Keys mit Paketen (nur der Kernel-Aufruf ist geändert, kein echter Lauf
dazu), IPv6-Adresse im Tunnel ändern mit Paketen.

### 19.20 Heimnetze in der Routing-Tabelle, Spinner bei laufenden Änderungen (VPN64 0.20.0)

Wunsch von Dennis am 2026-12-16: Heimnetze nicht mehr in den Einstellungen, sondern über *Route hinzufügen* im Reiter
Routing eintragen; die beiden übrigen Karten der Einstellungen nebeneinander. Fund dazu: Wer auf einen Peer klickt,
während am CloudRouter noch Routen oder AllowedIPs übertragen werden, sah eine veraltete Konfiguration ohne Hinweis.

- `homenets.go`: eine Einstellung (`vpn64.home_nets`) für beides – leer = ermitteln, `auto, <Netze>` = ermittelte und
  diese dazu, `<Netze>` = genau diese (Stand von früher, Bridge-Netz). `AddHomeNet`, `RemoveHomeNet`, `AutoHomeNets`.
  Abgelehnt: schon enthalten, überschneidet sich mit VPN-Netzen oder Netzen hinter Geräten, Client- oder
  Cloud-Verbindung.
- `pending.go`: ob die Konfiguration eines Peers stimmt – offene Aufträge, die ihn betreffen, Zustände am CloudRouter
  und der Vergleich von Soll und zuletzt gelesenem Stand (schließt die Lücke zwischen zwei Aufträgen). Ohne Fortschritt
  nach fünf Minuten oder mit gescheitertem Abgleich: Konfiguration mit Hinweis statt ewigem Spinner.
- `driftWake`: Nach einem fertigen Auftrag zieht Node64 sofort nach, höchstens fünfmal zwischen zwei Minutentakten.

### 19.21 Dauerhafte Summen des Verkehrs (VPN64 0.21.0)

Wunsch von Dennis am 2026-12-16: eine Gesamtsumme, die sich beim Neuaufbau einer Verbindung nicht zurücksetzt, als zwei
kleine Karten in der Übersicht. Ursache der Nullen: nicht der Verbindungsabbruch – ein unveränderter Peer bleibt beim
Abgleich unberührt –, sondern Node64 selbst, wenn es den Peer bzw. die Schnittstelle entfernt (Gerät aus oder
abgelaufen, VPN-Server gestoppt, Cloud-Verbindung getrennt, neue Schlüssel), dazu Neustart des Hosts bzw. des Containers
im Bridge-Netz.

- `traffic.go`, Tabelle `vpn64_traffic` (Migration `0008_traffic.sql`): Summe und letzter Stand des Kernels je Eintrag in
  einer Zeile, damit der Zuwachs über einen Neustart von Node64 hinweg genau einmal zählt. Kleinerer Wert = neuer Peer,
  zählt ganz.
- Alle Stellen lesen die Zähler über `m.stats` (nacheinander, unter einer Sperre): Ein älterer Stand nach einem neueren
  gälte sonst als Neuanfang und zählte doppelt. `Sync` liest vor dem Abgleich (danach sind entfernte Peers weg).
- Geschrieben wird alle fünf Minuten, beim Beenden und nach dem Löschen. Gelöschte Geräte gehen in `gone/<server>` auf,
  gelöschte VPN-Server und Client-Verbindungen in `gone`; `up` (Cloud-Verbindung) bleibt über Trennen und Verbinden.

### 19.22 Weiterleitung zwischen zwei Client-Verbindungen (VPN64 0.22.0, #337)

Wunsch aus dem Issue #337, von Dennis am 2026-12-16 beauftragt. Der CloudRouter als Transitweg gehört nicht dazu.

- Spalte `transit` (Migration `0009_transit.sql`), `transit.go`: je Paar von Verbindungen mit Schalter und angenommenen
  Netzen eine Freigabe je Richtung, an Ein- und Ausgangsschnittstelle gebunden. Überschneidungen kann es nicht geben:
  `directNets` nimmt jedes Netz nur hinter einer Verbindung an.
- NAT: Die Regel „NAT ins Heimnetz“ maskiert alles, was nicht in dieselbe Schnittstelle zurückgeht, also auch
  weitergeleiteten Verkehr. Deshalb steht davor je Paar eine eigene Regel nach dem Schalter *Eigene Netze hinter der
  Tunnel-Adresse* der Verbindung, in die es geht (`masquerade` oder `accept`).

### 19.23 Netze aller Gateways im Routing (VPN64 0.23.0)

Wunsch von Dennis am 2026-12-16. Vorab am echten ipv64.net geprüft (Testkonto, eigener CloudRouter mit drei Gateways,
`/root/vpn64/gwtest.py`, danach gelöscht):

- Der CloudRouter leitet zwischen seinen Gateways von selbst weiter, IPv4 und IPv6, auch zu Netzen hinter einem Peer an
  einem anderen Gateway. Eine Route nennt er dafür nicht – die Netze stehen nur an den Gateways.
- Ein gestopptes Gateway und seine Peers sind nicht erreichbar, die übrigen unverändert; nach dem Start geht alles wieder.
- Ändert sich das Netz eines Gateways, behalten seine Peers ihre alte Adresse (IPv4 dieser Peers geht dann nicht mehr).

Umsetzung in `gateways.go` (`otherGateways`), genutzt von `WantUplink`, der Routing-Tabelle und `peerWant`. Die Adressen
der anderen Gateways merkt sich die Node (`vpn64.gateway_addrs`): Mit ihnen als Absender könnte Verkehr über ein
Portmapping ankommen, seit ihre Netze erlaubte Absender sind.

### 19.24 Spalte Gateway in der Routing-Tabelle (VPN64 0.23.2)

Fund von Dennis an der 8091: 0.23.1 nannte als IP zu den Netzen anderer Gateways deren eigene Adresse. Nachgemessen
(Ping mit TTL 1): Der erste Halt ist das eigene Gateway der Node, das Routing im Kernel stimmte. Die Tabelle zeigt jetzt
in einer eigenen Spalte den nächsten Halt (`RouteRow.Hop`, `Direct`); den Weg zu einem eingetragenen Heimnetz erfragt
die Node beim Kernel (`kernelHop`), sonst gilt das Standard-Gateway.
