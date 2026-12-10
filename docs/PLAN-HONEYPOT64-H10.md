# Honeypot64 H10 – tiefere Köder, mehr Köder-Dateien, SMB/LDAP/MongoDB

Auftrag von Dennis vom 10.12.2026 nach der Auswertung einer technischen Beschreibung des Honeypots. Ziel bleibt
dasselbe: Adressen erkennen, die man vorn in der Firewall sperren kann. Bewusst klein gehalten – keine neue
Auswertungs-Ebene, keine neuen Schritte in der Oberfläche.

Es gilt der Rahmen aus `PLAN-NODE64-HONEYPOT64.md`, `PLAN-HONEYPOT64-H8.md` und `PLAN-HONEYPOT64-H9.md`: nichts
ausführen, nichts herunterladen (nur Adressen notieren), keine ausgehenden Verbindungen, keine neuen UDP-Fallen,
keine Hersteller-Oberflächen. Der Honeypot läuft bei den Leuten zu Hause: leichtgewichtig, und nie ein Loch in die
eigene Infrastruktur. Größere Fallen kommen nur ins Profil „full“.

## Gewählt

1. **Köder mit nachgebildeter API** – offene Docker-API (2375), Kubelet mit anonymem Zugriff (10250), Elasticsearch
   mit Indizes (9200). Lesen liefert feste, erfundene Metadaten; Starten, Ausführen, Löschen und Schreiben wird
   bestätigt und nur erfasst (`docker=create,image=…,cmd=…`, `kubelet=run,cmd=…`, `es=delete,index=…`).
2. **Mehr Köder-Dateien** – nur solche, deren Werte an einer Falle desselben Sensors wieder auftauchen können:
   `docker-compose.yml`, `.git-credentials`, `.npmrc`, `.docker/config.json`, `config/database.yml`, `.kube/config`,
   `terraform.tfstate`, `backup.sql.gz`, `backup.zip`, `www.tar.gz`, dazu ein Köder-SSH-Schlüssel (`id_rsa`,
   `id_ed25519`), den die SSH-Falle am Fingerabdruck erkennt, und eine Adresse (`ADMIN_URL`), die nur in den
   Köder-Dateien steht. Keine Schlüssel im Format großer Anbieter – benutzt würden sie dort, nicht am Sensor.
3. **SMB, LDAP, MongoDB** – im Profil „full“ statt der bloßen TCP-Ports 445 und 27017, dazu LDAP 389 (nur TCP).
   SMB: Aushandlung und NTLM-Anmeldung (Benutzer, Domain, Rechnername; die Antwort auf die Challenge wird nicht
   gespeichert). LDAP: Bind mit Zugangsdaten, Suchanfragen. MongoDB: wirkt offen, Lösch-Befehle und die hinterlegte
   Notiz werden bestätigt und nur erfasst. Eigene Parser, begrenzt und mit Fuzz-Tests.
4. **Fingerabdruck und Nutzlast-Hash auf einfachem Weg** – `h1:` aus der Reihenfolge der Kopfzeilen bei HTTP ohne
   TLS (bisher gab es dort keinen Fingerabdruck), `sha=` über den gelesenen Body, und in der Meldung an ipv64 ein
   Fingerabdruck je Quelle (`fp`). Das Portal speichert ihn (eine Spalte); die Bewertung nutzt ihn noch nicht.
5. **Geräte-Rollen als Vorlage** – NAS, Virtualisierungs-Host, Web- und Entwickler-Server, Router, Smart Home, Büro:
   eine stimmige Auswahl statt aller Dienste auf einer Adresse. Füllt nur die Tabelle, gespeichert wird als eigene
   Auswahl.
6. **Lücken-Liste ergänzt** – bleibt eine Zeile je Lücke in `sensor_cve.go`; von 126 auf über 200 Nummern.

## Nicht gewählt bzw. später

- CVE-Regeln vom Server (signiert, mit Mindestschärfe je Regel): später.
- Auswertung über Adressen hinweg (gleiches Werkzeug, Kampagnen) im Portal: erst, wenn die Spalte `fp` gefüllt ist.
- Mitlesen auf Paketebene, rDNS aus der Node, Speichern hochgeladener Dateien, zentral geschaltete Köder: nein
  (Begründung in der Bewertung vom 10.12.2026).

## Sicherheit

- Alle neuen Antworten sind feste Texte. Die Docker-Falle hat keine Verbindung zur Docker-Anbindung der Node, die
  SMB-Falle kein Dateisystem, die MongoDB- und Elasticsearch-Falle speichern nichts.
- Jede Verbindung hat Byte-Budget, Zeitlimit und Obergrenzen je Adresse und gesamt wie bisher; die neuen binären
  Parser prüfen jede Länge vor dem Zugriff und haben Fuzz-Tests.
- Nebenwirkung, kein Loch: Wer SMB, MongoDB oder die Docker-API offen zeigt, taucht in Suchmaschinen für offene
  Dienste auf und kann vom Provider einen Hinweis bekommen. Deshalb nur im Profil „full“ bzw. in den Rollen.

## Stand

Gebaut am 10.12.2026 als Honeypot64 0.28.0 (noch nicht veröffentlicht). Portal: `api_v2_honeypot.php` (Feld `fp`,
Fingerabdruck `h1:`), `hp_release_lib.php` (Texte für `smb:bruteforce`, `ldap:bruteforce`), `honeypot_h10.sql`.
