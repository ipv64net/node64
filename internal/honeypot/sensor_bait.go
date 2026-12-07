package honeypot

import (
	"encoding/base64"
	"net"
	"net/http"
	"path"
	"strings"
	"time"
)

// Koeder-Dateien (H9 Punkt 1, docs/PLAN-HONEYPOT64-H9.md): Die Web-Fallen liefern auf Pfaden, die Bots nach
// vergessenen Dateien absuchen (/.env, /.git/config, /wp-config.php.bak, /backup.sql, /config.json,
// /.vscode/sftp.json), eine kleine erfundene Datei mit Koeder-Zugangsdaten statt 403/404. Die Werte gibt es nur an
// diesem Sensor: stabil aus Seed und Tag (UTC), keine Formate grosser Anbieter. Taucht ein ausgegebener Wert spaeter
// an einer Falle des Sensors auf (Login, Bearer-Token), entsteht zusaetzlich das Ereignis token:used mit dem Namen des
// Werts und dem Tag der Ausgabe. Abschaltbar mit Config.NoBait (dann wie bisher 403/404).

const (
	sensorBaitDays     = 30 // so lange werden ausgegebene Werte wiedererkannt
	sensorBaitAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)

// sensorBaitNames: Werte je Tag (Name -> Laenge).
var sensorBaitNames = []struct {
	name string
	n    int
}{{"db", 20}, {"admin", 14}, {"smtp", 16}, {"sftp", 16}, {"api", 40}}

// sensorBaitSet: die Werte eines Sensors fuer heute und die letzten sensorBaitDays Tage.
type sensorBaitSet struct {
	seed, day string
	today     map[string]string // Name -> Wert
	known     map[string]string // Wert -> "name,issued=<tag>"
}

// baitValue leitet einen Wert stabil aus Seed, Name und Tag ab.
func (id *sensorIdent) baitValue(name, day string, n int) string {
	h := id.sum("bait|" + name + "|" + day)
	b := make([]byte, n)
	for i := range b {
		if i > 0 && i%len(h) == 0 {
			h = id.sum("bait|" + name + "|" + day + "|" + string(b[:i]))
		}
		b[i] = sensorBaitAlphabet[int(h[i%len(h)])%len(sensorBaitAlphabet)]
	}
	return string(b)
}

// baitSet liefert die Werte (je Tag und Seed einmal berechnet).
func (s *Sensor) baitSet() *sensorBaitSet {
	id := s.personas().id
	day := time.Now().UTC().Format("2006-01-02")
	if b := s.bait.Load(); b != nil && b.day == day && b.seed == id.seed {
		return b
	}
	b := &sensorBaitSet{seed: id.seed, day: day, today: map[string]string{}, known: map[string]string{}}
	now := time.Now().UTC()
	for d := 0; d <= sensorBaitDays; d++ {
		ds := now.AddDate(0, 0, -d).Format("2006-01-02")
		for _, x := range sensorBaitNames {
			v := id.baitValue(x.name, ds, x.n)
			if d == 0 {
				b.today[x.name] = v
			}
			b.known[v] = x.name + ",issued=" + ds
		}
	}
	s.bait.Store(b)
	return b
}

// baitUsed meldet token:used, wenn value ein ausgegebener Koeder-Wert ist (e = das ausloesende Ereignis).
func (s *Sensor) baitUsed(e Event, value string) {
	if value == "" || s.noBait.Load() || s.shared.Load() {
		return
	}
	ref, ok := s.baitSet().known[value]
	if !ok {
		return
	}
	u := Event{Time: e.Time, Service: e.Service, Port: e.Port, Kind: KindTokenUsed, Src: e.Src, SrcPort: e.SrcPort,
		Username: e.Username, Method: e.Method, Path: e.Path, Host: e.Host, UA: e.UA, Client: e.Client, Fingerprint: e.Fingerprint,
		Detail: "token=" + ref}
	s.emit(u)
}

// sensorBaitFile ordnet einen Pfad einer Koeder-Datei zu ("" = keine).
func sensorBaitFile(p string) string {
	p = strings.ToLower(p)
	base := path.Base(p)
	switch {
	case base == ".env" || strings.HasPrefix(base, ".env.") && sensorBaitSuffix(base[5:]):
		return "env"
	case strings.HasSuffix(p, "/.git/config"):
		return "git"
	case base == "wp-config.php~" || strings.HasPrefix(base, "wp-config.php.") && sensorBaitSuffix(base[14:]) ||
		strings.HasPrefix(base, "wp-config.") && base != "wp-config.php" && sensorBaitSuffix(base[10:]):
		return "wpconfig"
	case base == "backup.sql" || base == "dump.sql" || base == "db.sql" || base == "database.sql" || base == "mysql.sql" || base == "db_backup.sql":
		return "sql"
	case base == "config.json":
		return "json"
	case strings.HasSuffix(p, "/.vscode/sftp.json"):
		return "sftp"
	}
	return ""
}

func sensorBaitSuffix(s string) bool {
	switch s {
	case "bak", "backup", "old", "orig", "save", "txt", "local", "production", "prod", "dev", "swp":
		return true
	}
	return false
}

// baitReply schreibt die Koeder-Datei. host = angefragter Name (fuer Adressen in der Datei).
func (s *Sensor) baitReply(w http.ResponseWriter, r *http.Request, file string) {
	b := s.baitSet()
	id := s.personas().id
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host == "" {
		host = id.fqdn()
	}
	v := b.today
	sum := id.sum("bait-appkey")
	ct, body := "text/plain", ""
	switch file {
	case "env":
		body = "APP_NAME=Portal\nAPP_ENV=production\nAPP_KEY=base64:" + base64.StdEncoding.EncodeToString(sum[:]) + "\nAPP_DEBUG=false\nAPP_URL=https://" + host + "\n\n" +
			"DB_CONNECTION=mysql\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_DATABASE=portal\nDB_USERNAME=portal\nDB_PASSWORD=" + v["db"] + "\n\n" +
			"MAIL_MAILER=smtp\nMAIL_HOST=127.0.0.1\nMAIL_PORT=587\nMAIL_USERNAME=noreply@" + host + "\nMAIL_PASSWORD=" + v["smtp"] + "\n\n" +
			"ADMIN_USER=admin\nADMIN_PASSWORD=" + v["admin"] + "\nAPI_TOKEN=" + v["api"] + "\n"
	case "git":
		body = "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n" +
			"[remote \"origin\"]\n\turl = https://deploy:" + v["api"] + "@" + host + "/git/portal.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n" +
			"[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n"
	case "wpconfig":
		ct = "application/octet-stream"
		body = "<?php\ndefine( 'DB_NAME', 'wordpress' );\ndefine( 'DB_USER', 'wordpress' );\ndefine( 'DB_PASSWORD', '" + v["db"] + "' );\n" +
			"define( 'DB_HOST', 'localhost' );\ndefine( 'DB_CHARSET', 'utf8mb4' );\ndefine( 'DB_COLLATE', '' );\n\n$table_prefix = 'wp_';\n\n" +
			"define( 'WP_DEBUG', false );\n\nif ( ! defined( 'ABSPATH' ) ) {\n\tdefine( 'ABSPATH', __DIR__ . '/' );\n}\n\nrequire_once ABSPATH . 'wp-settings.php';\n"
	case "sql":
		ct = "application/octet-stream"
		body = "-- Host: localhost    Database: portal\n-- ------------------------------------------------------\n\n" +
			"DROP TABLE IF EXISTS `settings`;\nCREATE TABLE `settings` (\n  `name` varchar(64) NOT NULL,\n  `value` text,\n  PRIMARY KEY (`name`)\n);\n\n" +
			"INSERT INTO `settings` VALUES ('admin_user','admin'),('admin_password','" + v["admin"] + "'),('smtp_user','noreply@" + host +
			"'),('smtp_password','" + v["smtp"] + "'),('api_token','" + v["api"] + "');\n"
	case "json":
		ct = "application/json"
		body = "{\n  \"database\": {\n    \"host\": \"127.0.0.1\",\n    \"port\": 3306,\n    \"user\": \"portal\",\n    \"password\": \"" + v["db"] + "\",\n    \"name\": \"portal\"\n  },\n" +
			"  \"admin\": {\n    \"user\": \"admin\",\n    \"password\": \"" + v["admin"] + "\"\n  },\n  \"apiToken\": \"" + v["api"] + "\"\n}\n"
	case "sftp":
		ct = "application/json"
		body = "{\n    \"name\": \"" + host + "\",\n    \"host\": \"" + host + "\",\n    \"protocol\": \"sftp\",\n    \"port\": 22,\n    \"username\": \"deploy\",\n    \"password\": \"" +
			v["sftp"] + "\",\n    \"remotePath\": \"/var/www/html\",\n    \"uploadOnSave\": true\n}\n"
	}
	w.Header().Set("Cache-Control", "no-store")
	sensorHTTPWrite(w, http.StatusOK, ct, body)
}
