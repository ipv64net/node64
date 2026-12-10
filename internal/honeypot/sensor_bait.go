package honeypot

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/pem"
	"net"
	"net/http"
	"path"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Koeder-Dateien (H9 Punkt 1, docs/PLAN-HONEYPOT64-H9.md): Die Web-Fallen liefern auf Pfaden, die Bots nach
// vergessenen Dateien absuchen (/.env, /.git/config, /wp-config.php.bak, /backup.sql, /config.json,
// /.vscode/sftp.json; seit H10 auch docker-compose.yml, .git-credentials, .npmrc, .kube/config, id_rsa, backup.zip ...), eine kleine erfundene Datei mit Koeder-Zugangsdaten statt 403/404. Die Werte gibt es nur an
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
	keyPEM    string            // Koeder-SSH-Schluessel von heute (id_rsa, id_ed25519)
	keys      map[string]string // Fingerabdruck (SHA256:...) -> "sshkey,issued=<tag>"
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
	b := &sensorBaitSet{seed: id.seed, day: day, today: map[string]string{}, known: map[string]string{}, keys: map[string]string{}}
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
		// Koeder-SSH-Schluessel des Tages: stabil aus Seed und Tag, erkannt am Fingerabdruck des oeffentlichen Teils
		sum := id.sum("bait|sshkey|" + ds)
		priv := ed25519.NewKeyFromSeed(sum[:])
		if pub, err := ssh.NewPublicKey(priv.Public()); err == nil {
			b.keys[ssh.FingerprintSHA256(pub)] = "sshkey,issued=" + ds
		}
		if d == 0 {
			if blk, err := ssh.MarshalPrivateKey(priv, "deploy@"+id.host); err == nil {
				b.keyPEM = string(pem.EncodeToMemory(blk))
			}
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
	s.baitEmit(e, ref)
}

// baitKeyUsed meldet token:used, wenn an der SSH-Falle der Koeder-Schluessel angeboten wird (fp = SHA256-Fingerabdruck
// des angebotenen oeffentlichen Schluessels).
func (s *Sensor) baitKeyUsed(e Event, fp string) {
	if fp == "" || s.noBait.Load() || s.shared.Load() {
		return
	}
	if ref, ok := s.baitSet().keys[fp]; ok {
		s.baitEmit(e, ref)
	}
}

// baitPathHit: die Adresse aus einer Koeder-Datei wird aufgerufen (sensor_http.go meldet dann token:used).
func (s *Sensor) baitPathHit(path string) bool {
	if s.noBait.Load() || s.shared.Load() {
		return false
	}
	bp := s.personas().id.baitPath()
	p := strings.ToLower(path)
	return p == strings.TrimSuffix(bp, "/") || strings.HasPrefix(p, bp)
}

// baitEmit erzeugt token:used zu einem ausloesenden Ereignis (ohne dessen Passwort).
func (s *Sensor) baitEmit(e Event, ref string) {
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
	case base == "backup.sql.gz" || base == "dump.sql.gz" || base == "db.sql.gz" || base == "database.sql.gz" || base == "mysql.sql.gz":
		return "sqlgz"
	case strings.HasSuffix(p, "/.docker/config.json"):
		return "dockercfg"
	case base == "config.json":
		return "json"
	case strings.HasSuffix(p, "/.vscode/sftp.json"):
		return "sftp"
	// H10: weitere Dateien, deren Werte an einer Falle dieses Sensors wieder auftauchen koennen
	case base == ".git-credentials":
		return "gitcred"
	case base == ".npmrc":
		return "npmrc"
	case sensorBaitName(base, "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml", "docker-compose.prod.yml", "docker-compose.override.yml"):
		return "compose"
	case sensorBaitName(base, "database.yml"):
		return "dbyml"
	case strings.HasSuffix(p, "/.kube/config"):
		return "kube"
	case sensorBaitName(base, "terraform.tfstate"):
		return "tfstate"
	case base == "id_rsa" || base == "id_ed25519" || base == "id_ecdsa" || base == "id_dsa":
		return "sshkey"
	case base == "backup.zip" || base == "www.zip" || base == "site.zip" || base == "html.zip" || base == "web.zip" || base == "public_html.zip" || base == "wwwroot.zip":
		return "zip"
	case base == "backup.tar.gz" || base == "www.tar.gz" || base == "site.tar.gz" || base == "html.tar.gz" || base == "backup.tgz":
		return "tgz"
	}
	return ""
}

// sensorBaitName: Dateiname ist einer der Namen, auch mit Sicherungs-Endung (docker-compose.yml.bak).
func sensorBaitName(base string, names ...string) bool {
	for _, n := range names {
		if base == n || strings.HasPrefix(base, n+".") && sensorBaitSuffix(base[len(n)+1:]) {
			return true
		}
	}
	return false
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
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host == "" {
		host = s.personas().id.fqdn()
	}
	ct, body := s.baitBody(file, host)
	w.Header().Set("Cache-Control", "no-store")
	sensorHTTPWrite(w, http.StatusOK, ct, body)
}

// baitPath: Adresse, die es nur in den Koeder-Dateien gibt (ADMIN_URL in .env, adminUrl in config.json). Wer sie
// aufruft, hat eine Koeder-Datei gelesen - dafuer entsteht token:used mit token=adminurl (sensor_http.go). Je Sensor
// fest (kein Tageswechsel: die Adresse muss auch spaeter noch passen).
func (id *sensorIdent) baitPath() string { return "/manage-" + id.hex("bait-path", 8) + "/" }

// baitArchive packt Koeder-Dateien in ein kleines Archiv (zip bzw. tar.gz) - Bots laden backup.zip und www.tar.gz
// ungesehen, wer hineinschaut, findet dieselben Werte wie in den einzelnen Dateien.
func (s *Sensor) baitArchive(host string, tgz bool) string {
	files := []struct{ name, kind string }{{".env", "env"}, {"config.json", "json"}, {"backup.sql", "sql"}}
	mod := time.Now().UTC().AddDate(0, 0, -9).Truncate(24 * time.Hour)
	var buf bytes.Buffer
	if tgz {
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		for _, f := range files {
			_, body := s.baitBody(f.kind, host)
			_ = tw.WriteHeader(&tar.Header{Name: "www/" + f.name, Mode: 0o644, Size: int64(len(body)), ModTime: mod, Uname: "www-data", Gname: "www-data"})
			_, _ = tw.Write([]byte(body))
		}
		_ = tw.Close()
		_ = gz.Close()
		return buf.String()
	}
	zw := zip.NewWriter(&buf)
	for _, f := range files {
		_, body := s.baitBody(f.kind, host)
		if fw, err := zw.CreateHeader(&zip.FileHeader{Name: "www/" + f.name, Method: zip.Deflate, Modified: mod}); err == nil {
			_, _ = fw.Write([]byte(body))
		}
	}
	_ = zw.Close()
	return buf.String()
}

// baitBody liefert Typ und Inhalt einer Koeder-Datei.
func (s *Sensor) baitBody(file, host string) (ct, body string) {
	b := s.baitSet()
	id := s.personas().id
	v := b.today
	sum := id.sum("bait-appkey")
	ct = "text/plain"
	switch file {
	case "sqlgz":
		_, sql := s.baitBody("sql", host)
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		gz.Name = "backup.sql"
		_, _ = gz.Write([]byte(sql))
		_ = gz.Close()
		return "application/gzip", buf.String()
	case "zip":
		return "application/zip", s.baitArchive(host, false)
	case "tgz":
		return "application/gzip", s.baitArchive(host, true)
	case "sshkey":
		return "application/octet-stream", b.keyPEM
	case "gitcred":
		body = "https://deploy:" + v["api"] + "@" + host + "\n"
	case "npmrc":
		body = "registry=https://" + host + "/npm/\n//" + host + "/npm/:_authToken=" + v["api"] + "\nalways-auth=true\n"
	case "dockercfg":
		ct = "application/json"
		body = "{\n\t\"auths\": {\n\t\t\"" + host + "\": {\n\t\t\t\"auth\": \"" + base64.StdEncoding.EncodeToString([]byte("deploy:"+v["api"])) + "\"\n\t\t}\n\t}\n}\n"
	case "compose":
		body = "services:\n  web:\n    image: nginx:1.27\n    ports:\n      - \"80:80\"\n    depends_on:\n      - app\n  app:\n    image: " + host + "/portal/app:latest\n    environment:\n" +
			"      DATABASE_URL: postgres://portal:" + v["db"] + "@db:5432/portal\n      REDIS_URL: redis://:" + v["db"] + "@cache:6379/0\n      ADMIN_PASSWORD: " + v["admin"] + "\n      API_TOKEN: " + v["api"] + "\n" +
			"  db:\n    image: postgres:16\n    environment:\n      POSTGRES_USER: portal\n      POSTGRES_PASSWORD: " + v["db"] + "\n      POSTGRES_DB: portal\n    volumes:\n      - pgdata:/var/lib/postgresql/data\n" +
			"  cache:\n    image: redis:7\n    command: redis-server --requirepass " + v["db"] + "\nvolumes:\n  pgdata:\n"
	case "dbyml":
		body = "default: &default\n  adapter: postgresql\n  encoding: unicode\n  pool: 5\n\nproduction:\n  <<: *default\n  host: 127.0.0.1\n  port: 5432\n  database: portal\n  username: portal\n  password: " + v["db"] + "\n"
	case "kube":
		body = "apiVersion: v1\nkind: Config\nclusters:\n- cluster:\n    insecure-skip-tls-verify: true\n    server: https://" + host + ":6443\n  name: default\ncontexts:\n- context:\n    cluster: default\n    user: admin\n  name: default\n" +
			"current-context: default\nusers:\n- name: admin\n  user:\n    token: " + v["api"] + "\n"
	case "tfstate":
		ct = "application/json"
		body = "{\n  \"version\": 4,\n  \"terraform_version\": \"1.9.8\",\n  \"serial\": 17,\n  \"lineage\": \"" + id.hex("bait-tf", 8) + "-" + id.hex("bait-tf2", 4) + "-" + id.hex("bait-tf3", 4) + "-" + id.hex("bait-tf4", 4) + "-" + id.hex("bait-tf5", 12) + "\",\n" +
			"  \"outputs\": {\n    \"db_host\": {\"value\": \"" + host + "\", \"type\": \"string\"},\n    \"db_user\": {\"value\": \"portal\", \"type\": \"string\"},\n" +
			"    \"db_password\": {\"value\": \"" + v["db"] + "\", \"type\": \"string\", \"sensitive\": true},\n    \"admin_password\": {\"value\": \"" + v["admin"] + "\", \"type\": \"string\", \"sensitive\": true}\n  },\n  \"resources\": []\n}\n"
	case "env":
		body = "APP_NAME=Portal\nAPP_ENV=production\nAPP_KEY=base64:" + base64.StdEncoding.EncodeToString(sum[:]) + "\nAPP_DEBUG=false\nAPP_URL=https://" + host + "\n\n" +
			"DB_CONNECTION=mysql\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_DATABASE=portal\nDB_USERNAME=portal\nDB_PASSWORD=" + v["db"] + "\n\n" +
			"MAIL_MAILER=smtp\nMAIL_HOST=127.0.0.1\nMAIL_PORT=587\nMAIL_USERNAME=noreply@" + host + "\nMAIL_PASSWORD=" + v["smtp"] + "\n\n" +
			"ADMIN_URL=https://" + host + id.baitPath() + "\nADMIN_USER=admin\nADMIN_PASSWORD=" + v["admin"] + "\nAPI_TOKEN=" + v["api"] + "\n"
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
			"  \"admin\": {\n    \"url\": \"https://" + host + id.baitPath() + "\",\n    \"user\": \"admin\",\n    \"password\": \"" + v["admin"] + "\"\n  },\n  \"apiToken\": \"" + v["api"] + "\"\n}\n"
	case "sftp":
		ct = "application/json"
		body = "{\n    \"name\": \"" + host + "\",\n    \"host\": \"" + host + "\",\n    \"protocol\": \"sftp\",\n    \"port\": 22,\n    \"username\": \"deploy\",\n    \"password\": \"" +
			v["sftp"] + "\",\n    \"remotePath\": \"/var/www/html\",\n    \"uploadOnSave\": true\n}\n"
	}
	return ct, body
}
