package honeypot

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"html"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// HTTP/HTTPS-Falle: neutrale Login-Koeder (ohne Markennamen, Logos oder Nachbau echter Seiten) nach Pfad-Gruppen,
// jede Anfrage wird eingeordnet (sensor_classify.go) und gemeldet. Antworten wie der Webserver bzw. die Anwendung
// des Profils (sensor_http_persona.go).
const (
	sensorHTTPHeader  = 8 << 10  // Kopfzeilen
	sensorHTTPBody    = 16 << 10 // gelesener Body
	sensorHTTPTimeout = 15 * time.Second
)

type sensorConnKey struct{}

// httpServer baut den Server eines HTTP/HTTPS-Dienstes (ohne Keep-Alive und HTTP/2: eine Anfrage je Verbindung).
func (s *Sensor) httpServer(t *trapService, cert *tls.Certificate) *http.Server {
	srv := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.serveHTTP(t, w, r) }),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       sensorHTTPTimeout,
		WriteTimeout:      sensorHTTPTimeout,
		IdleTimeout:       5 * time.Second,
		MaxHeaderBytes:    sensorHTTPHeader,
		ErrorLog:          log.New(io.Discard, "", 0),
		TLSNextProto:      map[string]func(*http.Server, *tls.Conn, http.Handler){},
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if tc := sensorTrapConn(c); tc != nil {
				return context.WithValue(ctx, sensorConnKey{}, tc)
			}
			return ctx
		},
		ConnState: func(c net.Conn, st http.ConnState) {
			// Verbindung ohne bearbeitete Anfrage (TLS-Abbruch, kaputte Anfrage, nur Verbindungsaufbau)
			if st != http.StateClosed && st != http.StateHijacked {
				return
			}
			if tc := sensorTrapConn(c); tc != nil && !tc.handled.Swap(true) {
				s.emit(tc.event(KindProbe))
			}
		},
	}
	if cert != nil {
		// Zertifikat zum aktuellen Profil (Apply aendert es ohne neuen Port), sonst das beim Oeffnen erzeugte
		srv.TLSConfig = &tls.Config{NextProtos: []string{"http/1.1"}, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			if c := s.realCert(t.key); c != nil { // Zertifikat der Verwaltung (sensor_cert.go)
				return c, nil
			}
			if c, err := s.httpsCert(t.key); err == nil {
				return c, nil
			}
			return cert, nil
		}}
	}
	srv.SetKeepAlivesEnabled(false)
	return srv
}

func sensorTrapConn(c net.Conn) *trapConn {
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	tc, _ := c.(*trapConn)
	return tc
}

func (s *Sensor) serveHTTP(t *trapService, w http.ResponseWriter, r *http.Request) {
	tc, _ := r.Context().Value(sensorConnKey{}).(*trapConn)
	var e Event
	if tc != nil {
		tc.handled.Store(true)
		e = tc.event(KindHTTPScan)
	} else {
		e = Event{Time: time.Now(), Service: t.key.Service, Port: t.key.Port, Kind: KindHTTPScan}
		if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
			e.Src, e.SrcPort = ap.Addr().Unmap(), int(ap.Port())
		}
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, sensorHTTPBody))
	e.Method = r.Method
	e.Path = r.RequestURI
	e.Host = r.Host
	if e.Host == "" && r.TLS != nil {
		e.Host = r.TLS.ServerName
	}
	e.UA = r.UserAgent()
	if len(body) > 0 {
		e.Payload = body[:min(len(body), MaxPayload)]
	}

	kind, tags := sensorClassify(r, body)
	owasp := strings.HasPrefix(kind, KindHTTPExploit+":")
	user, pass, isLogin := sensorHTTPCreds(r, body)
	ps := s.personas()
	persona := ps.of(t.key)
	web := sensorWebServer(persona)
	// H9: offener Proxy, fremde Webshell, offener KI-Server (sensor_http_h9.go)
	proxy := sensorProxyTarget(r)
	shell := ""
	if web {
		shell = sensorWebshell(r.URL.Path)
	}
	lure := !s.shared.Load() // eigene Fallen-Ports: Antworten, die etwas vortaeuschen (nicht unter echten Namen ueber PROXY64)
	ai := ""
	if web && t.key.Page == "ollama" {
		ai = sensorOllamaCall(r)
	}
	bait := ""
	if web && lure && !s.noBait.Load() && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		bait = sensorBaitFile(r.URL.Path) // Koeder-Datei mit Koeder-Zugangsdaten (sensor_bait.go)
	}
	canary := web && lure && s.baitPathHit(r.URL.Path) // Adresse, die nur in den Koeder-Dateien steht (sensor_bait.go)
	page := ""
	if !owasp && kind != KindHTTPExploit {
		if web {
			page = sensorPageFor(t.key.Page, r.URL.Path)
			if canary {
				page = "admin"
			}
		} else if sensorHTTPAppMain(persona, r.URL.Path) {
			page = sensorPersonaPage[persona]
		}
	}
	switch {
	case isLogin && !owasp:
		kind = KindHTTPBrute
	case kind == "" && proxy != "":
		kind = KindProxyAbuse
	case kind == "":
		kind = KindHTTPScan
	}
	if proxy != "" {
		if pu, pp, ok := sensorProxyAuth(r); ok && !owasp { // Anmeldung am Proxy
			user, pass, isLogin, kind = pu, pp, true, KindProxyBrute
		}
		tags = append(tags, "target="+proxy)
	}
	if shell != "" {
		tags = append(tags, "webshell="+shell)
	}
	if ai != "" {
		tags = append(tags, "ai="+ai)
		if !owasp && !isLogin {
			kind = KindHTTPExploit
		}
	}
	if bait != "" {
		tags = append(tags, "bait="+bait)
		if !owasp && !isLogin && kind != KindScannerResch {
			kind = KindHTTPExploit
		}
	}
	call := ""
	if !web {
		call = sensorAppCall(persona, r, body) // Docker-API, Kubelet, Elasticsearch: etwas starten, ausfuehren, loeschen (sensor_http_h10.go)
	}
	if call != "" {
		tags = append(tags, call)
		if !owasp && !isLogin {
			kind = KindHTTPExploit
		}
	}
	if cve := sensorCVE(r, body); cve != "" { // bekannte Luecke (sensor_cve.go)
		tags = append(tags, "cve="+cve)
		if !owasp && !isLogin && kind != KindScannerResch {
			kind = KindHTTPExploit
		}
	}
	dev := sensorDeviceFor(r)
	if dev != nil && !sensorDeviceFits(dev, persona) {
		dev = nil
	}
	if dev != nil && !owasp {
		page = ""
		tags = append(tags, "device="+dev.name)
	}
	if r.TLS != nil && r.TLS.ServerName != "" { // angefragter Name (SNI), z. B. Bots, die Namen aus CT-Logs lesen
		tags = append(tags, "sni="+r.TLS.ServerName)
	}
	if len(body) > 0 { // Hash des gelesenen Bodys: dieselbe Nutzlast faellt hinter vielen Adressen auf
		sum := sha256.Sum256(body)
		tags = append(tags, "sha="+hex.EncodeToString(sum[:8]))
	}
	e.Kind, e.Page, e.Detail = kind, page, strings.Join(tags, ",")
	if isLogin {
		e.Username, e.Password = user, pass
		s.login(e)
	} else {
		s.emit(e)
	}
	if canary {
		s.baitEmit(e, "adminurl")
	}
	if tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok { // Koeder-Token als Bearer
		s.baitUsed(e, strings.TrimSpace(tok))
	} else if tok := r.Header.Get("X-Api-Key"); tok != "" {
		s.baitUsed(e, tok)
	}

	h := w.Header()
	pid := ps.identFor(t.key) // aeltere Versionen, wenn der Port verwundbar wirken soll
	sensorHTTPHeaders(h, persona, pid)
	switch {
	case web && t.key.Page == "ollama":
		sensorOllama(w, r, ai)
	case web && t.key.Page == "proxy" && proxy != "":
		sensorProxyDeny(w)
	case shell != "" && lure:
		sensorWebshellReply(w)
	case bait != "":
		s.baitReply(w, r, bait)
	case dev != nil && !owasp && persona != PersonaWebmin: // Webmin: Login-Seite der Anwendung
		dev.reply(w, isLogin)
	case !web:
		sensorHTTPApp(w, r, persona, pid, isLogin, call)
	case page != "":
		h.Set("Content-Type", "text/html; charset=UTF-8")
		h.Set("Cache-Control", "no-store")
		body := sensorPageHTML(page, isLogin)
		if page == "generic" && s.plain.Load() {
			body = sensorPlainHTML(isLogin)
		}
		_, _ = io.WriteString(w, body)
	case strings.HasPrefix(r.URL.Path, "/."):
		sensorHTTPError(w, r, persona, pid, t.key.Port, http.StatusForbidden)
	default:
		sensorHTTPError(w, r, persona, pid, t.key.Port, http.StatusNotFound)
	}
}

// Feldnamen fuer Zugangsdaten (WordPress, phpMyAdmin, uebliche Formulare, Router/Firewalls/NAS – sensor_devices.go).
var (
	sensorUserKeys = []string{"log", "pma_username", "username", "user", "login", "email", "uname", "usr",
		"usernamefld", "luci_username", "j_username", "account", "user_name", "userid", "login_username"}
	sensorPassKeys = []string{"pwd", "pma_password", "password", "pass", "passwd", "pw",
		"passwordfld", "luci_password", "j_password", "credential", "secretkey", "psd", "login_password", "user_password"}
)

// sensorHTTPCreds findet Zugangsdaten: Basic-Auth, Formular oder JSON im Body, Passwort in der Abfrage.
func sensorHTTPCreds(r *http.Request, body []byte) (user, pass string, ok bool) {
	if u, p, ok := r.BasicAuth(); ok {
		return u, p, true
	}
	if len(body) > 0 {
		vals := map[string]string{}
		ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		switch {
		case strings.HasSuffix(ct, "json"):
			var m map[string]any
			if json.Unmarshal(body, &m) == nil {
				for k, v := range m {
					if s, isStr := v.(string); isStr {
						vals[strings.ToLower(k)] = s
					}
				}
			}
		case ct == "" || ct == "application/x-www-form-urlencoded" || ct == "text/plain":
			if q, err := url.ParseQuery(string(body)); err == nil {
				for k := range q {
					vals[strings.ToLower(k)] = q.Get(k)
				}
				// manche Oberflaechen schicken die Zugangsdaten als JSON in einem Formularfeld (json={...})
				var m map[string]any
				if j := q.Get("json"); j != "" && json.Unmarshal([]byte(j), &m) == nil {
					for k, v := range m {
						if s, isStr := v.(string); isStr {
							vals[strings.ToLower(k)] = s
						}
					}
				}
			}
		}
		user, pass = sensorPick(vals, sensorUserKeys), sensorPick(vals, sensorPassKeys)
		if user != "" || pass != "" {
			return user, pass, true
		}
	}
	q := map[string]string{}
	for k, v := range r.URL.Query() {
		if len(v) > 0 {
			q[strings.ToLower(k)] = v[0]
		}
	}
	if pass = sensorPick(q, sensorPassKeys); pass != "" {
		return sensorPick(q, sensorUserKeys), pass, true
	}
	return "", "", false
}

func sensorPick(vals map[string]string, keys []string) string {
	for _, k := range keys {
		if v := vals[k]; v != "" {
			return v
		}
	}
	return ""
}

// sensorPageFor liefert den Koeder fuer einen Pfad ("" = kein Koeder, 404). fixed != "" beantwortet alle
// Koeder-Pfade mit diesem Koeder.
func sensorPageFor(fixed, path string) string {
	g := sensorPageGroup(path)
	if g == "" || fixed == "" {
		return g
	}
	return fixed
}

// sensorPageGroup ordnet einen Pfad einer Koeder-Gruppe zu (Pages).
func sensorPageGroup(path string) string {
	p := strings.ToLower(path)
	switch p {
	case "/", "/index.html", "/index.htm", "/index.php":
		return "generic"
	}
	if strings.HasSuffix(p, "/wp-login.php") || strings.Contains(p, "/wp-admin") {
		return "wp-login"
	}
	seg, rest, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/")
	switch rest {
	case "", "index.php", "login", "login.php":
	default:
		return ""
	}
	switch seg {
	case "phpmyadmin", "pma", "myadmin", "phpmyadmin2", "mysqladmin", "dbadmin", "sqladmin", "mysql":
		if rest == "" || rest == "index.php" {
			return "phpmyadmin"
		}
	case "admin", "administrator", "login", "login.php", "login.html", "admin.php", "admin.html", "signin", "panel", "adminpanel", "user":
		return "admin"
	}
	return ""
}

// decoyGatewayHTML: Startseite der Falle ("/", Gruppe generic) – fiktives Gateway-Terminal ohne Marke; {{FAILED}}
// wird nach einem Anmeldeversuch durch die Fehlermeldung ersetzt.
//
//go:embed decoy_gateway.html
var decoyGatewayHTML string

// sensorPageHTML liefert den Login-Koeder einer Gruppe (Startseite: Gateway, sonst schlicht und neutral).
func sensorPageHTML(page string, failed bool) string {
	if page == "generic" {
		msg := ""
		if failed {
			msg = `<div class="warnbox">&gt; ACCESS DENIED. INVALID CREDENTIALS. INCIDENT RECORDED.</div>`
		}
		return strings.Replace(decoyGatewayHTML, "{{FAILED}}", msg, 1)
	}
	title, action, userLabel, uf, pf, extra := "Sign in", "", "Username", "username", "password", ""
	switch page {
	case "wp-login":
		title, action, userLabel, uf, pf = "Log In", "/wp-login.php", "Username or Email Address", "log", "pwd"
		extra = `<p><label><input name="rememberme" type="checkbox" value="forever"> Remember Me</label></p>` +
			`<input type="hidden" name="redirect_to" value="/wp-admin/"><input type="hidden" name="testcookie" value="1">`
	case "phpmyadmin":
		title, action, uf, pf = "Login", "index.php", "pma_username", "pma_password"
		extra = `<input type="hidden" name="server" value="1">`
	case "admin":
		title = "Administration"
	}
	return sensorFormHTML(title, title, title, action, userLabel, uf, pf, extra, failed)
}

// sensorPlainHTML: schlichte Startseite (Einstellung „Startseite: schlicht“ statt Gateway-Terminal).
func sensorPlainHTML(failed bool) string {
	return sensorFormHTML("Sign in", "Sign in", "Sign in", "", "Username", "username", "password", "", failed)
}

// sensorLoginHTML: schlichte Anmeldeseite einer Anwendung (Titel wie das Original, Formular neutral).
func sensorLoginHTML(title, button, action, uf, pf, extra string, failed bool) string {
	return sensorFormHTML(title, button, button, action, "Username", uf, pf, extra, failed)
}

// sensorFormHTML baut das neutrale Formular (Titel, Ueberschrift, Knopf, Ziel, Feldnamen).
func sensorFormHTML(title, heading, button, action, userLabel, uf, pf, extra string, failed bool) string {
	title, heading = html.EscapeString(title), html.EscapeString(heading)
	msg := ""
	if failed {
		msg = `<p class="err">Invalid username or password.</p>`
	}
	return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>` + title + `</title>
<style>body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;background:#eef1f4;color:#1f2933;margin:0}
form{max-width:340px;margin:12vh auto;background:#fff;padding:28px 28px 24px;border:1px solid #d9dee4;border-radius:6px;box-shadow:0 2px 8px rgba(0,0,0,.08)}
h1{font-size:20px;font-weight:600;margin:0 0 18px}label{display:block;font-size:13px;margin:12px 0 4px;color:#52606d}
input[type=text],input[type=password]{width:100%;box-sizing:border-box;padding:9px 10px;border:1px solid #c5ccd3;border-radius:4px;font-size:14px}
input[type=text]:focus,input[type=password]:focus{outline:0;border-color:#3b82c4;box-shadow:0 0 0 2px rgba(59,130,196,.25)}
button{margin-top:18px;width:100%;padding:10px 16px;border:0;border-radius:4px;background:#2f6fb0;color:#fff;font-size:14px;font-weight:600;cursor:pointer}
.err{color:#b42318;background:#fdecea;border:1px solid #f5c6c0;border-radius:4px;padding:8px 10px;font-size:13px;margin:0 0 8px}</style>
</head>
<body>
<form method="post" action="` + action + `">
<h1>` + heading + `</h1>
` + msg + `
<label for="u">` + userLabel + `</label><input type="text" id="u" name="` + uf + `" autocomplete="username">
<label for="p">Password</label><input type="password" id="p" name="` + pf + `" autocomplete="current-password">
` + extra + `
<button type="submit">` + button + `</button>
</form>
</body>
</html>
`
}
