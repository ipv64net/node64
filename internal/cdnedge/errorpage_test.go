package cdnedge

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestErrorPage(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "http://shop.example/", nil)
	r.Header.Set("Accept-Language", "de-DE,de;q=0.9,en;q=0.8")
	w := httptest.NewRecorder()
	termPage(w, r, http.StatusBadGateway, "shop.example", "Nicht erreichbar.", "Not reachable.")
	body := w.Body.String()
	for _, want := range []string{`lang="de"`, "502", "Gerade nicht erreichbar", "Nicht erreichbar.", "IPv64 CDN", `href="https://ipv64.net"`, `class="logo"`, "shop.example"} {
		if !strings.Contains(body, want) {
			t.Errorf("seite ohne %q", want)
		}
	}
	if w.Code != 502 || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Language") != "de" {
		t.Fatalf("antwort: %d %v", w.Code, w.Header())
	}
	if strings.Contains(body, "<script") || strings.Contains(body, "<link") || strings.Contains(body, "src=") || strings.Contains(body, "url(") {
		t.Fatal("seite laedt fremde quellen")
	}
	w = httptest.NewRecorder()
	r.Header.Set("Accept-Language", "en-US")
	termPage(w, r, http.StatusForbidden, "<x>", "Kein Zugriff.", "No access.")
	if b := w.Body.String(); !strings.Contains(b, "Access denied") || !strings.Contains(b, "&lt;x&gt;") || strings.Contains(b, "<x>") {
		t.Fatalf("englisch/escaping: %s", b)
	}
}

// Modus 2/3: 5xx des Ziels wird fuer Browser zur Fehlerseite, APIs und Abschaltung per Header behalten die Antwort.
func TestOriginErrorPage(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_, _ = io.WriteString(w, "fine")
		case "/off":
			w.Header().Set("CDN64-Error-Page", "off")
			w.WriteHeader(500)
			_, _ = io.WriteString(w, "own page")
		case "/404":
			http.NotFound(w, r)
		case "/peer": // Seite des Nachbarn: auch dort ist die Node nicht verbunden
			w.Header().Set(pageHeader, pageNode)
			w.WriteHeader(502)
			_, _ = io.WriteString(w, "page of the neighbour")
		default:
			w.Header().Set("Retry-After", "120")
			w.Header().Set("Set-Cookie", "a=b")
			w.WriteHeader(503)
			_, _ = io.WriteString(w, `{"error":"maintenance"}`)
		}
	}))
	defer origin.Close()
	u, _ := url.Parse(origin.URL)
	rp := httputil.NewSingleHostReverseProxy(u)
	rp.ModifyResponse = (&Server{cfg: &Config{Name: "srv10", PublicHost: "srv10.cdn64.de", Location: "nbg"}}).originErrorPage
	front := httptest.NewServer(rp)
	defer front.Close()
	get := func(method, path, accept string) (*http.Response, string) {
		req, _ := http.NewRequest(method, front.URL+path, nil)
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		req.Header.Set("Accept-Language", "de")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}
	browser := "text/html,application/xhtml+xml,*/*;q=0.8"
	resp, body := get("GET", "/down", browser)
	if resp.StatusCode != 503 || !strings.Contains(body, "IPv64 CDN") || strings.Contains(body, "maintenance") ||
		!strings.Contains(body, "Fehler 503") || !strings.Contains(body, `<li class="ok"><i>`) || !strings.Contains(body, "Verbunden") ||
		resp.Header.Get("Retry-After") != "120" || resp.Header.Get("Set-Cookie") != "" || resp.Header.Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("browser 503: %d %v %s", resp.StatusCode, resp.Header, body)
	}
	if resp, body = get("GET", "/down", "application/json"); resp.StatusCode != 503 || body != `{"error":"maintenance"}` {
		t.Fatalf("api 503: %d %s", resp.StatusCode, body)
	}
	if resp, body = get("POST", "/down", browser); body != `{"error":"maintenance"}` {
		t.Fatalf("post 503: %d %s", resp.StatusCode, body)
	}
	if resp, body = get("GET", "/off", browser); resp.StatusCode != 500 || body != "own page" {
		t.Fatalf("abgeschaltet: %d %s", resp.StatusCode, body)
	}
	if resp, body = get("GET", "/peer", browser); resp.StatusCode != 502 || !strings.Contains(body, "Nicht verbunden") || strings.Contains(body, "Fehler 502") {
		t.Fatalf("seite des nachbarn: %d %s", resp.StatusCode, body)
	}
	if resp, body = get("GET", "/404", browser); resp.StatusCode != 404 || strings.Contains(body, "IPv64 CDN") {
		t.Fatalf("404 bleibt: %d %s", resp.StatusCode, body)
	}
	if resp, body = get("GET", "/ok", browser); resp.StatusCode != 200 || body != "fine" {
		t.Fatalf("200: %d %s", resp.StatusCode, body)
	}
	if resp, body = get("HEAD", "/down", browser); resp.StatusCode != 503 || body != "" {
		t.Fatalf("head: %d %q", resp.StatusCode, body)
	}
}

// Modus 1 / Port 80: Seite direkt auf die rohe Verbindung, Sprache aus der Anfrage.
func TestRawPage(t *testing.T) {
	req := []byte("GET / HTTP/1.1\r\nHost: shop.example\r\nAccept-Language: de-CH, en;q=0.5\r\n\r\n")
	if got := rawHeader(req, "accept-language"); got != "de-CH, en;q=0.5" {
		t.Fatalf("rawHeader: %q", got)
	}
	if got := rawHeader([]byte("GET / HTTP/1.1\r\n\r\nAccept-Language: de\r\n"), "accept-language"); got != "" {
		t.Fatalf("rawHeader nach den Headern: %q", got)
	}
	s := &Server{cfg: &Config{Name: "srv10", PublicHost: "srv10.cdn64.de", Location: "nbg"}}
	var b bytes.Buffer
	s.rawCause(&b, req, http.StatusBadGateway, "shop.example", pageCtx{cause: pcNode})
	resp, err := http.ReadResponse(bufio.NewReader(&b), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 502 || !strings.Contains(string(body), "Nicht verbunden") || !resp.Close || resp.ContentLength != int64(len(body)) ||
		resp.Header.Get(pageHeader) != pageNode {
		t.Fatalf("raw: %d %v %s", resp.StatusCode, resp.Header, body)
	}
	b.Reset()
	s.rawCause(&b, []byte("HEAD / HTTP/1.1\r\n\r\n"), http.StatusServiceUnavailable, "x", pageCtx{cause: pcBlocked, reason: "traffic"})
	if strings.Contains(b.String(), "<html") || !strings.HasPrefix(b.String(), "HTTP/1.1 503 Service Unavailable\r\n") || !strings.Contains(b.String(), "Cdn64-Error-Page: off\r\n") {
		t.Fatalf("head raw: %s", b.String())
	}
}

// Fehlerseiten mit Ursache: das Schaubild zeigt, an welcher Station es haengt - der CDN64-Server ist bei Fehlern des
// Betreibers gruen, Node64 fehlt in Modus 3, und die Erklaerung nennt Besucher und Betreiber getrennt.
func TestCausePages(t *testing.T) {
	way := func(body string) []string { // Zustand je Station, in Reihenfolge
		var out []string
		for _, part := range strings.Split(body, `<li class="`)[1:] {
			state, rest, _ := strings.Cut(part, `"`)
			_, name, _ := strings.Cut(rest, "<b>")
			name, _, _ = strings.Cut(name, "</b>")
			out = append(out, name+"="+state)
		}
		return out
	}
	for _, x := range []struct {
		name string
		code int
		pc   pageCtx
		way  string
		want []string
	}{
		{"node", 502, pageCtx{cause: pcNode}, "Du=ok CDN64=ok Node64=err Dienst=off", []string{"Nicht verbunden", "Am CDN liegt es nicht", "srv10 · Nürnberg", "In Ordnung", "Als Betreiber dieser Adresse:"}},
		{"node ohne antwort", 502, pageCtx{cause: pcNodeFail}, "Du=ok CDN64=ok Node64=err Dienst=off", []string{"Antwortet nicht"}},
		{"ziel 500", 500, pageCtx{cause: pcOrigin}, "Du=ok CDN64=ok Node64=ok Dienst=err", []string{"Fehler 500", "Verbunden", "meldet einen internen Fehler (Status 500)"}},
		{"ziel 504 modus 3", 504, pageCtx{cause: pcOrigin, direct: true}, "Du=ok CDN64=ok Ziel=err", []string{"Fehler 504", "antwortet nicht rechtzeitig"}},
		{"modus 3 ziel weg", 502, pageCtx{cause: pcTarget, direct: true}, "Du=ok CDN64=ok Ziel=err", []string{"Nicht erreichbar", "Portfreigabe"}},
		{"modus 3 zertifikat", 502, pageCtx{cause: pcTargetCert, direct: true}, "Du=ok CDN64=ok Ziel=err", []string{"Zertifikat ungültig"}},
		{"modus 3 privat", 502, pageCtx{cause: pcBadTarget, direct: true}, "Du=ok CDN64=ok Ziel=err", []string{"Keine öffentliche Adresse"}},
		{"liste", 403, pageCtx{cause: pcACL}, "Du=ok CDN64=stop Node64=off Dienst=off", []string{"Abgewiesen", "Nicht gefragt", "Zugriffslisten"}},
		{"waf", 403, pageCtx{cause: pcWAF, direct: true}, "Du=ok CDN64=stop Ziel=off", []string{"Blockiert", "CDN64-WAF"}},
		{"nur https", 403, pageCtx{cause: pcHTTPS, direct: true}, "Du=ok CDN64=stop Ziel=off", []string{"Nur HTTPS", "https://"}},
		{"pause", 503, pageCtx{cause: pcBlocked, reason: "paused"}, "Du=ok CDN64=stop Node64=off Dienst=off", []string{"Pausiert"}},
		{"traffic", 503, pageCtx{cause: pcBlocked, reason: "traffic"}, "Du=ok CDN64=stop Node64=off Dienst=off", []string{"Angehalten", "Traffic-Kontingent"}},
		{"gesperrt", 503, pageCtx{cause: pcBlocked, reason: "abuse"}, "Du=ok CDN64=stop Node64=off Dienst=off", []string{"Gesperrt"}},
	} {
		x.pc.server = "srv10 · Nürnberg"
		p := causeSpec(true, x.code, "shop.example", x.pc)
		body := string(renderPage(true, p))
		if got := strings.Join(way(body), " "); got != x.way {
			t.Errorf("%s: weg %q, erwartet %q", x.name, got, x.way)
		}
		for _, w := range x.want {
			if !strings.Contains(body, w) {
				t.Errorf("%s: seite ohne %q", x.name, w)
			}
		}
		if p.text == "" || p.what == "" || p.visitor == "" || p.owner == "" {
			t.Errorf("%s: erklaerung unvollstaendig: %+v", x.name, p)
		}
		en := causeSpec(false, x.code, "shop.example", x.pc)
		if en.what == "" || en.what == p.what || en.owner == p.owner || en.visitor == p.visitor || en.text == p.text {
			t.Errorf("%s: englisch fehlt", x.name)
		}
		if strings.Contains(body, "<script") || strings.Contains(body, "<link") || strings.Contains(body, "src=") || strings.Contains(body, "url(") {
			t.Errorf("%s: seite laedt fremde quellen", x.name)
		}
	}
	// Antwort des Servers selbst: Status, HEAD ohne Inhalt, Name wird maskiert
	s := &Server{cfg: &Config{Name: "srv10", PublicHost: "srv10.cdn64.de", Location: "nbg"}}
	r := httptest.NewRequest(http.MethodGet, "http://shop.example/", nil)
	r.Header.Set("Accept-Language", "en")
	w := httptest.NewRecorder()
	s.causePage(w, r, http.StatusBadGateway, pageCtx{cause: pcNode})
	if b := w.Body.String(); w.Code != 502 || !strings.Contains(b, "Not connected") || !strings.Contains(b, "srv10 · Nuremberg") || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("causePage: %d %s", w.Code, b)
	}
	// Modus 2: kein Tunnel = "nicht verbunden"; Tunnel da, aber der Stream scheitert = "antwortet nicht"
	for _, x := range []struct {
		err  error
		want string
	}{{errNoTunnel, "Not connected"}, {errors.New("stream reset"), "No answer"}} {
		w = httptest.NewRecorder()
		s.termError(w, r, x.err)
		if b := w.Body.String(); w.Code != 502 || !strings.Contains(b, x.want) {
			t.Fatalf("termError %v: %d, seite ohne %q", x.err, w.Code, x.want)
		}
	}
	w = httptest.NewRecorder()
	s.causePage(w, httptest.NewRequest(http.MethodHead, "http://shop.example/", nil), http.StatusForbidden, pageCtx{cause: pcACL})
	if w.Code != 403 || w.Body.Len() != 0 {
		t.Fatalf("head: %d %q", w.Code, w.Body.String())
	}
}

// Aufruf des Servers selbst: Infoseite auf Port 80 (jeder Name ohne Kunde) und per HTTPS auf dem eigenen Namen
// (Browser ohne Tunnel-ALPN); der Tunnel ueber 443 bleibt (TestTunnelOn443).
func TestInfoPage(t *testing.T) {
	cf, kf, pool, _ := testCA(t, "edge.test")
	cfg := &Config{Name: "B", PublicHost: "edge.test", ListenHTTP: freeAddr(t), ListenHTTPS: freeAddr(t), TunnelListen: freeAddr(t),
		TLSCert: cf, TLSKey: kf, DataDir: t.TempDir()}
	startEdge(t, cfg, pool)
	get := func(c *http.Client, u, host string) (int, string) {
		req, _ := http.NewRequest(http.MethodGet, u, nil)
		req.Host = host
		req.Header.Set("Accept-Language", "de")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	for _, host := range []string{"edge.test", "127.0.0.1", "unknown.example"} {
		code, body := get(http.DefaultClient, "http://"+cfg.ListenHTTP+"/", host)
		if code != 200 || !strings.Contains(body, "Server des IPv64 CDN") || !strings.Contains(body, "https://node64.de") || !strings.Contains(body, "edge.test") {
			t.Fatalf("http %s: %d %s", host, code, body)
		}
	}
	if code, body := get(http.DefaultClient, "http://"+cfg.ListenHTTP+"/wp-login.php", "edge.test"); code != 404 || !strings.Contains(body, "IPv64 CDN") {
		t.Fatalf("404: %d %s", code, body)
	}
	if code, body := get(http.DefaultClient, "http://"+cfg.ListenHTTP+"/health", "edge.test"); code != 200 || !strings.Contains(body, `"status":"ok"`) {
		t.Fatalf("health: %d %s", code, body)
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "edge.test"}, ForceAttemptHTTP2: true,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, cfg.ListenHTTPS)
		}}
	defer tr.CloseIdleConnections()
	for i := 0; i < 100; i++ { // Port 443 oeffnet nach dem Tunnel
		if c, err := net.Dial("tcp", cfg.ListenHTTPS); err == nil {
			c.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	code, body := get(&http.Client{Transport: tr, Timeout: 10 * time.Second}, "https://edge.test/", "edge.test")
	if code != 200 || !strings.Contains(body, "Server des IPv64 CDN") {
		t.Fatalf("https: %d %s", code, body)
	}
}
