package vpn64

import (
	"context"
	"html/template"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/config"
	"github.com/ipv64net/node64/internal/i18n"
	"github.com/ipv64net/node64/internal/logging"
	"github.com/ipv64net/node64/internal/module"
	nodesync "github.com/ipv64net/node64/internal/sync"
	"github.com/ipv64net/node64/internal/web"
)

var csrfRe = regexp.MustCompile(`name="_csrf" value="([^"]+)"`)

// untranslated meldet einen i18n-Schluessel vpn64.* in einer Seite (Skript und Logos zaehlen nicht).
func untranslated(body string) bool {
	return strings.Contains(strings.NewReplacer("vpn64.js", "", "vpn64.svg", "", "vpn64_dark.svg", "").Replace(body), "vpn64.")
}

func TestUIHelpers(t *testing.T) {
	for name, want := range map[string]string{"Handy Dennis": "bi-phone", "Laptop Büro": "bi-laptop", "iPad Kind": "bi-tablet", "PC": "bi-pc-display", "Gaming PC": "bi-pc-display",
		"NAS Keller": "bi-hdd-network", "Fernseher": "bi-tv", "Upcycling": "bi-phone", "Jonas Handy": "bi-phone", "TV Wohnzimmer": "bi-tv", "": "bi-phone"} {
		if got := deviceIcon(name); got != want {
			t.Errorf("Symbol %q: %s", name, got)
		}
	}
	for name, want := range map[string]string{"Handy Dennis": "Handy-Dennis.conf", "Büro/Laptop <1>": "BroLaptop-1.conf", "": "vpn64.conf", "…": "vpn64.conf",
		"Ein sehr langer Name fuer ein Geraet": "Ein-sehr-langer.conf"} {
		if got := fileName(name); got != want {
			t.Errorf("Datei %q: %s", name, got)
		}
	}
	berlin, _ := time.LoadLocation("Europe/Berlin")
	exp, err := formExpires(" 2030-01-31 ", berlin)
	if err != nil || exp.Format(time.RFC3339) != "2030-01-31T22:59:59Z" {
		t.Fatalf("Ablauf: %v %v", exp, err)
	}
	if exp, err := formExpires("", berlin); err != nil || !exp.IsZero() {
		t.Fatalf("leer: %v %v", exp, err)
	}
	if _, err := formExpires("31.01.2030", berlin); err != errExpires {
		t.Fatalf("falsches Datum: %v", err)
	}
}

// TestBuildTopo: Linien Geraet - Server und Server - Heimnetz/Internet je nach Zugriff und Zustand.
func TestBuildTopo(t *testing.T) {
	dev := func(uid, srv, access string, enabled, connected bool) deviceView {
		d := deviceView{UID: uid, Server: srv, Access: access, Enabled: enabled, Connected: connected, Dot: dotOff}
		if connected {
			d.Dot = dotOn
		}
		return d
	}
	servers := []serverView{
		{UID: "s1", Enabled: true, Devices: []deviceView{dev("a", "s1", AccessHome, true, false), dev("b", "s1", AccessAll, true, true), dev("c", "s1", AccessInet, false, false)}},
		{UID: "s2", Enabled: true, Devices: []deviceView{dev("d", "s2", AccessVPN, true, true)}},
		{UID: "s3", Enabled: false, Devices: []deviceView{dev("e", "s3", AccessInet, true, false)}},
	}
	topo := buildTopo(servers)
	if topo.Home != dotOn || topo.Inet != dotOn || topo.More != 0 || len(topo.Devices) != 5 {
		t.Fatalf("Ziele: %+v", topo)
	}
	if topo.Devices[0].UID != "b" || topo.Devices[1].UID != "d" { // verbundene zuerst
		t.Fatalf("Reihenfolge: %+v", topo.Devices)
	}
	want := `[{"a":"vpn64-n-s1","b":"vpn64-t-home","st":"on"},{"a":"vpn64-n-s1","b":"vpn64-t-inet","st":"on"},` +
		`{"a":"vpn64-n-b","b":"vpn64-n-s1","st":"on"},{"a":"vpn64-n-d","b":"vpn64-n-s2","st":"on"},{"a":"vpn64-n-a","b":"vpn64-n-s1","st":"off"},` +
		`{"a":"vpn64-n-e","b":"vpn64-n-s3","st":"off"},{"a":"vpn64-n-c","b":"vpn64-n-s1","st":"off"}]`
	if topo.Links != want {
		t.Fatalf("Linien:\n%s\n%s", topo.Links, want)
	}
	// niemand verbunden: Heimnetz nur "bereit"; ohne Geraete keine Linien
	idle := buildTopo([]serverView{{UID: "s1", Enabled: true, Devices: []deviceView{dev("a", "s1", AccessHome, true, false)}}})
	if idle.Home != dotIdle || idle.Inet != "" {
		t.Fatalf("bereit: %+v", idle)
	}
	if empty := buildTopo(nil); empty.Links != "[]" || empty.Home != "" {
		t.Fatalf("leer: %+v", empty)
	}
	// mehr Geraete als Karten
	var many []deviceView
	for i := 0; i < topoMax+3; i++ {
		many = append(many, dev(string(rune('a'+i)), "s1", AccessHome, true, false))
	}
	if big := buildTopo([]serverView{{UID: "s1", Enabled: true, Devices: many}}); big.More != 3 || len(big.Devices) != topoMax {
		t.Fatalf("viele: %d %d", big.More, len(big.Devices))
	}
}

// TestPages: Seiten und Formulare ueber den echten Webserver (Modul aus = 404). Schluessel stehen nur auf der Seite
// eines Geraets, nie in den Listen.
func TestPages(t *testing.T) {
	m, eng := testModule(t)
	m.running = false // startet die Registry
	m.hints = func(context.Context) []string { return []string{"zuhause.ipv64.net"} }
	base := m.hostNets
	m.hostNets = func() HostNets {
		hn := base()
		hn.Addr4 = netip.MustParseAddr("192.168.178.10")
		return hn
	}
	// Schluessel enthalten "+", das die Seite als &#43; schreibt
	esc := func(s string) string { return strings.ReplaceAll(template.HTMLEscapeString(s), "+", "&#43;") }
	st := m.core
	logger := logging.New("error", "text", io.Discard)
	bundle, err := i18n.Load()
	if err != nil {
		t.Fatal(err)
	}
	reg := module.NewRegistry(st, logger.Slog())
	reg.Register(m)
	t.Cleanup(reg.StopAll)
	s, err := web.New(web.Deps{Cfg: &config.Config{DataDir: t.TempDir(), HTTPPort: 8080, LogLevel: "error"}, Store: st, Log: logger, I18n: bundle, Modules: reg,
		Sync: nodesync.NoOp{}, Version: "test", StartedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var csrfTok string
	do := func(method, path string, form url.Values) (*http.Response, string) {
		t.Helper()
		var body io.Reader
		if form != nil {
			form.Set("_csrf", csrfTok)
			body = strings.NewReader(form.Encode())
		}
		req, _ := http.NewRequest(method, srv.URL+path, body)
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(b)
	}
	get := func(path string) (int, string) {
		t.Helper()
		resp, body := do("GET", path, nil)
		return resp.StatusCode, body
	}
	// post schickt ein Formular und liefert das Ziel der Weiterleitung (leer = keine)
	post := func(path string, form url.Values) string {
		t.Helper()
		resp, body := do("POST", path, form)
		if resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("POST %s: %d %s", path, resp.StatusCode, body)
		}
		return resp.Header.Get("Location")
	}
	// page holt eine Seite, die es geben muss und in der kein Text fehlen darf
	page := func(path string) string {
		t.Helper()
		code, body := get(path)
		if code != http.StatusOK || untranslated(body) {
			i := strings.Index(strings.NewReplacer("vpn64.js", "", "vpn64.svg", "", "vpn64_dark.svg", "").Replace(body), "vpn64.")
			t.Fatalf("GET %s: %d, fehlender Text bei %d", path, code, i)
		}
		return body
	}
	ctx := context.Background()

	_, body := get("/setup")
	csrf := csrfRe.FindStringSubmatch(body)
	if csrf == nil {
		t.Fatal("no csrf")
	}
	csrfTok = csrf[1]
	post("/setup", url.Values{"lang": {"de"}, "username": {"admin"}, "password": {"sehr geheimes passwort"}, "password2": {"sehr geheimes passwort"},
		"timezone": {"Europe/Berlin"}, "node_name": {"pi"}})
	for _, p := range []string{"/vpn64", "/vpn64/servers", "/vpn64/settings", "/api/vpn64/status"} {
		if code, _ := get(p); code != http.StatusNotFound {
			t.Fatalf("Modul aus %s: %d", p, code)
		}
	}
	if err := reg.Enable(ctx, Name); err != nil {
		t.Fatal(err)
	}
	_, body = get("/")
	if !strings.Contains(body, `href="/vpn64"`) || !strings.Contains(body, "/static/img/vpn64.svg") {
		t.Fatal("Menue ohne VPN64 bzw. ohne Logo")
	}
	csrfTok = csrfRe.FindStringSubmatch(body)[1]

	// erster Start: Assistent mit Vorschlag, DynDNS-Name als Vorschlag fuer die Adresse
	body = page("/vpn64")
	for _, want := range []string{`id="vpn64-setup"`, `value="10.8.0.0/24"`, `value="51820"`, `<option value="zuhause.ipv64.net">`, "/static/img/vpn64_dark.svg", "/static/js/vpn64.js"} {
		if !strings.Contains(body, want) {
			t.Fatalf("Assistent ohne %s", want)
		}
	}
	if strings.Contains(body, `id="vpn64-topo"`) {
		t.Fatal("Verbindungen ohne VPN-Server")
	}
	// falsche Adresse: zurueck mit Meldung, nichts angelegt
	if loc := post("/vpn64/servers", url.Values{"name": {"Familie"}, "node_endpoint": {"keine adresse!"}, "from": {"overview"}}); loc != "/vpn64" {
		t.Fatalf("falsche Adresse: %s", loc)
	}
	if body = page("/vpn64"); !strings.Contains(body, "alert-danger") || !strings.Contains(body, "Hostname oder eine IP-Adresse") {
		t.Fatal("keine Meldung zur falschen Adresse")
	}
	loc := post("/vpn64/servers", url.Values{"name": {"Familie"}, "node_endpoint": {"vpn.example.org"}, "from": {"overview"}, "net4": {""}, "net6": {""}, "port": {""}})
	servers, _ := m.st.Servers(ctx)
	if len(servers) != 1 || servers[0].Name != "Familie" || servers[0].Net4.String() != "10.8.0.0/24" || servers[0].Port != 51820 || !servers[0].NAT || m.Endpoint(ctx) != "vpn.example.org" {
		t.Fatalf("Server: %+v", servers)
	}
	sv := servers[0]
	if loc != "/vpn64/servers#srv-"+sv.UID {
		t.Fatalf("Ziel nach dem Anlegen: %s", loc)
	}
	body = page("/vpn64/servers")
	for _, want := range []string{`id="srv-` + sv.UID + `"`, "alert-success", "UDP 51820", "192.168.178.10", `id="vpn64-add"`, `id="vpn64-new"`, `value="10.8.1.0/24"`, `data-server="` + sv.UID + `"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("Seite VPN-Server ohne %s", want)
		}
	}

	// Geraet anlegen: weiter zur Seite mit dem QR-Code
	loc = post("/vpn64/servers/"+sv.UID+"/devices", url.Values{"name": {"Handy Dennis"}, "access": {"home"}, "expires": {""}})
	devs, _ := m.st.Devices(ctx, sv.UID)
	if len(devs) != 1 || loc != "/vpn64/devices/"+devs[0].UID || devs[0].Access != AccessHome || !devs[0].Enabled {
		t.Fatalf("Geraet: %s %+v", loc, devs)
	}
	dv := devs[0]
	resp, body := do("GET", loc, nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" || untranslated(body) {
		t.Fatalf("Seite des Geraets: %d %q", resp.StatusCode, resp.Header.Get("Cache-Control"))
	}
	for _, want := range []string{`id="vpn64-qr"`, "data:image/png;base64,", "[Interface]", esc("PrivateKey = " + dv.PrivateKey), esc("PresharedKey = " + dv.PSK), "Endpoint = vpn.example.org:51820",
		"AllowedIPs = 10.8.0.0/24, 192.168.178.0/24", "Handy Dennis", "bi-phone"} {
		if !strings.Contains(body, want) {
			t.Fatalf("Seite des Geraets ohne %s", want)
		}
	}
	// Nachladen des Zustands: ohne Schluessel und QR-Code
	if _, body = get(loc + "?live=1"); strings.Contains(body, esc(dv.PrivateKey)) || strings.Contains(body, esc(dv.PSK)) || strings.Contains(body, "PrivateKey") || strings.Contains(body, `id="vpn64-qr"`) || !strings.Contains(body, `id="vpn64-dev-state"`) {
		t.Fatal("Nachladen liefert Schluessel oder keinen Zustand")
	}
	// Datei
	resp, body = do("GET", loc+"/config", nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Disposition") != `attachment; filename="Handy-Dennis.conf"` || !strings.HasPrefix(body, "[Interface]") ||
		resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("Datei: %d %v", resp.StatusCode, resp.Header)
	}
	// Uebersicht: ohne Verkehr steht an den Karten keiner
	if strings.Contains(page("/vpn64"), "vpn-tr") {
		t.Fatal("Verkehr an einer Karte, obwohl nichts geflossen ist")
	}
	// Listen und Uebersicht: nie ein Schluessel
	eng.mu.Lock()
	eng.stats = map[string]map[string]PeerStat{sv.IfName(): {dv.PublicKey: {Endpoint: "203.0.113.5:4711", LastHandshake: time.Now(), Rx: 2048, Tx: 4096}}}
	eng.mu.Unlock()
	for _, p := range []string{"/vpn64", "/vpn64/servers", "/vpn64/settings"} {
		body = page(p)
		for _, secret := range []string{dv.PrivateKey, dv.PSK, sv.PrivateKey} {
			if strings.Contains(body, secret) || strings.Contains(body, esc(secret)) {
				t.Fatalf("%s enthaelt einen Schluessel", p)
			}
		}
	}
	body = page("/vpn64")
	for _, want := range []string{`id="vpn64-topo"`, `id="vpn64-n-` + dv.UID + `"`, `id="vpn64-n-` + sv.UID + `"`, `id="vpn64-t-home"`, `id="vpn64-t-inet"`, "vpn-dot on",
		`&#34;a&#34;:&#34;vpn64-n-` + dv.UID + `&#34;,&#34;b&#34;:&#34;vpn64-n-` + sv.UID + `&#34;,&#34;st&#34;:&#34;on&#34;`,
		`&#34;b&#34;:&#34;vpn64-t-home&#34;,&#34;st&#34;:&#34;on&#34;`, "vpn.example.org", "192.168.178.0/24"} {
		if !strings.Contains(body, want) {
			t.Fatalf("Uebersicht ohne %s", want)
		}
	}
	// Verkehr rechts unten an den Karten: am Geraet aus seiner Sicht (zu ihm 4,0 KB), am VPN-Server aus Sicht der Node
	if strings.Count(body, `class="vpn-tr`) != 2 || !strings.Contains(body, `<span title="zum Gerät"><i class="bi bi-arrow-down"></i> 4,0 KB</span>`) ||
		!strings.Contains(body, `<span title="von dieser Node64 empfangen"><i class="bi bi-arrow-down"></i> 2,0 KB</span>`) {
		t.Fatal("Uebersicht ohne Verkehr an den Karten von Geraet und VPN-Server")
	}
	if strings.Contains(body, "vpn64-t-inet&#34;") || strings.Contains(body, `id="vpn64-setup"`) {
		t.Fatal("Linie ins Internet ohne Geraet mit diesem Zugriff bzw. Assistent trotz Server")
	}
	if body = page("/vpn64/servers"); !strings.Contains(body, "vpn-dot on") || !strings.Contains(body, "4,0 KB") || !strings.Contains(body, "2,0 KB") {
		t.Fatal("Liste ohne Zustand des Geraets")
	}

	// Geraet aendern: Name, Zugriff, Ablauf, ausgeschaltet
	dpath := "/vpn64/devices/" + dv.UID
	if loc = post(dpath, url.Values{"name": {"Laptop"}, "access": {"all"}, "expires": {"2030-01-31"}}); loc != dpath {
		t.Fatalf("Geraet speichern: %s", loc)
	}
	got, _ := m.st.Device(ctx, dv.UID)
	if got.Name != "Laptop" || got.Access != AccessAll || got.Enabled || got.Expires.Format(time.RFC3339) != "2030-01-31T22:59:59Z" {
		t.Fatalf("Geraet nach dem Speichern: %+v", got)
	}
	if body = page(dpath); !strings.Contains(body, `value="2030-01-31"`) || !strings.Contains(body, "bi-laptop") || !strings.Contains(body, "AllowedIPs = 0.0.0.0/0, ::/0") {
		t.Fatal("Seite des Geraets zeigt die Aenderung nicht")
	}
	post(dpath, url.Values{"name": {"Laptop"}, "access": {"all"}, "expires": {"morgen"}, "enabled": {"1"}})
	if got, _ = m.st.Device(ctx, dv.UID); got.Enabled {
		t.Fatal("falsches Datum hat gespeichert")
	}
	if loc = post(dpath+"/toggle", url.Values{}); loc != "/vpn64/servers#srv-"+sv.UID {
		t.Fatalf("An/Aus: %s", loc)
	}
	if got, _ = m.st.Device(ctx, dv.UID); !got.Enabled {
		t.Fatal("Geraet nicht eingeschaltet")
	}
	if loc = post(dpath+"/rotate", url.Values{}); loc != dpath {
		t.Fatalf("Schluessel erneuern: %s", loc)
	}
	if got, _ = m.st.Device(ctx, dv.UID); got.PublicKey == dv.PublicKey || got.PSK == dv.PSK {
		t.Fatal("Schluessel nicht erneuert")
	}

	// Server aendern: Port, NAT aus; Ueberschneidung beim zweiten Server; stoppen
	post("/vpn64/servers/"+sv.UID, url.Values{"full": {"1"}, "name": {"Familie"}, "net4": {"10.8.0.0/24"}, "net6": {sv.Net6.String()}, "port": {"51999"}, "mtu": {"1380"},
		"endpoint": {""}, "dns": {"9.9.9.9"}, "access": {"all"}})
	if s2, _ := m.st.Server(ctx, sv.UID); s2.Port != 51999 || s2.NAT || s2.MTU != 1380 || s2.DNS != "9.9.9.9" || s2.Access != AccessAll {
		t.Fatalf("Server nach dem Speichern: %+v", s2)
	}
	post("/vpn64/servers/"+sv.UID, url.Values{"full": {"1"}, "name": {"Familie"}, "net4": {"10.8.0.0/24"}, "net6": {sv.Net6.String()}, "port": {"viele"}, "mtu": {"1380"}})
	if body = page("/vpn64/servers"); !strings.Contains(body, "zwischen 1 und 65535") {
		t.Fatal("keine Meldung zum falschen Port")
	}
	post("/vpn64/servers", url.Values{"name": {"Gäste"}, "net4": {"10.8.0.0/24"}, "access": {"inet"}})
	if body = page("/vpn64/servers"); !strings.Contains(body, "überschneidet sich mit dem VPN-Server „Familie“") {
		t.Fatal("keine Meldung zur Ueberschneidung")
	}
	post("/vpn64/servers", url.Values{"name": {"Gäste"}, "net4": {"10.9.0.0/24"}, "net6": {""}, "port": {""}, "access": {"inet"}})
	if servers, _ = m.st.Servers(ctx); len(servers) != 2 || servers[1].Net4.String() != "10.9.0.0/24" || servers[1].Access != AccessInet || servers[1].Port != 51820 {
		t.Fatalf("zweiter Server: %+v", servers)
	}
	post("/vpn64/servers/"+sv.UID+"/toggle", url.Values{})
	if s2, _ := m.st.Server(ctx, sv.UID); s2.Enabled {
		t.Fatal("Server nicht gestoppt")
	}
	old, _ := m.st.Server(ctx, sv.UID)
	post("/vpn64/servers/"+sv.UID+"/rotate", url.Values{})
	if s2, _ := m.st.Server(ctx, sv.UID); s2.PublicKey == old.PublicKey {
		t.Fatal("Schluessel des Servers nicht erneuert")
	}

	// Einstellungen
	body = page("/vpn64/settings")
	for _, want := range []string{`id="vpn64-prereq"`, `data-check="net_admin"`, `value="vpn.example.org"`, "192.168.178.0/24"} {
		if !strings.Contains(body, want) {
			t.Fatalf("Einstellungen ohne %s", want)
		}
	}
	post("/vpn64/settings", url.Values{"endpoint": {"vpn.example.org"}, "home_nets": {"kein netz"}})
	if body = page("/vpn64/settings"); !strings.Contains(body, "alert-danger") {
		t.Fatal("keine Meldung zu falschen Heimnetzen")
	}
	post("/vpn64/settings", url.Values{"endpoint": {"neu.example.org"}, "home_nets": {"192.168.1.0/24, 192.168.2.0/24"}})
	if nets := m.Nets(ctx); m.Endpoint(ctx) != "neu.example.org" || nets.Detected || len(nets.Home) != 2 {
		t.Fatalf("Einstellungen: %s %+v", m.Endpoint(ctx), nets)
	}
	if body = page("/vpn64/settings"); !strings.Contains(body, `value="192.168.1.0/24, 192.168.2.0/24"`) {
		t.Fatal("Heimnetze stehen nicht im Formular")
	}

	// loeschen
	if loc = post(dpath+"/delete", url.Values{}); loc != "/vpn64/servers#srv-"+sv.UID {
		t.Fatalf("Geraet loeschen: %s", loc)
	}
	if code, _ := get(dpath); code != http.StatusSeeOther {
		t.Fatalf("geloeschtes Geraet: %d", code)
	}
	post("/vpn64/servers/"+sv.UID+"/delete", url.Values{})
	post("/vpn64/servers/"+servers[1].UID+"/delete", url.Values{})
	if servers, _ = m.st.Servers(ctx); len(servers) != 0 {
		t.Fatalf("Server uebrig: %+v", servers)
	}
	if body = page("/vpn64"); !strings.Contains(body, `id="vpn64-setup"`) {
		t.Fatal("ohne Server kein Assistent")
	}
}
