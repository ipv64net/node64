package vpn64

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/config"
	"github.com/ipv64net/node64/internal/i18n"
	"github.com/ipv64net/node64/internal/ipv64api/crfake"
	"github.com/ipv64net/node64/internal/logging"
	"github.com/ipv64net/node64/internal/module"
	nodesync "github.com/ipv64net/node64/internal/sync"
	"github.com/ipv64net/node64/internal/web"
)

// webT: der echte Webserver mit dem Modul, angemeldet als Administrator.
type webT struct {
	t      *testing.T
	url    string
	client *http.Client
	csrf   string
}

func newWeb(t *testing.T, m *Module) *webT {
	t.Helper()
	logger := logging.New("error", "text", io.Discard)
	bundle, err := i18n.Load()
	if err != nil {
		t.Fatal(err)
	}
	reg := module.NewRegistry(m.core, logger.Slog())
	reg.Register(m)
	t.Cleanup(reg.StopAll)
	s, err := web.New(web.Deps{Cfg: &config.Config{DataDir: t.TempDir(), HTTPPort: 8080, LogLevel: "error"}, Store: m.core, Log: logger, I18n: bundle, Modules: reg,
		Sync: nodesync.NoOp{}, Version: "test", StartedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	jar, _ := cookiejar.New(nil)
	w := &webT{t: t, url: srv.URL, client: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	_, body := w.do("GET", "/setup", nil)
	w.csrf = csrfRe.FindStringSubmatch(body)[1]
	w.post("/setup", url.Values{"lang": {"de"}, "username": {"admin"}, "password": {"sehr geheimes passwort"}, "password2": {"sehr geheimes passwort"},
		"timezone": {"Europe/Berlin"}, "node_name": {"pi"}})
	if err := reg.Enable(context.Background(), Name); err != nil {
		t.Fatal(err)
	}
	_, body = w.do("GET", "/", nil)
	w.csrf = csrfRe.FindStringSubmatch(body)[1]
	return w
}

func (w *webT) do(method, path string, form url.Values) (*http.Response, string) {
	w.t.Helper()
	var body io.Reader
	if form != nil {
		form.Set("_csrf", w.csrf)
		body = strings.NewReader(form.Encode())
	}
	req, _ := http.NewRequest(method, w.url+path, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := w.client.Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

// post schickt ein Formular und liefert das Ziel der Weiterleitung.
func (w *webT) post(path string, form url.Values) string {
	w.t.Helper()
	resp, body := w.do("POST", path, form)
	if resp.StatusCode != http.StatusSeeOther {
		w.t.Fatalf("POST %s: %d %s", path, resp.StatusCode, body)
	}
	return resp.Header.Get("Location")
}

// page holt eine Seite, die es geben muss, in der kein Text fehlt und in der alles steht, was verlangt ist.
func (w *webT) page(path string, want ...string) string {
	w.t.Helper()
	resp, body := w.do("GET", path, nil)
	if resp.StatusCode != http.StatusOK {
		w.t.Fatalf("GET %s: %d", path, resp.StatusCode)
	}
	if untranslated(body) {
		clean := strings.NewReplacer("vpn64.js", "", "vpn64.svg", "", "vpn64_dark.svg", "").Replace(body)
		i := strings.Index(clean, "vpn64.")
		w.t.Fatalf("GET %s: Text fehlt: %s", path, clean[max(0, i-60):min(len(clean), i+60)])
	}
	for _, s := range want {
		if !strings.Contains(body, s) {
			w.t.Fatalf("GET %s ohne %q", path, s)
		}
	}
	return body
}

// TestCloudPages: der Reiter CloudRouter64 ueber den echten Webserver gegen den nachgebauten CloudRouter - vom
// fehlenden API-Key ueber Anlegen, Peer mit QR-Code, Routen und Grenzen bis zum Loeschen.
func TestCloudPages(t *testing.T) {
	c := cloudModule(t)
	m := c.m
	c.srv.Fast(0)
	m.now = time.Now
	m.running = false
	ctx := context.Background()
	c.key.key = ""
	w := newWeb(t, m)
	wait := func() {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); ; time.Sleep(3 * time.Millisecond) {
			if j, ok, _ := m.st.NextJob(ctx); !ok {
				return
			} else if time.Now().After(end) {
				t.Fatalf("Auftrag wird nicht fertig: %+v", j)
			}
		}
	}

	// ohne API-Key: Hinweis mit Verweis auf die Einstellungen, kein Fehler
	w.page("/vpn64/cloud", `id="vpn64-cloud-nokey"`, `href="/settings#ipv64"`, "cloudrouter64.svg")
	c.key.key = crfake.Key
	body := w.page("/vpn64/cloud", `id="vpn64-cloud-empty"`, `id="vpn64-cloud-meters"`, "Company", "0 von 25", "1024 Mbit/s", `class="modal fade" id="vpn64-cloud-new"`, `id="vpn64-cloud-new-btn"`, `data-vpn64-shape=""`)
	if strings.Contains(body, `id="vpn64-cloud-nokey"`) || strings.Contains(body, "card mb-3\" id=\"cr-") {
		t.Fatal("Hinweis auf den Key trotz Key bzw. CloudRouter ohne CloudRouter")
	}

	// CloudRouter anlegen: Auftrag, danach CloudRouter mit Gateway und dem mitgelieferten Peer
	if loc := w.post("/vpn64/cloud/routers", url.Values{"name": {""}}); loc != cloudPath {
		t.Fatalf("ohne Name: %s", loc)
	}
	w.page("/vpn64/cloud", "alert-danger", "Bitte einen Namen angeben")
	w.post("/vpn64/cloud/routers", url.Values{"name": {"Zuhause"}})
	wait()
	s := m.Cloud(ctx, true)
	if len(s.Routers) != 1 || len(s.Routers[0].Gateways) != 1 || len(s.Routers[0].Gateways[0].Peers) != 1 {
		t.Fatalf("Stand: %+v", s.Routers)
	}
	rid, gid, first := s.Routers[0].ID, s.Routers[0].Gateways[0].ID, s.Routers[0].Gateways[0].Peers[0].ID
	w.page("/vpn64/cloud", `id="cr-`+rid+`"`, `id="gw-`+gid+`"`, "Zuhause", "10.7.0.1/24", "vpn-test1.ipv64.net:", `href="/vpn64/cloud/peers/`+first+`"`, "10.7.0.2",
		`data-job-state="done"`, "CloudRouter „Zuhause“ anlegen", `data-vpn64-shape="`+rid+","+gid+`"`, "1 von 25", "1 von 64", "0.0.0.0/0")

	// Peer mit Einstellungen; die Vorgabe der AllowedIPs ist das Netz des Gateways
	if !strings.Contains(w.page("/vpn64/cloud"), `name="allowed" value="10.7.0.0/24, fd64::/64"`) {
		t.Fatal("Vorgabe der AllowedIPs fehlt")
	}
	w.post("/vpn64/cloud/gateways/"+gid+"/peers", url.Values{"name": {"Handy"}, "allowed": {"10.7.0.0/24, fd64::/64"}, "keepalive": {"25"}, "dns": {""}, "s2s": {"1"}})
	wait()
	_, g := m.Cloud(ctx, true).Gateway(gid)
	if len(g.Peers) != 2 || g.Peers[1].Name != "Handy" || !g.Peers[1].SiteToSite {
		t.Fatalf("Peer: %+v", g.Peers)
	}
	pid := g.Peers[1].ID
	ppath := "/vpn64/cloud/peers/" + pid
	resp, body := w.do("GET", ppath, nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" || untranslated(body) {
		t.Fatalf("Seite des Peers: %d", resp.StatusCode)
	}
	for _, want := range []string{`id="vpn64-qr"`, "data:image/png;base64,", "PersistentKeepalive = 25", "AllowedIPs = 10.7.0.0/24, fd64::/64", `id="vpn64-routing"`, `value="Handy"`,
		`name="keepalive" value="25"`, `name="s2s" value="1" checked`, `name="ipv4" value="10.7.0.3"`, "Handy", "bi-buildings"} {
		if !strings.Contains(body, want) {
			t.Fatalf("Seite des Peers ohne %s", want)
		}
	}
	if _, body = w.do("GET", ppath+"?live=1", nil); strings.Contains(body, "PrivateKey") || strings.Contains(body, `id="vpn64-qr"`) || !strings.Contains(body, `id="vpn64-peer-state"`) {
		t.Fatal("Nachladen liefert Schluessel oder keinen Zustand")
	}
	resp, body = w.do("GET", ppath+"/config", nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Disposition") != `attachment; filename="Handy.conf"` || !strings.HasPrefix(body, "[Interface]") {
		t.Fatalf("Datei: %d %v", resp.StatusCode, resp.Header)
	}
	if body = w.page("/vpn64/cloud"); strings.Contains(body, "PEERPRIV") || strings.Contains(body, "PrivateKey") {
		t.Fatal("Schluessel in der Liste")
	}

	// Route: Pruefung, anlegen, in der Routing-Hilfe des Peers; aus- und einschalten
	w.post("/vpn64/cloud/routers/"+rid+"/routes", url.Values{"destination": {"10.7.0.64/26"}, "peer": {pid}, "distance": {"1"}})
	w.page("/vpn64/cloud", "alert-danger", "überschneidet sich mit dem Netz eines Gateways")
	if loc := w.post("/vpn64/cloud/routers/"+rid+"/routes", url.Values{"destination": {"192.168.50.0/24"}, "peer": {pid}, "distance": {"1"}}); loc != routingPath+"#rt-"+rid {
		t.Fatalf("Route: %s", loc)
	}
	wait()
	w.page("/vpn64/cloud", "Route nach 192.168.50.0/24 anlegen", `href="/vpn64/routing#rt-`+rid+`"`)
	w.page("/vpn64/routing", "192.168.50.0/24", "10.7.0.3", `id="vpn64-rt-`+rid+`"`, "Routen am CloudRouter64")
	w.post("/vpn64/cloud/routers/"+rid+"/routes", url.Values{"destination": {"192.168.50.0/24"}, "peer": {first}})
	w.page("/vpn64/cloud", "alert-danger", "schon eine Route")
	w.page(ppath, "192.168.50.0/24", "CloudRouter → Peer")
	routes := m.Cloud(ctx, true).Router(rid).Routes
	rt := routes[len(routes)-1]
	w.post("/vpn64/cloud/routers/"+rid+"/routes/"+itoa(rt.ID)+"/off", url.Values{})
	wait()
	if routes = m.Cloud(ctx, true).Router(rid).Routes; !routes[len(routes)-1].Disabled {
		t.Fatal("Route nicht ausgeschaltet")
	}
	w.post("/vpn64/cloud/routers/"+rid+"/routes/"+itoa(routes[0].ID)+"/delete", url.Values{})
	w.page("/vpn64/cloud", "alert-danger", "System-Routen")

	// Peer aendern (Name, Adresse, Keepalive aus, AllowedIPs), stoppen
	if loc := w.post(ppath, url.Values{"name": {"Handy Dennis"}, "allowed": {"10.7.0.0/24"}, "keepalive": {""}, "dns": {"10.7.0.1"}, "ipv4": {"10.7.0.9"}, "ipv6": {"fd64::9"},
		"endpoint": {""}, "endpoint_port": {""}}); loc != ppath {
		t.Fatalf("Peer speichern: %s", loc)
	}
	wait()
	w.page(ppath, `value="Handy Dennis"`, `name="ipv4" value="10.7.0.9"`, `name="keepalive" value="0"`, `name="allowed" value="10.7.0.0/24"`, `name="dns" value="10.7.0.1"`, "bi-phone")
	w.post(ppath, url.Values{"name": {"Handy Dennis"}, "allowed": {"10.7.0.0/24"}, "keepalive": {"0"}, "dns": {"10.7.0.1"}, "ipv4": {"10.9.0.9"}, "ipv6": {"fd64::9"}})
	w.page(ppath, "alert-danger", "im Netz des Gateways")
	if loc := w.post(ppath+"/do/stop", url.Values{"back": {"peer"}}); loc != ppath {
		t.Fatalf("stoppen: %s", loc)
	}
	wait()
	w.page(ppath, "gestoppt")

	// Gateway: Name, oeffentliche IP, CloudRouter umbenennen; OSPF und Portmapping haben keine Oberflaeche mehr
	w.post("/vpn64/cloud/gateways/"+gid, url.Values{"name": {"Gateway Zuhause"}, "ipv4": {"10.7.0.1/24"}, "ipv6": {"fd64::1/64"}})
	for _, gone := range []string{"/forwards", "/ospf"} {
		if resp, _ := w.do("POST", "/vpn64/cloud/gateways/"+gid+gone, url.Values{}); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("POST %s: %d", gone, resp.StatusCode)
		}
	}
	w.post("/vpn64/cloud/routers/"+rid+"/ips", url.Values{})
	w.post("/vpn64/cloud/routers/"+rid+"/rename", url.Values{"name": {"Router Zuhause"}})
	w.post("/vpn64/cloud/gateways/"+gid+"/do/reset_traffic", url.Values{})
	wait()
	if body := w.page("/vpn64/cloud", "Router Zuhause", "Gateway Zuhause", "2001:db8:64::"); strings.Contains(body, "OSPF Area") || strings.Contains(body, "/forwards") || !strings.Contains(body, "bleiben im Portal") {
		t.Fatal("OSPF bzw. Portmapping noch auf der Seite")
	}

	// Grenze der Kontoklasse: Hinweis, Knopf aus, und der Server lehnt trotzdem ab
	c.srv.Peers = 2
	m.Cloud(ctx, true)
	body = w.page("/vpn64/cloud", "Grenze erreicht", "2 von 2", "Account-Klassen ansehen")
	if !strings.Contains(body, `<i class="bi bi-cloud-plus"></i>`) || !strings.Contains(body, `class="btn btn-primary" disabled><i class="bi bi-cloud-plus">`) {
		t.Fatal("Anlegen trotz Grenze angeboten")
	}
	w.post("/vpn64/cloud/gateways/"+gid+"/peers", url.Values{"name": {"zu viel"}, "keepalive": {"25"}})
	w.page("/vpn64/cloud", "alert-danger", "Grenze deiner Account-Klasse ist erreicht (Peers: 2)")
	c.srv.Peers = 64

	// Uebersicht und lokale API
	w.page("/vpn64", `id="vpn64-cloud-card"`, "Router Zuhause › Gateway Zuhause", "2 Peers, 0 verbunden", `id="vpn64-setup"`)
	resp, body = w.do("GET", "/api/vpn64/cloud", nil)
	var api struct {
		Linked  bool `json:"linked"`
		Routers []struct {
			ID       string `json:"id"`
			Gateways []struct {
				ID    string           `json:"id"`
				Peers []map[string]any `json:"peers"`
			} `json:"gateways"`
			Routes []map[string]any `json:"routes"`
		} `json:"routers"`
		Jobs    []map[string]any `json:"jobs"`
		Account struct {
			Plan  string         `json:"plan"`
			Peers map[string]int `json:"vpn_peers"`
		} `json:"account"`
	}
	if err := json.Unmarshal([]byte(body), &api); err != nil || resp.StatusCode != 200 || !api.Linked || len(api.Routers) != 1 || api.Routers[0].ID != rid ||
		len(api.Routers[0].Gateways) != 1 || len(api.Routers[0].Gateways[0].Peers) != 2 || len(api.Routers[0].Routes) != 3 || len(api.Jobs) == 0 ||
		api.Account.Plan != "Company" || api.Account.Peers["used"] != 2 || strings.Contains(body, "PEERPRIV") {
		t.Fatalf("API: %d %v %s", resp.StatusCode, err, body)
	}

	// Auftraege: aus der Liste nehmen; unbekannte Aktion
	jobs, _ := m.Jobs(ctx)
	n := len(jobs)
	if loc := w.post("/vpn64/cloud/jobs/"+itoa(jobs[0].ID)+"/dismiss", url.Values{}); loc != cloudPath+"#vpn64-jobs" {
		t.Fatalf("Auftrag entfernen: %s", loc)
	}
	if jobs, _ = m.Jobs(ctx); len(jobs) != n-1 {
		t.Fatalf("Auftraege: %d statt %d", len(jobs), n-1)
	}
	w.post("/vpn64/cloud/jobs/"+itoa(jobs[0].ID)+"/retry", url.Values{})
	w.page("/vpn64/cloud", "alert-danger", "geht mit diesem Auftrag gerade nicht")

	// loeschen: Peer, dann das letzte Gateway - der CloudRouter ist weg
	if loc := w.post(ppath+"/do/delete", url.Values{"back": {"peer"}}); loc != cloudPath {
		t.Fatalf("Peer loeschen: %s", loc)
	}
	wait()
	if code, _ := w.do("GET", ppath, nil); code.StatusCode != http.StatusSeeOther {
		t.Fatalf("geloeschter Peer: %d", code.StatusCode)
	}
	w.post("/vpn64/cloud/gateways/"+gid+"/do/delete", url.Values{})
	wait()
	m.Cloud(ctx, true)
	w.page("/vpn64/cloud", `id="vpn64-cloud-empty"`, "0 von 25", `data-vpn64-shape=""`)
	if r, gw, p := c.srv.Count(); r+gw+p != 0 {
		t.Fatalf("Rest: %d %d %d", r, gw, p)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// TestCloudBusy: woran ein Auftrag noch arbeitet, zeigt einen Spinner - am Peer, am Gateway, an der Route und in der
// Auftragsliste (auch im Reiter Routing); ist der Auftrag fertig, ist der Spinner weg.
func TestCloudBusy(t *testing.T) {
	c := cloudModule(t)
	m := c.m
	c.srv.Fast(0)
	m.now = time.Now
	m.running = false
	ctx := context.Background()
	w := newWeb(t, m)
	wait := func() {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); ; time.Sleep(3 * time.Millisecond) {
			if j, ok, _ := m.st.NextJob(ctx); !ok {
				break
			} else if time.Now().After(end) {
				t.Fatalf("Auftrag wird nicht fertig: %+v", j)
			}
		}
		m.Cloud(ctx, true)
	}
	w.post("/vpn64/cloud/routers", url.Values{"name": {"Zuhause"}})
	wait()
	cr := m.CloudPeek(ctx).Routers[0]
	gw, peer := cr.Gateways[0], cr.Gateways[0].Peers[0]
	c.siteRoute(cr.ID, peer.ID, "10.7.0.2", "192.168.77.0/24")
	m.Cloud(ctx, true)
	var route int64
	for _, rt := range m.CloudPeek(ctx).Router(cr.ID).Routes {
		if rt.Destination == "192.168.77.0/24" {
			route = rt.ID
		}
	}
	if body := w.page("/vpn64/cloud") + w.page("/vpn64/routing"); strings.Contains(body, "data-vpn64-busy") || strings.Contains(body, "spinner-border") {
		t.Fatal("Spinner ohne offenen Auftrag")
	}

	// die Ziele der offenen Schritte: erledigte Schritte zaehlen nicht, "$peer" wird aufgeloest, Anlegen zaehlt fuers Gateway
	jobs := []Job{{State: JobRunning, Vars: map[string]string{"peer": "p9"}, Steps: []Step{
		{Op: "peer.create", Args: map[string]string{"gateway": "g1"}, State: stepDone}, {Op: "peer.allowed", Args: map[string]string{"peer": "$peer"}},
		{Op: "route.patch", Args: map[string]string{"router": "r1", "id": "7"}}, {Op: "route.create", Args: map[string]string{"router": "r1"}}, {Op: "device.cloud", Args: map[string]string{"peer": "$peer"}}}},
		{State: JobFailed, Steps: []Step{{Op: "gateway.patch", Args: map[string]string{"gateway": "g2"}}}},
		{State: JobQueued, Vars: map[string]string{}, Steps: []Step{{Op: "peer.create", Args: map[string]string{"gateway": "g3"}}, {Op: "peer.patch", Args: map[string]string{"peer": "$peer"}}}}}
	got := jobTargets(jobs)
	for _, k := range []string{"peer:p9", "route:r1:7", "router:r1", "gateway:g3"} {
		if !got[k] {
			t.Fatalf("Ziel %s fehlt: %v", k, got)
		}
	}
	if len(got) != 4 {
		t.Fatalf("Ziele: %v", got)
	}

	// offene Auftraege (die Abarbeitung steht solange): Spinner genau an den betroffenen Stellen
	m.jobMu.Lock()
	open := func(kind, subject string, steps ...Step) Job {
		t.Helper()
		j, err := m.st.AddJob(ctx, Job{Kind: kind, Subject: subject, Steps: steps, Vars: map[string]string{}})
		if err != nil {
			t.Fatal(err)
		}
		return j
	}
	j1 := open("peer_save", peer.Name, step("peer.patch", "peer", peer.ID, "name", peer.Name))
	body := w.page("/vpn64/cloud", `data-job-state="queued"`, `role="status" data-vpn64-busy`)
	if n := strings.Count(body, `class="badge text-bg-warning" data-vpn64-busy`); n != 1 || !strings.Contains(body, "wird übertragen") {
		t.Fatalf("Spinner am Peer: %d", n)
	}
	j2 := open("gateway_stop", gw.Name, step("gateway.patch", "gateway", gw.ID, "name", gw.Name))
	j3 := open("route_off", "192.168.77.0/24", step("route.patch", "router", cr.ID, "id", strconv.FormatInt(route, 10), "disabled", "1"))
	j4 := open("route_add", "192.168.78.0/24", step("route.create", "router", cr.ID, "destination", "192.168.78.0/24", "gateway", "10.7.0.2"))
	body = w.page("/vpn64/cloud")
	if n := strings.Count(body, `class="badge text-bg-warning" data-vpn64-busy`); n != 3 { // Peer, Gateway, CloudRouter (neue Route)
		t.Fatalf("Spinner an Peer, Gateway und CloudRouter: %d", n)
	}
	body = w.page("/vpn64/routing", `id="vpn64-jobs"`, `data-job-state="queued"`, "Route nach 192.168.77.0/24 ausschalten")
	row := tableRow(t, body, "data-cr-route", "192.168.77.0/24")
	if !strings.Contains(row, "data-vpn64-busy") || !strings.Contains(row, "spinner-border") {
		t.Fatalf("Spinner an der Route: %s", row)
	}
	if other := tableRow(t, body, "data-cr-route", "0.0.0.0/0"); strings.Contains(other, "data-vpn64-busy") {
		t.Fatal("Spinner an einer Route ohne Auftrag")
	}
	for _, j := range []Job{j1, j2, j3, j4} {
		j.State = JobCanceled
		if err := m.st.SaveJob(ctx, j); err != nil {
			t.Fatal(err)
		}
	}
	m.jobMu.Unlock()
	if body := w.page("/vpn64/cloud") + w.page("/vpn64/routing"); strings.Contains(body, "data-vpn64-busy") {
		t.Fatal("Spinner nach dem Ende der Auftraege")
	}
}
