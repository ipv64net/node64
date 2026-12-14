package vpn64

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/metrics"
)

// json schickt eine Anfrage an die lokale API, angemeldet ueber die Sitzung (mit CSRF-Token).
func (w *webT) json(method, path, body string, header ...string) (int, string) {
	w.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, w.url+path, rd)
	req.Header.Set("X-CSRF-Token", w.csrf)
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := w.client.Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp.StatusCode, string(b)
}

// TestAPICloudExtrasAndMetrics: was die Oberflaeche kann und die lokale API bisher nicht konnte (Portmapping
// durchlassen, Auftraege fortsetzen/abbrechen/wegnehmen, "dem Routing folgen"), und die Kennzahlen fuer Prometheus.
func TestAPICloudExtrasAndMetrics(t *testing.T) {
	c := cloudModule(t)
	m := c.m
	eng := m.eng.(*fakeEngine)
	c.srv.Fast(0)
	m.now = time.Now
	m.running = false
	ctx := context.Background()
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
	metricsText := func() string {
		mw := metrics.New()
		m.Metrics(ctx, mw)
		var b bytes.Buffer
		mw.WriteTo(&b)
		return b.String()
	}
	w.post("/vpn64/servers", url.Values{"name": {"Familie"}, "node_endpoint": {"vpn.example.org"}})
	servers, _ := m.st.Servers(ctx)
	srv := servers[0]
	w.post("/vpn64/servers/"+srv.UID+"/devices", url.Values{"name": {"Handy"}, "access": {"home"}})
	devs, _ := m.st.Devices(ctx, "")
	eng.mu.Lock()
	eng.stats = map[string]map[string]PeerStat{srv.IfName(): {devs[0].PublicKey: {Endpoint: "203.0.113.5:4711", LastHandshake: time.Now(), Rx: 2048, Tx: 4096}}}
	eng.mu.Unlock()

	// ohne Cloud-Verbindung: Kennzahlen der VPN-Server, nichts vom CloudRouter
	out := metricsText()
	for _, want := range []string{"node64_vpn64_ready 1", "node64_vpn64_rules_ok 1", "node64_vpn64_servers 1",
		`node64_vpn64_server_up{server="Familie",interface="n64vpn0"} 1`, `node64_vpn64_server_devices{server="Familie",interface="n64vpn0"} 1`,
		`node64_vpn64_server_connected{server="Familie",interface="n64vpn0"} 1`, `node64_vpn64_device_connected{server="Familie",device="Handy"} 1`,
		`node64_vpn64_device_receive_bytes_total{server="Familie",device="Handy"} 2048`, `node64_vpn64_device_transmit_bytes_total{server="Familie",device="Handy"} 4096`,
		"# TYPE node64_vpn64_device_receive_bytes_total counter", `node64_vpn64_device_last_handshake_seconds{server="Familie",device="Handy"} `,
		"node64_vpn64_uplink_configured 0", `node64_vpn64_routes{kind="home",state="on"} 1`, `node64_vpn64_jobs{state="failed"} 0`} {
		if !strings.Contains(out, want) {
			t.Fatalf("Kennzahlen ohne %s:\n%s", want, out)
		}
	}
	if strings.Contains(out, "node64_vpn64_uplink_connected") || strings.Contains(out, "node64_vpn64_cloud_peer_") {
		t.Fatalf("Kennzahlen der Cloud-Verbindung ohne Cloud-Verbindung:\n%s", out)
	}
	if code, body := w.json("PUT", "/api/vpn64/uplink", `{"portmap":true}`); code != http.StatusNotFound {
		t.Fatalf("Portmapping ohne Cloud-Verbindung: %d %s", code, body)
	}

	// verbinden; Portmapping ueber die API
	w.post("/vpn64/cloud/uplink", url.Values{"gateway": {""}, "name": {"Zuhause"}})
	wait()
	up, ok, _ := m.Uplink(ctx)
	if !ok || !up.Running {
		t.Fatalf("Cloud-Verbindung: %+v", up)
	}
	eng.mu.Lock()
	eng.stats[UplinkIface] = map[string]PeerStat{up.Conf.PeerKey: {Endpoint: "198.51.100.7:23541", LastHandshake: time.Now(), Rx: 1000, Tx: 3000}}
	eng.mu.Unlock()
	if code, body := w.json("GET", "/api/vpn64/uplink", ""); code != http.StatusOK || !strings.Contains(body, `"portmap":false`) {
		t.Fatalf("Cloud-Verbindung lesen: %d %s", code, body)
	}
	if code, body := w.json("PUT", "/api/vpn64/uplink", `{"portmap":true}`); code != http.StatusOK || !strings.Contains(body, `"portmap":true`) || !m.UplinkPortmap(ctx) {
		t.Fatalf("Portmapping einschalten: %d %s", code, body)
	}
	if code, body := w.json("PUT", "/api/vpn64/uplink", `{"portmap":false,"nat":true}`); code != http.StatusOK || !strings.Contains(body, `"portmap":false`) || m.UplinkPortmap(ctx) {
		t.Fatalf("Portmapping ausschalten: %d %s", code, body)
	}

	// ein Peer mit eigener Liste: folgt dem Routing nicht; ueber die API umstellen
	w.post("/vpn64/cloud/gateways/"+up.Gateway+"/peers", url.Values{"name": {"Kamera"}, "allowed": {"10.7.0.0/24"}, "keepalive": {"25"}})
	wait()
	peer := ""
	for _, g := range m.Cloud(ctx, true).Router(up.Router).Gateways {
		for _, p := range g.Peers {
			if p.Name == "Kamera" {
				peer = p.ID
			}
		}
	}
	if peer == "" {
		t.Fatal("Peer nicht angelegt")
	}
	c.srv.Connect(peer, "203.0.113.9:4711", 500, 700)
	m.Cloud(ctx, true)
	if code, body := w.json("GET", "/api/vpn64/cloud", ""); code != http.StatusOK || !strings.Contains(body, `"peer_follow":{"`+peer+`":"manual"}`) {
		t.Fatalf("Stand des CloudRouters: %d %s", code, body)
	}
	code, body := w.json("POST", "/api/vpn64/cloud/peers/"+peer+"/follow", "")
	if code != http.StatusAccepted || !strings.Contains(body, `"job":`) {
		t.Fatalf("dem Routing folgen: %d %s", code, body)
	}
	wait()
	m.Cloud(ctx, true)
	if m.PeerFollow(ctx, up.Router, peer) != "auto" {
		t.Fatal("Peer folgt dem Routing nicht")
	}
	if code, body = w.json("POST", "/api/vpn64/cloud/peers/"+peer+"/follow", ""); code != http.StatusOK || !strings.Contains(body, `"follow":"auto"`) {
		t.Fatalf("schon umgestellt: %d %s", code, body)
	}
	if code, body = w.json("POST", "/api/vpn64/cloud/peers/gibtsnicht/follow", ""); code != http.StatusNotFound {
		t.Fatalf("unbekannter Peer: %d %s", code, body)
	}
	if code, body = w.json("POST", "/api/vpn64/cloud/peers/"+up.Peer+"/follow", ""); code != http.StatusNotFound {
		t.Fatalf("der eigene Peer: %d %s", code, body)
	}

	// Auftraege ueber die API
	jobs, _ := m.Jobs(ctx)
	if len(jobs) == 0 {
		t.Fatal("keine Auftraege in der Liste")
	}
	done := strconv.FormatInt(jobs[0].ID, 10)
	if code, body = w.json("POST", "/api/vpn64/cloud/jobs/"+done+"/retry", ""); code != http.StatusConflict || !strings.Contains(body, `"code":"job_state"`) {
		t.Fatalf("fertigen Auftrag fortsetzen: %d %s", code, body)
	}
	if code, body = w.json("POST", "/api/vpn64/cloud/jobs/"+done+"/loeschen", ""); code != http.StatusBadRequest || !strings.Contains(body, `"code":"invalid_action"`) {
		t.Fatalf("unbekannte Aktion: %d %s", code, body)
	}
	if code, body = w.json("POST", "/api/vpn64/cloud/jobs/999999/cancel", ""); code != http.StatusNotFound {
		t.Fatalf("unbekannter Auftrag: %d %s", code, body)
	}
	if code, body = w.json("POST", "/api/vpn64/cloud/jobs/"+done+"/dismiss", ""); code != http.StatusOK || strings.Contains(body, `{"id":`+done+`,"kind"`) {
		t.Fatalf("Auftrag aus der Liste nehmen: %d %s", code, body)
	}

	// Kennzahlen mit Cloud-Verbindung und CloudRouter (nur der zuletzt gelesene Stand)
	out = metricsText()
	for _, want := range []string{"node64_vpn64_uplink_configured 1", "node64_vpn64_uplink_up 1", "node64_vpn64_uplink_connected 1", "node64_vpn64_uplink_receive_bytes_total 1000",
		"node64_vpn64_uplink_transmit_bytes_total 3000", "node64_vpn64_uplink_announced_networks 3", "node64_vpn64_uplink_missing_networks 0", "node64_vpn64_cloud_linked 1",
		"node64_vpn64_cloud_routers 1", `node64_vpn64_cloud_gateway_ready{router="Zuhause",gateway="VPN Gateway"} 1`, `node64_vpn64_cloud_gateway_peers{router="Zuhause",gateway="VPN Gateway"} 2`,
		`node64_vpn64_cloud_peer_connected{router="Zuhause",gateway="VPN Gateway",peer="Kamera"} 1`, `node64_vpn64_cloud_peer_in_bytes_total{router="Zuhause",gateway="VPN Gateway",peer="Kamera"} 500`,
		`node64_vpn64_cloud_peer_out_bytes_total{router="Zuhause",gateway="VPN Gateway",peer="Kamera"} 700`, `node64_vpn64_routes{kind="gateway",state="on"} 2`} {
		if !strings.Contains(out, want) {
			t.Fatalf("Kennzahlen ohne %s:\n%s", want, out)
		}
	}
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") { // nur Kennzahlen des Moduls, nie ein Schluessel
		if !strings.HasPrefix(l, "node64_vpn64_") && !strings.HasPrefix(l, "# HELP node64_vpn64_") && !strings.HasPrefix(l, "# TYPE node64_vpn64_") {
			t.Fatalf("fremde Zeile: %s", l)
		}
	}
	full, _ := m.st.Server(ctx, srv.UID)
	for _, secret := range []string{full.PrivateKey, devs[0].PrivateKey, devs[0].PSK} {
		if secret == "" || strings.Contains(out, secret) {
			t.Fatal("Schluessel in den Kennzahlen")
		}
	}
}
