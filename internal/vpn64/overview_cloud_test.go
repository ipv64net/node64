package vpn64

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"
)

// TestOverviewCloudOnly: Nur die Cloud-Verbindung, kein lokaler VPN-Server und keine Client-Verbindung - die Uebersicht
// zeigt trotzdem das Schaubild (diese Node, VPN Gateway, was ueber den CloudRouter kommt) mit Linien und Verkehr. Bisher
// blieb es ohne VPN-Server weg und es stand nur die Liste der Gateways da.
func TestOverviewCloudOnly(t *testing.T) {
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
	// noch nichts: kein Schaubild, der Assistent fuer den ersten VPN-Server
	if body := w.page("/vpn64", `id="vpn64-setup"`); strings.Contains(body, `id="vpn64-topo"`) {
		t.Fatal("Schaubild ohne alles")
	}
	w.post("/vpn64/cloud/uplink", url.Values{"gateway": {""}, "name": {"Zuhause"}})
	wait()
	up, ok, _ := m.Uplink(ctx)
	if !ok || !up.Running {
		t.Fatalf("Cloud-Verbindung: %+v", up)
	}
	eng.mu.Lock()
	eng.stats = map[string]map[string]PeerStat{UplinkIface: {up.Conf.PeerKey: {Endpoint: "198.51.100.7:23541", LastHandshake: time.Now(), Rx: 2048, Tx: 4096}}}
	eng.mu.Unlock()
	w.post("/vpn64/cloud/gateways/"+up.Gateway+"/peers", url.Values{"name": {"Tablet"}, "keepalive": {"25"}})
	wait()
	peer := ""
	for _, g := range m.Cloud(ctx, true).Router(up.Router).Gateways {
		for _, p := range g.Peers {
			if p.Name == "Tablet" {
				peer = p.ID
			}
		}
	}
	c.srv.Connect(peer, "203.0.113.9:4711", 500, 700)
	m.Cloud(ctx, true)
	if servers, _ := m.st.Servers(ctx); len(servers) != 0 {
		t.Fatal("es gibt einen VPN-Server")
	}
	body := w.page("/vpn64", `id="vpn64-topo"`, "vpn-topo4", `id="vpn64-n-up"`, `id="vpn64-n-gw"`, `id="vpn64-c-`+peer+`"`, "Tablet", "10.7.0.2", "verbunden, von innen aufgebaut",
		`&#34;a&#34;:&#34;vpn64-n-up&#34;,&#34;b&#34;:&#34;vpn64-n-gw&#34;,&#34;st&#34;:&#34;on&#34;`, `&#34;a&#34;:&#34;vpn64-n-gw&#34;,&#34;b&#34;:&#34;vpn64-c-`+peer+`&#34;,&#34;st&#34;:&#34;on&#34;`,
		`<i class="bi bi-arrow-down"></i> 2,0 KB`, `id="vpn64-setup"`, "Kein Gerät mit direktem Weg")
	if strings.Contains(body, `id="vpn64-cloud-card"`) {
		t.Fatal("Liste der Gateways zusaetzlich zum Schaubild")
	}
	if strings.Index(body, `id="vpn64-topo"`) > strings.Index(body, `id="vpn64-setup"`) {
		t.Fatal("der Assistent steht vor dem Schaubild")
	}
}
