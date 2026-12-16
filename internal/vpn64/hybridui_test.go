package vpn64

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// TestHybridPages: Cloud-Verbindung und Geraete mit zwei Wegen ueber den echten Webserver gegen den nachgebauten Cloud
// Router - verbinden, Uebersicht mit vier Spalten, Geraet mit beiden Profilen, trennen.
func TestHybridPages(t *testing.T) {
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
	w.post("/vpn64/servers", url.Values{"name": {"Familie"}, "node_endpoint": {"vpn.example.org"}})
	servers, _ := m.st.Servers(ctx)
	srv := servers[0]

	// noch nicht verbunden: Formular mit Vorschau; ohne Cloud-Verbindung keine Auswahl der Wege
	w.page("/vpn64/cloud", `class="modal fade" id="vpn64-uplink"`, `id="vpn64-up-btn"`, "Node64 verbinden", `action="/vpn64/cloud/uplink"`, "Neuer CloudRouter", "192.168.178.0/24", "10.8.0.0/24", "No-Log-Policy")
	if body := w.page("/vpn64/servers"); strings.Contains(body, `name="way"`) || strings.Contains(body, "Wege</th>") {
		t.Fatal("Wege ohne Cloud-Verbindung")
	}
	w.post("/vpn64/servers/"+srv.UID+"/devices", url.Values{"name": {"Zu frueh"}, "access": {"home"}, "way": {"both"}})
	w.page("/vpn64/servers", "alert-danger", "braucht die Cloud-Verbindung")

	// verbinden
	if loc := w.post("/vpn64/cloud/uplink", url.Values{"gateway": {""}, "name": {"Zuhause"}}); loc != cloudPath {
		t.Fatalf("verbinden: %s", loc)
	}
	wait()
	up, ok, _ := m.Uplink(ctx)
	if !ok || !up.Running {
		t.Fatalf("Cloud-Verbindung: %+v", up)
	}
	eng.mu.Lock()
	eng.stats = map[string]map[string]PeerStat{UplinkIface: {up.Conf.PeerKey: {Endpoint: "198.51.100.7:23541", LastHandshake: time.Now(), Rx: 2048, Tx: 4096}}}
	eng.mu.Unlock()
	m.Cloud(ctx, true)
	body := w.page("/vpn64/cloud", "verbunden, von innen aufgebaut", "Gemeldete Netze", "192.168.178.0/24", "Angenommene Netze", "10.7.0.0/24", "10.7.0.2/24", "diese Node64",
		`action="/vpn64/cloud/uplink/disconnect"`, `name="nat" value="1" checked`, "Node64 pi", "Cloud-Verbindung einrichten")
	if strings.Contains(body, `action="/vpn64/cloud/uplink" `) || strings.Contains(body, `/vpn64/cloud/peers/`+up.Peer+`/do/delete`) {
		t.Fatal("Verbinden trotz Verbindung angeboten bzw. der eigene Peer laesst sich in der Liste loeschen")
	}
	w.post("/vpn64/cloud/uplink", url.Values{"name": {"Zwei"}})
	w.page("/vpn64/cloud", "alert-danger", "schon mit einem CloudRouter verbunden")
	w.post("/vpn64/cloud/uplink/nat", url.Values{})
	if up, _, _ = m.Uplink(ctx); up.NAT {
		t.Fatal("NAT nicht ausgeschaltet")
	}

	// Uebersicht: vier Spalten, Cloud-Verbindung und Gateway verbunden; keine Spalte "Erreichbar" mehr
	body = w.page("/vpn64", "vpn-topo4", `id="vpn64-n-up"`, `id="vpn64-n-gw"`, "Über den CloudRouter", "Direkt verbunden",
		`&#34;a&#34;:&#34;vpn64-n-up&#34;,&#34;b&#34;:&#34;vpn64-n-gw&#34;,&#34;st&#34;:&#34;on&#34;`, "Noch nichts über den CloudRouter verbunden")
	if !strings.Contains(body, `<span title="von dieser Node64 empfangen"><i class="bi bi-arrow-down"></i> 2,0 KB</span> <span title="von dieser Node64 gesendet"><i class="bi bi-arrow-up"></i> 4,0 KB</span>`) {
		t.Fatal("Karte der Cloud-Verbindung ohne Verkehr")
	}
	if strings.Contains(body, `id="vpn64-t-home"`) || strings.Contains(body, `id="vpn64-cloud-card"`) {
		t.Fatal("alte Spalten trotz Cloud-Verbindung")
	}

	// Geraet mit beiden Wegen
	w.page("/vpn64/servers", `name="way" id="vpn64-add-way"`, "Wege</th>")
	loc := w.post("/vpn64/servers/"+srv.UID+"/devices", url.Values{"name": {"Handy"}, "access": {"home"}, "way": {"both"}})
	devs, _ := m.st.Devices(ctx, "")
	if len(devs) != 1 || loc != "/vpn64/devices/"+devs[0].UID || devs[0].Way != WayBoth {
		t.Fatalf("Geraet: %s %+v", loc, devs)
	}
	dpath := loc
	wait()
	d, _ := m.st.Device(ctx, devs[0].UID)
	if d.CloudPeer == "" {
		t.Fatal("Cloud-Profil nicht angelegt")
	}
	m.Cloud(ctx, true)
	resp, body := w.do("GET", dpath, nil)
	if resp.StatusCode != http.StatusOK || untranslated(body) {
		t.Fatalf("Seite des Geraets: %d", resp.StatusCode)
	}
	for _, want := range []string{`id="vpn64-qr"`, `id="vpn64-cloudqr"`, "Profil „Zuhause“ (direkt)", "Profil „Zuhause über Cloud“", `<option value="both" selected>`, "Address = 10.7.0.3/32",
		`href="/vpn64/devices/` + d.UID + `/config?way=cloud"`, "10.7.0.3", `data-vpn64-shape="both:` + d.CloudPeer + `:::"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("Seite des Geraets ohne %s", want)
		}
	}
	if _, body = w.do("GET", dpath+"?live=1", nil); strings.Contains(body, "PrivateKey") || strings.Contains(body, `id="vpn64-cloudqr"`) {
		t.Fatal("Nachladen liefert das Cloud-Profil")
	}
	resp, body = w.do("GET", dpath+"/config?way=cloud", nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Disposition") != `attachment; filename="cloud-Handy.conf"` || !strings.Contains(body, "Address = 10.7.0.3/32") {
		t.Fatalf("Datei Cloud-Profil: %d %v", resp.StatusCode, resp.Header.Get("Content-Disposition"))
	}
	w.page("/vpn64/servers", "CloudRouter</span>", "Direkt</span>")
	w.page("/vpn64/cloud", "Gerät von Node64", `href="/vpn64/devices/`+d.UID+`"`, "Cloud-Profil für „Handy“ anlegen")

	// verbunden ueber den CloudRouter: das Geraet steht rechts, mit Linie vom Gateway
	c.srv.Connect(d.CloudPeer, "203.0.113.9:4711", 1024, 2048)
	m.Cloud(ctx, true)
	w.page("/vpn64", `id="vpn64-c-`+d.UID+`"`, `&#34;a&#34;:&#34;vpn64-n-gw&#34;,&#34;b&#34;:&#34;vpn64-c-`+d.UID+`&#34;,&#34;st&#34;:&#34;on&#34;`, "Kein Gerät mit direktem Weg")
	w.page(dpath, "verbunden über den CloudRouter")

	// Gaeste nicht ueber den CloudRouter; zurueck auf direkt: das Cloud-Profil verschwindet
	w.post(dpath, url.Values{"name": {"Handy"}, "access": {"inet"}, "way": {"both"}, "enabled": {"1"}})
	w.page(dpath, "alert-danger", "kein Ausgang ins Internet")
	if loc = w.post(dpath, url.Values{"name": {"Handy"}, "access": {"home"}, "way": {"direct"}, "enabled": {"1"}}); loc != dpath {
		t.Fatalf("Weg aendern: %s", loc)
	}
	wait()
	if d, _ = m.st.Device(ctx, d.UID); d.Way != WayDirect || d.CloudPeer != "" {
		t.Fatalf("nach direkt: %+v", d)
	}
	if body = w.page(dpath, `<option value="direct" selected>`); strings.Contains(body, `id="vpn64-cloudqr-card"`) {
		t.Fatal("Karte des Cloud-Profils trotz direktem Weg")
	}

	// trennen: Formular zum Verbinden ist wieder da, die Uebersicht hat wieder drei Spalten
	if loc = w.post("/vpn64/cloud/uplink/disconnect", url.Values{}); loc != cloudPath {
		t.Fatalf("trennen: %s", loc)
	}
	wait()
	m.Cloud(ctx, true)
	w.page("/vpn64/cloud", `action="/vpn64/cloud/uplink"`, "Cloud-Verbindung trennen")
	if body = w.page("/vpn64", `id="vpn64-t-home"`); strings.Contains(body, "vpn-topo4") {
		t.Fatal("vier Spalten ohne Cloud-Verbindung")
	}
	w.post("/vpn64/cloud/uplink/disconnect", url.Values{})
	w.page("/vpn64/cloud", "alert-danger", "keine Cloud-Verbindung")
}
