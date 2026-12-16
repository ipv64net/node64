package vpn64

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

var shapeRe = regexp.MustCompile(`data-vpn64-shape="([^"]*)"`)

// TestPendingConfig: Solange am CloudRouter nach einer neuen Route noch uebertragen wird, zeigen die betroffenen Peers
// keine Konfiguration, sondern einen Spinner - ueber alle Schritte, auch in der Luecke zwischen zwei Auftraegen. Ein
// Peer mit eigener Liste ist nicht betroffen.
func TestPendingConfig(t *testing.T) {
	c := cloudModule(t)
	ctx := context.Background()
	m := c.m
	srv, err := m.SaveServer(ctx, func() Server { s, _ := m.Suggest(ctx); s.Name = "Familie"; return s }())
	if err != nil {
		t.Fatal(err)
	}
	j, err := m.UplinkConnect(ctx, "admin", UplinkInput{NewRouter: "Zuhause", NodeName: "pi"})
	if err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	done := c.job(j.ID, JobDone)
	rid, gid := done.Vars["router"], done.Vars["gateway"]
	laptop, err := m.AddDevice(ctx, Device{Server: srv.UID, Name: "Laptop", Enabled: true, Access: AccessSites, Way: WayBoth})
	if err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	c.settle()
	addPeer := func(name, allowed string) string {
		t.Helper()
		_, g := m.Cloud(ctx, true).Gateway(gid)
		if allowed == "" {
			allowed = toGatewayView(*g, m.CloudPeek(ctx).Router(rid).Routes).Allowed
		}
		j, err := m.CloudAddPeer(ctx, "admin", gid, PeerInput{Name: sp(name), SiteToSite: bp(false), Allowed: sp(allowed)})
		if err != nil {
			t.Fatal(err)
		}
		c.run(3 * time.Second)
		return c.job(j.ID, JobDone).Vars["peer"]
	}
	buero, tablet, fest := addPeer("Buero", ""), addPeer("Tablet", ""), addPeer("Kamera", "10.7.0.0/24")
	c.settle()
	c.settle()
	laptop, _ = m.st.Device(ctx, laptop.UID)
	state := func(id string) string { m.Cloud(ctx, true); return m.loadPend(ctx).peer(ctx, id) }
	expect := func(when, want string) {
		t.Helper()
		for name, id := range map[string]string{"Tablet": tablet, "Cloud-Profil": laptop.CloudPeer} {
			if got := state(id); got != want {
				t.Fatalf("%s, %s: %q, erwartet %q", when, name, got, want)
			}
		}
		if got := state(fest); got != "" {
			t.Fatalf("%s: von Hand gesetzter Peer %q", when, got)
		}
	}
	expect("Ruhe", "")
	if m.loadPend(ctx).router() || m.devicePending(ctx, laptop, false) {
		t.Fatal("in Ruhe wird etwas uebertragen")
	}

	if _, err := m.CloudAddRoute(ctx, "admin", rid, RouteInput{Destination: "192.168.50.0/24", Peer: buero, Distance: 1}); err != nil {
		t.Fatal(err)
	}
	expect("Auftrag wartet", pendBusy)
	if !m.loadPend(ctx).router() || !m.devicePending(ctx, laptop, false) {
		t.Fatal("die direkte Konfiguration mit Netzen am CloudRouter gilt schon als fertig")
	}
	if handy := (Device{Access: AccessHome}); m.devicePending(ctx, handy, false) {
		t.Fatal("ein Geraet nur mit Heimnetz ist betroffen")
	}
	c.run(3 * time.Second)
	c.tick(40 * time.Second)
	expect("Route fertig, noch nichts nachgezogen", pendBusy) // die Luecke: kein Auftrag offen
	if _, open, _ := m.st.NextJob(ctx); open {
		t.Fatal("unerwarteter Auftrag")
	}
	m.uplinkDrift(ctx) // eigener Peer
	expect("eigener Peer", pendBusy)
	c.run(3 * time.Second)
	c.tick(40 * time.Second)
	expect("eigener Peer fertig", pendBusy)
	m.uplinkDrift(ctx) // die anderen Peers
	expect("andere Peers", pendBusy)
	c.run(3 * time.Second)
	c.tick(40 * time.Second)
	expect("fertig", "")
	m.uplinkDrift(ctx)
	expect("bestaetigt", "")
	if !strings.Contains(c.crPeerAllowed(tablet), "192.168.50.0/24") || !strings.Contains(c.crPeerAllowed(laptop.CloudPeer), "192.168.50.0/24") {
		t.Fatal("AllowedIPs nicht nachgezogen")
	}
	if m.devicePending(ctx, laptop, false) {
		t.Fatal("direkte Konfiguration bleibt haengen")
	}

	// es geht nicht voran (niemand zieht nach): kein ewiger Spinner, sondern die Konfiguration mit Hinweis
	m.autoMu.Lock()
	m.followSeen[tablet] = "10.7.0.0/24"
	m.autoMu.Unlock()
	if got := state(tablet); got != pendBusy {
		t.Fatalf("Abweichung: %q", got)
	}
	c.tick(pendMax + time.Second)
	if got := state(tablet); got != pendStuck {
		t.Fatalf("nach der Wartegrenze: %q", got)
	}
}

// TestPendingPages: dasselbe auf den Seiten - Spinner statt QR-Code, kein Herunterladen, und die Angabe, an der das
// Nachladen eine Aenderung erkennt, ist mit und ohne ?live=1 dieselbe (sonst laedt die Seite im Kreis neu). Danach zieht
// die laufende Node sofort nach, nicht erst beim naechsten Minutentakt.
func TestPendingPages(t *testing.T) {
	c := cloudModule(t)
	m := c.m
	c.srv.Fast(0)
	m.now = time.Now
	m.running = false
	ctx := context.Background()
	w := newWeb(t, m)
	until := func(what string, f func() bool) {
		t.Helper()
		for end := time.Now().Add(15 * time.Second); !f(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: nicht rechtzeitig", what)
			}
		}
	}
	idle := func() bool { _, open, _ := m.st.NextJob(ctx); return !open }
	w.post("/vpn64/cloud/uplink", url.Values{"gateway": {""}, "name": {"Zuhause"}})
	until("verbinden", idle)
	up, _, _ := m.Uplink(ctx)
	peers := map[string]string{}
	for _, n := range []string{"Buero", "Tablet"} {
		_, g := m.Cloud(ctx, true).Gateway(up.Gateway)
		w.post("/vpn64/cloud/gateways/"+up.Gateway+"/peers", url.Values{"name": {n}, "keepalive": {"25"}, "allowed": {toGatewayView(*g, m.CloudPeek(ctx).Router(up.Router).Routes).Allowed}})
		until("Peer", idle)
		_, g = m.Cloud(ctx, true).Gateway(up.Gateway)
		for _, p := range g.Peers {
			peers[p.Name] = p.ID
		}
	}
	path := cloudPeerPath(peers["Tablet"])
	until("Ruhe", func() bool {
		m.uplinkDrift(ctx)
		m.Cloud(ctx, true)
		return idle() && m.loadPend(ctx).peer(ctx, peers["Tablet"]) == ""
	})
	if body := w.page(path, `id="vpn64-qr"`, `id="vpn64-conf"`); strings.Contains(body, "läuft noch eine Änderung") {
		t.Fatal("Hinweis ohne Anlass")
	}

	// die Auftraege anhalten (jobMu): so steht die Seite mitten in der Uebertragung
	m.jobMu.Lock()
	w.post("/vpn64/routing/add", url.Values{"network": {"192.168.50.0/24"}, "via": {"peer:" + peers["Buero"]}})
	body := w.page(path, `id="vpn64-pending"`, "am CloudRouter64 läuft noch eine Änderung", "Wird gerade aktualisiert")
	if strings.Contains(body, `id="vpn64-qr"`) || strings.Contains(body, `id="vpn64-conf"`) {
		t.Fatal("Konfiguration trotz laufender Aenderung")
	}
	if live := w.page(path + "?live=1"); shapeRe.FindStringSubmatch(live)[1] != shapeRe.FindStringSubmatch(body)[1] {
		t.Fatalf("Nachladen: %s / %s", shapeRe.FindString(live), shapeRe.FindString(body))
	}
	if resp, _ := w.do("GET", path+"/config", nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("Herunterladen: %d", resp.StatusCode)
	}
	w.page("/vpn64", "Änderung läuft …")
	m.jobMu.Unlock()

	until("sofort nachgezogen", func() bool { return strings.Contains(c.crPeerAllowed(peers["Tablet"]), "192.168.50.0/24") })
	until("fertig", func() bool { m.Cloud(ctx, true); return idle() && m.loadPend(ctx).peer(ctx, peers["Tablet"]) == "" })
	body = w.page(path, `id="vpn64-qr"`, "192.168.50.0/24")
	if strings.Contains(body, "läuft noch eine Änderung") {
		t.Fatal("Hinweis bleibt stehen")
	}
	if live := w.page(path + "?live=1"); shapeRe.FindStringSubmatch(live)[1] != shapeRe.FindStringSubmatch(body)[1] {
		t.Fatalf("Nachladen am Ende: %s / %s", shapeRe.FindString(live), shapeRe.FindString(body))
	}
}
