package vpn64

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/ipv64api"
	"github.com/ipv64net/node64/internal/ipv64api/crfake"
)

// siteRoute legt fuer den Peer eines anderen Standorts eine Route am nachgebauten Cloud Router an.
func (c *cloudTest) siteRoute(router, peer, gw, dst string) *ipv64api.CRRoute {
	c.t.Helper()
	rt, err := c.key.c.CreateRoute(context.Background(), crfake.Key, router, ipv64api.CRRouteInput{Destination: dst, Gateway: gw, Peer: peer})
	if err != nil {
		c.t.Fatalf("Route %s: %v", dst, err)
	}
	return rt
}

// settle: der Cloud Router wird fertig, Node64 liest neu und zieht die Cloud-Verbindung nach.
func (c *cloudTest) settle() {
	c.t.Helper()
	ctx := context.Background()
	c.tick(40 * time.Second)
	c.m.Cloud(ctx, true)
	c.m.uplinkDrift(ctx)
	c.run(3 * time.Second)
	c.tick(40 * time.Second)
	c.m.Cloud(ctx, true)
	c.m.Sync(ctx)
}

// uplinkAllowed liefert die AllowedIPs der Cloud-Verbindung im Kernel, sortiert.
func (c *cloudTest) uplinkAllowed() string {
	eng := c.m.eng.(*fakeEngine)
	eng.mu.Lock()
	defer eng.mu.Unlock()
	if eng.up == nil {
		return ""
	}
	a := append([]netip.Prefix{}, eng.up.Allowed...)
	sortPrefixes(a)
	return joinPrefixes(a)
}

// hasRule sucht eine Regel im Kernel.
func (c *cloudTest) hasRule(chain, src, dst, verdict string) bool {
	eng := c.m.eng.(*fakeEngine)
	eng.mu.Lock()
	defer eng.mu.Unlock()
	for _, r := range eng.rules {
		if r.Chain == chain && r.Verdict == verdict && r.Src.IsValid() && r.Src.String() == src && (dst == "" || (r.Dst.IsValid() && r.Dst.String() == dst)) {
			return true
		}
	}
	return false
}

// TestSites: Standorte ueber das VPN Gateway - Netze anderer Standorte annehmen, abwaehlen, bestaetigen; Geraete mit
// "Heimnetz und alle Standorte"; gleiches Netz an zwei Standorten.
func TestSites(t *testing.T) {
	c := cloudModule(t)
	ctx := context.Background()
	m := c.m
	srv, err := m.SaveServer(ctx, func() Server { s, _ := m.Suggest(ctx); s.Name = "Familie"; return s }())
	if err != nil {
		t.Fatal(err)
	}
	if err := m.SetEndpoint(ctx, "zuhause.home64.de"); err != nil {
		t.Fatal(err)
	}
	if sites, known, err := m.Sites(ctx); err != nil || known || len(sites) != 0 {
		t.Fatalf("ohne Cloud-Verbindung: %+v %v %v", sites, known, err)
	}
	j, err := m.UplinkConnect(ctx, "admin", UplinkInput{NewRouter: "Zuhause", NodeName: "pi"})
	if err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	done := c.job(j.ID, JobDone)
	rid, gid := done.Vars["router"], done.Vars["gateway"]

	// zwei Geraete: eines mit Standorten, eines nur mit dem Heimnetz
	wide, err := m.AddDevice(ctx, Device{Server: srv.UID, Name: "Laptop", Enabled: true, Access: AccessSites})
	if err != nil {
		t.Fatal(err)
	}
	narrow, err := m.AddDevice(ctx, Device{Server: srv.UID, Name: "Handy", Enabled: true, Access: AccessHome})
	if err != nil {
		t.Fatal(err)
	}

	// ein anderer Standort meldet ein privates und ein oeffentliches Netz; ein einfaches Geraet am Gateway ist kein Standort
	other, _ := c.key.c.CreatePeer(ctx, crfake.Key, gid, "Node64 Eltern")
	phone, _ := c.key.c.CreatePeer(ctx, crfake.Key, gid, "Tablet")
	c.tick(5 * time.Second)
	c.siteRoute(rid, other.ID, "10.7.0.3", "192.168.50.0/24")
	pub := c.siteRoute(rid, other.ID, "10.7.0.3", "8.8.8.0/24")
	c.settle()
	sites, known, err := m.Sites(ctx)
	if err != nil || !known || len(sites) != 1 || sites[0].Peer != other.ID || sites[0].Name != "Node64 Eltern" || !sites[0].Enabled || len(sites[0].Nets) != 2 {
		t.Fatalf("Standorte: %+v %v %v (Tablet %s)", sites, known, err, phone.ID)
	}
	state := map[string]string{}
	for _, n := range sites[0].Nets {
		state[n.Prefix.String()] = n.State + " " + n.Why
	}
	if state["192.168.50.0/24"] != "on " || state["8.8.8.0/24"] != "confirm public" {
		t.Fatalf("Netze: %v", state)
	}
	if got := c.uplinkAllowed(); got != "10.7.0.0/24, 192.168.50.0/24, fd64::/64" {
		t.Fatalf("Kernel: %s", got)
	}

	// Geraet mit Standorten: Konfiguration und Regeln enthalten das fremde Netz und das Netz des Gateways
	conf, _, err := m.DeviceConfig(ctx, wide.UID)
	if err != nil || !strings.Contains(conf, "192.168.50.0/24") || !strings.Contains(conf, "10.7.0.0/24") || !strings.Contains(conf, "192.168.178.0/24") || strings.Contains(conf, "0.0.0.0/0") {
		t.Fatalf("Konfiguration mit Standorten: %v\n%s", err, conf)
	}
	if conf, _, _ = m.DeviceConfig(ctx, narrow.UID); strings.Contains(conf, "192.168.50.0/24") || strings.Contains(conf, "10.7.0.0/24") {
		t.Fatalf("Konfiguration ohne Standorte:\n%s", conf)
	}
	w4, _ := srv.DeviceAddrs(wide)
	n4, _ := srv.DeviceAddrs(narrow)
	if !c.hasRule(ChainForward, w4.String(), "192.168.50.0/24", VerdictAccept) || !c.hasRule(ChainForward, w4.String(), "10.7.0.0/24", VerdictAccept) {
		t.Fatal("Regel fuer das Geraet mit Standorten fehlt")
	}
	if c.hasRule(ChainForward, n4.String(), "192.168.50.0/24", VerdictAccept) {
		t.Fatal("Geraet ohne Standorte darf zum anderen Standort")
	}

	// oeffentliches Netz bestaetigen; eine Standardroute geht nie
	if err := m.ConfirmNet(ctx, "0.0.0.0/0", true); !errors.Is(err, ErrRouteDest) {
		t.Fatalf("Standardroute bestaetigt: %v", err)
	}
	if err := m.ConfirmNet(ctx, "8.8.8.0/24", true); err != nil {
		t.Fatal(err)
	}
	c.settle()
	if got := c.uplinkAllowed(); got != "8.8.8.0/24, 10.7.0.0/24, 192.168.50.0/24, fd64::/64" {
		t.Fatalf("nach der Bestaetigung: %s", got)
	}
	if err := m.ConfirmNet(ctx, "8.8.8.0/24", false); err != nil {
		t.Fatal(err)
	}
	c.settle()

	// Standort abwaehlen: nichts von ihm annehmen; wieder annehmen
	if err := m.SetSite(ctx, other.ID, false); err != nil {
		t.Fatal(err)
	}
	c.settle()
	if got := c.uplinkAllowed(); got != "10.7.0.0/24, fd64::/64" {
		t.Fatalf("abgewaehlt: %s", got)
	}
	if sites, _, _ = m.Sites(ctx); len(sites) != 1 || sites[0].Enabled || sites[0].Nets[0].State != "off" {
		t.Fatalf("abgewaehlt: %+v", sites)
	}
	if c.hasRule(ChainForward, w4.String(), "192.168.50.0/24", VerdictAccept) {
		t.Fatal("Regel zum abgewaehlten Standort noch da")
	}
	if err := m.SetSite(ctx, other.ID, true); err != nil {
		t.Fatal(err)
	}
	c.settle()
	if got := c.uplinkAllowed(); got != "10.7.0.0/24, 192.168.50.0/24, fd64::/64" {
		t.Fatalf("wieder angenommen: %s", got)
	}

	// ein neuer VPN-Server weicht den Netzen der anderen Standorte aus - auch denen, die diese Node nicht annimmt
	c.siteRoute(rid, other.ID, "10.7.0.3", "10.8.1.0/24")
	if err := c.key.c.DeleteRoute(ctx, crfake.Key, rid, pub.ID); err != nil {
		t.Fatal(err)
	}
	c.settle()
	if s2, err := m.Suggest(ctx); err != nil || s2.Net4.String() != "10.8.2.0/24" {
		t.Fatalf("Vorschlag neben dem anderen Standort: %s %v", s2.Net4, err)
	}
	s2, _ := m.Suggest(ctx)
	s2.Name, s2.Net4 = "Doppelt", pfx("10.8.1.0/24")
	var oe *OverlapError
	if _, err := m.SaveServer(ctx, s2); !errors.As(err, &oe) || oe.With.What != "site:" {
		t.Fatalf("Netz eines anderen Standorts angenommen: %v", err)
	}

	// trennen; der andere Standort meldet inzwischen dasselbe VPN-Netz und dasselbe Heimnetz
	j, _ = m.UplinkDisconnect(ctx, "admin")
	c.run(3 * time.Second)
	c.job(j.ID, JobDone)
	c.tick(40 * time.Second)
	vpnDup := c.siteRoute(rid, other.ID, "10.7.0.3", "10.8.0.0/24")
	homeDup := c.siteRoute(rid, other.ID, "10.7.0.3", "192.168.178.0/24")
	c.tick(40 * time.Second)
	var ce *ClashError
	if _, err := m.UplinkConnect(ctx, "admin", UplinkInput{Gateway: gid}); !errors.As(err, &ce) || ce.Net.String() != "192.168.178.0/24" {
		t.Fatalf("gleiches Heimnetz: %v", err)
	}
	// gleiches VPN-Netz: verbinden geht, das Netz bleibt ungemeldet und geht mit der Adresse der Node hinaus
	if err := c.key.c.DeleteRoute(ctx, crfake.Key, rid, homeDup.ID); err != nil {
		t.Fatal(err)
	}
	c.tick(40 * time.Second)
	if j, err = m.UplinkConnect(ctx, "admin", UplinkInput{Gateway: gid}); err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	c.job(j.ID, JobDone)
	c.settle()
	st, _, _ := m.Uplink(ctx)
	if len(st.Unsent) != 1 || st.Unsent[0].Prefix.String() != "10.8.0.0/24" || st.Unsent[0].Why != "taken" {
		t.Fatalf("nicht gemeldet: %+v", st.Unsent)
	}
	for _, rt := range m.Cloud(ctx, true).Router(rid).Routes {
		if rt.Peer == st.Peer && rt.Destination == "10.8.0.0/24" {
			t.Fatal("vergebenes Netz doppelt gemeldet")
		}
	}
	eng := m.eng.(*fakeEngine)
	eng.mu.Lock()
	hidden := false
	for _, r := range eng.rules {
		if r.Chain == ChainPostrouting && r.Verdict == VerdictMasquerade && r.Out == UplinkIface && !r.OutNot && r.Src.String() == "10.8.0.0/24" {
			hidden = true
		}
	}
	eng.mu.Unlock()
	if !hidden {
		t.Fatal("ungemeldetes Netz geht ohne NAT in die Cloud-Verbindung")
	}
	// das fremde 10.8.0.0/24 nimmt diese Node nicht an: es gehoert ihr selbst
	if sites, _, _ = m.Sites(ctx); len(sites) != 1 {
		t.Fatalf("Standorte: %+v", sites)
	}
	rejected := false
	for _, n := range sites[0].Nets {
		if n.Prefix.String() == "10.8.0.0/24" && n.State == "rejected" && n.Why == "own" {
			rejected = true
		}
	}
	if !rejected {
		t.Fatalf("eigenes Netz vom anderen Standort nicht abgelehnt: %+v", sites[0].Nets)
	}
	// der andere gibt das Netz auf: diese Node meldet es beim naechsten Abgleich selbst
	if err := c.key.c.DeleteRoute(ctx, crfake.Key, rid, vpnDup.ID); err != nil {
		t.Fatal(err)
	}
	c.settle()
	if st, _, _ = m.Uplink(ctx); len(st.Unsent) != 0 || len(st.Missing) != 0 {
		t.Fatalf("nach der Freigabe: %+v %+v", st.Unsent, st.Missing)
	}
}

// TestSitesPages: Reiter "Standorte" ueber den echten Webserver.
func TestSitesPages(t *testing.T) {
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
				return
			} else if time.Now().After(end) {
				t.Fatalf("Auftrag wird nicht fertig: %+v", j)
			}
		}
	}
	w.post("/vpn64/servers", url.Values{"name": {"Familie"}, "node_endpoint": {"vpn.example.org"}})
	w.page("/vpn64/servers", `<option value="sites"`, "Heimnetz und alle Standorte")

	// ohne Cloud-Verbindung: Erklaerung und der Weg dorthin
	w.page("/vpn64/sites", `id="vpn64-sites-none"`, "Standorte über den Cloud Router", `href="/vpn64/cloud#vpn64-uplink"`, `id="vpn64-direct"`, "Noch kein Standort direkt verbunden", `id="vpn64-join-form"`, `href="/vpn64/sites"><i class="bi bi-buildings"></i> Standorte`)

	w.post("/vpn64/cloud/uplink", url.Values{"gateway": {""}, "name": {"Zuhause"}})
	wait()
	up, ok, _ := m.Uplink(ctx)
	if !ok {
		t.Fatal("keine Cloud-Verbindung")
	}
	m.Cloud(ctx, true)
	w.page("/vpn64/sites", `id="vpn64-sites"`, "Noch kein anderer Standort", "Diese Node meldet", "192.168.178.0/24", "Routen im Router zu Hause", "10.7.0.0/24", "FRITZ!Box")

	other, _ := c.key.c.CreatePeer(ctx, crfake.Key, up.Gateway, "Node64 Eltern")
	c.siteRoute(up.Router, other.ID, "10.7.0.3", "192.168.50.0/24")
	c.siteRoute(up.Router, other.ID, "10.7.0.3", "8.8.8.0/24")
	c.siteRoute(up.Router, other.ID, "10.7.0.3", "10.8.0.0/16")
	m.Cloud(ctx, true)
	m.uplinkDrift(ctx)
	wait()
	m.Cloud(ctx, true)
	body := w.page("/vpn64/sites", `data-site="`+other.ID+`"`, "Node64 Eltern", `<span class="badge text-bg-success font-monospace">192.168.50.0/24</span>`,
		`<span class="badge text-bg-warning font-monospace">8.8.8.0/24</span>`, "Trotzdem annehmen", "öffentliche Adressen",
		`<span class="badge text-bg-danger font-monospace">10.8.0.0/16</span>`, "gehört dieser Node", "Abwählen",
		`<td class="font-monospace">192.168.50.0/24</td>`)
	if strings.Contains(body, `<td class="font-monospace">8.8.8.0/24</td>`) {
		t.Fatal("unbestaetigtes Netz in der Liste fuer den Router")
	}
	// Uebersicht: der andere Standort als Karte mit seinen Netzen, weiter zum Reiter "Standorte"
	w.page("/vpn64", `id="vpn64-c-`+other.ID+`"`, "192.168.50.0/24 &#43;2", `href="/vpn64/sites"`)

	// bestaetigen und abwaehlen ueber die Formulare
	if loc := w.post("/vpn64/sites/nets", url.Values{"network": {"8.8.8.0/24"}, "on": {"1"}}); loc != sitesPath {
		t.Fatalf("bestaetigen: %s", loc)
	}
	wait()
	m.Cloud(ctx, true)
	w.page("/vpn64/sites", `<span class="badge text-bg-success font-monospace">8.8.8.0/24</span>`, `<td class="font-monospace">8.8.8.0/24</td>`)
	w.post("/vpn64/sites/nets", url.Values{"network": {"kaputt"}, "on": {"1"}})
	w.page("/vpn64/sites", "alert-danger", "Das Ziel muss ein Netz sein")
	w.post("/vpn64/sites/"+other.ID+"/toggle", url.Values{"name": {"Node64 Eltern"}, "on": {"0"}})
	wait()
	m.Cloud(ctx, true)
	body = w.page("/vpn64/sites", "ist abgewählt", `<span class="badge text-bg-light border font-monospace">192.168.50.0/24</span>`, ">Annehmen</button>")
	if strings.Contains(body, `<td class="font-monospace">192.168.50.0/24</td>`) {
		t.Fatal("abgewaehlter Standort in der Liste fuer den Router")
	}

	// API
	_, body = w.do("GET", "/api/vpn64/sites", nil)
	for _, want := range []string{`"known":true`, `"peer":"` + other.ID + `"`, `"enabled":false`, `"network":"192.168.50.0/24"`, `"state":"off"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("API ohne %s: %s", want, body)
		}
	}

	// neu verbinden, waehrend der andere Standort 10.8.0.0/16 meldet: das eigene VPN-Netz bleibt ungemeldet, mit Hinweis
	w.post("/vpn64/cloud/uplink/disconnect", url.Values{})
	wait()
	m.Cloud(ctx, true)
	w.post("/vpn64/cloud/uplink", url.Values{"gateway": {up.Gateway}})
	wait()
	m.Cloud(ctx, true)
	w.page("/vpn64/sites", "10.8.0.0/24", "meldet schon ein anderer Standort", "anderes Netz geben")
	if sel := m.siteSel(ctx); len(sel.Off) != 0 || len(sel.OK) != 0 {
		t.Fatalf("Auswahl ueberlebt das Trennen: %+v", sel)
	}
}
