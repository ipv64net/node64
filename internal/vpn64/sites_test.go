package vpn64

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/ipv64api"
	"github.com/ipv64net/node64/internal/ipv64api/crfake"
)

// siteRoute legt fuer den Peer eines anderen Standorts eine Route am nachgebauten CloudRouter an.
func (c *cloudTest) siteRoute(router, peer, gw, dst string) *ipv64api.CRRoute {
	c.t.Helper()
	rt, err := c.key.c.CreateRoute(context.Background(), crfake.Key, router, ipv64api.CRRouteInput{Destination: dst, Gateway: gw, Peer: peer})
	if err != nil {
		c.t.Fatalf("Route %s: %v", dst, err)
	}
	return rt
}

// settle: der CloudRouter wird fertig, Node64 liest neu und zieht die Cloud-Verbindung nach.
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

// TestLocalRoutesPage: lokale Routen im Reiter CloudRouter64 ueber den echten Webserver - welche Netze hinter Peers
// diese Node in die Cloud-Verbindung schickt, je Route an- und abschalten, oeffentliche Netze bestaetigen.
func TestLocalRoutesPage(t *testing.T) {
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
	w.page("/vpn64/servers", `<option value="sites"`, "Heimnetz und Netze am CloudRouter")

	// den Reiter Standorte gibt es nicht mehr; ohne Cloud-Verbindung: Knopf oben rechts, Dialog zum Verbinden
	if resp, _ := w.do("GET", "/vpn64/sites", nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("Reiter Standorte: %d", resp.StatusCode)
	}
	body := w.page("/vpn64/cloud", `id="vpn64-cloud-actions"`, `id="vpn64-up-btn"`, "Node64 verbinden", `id="vpn64-cloud-new-btn"`, "Neuer CloudRouter",
		`class="modal fade" id="vpn64-uplink"`, `class="modal fade" id="vpn64-cloud-new"`, `action="/vpn64/cloud/uplink"`, `action="/vpn64/cloud/routers"`)
	if strings.Contains(body, "/vpn64/sites") || strings.Contains(body, "Standorte</a>") || strings.Contains(body, `<div class="card mb-3" id="vpn64-uplink"`) {
		t.Fatal("Reiter Standorte bzw. Karte der Cloud-Verbindung noch auf der Seite")
	}

	w.post("/vpn64/cloud/uplink", url.Values{"gateway": {""}, "name": {"Zuhause"}})
	wait()
	up, ok, _ := m.Uplink(ctx)
	if !ok {
		t.Fatal("keine Cloud-Verbindung")
	}
	m.Cloud(ctx, true)
	// verbunden: Knopf mit Zustand; die eigenen Routen sind gekennzeichnet, die Standardrouten des CloudRouters bleiben ohne Angabe
	body = w.page("/vpn64/cloud", `id="vpn64-up-btn-dot"`, "Cloud-Verbindung", `id="rt-`+up.Router+`"`, "Diese Node64", `data-local="self"`, "meldet diese Node64",
		`data-local=""`, `id="vpn64-local-hint"`, `href="/vpn64/settings#vpn64-home-routes"`, `id="vpn64-up-nat"`, `action="/vpn64/cloud/uplink/disconnect"`)
	if strings.Contains(body, "Node64 verbinden") || strings.Contains(body, "OSPF Area") || strings.Contains(body, "/forwards") || strings.Contains(body, "/ospf") {
		t.Fatal("Knopf zum Verbinden trotz Verbindung bzw. OSPF oder Portmapping noch auf der Seite")
	}
	w.page("/vpn64/settings", `id="vpn64-home-routes"`, `data-route="10.7.0.0/24"`, "Netze hinter der Cloud-Verbindung", "FRITZ!Box")

	other, _ := c.key.c.CreatePeer(ctx, crfake.Key, up.Gateway, "Laptop Eltern")
	c.siteRoute(up.Router, other.ID, "10.7.0.3", "192.168.50.0/24")
	c.siteRoute(up.Router, other.ID, "10.7.0.3", "8.8.8.0/24")
	c.siteRoute(up.Router, other.ID, "10.7.0.3", "10.8.0.0/16")
	m.Cloud(ctx, true)
	m.uplinkDrift(ctx)
	wait()
	m.Cloud(ctx, true)
	row := func(body, net string) string { // die Zeile der Routen-Tabelle zu einem Netz
		i := strings.Index(body, `<td class="font-monospace ps-3">`+net+`</td>`)
		if i < 0 {
			t.Fatalf("Route %s fehlt", net)
		}
		j := strings.Index(body[i:], "</tr>")
		return body[i : i+j]
	}
	body = w.page("/vpn64/cloud", "Laptop Eltern")
	if r := row(body, "192.168.50.0/24"); !strings.Contains(r, `data-local="on"`) || !strings.Contains(r, "routet dorthin") || !strings.Contains(r, `name="on" value="0"`) {
		t.Fatalf("privates Netz: %s", r)
	}
	if r := row(body, "8.8.8.0/24"); !strings.Contains(r, `data-local="confirm"`) || !strings.Contains(r, "Trotzdem routen") || !strings.Contains(r, `name="confirm" value="1"`) {
		t.Fatalf("oeffentliches Netz: %s", r)
	}
	if r := row(body, "10.8.0.0/16"); !strings.Contains(r, `data-local="rejected"`) || !strings.Contains(r, "gehört dieser Node") || strings.Contains(r, `action="/vpn64/cloud/local"`) {
		t.Fatalf("eigenes Netz: %s", r)
	}
	if allowed := c.uplinkAllowed(); !strings.Contains(allowed, "192.168.50.0/24") || strings.Contains(allowed, "8.8.8.0/24") {
		t.Fatalf("Cloud-Verbindung: %s", allowed)
	}
	body = w.page("/vpn64/settings", `data-route="192.168.50.0/24"`)
	if strings.Contains(body, `data-route="8.8.8.0/24"`) {
		t.Fatal("unbestaetigtes Netz in der Liste fuer den Router")
	}
	// Uebersicht: der Peer mit Netzen dahinter als Karte, weiter zu seiner Seite
	w.page("/vpn64", `id="vpn64-c-`+other.ID+`"`, "192.168.50.0/24 &#43;2", `href="/vpn64/cloud/peers/`+other.ID+`"`)

	// bestaetigen, abschalten und wieder anschalten ueber die Formulare
	if loc := w.post("/vpn64/cloud/local", url.Values{"router": {up.Router}, "network": {"8.8.8.0/24"}, "on": {"1"}, "confirm": {"1"}}); loc != cloudPath+"#rt-"+up.Router {
		t.Fatalf("bestaetigen: %s", loc)
	}
	wait()
	m.Cloud(ctx, true)
	if r := row(w.page("/vpn64/cloud", "routet jetzt nach 8.8.8.0/24"), "8.8.8.0/24"); !strings.Contains(r, `data-local="on"`) {
		t.Fatalf("bestaetigtes Netz: %s", r)
	}
	w.page("/vpn64/settings", `data-route="8.8.8.0/24"`)
	w.post("/vpn64/cloud/local", url.Values{"network": {"kaputt"}, "on": {"1"}})
	w.page("/vpn64/cloud", "alert-danger", "Das Ziel muss ein Netz sein")
	w.post("/vpn64/cloud/local", url.Values{"router": {up.Router}, "network": {"192.168.50.0/24"}, "on": {"0"}})
	wait()
	m.Cloud(ctx, true)
	if r := row(w.page("/vpn64/cloud", "routet nicht mehr nach 192.168.50.0/24"), "192.168.50.0/24"); !strings.Contains(r, `data-local="off"`) || !strings.Contains(r, `name="on" value="1"`) {
		t.Fatalf("abgeschaltete Route: %s", r)
	}
	if allowed := c.uplinkAllowed(); strings.Contains(allowed, "192.168.50.0/24") || !strings.Contains(allowed, "8.8.8.0/24") {
		t.Fatalf("Cloud-Verbindung nach dem Abschalten: %s", allowed)
	}
	if body = w.page("/vpn64/settings"); strings.Contains(body, `data-route="192.168.50.0/24"`) {
		t.Fatal("abgeschaltete Route in der Liste fuer den Router")
	}

	// die Standardroute des CloudRouters (System-Route) ist keine lokale Route dieser Node
	if _, local := m.LocalRoutes(ctx); len(local) == 0 {
		t.Fatal("keine lokalen Routen")
	} else {
		for _, l := range local {
			if l.Net.Bits() == 0 {
				t.Fatalf("Standardroute eingeordnet: %+v", l)
			}
		}
	}
	// API
	_, body = w.do("GET", "/api/vpn64/uplink/networks", nil)
	for _, want := range []string{`"known":true`, `"peer":"` + other.ID + `"`, `"network":"192.168.50.0/24"`, `"local":"off"`, `"local":"self"`, `"local":"rejected"`, `"reason":"own"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("API ohne %s: %s", want, body)
		}
	}
	w.post("/vpn64/cloud/local", url.Values{"router": {up.Router}, "network": {"192.168.50.0/24"}, "on": {"1"}})
	wait()
	m.Cloud(ctx, true)
	if allowed := c.uplinkAllowed(); !strings.Contains(allowed, "192.168.50.0/24") {
		t.Fatalf("Cloud-Verbindung nach dem Anschalten: %s", allowed)
	}

	// lokale Route von Hand: ein Netz, zu dem der CloudRouter (noch) keine Route hat - Node64 schickt es trotzdem in
	// die Cloud-Verbindung und sagt, was am CloudRouter fehlt
	body = w.page("/vpn64/cloud", `id="vpn64-lr-add-`+up.Router+`"`, "Lokale Route hinzufügen", `action="/vpn64/cloud/local/add"`)
	if !strings.Contains(body, `<option value="`+up.Peer+`">`) || !strings.Contains(body, "– diese Node64</option>") || !strings.Contains(body, `<option value="`+other.ID+`">`) {
		t.Fatal("Auswahl der Peers fuer eine Route: der eigene Peer (gekennzeichnet) bzw. der andere fehlt")
	}
	if loc := w.post("/vpn64/cloud/local/add", url.Values{"router": {up.Router}, "network": {"172.20.5.7/24"}}); loc != cloudPath+"#rt-"+up.Router {
		t.Fatalf("lokale Route: %s", loc)
	}
	wait()
	m.Cloud(ctx, true)
	body = w.page("/vpn64/cloud", "routet jetzt nach 172.20.5.0/24", `data-manual="172.20.5.0/24"`, "nur lokal", "am CloudRouter fehlt die Route zu einem Peer", `action="/vpn64/cloud/local/delete"`)
	if allowed := c.uplinkAllowed(); !strings.Contains(allowed, "172.20.5.0/24") {
		t.Fatalf("Cloud-Verbindung ohne die lokale Route: %s", allowed)
	}
	if !c.hasRule(ChainForward, "172.20.5.0/24", "192.168.178.0/24", VerdictAccept) {
		t.Fatal("Verkehr aus dem Netz der lokalen Route kommt nicht ins Heimnetz")
	}
	w.page("/vpn64/settings", `data-route="172.20.5.0/24"`)
	// kennt der CloudRouter den Weg (Route zu einem Peer), verschwindet der Hinweis
	c.siteRoute(up.Router, other.ID, "10.7.0.3", "172.20.0.0/16")
	m.Cloud(ctx, true)
	m.uplinkDrift(ctx)
	wait()
	m.Cloud(ctx, true)
	if body = w.page("/vpn64/cloud", `data-manual="172.20.5.0/24"`); strings.Contains(body, "am CloudRouter fehlt die Route zu einem Peer") {
		t.Fatal("Hinweis trotz Route am CloudRouter")
	}
	// nie: eigene Netze und die Standardroute
	w.post("/vpn64/cloud/local/add", url.Values{"router": {up.Router}, "network": {"192.168.178.0/25"}})
	w.page("/vpn64/cloud", "alert-danger", "gehört dieser Node64")
	w.post("/vpn64/cloud/local/add", url.Values{"router": {up.Router}, "network": {"0.0.0.0/0"}})
	w.page("/vpn64/cloud", "alert-danger", "Das Ziel muss ein Netz sein")

	// Netz von Hand melden: eine Route am CloudRouter zum eigenen Peer, fuer ein Netz ausserhalb des Heimnetzes. Node64
	// haelt sie gemeldet (der Abgleich legt sie an und raeumt sie nicht weg) und leitet Verkehr dorthin weiter.
	if loc := w.post("/vpn64/cloud/routers/"+up.Router+"/routes", url.Values{"destination": {"192.168.99.7/24"}, "peer": {up.Peer}}); loc != cloudPath+"#rt-"+up.Router {
		t.Fatalf("melden: %s", loc)
	}
	wait()
	m.Cloud(ctx, true)
	m.uplinkDrift(ctx) // ein zweiter Abgleich darf die Route nicht wieder entfernen
	wait()
	m.Cloud(ctx, true)
	r99 := row(w.page("/vpn64/cloud", "meldet 192.168.99.0/24 jetzt am CloudRouter"), "192.168.99.0/24")
	if !strings.Contains(r99, `data-local="self"`) || !strings.Contains(r99, "von Hand") || !strings.Contains(r99, "/delete") || strings.Contains(r99, "/off") {
		t.Fatalf("von Hand gemeldetes Netz: %s", r99)
	}
	if st, _, _ := m.Uplink(ctx); !strings.Contains(joinPrefixes(st.Routes), "192.168.99.0/24") || len(st.Missing) != 0 {
		t.Fatalf("gemeldet: %s, fehlt %v", joinPrefixes(st.Routes), st.Missing)
	}
	if !c.hasRule(ChainForward, "10.7.0.0/24", "192.168.99.0/24", VerdictAccept) {
		t.Fatal("Verkehr aus der Cloud-Verbindung kommt nicht zum gemeldeten Netz")
	}
	// was die Node von selbst meldet (Heimnetz), hat keine Knoepfe und laesst sich hier nicht loeschen
	if rh := row(w.page("/vpn64/cloud"), "192.168.178.0/24"); strings.Contains(rh, "/delete") || strings.Contains(rh, "/off") || strings.Contains(rh, "von Hand") {
		t.Fatalf("Heimnetz: %s", rh)
	}
	var homeID, manID int64
	for _, rt := range m.CloudPeek(ctx).Router(up.Router).Routes {
		if rt.Peer == up.Peer && rt.Destination == "192.168.178.0/24" {
			homeID = rt.ID
		} else if rt.Peer == up.Peer && rt.Destination == "192.168.99.0/24" {
			manID = rt.ID
		}
	}
	w.post("/vpn64/cloud/routers/"+up.Router+"/routes/"+strconv.FormatInt(homeID, 10)+"/delete", url.Values{})
	w.page("/vpn64/cloud", "alert-danger", "meldet Node64 von selbst")
	// nicht: ein Netz, das schon ein anderer Peer meldet, oder das Netz des Gateways
	w.post("/vpn64/cloud/routers/"+up.Router+"/routes", url.Values{"destination": {"172.20.9.0/24"}, "peer": {up.Peer}})
	w.page("/vpn64/cloud", "alert-danger", "Zu diesem Ziel gibt es schon eine Route")
	w.post("/vpn64/cloud/routers/"+up.Router+"/routes", url.Values{"destination": {"10.7.0.128/25"}, "peer": {up.Peer}})
	w.page("/vpn64/cloud", "alert-danger", "überschneidet sich mit dem Netz eines Gateways")
	// zuruecknehmen: der Abgleich entfernt die Route am CloudRouter
	w.post("/vpn64/cloud/routers/"+up.Router+"/routes/"+strconv.FormatInt(manID, 10)+"/delete", url.Values{})
	wait()
	m.Cloud(ctx, true)
	if body = w.page("/vpn64/cloud", "meldet 192.168.99.0/24 nicht mehr"); strings.Contains(body, `<td class="font-monospace ps-3">192.168.99.0/24</td>`) {
		t.Fatal("zurueckgenommenes Netz steht noch am CloudRouter")
	}
	if c.hasRule(ChainForward, "10.7.0.0/24", "192.168.99.0/24", VerdictAccept) {
		t.Fatal("Regel fuer das zurueckgenommene Netz steht noch")
	}
	if _, err := m.AddAnnounce(ctx, "192.168.98.0/24"); err != nil {
		t.Fatal(err)
	}
	wait()
	// eine lokale Route zu einem Netz, das der CloudRouter schon zu einem Peer schickt, schaltet nur dessen lokale Seite an
	w.post("/vpn64/cloud/local", url.Values{"router": {up.Router}, "network": {"192.168.50.0/24"}, "on": {"0"}})
	w.post("/vpn64/cloud/local/add", url.Values{"router": {up.Router}, "network": {"192.168.50.0/24"}})
	wait()
	m.Cloud(ctx, true)
	if sel := m.siteSel(ctx); sel.OffNet[pfx("192.168.50.0/24")] || len(sel.Manual) != 1 {
		t.Fatalf("vorhandene Route von Hand: %+v", sel)
	}
	_, body = w.do("GET", "/api/vpn64/uplink/networks", nil)
	for _, want := range []string{`"manual":true`, `"network":"172.20.5.0/24"`, `"routed":true`} {
		if !strings.Contains(body, want) {
			t.Fatalf("API ohne %s: %s", want, body)
		}
	}
	// entfernen
	w.post("/vpn64/cloud/local/delete", url.Values{"router": {up.Router}, "network": {"172.20.5.0/24"}})
	wait()
	m.Cloud(ctx, true)
	if body = w.page("/vpn64/cloud", "routet nicht mehr nach 172.20.5.0/24"); strings.Contains(body, `data-manual=`) {
		t.Fatal("entfernte lokale Route steht noch da")
	}
	w.post("/vpn64/cloud/local/delete", url.Values{"router": {up.Router}, "network": {"172.20.5.0/24"}})
	w.page("/vpn64/cloud", "alert-danger", "Nicht gefunden")
	if _, err := m.AddLocalRoute(ctx, "172.30.0.0/16"); err != nil {
		t.Fatal(err)
	}
	wait()

	// neu verbinden, waehrend ein anderer Peer 10.8.0.0/16 meldet: das eigene VPN-Netz bleibt ungemeldet, mit Hinweis
	w.post("/vpn64/cloud/uplink/disconnect", url.Values{})
	wait()
	m.Cloud(ctx, true)
	w.post("/vpn64/cloud/uplink", url.Values{"gateway": {up.Gateway}})
	wait()
	m.Cloud(ctx, true)
	w.page("/vpn64/cloud", "10.8.0.0/24", "meldet schon ein anderer Peer")
	if sel := m.siteSel(ctx); len(sel.Off) != 0 || len(sel.OK) != 0 || len(sel.OffNet) != 0 || len(sel.Manual) != 0 || len(sel.Announce) != 0 {
		t.Fatalf("Auswahl ueberlebt das Trennen: %+v", sel)
	}
}
