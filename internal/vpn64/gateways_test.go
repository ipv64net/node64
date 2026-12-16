package vpn64

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/ipv64api"
	"github.com/ipv64net/node64/internal/ipv64api/crfake"
)

// TestOtherGateways: wie die Netze der anderen Gateways eingeordnet werden.
func TestOtherGateways(t *testing.T) {
	gw := func(id, v4, v6 string, off bool, state string) CloudGateway {
		return CloudGateway{CRGateway: ipv64api.CRGateway{ID: id, Name: "GW " + id, IPv4: v4, IPv6: v6, Disabled: off, State: state}}
	}
	r := &CloudRouter{ID: "r", Gateways: []CloudGateway{gw("g1", "10.7.0.1/24", "fd64::1/64", false, "ready"), gw("g2", "10.7.1.1/24", "fd65::1/64", false, "ready"),
		gw("g3", "10.8.0.1/24", "fd66::1/64", true, "ready"), gw("g4", "10.7.0.129/25", "", false, "applying"), gw("g5", "198.51.100.1/24", "fd65::99/64", false, "ready"),
		gw("g6", "10.9.0.1/24", "", false, "deleting"), gw("g7", "10.7.7.1/24", "", false, "ready")}}
	own := pfxs("10.8.0.0/24", "192.168.178.0/24")
	got := func(sel SiteSel) string {
		var list []string
		for _, n := range otherGateways(r, "g1", own, sel) {
			s := n.Gateway + " " + n.Net.String() + " " + n.State
			if n.Why != "" {
				s += "/" + n.Why
			}
			if n.Busy {
				s += " busy"
			}
			list = append(list, s)
		}
		return strings.Join(list, "\n")
	}
	want := `g2 10.7.1.0/24 on
g2 fd65::/64 on
g3 10.8.0.0/24 rejected/own
g3 fd66::/64 paused
g4 10.7.0.128/25 rejected/gateway busy
g5 198.51.100.0/24 confirm/public
g5 fd65::/64 rejected/gateway
g7 10.7.7.0/24 on`
	if g := got(SiteSel{}); g != want {
		t.Fatalf("eingeordnet:\n%s", g)
	}
	g := got(SiteSel{OffNet: map[netip.Prefix]bool{pfx("10.7.7.0/24"): true}, OK: map[netip.Prefix]bool{pfx("198.51.100.0/24"): true}})
	if !strings.Contains(g, "g7 10.7.7.0/24 off") || !strings.Contains(g, "g5 198.51.100.0/24 on") {
		t.Fatalf("abgewaehlt bzw. bestaetigt:\n%s", g)
	}
	// von Hand eingetragen (so ging es bisher): zaehlt als Bestaetigung und steht nicht doppelt in der Liste
	sel := SiteSel{Manual: pfxs("10.7.1.0/24", "198.51.100.0/24", "10.8.0.0/24", "10.7.1.64/26", "172.20.0.0/24")}
	w := WantUplink(HostNets{Home: pfxs("192.168.178.0/24")}, nil, r, "g1", "", sel)
	if a := joinPrefixes(w.Allowed); a != "10.7.0.0/24, 10.7.1.0/24, 10.7.7.0/24, 172.20.0.0/24, 198.51.100.0/24, fd64::/64, fd65::/64" {
		t.Fatalf("mit Routen von Hand: %s", a)
	}
}

// TestAllGateways: ein CloudRouter mit drei Gateways. Die Node haengt am ersten und nimmt die Netze der anderen von
// selbst dazu - Routing-Tabelle, AllowedIPs, Kernel, Regeln, andere Peers und Cloud-Profile - und zieht nach, wenn ein
// Gateway dazukommt, sein Netz aendert, stoppt oder verschwindet.
func TestAllGateways(t *testing.T) {
	c := cloudModule(t)
	ctx := context.Background()
	m := c.m
	srv, err := m.SaveServer(ctx, func() Server { s, _ := m.Suggest(ctx); s.Name = "Familie"; return s }())
	if err != nil {
		t.Fatal(err)
	}
	_ = m.SetEndpoint(ctx, "zuhause.home64.de")
	j, err := m.UplinkConnect(ctx, "admin", UplinkInput{NewRouter: "Zuhause", NodeName: "pi"})
	if err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	done := c.job(j.ID, JobDone)
	rid, g1, self := done.Vars["router"], done.Vars["gateway"], done.Vars["peer"]
	laptop, _ := m.AddDevice(ctx, Device{Server: srv.UID, Name: "Laptop", Enabled: true, Access: AccessSites, Way: WayBoth})
	c.run(3 * time.Second)
	handy, err := m.AddDevice(ctx, Device{Server: srv.UID, Name: "Handy", Enabled: true, Access: AccessHome, Way: WayBoth})
	if err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	c.settle()
	settle := func() {
		t.Helper()
		for i := 0; i < 4; i++ {
			c.settle()
		}
	}
	gateway := func(name string) CloudGateway {
		t.Helper()
		for _, g := range m.Cloud(ctx, true).Router(rid).Gateways {
			if g.Name == name {
				return g
			}
		}
		t.Fatalf("Gateway %s fehlt", name)
		return CloudGateway{}
	}
	addPeer := func(gid, name string) string { // mit der Vorgabe der Oberflaeche angelegt: folgt dem Routing
		t.Helper()
		allowed := ""
		for _, g := range toRouterView(*m.Cloud(ctx, true).Router(rid)).Gateways {
			if g.ID == gid {
				allowed = g.Allowed
			}
		}
		j, err := m.CloudAddPeer(ctx, "admin", gid, PeerInput{Name: sp(name), SiteToSite: bp(false), Allowed: sp(allowed)})
		if err != nil {
			t.Fatal(err)
		}
		c.run(3 * time.Second)
		return c.job(j.ID, JobDone).Vars["peer"]
	}
	tablet := addPeer(g1, "Tablet")
	if m.PeerFollow(ctx, rid, tablet) != "auto" {
		t.Fatal("Vorgabe fuer neue Peers folgt nicht dem Routing")
	}
	settle()
	rows := func() map[string]RouteRow {
		t.Helper()
		list, err := m.RoutingTable(ctx)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]RouteRow{}
		for _, r := range list {
			if _, dup := out[r.Net.String()]; dup {
				t.Fatalf("doppelte Zeile: %s", r.Net)
			}
			out[r.Net.String()] = r
		}
		return out
	}
	inAll := func(what, net string, want bool) { // Kernel, eigener Peer, anderer Peer, Cloud-Profil und direkte Konfiguration
		t.Helper()
		conf, _, _ := m.DeviceConfig(ctx, laptop.UID)
		l, _ := m.st.Device(ctx, laptop.UID)
		for where, list := range map[string]string{"Kernel": c.uplinkAllowed(), "eigener Peer": c.crPeerAllowed(self), "Tablet": c.crPeerAllowed(tablet), "Laptop (Cloud-Profil)": c.crPeerAllowed(l.CloudPeer), "Laptop (direkt)": confAllowed(t, conf)} {
			if strings.Contains(", "+list+",", ", "+net+",") != want {
				t.Fatalf("%s, %s: %s in %s = %v erwartet", what, where, net, list, want)
			}
		}
		h, _ := m.st.Device(ctx, handy.UID) // nur Heimnetz: bekommt die Netze anderer Gateways nicht
		if strings.Contains(c.crPeerAllowed(h.CloudPeer), net) {
			t.Fatalf("%s: Handy mit %s", what, net)
		}
	}
	fwd := func(src string) bool { // aus diesem Netz ins Heimnetz (IPv6: ins VPN-Netz)
		dst := "192.168.178.0/24"
		if strings.Contains(src, ":") {
			dst = srv.Net6.String()
		}
		return c.hasRule(ChainForward, src, dst, VerdictAccept)
	}

	// zwei Gateways kommen dazu
	for _, n := range []string{"Buero", "Werk"} {
		if _, err := m.CloudAddGateway(ctx, "admin", rid, n); err != nil {
			t.Fatal(err)
		}
		c.run(3 * time.Second)
	}
	settle()
	buero := gateway("Buero")
	b4, b6 := gatewayPrefixes(&buero)[0].String(), gatewayPrefixes(&buero)[1].String()
	if b4 != "10.7.1.0/24" {
		t.Fatalf("Netz von Buero: %s", b4)
	}
	for _, n := range []string{b4, b6, "10.7.2.0/24"} {
		inAll("drei Gateways", n, true)
		if r := rows()[n]; r.Kind != RouteGateway || r.State != LocalOn || !r.Switch || r.Manual || (n == b4 && r.Via != "Buero") || r.Direct ||
			r.Hop.String() != map[bool]string{true: "fd64::1", false: "10.7.0.1"}[n == b6] {
			t.Fatalf("Zeile %s: %+v", n, r)
		}
		if !fwd(n) {
			t.Fatalf("Regel fuer %s fehlt", n)
		}
	}
	if r := rows()["10.7.0.0/24"]; r.Kind != RouteGateway || r.Switch || !r.Direct || r.Hop.IsValid() {
		t.Fatalf("eigenes Gateway: %+v", r)
	}
	// Portmapping: auch die Adresse eines anderen Gateways gilt nicht als Absender aus dessen Netz
	_, rules, _, _ := m.eng.(*fakeEngine).snapshot()
	if v := verdict(rules, ChainForward, UplinkIface, "eth0", "10.7.1.1", "192.168.178.10"); v != VerdictDrop {
		t.Fatalf("Adresse des anderen Gateways: %s", v)
	}
	if v := verdict(rules, ChainForward, UplinkIface, "eth0", "10.7.1.2", "192.168.178.10"); v != VerdictAccept {
		t.Fatalf("Peer am anderen Gateway: %s", v)
	}
	// ein Peer an einem anderen Gateway bekommt auch das Netz dieses Gateways - sonst kaemen Antworten nicht zurueck
	far := addPeer(gateway("Buero").ID, "Weit weg")
	if got := c.crPeerAllowed(far); !strings.Contains(got, "10.7.0.0/24") || !strings.Contains(got, "10.7.2.0/24") || !strings.Contains(got, "192.168.178.0/24") || m.PeerFollow(ctx, rid, far) != "auto" {
		t.Fatalf("Peer am anderen Gateway: %s", got)
	}

	// eine Route von Hand zu diesem Netz (so ging es bisher): keine zweite Zeile, gespeichert bleibt nichts
	if _, err := m.AddLocalRoute(ctx, b4); err != nil {
		t.Fatal(err)
	}
	rows()
	if len(m.siteSel(ctx).Manual) != 0 {
		t.Fatal("Route von Hand zum Netz eines Gateways gespeichert")
	}
	_ = m.saveList(ctx, setRoutesLocal, []string{b4}) // Stand von frueher
	if r := rows()[b4]; r.Manual || r.Kind != RouteGateway || len(m.ManualRoutes(ctx)) != 0 {
		t.Fatalf("alte Route von Hand: %+v", r)
	}

	// einzeln ab- und wieder anschalten (auch mit der alten Route von Hand)
	if err := m.SetLocalRoute(ctx, b4, false); err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	settle()
	if rows()[b4].State != LocalOff || strings.Contains(c.uplinkAllowed(), b4) || fwd(b4) {
		t.Fatalf("abgeschaltet: %s", c.uplinkAllowed())
	}
	if !strings.Contains(c.crPeerAllowed(tablet), b4) { // die Wahl gilt nur fuer diese Node
		t.Fatal("Tablet hat das Netz verloren")
	}
	if err := m.SetLocalRoute(ctx, b4, true); err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	settle()
	inAll("wieder an", b4, true)
	_ = m.saveList(ctx, setRoutesLocal, nil)

	// gestoppt: die Node schickt nichts mehr dorthin; die anderen Peers behalten das Netz (sonst muesste jeder neu einlesen)
	if _, err := m.CloudGatewayAction(ctx, "admin", gateway("Buero").ID, "stop"); err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	settle()
	if rows()[b4].State != LocalPaused || strings.Contains(c.uplinkAllowed(), b4) || !strings.Contains(c.crPeerAllowed(tablet), b4) {
		t.Fatalf("gestoppt: %+v %s", rows()[b4], c.uplinkAllowed())
	}
	if _, err := m.CloudGatewayAction(ctx, "admin", gateway("Buero").ID, "start"); err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	settle()
	inAll("wieder gestartet", b4, true)

	// anderes Netz: das neue kommt, das alte geht
	if _, err := m.CloudSaveGateway(ctx, "admin", gateway("Buero").ID, GatewayInput{IPv4: sp("10.77.3.1/24")}); err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	settle()
	inAll("neues Netz", "10.77.3.0/24", true)
	inAll("altes Netz", b4, false)
	if strings.Contains(m.core.SettingOr(ctx, setGatewayAddrs, ""), "10.7.1.1") || !strings.Contains(m.core.SettingOr(ctx, setGatewayAddrs, ""), "10.77.3.1") {
		t.Fatalf("gemerkte Adressen: %s", m.core.SettingOr(ctx, setGatewayAddrs, ""))
	}
	// ein Netz, das dieser Node gehoert (VPN-Netz): nie uebernehmen, aber mit Grund zeigen. Am CloudRouter selbst gesetzt.
	if _, err := c.key.c.PatchGateway(ctx, crfake.Key, gateway("Buero").ID, ipv64api.CRGatewayPatch{IPv4: sp("10.8.0.129/25")}); err != nil {
		t.Fatal(err)
	}
	settle()
	if r := rows()["10.8.0.128/25"]; r.State != LocalRejected || r.Why != "own" || strings.Contains(c.uplinkAllowed(), "10.8.0.128/25") {
		t.Fatalf("eigenes Netz: %+v %s", r, c.uplinkAllowed())
	}
	// geloescht: alles wieder weg
	if _, err := m.CloudGatewayAction(ctx, "admin", gateway("Werk").ID, "delete"); err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	settle()
	inAll("geloescht", "10.7.2.0/24", false)
	if _, ok := rows()["10.7.2.0/24"]; ok || fwd("10.7.2.0/24") {
		t.Fatal("Netz des geloeschten Gateways noch da")
	}
	// getrennt: nichts bleibt gemerkt
	if _, err := m.UplinkDisconnect(ctx, "admin"); err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	if v := m.core.SettingOr(ctx, setGatewayAddrs, ""); v != "" {
		t.Fatalf("nach dem Trennen: %s", v)
	}
}

// TestGatewayPages: je Gateway eine Zeile mit Namen und Schalter; die Vorgabe fuer neue Peers nennt alle Gateways; API.
func TestGatewayPages(t *testing.T) {
	c := cloudModule(t)
	m := c.m
	c.srv.Fast(0)
	m.now = time.Now
	m.running = false
	ctx := context.Background()
	w := newWeb(t, m)
	idle := func() {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); ; time.Sleep(3 * time.Millisecond) {
			if _, open, _ := m.st.NextJob(ctx); !open {
				m.Cloud(ctx, true)
				return
			} else if time.Now().After(end) {
				t.Fatal("Auftrag wird nicht fertig")
			}
		}
	}
	w.post("/vpn64/cloud/uplink", url.Values{"gateway": {""}, "name": {"Zuhause"}})
	idle()
	up, _, _ := m.Uplink(ctx)
	w.post("/vpn64/cloud/routers/"+up.Router+"/gateways", url.Values{"name": {"Buero"}})
	idle()
	body := w.page("/vpn64/routing", "Netz des Gateways „Buero“", `data-route-kind="gateway" data-route-net="10.7.1.0/24" data-route-state="on"`)
	if r := tableRow(t, body, "data-route-net", "10.7.1.0/24"); !strings.Contains(r, `action="/vpn64/cloud/local"`) || !strings.Contains(r, `name="on" value="0"`) || !strings.Contains(r, "von selbst") {
		t.Fatalf("Zeile des anderen Gateways: %s", r)
	}
	if r := tableRow(t, body, "data-route-net", "10.7.0.0/24"); strings.Contains(r, "<form") || !strings.Contains(r, `data-route-hop><span class="text-body-secondary">direkt</span>`) {
		t.Fatalf("eigenes Gateway abschaltbar bzw. nicht direkt: %s", r)
	}
	// der Weg zum anderen Gateway fuehrt ueber das eigene, nicht ueber dessen eigene Adresse
	if r := tableRow(t, body, "data-route-net", "10.7.1.0/24"); !strings.Contains(r, `data-route-hop><span class="font-monospace">10.7.0.1</span>`) || strings.Contains(r, "10.7.1.1") {
		t.Fatalf("naechster Halt zum anderen Gateway: %s", r)
	}
	if r := tableRow(t, body, "data-route-net", "fd64:1::/64"); !strings.Contains(r, `data-route-hop><span class="font-monospace">fd64::1</span>`) {
		t.Fatalf("naechster Halt mit IPv6: %s", r)
	}
	w.page("/vpn64/cloud", `name="allowed" value="10.7.0.0/24, fd64::/64, 192.168.178.0/24, 10.7.1.0/24, fd64:1::/64"`)
	w.post("/vpn64/cloud/local", url.Values{"network": {"10.7.1.0/24"}, "on": {"0"}})
	idle()
	w.page("/vpn64/routing", `data-route-net="10.7.1.0/24" data-route-state="off"`)
	if code, b := w.json("GET", "/api/vpn64/uplink/networks", ""); code != http.StatusOK || !strings.Contains(b, `"local":"off","network":"10.7.1.0/24"`) || !strings.Contains(b, `"local":"on","network":"fd64:1::/64"`) {
		t.Fatalf("API: %d %s", code, b)
	}
	if code, b := w.json("PUT", "/api/vpn64/uplink/networks", `{"network":"10.7.1.0/24","enabled":true}`); code != http.StatusOK || !strings.Contains(b, `"local":"on","network":"10.7.1.0/24"`) {
		t.Fatalf("API an: %d %s", code, b)
	}
	if code, b := w.json("GET", "/api/vpn64/routing", ""); code != http.StatusOK || strings.Count(b, `"kind":"gateway"`) != 4 || strings.Count(b, `"next_hop":"10.7.0.1"`) != 1 || !strings.Contains(b, `"direct":true`) || !strings.Contains(b, `"via":"Buero"`) {
		t.Fatalf("API Routing: %d %s", code, b)
	}
}

// TestDriftOvertaken: Wer trennt, waehrend der Abgleich noch bei ipv64 liest, bekommt danach keinen Auftrag mehr fuer die
// getrennte Verbindung (er scheiterte mit "Peer not found" und blieb stehen).
func TestDriftOvertaken(t *testing.T) {
	c := cloudModule(t)
	ctx := context.Background()
	m := c.m
	if _, err := m.UplinkConnect(ctx, "admin", UplinkInput{NewRouter: "Zuhause", NodeName: "pi"}); err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	c.settle()
	before, err := m.st.LastJob(ctx)
	if err != nil || before == 0 {
		t.Fatalf("juengster Auftrag: %d %v", before, err)
	}
	if _, err := m.UplinkDisconnect(ctx, "admin"); err != nil { // mitten im Abgleich
		t.Fatal(err)
	}
	if err := m.enqueueDrift(ctx, before, "uplink_sync", UplinkName, step("uplink.sync", "router", "r", "gateway", "g", "peer", "p")); err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	jobs, _ := m.st.Jobs(ctx, 10)
	for _, j := range jobs {
		if j.State != JobDone || (j.Kind == "uplink_sync" && j.ID > before) {
			t.Fatalf("ueberholter Auftrag: %+v", j)
		}
	}
	// ohne neuen Auftrag dazwischen kommt er an
	last, _ := m.st.LastJob(ctx)
	if err := m.enqueueDrift(ctx, last, "peers_follow", "x", step("peer.allowed", "peer", "p", "networks", "")); err != nil {
		t.Fatal(err)
	}
	if now, _ := m.st.LastJob(ctx); now == last {
		t.Fatal("Auftrag fehlt")
	}
}
