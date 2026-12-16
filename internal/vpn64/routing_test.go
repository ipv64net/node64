package vpn64

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/ipv64api/crfake"
)

// tableRow liefert die Zeile zu einem Netz: attr ist das Kennzeichen der Tabelle ("data-route-net" in der
// Routing-Tabelle der Node, "data-cr-route" in der des CloudRouters).
func tableRow(t *testing.T, body, attr, net string) string {
	t.Helper()
	i := strings.Index(body, attr+`="`+net+`"`)
	if i < 0 {
		t.Fatalf("Zeile %s=%s fehlt", attr, net)
	}
	i = strings.LastIndex(body[:i], "<tr")
	return body[i : i+strings.Index(body[i:], "</tr>")]
}

// TestDeviceRoutes: eine Route zu einem Geraet an einem VPN-Server - der Server nimmt das Netz dahinter an und schickt
// es durch dessen Tunnel; fuer Verkehr von dort gilt die Auswahl des Geraets.
func TestDeviceRoutes(t *testing.T) {
	m, eng := testModule(t)
	ctx := context.Background()
	if err := m.SetEndpoint(ctx, "vpn.example.org"); err != nil {
		t.Fatal(err)
	}
	s, _ := m.Suggest(ctx)
	s.Name = "Familie"
	s, err := m.SaveServer(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	d, err := m.AddDevice(ctx, Device{Server: s.UID, Name: "Router Ferienhaus", Access: AccessHome, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	other, _ := m.AddDevice(ctx, Device{Server: s.UID, Name: "Handy", Access: AccessSites, Enabled: true})

	if _, p, err := m.AddDeviceRoute(ctx, d.UID, "192.168.100.7/24"); err != nil || p != pfx("192.168.100.0/24") {
		t.Fatalf("Route: %v %v", p, err)
	}
	if got := peerAllowed(eng, d.PublicKey); got != "10.8.0.2/32, 192.168.100.0/24, "+strings.Replace(s.Net6.String(), "::/64", "::2/128", 1) {
		t.Fatalf("AllowedIPs des Geraets am Server: %s", got)
	}
	// Verkehr aus dem Netz hinter dem Geraet: wie das Geraet selbst (Heimnetz), nicht ins Internet
	if !hasRuleOn(eng, s.IfName(), ChainForward, "192.168.100.0/24", "192.168.178.0/24", VerdictAccept) || !hasRuleOn(eng, s.IfName(), ChainForward, "192.168.100.0/24", "10.8.0.0/24", VerdictAccept) {
		t.Fatal("Regeln fuer das Netz hinter dem Geraet fehlen")
	}
	// ein Geraet mit "Heimnetz und Netze am CloudRouter" erreicht das Netz, seine Konfiguration enthaelt es
	a4, _ := s.DeviceAddrs(other)
	if !hasRuleOn(eng, s.IfName(), ChainForward, a4.String(), "192.168.100.0/24", VerdictAccept) {
		t.Fatal("anderes Geraet erreicht das Netz nicht")
	}
	if conf, _, err := m.DeviceConfig(ctx, other.UID); err != nil || !strings.Contains(conf, "192.168.100.0/24") {
		t.Fatalf("Konfiguration des anderen Geraets: %v\n%s", err, conf)
	}
	rows, err := m.RoutingTable(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rows {
		e := r.Kind + " " + r.Net.String() + " " + r.Via + " " + r.State
		if r.Direct {
			e += " direkt"
		}
		if r.Hop.IsValid() {
			e += " " + r.Hop.String()
		}
		got = append(got, e)
	}
	want := "home 192.168.178.0/24  on direkt|vpn 10.8.0.0/24 Familie on direkt|vpn " + s.Net6.String() + " Familie on direkt|device 192.168.100.0/24 Router Ferienhaus on " + "10.8.0.2"
	if strings.Join(got, "|") != want {
		t.Fatalf("Routing-Tabelle: %v", got)
	}
	// die Route braucht der Router zu Hause auch
	routes, _ := m.RouterRoutes(ctx)
	if len(routes) != 1 || routes[0].Net != pfx("192.168.100.0/24") {
		t.Fatalf("Routen fuer den Router: %+v", routes)
	}

	// nicht: eigene Netze, die Standardroute, ein schon vergebenes Netz, ein Geraet nur ueber den CloudRouter
	for net, wantErr := range map[string]error{"192.168.178.0/25": ErrLocalOwn, "10.8.0.128/25": ErrLocalOwn, "0.0.0.0/0": ErrRouteDest, "quatsch": ErrRouteDest, "192.168.100.128/25": ErrRouteDup} {
		if _, _, err := m.AddDeviceRoute(ctx, other.UID, net); err != wantErr {
			t.Errorf("%s: %v", net, err)
		}
	}
	if _, _, err := m.AddDeviceRoute(ctx, "gibtsnicht", "192.168.101.0/24"); err != ErrNotFound {
		t.Fatalf("unbekanntes Geraet: %v", err)
	}
	// ausgeschaltetes Geraet: die Route ruht
	d.Enabled = false
	if _, err := m.UpdateDevice(ctx, d); err != nil {
		t.Fatal(err)
	}
	rows, _ = m.RoutingTable(ctx)
	if last := rows[len(rows)-1]; last.Kind != RouteDevice || last.State != LocalOff {
		t.Fatalf("Route eines ausgeschalteten Geraets: %+v", last)
	}
	d.Enabled = true
	if _, err := m.UpdateDevice(ctx, d); err != nil {
		t.Fatal(err)
	}
	// entfernen
	if _, err := m.RemoveDeviceRoute(ctx, d.UID, "192.168.100.0/24"); err != nil {
		t.Fatal(err)
	}
	if got := peerAllowed(eng, d.PublicKey); strings.Contains(got, "192.168.100.0/24") {
		t.Fatalf("AllowedIPs nach dem Entfernen: %s", got)
	}
	if _, err := m.RemoveDeviceRoute(ctx, d.UID, "192.168.100.0/24"); err != ErrNotFound {
		t.Fatalf("zweimal entfernen: %v", err)
	}
}

// TestRoutingPage: der Reiter Routing ueber den echten Webserver - Routing-Tabelle der Node (Geraet, Cloud-Verbindung,
// Peers am CloudRouter), Routen des CloudRouters samt Melden von Hand, Routen im Router zu Hause, Uebersicht.
func TestRoutingPage(t *testing.T) {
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
	fresh := func() {
		t.Helper()
		wait()
		m.Cloud(ctx, true)
	}
	// ohne alles: der Reiter erklaert, was fehlt; den Reiter Standorte gibt es nicht mehr
	body := w.page("/vpn64/routing", `href="/vpn64/routing"><i class="bi bi-signpost-split"></i> Routing`, `id="vpn64-routing"`, "Routing-Tabelle dieser Node64", `data-route-kind="home"`,
		"Heimnetz – von Node64 ermittelt", `<option value="home">Heimnetz – liegt hinter dieser Node64</option>`, "braucht es ein Gerät an einem VPN-Server")
	if strings.Contains(body, `id="vpn64-home-routes"`) || strings.Contains(body, "/vpn64/sites") {
		t.Fatal("Routen fuer den Router ohne Anlass bzw. Reiter Standorte")
	}
	if resp, _ := w.do("GET", "/vpn64/sites", nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("Reiter Standorte: %d", resp.StatusCode)
	}

	// VPN-Server und Geraet: Route zu einem Geraet ueber das Formular
	w.post("/vpn64/servers", url.Values{"name": {"Familie"}, "node_endpoint": {"vpn.example.org"}})
	w.page("/vpn64/servers", `<option value="sites"`, "Heimnetz und Netze am CloudRouter")
	servers, _ := m.st.Servers(ctx)
	dev, err := m.AddDevice(ctx, Device{Server: servers[0].UID, Name: "Router Ferienhaus", Access: AccessHome, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	w.page("/vpn64/routing", `data-route-kind="vpn" data-route-net="10.8.0.0/24"`, "VPN-Server „Familie“", `<option value="dev:`+dev.UID+`">Router Ferienhaus (10.8.0.2) · Familie</option>`, "Gerät an einem VPN-Server")
	if loc := w.post("/vpn64/routing/add", url.Values{"network": {"192.168.100.0/24"}, "via": {"dev:" + dev.UID}}); loc != routingPath+"#vpn64-routing" {
		t.Fatalf("Route zum Geraet: %s", loc)
	}
	body = w.page("/vpn64/routing", "Route nach 192.168.100.0/24 gesetzt: über Router Ferienhaus", `data-route-kind="device" data-route-net="192.168.100.0/24" data-route-state="on"`,
		`id="vpn64-home-routes"`, `data-route="192.168.100.0/24"`)
	if r := tableRow(t, body, "data-route-net", "192.168.100.0/24"); !strings.Contains(r, "Router Ferienhaus") || !strings.Contains(r, "von Hand") || !strings.Contains(r, `action="/vpn64/routing/delete"`) ||
		!strings.Contains(r, `name="kind" value="device"`) || !strings.Contains(r, "aktiv") {
		t.Fatalf("Zeile der Route zum Geraet: %s", r)
	}
	// Uebersicht: am Geraet steht, welches Netz zu ihm fliesst
	w.page("/vpn64", `id="vpn64-n-`+dev.UID+`"`, `<i class="bi bi-signpost-2"></i> 192.168.100.0/24</span>`, `href="/vpn64/routing"`)
	w.post("/vpn64/routing/add", url.Values{"network": {"192.168.178.0/25"}, "via": {"dev:" + dev.UID}})
	w.page("/vpn64/routing", "alert-danger", "gehört dieser Node64")
	w.post("/vpn64/routing/add", url.Values{"network": {"192.168.101.0/24"}, "via": {"quatsch"}})
	w.page("/vpn64/routing", "alert-danger")
	w.post("/vpn64/routing/add", url.Values{"network": {"192.168.101.0/24"}, "via": {"cloud"}})
	w.page("/vpn64/routing", "alert-danger", "keine Cloud-Verbindung")

	// Cloud-Verbindung: Knopf und Dialog im Reiter CloudRouter64, die Routen stehen im Reiter Routing
	body = w.page("/vpn64/cloud", `id="vpn64-up-btn"`, "Node64 verbinden", `class="modal fade" id="vpn64-uplink"`, `class="modal fade" id="vpn64-cloud-new"`)
	if strings.Contains(body, `<div class="card mb-3" id="vpn64-uplink"`) {
		t.Fatal("Karte der Cloud-Verbindung noch auf der Seite")
	}
	w.post("/vpn64/cloud/uplink", url.Values{"gateway": {""}, "name": {"Zuhause"}})
	wait()
	up, ok, _ := m.Uplink(ctx)
	if !ok {
		t.Fatal("keine Cloud-Verbindung")
	}
	m.Cloud(ctx, true)
	body = w.page("/vpn64/cloud", `id="vpn64-up-btn-dot"`, `id="vpn64-cr-routes-`+up.Router+`"`, `href="/vpn64/routing#rt-`+up.Router+`"`, `id="vpn64-up-nat"`)
	if strings.Contains(body, "OSPF Area") || strings.Contains(body, "/forwards") || strings.Contains(body, `id="vpn64-rt-`+up.Router+`"`) {
		t.Fatal("OSPF, Portmapping oder die Routen-Tabelle noch im Reiter CloudRouter64")
	}
	// Routing: das Netz des Gateways in der Tabelle der Node, die gemeldeten Netze in der des CloudRouters
	body = w.page("/vpn64/routing", `data-route-kind="gateway" data-route-net="10.7.0.0/24"`, "Cloud-Verbindung – Netz des Gateways", `>Gateway</th><th>Über</th>`, `id="rt-`+up.Router+`"`, "Routen am CloudRouter64 „Zuhause“",
		`data-cr-route="192.168.178.0/24" data-local="self"`, `data-cr-route="0.0.0.0/0" data-local=""`, `data-route="10.7.0.0/24"`, "– diese Node64</option>", `<option value="cloud">`)
	if r := tableRow(t, body, "data-cr-route", "192.168.178.0/24"); !strings.Contains(r, "diese Node64") || strings.Contains(r, "/delete") || strings.Contains(r, "/off") || strings.Contains(r, "von Hand") {
		t.Fatalf("von selbst gemeldetes Netz: %s", r)
	}
	// Uebersicht: an der Cloud-Verbindung steht, was die Node meldet
	w.page("/vpn64", `<i class="bi bi-megaphone"></i> 10.8.0.0/24 &#43;`)

	// ein Peer am CloudRouter mit Netzen dahinter: privat von selbst, oeffentlich nach Bestaetigung, eigenes nie
	other, _ := c.key.c.CreatePeer(ctx, crfake.Key, up.Gateway, "Laptop Eltern")
	c.siteRoute(up.Router, other.ID, "10.7.0.3", "192.168.50.0/24")
	c.siteRoute(up.Router, other.ID, "10.7.0.3", "8.8.8.0/24")
	c.siteRoute(up.Router, other.ID, "10.7.0.3", "10.8.0.0/16")
	m.Cloud(ctx, true)
	m.uplinkDrift(ctx)
	fresh()
	body = w.page("/vpn64/routing", `data-route-kind="peer" data-route-net="192.168.50.0/24" data-route-state="on"`, `data-route-kind="peer" data-route-net="8.8.8.0/24" data-route-state="confirm"`,
		`data-route-kind="peer" data-route-net="10.8.0.0/16" data-route-state="rejected"`, "Cloud-Verbindung › Laptop Eltern", `<option value="peer:`+other.ID+`">`)
	if r := tableRow(t, body, "data-route-net", "192.168.50.0/24"); !strings.Contains(r, `name="on" value="0"`) || !strings.Contains(r, "von selbst") ||
		!strings.Contains(r, `data-route-hop><span class="font-monospace">10.7.0.1</span></td>`) || !strings.Contains(r, `<span class="text-body-secondary font-monospace">`+bare(other.IPv4)+`</span>`) {
		t.Fatalf("privates Netz: %s", r)
	}
	if r := tableRow(t, body, "data-route-net", "8.8.8.0/24"); !strings.Contains(r, "Trotzdem routen") || !strings.Contains(r, `name="confirm" value="1"`) {
		t.Fatalf("oeffentliches Netz: %s", r)
	}
	if r := tableRow(t, body, "data-route-net", "10.8.0.0/16"); !strings.Contains(r, "gehört dieser Node") || strings.Contains(r, "<form") {
		t.Fatalf("eigenes Netz: %s", r)
	}
	if allowed := c.uplinkAllowed(); !strings.Contains(allowed, "192.168.50.0/24") || strings.Contains(allowed, "8.8.8.0/24") {
		t.Fatalf("Cloud-Verbindung: %s", allowed)
	}
	if strings.Contains(body, `data-route="8.8.8.0/24"`) || !strings.Contains(body, `data-route="192.168.50.0/24"`) {
		t.Fatal("Liste fuer den Router: unbestaetigtes Netz drin bzw. angenommenes fehlt")
	}
	// Uebersicht: am Peer stehen die Netze dahinter
	w.page("/vpn64", `id="vpn64-c-`+other.ID+`"`, `<i class="bi bi-signpost-2"></i> 192.168.50.0/24 &#43;2</span>`, `href="/vpn64/cloud/peers/`+other.ID+`"`)

	// bestaetigen, ab- und anschalten
	if loc := w.post("/vpn64/cloud/local", url.Values{"network": {"8.8.8.0/24"}, "on": {"1"}, "confirm": {"1"}}); loc != routingPath+"#vpn64-routing" {
		t.Fatalf("bestaetigen: %s", loc)
	}
	fresh()
	w.page("/vpn64/routing", "routet jetzt nach 8.8.8.0/24", `data-route-net="8.8.8.0/24" data-route-state="on"`, `data-route="8.8.8.0/24"`)
	w.post("/vpn64/cloud/local", url.Values{"network": {"192.168.50.0/24"}, "on": {"0"}})
	fresh()
	body = w.page("/vpn64/routing", "routet nicht mehr nach 192.168.50.0/24", `data-route-net="192.168.50.0/24" data-route-state="off"`)
	if r := tableRow(t, body, "data-route-net", "192.168.50.0/24"); !strings.Contains(r, `name="on" value="1"`) || strings.Contains(body, `data-route="192.168.50.0/24"`) {
		t.Fatalf("abgeschaltete Route: %s", r)
	}
	if allowed := c.uplinkAllowed(); strings.Contains(allowed, "192.168.50.0/24") || !strings.Contains(allowed, "8.8.8.0/24") {
		t.Fatalf("Cloud-Verbindung nach dem Abschalten: %s", allowed)
	}
	w.post("/vpn64/cloud/local", url.Values{"network": {"192.168.50.0/24"}, "on": {"1"}})
	fresh()

	// Route ueber einen Peer am CloudRouter aus dem Reiter Routing: legt die Route am CloudRouter an, die Node zieht nach
	w.post("/vpn64/routing/add", url.Values{"network": {"192.168.51.0/24"}, "via": {"peer:" + other.ID}})
	fresh()
	m.uplinkDrift(ctx)
	fresh()
	w.page("/vpn64/routing", `data-cr-route="192.168.51.0/24"`, `data-route-kind="peer" data-route-net="192.168.51.0/24" data-route-state="on"`)

	// Route in die Cloud-Verbindung ohne Route am CloudRouter: gesetzt, mit Hinweis; mit Route verschwindet der Hinweis
	w.post("/vpn64/routing/add", url.Values{"network": {"172.20.5.7/24"}, "via": {"cloud"}})
	fresh()
	body = w.page("/vpn64/routing", "Route nach 172.20.5.0/24 gesetzt: über Cloud-Verbindung", `data-route-kind="cloud" data-route-net="172.20.5.0/24" data-route-state="on"`, `data-route="172.20.5.0/24"`)
	if r := tableRow(t, body, "data-route-net", "172.20.5.0/24"); !strings.Contains(r, "am CloudRouter fehlt die Route zu einem Peer") || !strings.Contains(r, "von Hand") || !strings.Contains(r, `name="kind" value="cloud"`) {
		t.Fatalf("Route in die Cloud-Verbindung: %s", r)
	}
	if !strings.Contains(c.uplinkAllowed(), "172.20.5.0/24") || !c.hasRule(ChainForward, "172.20.5.0/24", "192.168.178.0/24", VerdictAccept) {
		t.Fatal("Route in die Cloud-Verbindung fehlt im Kernel")
	}
	c.siteRoute(up.Router, other.ID, "10.7.0.3", "172.20.0.0/16")
	m.Cloud(ctx, true)
	m.uplinkDrift(ctx)
	fresh()
	if r := tableRow(t, w.page("/vpn64/routing"), "data-route-net", "172.20.5.0/24"); strings.Contains(r, "am CloudRouter fehlt die Route") {
		t.Fatalf("Hinweis trotz Route am CloudRouter: %s", r)
	}
	w.post("/vpn64/routing/add", url.Values{"network": {"0.0.0.0/0"}, "via": {"cloud"}})
	w.page("/vpn64/routing", "alert-danger", "Das Ziel muss ein Netz sein")
	w.post("/vpn64/routing/delete", url.Values{"kind": {"cloud"}, "network": {"172.20.5.0/24"}})
	fresh()
	if body = w.page("/vpn64/routing", "Route nach 172.20.5.0/24 entfernt"); strings.Contains(body, `data-route-kind="cloud"`) {
		t.Fatal("entfernte Route steht noch da")
	}
	w.post("/vpn64/routing/delete", url.Values{"kind": {"cloud"}, "network": {"172.20.5.0/24"}})
	w.page("/vpn64/routing", "alert-danger", "Nicht gefunden")

	// Netz von Hand am CloudRouter melden (Peer = diese Node): die Route bleibt beim naechsten Abgleich stehen
	if loc := w.post("/vpn64/cloud/routers/"+up.Router+"/routes", url.Values{"destination": {"192.168.99.7/24"}, "peer": {up.Peer}}); loc != routingPath+"#rt-"+up.Router {
		t.Fatalf("melden: %s", loc)
	}
	fresh()
	m.uplinkDrift(ctx)
	fresh()
	body = w.page("/vpn64/routing", "meldet 192.168.99.0/24 jetzt am CloudRouter", `data-cr-route="192.168.99.0/24" data-local="self"`)
	if r := tableRow(t, body, "data-cr-route", "192.168.99.0/24"); !strings.Contains(r, "von Hand") || !strings.Contains(r, "/delete") || strings.Contains(r, "/off") {
		t.Fatalf("von Hand gemeldetes Netz: %s", r)
	}
	if st, _, _ := m.Uplink(ctx); !strings.Contains(joinPrefixes(st.Routes), "192.168.99.0/24") || len(st.Missing) != 0 {
		t.Fatalf("gemeldet: %s, fehlt %v", joinPrefixes(st.Routes), st.Missing)
	}
	if !c.hasRule(ChainForward, "10.7.0.0/24", "192.168.99.0/24", VerdictAccept) {
		t.Fatal("Verkehr aus der Cloud-Verbindung kommt nicht zum gemeldeten Netz")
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
	w.page("/vpn64/routing", "alert-danger", "meldet Node64 von selbst")
	w.post("/vpn64/cloud/routers/"+up.Router+"/routes", url.Values{"destination": {"192.168.50.128/25"}, "peer": {up.Peer}})
	w.page("/vpn64/routing", "alert-danger", "Zu diesem Ziel gibt es schon eine Route")
	w.post("/vpn64/cloud/routers/"+up.Router+"/routes/"+strconv.FormatInt(manID, 10)+"/delete", url.Values{})
	fresh()
	if body = w.page("/vpn64/routing", "meldet 192.168.99.0/24 nicht mehr"); strings.Contains(body, `data-cr-route="192.168.99.0/24"`) {
		t.Fatal("zurueckgenommenes Netz steht noch am CloudRouter")
	}

	// die Route zum Geraet entfernen; API
	w.post("/vpn64/routing/delete", url.Values{"kind": {"device"}, "uid": {dev.UID}, "network": {"192.168.100.0/24"}})
	if body = w.page("/vpn64/routing", "Route nach 192.168.100.0/24 entfernt"); strings.Contains(body, `data-route-kind="device"`) {
		t.Fatal("entfernte Route zum Geraet steht noch da")
	}
	_, body = w.do("GET", "/api/vpn64/uplink/networks", nil)
	for _, want := range []string{`"known":true`, `"peer":"` + other.ID + `"`, `"network":"192.168.50.0/24"`, `"local":"on"`, `"local":"self"`, `"local":"rejected"`, `"reason":"own"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("API ohne %s: %s", want, body)
		}
	}
	_, body = w.do("GET", "/api/vpn64/routing", nil)
	for _, want := range []string{`"kind":"home"`, `"kind":"vpn"`, `"kind":"gateway"`, `"kind":"peer"`, `"network":"192.168.50.0/24"`, `"via":"Laptop Eltern"`, `"state":"on"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("API Routing ohne %s: %s", want, body)
		}
	}

	// trennen: Auswahl und Routen von Hand gehen mit; neu verbinden, waehrend ein anderer Peer 10.8.0.0/16 meldet
	if _, err := m.AddLocalRoute(ctx, "172.30.0.0/16"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AddAnnounce(ctx, "192.168.98.0/24"); err != nil {
		t.Fatal(err)
	}
	wait()
	w.post("/vpn64/cloud/uplink/disconnect", url.Values{})
	fresh()
	w.post("/vpn64/cloud/uplink", url.Values{"gateway": {up.Gateway}})
	fresh()
	w.page("/vpn64/cloud", "10.8.0.0/24", "meldet schon ein anderer Peer")
	if sel := m.siteSel(ctx); len(sel.Off) != 0 || len(sel.OK) != 0 || len(sel.OffNet) != 0 || len(sel.Manual) != 0 || len(sel.Announce) != 0 {
		t.Fatalf("Auswahl ueberlebt das Trennen: %+v", sel)
	}
}

// TestUplinkAdopt: "dieser Peer ist diese Node64" - einen vorhandenen Peer als Cloud-Verbindung uebernehmen; Knoepfe am
// Peer, am Gateway und im Kopf der anderen Reiter; Portmapping durchlassen.
func TestUplinkAdopt(t *testing.T) {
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
	w.post("/vpn64/servers", url.Values{"name": {"Familie"}, "node_endpoint": {"vpn.example.org"}})
	// ein CloudRouter mit einem Peer, hinter dem bisher ein Netz lag
	w.post("/vpn64/cloud/routers", url.Values{"name": {"Zuhause"}})
	wait()
	cr := m.CloudPeek(ctx).Routers[0]
	gw := cr.Gateways[0]
	buero, err := c.key.c.CreatePeer(ctx, crfake.Key, gw.ID, "Peer Buero")
	if err != nil {
		t.Fatal(err)
	}
	c.siteRoute(cr.ID, buero.ID, "10.7.0.3", "192.168.77.0/24")
	m.Cloud(ctx, true)

	// der Einstieg: im Kopf der anderen Reiter, am Gateway und an jedem Peer
	w.page("/vpn64/servers", `id="vpn64-connect-btn"`, `href="/vpn64/cloud#vpn64-uplink"`, "Mit CloudRouter64 verbinden")
	w.page("/vpn64", `id="vpn64-connect-btn"`)
	body := w.page("/vpn64/cloud", `name="gateway" value="`+gw.ID+`"`, "Node64 verbinden", `name="peer" value="`+buero.ID+`"`, "Das ist diese Node64", "als Peer „Peer Buero“ verbinden")
	if strings.Count(body, "Das ist diese Node64") != 2 { // der mitgelieferte Peer und der neue
		t.Fatalf("Knopf an den Peers: %d", strings.Count(body, "Das ist diese Node64"))
	}
	w.post("/vpn64/cloud/uplink", url.Values{"peer": {"gibtsnicht"}})
	w.page("/vpn64/cloud", "alert-danger")

	// uebernehmen: der Peer behaelt seinen Namen und wird zum Peer der Node; seine fremde Route geht, die Netze der Node kommen
	if loc := w.post("/vpn64/cloud/uplink", url.Values{"peer": {buero.ID}}); loc != cloudPath {
		t.Fatalf("uebernehmen: %s", loc)
	}
	wait()
	up, ok, _ := m.Uplink(ctx)
	if !ok || up.Peer != buero.ID || up.Gateway != gw.ID || up.Router != cr.ID || !up.Running {
		t.Fatalf("Cloud-Verbindung: %+v", up)
	}
	m.uplinkDrift(ctx)
	wait()
	var routes []string
	for _, rt := range m.CloudPeek(ctx).Router(cr.ID).Routes {
		if rt.Peer == buero.ID {
			routes = append(routes, rt.Destination)
		}
	}
	if got := strings.Join(routes, " "); strings.Contains(got, "192.168.77.0/24") || !strings.Contains(got, "192.168.178.0/24") || !strings.Contains(got, "10.8.0.0/24") {
		t.Fatalf("Routen zum uebernommenen Peer: %s", got)
	}
	if _, _, p := m.CloudPeek(ctx).Peer(buero.ID); p == nil || p.Name != "Peer Buero" || !p.SiteToSite {
		t.Fatalf("Peer nach dem Uebernehmen: %+v", p)
	}
	body = w.page("/vpn64/cloud", "Peer Buero", "diese Node64", `id="vpn64-up-btn-dot"`, `action="/vpn64/cloud/uplink/disconnect"`, `id="vpn64-up-portmap"`, "Portmapping durchlassen", "zu dieser Node64 (10.7.0.3)")
	if strings.Contains(body, "Das ist diese Node64") || strings.Contains(body, `name="gateway" value="`+gw.ID+`"`) || strings.Contains(body, `/vpn64/cloud/peers/`+buero.ID+`/do/delete`) {
		t.Fatal("Knoepfe zum Verbinden trotz Verbindung bzw. Loeschen am eigenen Peer")
	}
	body = w.page("/vpn64/servers", `id="vpn64-up-link"`, "Cloud-Verbindung")
	if strings.Contains(body, `id="vpn64-connect-btn"`) {
		t.Fatal("Knopf zum Verbinden trotz Verbindung")
	}

	// Portmapping: ohne Schalter verwirft Node64 Verkehr mit der Adresse des Gateways, mit Schalter nicht
	if !c.hasRule(ChainInput, "10.7.0.1/32", "", VerdictDrop) || !c.hasRule(ChainForward, "10.7.0.1/32", "", VerdictDrop) {
		t.Fatal("ohne Schalter fehlt die Sperre fuer die Adresse des Gateways")
	}
	w.post("/vpn64/cloud/uplink/nat", url.Values{"nat": {"1"}, "portmap": {"1"}})
	if c.hasRule(ChainInput, "10.7.0.1/32", "", VerdictDrop) || c.hasRule(ChainForward, "10.7.0.1/32", "", VerdictDrop) || !c.hasRule(ChainInput, "10.7.0.0/24", "", VerdictAccept) {
		t.Fatal("mit Schalter: Sperre steht noch bzw. Freigabe fehlt")
	}
	w.page("/vpn64/cloud", `name="portmap" value="1" checked`, `name="nat" value="1" checked`)
	w.post("/vpn64/cloud/uplink/nat", url.Values{"nat": {"1"}})
	if !c.hasRule(ChainInput, "10.7.0.1/32", "", VerdictDrop) {
		t.Fatal("Schalter aus: Sperre fehlt")
	}

	// trennen: der Schalter geht mit; am Gateway verbinden legt einen eigenen Peer an
	w.post("/vpn64/cloud/uplink/nat", url.Values{"nat": {"1"}, "portmap": {"1"}})
	w.post("/vpn64/cloud/uplink/disconnect", url.Values{})
	wait()
	if m.UplinkPortmap(ctx) {
		t.Fatal("Schalter ueberlebt das Trennen")
	}
	if loc := w.post("/vpn64/cloud/uplink", url.Values{"gateway": {gw.ID}}); loc != cloudPath {
		t.Fatalf("am Gateway verbinden: %s", loc)
	}
	wait()
	if up, ok, _ = m.Uplink(ctx); !ok || up.Gateway != gw.ID || up.Peer == buero.ID || up.Peer == "" {
		t.Fatalf("Cloud-Verbindung am Gateway: %+v", up)
	}
}
