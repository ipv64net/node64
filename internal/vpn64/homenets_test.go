package vpn64

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

// TestHomeNets: ermittelte und eingetragene Heimnetze - dazunehmen, herausnehmen, wieder ermitteln.
func TestHomeNets(t *testing.T) {
	m, _ := testModule(t)
	ctx := context.Background()
	check := func(what, want string, auto bool, stored string) {
		t.Helper()
		n := m.Nets(ctx)
		if joinPrefixes(n.Home) != want || n.Detected != auto || m.core.SettingOr(ctx, setHome, "") != stored {
			t.Fatalf("%s: %q auto=%v gespeichert %q", what, joinPrefixes(n.Home), n.Detected, m.core.SettingOr(ctx, setHome, ""))
		}
	}
	add := func(net string, want error) {
		t.Helper()
		if _, err := m.AddHomeNet(ctx, net); !errors.Is(err, want) {
			t.Fatalf("%s: %v, erwartet %v", net, err, want)
		}
	}
	srv, err := m.SaveServer(ctx, func() Server { s, _ := m.Suggest(ctx); s.Name = "Familie"; return s }())
	if err != nil {
		t.Fatal(err)
	}
	if err := m.SetEndpoint(ctx, "zuhause.home64.de"); err != nil {
		t.Fatal(err)
	}
	d, err := m.AddDevice(ctx, Device{Server: srv.UID, Name: "Handy", Enabled: true, Access: AccessHome})
	if err != nil {
		t.Fatal(err)
	}
	check("Anfang", "192.168.178.0/24", true, "")

	add("192.168.20.7/24", nil) // Adresse statt Netz: wird zum Netz
	check("eingetragen", "192.168.178.0/24, 192.168.20.0/24", true, "auto, 192.168.20.0/24")
	conf, _, _ := m.DeviceConfig(ctx, d.UID) // das Geraet bekommt beide
	if got := confAllowed(t, conf); !strings.Contains(got, "192.168.178.0/24") || !strings.Contains(got, "192.168.20.0/24") {
		t.Fatalf("Geraet: %s", got)
	}
	add("192.168.20.0/24", ErrHomeKnown)
	add("192.168.178.0/25", ErrHomeKnown) // liegt schon im ermittelten
	add("10.8.0.0/16", ErrRouteDup)       // VPN-Netz
	add("0.0.0.0/0", ErrRouteDest)
	add("netz", ErrRouteDest)
	if err := m.RemoveHomeNet(ctx, "192.168.99.0/24"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unbekanntes Netz: %v", err)
	}

	// Tabelle: ermitteltes und eingetragenes auseinanderhalten; beide lassen sich herausnehmen
	rows, _ := m.RoutingTable(ctx)
	kinds := map[string]RouteRow{}
	for _, r := range rows {
		kinds[r.Net.String()] = r
	}
	if r := kinds["192.168.178.0/24"]; r.Kind != RouteHome || r.Manual || !r.Drop {
		t.Fatalf("ermitteltes Heimnetz: %+v", r)
	}
	if r := kinds["192.168.20.0/24"]; r.Kind != RouteHome || !r.Manual || !r.Drop || r.Direct {
		t.Fatalf("eingetragenes Heimnetz: %+v", r)
	}
	// der naechste Halt dorthin: was der Kernel sagt, sonst der Router; liegt das Netz an, gibt es keinen
	base := m.hostNets
	m.hostNets = func() HostNets { h := base(); h.Gateway = netip.MustParseAddr("192.168.178.1"); return h }
	hop := func(want string, direct bool) {
		t.Helper()
		rows, _ := m.RoutingTable(ctx)
		for _, r := range rows {
			if r.Net.String() == "192.168.20.0/24" && (r.Hop.IsValid() != (want != "") || (want != "" && r.Hop.String() != want) || r.Direct != direct) {
				t.Fatalf("Weg zum eingetragenen Heimnetz: %+v", r)
			}
		}
	}
	hop("192.168.178.1", false)
	m.homeHop = func(netip.Prefix) (netip.Addr, bool) { return netip.MustParseAddr("192.168.178.7"), true }
	hop("192.168.178.7", false)
	m.homeHop = func(netip.Prefix) (netip.Addr, bool) { return netip.Addr{}, true }
	hop("", true)
	m.hostNets = base

	// ermitteltes abwaehlen: nur noch das eingetragene, und wieder zurueck
	if err := m.RemoveHomeNet(ctx, "192.168.178.0/24"); err != nil {
		t.Fatal(err)
	}
	check("ermitteltes heraus", "192.168.20.0/24", false, "192.168.20.0/24")
	if err := m.AutoHomeNets(ctx); err != nil {
		t.Fatal(err)
	}
	check("wieder ermitteln", "192.168.178.0/24, 192.168.20.0/24", true, "auto, 192.168.20.0/24")
	if err := m.RemoveHomeNet(ctx, "192.168.20.0/24"); err != nil {
		t.Fatal(err)
	}
	check("eingetragenes heraus", "192.168.178.0/24", true, "")
	if err := m.RemoveHomeNet(ctx, "192.168.178.0/24"); !errors.Is(err, ErrHomeLast) {
		t.Fatalf("einziges Heimnetz: %v", err)
	}

	// feste Liste von frueher: das letzte heraus = wieder ermitteln; das ermittelte steht danach nicht doppelt da
	if err := m.SetHomeNets(ctx, "192.168.178.0/24"); err != nil {
		t.Fatal(err)
	}
	check("feste Liste", "192.168.178.0/24", false, "192.168.178.0/24")
	if err := m.AutoHomeNets(ctx); err != nil {
		t.Fatal(err)
	}
	check("feste Liste aufgeloest", "192.168.178.0/24", true, "")

	// Bridge-Netz: ermittelt ist nur das Netz von Docker - das eingetragene ersetzt es
	prereq := m.prereq
	m.prereq = func() Prereq { p := prereq(); p.Bridge = true; return p }
	add("192.168.1.0/24", nil)
	check("Bridge-Netz", "192.168.1.0/24", false, "192.168.1.0/24")
	add("192.168.2.0/24", nil)
	check("Bridge-Netz, zweites", "192.168.1.0/24, 192.168.2.0/24", false, "192.168.1.0/24, 192.168.2.0/24")
}

// TestHomeNetPages: Heimnetze ueber den Reiter Routing und die lokale API; die Einstellungen kennen sie nicht mehr.
func TestHomeNetPages(t *testing.T) {
	m, _ := testModule(t)
	m.running = false
	ctx := context.Background()
	w := newWeb(t, m)
	body := w.page("/vpn64/settings", `id="vpn64-settings"`, `id="vpn64-prereq"`, `name="endpoint"`)
	if strings.Contains(body, "home_nets") || strings.Count(body, `<div class="col-lg-6">`) != 2 {
		t.Fatal("Einstellungen: Heimnetze noch da bzw. Karten nicht nebeneinander")
	}
	body = w.page("/vpn64/routing", `<option value="home">`)
	if r := tableRow(t, body, "data-route-net", "192.168.178.0/24"); strings.Contains(r, "/delete") || !strings.Contains(r, "von selbst") {
		t.Fatalf("einziges Heimnetz: %s", r)
	}
	if strings.Contains(body, `id="vpn64-home-fixed"`) || strings.Contains(body, "Bitte wählen") {
		t.Fatal("Auswahl ohne weitere Ziele bzw. Knopf zum Ermitteln ohne Anlass")
	}
	if loc := w.post("/vpn64/routing/add", url.Values{"network": {"192.168.20.0/24"}, "via": {"home"}}); loc != routingPath+"#vpn64-routing" {
		t.Fatalf("eintragen: %s", loc)
	}
	body = w.page("/vpn64/routing", "Heimnetz 192.168.20.0/24 eingetragen")
	if r := tableRow(t, body, "data-route-net", "192.168.20.0/24"); !strings.Contains(r, `data-route-kind="home"`) || !strings.Contains(r, "von Hand") || !strings.Contains(r, "hinter dieser Node64") ||
		!strings.Contains(r, `name="kind" value="home"`) {
		t.Fatalf("eingetragenes Heimnetz: %s", r)
	}
	if r := tableRow(t, body, "data-route-net", "192.168.178.0/24"); !strings.Contains(r, "Ermitteltes Heimnetz 192.168.178.0/24 entfernen?") {
		t.Fatalf("ermitteltes Heimnetz: %s", r)
	}
	w.post("/vpn64/routing/add", url.Values{"network": {"192.168.20.0/24"}, "via": {"home"}})
	w.page("/vpn64/routing", "alert-danger", "gehört schon zu deinen Heimnetzen")

	w.post("/vpn64/routing/delete", url.Values{"kind": {"home"}, "network": {"192.168.178.0/24"}})
	w.page("/vpn64/routing", "Heimnetz 192.168.178.0/24 entfernt", `id="vpn64-home-fixed"`, "Heimnetz wieder ermitteln")
	w.post("/vpn64/routing/home/auto", url.Values{})
	if body = w.page("/vpn64/routing", `data-route-net="192.168.178.0/24"`, `data-route-net="192.168.20.0/24"`); strings.Contains(body, `id="vpn64-home-fixed"`) {
		t.Fatal("Knopf zum Ermitteln bleibt stehen")
	}
	w.post("/vpn64/routing/delete", url.Values{"kind": {"home"}, "network": {"192.168.20.0/24"}})
	if n := m.Nets(ctx); joinPrefixes(n.Home) != "192.168.178.0/24" || !n.Detected {
		t.Fatalf("am Ende: %+v", n)
	}

	// lokale API
	code, body := w.json("POST", "/api/vpn64/routing", `{"network":"192.168.30.0/24","home":true}`)
	if code != http.StatusOK || !strings.Contains(body, `"network":"192.168.30.0/24"`) {
		t.Fatalf("API eintragen: %d %s", code, body)
	}
	if code, body = w.json("GET", "/api/vpn64/status", ""); code != http.StatusOK || !strings.Contains(body, `"home_nets_manual":["192.168.30.0/24"]`) || !strings.Contains(body, `"home_nets_detected":true`) {
		t.Fatalf("API Stand: %d %s", code, body)
	}
	if code, body = w.json("POST", "/api/vpn64/routing", `{"network":"192.168.30.0/24","home":true}`); code != http.StatusConflict || !strings.Contains(body, `"code":"home_net_known"`) {
		t.Fatalf("API doppelt: %d %s", code, body)
	}
	if code, body = w.json("DELETE", "/api/vpn64/routing", `{"network":"192.168.30.0/24","home":true}`); code != http.StatusOK || strings.Contains(body, "192.168.30.0/24") {
		t.Fatalf("API entfernen: %d %s", code, body)
	}
	if code, body = w.json("DELETE", "/api/vpn64/routing", `{"network":"192.168.178.0/24","home":true}`); code != http.StatusConflict || !strings.Contains(body, `"code":"home_net_last"`) {
		t.Fatalf("API letztes: %d %s", code, body)
	}
}
