package vpn64

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/module"
)

// fakeEngine merkt sich, was in den Kernel ginge.
type fakeEngine struct {
	mu      sync.Mutex
	states  []ServerState
	up      *Uplink
	links   []Uplink // Verbindungen zu anderen Standorten
	rules   []Rule
	applies int
	removed int
	fail    map[string]error
	stats   map[string]map[string]PeerStat
	prune   bool // wie der echte Kernel: wer nicht mehr gewollt ist, verschwindet samt seinen Zaehlern
}

func (f *fakeEngine) Apply(states []ServerState, ups []Uplink, rules []Rule) ApplyResult {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.states, f.up, f.links, f.rules = states, nil, nil, rules
	res := ApplyResult{Servers: map[string]error{}, Links: map[string]error{}}
	for i := range ups {
		if ups[i].IfName() == UplinkIface {
			f.up, res.UplinkUp = &ups[i], true
		} else {
			f.links = append(f.links, ups[i])
			res.Links[ups[i].IfName()] = nil
		}
	}
	f.applies++
	if f.prune {
		keep := map[string]map[string]PeerStat{}
		for _, st := range states {
			m := map[string]PeerStat{}
			for _, d := range st.Devices {
				m[d.PublicKey] = f.stats[st.Server.IfName()][d.PublicKey]
			}
			keep[st.Server.IfName()] = m
		}
		f.stats = keep
	}
	for _, st := range states {
		res.Servers[st.Server.UID] = f.fail[st.Server.Name]
	}
	return res
}

func (f *fakeEngine) Stats() (map[string]map[string]PeerStat, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.stats, nil
}

func (f *fakeEngine) Remove() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removed++
	return nil
}

func (f *fakeEngine) snapshot() ([]ServerState, []Rule, int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.states, f.rules, f.applies, f.removed
}

// testModule: Modul mit Test-Datenbank, falschem Kernel und festen Netzen der Node; laeuft schon (ohne Schleife).
func testModule(t *testing.T) (*Module, *fakeEngine) {
	t.Helper()
	st, core := testStore(t)
	m := New(core, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	eng := &fakeEngine{fail: map[string]error{}}
	m.st, m.eng = st, eng
	m.prereq = func() Prereq { return buildPrereq(true, "6.1.0", true, true, true, false, false) }
	m.hostNets = func() HostNets {
		return HostNets{Detected: true, Home: pfxs("192.168.178.0/24"), Local: []NetUse{{pfx("192.168.178.0/24"), "iface:eth0"}, {pfx("172.17.0.0/16"), "iface:docker0"}}}
	}
	m.homeHop = func(netip.Prefix) (netip.Addr, bool) { return netip.Addr{}, false } // nie den Rechner fragen, auf dem der Test laeuft
	m.probe = func(int) error { return nil }
	m.listen, m.pause = nil, func(time.Duration) {} // kein Lauschen, kein Warten
	m.running = true
	return m, eng
}

func TestSuggestAndSaveServer(t *testing.T) {
	m, eng := testModule(t)
	ctx := context.Background()
	s, err := m.Suggest(ctx)
	if err != nil || s.Net4.String() != "10.8.0.0/24" || s.Net6.Bits() != 64 || s.Port != 51820 || s.MTU != 1420 || !s.NAT || s.Access != AccessHome {
		t.Fatalf("Vorschlag: %+v %v", s, err)
	}
	ula := s.Net6
	s.Name = "Familie"
	a, err := m.SaveServer(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	if states, rules, n, _ := eng.snapshot(); n != 1 || len(states) != 1 || states[0].Server.UID != a.UID || len(rules) == 0 {
		t.Fatalf("Abgleich nach dem Speichern: %d %+v", n, states)
	}
	// zweiter Vorschlag: naechstes Netz aus demselben IPv6-Praefix, naechster Port
	s2, _ := m.Suggest(ctx)
	if s2.Net4.String() != "10.8.1.0/24" || s2.Port != 51821 || s2.Net6 == ula || s2.Net6.Addr().As16()[0] != 0xfd {
		t.Fatalf("zweiter Vorschlag: %+v", s2)
	}
	if a16, b16 := ula.Addr().As16(), s2.Net6.Addr().As16(); !bytes.Equal(a16[:6], b16[:6]) {
		t.Fatalf("anderes IPv6-Praefix: %s %s", ula, s2.Net6)
	}
	// frei gewaehltes Netz geht (10.9.0.0/24), Netz der Node und Netz eines anderen Servers nicht
	s2.Name, s2.Net4 = "Gäste", pfx("10.9.0.0/24")
	if _, err := m.SaveServer(ctx, s2); err != nil {
		t.Fatalf("frei gewaehltes Netz: %v", err)
	}
	for name, net4 := range map[string]string{"iface:eth0": "192.168.178.0/24", "iface:docker0": "172.17.5.0/24", "server:Familie": "10.8.0.0/25"} {
		x, _ := m.Suggest(ctx)
		x.Name, x.Net4 = "x", pfx(net4)
		var oe *OverlapError
		if _, err := m.SaveServer(ctx, x); !errors.As(err, &oe) || oe.With.What != name {
			t.Errorf("%s: %v", net4, err)
		}
	}
	// Port auf der Node belegt
	m.probe = func(int) error { return errors.New("address already in use") }
	x, _ := m.Suggest(ctx)
	x.Name = "x"
	if _, err := m.SaveServer(ctx, x); !errors.Is(err, ErrPortBusy) {
		t.Fatalf("belegter Port: %v", err)
	}
	// aendern ohne neuen Port prueft den Port nicht erneut; ein Server ueberschneidet sich nicht mit sich selbst
	a.Name = "Familie 2"
	if _, err := m.SaveServer(ctx, a); err != nil {
		t.Fatalf("aendern: %v", err)
	}
}

func TestSyncDevicesAndStatus(t *testing.T) {
	m, eng := testModule(t)
	ctx := context.Background()
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return now }
	s, _ := m.Suggest(ctx)
	s.Name = "Familie"
	srv, _ := m.SaveServer(ctx, s)
	d1, err := m.AddDevice(ctx, Device{Server: srv.UID, Name: "Handy", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	d2, _ := m.AddDevice(ctx, Device{Server: srv.UID, Name: "Gast", Access: AccessInet, Enabled: true, Expires: now.Add(time.Hour)})
	states, rules, _, _ := eng.snapshot()
	if len(states) != 1 || len(states[0].Devices) != 2 {
		t.Fatalf("Geraete im Kernel: %+v", states)
	}
	if g := find(rules, func(r Rule) bool { return r.Chain == ChainInput && r.DPort == 53 }); len(g) != 4 {
		t.Fatalf("Regeln des Gastes: %d", len(g))
	}
	// Zustand aus dem Kernel: Handy verbunden, Gast nie
	eng.stats = map[string]map[string]PeerStat{"n64vpn0": {d1.PublicKey: {Endpoint: "203.0.113.7:40000", LastHandshake: now.Add(-30 * time.Second), Rx: 100, Tx: 200}}}
	st, err := m.Status(ctx)
	if err != nil || len(st) != 1 || !st[0].Running || st[0].Connected != 1 || len(st[0].Devices) != 2 {
		t.Fatalf("Zustand: %+v %v", st, err)
	}
	if h := st[0].Devices[0]; !h.Connected || h.Addr4.String() != "10.8.0.2" || h.Stat.Rx != 100 || h.Device.PrivateKey != "" || h.Device.PSK != "" || st[0].Server.PrivateKey != "" {
		t.Fatalf("Handy: %+v", h)
	}
	if g := st[0].Devices[1]; g.Connected || g.Expired {
		t.Fatalf("Gast: %+v", g)
	}
	// alter Handshake gilt nicht mehr als verbunden
	eng.stats["n64vpn0"][d1.PublicKey] = PeerStat{LastHandshake: now.Add(-10 * time.Minute)}
	if st, _ := m.Status(ctx); st[0].Connected != 0 {
		t.Fatal("alter Handshake zaehlt als verbunden")
	}
	// der Gast laeuft ab: beim naechsten Abgleich ist er nicht mehr im Kernel
	now = now.Add(2 * time.Hour)
	m.Sync(ctx)
	if states, _, _, _ := eng.snapshot(); len(states[0].Devices) != 1 || states[0].Devices[0].UID != d1.UID {
		t.Fatalf("abgelaufener Gast im Kernel: %+v", states[0].Devices)
	}
	if st, _ := m.Status(ctx); !st[0].Devices[1].Expired || st[0].Devices[1].Device.UID != d2.UID {
		t.Fatal("Ablauf nicht im Zustand")
	}
	// gestoppter Server verschwindet aus dem Kernel, Fehler des Kernels steht im Zustand
	srv.Enabled = false
	if _, err := m.SaveServer(ctx, srv); err != nil {
		t.Fatal(err)
	}
	if states, _, _, _ := eng.snapshot(); len(states) != 0 {
		t.Fatalf("gestoppter Server im Kernel: %+v", states)
	}
	srv.Enabled = true
	eng.fail["Familie"] = ErrNoPermission
	m.SaveServer(ctx, srv)
	if st, _ := m.Status(ctx); st[0].Running || !strings.Contains(st[0].Error, "NET_ADMIN") {
		t.Fatalf("Fehler im Zustand: %+v", st[0])
	}
	if c := m.Claims(ctx); len(c) != 1 || c[0].Port != 51820 || c[0].Active || c[0].Error == "" || string(c[0].Proto) != "udp" {
		t.Fatalf("Port-Anmeldung: %+v", c)
	}
}

func TestDeviceConfigAndSettings(t *testing.T) {
	m, _ := testModule(t)
	ctx := context.Background()
	s, _ := m.Suggest(ctx)
	s.Name = "Familie"
	srv, _ := m.SaveServer(ctx, s)
	d, _ := m.AddDevice(ctx, Device{Server: srv.UID, Name: "Handy", Enabled: true})
	if _, _, err := m.DeviceConfig(ctx, d.UID); !errors.Is(err, ErrNoEndpoint) {
		t.Fatalf("ohne Endpoint: %v", err)
	}
	if err := m.SetEndpoint(ctx, "kein endpoint"); !errors.Is(err, ErrEndpoint) {
		t.Fatalf("ungueltiger Endpoint: %v", err)
	}
	if err := m.SetEndpoint(ctx, "zuhause.home64.de"); err != nil {
		t.Fatal(err)
	}
	conf, _, err := m.DeviceConfig(ctx, d.UID)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"Endpoint = zuhause.home64.de:51820\n", "AllowedIPs = 10.8.0.0/24, 192.168.178.0/24, " + srv.Net6.String() + "\n", "PrivateKey = " + d.PrivateKey + "\n",
		"PresharedKey = " + d.PSK + "\n", "PersistentKeepalive = 25\n", "MTU = 1420\n"} {
		if !strings.Contains(conf, part) {
			t.Errorf("fehlt %q in:\n%s", part, conf)
		}
	}
	if strings.Contains(conf, "DNS =") {
		t.Error("DNS ohne laufendes DNS64")
	}
	// mit DNS64: die Node im VPN als DNS
	m.SetDNSRunning(func() bool { return true })
	if conf, _, _ := m.DeviceConfig(ctx, d.UID); !strings.Contains(conf, "DNS = 10.8.0.1, "+srv.Addr6().Addr().String()+"\n") {
		t.Errorf("DNS mit DNS64 fehlt:\n%s", conf)
	}
	// eingestellte Heimnetze gehen vor ermittelten (Bridge-Netz: dort sieht die Node nur das Netz von Docker)
	if err := m.SetHomeNets(ctx, "192.168.1.0/24, fd00:1::/64"); err != nil {
		t.Fatal(err)
	}
	if n := m.Nets(ctx); n.Detected || joinPrefixes(n.Home) != "192.168.1.0/24, fd00:1::/64" {
		t.Fatalf("Heimnetze: %+v", n)
	}
	if conf, _, _ := m.DeviceConfig(ctx, d.UID); !strings.Contains(conf, "192.168.1.0/24") || strings.Contains(conf, "192.168.178.0/24") {
		t.Errorf("eingestelltes Heimnetz fehlt:\n%s", conf)
	}
	for _, bad := range []string{"192.168.1.0", "0.0.0.0/0", "netz"} {
		if err := m.SetHomeNets(ctx, bad); !errors.Is(err, ErrHomeNets) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if err := m.SetHomeNets(ctx, ""); err != nil || !m.Nets(ctx).Detected {
		t.Fatal("leer = wieder ermitteln")
	}
}

func TestStartStop(t *testing.T) {
	m, eng := testModule(t)
	ctx := context.Background()
	m.running = false
	if err := m.core.SetModuleEnabled(ctx, Name, true); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, _, n, _ := eng.snapshot(); n > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, _, n, _ := eng.snapshot(); n == 0 {
		t.Fatal("kein Abgleich beim Start")
	}
	// Neustart von Node64: das Modul bleibt eingeschaltet, im Kernel bleibt alles stehen
	if err := m.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, _, removed := eng.snapshot(); removed != 0 {
		t.Fatal("beim Neustart aufgeraeumt")
	}
	// Modul ausgeschaltet: aufraeumen
	m.Start(ctx)
	m.core.SetModuleEnabled(ctx, Name, false)
	m.Stop(ctx)
	if _, _, _, removed := eng.snapshot(); removed != 1 {
		t.Fatalf("beim Ausschalten nicht aufgeraeumt: %d", removed)
	}
	// ohne laufendes Modul kein Abgleich
	_, _, before, _ := eng.snapshot()
	m.Sync(ctx)
	if _, _, after, _ := eng.snapshot(); after != before {
		t.Fatal("Abgleich ohne laufendes Modul")
	}
}

func TestAPI(t *testing.T) {
	m, _ := testModule(t)
	pass := func(h http.Handler) http.Handler { return h }
	var audits []string
	mux := http.NewServeMux()
	m.Routes(mux, module.Guards{Enabled: pass, Auth: pass, Admin: pass, Audit: func(r *http.Request, action, target, details string) {
		audits = append(audits, action+":"+target)
	}, Render: func(w http.ResponseWriter, r *http.Request, status int, page, titleKey string, data any) {}})
	call := func(method, path, body string, hdr ...string) (int, string) {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	// Server nur mit Namen: Netz und Port kommen aus dem Vorschlag
	code, body := call("POST", "/api/vpn64/servers", `{"name":"Familie"}`)
	var srv serverOut
	if code != http.StatusCreated || json.Unmarshal([]byte(body), &srv) != nil || srv.Net4 != "10.8.0.0/24" || srv.Port != 51820 || srv.Interface != "n64vpn0" || !srv.Running {
		t.Fatalf("anlegen: %d %s", code, body)
	}
	// frei gewaehltes Netz
	code, body = call("POST", "/api/vpn64/servers", `{"name":"Gäste","net4":"10.9.0.0/24","access":"inet","port":51900}`)
	var guest serverOut
	if code != http.StatusCreated || json.Unmarshal([]byte(body), &guest) != nil || guest.Net4 != "10.9.0.0/24" || guest.Port != 51900 || guest.Access != "inet" {
		t.Fatalf("zweiter Server: %d %s", code, body)
	}
	for body, want := range map[string]string{`{"name":"x","net4":"192.168.178.0/24"}`: "network_overlap", `{"name":"x","port":51820}`: "port_in_use", `{"name":""}`: "invalid_name",
		`{"name":"x","net4":"8.8.8.0/24"}`: "invalid_net4", `{"name":"x","mtu":900}`: "invalid_mtu", `{"name":"x","unbekannt":1}`: "invalid_body", `kaputt`: "invalid_body"} {
		code, resp := call("POST", "/api/vpn64/servers", body)
		if code < 400 || code >= 500 || !strings.Contains(resp, `"code":"`+want+`"`) {
			t.Errorf("%s: %d %s", body, code, resp)
		}
	}
	// aendern laesst den Rest stehen
	code, body = call("PUT", "/api/vpn64/servers/"+srv.UID, `{"mtu":1380,"endpoint":"zuhause.home64.de"}`)
	if code != http.StatusOK || !strings.Contains(body, `"mtu":1380`) || !strings.Contains(body, `"net4":"10.8.0.0/24"`) || !strings.Contains(body, `"name":"Familie"`) {
		t.Fatalf("aendern: %d %s", code, body)
	}
	if code, _ := call("PUT", "/api/vpn64/servers/gibtsnicht", `{}`); code != http.StatusNotFound {
		t.Fatalf("unbekannter Server: %d", code)
	}
	// Geraet
	code, body = call("POST", "/api/vpn64/servers/"+srv.UID+"/devices", `{"name":"Handy"}`)
	var dev deviceOut
	if code != http.StatusCreated || json.Unmarshal([]byte(body), &dev) != nil || dev.Address4 != "10.8.0.2" || !dev.HasPrivateKey || dev.Access != "home" || !dev.Enabled {
		t.Fatalf("Geraet: %d %s", code, body)
	}
	own, _ := NewPrivateKey()
	ownPub, _ := PublicKey(own)
	code, body = call("POST", "/api/vpn64/servers/"+srv.UID+"/devices", `{"name":"Router","public_key":"`+ownPub+`","expires":"2027-01-01T00:00:00Z"}`)
	if code != http.StatusCreated || !strings.Contains(body, `"has_private_key":false`) || !strings.Contains(body, `"expires":"2027-01-01T00:00:00Z"`) || !strings.Contains(body, `"address4":"10.8.0.3"`) {
		t.Fatalf("Geraet mit eigenem Schluessel: %d %s", code, body)
	}
	if code, resp := call("POST", "/api/vpn64/servers/"+srv.UID+"/devices", `{"name":"x","public_key":"kaputt"}`); code != http.StatusBadRequest || !strings.Contains(resp, "invalid_key") {
		t.Fatalf("kaputter Schluessel: %d %s", code, resp)
	}
	code, body = call("PUT", "/api/vpn64/devices/"+dev.UID, `{"access":"all","enabled":false}`)
	if code != http.StatusOK || !strings.Contains(body, `"access":"all"`) || !strings.Contains(body, `"enabled":false`) || !strings.Contains(body, `"name":"Handy"`) {
		t.Fatalf("Geraet aendern: %d %s", code, body)
	}
	// Konfiguration: als JSON und als Text; der Abruf steht im Audit-Log
	code, body = call("GET", "/api/vpn64/devices/"+dev.UID+"/config", "")
	if code != http.StatusOK || !strings.Contains(body, `[Interface]\nPrivateKey = `) || !strings.Contains(body, "zuhause.home64.de:51820") {
		t.Fatalf("Konfiguration: %d %s", code, body)
	}
	code, body = call("GET", "/api/vpn64/devices/"+dev.UID+"/config", "", "Accept", "text/plain")
	if code != http.StatusOK || !strings.HasPrefix(body, "[Interface]\nPrivateKey = ") || !strings.Contains(body, "AllowedIPs = 0.0.0.0/0, ::/0\n") {
		t.Fatalf("Konfiguration als Text: %d %s", code, body)
	}
	if n := strings.Count(strings.Join(audits, " "), "vpn64.device_config:Handy"); n != 2 {
		t.Fatalf("Audit der Konfiguration: %v", audits)
	}
	// Zustand und Listen enthalten nie einen privaten Schluessel oder Preshared Key
	all, _ := m.st.Devices(context.Background(), "")
	full, _ := m.st.Server(context.Background(), srv.UID)
	_, status := call("GET", "/api/vpn64/status", "")
	_, list := call("GET", "/api/vpn64/servers", "")
	for _, secret := range []string{full.PrivateKey, all[0].PrivateKey, all[0].PSK, all[1].PSK} {
		if secret == "" || strings.Contains(status, secret) || strings.Contains(list, secret) {
			t.Fatal("Geheimnis in Zustand oder Liste")
		}
	}
	if !strings.Contains(status, `"ready":true`) || !strings.Contains(status, `"home_nets":["192.168.178.0/24"]`) || !strings.Contains(status, `"home_nets_detected":true`) {
		t.Fatalf("Zustand: %s", status)
	}
	// Einstellungen
	code, body = call("PUT", "/api/vpn64/settings", `{"endpoint":"node.example","home_nets":"192.168.1.0/24"}`)
	if code != http.StatusOK || !strings.Contains(body, `"endpoint":"node.example"`) || !strings.Contains(body, `"home_nets":["192.168.1.0/24"]`) || !strings.Contains(body, `"home_nets_detected":false`) {
		t.Fatalf("Einstellungen: %d %s", code, body)
	}
	if code, resp := call("PUT", "/api/vpn64/settings", `{"home_nets":"kein netz"}`); code != http.StatusBadRequest || !strings.Contains(resp, "invalid_home_nets") {
		t.Fatalf("ungueltige Heimnetze: %d %s", code, resp)
	}
	// Schluessel erneuern und loeschen
	if code, body := call("POST", "/api/vpn64/devices/"+dev.UID+"/rotate-keys", ""); code != http.StatusOK || strings.Contains(body, dev.PublicKey) {
		t.Fatalf("Schluessel erneuern: %d %s", code, body)
	}
	if code, body := call("POST", "/api/vpn64/servers/"+srv.UID+"/rotate-key", ""); code != http.StatusOK || strings.Contains(body, `"public_key":"`+srv.PublicKey+`"`) {
		t.Fatalf("Server-Schluessel erneuern: %d %s", code, body)
	}
	if code, _ := call("DELETE", "/api/vpn64/devices/"+dev.UID, ""); code != http.StatusNoContent {
		t.Fatalf("Geraet loeschen: %d", code)
	}
	if code, _ := call("DELETE", "/api/vpn64/devices/"+dev.UID, ""); code != http.StatusNotFound {
		t.Fatalf("zweimal loeschen: %d", code)
	}
	if code, _ := call("DELETE", "/api/vpn64/servers/"+guest.UID, ""); code != http.StatusNoContent {
		t.Fatalf("Server loeschen: %d", code)
	}
	if _, list := call("GET", "/api/vpn64/servers", ""); strings.Contains(list, guest.UID) || !strings.Contains(list, srv.UID) {
		t.Fatalf("Liste nach dem Loeschen: %s", list)
	}
}
