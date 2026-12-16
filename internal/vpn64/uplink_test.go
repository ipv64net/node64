package vpn64

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/ipv64api"
	"github.com/ipv64net/node64/internal/ipv64api/crfake"
)

func TestParseWGConf(t *testing.T) {
	priv, _ := NewPrivateKey()
	pub, _ := PublicKey(priv)
	psk, _ := NewPSK()
	// so liefert es der CloudRouter: Listen ohne Leerzeichen, Standort mit dem Netz des Gateways als Adresse
	conf := "[Interface]\nPrivateKey = " + priv + "\nAddress = 10.7.0.3/24,fd64::3/64\nDNS = 86.54.11.100\n\n[Peer]\nPublicKey = " + pub + "\nPresharedKey = " + psk +
		"\nAllowedIPs = 10.7.0.0/24,fd64::/64, 192.168.50.7/24\nEndpoint = srv07.vpn64.de:50938\nPersistentKeepalive = 25\n"
	c, err := ParseWGConf(conf)
	if err != nil || c.PrivateKey != priv || c.PeerKey != pub || c.PSK != psk || c.Endpoint != "srv07.vpn64.de:50938" || c.Keepalive != 25 ||
		joinPrefixes(c.Addrs) != "10.7.0.3/24, fd64::3/64" || joinPrefixes(c.Allowed) != "10.7.0.0/24, fd64::/64, 192.168.50.0/24" || len(c.DNS) != 1 {
		t.Fatalf("%+v %v", c, err)
	}
	// ohne Maske und ohne Preshared Key; IPv6-Gegenstelle
	c, err = ParseWGConf("[Interface]\nPrivateKey=" + priv + "\nAddress = 10.7.0.2\n[Peer]\nPublicKey=" + pub + "\nEndpoint = [2001:db8::1]:51820\nAllowedIPs = 10.7.0.0/24\n")
	if err != nil || c.Addrs[0].String() != "10.7.0.2/32" || c.PSK != "" || c.Keepalive != 0 {
		t.Fatalf("%+v %v", c, err)
	}
	for _, bad := range []string{"", "[Interface]\nPrivateKey = kaputt\nAddress = 10.7.0.2/32\n[Peer]\nPublicKey = " + pub + "\nEndpoint = a:1\n",
		strings.Replace(conf, "Endpoint = srv07.vpn64.de:50938\n", "", 1), strings.Replace(conf, "srv07.vpn64.de:50938", "srv07.vpn64.de", 1),
		strings.Replace(conf, "10.7.0.3/24,fd64::3/64", "keine adresse", 1), conf + "[Peer]\nPublicKey = " + pub + "\n", strings.Replace(conf, "192.168.50.7/24", "netz", 1)} {
		if _, err := ParseWGConf(bad); !errors.Is(err, ErrConfig) {
			t.Errorf("angenommen: %q", bad)
		}
	}
}

// TestWantUplink: eigene Netze melden, fremde nie blind annehmen.
func TestWantUplink(t *testing.T) {
	nets := HostNets{Home: pfxs("192.168.178.0/24", "fd00:0:0:178::/64"), Global6: pfxs("2001:db8:1234:5600::/64"),
		Local: []NetUse{{pfx("192.168.178.0/24"), "iface:eth0"}, {pfx("172.17.0.0/16"), "iface:docker0"}}}
	servers := []Server{newServer("Familie", 51820, "10.8.0.0/24", "fd64:a1b2:c3d4::/64"), newServer("Aus", 51821, "10.8.1.0/24", "fd64:a1b2:c3d4:1::/64")}
	servers[0].Enabled, servers[1].Enabled = true, false
	r := &CloudRouter{ID: "r1", Gateways: []CloudGateway{{CRGateway: ipv64api.CRGateway{ID: "g1", IPv4: "10.7.0.1/24", IPv6: "fd64::1/64"}},
		{CRGateway: ipv64api.CRGateway{ID: "g2", IPv4: "10.7.1.1/24", IPv6: "fd64:1::1/64"}}},
		Routes: []ipv64api.CRRoute{{ID: 1, Destination: "0.0.0.0/0", Gateway: "192.0.2.1", System: true},
			{ID: 2, Destination: "192.168.178.0/24", Peer: "self", State: "ready"}, // die eigene: zaehlt nicht als fremdes Netz
			{ID: 3, Destination: "192.168.50.0/24", Peer: "other", State: "ready"}, {ID: 4, Destination: "fd00:0:0:50::/64", Peer: "other", State: "ready"},
			{ID: 5, Destination: "8.8.8.0/24", Peer: "other", State: "ready"}, {ID: 6, Destination: "0.0.0.0/0", Peer: "other", State: "ready"},
			{ID: 7, Destination: "192.168.178.128/25", Peer: "other", State: "ready"}, {ID: 8, Destination: "10.8.0.0/16", Peer: "other", State: "ready"},
			{ID: 9, Destination: "172.17.5.0/24", Peer: "other", State: "ready"}, {ID: 10, Destination: "192.168.60.0/24", Peer: "other", Disabled: true, State: "ready"},
			{ID: 11, Destination: "192.168.61.0/24", Peer: "other", State: "deleting"}, {ID: 12, Destination: "10.7.1.64/26", Peer: "other", State: "ready"}}}
	w := WantUplink(nets, servers, r, "g1", "self")
	// 10.8.0.0/24 meldet schon ein anderer Standort (als Teil von 10.8.0.0/16): nicht doppelt melden. Das Heimnetz meldet
	// diese Node schon selbst - es bleibt, auch wenn ein anderer spaeter einen Teil davon meldet.
	if got := joinPrefixes(w.Routes); got != "192.168.178.0/24, 2001:db8:1234:5600::/64, fd00:0:0:178::/64, fd64:a1b2:c3d4::/64" {
		t.Fatalf("melden: %s", got)
	}
	if got := joinPrefixes(w.Allowed); got != "10.7.0.0/24, 10.7.1.0/24, 192.168.50.0/24, fd00:0:0:50::/64, fd64::/64, fd64:1::/64" { // samt dem Netz des anderen Gateways
		t.Fatalf("annehmen: %s", got)
	}
	why := map[string]string{}
	for _, s := range w.Rejected {
		why[s.Prefix.String()] = s.Why
	}
	if len(why) != 5 || why["8.8.8.0/24"] != "public" || why["0.0.0.0/0"] != "default" || why["192.168.178.128/25"] != "own" || why["10.8.0.0/16"] != "own" || why["172.17.5.0/24"] != "own" {
		t.Fatalf("abgelehnt: %v", why)
	}
	if len(w.Unsent) != 1 || w.Unsent[0].Prefix.String() != "10.8.0.0/24" || w.Unsent[0].Why != "taken" {
		t.Fatalf("nicht gemeldet: %+v", w.Unsent)
	}
	// vor dem Verbinden (noch kein eigener Peer) zaehlt auch das Heimnetz als vergeben
	if w = WantUplink(nets, servers, r, "g1", ""); len(w.Unsent) != 2 || w.Unsent[0].Prefix.String() != "192.168.178.0/24" || w.Unsent[0].Why != "taken" {
		t.Fatalf("vor dem Verbinden: %+v", w.Unsent)
	}
	// abgewaehlter Standort: nichts von ihm annehmen; bestaetigtes oeffentliches Netz: annehmen
	w = WantUplink(nets, servers, r, "g1", "self", SiteSel{Off: map[string]bool{"other": true}})
	if joinPrefixes(w.Allowed) != "10.7.0.0/24, 10.7.1.0/24, fd64::/64, fd64:1::/64" || len(w.Rejected) != 0 {
		t.Fatalf("abgewaehlt: %+v", w)
	}
	w = WantUplink(nets, servers, r, "g1", "self", SiteSel{OK: map[netip.Prefix]bool{pfx("8.8.8.0/24"): true, pfx("0.0.0.0/0"): true, pfx("10.8.0.0/16"): true}})
	if joinPrefixes(w.Allowed) != "8.8.8.0/24, 10.7.0.0/24, 10.7.1.0/24, 192.168.50.0/24, fd00:0:0:50::/64, fd64::/64, fd64:1::/64" || len(w.Rejected) != 4 {
		t.Fatalf("bestaetigt: %+v", w)
	}
	// ein eigenes Netz, das sich mit dem Netz eines Gateways ueberschneidet, wird nicht gemeldet
	nets.Home = pfxs("10.7.0.0/16")
	if w = WantUplink(nets, nil, r, "g1", "self"); len(w.Unsent) != 1 || w.Unsent[0].Why != "gateway" || joinPrefixes(w.Routes) != "2001:db8:1234:5600::/64" {
		t.Fatalf("Ueberschneidung: %+v", w)
	}
}

// TestUplinkRules: aus der Cloud-Verbindung kommt nur durch, was von erlaubten Absendern stammt - und nichts, was ueber
// ein Portmapping aus dem Internet kommt (Absender ist dann das Gateway selbst).
func TestUplinkRules(t *testing.T) {
	srv := newServer("Familie", 51820, "10.8.0.0/24", "fd64:a1b2:c3d4::/64")
	srv.Enabled = true
	states := []ServerState{{Server: srv}}
	up := &UplinkRules{Gateways: []netip.Addr{netip.MustParseAddr("10.7.0.1"), netip.MustParseAddr("fd64::1")}, Senders: pfxs("10.7.0.0/24", "fd64::/64", "192.168.50.0/24", "0.0.0.0/0"), NAT: true}
	var got []string
	for _, r := range BuildRules(states, testNets(), up) {
		if r.In == UplinkIface || (r.Out == UplinkIface && r.OutNot) {
			s := r.Chain + " " + r.Verdict
			if r.Established {
				s += " established"
			}
			if r.Src.IsValid() {
				s += " from " + r.Src.String()
			}
			if r.Dst.IsValid() {
				s += " to " + r.Dst.String()
			}
			got = append(got, s)
		}
	}
	want := []string{"input accept established",
		"forward drop from 10.7.0.1/32", "input drop from 10.7.0.1/32", "forward drop from fd64::1/128", "input drop from fd64::1/128",
		"forward accept from 10.7.0.0/24 to 192.168.178.0/24", "forward accept from 10.7.0.0/24 to 10.8.0.0/24", "input accept from 10.7.0.0/24", "postrouting masquerade from 10.7.0.0/24",
		"forward accept from fd64::/64 to fd00:0:0:178::/64", "forward accept from fd64::/64 to 2a02:8071:5c20:c901::/64", "forward accept from fd64::/64 to fd64:a1b2:c3d4::/64",
		"input accept from fd64::/64", "postrouting masquerade from fd64::/64",
		"forward accept from 192.168.50.0/24 to 192.168.178.0/24", "forward accept from 192.168.50.0/24 to 10.8.0.0/24", "input accept from 192.168.50.0/24",
		"postrouting masquerade from 192.168.50.0/24", "forward drop", "input drop"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("Regeln:\n%s\n--- erwartet:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	up.NAT = false
	for _, r := range BuildRules(states, testNets(), up) {
		if r.Verdict == VerdictMasquerade && r.Out == UplinkIface {
			t.Fatal("NAT trotz Schalter aus")
		}
	}
	if u, _, err := (UplinkRow{Config: "kaputt"}).Kernel(); u != nil || !errors.Is(err, ErrConfig) {
		t.Fatalf("kaputte Konfiguration: %v", err)
	}
}

// TestUplink: der ganze Weg der Cloud-Verbindung gegen den nachgebauten CloudRouter - verbinden (neuer CloudRouter),
// nachziehen (neuer VPN-Server, Netz eines anderen Standorts), trennen, verbinden mit einem vorhandenen Gateway.
func TestUplink(t *testing.T) {
	c := cloudModule(t)
	ctx := context.Background()
	m := c.m
	eng := m.eng.(*fakeEngine)
	srv, err := m.SaveServer(ctx, func() Server { s, _ := m.Suggest(ctx); s.Name = "Familie"; return s }())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := m.Uplink(ctx); ok {
		t.Fatal("Cloud-Verbindung ohne Verbinden")
	}
	if _, err := m.UplinkDisconnect(ctx, "admin"); !errors.Is(err, ErrNoUplink) {
		t.Fatalf("trennen ohne Verbindung: %v", err)
	}
	if _, err := m.UplinkPlan(ctx, UplinkInput{}); !errors.Is(err, ErrName) {
		t.Fatalf("ohne Name: %v", err)
	}
	pv, err := m.UplinkPlan(ctx, UplinkInput{NewRouter: "Zuhause"})
	if err != nil || !pv.NewRouter || pv.NewPeer || joinPrefixes(pv.Want.Routes) != sortedNets("10.8.0.0/24", "192.168.178.0/24", srv.Net6.String()) || joinPrefixes(pv.Want.Allowed) != "10.7.0.0/24, fd64::/64" {
		t.Fatalf("Vorschau: %+v %v", pv, err)
	}

	j, err := m.UplinkConnect(ctx, "admin", UplinkInput{NewRouter: "Zuhause", NodeName: "pi"})
	if err != nil || j.Kind != "uplink_connect" || j.Total() != 4 || j.Subject != "Node64 pi" {
		t.Fatalf("Auftrag: %+v %v", j, err)
	}
	c.run(3 * time.Second)
	done := c.job(j.ID, JobDone)
	rid, gid, pid := done.Vars["router"], done.Vars["gateway"], done.Vars["peer"]
	// am CloudRouter: der mitgelieferte Peer ist jetzt diese Node - Standort, Keepalive, ohne DNS, nur das Netz des Gateways
	_, _, p, err := m.CloudPeer(ctx, pid)
	if err != nil || p.Name != "Node64 pi" || !p.SiteToSite || p.Keepalive != "00:00:25" || p.DNSServer != "" || len(p.AllowedIPs) != 2 {
		t.Fatalf("Peer: %+v %v", p, err)
	}
	if _, _, n := c.srv.Count(); n != 1 {
		t.Fatalf("Peers: %d (zweiter angelegt statt den mitgelieferten zu nehmen?)", n)
	}
	routes := map[string]string{}
	for _, rt := range m.Cloud(ctx, true).Router(rid).Routes {
		if rt.Peer == pid {
			routes[rt.Destination] = rt.Gateway + " " + rt.State
		}
	}
	if len(routes) != 3 || routes["192.168.178.0/24"] != "10.7.0.2 ready" || routes["10.8.0.0/24"] != "10.7.0.2 ready" || routes[srv.Net6.String()] != "fd64::2 ready" {
		t.Fatalf("gemeldete Routen: %v", routes)
	}
	// lokal: gespeichert, im Kernel als Client mit der Konfiguration vom CloudRouter
	st, ok, err := m.Uplink(ctx)
	if err != nil || !ok || st.Router != rid || st.Gateway != gid || st.Peer != pid || st.GW4 != "10.7.0.1/24" || st.GW6 != "fd64::1/64" || !st.NAT || st.Config != "" ||
		st.Conf.PrivateKey != "" || st.Conf.PSK != "" || !st.Running || st.Connected || st.Lost || len(st.Missing) != 0 || len(st.Routes) != 3 {
		t.Fatalf("Zustand: %+v %v", st, err)
	}
	_, _, _, _ = eng.snapshot()
	eng.mu.Lock()
	up, rules := eng.up, eng.rules
	eng.mu.Unlock()
	if up == nil || joinPrefixes(up.Addrs) != "10.7.0.2/24, fd64::2/64" || joinPrefixes(up.Allowed) != "10.7.0.0/24, fd64::/64" || up.Keepalive != 25 || up.MTU != 1420 ||
		!strings.HasPrefix(up.Endpoint, "vpn-test1.ipv64.net:") || !ValidKey(up.PrivateKey) || !ValidKey(up.PeerKey) || !ValidKey(up.PSK) {
		t.Fatalf("Kernel: %+v", up)
	}
	n := 0
	for _, r := range rules {
		if r.In == UplinkIface {
			n++
		}
	}
	if n == 0 {
		t.Fatal("keine Regeln fuer die Cloud-Verbindung")
	}
	if _, err := m.UplinkConnect(ctx, "admin", UplinkInput{NewRouter: "Zwei"}); !errors.Is(err, ErrUplinkExists) {
		t.Fatalf("zweite Verbindung: %v", err)
	}
	// verbunden: Zustand aus dem Kernel
	eng.mu.Lock()
	eng.stats = map[string]map[string]PeerStat{UplinkIface: {up.PeerKey: {Endpoint: "198.51.100.7:23541", LastHandshake: c.clock, Rx: 10, Tx: 20}}}
	eng.mu.Unlock()
	if st, _, _ = m.Uplink(ctx); !st.Connected || st.Stat.Endpoint == "" {
		t.Fatalf("verbunden: %+v", st)
	}

	// nachziehen: nichts zu tun -> kein Auftrag; neuer VPN-Server -> seine Netze werden gemeldet
	m.uplinkDrift(ctx)
	if _, busy, _ := m.st.NextJob(ctx); busy {
		t.Fatal("Abgleich ohne Aenderung")
	}
	s2, _ := m.Suggest(ctx)
	s2.Name = "Gäste"
	s2, err = m.SaveServer(ctx, s2)
	if err != nil {
		t.Fatal(err)
	}
	m.uplinkDrift(ctx)
	c.run(3 * time.Second)
	if x := m.Cloud(ctx, true).Router(rid); len(missingRoutes(x, pid, pfxs(s2.Net4.String(), s2.Net6.String()))) != 0 {
		t.Fatalf("Netze des neuen Servers nicht gemeldet: %+v", x.Routes)
	}
	// ein anderer Standort meldet ein Netz: privat -> angenommen (AllowedIPs, Kernel); oeffentlich -> abgelehnt
	other, _ := c.key.c.CreatePeer(ctx, crfake.Key, gid, "Node64 Eltern")
	c.tick(5 * time.Second)
	for _, dst := range []string{"192.168.50.0/24", "8.8.8.0/24"} {
		if _, err := c.key.c.CreateRoute(ctx, crfake.Key, rid, ipv64api.CRRouteInput{Destination: dst, Gateway: "10.7.0.3", Peer: other.ID}); err != nil {
			t.Fatal(err)
		}
	}
	c.tick(40 * time.Second)
	m.Cloud(ctx, true)
	m.uplinkDrift(ctx)
	c.run(3 * time.Second)
	eng.mu.Lock()
	up = eng.up
	eng.mu.Unlock()
	allowed := append([]netip.Prefix{}, up.Allowed...) // Reihenfolge wie vom CloudRouter geliefert: zum Vergleich sortieren
	sortPrefixes(allowed)
	if joinPrefixes(allowed) != "10.7.0.0/24, 192.168.50.0/24, fd64::/64" {
		t.Fatalf("Netz des anderen Standorts nicht im Kernel: %s", joinPrefixes(allowed))
	}
	if st, _, _ = m.Uplink(ctx); len(st.Rejected) != 1 || st.Rejected[0].Prefix.String() != "8.8.8.0/24" || st.Rejected[0].Why != "public" {
		t.Fatalf("abgelehnt: %+v", st.Rejected)
	}
	// Server gestoppt: seine Routen verschwinden wieder
	s2.Enabled = false
	if _, err := m.SaveServer(ctx, s2); err != nil {
		t.Fatal(err)
	}
	m.uplinkDrift(ctx)
	c.run(3 * time.Second)
	for _, rt := range m.Cloud(ctx, true).Router(rid).Routes {
		if rt.Peer == pid && (rt.Destination == s2.Net4.String() || rt.Destination == s2.Net6.String()) {
			t.Fatalf("Route des gestoppten Servers noch da: %+v", rt)
		}
	}
	// NAT aus
	if err := m.UplinkSetNAT(ctx, false); err != nil {
		t.Fatal(err)
	}
	eng.mu.Lock()
	for _, r := range eng.rules {
		if r.Verdict == VerdictMasquerade && r.Out == UplinkIface {
			t.Error("NAT noch an")
		}
	}
	eng.mu.Unlock()

	// der Peer wird im Portal geloescht: die Oberflaeche zeigt es
	if err := c.key.c.DeletePeer(ctx, crfake.Key, other.ID); err != nil {
		t.Fatal(err)
	}

	// trennen: lokal sofort, dann Routen und der eigene Peer; der CloudRouter bleibt
	j, err = m.UplinkDisconnect(ctx, "admin")
	if err != nil || j.Total() != 3 {
		t.Fatalf("trennen: %+v %v", j, err)
	}
	if wait, more := m.runJobsOnce(ctx); !more || wait == 0 {
		t.Fatal("trennen ohne Warten")
	}
	eng.mu.Lock()
	up = eng.up
	eng.mu.Unlock()
	if _, ok, _ := m.Uplink(ctx); ok || up != nil {
		t.Fatal("lokal nicht sofort getrennt")
	}
	c.run(3 * time.Second)
	c.job(j.ID, JobDone)
	c.tick(10 * time.Second)
	x := m.Cloud(ctx, true).Router(rid)
	if x == nil || len(x.Gateways[0].Peers) != 0 {
		t.Fatalf("eigener Peer noch da bzw. CloudRouter weg: %+v", x)
	}
	for _, rt := range x.Routes {
		if !rt.System && rt.Peer == pid {
			t.Fatalf("Route noch da: %+v", rt)
		}
	}

	// verbinden mit dem vorhandenen Gateway: Node64 legt einen eigenen Peer an
	pv, err = m.UplinkPlan(ctx, UplinkInput{Gateway: gid})
	if err != nil || pv.NewRouter || !pv.NewPeer {
		t.Fatalf("Vorschau vorhandenes Gateway: %+v %v", pv, err)
	}
	if _, err := m.UplinkConnect(ctx, "admin", UplinkInput{Gateway: "gibtesnicht"}); !errors.Is(err, ErrCloudUnknown) {
		t.Fatalf("unbekanntes Gateway: %v", err)
	}
	c.srv.Peers = 0
	var le *LimitError
	if _, err := m.UplinkConnect(ctx, "admin", UplinkInput{Gateway: gid}); !errors.As(err, &le) || le.What != "peers" {
		t.Fatalf("Grenze: %v", err)
	}
	c.srv.Peers = 64
	j, err = m.UplinkConnect(ctx, "admin", UplinkInput{Gateway: gid})
	if err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	c.job(j.ID, JobDone)
	if st, ok, _ = m.Uplink(ctx); !ok || st.Gateway != gid || st.Peer == pid || !st.Running {
		t.Fatalf("zweite Verbindung: %+v", st)
	}
	if _, _, p, _ = m.CloudPeer(ctx, st.Peer); p.Name != "Node64" || !p.SiteToSite {
		t.Fatalf("neuer Peer: %+v", p)
	}
	// CloudRouter im Portal geloescht: verloren
	if err := c.key.c.DeleteGateway(ctx, crfake.Key, gid); err != nil {
		t.Fatal(err)
	}
	c.tick(20 * time.Second)
	m.Cloud(ctx, true)
	if st, _, _ = m.Uplink(ctx); !st.Lost {
		t.Fatalf("nicht als verloren erkannt: %+v", st)
	}
	j, _ = m.UplinkDisconnect(ctx, "admin")
	c.run(3 * time.Second)
	c.job(j.ID, JobDone)
}

// TestWantUplinkManual: von Hand gesetzte lokale Routen - auch oeffentliche Netze und Netze ohne Route am CloudRouter,
// nie die Standardroute oder ein Netz dieser Node.
func TestWantUplinkManual(t *testing.T) {
	nets := HostNets{Home: pfxs("192.168.178.0/24")}
	r := &CloudRouter{Gateways: []CloudGateway{{CRGateway: ipv64api.CRGateway{ID: "g1", IPv4: "10.7.0.1/24", IPv6: "fd64::1/64"}},
		{CRGateway: ipv64api.CRGateway{ID: "g2", IPv4: "10.7.1.1/24"}}}}
	sel := SiteSel{Manual: pfxs("172.20.5.0/24", "203.0.113.0/24", "10.7.1.0/24", "10.7.0.64/26", "192.168.178.128/25", "0.0.0.0/0", "172.20.5.0/24")}
	w := WantUplink(nets, []Server{testServer()}, r, "g1", "self", sel)
	if got := joinPrefixes(w.Allowed); got != "10.7.0.0/24, 10.7.1.0/24, 172.20.5.0/24, 203.0.113.0/24, fd64::/64" {
		t.Fatalf("angenommen: %s", got)
	}
	var rej []string
	for _, x := range w.Rejected {
		rej = append(rej, x.Prefix.String()+" "+x.Why)
	}
	if strings.Join(rej, ", ") != "192.168.178.128/25 own, 0.0.0.0/0 default" {
		t.Fatalf("abgelehnt: %v", rej)
	}
}

// TestWantUplinkAnnounce: von Hand gemeldete Netze stehen bei den Routen der Node - ausser sie liegen im Netz eines
// Gateways oder ein anderer Peer meldet sie schon.
func TestWantUplinkAnnounce(t *testing.T) {
	nets := HostNets{Home: pfxs("192.168.178.0/24")}
	r := &CloudRouter{Gateways: []CloudGateway{{CRGateway: ipv64api.CRGateway{ID: "g1", IPv4: "10.7.0.1/24"}}},
		Routes: []ipv64api.CRRoute{{ID: 1, Destination: "192.168.50.0/24", Peer: "other", State: ipv64api.CRReady}}}
	w := WantUplink(nets, nil, r, "g1", "self", SiteSel{Announce: pfxs("192.168.99.0/24", "203.0.113.0/24", "10.7.0.128/25", "192.168.50.0/25")})
	if got := joinPrefixes(w.Routes); got != "192.168.99.0/24, 192.168.178.0/24, 203.0.113.0/24" {
		t.Fatalf("gemeldet: %s", got)
	}
	var skipped []string
	for _, x := range w.Unsent {
		skipped = append(skipped, x.Prefix.String()+" "+x.Why)
	}
	if strings.Join(skipped, ", ") != "10.7.0.128/25 gateway, 192.168.50.0/25 taken" {
		t.Fatalf("nicht gemeldet: %v", skipped)
	}
	if got := joinPrefixes(w.Allowed); got != "10.7.0.0/24, 192.168.50.0/24" {
		t.Fatalf("angenommen: %s", got)
	}
}
