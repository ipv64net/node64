package vpn64

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/ipv64api"
)

// TestCloudLive laeuft nur auf Wunsch gegen ein echtes ipv64-Konto (Testkonto!): VPN64_LIVE_KEY_FILE nennt eine Datei
// mit dem API-Key. Der Test legt einen Cloud Router an, stellt einen Peer ein, meldet eine Route, prueft den Stand und
// loescht alles wieder. Er gibt nie Schluessel aus.
//
//	docker run --rm -v /tmp/n64vt:/src -v /root/vpn64/ipv64-test.key:/key:ro -e VPN64_LIVE_KEY_FILE=/key -w /src golang:1.27 \
//	    go test ./internal/vpn64/ -run TestCloudLive -v -timeout 15m
func TestCloudLive(t *testing.T) {
	file := os.Getenv("VPN64_LIVE_KEY_FILE")
	if file == "" {
		t.Skip("VPN64_LIVE_KEY_FILE nicht gesetzt")
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := testModule(t)
	key := &fakeKey{key: strings.TrimSpace(string(raw)), c: ipv64api.NewClient("", "node64-test/vpn64")}
	m.SetKey(key)
	ctx := context.Background()
	run := func(what string, f func() (Job, error)) Job {
		t.Helper()
		j, err := f()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if j.ID == 0 {
			t.Fatalf("%s: kein Auftrag", what)
		}
		start := time.Now()
		for {
			wait, more := m.runJobsOnce(ctx)
			if !more {
				break
			}
			if time.Since(start) > 5*time.Minute {
				t.Fatalf("%s: dauert zu lange", what)
			}
			time.Sleep(wait)
		}
		done, _ := m.st.Job(ctx, j.ID)
		t.Logf("%-28s %-8s %5.1f s  (%d Schritte)%s", what, done.State, time.Since(start).Seconds(), done.Total(), map[bool]string{true: "  " + done.Code + ": " + done.Error}[done.State != JobDone])
		if done.State != JobDone {
			t.FailNow()
		}
		return done
	}
	before := m.Cloud(ctx, true)
	if !before.Linked || before.Err != "" {
		t.Fatalf("Konto nicht lesbar: %s", before.Err)
	}
	t.Logf("Konto: Klasse %s, Cloud Router %d/%d, Gateways %d/%d, Peers %d/%d, Traffic %.1f von %.0f GB, Bandbreite %d Mbit/s, Stand gezaehlt von der API: %v",
		before.Account.Plan, before.Account.Routers.Used, before.Account.Routers.Limit, before.Account.Gateways.Used, before.Account.Gateways.Limit,
		before.Account.Peers.Used, before.Account.Peers.Limit, before.Account.TrafficUsedGB, before.Account.TrafficLimitGB, before.BandwidthMbit, before.Account.Counted)

	done := run("Cloud Router anlegen", func() (Job, error) { return m.CloudAddRouter(ctx, "test", "Node64 VPN64 Test") })
	rid, gid, first := done.Vars["router"], done.Vars["gateway"], done.Vars["peer"]
	defer func() { // immer aufraeumen, auch wenn unterwegs etwas scheitert
		if _, g := m.Cloud(ctx, true).Gateway(gid); g != nil {
			if j, err := m.CloudGatewayAction(ctx, "test", gid, "delete"); err == nil {
				for i := 0; i < 120; i++ {
					wait, more := m.runJobsOnce(ctx)
					if !more {
						break
					}
					time.Sleep(wait)
				}
				x, _ := m.st.Job(ctx, j.ID)
				t.Logf("aufgeraeumt: %s", x.State)
			}
		}
	}()
	s := m.Cloud(ctx, false)
	r, g := s.Gateway(gid)
	if r == nil || g == nil || len(g.Peers) != 1 {
		t.Fatalf("neuer Cloud Router: %+v", s.Routers)
	}
	p0 := g.Peers[0]
	t.Logf("Gateway: Zustand %s, Netze %s %s, Server %v, Port %d | erster Peer: %s %s, Keepalive %q, DNS %s, Standort %v | System-Routen: %d",
		g.State, g.IPv4, g.IPv6, g.Server != nil, g.ListenPort, p0.IPv4, p0.IPv6, p0.Keepalive, p0.DNSServer, p0.SiteToSite, len(r.Routes))

	done = run("Peer mit Einstellungen", func() (Job, error) {
		return m.CloudAddPeer(ctx, "test", gid, PeerInput{Name: sp("Standort Test"), Keepalive: ip(25), SiteToSite: bp(true), DNS: sp(""), Allowed: sp(g.IPv4 + " " + g.IPv6)})
	})
	pid := done.Vars["peer"]
	_, _, p, err := m.CloudPeer(ctx, pid)
	if err != nil {
		t.Fatal(err)
	}
	var nets []string
	for _, n := range p.AllowedIPs {
		nets = append(nets, n.Network)
	}
	t.Logf("Peer: %s %s, Keepalive %q, DNS %q, Standort %v, AllowedIPs %v", p.IPv4, p.IPv6, p.Keepalive, p.DNSServer, p.SiteToSite, nets)
	if KeepaliveSeconds(string(p.Keepalive)) != 25 || !p.SiteToSite || p.DNSServer != "" || len(nets) != 2 {
		t.Errorf("Einstellungen nicht wie verlangt")
	}
	conf, err := m.CloudPeerConfig(ctx, pid)
	if err != nil || !strings.Contains(conf, "[Interface]") || !strings.Contains(conf, "PersistentKeepalive = 25") {
		t.Errorf("Konfiguration: %v, Keepalive enthalten: %v", err, strings.Contains(conf, "PersistentKeepalive = 25"))
	}
	for _, l := range strings.Split(conf, "\n") { // ohne Schluessel
		if l != "" && !strings.Contains(l, "Key") {
			t.Logf("  Konfiguration: %s", strings.TrimSpace(l))
		}
	}

	done = run("Route IPv4", func() (Job, error) {
		return m.CloudAddRoute(ctx, "test", rid, RouteInput{Destination: "192.168.77.0/24", Peer: pid})
	})
	run("Route IPv6", func() (Job, error) {
		return m.CloudAddRoute(ctx, "test", rid, RouteInput{Destination: "fd77::/64", Peer: pid})
	})
	run("Route aendern (anderer Peer)", func() (Job, error) {
		var id int64
		for _, rt := range m.Cloud(ctx, true).Router(rid).Routes {
			if rt.Destination == "192.168.77.0/24" {
				id = rt.ID
			}
		}
		return m.CloudChangeRoute(ctx, "test", rid, id, RouteInput{Destination: "192.168.77.0/24", Peer: first})
	})
	run("Peer stoppen", func() (Job, error) { return m.CloudPeerAction(ctx, "test", pid, "stop") })
	run("Peer starten", func() (Job, error) { return m.CloudPeerAction(ctx, "test", pid, "start") })
	run("Gateway umbenennen", func() (Job, error) {
		return m.CloudSaveGateway(ctx, "test", gid, GatewayInput{Name: sp("Gateway Test")})
	})
	run("Portmapping", func() (Job, error) {
		return m.CloudAddForward(ctx, "test", gid, ForwardInput{Name: "Test", Destination: strings.Split(p.IPv4, "/")[0], Port: 8443, Protocol: "tcp"})
	})
	s = m.Cloud(ctx, true)
	r, g = s.Gateway(gid)
	for _, rt := range r.Routes {
		t.Logf("  Route %-20s ueber %-12s Peer %v System %v Zustand %s", rt.Destination, rt.Gateway, rt.Peer != "", rt.System, rt.State)
	}
	if len(g.Forwards) != 1 || g.Name != "Gateway Test" || s.Account.Peers.Used != before.Account.Peers.Used+2 {
		t.Errorf("Stand: Portmappings %d, Name %q, Peers %d", len(g.Forwards), g.Name, s.Account.Peers.Used)
	}
	run("Peer loeschen (mit Routen)", func() (Job, error) { return m.CloudPeerAction(ctx, "test", pid, "delete") })
	run("Gateway loeschen", func() (Job, error) { return m.CloudGatewayAction(ctx, "test", gid, "delete") })
	after := m.Cloud(ctx, true)
	if after.Router(rid) != nil || after.Account.Routers.Used != before.Account.Routers.Used || after.Account.Peers.Used != before.Account.Peers.Used {
		t.Errorf("Konto nicht wie vorher: Cloud Router %d, Peers %d", after.Account.Routers.Used, after.Account.Peers.Used)
	}
}
