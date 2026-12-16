package vpn64

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/ipv64api"
)

// TestHomeNetKeepsFixed: wer das ermittelte Heimnetz herausgenommen hat, bekommt es nicht zurueck, nur weil das letzte
// eingetragene geloescht wird - das geht erst mit "Heimnetz wieder ermitteln".
func TestHomeNetKeepsFixed(t *testing.T) {
	m, _ := testModule(t)
	ctx := context.Background()
	last := func(when string) {
		t.Helper()
		rows, err := m.RoutingTable(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			if r.Kind == RouteHome && r.Drop {
				t.Fatalf("%s: das einzige Heimnetz laesst sich entfernen: %+v", when, r)
			}
		}
		if err := m.RemoveHomeNet(ctx, "192.168.20.0/24"); !errors.Is(err, ErrHomeLast) {
			t.Fatalf("%s: %v", when, err)
		}
		if n := m.Nets(ctx); joinPrefixes(n.Home) != "192.168.20.0/24" || n.Detected {
			t.Fatalf("%s: %+v", when, n.Home)
		}
	}
	if _, err := m.AddHomeNet(ctx, "192.168.20.0/24"); err != nil {
		t.Fatal(err)
	}
	if err := m.RemoveHomeNet(ctx, "192.168.178.0/24"); err != nil {
		t.Fatal(err)
	}
	last("ermitteltes abgewaehlt")

	if err := m.SetHomeNets(ctx, ""); err != nil {
		t.Fatal(err)
	}
	prereq := m.prereq
	m.prereq = func() Prereq { p := prereq(); p.Bridge = true; return p }
	if _, err := m.AddHomeNet(ctx, "192.168.20.0/24"); err != nil {
		t.Fatal(err)
	}
	last("Bridge-Netz")
}

// TestHopProbe: gefragt wird nach einer Adresse im Netz, auch bei einer einzelnen.
func TestHopProbe(t *testing.T) {
	for net, want := range map[string]string{"192.168.20.0/24": "192.168.20.1", "192.168.20.5/32": "192.168.20.5", "192.168.20.6/31": "192.168.20.7", "fd00::7/128": "fd00::7", "fd00::/64": "fd00::1"} {
		if got := hopProbe(pfx(net)); got.String() != want {
			t.Errorf("%s: %s", net, got)
		}
	}
}

// TestCloudMaxAge: nur langsames Lesen mit Erfolg gilt laenger; nach einem Fehler geht es bald weiter - ausser ipv64
// nennt selbst eine Wartezeit.
func TestCloudMaxAge(t *testing.T) {
	for _, c := range []struct {
		s    CloudState
		want time.Duration
	}{
		{CloudState{took: time.Second}, cloudMaxAge},
		{CloudState{took: 30 * time.Second}, 2 * time.Minute},
		{CloudState{took: 15 * time.Second, Err: "timeout"}, cloudMaxAge},
		{CloudState{Err: "429", retry: time.Minute}, time.Minute},
		{CloudState{Err: "429", retry: 24 * time.Hour}, cloudMaxRetry},
	} {
		if got := c.s.maxAge(); got != c.want {
			t.Errorf("%+v: %s, erwartet %s", c.s, got, c.want)
		}
	}
}

// pendSetup: Cloud-Verbindung mit zwei Peers, deren AllowedIPs dem Routing folgen.
func pendSetup(t *testing.T) (c *cloudTest, router, buero, tablet string) {
	t.Helper()
	c = cloudModule(t)
	ctx := context.Background()
	m := c.m
	j, err := m.UplinkConnect(ctx, "admin", UplinkInput{NewRouter: "Zuhause", NodeName: "pi"})
	if err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	done := c.job(j.ID, JobDone)
	router = done.Vars["router"]
	add := func(name string) string {
		_, g := m.Cloud(ctx, true).Gateway(done.Vars["gateway"])
		j, err := m.CloudAddPeer(ctx, "admin", g.ID, PeerInput{Name: sp(name), SiteToSite: bp(false), Allowed: sp(toGatewayView(*g, m.CloudPeek(ctx).Router(router).Routes).Allowed)})
		if err != nil {
			t.Fatal(err)
		}
		c.run(3 * time.Second)
		return c.job(j.ID, JobDone).Vars["peer"]
	}
	buero, tablet = add("Buero"), add("Tablet")
	c.settle()
	c.settle()
	return c, router, buero, tablet
}

// TestPendingForgets: die Wartezeit einer frueheren Aenderung zaehlt nicht fuer die naechste - sonst stuende dort gleich
// die alte Konfiguration.
func TestPendingForgets(t *testing.T) {
	c, router, buero, tablet := pendSetup(t)
	ctx := context.Background()
	m := c.m
	state := func() string { m.Cloud(ctx, true); return m.loadPend(ctx).peer(ctx, tablet) }
	seen := func(v string) (old string) {
		m.autoMu.Lock()
		defer m.autoMu.Unlock()
		old, m.followSeen[tablet] = m.followSeen[tablet], v
		return old
	}
	var before string
	open := func() { before = seen("10.7.0.0/24") } // eine Aenderung, die noch niemand nachgezogen hat
	settled := func() { seen(before) }              // erledigt, ohne dass jemand die Seite offen hat
	open()
	if got := state(); got != pendBusy {
		t.Fatalf("erste Aenderung: %q", got)
	}
	settled()
	c.tick(24 * time.Hour)
	if _, err := m.CloudAddRoute(ctx, "admin", router, RouteInput{Destination: "192.168.50.0/24", Peer: buero, Distance: 1}); err != nil {
		t.Fatal(err)
	}
	if got := state(); got != pendBusy {
		t.Fatalf("Auftrag: %q", got)
	}
	c.run(3 * time.Second)
	c.tick(40 * time.Second)
	if got := state(); got != pendBusy {
		t.Fatalf("zweite Aenderung zwischen zwei Auftraegen: %q", got)
	}
	c.settle()
	c.settle()

	// ohne Auftrag dazwischen raeumt der Minutentakt auf
	open()
	if got := state(); got != pendBusy {
		t.Fatalf("dritte Aenderung: %q", got)
	}
	settled()
	m.pendTidy(ctx)
	c.tick(24 * time.Hour)
	open()
	if got := state(); got != pendBusy {
		t.Fatalf("vierte Aenderung: %q", got)
	}
}

// slowDrift startet einen Abgleich, der bei der Abfrage des Peers stehen bleibt; done laesst ihn zu Ende laufen.
func slowDrift(t *testing.T, c *cloudTest, peer string) (done func()) {
	t.Helper()
	ctx := context.Background()
	m := c.m
	target, err := url.Parse(c.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	base := httputil.NewSingleHostReverseProxy(target)
	var hold atomic.Bool
	asked, release := make(chan struct{}), make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/peers/"+peer) && hold.CompareAndSwap(true, false) {
			close(asked)
			<-release
		}
		base.ServeHTTP(w, r)
	}))
	t.Cleanup(slow.Close)
	c.key.c = ipv64api.NewClient(slow.URL, "test")
	m.Cloud(ctx, true)
	m.autoMu.Lock()
	m.followSeen = nil // wie nach einem Neustart: alle Peers neu lesen
	m.autoMu.Unlock()
	hold.Store(true)
	end := make(chan struct{})
	go func() { defer close(end); m.uplinkDrift(ctx) }()
	select {
	case <-asked:
	case <-time.After(5 * time.Second):
		t.Fatal("der Abgleich fragt den Peer nicht ab")
	}
	return func() { close(release); <-end }
}

// TestDriftDoesNotBlockPages: waehrend der Abgleich bei ipv64 nachfragt, warten die Seiten nicht auf ihn. Wer einen Peer
// in dieser Zeit von Hand einstellt, behaelt seine Liste.
func TestDriftDoesNotBlockPages(t *testing.T) {
	c, _, _, tablet := pendSetup(t)
	ctx := context.Background()
	m := c.m
	done := slowDrift(t, c, tablet)
	page := make(chan error, 1)
	go func() { m.loadPend(ctx); page <- m.setPeerAuto(ctx, tablet, "") }()
	select {
	case err := <-page:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(3 * time.Second):
		t.Error("die Seite wartet auf den Abgleich")
	}
	done()
	if got := m.peersAuto(ctx)[tablet]; got != "" {
		t.Fatalf("von Hand eingestellter Peer folgt wieder: %q", got)
	}
}

// TestDriftOutdated: stellt ein Auftrag den Peer um, waehrend ein Abgleich noch liest, haelt der das nicht fuer eine
// Aenderung von Hand - der Peer folgt weiter dem Routing.
func TestDriftOutdated(t *testing.T) {
	c, router, buero, tablet := pendSetup(t)
	ctx := context.Background()
	m := c.m
	done := slowDrift(t, c, tablet)
	if _, err := m.CloudAddRoute(ctx, "admin", router, RouteInput{Destination: "192.168.50.0/24", Peer: buero, Distance: 1}); err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	_, g, _ := m.Cloud(ctx, true).Peer(tablet)
	want := peerWant(m.CloudPeek(ctx).Router(router), g, tablet)
	// der Auftrag hat den Peer bei ipv64 schon umgestellt, aber noch nicht vermerkt
	if err := m.setAllowed(ctx, c.key.c, c.key.key, tablet, want); err != nil {
		t.Fatal(err)
	}
	done()
	if m.peersAuto(ctx)[tablet] == "" {
		t.Fatal("der Peer folgt dem Routing nicht mehr")
	}
}
