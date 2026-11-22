package vpn64

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/ipv64api"
	"github.com/ipv64net/node64/internal/ipv64api/crfake"
)

type fakeKey struct {
	key string
	c   *ipv64api.Client
}

func (k *fakeKey) Get(context.Context) string { return k.key }
func (k *fakeKey) Client() *ipv64api.Client   { return k.c }
func (k *fakeKey) Plans(context.Context) ([]ipv64api.Plan, bool) {
	n := func(v int) *int { return &v }
	return []ipv64api.Plan{{Key: "company", Name: "Company", ClassName: "Company", UpgradeURL: "https://ipv64.net/account?account_class",
		Limits: map[string]*int{"cloud_routers": n(25), "vpn_gateways": n(32), "vpn_peers": n(64), "vpn_bandwidth_mbit": n(1024)}}}, true
}

// cloudModule: Modul mit dem nachgebauten Cloud Router. Die Uhr von Modul und Server laeuft nur, wenn der Test sie
// vorstellt (tick), damit nichts wirklich wartet.
type cloudTest struct {
	t     *testing.T
	m     *Module
	srv   *crfake.Server
	key   *fakeKey
	mu    sync.Mutex // die Uhr lesen auch Abfragen im Hintergrund
	clock time.Time
}

func cloudModule(t *testing.T) *cloudTest {
	t.Helper()
	m, _ := testModule(t)
	srv := crfake.New()
	t.Cleanup(srv.Close)
	c := &cloudTest{t: t, m: m, srv: srv, clock: time.Now()}
	c.key = &fakeKey{key: crfake.Key, c: ipv64api.NewClient(srv.URL, "test")}
	m.SetKey(c.key)
	m.poll = time.Millisecond
	m.now = func() time.Time {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.clock
	}
	m.st.now = m.now // auch die Zeiten in der Datenbank kommen von der Testuhr
	return c
}

func (c *cloudTest) tick(d time.Duration) {
	c.mu.Lock()
	c.clock = c.clock.Add(d)
	c.mu.Unlock()
	c.srv.Advance(d)
}

// run arbeitet alle offenen Auftraege ab; zwischen den Abfragen laeuft die Uhr um step weiter.
func (c *cloudTest) run(step time.Duration) {
	c.t.Helper()
	ctx := context.Background()
	for i := 0; i < 500; i++ {
		wait, more := c.m.runJobsOnce(ctx)
		if !more {
			return
		}
		if wait > 0 {
			c.tick(step)
		}
	}
	c.t.Fatal("Auftraege werden nicht fertig")
}

// job liefert einen Auftrag und prueft seinen Zustand.
func (c *cloudTest) job(id int64, state string) Job {
	c.t.Helper()
	j, err := c.m.st.Job(context.Background(), id)
	if err != nil || j.State != state {
		c.t.Fatalf("Auftrag %d: %s (%s %s) %v, erwartet %s", id, j.State, j.Code, j.Error, err, state)
	}
	return j
}

func sp(v string) *string { return &v }
func ip(v int) *int       { return &v }
func bp(v bool) *bool     { return &v }

func TestCloudStateAndLimits(t *testing.T) {
	c := cloudModule(t)
	ctx := context.Background()
	c.key.key = ""
	if s := c.m.Cloud(ctx, false); s.Linked || len(s.Routers) != 0 {
		t.Fatalf("ohne Key: %+v", s)
	}
	if _, err := c.m.CloudAddRouter(ctx, "admin", "Zuhause"); !errors.Is(err, ErrNoKey) {
		t.Fatalf("ohne Key anlegen: %v", err)
	}
	c.key.key = crfake.Key
	s := c.m.Cloud(ctx, false)
	if !s.Linked || s.Err != "" || s.Account.Plan != "Company" || s.Account.Routers != (ipv64api.CRCount{Used: 0, Limit: 25}) || s.BandwidthMbit != 1024 ||
		s.UpgradeURL != "https://ipv64.net/account?account_class" || s.Account.TrafficLimitGB != 10240 {
		t.Fatalf("Stand: %+v", s)
	}
	// Zwischenspeicher: ohne Aenderung keine neue Abfrage, mit fresh schon
	c.srv.Calls()
	c.m.Cloud(ctx, false)
	if calls := c.srv.Calls(); len(calls) != 0 {
		t.Fatalf("erneut gefragt: %v", calls)
	}
	c.m.Cloud(ctx, true)
	if calls := c.srv.Calls(); len(calls) == 0 {
		t.Fatal("fresh fragt nicht")
	}
	// aelterer Stand der API: selbst zaehlen, Grenzen aus den Kontoklassen
	c.srv.NoCounts = true
	if s = c.m.Cloud(ctx, true); s.Account.Peers != (ipv64api.CRCount{Used: 0, Limit: 64}) || s.Account.Gateways.Limit != 32 {
		t.Fatalf("selbst gezaehlt: %+v", s.Account)
	}
	c.srv.NoCounts = false
	// Grenze erreicht: gar nicht erst anlegen
	c.srv.Routers = 0
	var le *LimitError
	if _, err := c.m.CloudAddRouter(ctx, "admin", "Zuhause"); !errors.As(err, &le) || le.What != "routers" || le.Limit != 0 {
		t.Fatalf("Grenze: %v", err)
	}
	if _, err := c.m.CloudAddRouter(ctx, "admin", " "); !errors.Is(err, ErrName) {
		t.Fatalf("ohne Name: %v", err)
	}
	// ipv64 nicht erreichbar: der letzte Stand bleibt, mit Fehlertext
	c.srv.Routers = 25
	c.m.Cloud(ctx, true)
	c.srv.FailOnce("GET /me", 500)
	if s = c.m.Cloud(ctx, true); s.Err == "" || !s.Linked || s.Account.Plan != "Company" {
		t.Fatalf("Fehler: %+v", s)
	}
}

// TestCloudJobs: der ganze Weg ueber Auftraege - Cloud Router, Peer mit Einstellungen, Routen, Portmapping, OSPF,
// stoppen, loeschen.
func TestCloudJobs(t *testing.T) {
	c := cloudModule(t)
	ctx := context.Background()
	m := c.m

	j, err := m.CloudAddRouter(ctx, "admin", "Zuhause")
	if err != nil || j.State != JobQueued || j.Total() != 1 || j.Pos() != 1 || j.StepOp() != "router.create" {
		t.Fatalf("Auftrag: %+v %v", j, err)
	}
	// erster Durchgang: abgeschickt, wartet - und liegt so in der Datenbank (nach einem Neustart ginge es hier weiter)
	if wait, more := m.runJobsOnce(ctx); !more || wait == 0 {
		t.Fatalf("kein Warten: %v %v", wait, more)
	}
	if r := c.job(j.ID, JobRunning); r.Steps[0].State != stepSent || r.Vars["router"] == "" || r.Vars["gateway"] == "" || r.Vars["peer"] != "" || r.Steps[0].Made != "router:"+r.Vars["router"] {
		t.Fatalf("Zwischenstand: %+v", r)
	}
	c.run(3 * time.Second)
	done := c.job(j.ID, JobDone)
	s := m.Cloud(ctx, false)
	if len(s.Routers) != 1 || s.Routers[0].Name != "Zuhause" || len(s.Routers[0].Gateways) != 1 || s.Routers[0].Gateways[0].State != ipv64api.CRReady ||
		len(s.Routers[0].Gateways[0].Peers) != 1 || len(s.Routers[0].Routes) != 2 || s.Account.Peers.Used != 1 {
		t.Fatalf("Stand nach dem Anlegen: %+v", s)
	}
	rid, gid, first := done.Vars["router"], done.Vars["gateway"], done.Vars["peer"]
	if first == "" || first != s.Routers[0].Gateways[0].Peers[0].ID {
		t.Fatalf("erster Peer nicht gemerkt: %q", first)
	}
	if r, g := s.Gateway(gid); r == nil || g == nil || r.ID != rid {
		t.Fatal("Gateway nicht gefunden")
	}
	if err := m.CloudRenameRouter(ctx, rid, "Router Zuhause"); err != nil || m.Cloud(ctx, false).Routers[0].Name != "Router Zuhause" {
		t.Fatalf("umbenennen: %v", err)
	}

	// Peer mit Einstellungen: anlegen, einstellen, AllowedIPs - drei Schritte in einem Auftrag
	for _, bad := range []struct {
		in  PeerInput
		err error
	}{{PeerInput{}, ErrName}, {PeerInput{Name: sp("x"), DNS: sp("kein dns")}, ErrDNS}, {PeerInput{Name: sp("x"), Keepalive: ip(4000)}, ErrKeepalive},
		{PeerInput{Name: sp("x"), IPv4: sp("10.9.0.5")}, ErrPeerAddr}, {PeerInput{Name: sp("x"), IPv4: sp("10.7.0.1")}, ErrPeerAddr},
		{PeerInput{Name: sp("x"), Allowed: sp("kein netz")}, ErrHomeNets}, {PeerInput{Name: sp("x"), Endpoint: sp("a b")}, ErrEndpoint}} {
		if _, err := m.CloudAddPeer(ctx, "admin", gid, bad.in); !errors.Is(err, bad.err) {
			t.Fatalf("%+v: %v", bad.in, err)
		}
	}
	if _, err := m.CloudAddPeer(ctx, "admin", "gibtesnicht", PeerInput{Name: sp("x")}); !errors.Is(err, ErrCloudUnknown) {
		t.Fatalf("unbekanntes Gateway: %v", err)
	}
	j, err = m.CloudAddPeer(ctx, "admin", gid, PeerInput{Name: sp("Standort Eltern"), DNS: sp("10.7.0.1"), Keepalive: ip(25), SiteToSite: bp(true), IPv4: sp("10.7.0.10"),
		Allowed: sp("10.7.0.0/24, fd64::/64 192.168.178.0/24")})
	if err != nil || j.Total() != 3 || j.Kind != "peer_add" || j.Subject != "Standort Eltern" {
		t.Fatalf("Peer-Auftrag: %+v %v", j, err)
	}
	c.run(3 * time.Second)
	pid := c.job(j.ID, JobDone).Vars["peer"]
	_, g, p, err := m.CloudPeer(ctx, pid)
	if err != nil || p.Name != "Standort Eltern" || p.DNSServer != "10.7.0.1" || p.Keepalive != "00:00:25" || !p.SiteToSite || p.IPv4 != "10.7.0.10/32" || p.State != ipv64api.CRReady || g.ID != gid {
		t.Fatalf("Peer: %+v %v", p, err)
	}
	var nets []string
	for _, n := range p.AllowedIPs {
		nets = append(nets, n.Network)
	}
	if strings.Join(nets, " ") != "10.7.0.0/24 192.168.178.0/24 fd64::/64" {
		t.Fatalf("AllowedIPs: %v", nets)
	}
	conf, err := m.CloudPeerConfig(ctx, pid)
	if err != nil || !strings.Contains(conf, "PersistentKeepalive = 25") || !strings.Contains(conf, "Address = 10.7.0.10/24") {
		t.Fatalf("Konfiguration: %q %v", conf, err)
	}
	// ohne Aenderung kein Auftrag; mit Aenderung nur das Geaenderte
	same := PeerInput{Name: sp("Standort Eltern"), DNS: sp("10.7.0.1"), Keepalive: ip(25), SiteToSite: bp(true), IPv4: sp("10.7.0.10"), Allowed: sp("192.168.178.0/24, 10.7.0.0/24, fd64::/64")}
	if j, err = m.CloudSavePeer(ctx, "admin", pid, same); err != nil || j.ID != 0 {
		t.Fatalf("ohne Aenderung: %+v %v", j, err)
	}
	same.Keepalive, same.Allowed = ip(0), sp("10.7.0.0/24")
	if j, err = m.CloudSavePeer(ctx, "admin", pid, same); err != nil || j.Total() != 2 || len(j.Steps[0].Args) != 2 || j.Steps[0].Args["keepalive"] != "00:00:00" {
		t.Fatalf("Aenderung: %+v %v", j, err)
	}
	c.run(3 * time.Second)
	if _, _, p, _ = m.CloudPeer(ctx, pid); p.Keepalive != "00:00:00" || len(p.AllowedIPs) != 1 || p.AllowedIPs[0].Network != "10.7.0.0/24" {
		t.Fatalf("nach der Aenderung: %+v", p)
	}

	// Routen mit Pruefung
	for _, bad := range []struct {
		in  RouteInput
		err error
	}{{RouteInput{Destination: "192.168.50.0", Peer: pid}, ErrRouteDest}, {RouteInput{Destination: "0.0.0.0/0", Peer: pid}, ErrRouteDest},
		{RouteInput{Destination: "10.7.0.128/25", Peer: pid}, ErrRouteOverlap}, {RouteInput{Destination: "192.168.50.0/24", Peer: "fremd"}, ErrCloudUnknown},
		{RouteInput{Destination: "192.168.50.0/24", Peer: pid, Gateway: "10.7.0.2"}, ErrRouteGateway}, {RouteInput{Destination: "fd00:50::/64", Peer: pid, Gateway: "10.7.0.10"}, ErrRouteGateway}} {
		if _, err := m.CloudAddRoute(ctx, "admin", rid, bad.in); !errors.Is(err, bad.err) {
			t.Fatalf("%+v: %v", bad.in, err)
		}
	}
	j, err = m.CloudAddRoute(ctx, "admin", rid, RouteInput{Destination: "192.168.50.7/24", Peer: pid})
	if err != nil || j.Subject != "192.168.50.0/24" || j.Steps[0].Args["gateway"] != "10.7.0.10" || j.Steps[0].Args["distance"] != "1" {
		t.Fatalf("Route: %+v %v", j, err)
	}
	c.run(5 * time.Second)
	route := c.job(j.ID, JobDone).Vars["route"]
	routeID, _ := strconv.ParseInt(route, 10, 64)
	if _, err := m.CloudAddRoute(ctx, "admin", rid, RouteInput{Destination: "192.168.50.0/24", Peer: first}); !errors.Is(err, ErrRouteDup) {
		t.Fatalf("doppeltes Ziel: %v", err)
	}
	// IPv6-Route ueber den ersten Peer; eine Route aendern = loeschen und neu anlegen
	if j, err = m.CloudAddRoute(ctx, "admin", rid, RouteInput{Destination: "fd00:50::/64", Peer: first, Distance: 5}); err != nil || j.Steps[0].Args["gateway"] != "fd64::2" {
		t.Fatalf("IPv6-Route: %+v %v", j, err)
	}
	if j, err = m.CloudChangeRoute(ctx, "admin", rid, routeID, RouteInput{Destination: "192.168.50.0/24", Peer: first}); err != nil || j.Total() != 2 || j.Steps[1].Args["gateway"] != "10.7.0.2" {
		t.Fatalf("Route aendern: %+v %v", j, err)
	}
	c.run(5 * time.Second)
	c.job(j.ID, JobDone)
	r := m.Cloud(ctx, false).Router(rid)
	if len(r.Routes) != 4 || r.Routes[3].Destination != "192.168.50.0/24" || r.Routes[3].Peer != first || r.Routes[3].State != ipv64api.CRReady || r.Routes[2].Distance != 5 {
		t.Fatalf("Routen: %+v", r.Routes)
	}
	if _, err := m.CloudRouteAction(ctx, "admin", rid, r.Routes[0].ID, "delete"); !errors.Is(err, ErrRouteSystem) {
		t.Fatalf("System-Route: %v", err)
	}
	if _, err := m.CloudRouteAction(ctx, "admin", rid, r.Routes[3].ID, "off"); err != nil {
		t.Fatal(err)
	}

	// Portmapping, oeffentliche IP, OSPF, Netz des Gateways, stoppen
	if _, err := m.CloudAddForward(ctx, "admin", gid, ForwardInput{Destination: "10.7.0.10", Port: 0, Protocol: "tcp"}); !errors.Is(err, ErrForward) {
		t.Fatalf("Portmapping ohne Port: %v", err)
	}
	if _, err := m.CloudAddForward(ctx, "admin", gid, ForwardInput{Name: "Web", Destination: "10.7.0.10", Port: 443, Protocol: "TCP"}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CloudAddPublicIP(ctx, "admin", rid); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CloudSetOSPF(ctx, "admin", gid, "", 4, 1); !errors.Is(err, ErrOSPF) {
		t.Fatalf("OSPF Version: %v", err)
	}
	if _, err := m.CloudSetOSPF(ctx, "admin", gid, "", 3, 20); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CloudSaveGateway(ctx, "admin", gid, GatewayInput{IPv4: sp("10.7.0.0/24")}); !errors.Is(err, ErrGatewayNet) {
		t.Fatalf("Netzadresse als Gateway: %v", err)
	}
	if j, err = m.CloudSaveGateway(ctx, "admin", gid, GatewayInput{Name: sp("VPN Gateway"), IPv4: sp("10.7.0.1/24")}); err != nil || j.ID != 0 {
		t.Fatalf("Gateway ohne Aenderung: %+v %v", j, err)
	}
	if _, err := m.CloudSaveGateway(ctx, "admin", gid, GatewayInput{Name: sp("Gateway Zuhause")}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CloudGatewayAction(ctx, "admin", gid, "stop"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CloudGatewayAction(ctx, "admin", gid, "tanzen"); !errors.Is(err, ErrCloudAction) {
		t.Fatalf("unbekannte Aktion: %v", err)
	}
	c.run(3 * time.Second)
	s = m.Cloud(ctx, false)
	r, g = s.Gateway(gid)
	if g.Name != "Gateway Zuhause" || !g.Disabled || g.State != ipv64api.CRReady || g.OSPF == nil || g.OSPF.Version != 3 || g.OSPF.Cost != 20 || len(g.Forwards) != 1 ||
		g.Forwards[0].State != ipv64api.CRReady || len(r.PublicIPs) != 1 || !r.Routes[3].Disabled {
		t.Fatalf("Stand: %+v %+v", g, r)
	}
	jobs, _ := m.Jobs(ctx)
	for _, x := range jobs {
		if x.State != JobDone {
			t.Fatalf("nicht erledigt: %+v", x)
		}
	}

	// Peer loeschen nimmt seine Routen mit; mit dem letzten Gateway verschwindet der Cloud Router
	if j, err = m.CloudPeerAction(ctx, "admin", first, "delete"); err != nil || j.Total() != 3 || j.Steps[2].Op != "peer.delete" {
		t.Fatalf("Peer loeschen: %+v %v", j, err)
	}
	c.run(3 * time.Second)
	c.job(j.ID, JobDone)
	if r = m.Cloud(ctx, false).Router(rid); len(r.Routes) != 2 || len(r.Gateways[0].Peers) != 1 {
		t.Fatalf("nach dem Loeschen des Peers: %+v", r)
	}
	if j, err = m.CloudGatewayAction(ctx, "admin", gid, "delete"); err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	c.job(j.ID, JobDone)
	if s = m.Cloud(ctx, false); len(s.Routers) != 0 || s.Account.Routers.Used != 0 {
		t.Fatalf("Cloud Router noch da: %+v", s)
	}
}

// TestCloudJobResume: Node64 stirbt, nachdem die Anfrage zum Anlegen raus ist, aber bevor die Antwort gespeichert
// wurde. Beim Weitermachen uebernimmt der Auftrag den entstandenen Peer, statt einen zweiten anzulegen.
func TestCloudJobResume(t *testing.T) {
	c := cloudModule(t)
	ctx := context.Background()
	m := c.m
	j, _ := m.CloudAddRouter(ctx, "admin", "Zuhause")
	c.run(3 * time.Second)
	gid := c.job(j.ID, JobDone).Vars["gateway"]
	j, err := m.CloudAddPeer(ctx, "admin", gid, PeerInput{Name: sp("Handy"), Keepalive: ip(25)})
	if err != nil {
		t.Fatal(err)
	}
	// Stand wie kurz vor dem Abschicken festhalten, dann legt "die verlorene Anfrage" den Peer an
	g, _ := c.key.c.Gateway(ctx, crfake.Key, gid)
	j.State, j.Steps[0].State, j.Steps[0].Seen, j.Steps[0].Since = JobRunning, stepSending, []string{g.Peers[0].ID}, c.clock.Unix()
	if err := m.st.SaveJob(ctx, j); err != nil {
		t.Fatal(err)
	}
	lost, err := c.key.c.CreatePeer(ctx, crfake.Key, gid, "Handy")
	if err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	done := c.job(j.ID, JobDone)
	if done.Vars["peer"] != lost.ID || done.Steps[0].Made != "peer:"+lost.ID {
		t.Fatalf("nicht uebernommen: %+v", done)
	}
	if _, _, peers := c.srv.Count(); peers != 2 {
		t.Fatalf("Peers: %d (doppelt angelegt?)", peers)
	}
	if _, _, p, _ := m.CloudPeer(ctx, lost.ID); p.Keepalive != "00:00:25" {
		t.Fatalf("Einstellungen nicht gesetzt: %+v", p)
	}
}

// TestCloudJobTimeout: dauert ein Schritt zu lange, bleibt der Auftrag stehen. Fortsetzen macht an derselben Stelle
// weiter; Abbrechen raeumt weg, was der Auftrag angelegt hat.
func TestCloudJobTimeout(t *testing.T) {
	c := cloudModule(t)
	ctx := context.Background()
	m := c.m
	j, _ := m.CloudAddRouter(ctx, "admin", "Zuhause")
	c.run(3 * time.Second)
	gid := c.job(j.ID, JobDone).Vars["gateway"]

	c.srv.Delay["peer"] = 10 * time.Minute
	j, _ = m.CloudAddPeer(ctx, "admin", gid, PeerInput{Name: sp("Handy"), Keepalive: ip(25)})
	c.run(20 * time.Second)
	failed := c.job(j.ID, JobFailed)
	if failed.Code != JobErrTimeout || failed.Pos() != 1 || failed.Cleaned {
		t.Fatalf("stehen geblieben: %+v", failed)
	}
	if err := m.DismissJob(ctx, j.ID); err != nil { // aus der Liste nehmen geht, fortsetzen danach nicht mehr
		t.Fatal(err)
	}
	if err := m.RetryJob(ctx, j.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("entfernter Auftrag: %v", err)
	}

	// noch einmal: stehen bleiben, fortsetzen, fertig
	j, _ = m.CloudAddPeer(ctx, "admin", gid, PeerInput{Name: sp("Laptop"), Keepalive: ip(25)})
	c.run(20 * time.Second)
	c.job(j.ID, JobFailed)
	if err := m.RetryJob(ctx, j.ID); err != nil {
		t.Fatal(err)
	}
	if err := m.RetryJob(ctx, j.ID); !errors.Is(err, ErrJobState) {
		t.Fatalf("zweimal fortsetzen: %v", err)
	}
	c.tick(9 * time.Minute)
	c.run(3 * time.Second)
	c.job(j.ID, JobDone)

	// stehen bleiben im zweiten Schritt (Einstellungen), dann abbrechen: der neue Peer verschwindet wieder
	c.srv.Delay["peer"], c.srv.Delay["patch"] = 4*time.Second, 10*time.Minute
	_, _, before := c.srv.Count()
	j, _ = m.CloudAddPeer(ctx, "admin", gid, PeerInput{Name: sp("Tablet"), Keepalive: ip(25)})
	c.run(20 * time.Second)
	if failed = c.job(j.ID, JobFailed); failed.Pos() != 2 || failed.Vars["peer"] == "" {
		t.Fatalf("zweiter Schritt: %+v", failed)
	}
	if _, _, n := c.srv.Count(); n != before+1 {
		t.Fatalf("Peer nicht angelegt: %d", n)
	}
	if err := m.CancelJob(ctx, j.ID); err != nil {
		t.Fatal(err)
	}
	if x := c.job(j.ID, JobCanceled); !x.Cleaned {
		t.Fatal("nicht aufgeraeumt")
	}
	c.run(3 * time.Second)
	if _, _, n := c.srv.Count(); n != before {
		t.Fatalf("Peer nicht entfernt: %d statt %d", n, before)
	}
	jobs, _ := m.Jobs(ctx)
	if jobs[0].Kind != "cleanup" || jobs[0].State != JobDone || jobs[0].Subject != "Tablet" {
		t.Fatalf("Aufraeumen: %+v", jobs[0])
	}
	if err := m.CancelJob(ctx, j.ID); !errors.Is(err, ErrJobState) {
		t.Fatalf("zweimal abbrechen: %v", err)
	}
}

// TestCloudJobRejected: lehnt ipv64 ab (Grenze der Kontoklasse, obwohl vorher Platz war), bleibt der Auftrag mit klarem
// Code stehen und versucht es nicht erneut. Zu viele Anfragen und Serverfehler dagegen werden wiederholt.
func TestCloudJobRejected(t *testing.T) {
	c := cloudModule(t)
	ctx := context.Background()
	m := c.m
	j, _ := m.CloudAddRouter(ctx, "admin", "Zuhause")
	c.srv.FailOnce("POST /cloud-routers", 429) // einmal "zu viele Anfragen": spaeter erneut
	c.run(3 * time.Second)
	gid := c.job(j.ID, JobDone).Vars["gateway"]
	if nr, _, _ := c.srv.Count(); nr != 1 {
		t.Fatalf("Cloud Router: %d", nr)
	}
	j, _ = m.CloudAddPeer(ctx, "admin", gid, PeerInput{Name: sp("Handy")})
	c.srv.Peers = 1 // inzwischen im Portal etwas angelegt
	c.srv.Calls()
	c.run(3 * time.Second)
	failed := c.job(j.ID, JobFailed)
	if failed.Code != "limit_reached" || !failed.Cleaned || !strings.Contains(failed.Error, "Peer limit") {
		t.Fatalf("abgelehnt: %+v", failed)
	}
	posts := 0
	for _, call := range c.srv.Calls() {
		if strings.HasPrefix(call, "POST ") {
			posts++
		}
	}
	if posts != 1 {
		t.Fatalf("erneut versucht: %d", posts)
	}
	if err := m.RetryJob(ctx, j.ID); !errors.Is(err, ErrJobState) {
		t.Fatalf("fortsetzen nach Ablehnung: %v", err)
	}
	// ohne Key bleibt ein Auftrag stehen, statt zu verschwinden
	c.srv.Peers = 64
	j, _ = m.CloudAddPeer(ctx, "admin", gid, PeerInput{Name: sp("Handy")})
	c.key.key = ""
	c.run(3 * time.Second)
	if x := c.job(j.ID, JobFailed); x.Code != JobErrNoKey {
		t.Fatalf("ohne Key: %+v", x)
	}
	c.key.key = crfake.Key
	if err := m.RetryJob(ctx, j.ID); err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	c.job(j.ID, JobDone)
}

// TestJobLoop: die Abarbeitung im Hintergrund laeuft mit Start und endet mit Stop.
func TestJobLoop(t *testing.T) {
	c := cloudModule(t)
	ctx := context.Background()
	m := c.m
	c.srv.Fast(0)
	m.now = time.Now
	m.running = false
	if err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	j, err := m.CloudAddRouter(ctx, "admin", "Zuhause")
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		x, _ := m.st.Job(ctx, j.ID)
		if x.State == JobDone {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("nicht fertig: %+v", x)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := m.Stop(ctx); err != nil {
		t.Fatal(err)
	}
}
