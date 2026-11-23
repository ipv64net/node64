package vpn64

import (
	"context"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// routerNets: die Netze der Node mit Router - so wie im Heimnetz hinter einer FRITZ!Box.
func routerHost() HostNets {
	return HostNets{Detected: true, Home: pfxs("192.168.178.0/24"), Local: []NetUse{{pfx("192.168.178.0/24"), "iface:eth0"}},
		Gateway: netip.MustParseAddr("192.168.178.1"), Addr4: netip.MustParseAddr("192.168.178.10")}
}

// fakeRouter spielt den Router: er antwortet auf einem Port, und Proben nur fuer die Marken, deren Route er kennt.
type fakeRouter struct {
	mu     sync.Mutex
	port   uint16          // darauf antwortet er (0 = auf keinem)
	routes map[uint32]bool // Marken der Proben, deren Antwort zurueckfindet
	asked  []netip.AddrPort
}

func (f *fakeRouter) dial(_ context.Context, mark uint32, dst netip.AddrPort) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, dst)
	switch {
	case dst.Port() != f.port:
		return context.DeadlineExceeded
	case mark == 0, f.routes[mark]:
		return syscall.ECONNREFUSED // abgelehnt ist auch eine Antwort
	}
	return context.DeadlineExceeded
}

func TestProbes(t *testing.T) {
	servers := []Server{
		{Name: "Familie", Enabled: true, NAT: false, Net4: pfx("10.8.0.0/24"), Net6: pfx("fd64:1::/64")},
		{Name: "Gäste", Enabled: true, NAT: true, Net4: pfx("10.9.0.0/24"), Net6: pfx("fd64:2::/64")},
		{Name: "Aus", Enabled: false, NAT: false, Net4: pfx("10.10.0.0/24"), Net6: pfx("fd64:3::/64")},
	}
	routes := homeRoutes(pfxs("192.168.60.0/24", "10.7.0.3/32", "192.168.60.0/24", "fd00:60::/64", "192.168.60.128/25"), servers)
	var got []string
	for _, r := range routes {
		got = append(got, r.Net.String()+"|"+r.Server)
	}
	want := "10.7.0.3/32|,192.168.60.0/24|,fd00:60::/64|,10.8.0.0/24|Familie,fd64:1::/64|Familie"
	if strings.Join(got, ",") != want {
		t.Fatalf("Routen: %v", got)
	}
	probes := buildProbes(routes, []netip.Addr{netip.MustParseAddr("10.8.0.1"), netip.MustParseAddr("10.8.0.254"), netip.MustParseAddr("10.8.0.253")})
	if len(probes) != 3 || probes[0].Src.String() != "10.7.0.3" || probes[1].Src.String() != "192.168.60.254" || probes[2].Src.String() != "10.8.0.252" ||
		probes[0].Mark != probeMark+1 || probes[2].Mark != probeMark+3 {
		t.Fatalf("Proben: %+v", probes)
	}
	gw := netip.MustParseAddr("192.168.178.1")
	rules := probeRules(probes, gw)
	if len(rules) != 3 || rules[1].Chain != ChainPostrouting || rules[1].Mark != probeMark+2 || rules[1].Dst.String() != "192.168.178.1/32" || rules[1].To.String() != "192.168.60.254" ||
		rules[1].Verdict != VerdictSNAT {
		t.Fatalf("Regeln: %+v", rules)
	}
	if len(probeRules(probes, netip.Addr{})) != 0 {
		t.Fatal("ohne Router keine Regeln")
	}
	var many []netip.Prefix
	for i := 0; i < 60; i++ {
		many = append(many, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 20, byte(i), 0}), 24))
	}
	// der Absender ist nie eine eigene Adresse; ein Netz ganz aus eigenen Adressen bekommt keine Probe
	for net, want := range map[string]string{"10.9.0.0/30": "10.9.0.1", "10.9.0.4/31": "10.9.0.5", "10.9.0.9/32": "10.9.0.9", "10.9.0.12/30": ""} {
		a, ok := probeSrc(pfx(net), map[netip.Addr]bool{netip.MustParseAddr("10.9.0.2"): true, netip.MustParseAddr("10.9.0.13"): true, netip.MustParseAddr("10.9.0.14"): true})
		if got := a.String(); ok != (want != "") || ok && got != want {
			t.Fatalf("Absender in %s: %s %v", net, got, ok)
		}
	}
	if n := len(buildProbes(homeRoutes(many, nil), nil)); n != maxProbes {
		t.Fatalf("Obergrenze: %d", n)
	}
}

// TestCheckRoutes: die Pruefung fragt den Router je Route mit einer eigenen Marke; Antwort = sitzt, keine = fehlt.
func TestCheckRoutes(t *testing.T) {
	m, eng := testModule(t)
	ctx := context.Background()
	m.hostNets = routerHost
	router := &fakeRouter{port: 80, routes: map[uint32]bool{probeMark + 1: true}}
	m.routeDial = router.dial
	if err := m.SetEndpoint(ctx, "vpn.example.org"); err != nil {
		t.Fatal(err)
	}
	s, _ := m.Suggest(ctx)
	s.Name, s.NAT = "Familie", false
	s, err := m.SaveServer(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.SiteManual(ctx, "Büro", s.UID, "192.168.60.0/24"); err != nil {
		t.Fatal(err)
	}
	routes, chk := m.RouterRoutes(ctx)
	if chk != nil || len(routes) != 3 || routes[0].Net != pfx("192.168.60.0/24") || routes[0].Server != "" || routes[1].Net != pfx("10.8.0.0/24") || routes[1].Server != "Familie" ||
		!routes[2].Net.Addr().Is6() || routes[0].State != "" {
		t.Fatalf("Routen vor der Pruefung: %+v %v", routes, chk)
	}
	// die Regeln der Proben stehen vor allen anderen
	_, rules, _, _ := eng.snapshot()
	if len(rules) < 3 || rules[0].Verdict != VerdictSNAT || rules[0].Mark != probeMark+1 || rules[0].To.String() != "192.168.60.254" || rules[1].Mark != probeMark+2 ||
		rules[1].To.String() != "10.8.0.254" || rules[2].Verdict == VerdictSNAT {
		t.Fatalf("Regeln: %+v", rules[:3])
	}

	res := m.CheckRoutes(ctx)
	if res.Port != 80 || res.Gateway.String() != "192.168.178.1" || res.Results[pfx("192.168.60.0/24")].State != RouteOK || res.Results[pfx("10.8.0.0/24")].State != RouteMissing ||
		res.Results[routes[2].Net].Why != WhyV6 {
		t.Fatalf("Pruefung: %+v", res)
	}
	for _, dst := range router.asked { // gefragt wird nur der Router
		if dst.Addr().String() != "192.168.178.1" {
			t.Fatalf("Probe an %s", dst)
		}
	}
	routes, chk = m.RouterRoutes(ctx)
	if chk == nil || routes[0].State != RouteOK || routes[1].State != RouteMissing || routes[2].State != RouteUnknown {
		t.Fatalf("Routen nach der Pruefung: %+v", routes)
	}

	// der Router antwortet auf keinem Port, es gibt keinen, Bridge-Netz: nicht pruefbar - mit Grund
	router.port = 0
	if res = m.CheckRoutes(ctx); res.Port != 0 || res.Results[pfx("10.8.0.0/24")].Why != WhySilent || res.Results[routes[2].Net].Why != WhyV6 {
		t.Fatalf("stummer Router: %+v", res)
	}
	router.port = 80
	m.hostNets = func() HostNets { h := routerHost(); h.Gateway = netip.Addr{}; return h }
	if res = m.CheckRoutes(ctx); res.Results[pfx("10.8.0.0/24")].Why != WhyGateway {
		t.Fatalf("ohne Router: %+v", res)
	}
	m.hostNets = routerHost
	m.prereq = func() Prereq { return buildPrereq(true, "6.1.0", true, true, true, true, false) }
	n := len(router.asked)
	if res = m.CheckRoutes(ctx); res.Results[pfx("192.168.60.0/24")].Why != WhyBridge || len(router.asked) != n {
		t.Fatalf("Bridge-Netz: %+v", res)
	}
	m.prereq = func() Prereq { return buildPrereq(true, "6.1.0", true, true, true, false, false) }

	// die Marke laesst sich nicht setzen
	m.routeDial = func(_ context.Context, mark uint32, _ netip.AddrPort) error {
		if mark != 0 {
			return syscall.EPERM
		}
		return nil
	}
	if res = m.CheckRoutes(ctx); res.Results[pfx("10.8.0.0/24")].Why != WhyUnsupported {
		t.Fatalf("ohne Recht: %+v", res)
	}

	// NAT an: das VPN-Netz braucht keine Route mehr
	s.NAT = true
	if _, err := m.SaveServer(ctx, s); err != nil {
		t.Fatal(err)
	}
	if routes, _ = m.RouterRoutes(ctx); len(routes) != 1 || routes[0].Net != pfx("192.168.60.0/24") {
		t.Fatalf("Routen mit NAT: %+v", routes)
	}
}

// TestRoutesPage: Liste und Pruefung im Reiter Standorte, Verweis am VPN-Server, API.
func TestRoutesPage(t *testing.T) {
	m, _ := testModule(t)
	ctx := context.Background()
	m.hostNets = routerHost
	router := &fakeRouter{port: 53, routes: map[uint32]bool{}}
	m.routeDial = router.dial
	m.running = false
	w := newWeb(t, m)
	w.post("/vpn64/servers", url.Values{"name": {"Familie"}, "node_endpoint": {"vpn.example.org"}})
	if body := w.page("/vpn64/sites"); strings.Contains(body, `id="vpn64-sites-router"`) || strings.Contains(w.page("/vpn64/servers"), "#vpn64-sites-router") {
		t.Fatal("mit NAT braucht der Router keine Route")
	}
	servers, _ := m.st.Servers(ctx)
	s := servers[0]
	s.NAT = false
	if _, err := m.SaveServer(ctx, s); err != nil {
		t.Fatal(err)
	}
	w.page("/vpn64/servers", `href="/vpn64/sites#vpn64-sites-router"`, "Route im Router ansehen und prüfen")
	body := w.page("/vpn64/sites", `id="vpn64-sites-router"`, `data-route="10.8.0.0/24" data-route-state=""`, "VPN-Server „Familie“ (NAT aus)", `<span class="font-monospace">192.168.178.10</span>`,
		`id="vpn64-routes-check"`, "Ändert nichts", "ohne „NAT ins Heimnetz“")
	if strings.Contains(body, "Damit auch Geräte im Heimnetz sie erreichen") || strings.Contains(body, `id="vpn64-routes-missing"`) {
		t.Fatal("Hinweis zu Standorten bzw. fehlender Route ohne Anlass")
	}

	// pruefen: der Router kennt die Route nicht
	if loc := w.post("/vpn64/sites/routes/check", url.Values{}); loc != routesPath {
		t.Fatalf("pruefen: %s", loc)
	}
	w.page("/vpn64/sites", `data-route="10.8.0.0/24" data-route-state="missing"`, "keine Antwort", `id="vpn64-routes-missing"`, "am Router 192.168.178.1 (TCP-Port 53)", "IPv6 wird nicht geprüft")
	// Route eingetragen, noch einmal
	router.mu.Lock()
	router.routes[probeMark+1] = true
	router.mu.Unlock()
	w.post("/vpn64/sites/routes/check", url.Values{})
	body = w.page("/vpn64/sites", `data-route="10.8.0.0/24" data-route-state="ok"`, "Route sitzt")
	if strings.Contains(body, `id="vpn64-routes-missing"`) {
		t.Fatal("Hinweis auf eine fehlende Route, obwohl sie sitzt")
	}

	// API: Liste mit dem letzten Ergebnis, pruefen
	_, body = w.do("GET", "/api/vpn64/sites/routes", nil)
	for _, want := range []string{`"network":"10.8.0.0/24"`, `"gateway":"192.168.178.10"`, `"server":"Familie"`, `"state":"ok"`, `"router":"192.168.178.1"`, `"port":53`, `"reason":"v6"`, `"checked":"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("API ohne %s: %s", want, body)
		}
	}
	router.mu.Lock()
	router.port = 0
	router.mu.Unlock()
	if resp, body := w.do("POST", "/api/vpn64/sites/routes/check", url.Values{}); resp.StatusCode != 200 || !strings.Contains(body, `"reason":"silent"`) || strings.Contains(body, `"port"`) {
		t.Fatalf("API pruefen: %d %s", resp.StatusCode, body)
	}
	w.page("/vpn64/sites", "der Router antwortet auf keine Probe", "ohne Ergebnis")
}

// TestOverviewLinks: eine Node, die sich selbst mit einem anderen Standort verbindet, zeigt Standort und Verbindung
// in der Uebersicht - auch ganz ohne eigenen VPN-Server.
func TestOverviewLinks(t *testing.T) {
	p := newSitePair(t)
	ctx := context.Background()
	a, b := p.a, p.b
	a.after = func(_ time.Duration, f func()) { go f() }
	b.running = false
	wb := newWeb(t, b)
	if err := a.SetEndpoint(ctx, "a.example.org"); err != nil {
		t.Fatal(err)
	}
	sa := p.server(a, "Familie", "")
	text, site, err := a.SiteInvite(ctx, "Standort B", sa.UID)
	if err != nil {
		t.Fatal(err)
	}
	if body := wb.page("/vpn64", `id="vpn64-setup"`); strings.Contains(body, `id="vpn64-topo"`) {
		t.Fatal("Uebersicht ohne Server und ohne Verbindung zeigt Karten")
	}
	if loc := wb.post("/vpn64/sites/direct/join", url.Values{"invite": {text}}); loc != directPath {
		t.Fatalf("einfuegen: %s", loc)
	}
	links, _ := b.st.Links(ctx)
	uid := links[0].UID
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		l, _ := b.st.Link(ctx, uid)
		d, _ := a.st.Device(ctx, site.UID)
		if !l.Fresh && !d.Pending && !l.Synced.IsZero() {
			break
		} else if time.Now().After(end) {
			t.Fatal("erster Abgleich wird nicht fertig")
		}
	}
	// ohne VPN-Server: Standort links, Verbindung in der Mitte, Linie ins Heimnetz; der Assistent bleibt darunter
	body := wb.page("/vpn64", `id="vpn64-topo"`, `id="vpn64-s-`+uid+`"`, `id="vpn64-l-`+uid+`"`, "Standort-Verbindung", "a.example.org:51820", "verbindet sich mit", "Direkt verbunden",
		`id="vpn64-setup"`, `{&#34;a&#34;:&#34;vpn64-s-`+uid+`&#34;,&#34;b&#34;:&#34;vpn64-l-`+uid+`&#34;,&#34;st&#34;:&#34;idle&#34;}`,
		`{&#34;a&#34;:&#34;vpn64-l-`+uid+`&#34;,&#34;b&#34;:&#34;vpn64-t-home&#34;,&#34;st&#34;:&#34;idle&#34;}`, `<span class="vpn-cs font-monospace">10.8.0.0/24 &#43;2</span>`)
	if strings.Contains(body, `id="vpn64-stats"`) || strings.Index(body, `id="vpn64-topo"`) > strings.Index(body, `id="vpn64-setup"`) {
		t.Fatal("ohne VPN-Server: Zahlen gezeigt bzw. der Assistent steht vor den Karten")
	}
	// verbunden
	l, _ := b.st.Link(ctx, uid)
	p.eb.mu.Lock()
	p.eb.stats = map[string]map[string]PeerStat{"n64s2s0": {l.PeerKey: {Endpoint: "198.51.100.7:51820", LastHandshake: time.Now()}}}
	p.eb.mu.Unlock()
	wb.page("/vpn64", `&#34;b&#34;:&#34;vpn64-l-`+uid+`&#34;,&#34;st&#34;:&#34;on&#34;}`, `&#34;b&#34;:&#34;vpn64-t-home&#34;,&#34;st&#34;:&#34;on&#34;}`, "verbunden mit Node64")
	// mit eigenem VPN-Server: Zahlen, Karten, kein Assistent
	wb.post("/vpn64/servers", url.Values{"name": {"Ferienhaus"}, "node_endpoint": {"b.example.org"}})
	body = wb.page("/vpn64", `id="vpn64-stats"`, `id="vpn64-s-`+uid+`"`, `id="vpn64-l-`+uid+`"`)
	if strings.Contains(body, `id="vpn64-setup"`) {
		t.Fatal("Assistent trotz VPN-Server")
	}
	// ausgeschaltet: Linie aus, keine ins Heimnetz
	off := false
	if _, err := b.SetLink(ctx, uid, &off, nil); err != nil {
		t.Fatal(err)
	}
	body = wb.page("/vpn64", `&#34;b&#34;:&#34;vpn64-l-`+uid+`&#34;,&#34;st&#34;:&#34;off&#34;}`, "ausgeschaltet")
	if strings.Contains(body, `&#34;a&#34;:&#34;vpn64-l-`+uid) {
		t.Fatal("Linie ins Heimnetz trotz ausgeschalteter Verbindung")
	}
	// die erreichbare Seite zeigt den Standort bei den Geraeten ihres Servers, ohne eigene Verbindungskarte
	a.mu.Lock()
	a.running = false // newWeb startet das Modul selbst
	a.mu.Unlock()
	wa := newWeb(t, a)
	if body = wa.page("/vpn64", `id="vpn64-n-`+site.UID+`"`, "Standort B"); strings.Contains(body, "Standort-Verbindung") {
		t.Fatal("erreichbare Seite zeigt eine Verbindungskarte")
	}
}
