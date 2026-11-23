package vpn64

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

// sitePair: zwei Nodes - A ist von aussen erreichbar (Heimnetz 192.168.178.0/24), B verbindet sich (192.168.50.0/24).
// Der Abgleich laeuft ohne Netz direkt von B in A hinein; was A "spaeter" tut (Schluessel umstellen), sammelt later.
type sitePair struct {
	t      *testing.T
	a, b   *Module
	ea, eb *fakeEngine
	later  []func()
	lose   bool // die naechste Antwort von A geht verloren
}

func newSitePair(t *testing.T) *sitePair {
	t.Helper()
	p := &sitePair{t: t}
	p.a, p.ea = testModule(t)
	p.b, p.eb = testModule(t)
	p.b.hostNets = func() HostNets {
		return HostNets{Detected: true, Home: pfxs("192.168.50.0/24"), Local: []NetUse{{pfx("192.168.50.0/24"), "iface:eth0"}}}
	}
	p.a.after = func(_ time.Duration, f func()) { p.later = append(p.later, f) }
	p.b.s2sDo = func(ctx context.Context, l Link, req syncReq) (syncResp, error) {
		resp, err := p.a.siteSync(ctx, l.Addrs[0].Addr(), l.Secret, req)
		if p.lose {
			p.lose = false
			p.runLater() // A hat geantwortet und stellt um - nur kam die Antwort nie an
			return syncResp{}, errors.New("antwort verloren")
		}
		return resp, err
	}
	return p
}

func (p *sitePair) runLater() {
	fs := p.later
	p.later = nil
	for _, f := range fs {
		f()
	}
}

func (p *sitePair) server(m *Module, name, net4 string) Server {
	p.t.Helper()
	ctx := context.Background()
	s, err := m.Suggest(ctx)
	if err != nil {
		p.t.Fatal(err)
	}
	s.Name = name
	if net4 != "" {
		s.Net4 = pfx(net4)
	}
	if s, err = m.SaveServer(ctx, s); err != nil {
		p.t.Fatal(err)
	}
	return s
}

func peerAllowed(e *fakeEngine, key string) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, st := range e.states {
		for _, d := range st.Devices {
			if d.PublicKey == key {
				return joinPrefixes(ServerAllowed(st.Server, d))
			}
		}
	}
	return ""
}

func hasRuleOn(e *fakeEngine, in, chain, src, dst, verdict string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, r := range e.rules {
		if r.In == in && r.Chain == chain && r.Verdict == verdict && r.Src.IsValid() && r.Src.String() == src && (dst == "" || (r.Dst.IsValid() && r.Dst.String() == dst)) {
			return true
		}
	}
	return false
}

func TestInvite(t *testing.T) {
	priv, _ := NewPrivateKey()
	pub, _ := PublicKey(priv)
	psk, _ := NewPSK()
	inv := Invite{V: 1, Name: "Zuhause", Endpoint: "vpn.example.org:51820", Pub: pub, PSK: psk, Key: priv, Addrs: []string{"10.8.0.2", "fd64::2"}, Peer: []string{"10.8.0.1", "fd64::1"},
		Port: SyncPort, Nets: []string{"192.168.178.0/24", "10.8.0.0/24"}, Secret: "0123456789abcdef0123456789abcdef", Exp: 1900000000, MTU: 1420}
	text := inv.Encode()
	if !strings.HasPrefix(text, invitePrefix) || strings.ContainsAny(text, " \n+/=") {
		t.Fatalf("Form: %s", text)
	}
	got, err := DecodeInvite("  " + text[:40] + "\n" + text[40:] + "\r\n")
	if err != nil || got.Endpoint != inv.Endpoint || got.Key != priv || len(got.Nets) != 2 || got.MTU != 1420 {
		t.Fatalf("%+v %v", got, err)
	}
	bad := []func(*Invite){func(i *Invite) { i.V = 2 }, func(i *Invite) { i.Endpoint = "vpn.example.org" }, func(i *Invite) { i.Key = "x" }, func(i *Invite) { i.Addrs = nil },
		func(i *Invite) { i.Peer = []string{"keine"} }, func(i *Invite) { i.Nets = []string{"192.168.178.0"} }, func(i *Invite) { i.Secret = "kurz" }, func(i *Invite) { i.Port = 0 }}
	for n, f := range bad {
		x := inv
		f(&x)
		if _, err := DecodeInvite(x.Encode()); !errors.Is(err, ErrInvite) {
			t.Errorf("Fall %d angenommen", n)
		}
	}
	for _, s := range []string{"", "irgendwas", invitePrefix + "%%%", invitePrefix + "e30"} {
		if _, err := DecodeInvite(s); !errors.Is(err, ErrInvite) {
			t.Errorf("angenommen: %q", s)
		}
	}
}

// TestDirectSites: zwei Node64 direkt verbinden - Einladung, Einloesen, eigener Schluessel, Abgleich der Netze.
func TestDirectSites(t *testing.T) {
	p := newSitePair(t)
	ctx := context.Background()
	a, b := p.a, p.b
	sa := p.server(a, "Familie", "")
	if _, _, err := a.SiteInvite(ctx, "Standort B", sa.UID); !errors.Is(err, ErrNoEndpoint) {
		t.Fatalf("ohne Adresse von aussen: %v", err)
	}
	if err := a.SetEndpoint(ctx, "a.example.org"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.SiteInvite(ctx, "", sa.UID); !errors.Is(err, ErrName) {
		t.Fatalf("ohne Name: %v", err)
	}
	text, site, err := a.SiteInvite(ctx, "Standort B", sa.UID)
	if err != nil || !site.IsSite() || !site.Pending || site.SyncHash == "" || site.PrivateKey != "" || site.Expires.Sub(time.Now()) < 23*time.Hour {
		t.Fatalf("Einladung: %+v %v", site, err)
	}
	inv, err := DecodeInvite(text)
	if err != nil || inv.Endpoint != "a.example.org:51820" || inv.Pub != sa.PublicKey || inv.Addrs[0] != "10.8.0.2" || inv.Peer[0] != "10.8.0.1" || inv.Port != SyncPort ||
		strings.Join(inv.Nets, " ") != "10.8.0.0/24 192.168.178.0/24 "+sa.Net6.String() || strings.Contains(text, inv.Secret) {
		t.Fatalf("Inhalt: %+v %v", inv, err)
	}
	// A: der Standort ist ein Peer am VPN-Server mit dem Schluessel aus der Einladung, noch ohne Netze
	tmpPub, _ := PublicKey(inv.Key)
	if got := peerAllowed(p.ea, tmpPub); got != "10.8.0.2/32, "+strings.Replace(sa.Net6.String(), "::/64", "::2/128", 1) {
		t.Fatalf("A vor dem Einloesen: %q", got)
	}
	if _, err := a.SiteJoin(ctx, text); !errors.Is(err, ErrInviteOwn) {
		t.Fatalf("eigene Einladung: %v", err)
	}

	// B hat einen frischen VPN-Server mit demselben Netz wie A: der Tunnel braeuchte Adressen, die hier vergeben sind
	sb := p.server(b, "Familie", "")
	var oe *OverlapError
	if _, err := b.SiteJoin(ctx, text); !errors.As(err, &oe) || oe.Net.String() != "10.8.0.0/24" || oe.With.What != "server:Familie" {
		t.Fatalf("gleiches VPN-Netz: %v", err)
	}
	sb.Net4 = pfx("10.8.10.0/24")
	if sb, err = b.SaveServer(ctx, sb); err != nil {
		t.Fatal(err)
	}
	// gleiches Heimnetz an beiden Standorten: nicht einrichten
	home := b.hostNets
	b.hostNets = a.hostNets
	var ce *ClashError
	if _, err := b.SiteJoin(ctx, text); !errors.As(err, &ce) || !ce.Direct || ce.Net.String() != "192.168.178.0/24" {
		t.Fatalf("gleiches Heimnetz: %v", err)
	}
	b.hostNets = home
	if _, err := b.SiteJoin(ctx, "n64site1-kaputt"); !errors.Is(err, ErrInvite) {
		t.Fatalf("kaputte Einladung: %v", err)
	}

	// einloesen: B bekommt eine eigene Schnittstelle, die sich mit A verbindet
	l, err := b.SiteJoin(ctx, "  "+text+"\n")
	if err != nil || l.Name != "Node64" || l.IfName() != "n64s2s0" || !l.Fresh || !l.NAT {
		t.Fatalf("einloesen: %+v %v", l, err)
	}
	if _, err := b.SiteJoin(ctx, text); !errors.Is(err, ErrInviteUsed) {
		t.Fatalf("zweimal eingeloest: %v", err)
	}
	p.eb.mu.Lock()
	links := p.eb.links
	p.eb.mu.Unlock()
	if len(links) != 1 || links[0].IfName() != "n64s2s0" || links[0].Endpoint != "a.example.org:51820" || links[0].PrivateKey != inv.Key || links[0].PeerKey != sa.PublicKey ||
		joinPrefixes(links[0].Addrs) != "10.8.0.2/32, "+strings.Replace(sa.Net6.String(), "::/64", "::2/128", 1) || links[0].Keepalive != Keepalive ||
		joinPrefixes(links[0].Allowed) != "10.8.0.0/24, 192.168.178.0/24, "+sa.Net6.String() {
		t.Fatalf("B im Kernel: %+v", links)
	}
	if !hasRuleOn(p.eb, "n64s2s0", ChainForward, "192.168.178.0/24", "192.168.50.0/24", VerdictAccept) || !hasRuleOn(p.eb, "n64s2s0", ChainForward, "10.8.0.0/24", "10.8.10.0/24", VerdictAccept) {
		t.Fatal("B: Regeln fuer die Verbindung fehlen")
	}

	// erster Abgleich: B meldet seine Netze und einen eigenen Schluessel; A stellt kurz danach um
	if !b.linkSyncAll(ctx) {
		t.Fatal("Abgleich schlaegt fehl")
	}
	if len(p.later) != 1 {
		t.Fatalf("A stellt den Schluessel nicht um: %d", len(p.later))
	}
	p.runLater()
	l, _ = b.st.Link(ctx, l.UID)
	site, _ = a.st.Device(ctx, site.UID)
	ownPub, _ := PublicKey(l.PrivateKey)
	if l.Fresh || l.NextKey != "" || l.PrivateKey == inv.Key || l.Error != "" || l.Synced.IsZero() || site.PublicKey != ownPub || site.Pending || !site.Expires.IsZero() {
		t.Fatalf("eigener Schluessel: link %+v, site %+v", l, site)
	}
	if joinPrefixes(site.Nets) != "10.8.10.0/24, 192.168.50.0/24, "+sb.Net6.String() {
		t.Fatalf("A kennt die Netze von B nicht: %s", joinPrefixes(site.Nets))
	}
	if got := peerAllowed(p.ea, ownPub); got != "10.8.0.2/32, 10.8.10.0/24, 192.168.50.0/24, "+strings.Replace(sa.Net6.String(), "::/64", "::2/128", 1)+", "+sb.Net6.String() {
		t.Fatalf("A im Kernel: %q", got)
	}
	if peerAllowed(p.ea, tmpPub) != "" {
		t.Fatal("der Schluessel aus der Einladung gilt noch")
	}
	// A: was von B kommt, darf ins VPN-Netz und ins Heimnetz - mit NAT, und nicht weiter
	ifa := sa.IfName()
	if !hasRuleOn(p.ea, ifa, ChainForward, "192.168.50.0/24", "192.168.178.0/24", VerdictAccept) || !hasRuleOn(p.ea, ifa, ChainForward, "10.8.0.2/32", "10.8.0.0/24", VerdictAccept) {
		t.Fatal("A: Regeln fuer den Standort fehlen")
	}
	p.ea.mu.Lock()
	nat := false
	for _, r := range p.ea.rules {
		nat = nat || (r.Chain == ChainPostrouting && r.Out == ifa && r.OutNot && r.Src.String() == "192.168.50.0/24")
	}
	p.ea.mu.Unlock()
	if !nat {
		t.Fatal("A: kein NAT fuer das Netz von B")
	}

	// Ansicht auf beiden Seiten
	da, _ := a.DirectSites(ctx)
	db, _ := b.DirectSites(ctx)
	if len(da) != 1 || !da[0].Host || da[0].Manual || da[0].Pending || da[0].Addr != "10.8.0.2" || len(da[0].Nets) != 3 || da[0].Nets[0].State != "on" ||
		len(db) != 1 || db[0].Host || db[0].Pending || db[0].Endpoint != "a.example.org:51820" || db[0].Addr != "10.8.0.1" || len(db[0].Nets) != 3 {
		t.Fatalf("Ansicht: A %+v, B %+v", da, db)
	}

	// Geraet mit "Heimnetz und alle Standorte" an A: erreicht die Netze von B
	if err := a.SetEndpoint(ctx, "a.example.org"); err != nil {
		t.Fatal(err)
	}
	dev, err := a.AddDevice(ctx, Device{Server: sa.UID, Name: "Laptop", Enabled: true, Access: AccessSites})
	if err != nil {
		t.Fatal(err)
	}
	conf, _, err := a.DeviceConfig(ctx, dev.UID)
	if err != nil || !strings.Contains(conf, "192.168.50.0/24") || !strings.Contains(conf, "10.8.10.0/24") {
		t.Fatalf("Konfiguration: %v\n%s", err, conf)
	}
	d4, _ := sa.DeviceAddrs(dev)
	if !hasRuleOn(p.ea, ifa, ChainForward, d4.String(), "192.168.50.0/24", VerdictAccept) {
		t.Fatal("Geraet mit Standorten erreicht B nicht")
	}

	// neue Netze: B startet einen zweiten VPN-Server, A auch - beim naechsten Abgleich kennen es beide
	sb2 := p.server(b, "Gäste", "")
	if !b.linkSyncAll(ctx) {
		t.Fatal("Abgleich nach dem neuen Server von B")
	}
	sa2 := p.server(a, "Gäste", "") // A kennt das neue Netz von B schon und weicht aus
	if sb2.Net4.Overlaps(sa.Net4) || sb2.Net4.Overlaps(sb.Net4) || sa2.Net4.Overlaps(sb2.Net4) || sa2.Net4.Overlaps(sb.Net4) {
		t.Fatalf("Vorschlag ueberschneidet sich: A %s, B %s", sa2.Net4, sb2.Net4)
	}
	if !b.linkSyncAll(ctx) || len(p.later) != 0 {
		t.Fatal("zweiter Abgleich")
	}
	site, _ = a.st.Device(ctx, site.UID)
	l, _ = b.st.Link(ctx, l.UID)
	if !strings.Contains(joinPrefixes(site.Nets), sb2.Net4.String()) || !strings.Contains(joinPrefixes(l.Nets), sa2.Net4.String()) {
		t.Fatalf("neue Netze nicht angekommen: A kennt %s, B kennt %s", joinPrefixes(site.Nets), joinPrefixes(l.Nets))
	}

	if _, err := a.RotateDeviceKeys(ctx, site.UID); !errors.Is(err, ErrSiteKey) {
		t.Fatalf("Schluessel einer verbundenen Node64 erneuert: %v", err)
	}
	// der Abgleich laesst niemanden sonst herein
	if _, err := a.siteSync(ctx, netip.MustParseAddr("10.8.0.2"), "falsch", syncReq{}); !errors.Is(err, ErrSyncAuth) {
		t.Fatalf("falsches Geheimnis: %v", err)
	}
	if _, err := a.siteSync(ctx, netip.MustParseAddr("10.8.0.3"), l.Secret, syncReq{}); !errors.Is(err, ErrSyncAuth) {
		t.Fatalf("falsche Adresse: %v", err)
	}
	if _, err := a.siteSync(ctx, netip.MustParseAddr("10.8.0.2"), l.Secret, syncReq{Nets: []string{"kein netz"}}); !errors.Is(err, ErrSiteNets) {
		t.Fatalf("kaputte Netze: %v", err)
	}
	// ein Schluessel nach dem Einloesen wird nicht mehr getauscht
	other, _ := NewPrivateKey()
	otherPub, _ := PublicKey(other)
	if r, err := a.siteSync(ctx, netip.MustParseAddr("10.8.0.2"), l.Secret, syncReq{PublicKey: otherPub, Nets: prefixStringsOf(site.Nets)}); err != nil || r.Key != "" || len(p.later) != 0 {
		t.Fatalf("Schluessel nach dem Einloesen getauscht: %+v %v", r, err)
	}

	// B meldet ein Netz, das A gehoert, eine Standardroute und oeffentliche Adressen: nichts davon nimmt A an
	if _, err := a.siteSync(ctx, netip.MustParseAddr("10.8.0.2"), l.Secret, syncReq{Nets: []string{"192.168.50.0/24", "172.17.5.0/24", "0.0.0.0/0", "8.8.8.0/24"}}); err != nil {
		t.Fatal(err)
	}
	da, _ = a.DirectSites(ctx)
	state := map[string]string{}
	for _, n := range da[0].Nets {
		state[n.Prefix.String()] = n.State + " " + n.Why
	}
	if state["192.168.50.0/24"] != "on " || state["172.17.5.0/24"] != "rejected own" || state["0.0.0.0/0"] != "rejected default" || state["8.8.8.0/24"] != "confirm public" {
		t.Fatalf("eingeordnet: %v", state)
	}
	if got := peerAllowed(p.ea, ownPub); strings.Contains(got, "172.17.5.0/24") || strings.Contains(got, "0.0.0.0/0") || strings.Contains(got, "8.8.8.0/24") || !strings.Contains(got, "192.168.50.0/24") {
		t.Fatalf("A im Kernel: %q", got)
	}

	// ausschalten und trennen
	off := false
	if _, err := b.SetLink(ctx, l.UID, &off, &off); err != nil {
		t.Fatal(err)
	}
	p.eb.mu.Lock()
	n := len(p.eb.links)
	p.eb.mu.Unlock()
	if n != 0 {
		t.Fatal("ausgeschaltete Verbindung noch im Kernel")
	}
	if err := b.DeleteLink(ctx, l.UID); err != nil {
		t.Fatal(err)
	}
	if err := b.DeleteLink(ctx, l.UID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("zweimal trennen: %v", err)
	}
	if err := a.DeleteDevice(ctx, site.UID); err != nil {
		t.Fatal(err)
	}
	if peerAllowed(p.ea, ownPub) != "" {
		t.Fatal("A: Standort noch im Kernel")
	}
}

// TestDirectLostAnswer: die Antwort auf den ersten Abgleich geht verloren, A hat den neuen Schluessel aber schon
// uebernommen - B merkt es und macht mit dem neuen weiter. Und: eine abgelaufene Einladung gilt auf beiden Seiten nicht.
func TestDirectLostAnswer(t *testing.T) {
	p := newSitePair(t)
	ctx := context.Background()
	a, b := p.a, p.b
	sa := p.server(a, "Familie", "")
	_ = a.SetEndpoint(ctx, "a.example.org")
	text, site, err := a.SiteInvite(ctx, "Standort B", sa.UID)
	if err != nil {
		t.Fatal(err)
	}
	l, err := b.SiteJoin(ctx, text)
	if err != nil {
		t.Fatal(err)
	}
	p.lose = true
	if !b.linkSyncAll(ctx) {
		t.Fatal("B findet nach der verlorenen Antwort nicht zurueck")
	}
	l, _ = b.st.Link(ctx, l.UID)
	site, _ = a.st.Device(ctx, site.UID)
	pub, _ := PublicKey(l.PrivateKey)
	if l.Fresh || l.NextKey != "" || site.PublicKey != pub || site.Pending {
		t.Fatalf("link %+v, site %+v", l, site)
	}
	// A ist nicht erreichbar: der Fehler steht an der Verbindung, der Schluessel bleibt
	b.s2sDo = func(context.Context, Link, syncReq) (syncResp, error) { return syncResp{}, errors.New("keine antwort") }
	if b.linkSyncAll(ctx) {
		t.Fatal("Abgleich ohne Gegenstelle gelungen")
	}
	if l2, _ := b.st.Link(ctx, l.UID); l2.Error != "keine antwort" || l2.PrivateKey != l.PrivateKey {
		t.Fatalf("Fehler nicht vermerkt: %+v", l2)
	}

	// abgelaufene Einladung
	text2, site2, err := a.SiteInvite(ctx, "Standort C", sa.UID)
	if err != nil {
		t.Fatal(err)
	}
	late := func() time.Time { return time.Now().Add(25 * time.Hour) }
	c, _ := testModule(t)
	c.hostNets = func() HostNets { return HostNets{Detected: true, Home: pfxs("192.168.60.0/24")} }
	c.now = late
	if _, err := c.SiteJoin(ctx, text2); !errors.Is(err, ErrInviteExpired) {
		t.Fatalf("abgelaufen eingeloest: %v", err)
	}
	a.now = late
	a.Sync(ctx)
	if peerAllowed(p.ea, site2.PublicKey) != "" {
		t.Fatal("abgelaufene Einladung noch im Kernel")
	}
	inv, _ := DecodeInvite(text2)
	if _, err := a.siteSync(ctx, netip.MustParseAddr(inv.Addrs[0]), inv.Secret, syncReq{}); !errors.Is(err, ErrSyncAuth) {
		t.Fatalf("Abgleich mit abgelaufener Einladung: %v", err)
	}
	if peerAllowed(p.ea, pub) == "" {
		t.Fatal("der eingeloeste Standort ist mit abgelaufen")
	}
}

// TestSiteManual: Standort ohne Node64 - Netze von Hand, Konfiguration fuer den Router.
func TestSiteManual(t *testing.T) {
	m, eng := testModule(t)
	ctx := context.Background()
	_ = m.SetEndpoint(ctx, "a.example.org")
	s, _ := m.Suggest(ctx)
	s.Name = "Familie"
	s, err := m.SaveServer(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "192.168.60.0", "kein netz"} {
		if _, err := m.SiteManual(ctx, "Büro", s.UID, bad); !errors.Is(err, ErrSiteNets) {
			t.Errorf("angenommen: %q (%v)", bad, err)
		}
	}
	d, err := m.SiteManual(ctx, "Büro", s.UID, "192.168.60.0/24, 192.168.61.0/24")
	if err != nil || !d.IsSite() || d.SyncHash != "" || d.Pending || d.PrivateKey == "" {
		t.Fatalf("%+v %v", d, err)
	}
	if got := peerAllowed(eng, d.PublicKey); !strings.Contains(got, "192.168.60.0/24") || !strings.Contains(got, "192.168.61.0/24") {
		t.Fatalf("Kernel: %q", got)
	}
	conf, _, err := m.DeviceConfig(ctx, d.UID)
	if err != nil || !strings.Contains(conf, "AllowedIPs = 10.8.0.0/24, 192.168.178.0/24, "+s.Net6.String()) || strings.Contains(conf, "DNS = ") || !strings.Contains(conf, "Endpoint = a.example.org:51820") {
		t.Fatalf("Konfiguration: %v\n%s", err, conf)
	}
	sites, _ := m.DirectSites(ctx)
	if len(sites) != 1 || !sites[0].Manual || !sites[0].Host || len(sites[0].Nets) != 2 {
		t.Fatalf("Ansicht: %+v", sites)
	}
	// ein Standort bleibt ein Standort: kein Weg ueber den Cloud Router, keine andere Auswahl
	d.Access, d.Way = AccessAll, WayBoth
	if d, err = m.UpdateDevice(ctx, d); err != nil || d.Access != AccessHome || d.Way != WayDirect {
		t.Fatalf("geaendert: %+v %v", d, err)
	}
	// ein neuer VPN-Server weicht den Netzen des Standorts aus
	s2, _ := m.Suggest(ctx)
	s2.Name, s2.Net4 = "Doppelt", pfx("192.168.60.0/24")
	var oe *OverlapError
	if _, err := m.SaveServer(ctx, s2); !errors.As(err, &oe) || oe.With.What != "site:" {
		t.Fatalf("Netz eines Standorts fuer einen Server: %v", err)
	}
}

// TestDirectPages: direkt verbinden ueber die Formulare zweier Nodes - Einladung erstellen, einfuegen, Zustand, trennen.
func TestDirectPages(t *testing.T) {
	p := newSitePair(t)
	ctx := context.Background()
	a, b := p.a, p.b
	a.after = func(_ time.Duration, f func()) { go f() }
	a.running, b.running = false, false
	wa, wb := newWeb(t, a), newWeb(t, b)
	until := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("wird nicht fertig: %s", what)
			}
		}
	}

	// A: ohne VPN-Server gibt es nichts einzuladen; mit Server das Formular
	wa.page("/vpn64/sites", `id="vpn64-direct"`, "Zum Einladen braucht diese Node einen VPN-Server", `id="vpn64-join-form"`)
	wa.post("/vpn64/servers", url.Values{"name": {"Familie"}, "node_endpoint": {"a.example.org"}})
	servers, _ := a.st.Servers(ctx)
	sa := servers[0]
	wa.page("/vpn64/sites", `id="vpn64-invite-form"`, `<option value="`+sa.UID+`">Familie</option>`, `id="vpn64-manual"`)
	wa.post("/vpn64/sites/direct/invite", url.Values{"name": {""}, "server": {sa.UID}})
	wa.page("/vpn64/sites", "alert-danger", "Bitte einen Namen angeben")
	resp, body := wa.do("POST", "/vpn64/sites/direct/invite", url.Values{"name": {"Standort B"}, "server": {sa.UID}})
	text := regexp.MustCompile(`n64site1-[A-Za-z0-9_-]+`).FindString(body)
	if resp.StatusCode != http.StatusOK || text == "" || untranslated(body) || resp.Header.Get("Cache-Control") != "no-store" || !strings.Contains(body, "Einladung für „Standort B“") ||
		strings.Contains(body, `data-vpn64-live`) {
		t.Fatalf("Einladung: %d, Text %q", resp.StatusCode, text)
	}
	devs, _ := a.st.Devices(ctx, "")
	site := devs[0]
	body = wa.page("/vpn64/sites", `data-direct="`+site.UID+`"`, "Standort B", "wartet auf die andere Node64", "an VPN-Server „Familie“")
	if strings.Contains(body, text) || strings.Contains(body, "n64site1-") && !strings.Contains(body, `placeholder="n64site1-`) {
		t.Fatal("die Einladung steht noch auf der Seite")
	}
	wa.page("/vpn64/devices/"+site.UID, `id="vpn64-site-node"`, "noch nicht eingelöst", "Netze dahinter")
	wa.page("/vpn64/servers", `<span class="badge text-bg-light border">Standort</span>`, `href="/vpn64/sites#vpn64-direct"`)

	// B: Unsinn einfuegen, dann die Einladung
	wb.post("/vpn64/sites/direct/join", url.Values{"invite": {"irgendwas"}})
	wb.page("/vpn64/sites", "alert-danger", "keine gültige Einladung")
	if loc := wb.post("/vpn64/sites/direct/join", url.Values{"invite": {text}}); loc != directPath {
		t.Fatalf("einfuegen: %s", loc)
	}
	links, _ := b.st.Links(ctx)
	if len(links) != 1 {
		t.Fatalf("Verbindungen: %d", len(links))
	}
	uid := links[0].UID
	until("erster Abgleich", func() bool {
		l, _ := b.st.Link(ctx, uid)
		d, _ := a.st.Device(ctx, site.UID)
		return !l.Fresh && !d.Pending && !l.Synced.IsZero()
	})
	wb.page("/vpn64/sites", `data-direct="`+uid+`"`, "diese Node verbindet sich mit a.example.org:51820", `<span class="badge text-bg-success font-monospace">192.168.178.0/24</span>`,
		`<span class="badge text-bg-success font-monospace">10.8.0.0/24</span>`, "NAT an", `data-route="192.168.178.0/24"`, "Routen im Router zu Hause")
	body = wa.page("/vpn64/sites", `<span class="badge text-bg-success font-monospace">192.168.50.0/24</span>`)
	if strings.Contains(body, "wartet auf die andere Node64") {
		t.Fatal("A zeigt die Einladung noch als offen")
	}
	body = wa.page("/vpn64/devices/"+site.UID, `id="vpn64-site-node"`, "eigenen Schlüssel hinterlegt", "192.168.50.0/24")
	if strings.Contains(body, `name="access"`) || strings.Contains(body, `id="vpn64-qr"`) || strings.Contains(body, "PrivateKey") {
		t.Fatal("Seite des Standorts zeigt Auswahl, QR-Code oder Konfiguration")
	}

	// verbunden: Zustand aus dem Kernel
	l, _ := b.st.Link(ctx, uid)
	p.eb.mu.Lock()
	p.eb.stats = map[string]map[string]PeerStat{"n64s2s0": {l.PeerKey: {Endpoint: "198.51.100.7:51820", LastHandshake: time.Now()}}}
	p.eb.mu.Unlock()
	wb.page("/vpn64/sites", `<span class="vpn-dot on"></span>`)

	// API
	_, body = wb.do("GET", "/api/vpn64/sites/direct", nil)
	for _, want := range []string{`"role":"client"`, `"endpoint":"a.example.org:51820"`, `"connected":true`, `"network":"192.168.178.0/24"`, `"state":"on"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("API ohne %s: %s", want, body)
		}
	}
	if strings.Contains(body, l.Secret) || strings.Contains(body, l.PrivateKey) {
		t.Fatal("API verraet Geheimnisse")
	}

	// B: NAT aus, ausschalten, trennen
	wb.post("/vpn64/sites/direct/"+uid+"/nat", url.Values{})
	wb.page("/vpn64/sites", "NAT aus")
	wb.post("/vpn64/sites/direct/"+uid+"/toggle", url.Values{})
	wb.page("/vpn64/sites", "ausgeschaltet")
	wb.post("/vpn64/sites/direct/"+uid+"/delete", url.Values{})
	wb.page("/vpn64/sites", "ist getrennt", "Noch kein Standort direkt verbunden")
	wb.post("/vpn64/sites/direct/"+uid+"/delete", url.Values{})
	wb.page("/vpn64/sites", "alert-danger", "Nicht gefunden")

	// A: Standort ohne Node64 - weiter zur Seite mit der Konfiguration fuer den Router
	wa.post("/vpn64/sites/direct/manual", url.Values{"name": {"Büro"}, "server": {sa.UID}, "nets": {"kein netz"}})
	wa.page("/vpn64/sites", "alert-danger", "Netze bitte in der Form")
	loc := wa.post("/vpn64/sites/direct/manual", url.Values{"name": {"Büro"}, "server": {sa.UID}, "nets": {"192.168.60.0/24"}})
	if !strings.HasPrefix(loc, "/vpn64/devices/") {
		t.Fatalf("Standort ohne Node64: %s", loc)
	}
	body = wa.page(loc, `id="vpn64-site-router"`, `id="vpn64-qr"`, "AllowedIPs = 10.8.0.0/24, 192.168.178.0/24", "192.168.60.0/24")
	if strings.Contains(body, `name="access"`) || strings.Contains(body, "DNS = ") {
		t.Fatal("Seite des Routers zeigt die Auswahl bzw. DNS")
	}
	wa.page("/vpn64/sites", "Router ohne Node64 an VPN-Server „Familie“", `<span class="badge text-bg-success font-monospace">192.168.60.0/24</span>`)
	wa.post("/vpn64/sites/direct/"+site.UID+"/delete", url.Values{})
	if _, err := a.st.Device(ctx, site.UID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Standort B nicht getrennt: %v", err)
	}
}

// TestDirectEndpointNet: ein Netz, in dem die Adresse der Gegenstelle selbst liegt, wird nicht angenommen - mit der
// Route dorthin liefen auch die WireGuard-Pakete an die Gegenstelle in den Tunnel.
func TestDirectEndpointNet(t *testing.T) {
	now := time.Now()
	site := Device{UID: "d1", Kind: KindSite, Enabled: true, Nets: pfxs("192.168.10.0/24", "10.8.10.0/24")}
	link := Link{UID: "l1", Enabled: true, Nets: pfxs("192.168.20.0/24", "10.8.20.0/24")}
	peers := map[string]netip.Addr{"d1": netip.MustParseAddr("192.168.10.30"), "l1": netip.MustParseAddr("192.168.20.5")}
	rated := directNets(nil, []Device{site}, []Link{link}, SiteSel{}, now, peers)
	for uid, want := range map[string]string{"d1": "192.168.10.0/24 rejected endpoint|10.8.10.0/24 on ", "l1": "192.168.20.0/24 rejected endpoint|10.8.20.0/24 on "} {
		var got []string
		for _, n := range rated[uid] {
			got = append(got, n.Prefix.String()+" "+n.State+" "+n.Why)
		}
		if strings.Join(got, "|") != want {
			t.Fatalf("%s: %v", uid, got)
		}
	}
	if n := directNets(nil, []Device{site}, nil, SiteSel{}, now, nil)["d1"]; n[0].State != "on" {
		t.Fatalf("ohne bekannte Adresse: %+v", n)
	}

	// zwei Nodes: A sieht B unter einer Adresse aus dem Heimnetz von B, B sieht A unter einer aus dem Heimnetz von A
	p := newSitePair(t)
	ctx := context.Background()
	a, b := p.a, p.b
	if err := a.SetEndpoint(ctx, "192.168.178.9"); err != nil {
		t.Fatal(err)
	}
	sa := p.server(a, "Familie", "")
	text, dev, err := a.SiteInvite(ctx, "Standort B", sa.UID)
	if err != nil {
		t.Fatal(err)
	}
	l, err := b.SiteJoin(ctx, text)
	if err != nil {
		t.Fatal(err)
	}
	// B: die Adresse aus der Einladung zaehlt schon, bevor die Verbindung steht
	p.eb.mu.Lock()
	links := p.eb.links
	p.eb.mu.Unlock()
	if len(links) != 1 || strings.Contains(joinPrefixes(links[0].Allowed), "192.168.178.0/24") || !strings.Contains(joinPrefixes(links[0].Allowed), "10.8.0.0/24") {
		t.Fatalf("B nimmt das Netz mit der Adresse von A an: %+v", links)
	}
	if !b.linkSyncAll(ctx) {
		t.Fatal("Abgleich schlaegt fehl")
	}
	p.runLater()
	l, _ = b.st.Link(ctx, l.UID)
	dev, _ = a.st.Device(ctx, dev.UID)
	p.ea.mu.Lock()
	p.ea.stats = map[string]map[string]PeerStat{sa.IfName(): {dev.PublicKey: {Endpoint: "192.168.50.7:40000", LastHandshake: time.Now()}}}
	p.ea.mu.Unlock()
	a.Sync(ctx)
	if got := peerAllowed(p.ea, dev.PublicKey); strings.Contains(got, "192.168.50.0/24") {
		t.Fatalf("A nimmt das Netz mit der Adresse von B an: %s", got)
	}
	sites, _ := a.DirectSites(ctx)
	found := false
	for _, n := range sites[0].Nets {
		found = found || n.Prefix == pfx("192.168.50.0/24") && n.State == "rejected" && n.Why == "endpoint"
	}
	if !found {
		t.Fatalf("A zeigt den Grund nicht: %+v", sites[0].Nets)
	}
	// neuer Schluessel der Gegenstelle, der Kernel kennt noch keine Adresse dazu: die zuletzt bekannte gilt weiter
	p.ea.mu.Lock()
	p.ea.stats = nil
	p.ea.mu.Unlock()
	a.Sync(ctx)
	if got := peerAllowed(p.ea, dev.PublicKey); strings.Contains(got, "192.168.50.0/24") {
		t.Fatalf("A nimmt das Netz ohne bekannte Adresse wieder an: %s", got)
	}
	// die Gegenstelle ist jetzt von woanders erreichbar: das Netz wird wieder angenommen
	p.ea.mu.Lock()
	p.ea.stats = map[string]map[string]PeerStat{sa.IfName(): {dev.PublicKey: {Endpoint: "203.0.113.9:40000", LastHandshake: time.Now()}}}
	p.ea.mu.Unlock()
	a.Sync(ctx)
	if got := peerAllowed(p.ea, dev.PublicKey); !strings.Contains(got, "192.168.50.0/24") {
		t.Fatalf("A nimmt das Netz von B nicht wieder an: %s", got)
	}
}
