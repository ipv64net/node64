package vpn64

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/ipv64api"
	"github.com/ipv64net/node64/internal/ipv64api/crfake"
)

// crPeerAllowed liest die AllowedIPs eines Peers am nachgebauten CloudRouter.
func (c *cloudTest) crPeerAllowed(peer string) string {
	c.t.Helper()
	p, err := c.key.c.Peer(context.Background(), crfake.Key, peer)
	if err != nil {
		c.t.Fatalf("Peer %s: %v", peer, err)
	}
	return crAllowed(p)
}

// crRoutesTo liefert die Ziele der Routen zu einem Peer, sortiert.
func (c *cloudTest) crRoutesTo(router, peer string) string {
	c.t.Helper()
	r := c.m.Cloud(context.Background(), true).Router(router)
	if r == nil {
		c.t.Fatal("CloudRouter fehlt")
	}
	var list []string
	for _, rt := range r.Routes {
		if rt.Peer == peer && rt.State != ipv64api.CRDeleting {
			list = append(list, rt.Destination)
		}
	}
	return normNets(strings.Join(list, ","))
}

func confAllowed(t *testing.T, conf string) string {
	t.Helper()
	for _, l := range strings.Split(conf, "\n") {
		if v, ok := strings.CutPrefix(l, "AllowedIPs = "); ok {
			return normNets(v)
		}
	}
	t.Fatalf("Konfiguration ohne AllowedIPs:\n%s", conf)
	return ""
}

// TestRoutingEverywhere ist die Gegenkontrolle: lokaler VPN-Server und CloudRouter64 zusammen. Nach jeder Aenderung am
// Routing muessen alle Stellen stimmen - AllowedIPs und Routen im Kernel (VPN-Server, Cloud-Verbindung), Routen am
// CloudRouter zum Peer der Node, AllowedIPs der anderen Peers am CloudRouter, Konfigurationen der Geraete und Regeln.
func TestRoutingEverywhere(t *testing.T) {
	c := cloudModule(t)
	ctx := context.Background()
	m := c.m
	eng := m.eng.(*fakeEngine)
	srv, err := m.SaveServer(ctx, func() Server { s, _ := m.Suggest(ctx); s.Name = "Familie"; return s }())
	if err != nil {
		t.Fatal(err)
	}
	if err := m.SetEndpoint(ctx, "zuhause.home64.de"); err != nil {
		t.Fatal(err)
	}
	j, err := m.UplinkConnect(ctx, "admin", UplinkInput{NewRouter: "Zuhause", NodeName: "pi"})
	if err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	done := c.job(j.ID, JobDone)
	rid, gid, self := done.Vars["router"], done.Vars["gateway"], done.Vars["peer"]
	const home, vpn, gw = "192.168.178.0/24", "10.8.0.0/24", "10.7.0.0/24"

	// Geraete am VPN-Server: Laptop (alles am CloudRouter), Handy (nur Heimnetz), Router mit einem Netz dahinter
	laptop, _ := m.AddDevice(ctx, Device{Server: srv.UID, Name: "Laptop", Enabled: true, Access: AccessSites})
	handy, _ := m.AddDevice(ctx, Device{Server: srv.UID, Name: "Handy", Enabled: true, Access: AccessHome})
	werk, err := m.AddDevice(ctx, Device{Server: srv.UID, Name: "Router Werkstatt", Enabled: true, Access: AccessSites})
	if err != nil {
		t.Fatal(err)
	}
	// Peers am CloudRouter, ueber Node64 mit der Vorgabe angelegt: ein Standort (Buero) und ein Geraet (Tablet); ein
	// dritter mit eigener Liste (von Hand) und einer aus dem Portal (alles in den Tunnel)
	addPeer := func(name string, s2s bool, allowed string) string {
		t.Helper()
		_, g := m.Cloud(ctx, true).Gateway(gid)
		if allowed == "" {
			allowed = toGatewayView(*g, m.CloudPeek(ctx).Router(rid).Routes).Allowed
		}
		j, err := m.CloudAddPeer(ctx, "admin", gid, PeerInput{Name: sp(name), SiteToSite: bp(s2s), Allowed: sp(allowed)})
		if err != nil {
			t.Fatal(err)
		}
		c.run(3 * time.Second)
		return c.job(j.ID, JobDone).Vars["peer"]
	}
	c.settle()
	buero := addPeer("Router Buero", true, "")
	tablet := addPeer("Tablet", false, "")
	fest := addPeer("Kamera", false, "10.7.0.0/24")
	portal, _ := c.key.c.CreatePeer(ctx, crfake.Key, gid, "Aus dem Portal")
	c.tick(5 * time.Second)
	c.settle()
	bueroAddr := ""
	if _, _, p := m.Cloud(ctx, true).Peer(buero); p != nil {
		bueroAddr = bare(p.IPv4)
	}

	// --- Ausgangslage: die Node meldet Heimnetz und VPN-Netz; die mit der Vorgabe angelegten Peers haben sie schon
	base := normNets(strings.Join([]string{gw, "fd64::/64", home, vpn, srv.Net6.String()}, ","))
	if got := c.crRoutesTo(rid, self); got != normNets(strings.Join([]string{home, vpn, srv.Net6.String()}, ",")) {
		t.Fatalf("gemeldete Netze: %s", got)
	}
	for name, id := range map[string]string{"Buero": buero, "Tablet": tablet} {
		if got := c.crPeerAllowed(id); got != base {
			t.Fatalf("AllowedIPs %s am Anfang: %s, erwartet %s", name, got, base)
		}
		if m.PeerFollow(ctx, rid, id) != "auto" {
			t.Fatalf("%s folgt dem Routing nicht", name)
		}
	}
	if m.PeerFollow(ctx, rid, fest) != "manual" || m.PeerFollow(ctx, rid, portal.ID) != "manual" || m.PeerFollow(ctx, rid, self) != "" {
		t.Fatal("von Hand gesetzte Peers bzw. der eigene Peer falsch eingeordnet")
	}

	// --- 1. Route am CloudRouter: 192.168.50.0/24 liegt hinter dem Buero
	if _, err := m.CloudAddRoute(ctx, "admin", rid, RouteInput{Destination: "192.168.50.0/24", Peer: buero, Distance: 1}); err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	c.settle()
	c.settle() // zweiter Durchgang: die AllowedIPs der anderen Peers
	c.settle()
	if got := c.uplinkAllowed(); got != "10.7.0.0/24, 192.168.50.0/24, fd64::/64" { // Kernel der Cloud-Verbindung
		t.Fatalf("Cloud-Verbindung im Kernel: %s", got)
	}
	if got := c.crPeerAllowed(self); got != "10.7.0.0/24, 192.168.50.0/24, fd64::/64" { // eigener Peer am CloudRouter
		t.Fatalf("eigener Peer am CloudRouter: %s", got)
	}
	if got := c.crPeerAllowed(tablet); got != normNets(base+", 192.168.50.0/24") { // das Tablet erreicht das Buero
		t.Fatalf("Tablet nach der Route: %s", got)
	}
	if got := c.crPeerAllowed(buero); got != base { // das Buero schickt sein eigenes Netz nicht in den Tunnel
		t.Fatalf("Buero nach der Route: %s", got)
	}
	if got := c.crPeerAllowed(fest); got != "10.7.0.0/24" { // von Hand: bleibt
		t.Fatalf("von Hand gesetzter Peer wurde geaendert: %s", got)
	}
	if got := c.crPeerAllowed(portal.ID); got != "0.0.0.0/0, ::/0" {
		t.Fatalf("Peer aus dem Portal wurde geaendert: %s", got)
	}
	conf, _, _ := m.DeviceConfig(ctx, laptop.UID)
	if got := confAllowed(t, conf); !strings.Contains(got, "192.168.50.0/24") || !strings.Contains(got, gw) || !strings.Contains(got, home) {
		t.Fatalf("Laptop: %s", got)
	}
	if conf, _, _ = m.DeviceConfig(ctx, handy.UID); strings.Contains(conf, "192.168.50.0/24") {
		t.Fatalf("Handy (nur Heimnetz) mit dem Netz des Bueros:\n%s", conf)
	}
	l4, _ := srv.DeviceAddrs(laptop)
	h4, _ := srv.DeviceAddrs(handy)
	if !c.hasRule(ChainForward, l4.String(), "192.168.50.0/24", VerdictAccept) || c.hasRule(ChainForward, h4.String(), "192.168.50.0/24", VerdictAccept) {
		t.Fatal("Regeln zum Buero: Laptop muss duerfen, Handy nicht")
	}
	if !c.hasRule(ChainForward, "192.168.50.0/24", home, VerdictAccept) || !c.hasRule(ChainForward, "192.168.50.0/24", vpn, VerdictAccept) {
		t.Fatal("Verkehr aus dem Buero ins Heimnetz bzw. VPN-Netz nicht zugelassen")
	}

	// --- 2. Route zu einem Geraet am VPN-Server: 192.168.100.0/24 liegt hinter dem Router in der Werkstatt
	if _, _, err := m.AddDeviceRoute(ctx, werk.UID, "192.168.100.0/24"); err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	c.settle()
	c.settle()
	c.settle()
	w4, _ := srv.DeviceAddrs(werk)
	if got := peerAllowed(eng, werk.PublicKey); !strings.Contains(got, "192.168.100.0/24") || !strings.Contains(got, w4.Addr().String()) {
		t.Fatalf("VPN-Server: AllowedIPs des Routers: %s", got)
	}
	if got := c.crRoutesTo(rid, self); !strings.Contains(got, "192.168.100.0/24") { // am CloudRouter gemeldet
		t.Fatalf("Netz hinter dem Geraet nicht am CloudRouter gemeldet: %s", got)
	}
	for name, id := range map[string]string{"Buero": buero, "Tablet": tablet} { // und in den AllowedIPs der anderen Peers
		if got := c.crPeerAllowed(id); !strings.Contains(got, "192.168.100.0/24") {
			t.Fatalf("%s ohne das Netz hinter dem Geraet: %s", name, got)
		}
	}
	if !c.hasRule(ChainForward, "192.168.50.0/24", "192.168.100.0/24", VerdictAccept) || !c.hasRule(ChainForward, "10.7.0.0/24", "192.168.100.0/24", VerdictAccept) {
		t.Fatal("Verkehr aus der Cloud-Verbindung zum Netz hinter dem Geraet nicht zugelassen")
	}
	if !c.hasRule(ChainForward, "192.168.100.0/24", "192.168.50.0/24", VerdictAccept) || !c.hasRule(ChainForward, l4.String(), "192.168.100.0/24", VerdictAccept) {
		t.Fatal("Werkstatt -> Buero bzw. Laptop -> Werkstatt nicht zugelassen")
	}
	if c.hasRule(ChainForward, h4.String(), "192.168.100.0/24", VerdictAccept) {
		t.Fatal("Handy (nur Heimnetz) darf ins Netz hinter dem Geraet")
	}
	conf, _, _ = m.DeviceConfig(ctx, laptop.UID)
	if got := confAllowed(t, conf); !strings.Contains(got, "192.168.100.0/24") {
		t.Fatalf("Laptop ohne das Netz hinter dem anderen Geraet: %s", got)
	}
	conf, _, _ = m.DeviceConfig(ctx, werk.UID) // das Geraet selbst: sein eigenes Netz darf nie in den Tunnel
	if got := confAllowed(t, conf); strings.Contains(got, "192.168.100.0/24") || !strings.Contains(got, "192.168.50.0/24") || !strings.Contains(got, home) {
		t.Fatalf("Konfiguration des Routers in der Werkstatt: %s", got)
	}

	// --- 3. Netz von Hand ueber den Peer der Node melden und wieder zuruecknehmen
	if _, err := m.AddAnnounce(ctx, "172.20.0.0/24"); err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	c.settle()
	c.settle()
	c.settle()
	if got := c.crRoutesTo(rid, self); !strings.Contains(got, "172.20.0.0/24") {
		t.Fatalf("von Hand gemeldet: %s", got)
	}
	if got := c.crPeerAllowed(tablet); !strings.Contains(got, "172.20.0.0/24") {
		t.Fatalf("Tablet ohne das gemeldete Netz: %s", got)
	}
	if !c.hasRule(ChainForward, "10.7.0.0/24", "172.20.0.0/24", VerdictAccept) {
		t.Fatal("Verkehr zum gemeldeten Netz nicht zugelassen")
	}
	if err := m.RemoveAnnounce(ctx, "172.20.0.0/24"); err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	c.settle()
	c.settle()
	c.settle()
	if got := c.crRoutesTo(rid, self) + " | " + c.crPeerAllowed(tablet); strings.Contains(got, "172.20.0.0/24") {
		t.Fatalf("zurueckgenommenes Netz steht noch: %s", got)
	}
	if c.hasRule(ChainForward, "10.7.0.0/24", "172.20.0.0/24", VerdictAccept) {
		t.Fatal("Regel zum zurueckgenommenen Netz steht noch")
	}

	// --- 4. lokale Route zum Buero aus: die Node schickt nichts mehr dorthin und nimmt von dort nichts an
	if err := m.SetLocalRoute(ctx, "192.168.50.0/24", false); err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	c.settle()
	c.settle()
	if got := c.uplinkAllowed(); strings.Contains(got, "192.168.50.0/24") {
		t.Fatalf("lokale Route aus, Kernel: %s", got)
	}
	if got := c.crPeerAllowed(self); strings.Contains(got, "192.168.50.0/24") {
		t.Fatalf("lokale Route aus, eigener Peer am CloudRouter: %s", got)
	}
	if c.hasRule(ChainForward, "192.168.50.0/24", home, VerdictAccept) || c.hasRule(ChainForward, l4.String(), "192.168.50.0/24", VerdictAccept) {
		t.Fatal("lokale Route aus: Regeln stehen noch")
	}
	conf, _, _ = m.DeviceConfig(ctx, laptop.UID)
	if got := confAllowed(t, conf); strings.Contains(got, "192.168.50.0/24") {
		t.Fatalf("lokale Route aus, Laptop: %s", got)
	}
	if got := c.crPeerAllowed(tablet); !strings.Contains(got, "192.168.50.0/24") { // am CloudRouter gilt die Route weiter
		t.Fatalf("Tablet verliert das Buero, obwohl die Route am CloudRouter steht: %s", got)
	}
	if err := m.SetLocalRoute(ctx, "192.168.50.0/24", true); err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	c.settle()
	c.settle()
	if got := c.uplinkAllowed(); !strings.Contains(got, "192.168.50.0/24") {
		t.Fatalf("lokale Route wieder an: %s", got)
	}

	// --- 5. Route zum Geraet entfernen: ueberall wieder weg
	if _, err := m.RemoveDeviceRoute(ctx, werk.UID, "192.168.100.0/24"); err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	c.settle()
	c.settle()
	c.settle()
	if got := peerAllowed(eng, werk.PublicKey) + " | " + c.crRoutesTo(rid, self) + " | " + c.crPeerAllowed(buero) + " | " + c.crPeerAllowed(tablet); strings.Contains(got, "192.168.100.0/24") {
		t.Fatalf("entferntes Netz steht noch: %s", got)
	}
	if c.hasRule(ChainForward, "192.168.50.0/24", "192.168.100.0/24", VerdictAccept) {
		t.Fatal("Regel zum entfernten Netz steht noch")
	}

	// --- 6. von Hand gesetzter Peer: "Dem Routing folgen" gleicht an; eine Aenderung von Hand beendet das Folgen
	if _, err := m.CloudFollowPeer(ctx, "admin", fest); err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	if got := c.crPeerAllowed(fest); got != c.crPeerAllowed(tablet) || m.PeerFollow(ctx, rid, fest) != "auto" {
		t.Fatalf("nach \"Dem Routing folgen\": %s (%s)", got, m.PeerFollow(ctx, rid, fest))
	}
	if _, err := m.CloudSavePeer(ctx, "admin", tablet, PeerInput{Allowed: sp("10.7.0.0/24, 192.168.178.0/24")}); err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	if m.PeerFollow(ctx, rid, tablet) != "manual" {
		t.Fatal("von Hand geaenderter Peer folgt weiter")
	}
	if _, err := m.CloudAddRoute(ctx, "admin", rid, RouteInput{Destination: "192.168.51.0/24", Peer: buero, Distance: 1}); err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	c.settle()
	c.settle()
	c.settle()
	if got := c.crPeerAllowed(tablet); got != "10.7.0.0/24, 192.168.178.0/24" {
		t.Fatalf("von Hand geaenderter Peer wurde ueberschrieben: %s", got)
	}
	if got := c.crPeerAllowed(fest); !strings.Contains(got, "192.168.51.0/24") {
		t.Fatalf("folgender Peer ohne die neue Route: %s", got)
	}
	// ein Peer, dessen Liste ausserhalb von Node64 geaendert wird (Portal), gilt danach als von Hand gesetzt
	full, _ := c.key.c.Peer(ctx, crfake.Key, fest)
	for _, n := range full.AllowedIPs {
		if n.Network == "192.168.51.0/24" {
			_ = c.key.c.DeleteAllowedIP(ctx, crfake.Key, fest, n.ID)
		}
	}
	if _, err := m.CloudAddRoute(ctx, "admin", rid, RouteInput{Destination: "192.168.52.0/24", Peer: buero, Distance: 1}); err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	c.settle()
	c.settle()
	c.settle()
	if got := c.crPeerAllowed(fest); strings.Contains(got, "192.168.52.0/24") || strings.Contains(got, "192.168.51.0/24") || m.PeerFollow(ctx, rid, fest) != "manual" {
		t.Fatalf("im Portal geaenderter Peer: %s (%s)", got, m.PeerFollow(ctx, rid, fest))
	}
	_ = bueroAddr
}
