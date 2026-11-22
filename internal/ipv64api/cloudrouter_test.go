package ipv64api

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/ipv64api/crfake"
)

func TestLooseTypes(t *testing.T) {
	var p struct {
		A looseStr `json:"a"`
		B looseStr `json:"b"`
		C looseStr `json:"c"`
		D looseInt `json:"d"`
		E looseInt `json:"e"`
		F looseInt `json:"f"`
	}
	if err := json.Unmarshal([]byte(`{"a":"00:00:25","b":25,"c":null,"d":"23541","e":2,"f":null}`), &p); err != nil {
		t.Fatal(err)
	}
	if p.A != "00:00:25" || p.B != "25" || p.C != "" || p.D != 23541 || p.E != 2 || p.F != 0 {
		t.Fatalf("%+v", p)
	}
}

// TestCloudRouterClient: der ganze Weg gegen den nachgebauten Cloud Router - anlegen, warten, aendern, Routen,
// Portmapping, oeffentliche IP, OSPF, loeschen - mit den Ablehnungen der API (409 solange etwas laeuft, 403 an der Grenze).
func TestCloudRouterClient(t *testing.T) {
	srv := crfake.New()
	defer srv.Close()
	c := NewClient(srv.URL, "test")
	ctx := context.Background()
	const key = crfake.Key

	if _, err := c.CloudRouters(ctx, "falscherkeyfalscherkey"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("falscher Key: %v", err)
	}
	acc, err := c.CloudAccount(ctx, key)
	if err != nil || acc.Plan != "Company" || !acc.Counted || acc.Routers != (CRCount{0, 25}) || acc.Peers.Limit != 64 || acc.TrafficLimitGB != 10240 || acc.Throttled {
		t.Fatalf("Konto: %+v %v", acc, err)
	}

	// neuer Cloud Router: Gateway und ein Peer kommen mit, beide erst nach der Wartezeit bereit
	r, err := c.CreateCloudRouter(ctx, key, "Zuhause")
	if err != nil || r.Name != "Zuhause" || len(r.Gateways) != 1 || len(r.Gateways[0].Peers) != 1 {
		t.Fatalf("anlegen: %+v %v", r, err)
	}
	g := r.Gateways[0]
	if g.State != CRCreating || g.IPv4 != "10.7.0.1/24" || g.IPv6 != "fd64::1/64" || g.Server == nil || g.Server.Hostname == "" || g.ListenPort == 0 {
		t.Fatalf("Gateway: %+v", g)
	}
	p0 := g.Peers[0]
	if _, err := c.PeerConfig(ctx, key, p0.ID); !CRBusy(err) {
		t.Fatalf("Konfiguration vor dem Anlegen: %v", err)
	}
	if _, err := c.CreatePeer(ctx, key, g.ID, "Handy"); !CRBusy(err) {
		t.Fatalf("Peer waehrend das Gateway entsteht: %v", err)
	}
	var busy *APIError
	if !errors.As(err, &busy) && busy != nil {
		t.Fatal("kein APIError")
	}
	srv.Advance(7 * time.Second)
	gw, err := c.Gateway(ctx, key, g.ID)
	if err != nil || gw.State != CRReady || len(gw.Peers) != 1 || gw.Peers[0].State != CRReady || gw.Peers[0].PublicKey == "" {
		t.Fatalf("bereit: %+v %v", gw, err)
	}
	conf, err := c.PeerConfig(ctx, key, p0.ID)
	if err != nil || !strings.Contains(conf, "AllowedIPs = 0.0.0.0/0, ::/0") || !strings.Contains(conf, "Address = 10.7.0.2/32, fd64::2/128") || strings.Contains(conf, "PersistentKeepalive") {
		t.Fatalf("Konfiguration: %q %v", conf, err)
	}

	// Peer anlegen, einstellen, AllowedIPs ersetzen
	p, err := c.CreatePeer(ctx, key, g.ID, "Handy")
	if err != nil || p.State != CRApplying || p.Name != "Handy" || len(p.AllowedIPs) != 2 || p.DNSServer == "" || !p.HasPSK {
		t.Fatalf("Peer: %+v %v", p, err)
	}
	ka, s2s := "00:00:25", true
	if _, err := c.PatchPeer(ctx, key, p.ID, CRPeerPatch{Keepalive: &ka}); !CRBusy(err) {
		t.Fatalf("aendern waehrend der Peer entsteht: %v", err)
	}
	srv.Advance(5 * time.Second)
	if p, err = c.PatchPeer(ctx, key, p.ID, CRPeerPatch{Keepalive: &ka, SiteToSite: &s2s}); err != nil || p.State != CRApplying || p.Keepalive != "00:00:25" || !p.SiteToSite {
		t.Fatalf("aendern: %+v %v", p, err)
	}
	if (CRPeerPatch{}).Empty() != true || (CRPeerPatch{Keepalive: &ka}).Empty() {
		t.Fatal("Empty")
	}
	srv.Advance(4 * time.Second)
	for _, n := range p.AllowedIPs {
		if err := c.DeleteAllowedIP(ctx, key, p.ID, n.ID); err != nil {
			t.Fatal(err)
		}
	}
	if p, err = c.AddAllowedIP(ctx, key, p.ID, "192.168.178.0/24"); err != nil || len(p.AllowedIPs) != 1 || p.AllowedIPs[0].Network != "192.168.178.0/24" {
		t.Fatalf("AllowedIPs: %+v %v", p, err)
	}
	if _, err := c.AddAllowedIP(ctx, key, p.ID, "192.168.178.0/24"); ErrorCode(err) != "exists" {
		t.Fatalf("doppelt: %v", err)
	}
	if conf, _ = c.PeerConfig(ctx, key, p.ID); !strings.Contains(conf, "Address = 10.7.0.3/24, fd64::3/64") || !strings.Contains(conf, "PersistentKeepalive = 25") ||
		!strings.Contains(conf, "AllowedIPs = 192.168.178.0/24") {
		t.Fatalf("Konfiguration Standort: %q", conf)
	}

	// Routen: System-Routen bleiben, eigene brauchen am laengsten
	routes, err := c.Routes(ctx, key, r.ID)
	if err != nil || len(routes) != 2 || !routes[0].System || routes[0].Peer != "" {
		t.Fatalf("System-Routen: %+v %v", routes, err)
	}
	if err := c.DeleteRoute(ctx, key, r.ID, routes[0].ID); ErrorCode(err) != "system_route" {
		t.Fatalf("System-Route loeschen: %v", err)
	}
	rt, err := c.CreateRoute(ctx, key, r.ID, CRRouteInput{Destination: "192.168.178.0/24", Gateway: "10.7.0.3", Peer: p.ID})
	if err != nil || rt.State != CRApplying || rt.Peer != p.ID || rt.Distance != 1 || rt.System {
		t.Fatalf("Route: %+v %v", rt, err)
	}
	if err := c.SetRouteDisabled(ctx, key, r.ID, rt.ID, true); !CRBusy(err) {
		t.Fatalf("Route waehrend sie entsteht: %v", err)
	}
	if _, err := c.CreateRoute(ctx, key, r.ID, CRRouteInput{Destination: "192.168.178.0/24", Gateway: "fd64::3", Peer: p.ID}); ErrorCode(err) != "invalid_field" {
		t.Fatalf("falsche Familie: %v", err)
	}
	srv.Advance(35 * time.Second)
	if err := c.SetRouteDisabled(ctx, key, r.ID, rt.ID, true); err != nil {
		t.Fatal(err)
	}
	srv.Advance(5 * time.Second)
	if routes, _ = c.Routes(ctx, key, r.ID); len(routes) != 3 || !routes[2].Disabled || routes[2].State != CRReady {
		t.Fatalf("Route aus: %+v", routes)
	}

	// Portmapping, oeffentliche IP, OSPF, Gateway stoppen
	if _, err := c.CreatePortForward(ctx, key, g.ID, CRPortForwardInput{Destination: "10.7.0.3", TargetPort: 443, Protocol: "tcp", PublicIP: "router"}); ErrorCode(err) != "no_public_ip" {
		t.Fatalf("Portmapping ohne oeffentliche IP: %v", err)
	}
	ip, err := c.CreatePublicIP(ctx, key, r.ID)
	if err != nil || ip.IP == "" || ip.State != CRApplying {
		t.Fatalf("oeffentliche IP: %+v %v", ip, err)
	}
	fw, err := c.CreatePortForward(ctx, key, g.ID, CRPortForwardInput{Destination: "10.7.0.3", TargetPort: 443, Protocol: "TCP", Name: "Web"})
	if err != nil || fw.Protocol != "tcp" || fw.PublicPort == 0 || fw.PublicIP != "server" {
		t.Fatalf("Portmapping: %+v %v", fw, err)
	}
	if err := c.SetOSPF(ctx, key, g.ID, "0.0.0.0", 2, 10); err != nil {
		t.Fatal(err)
	}
	srv.Advance(5 * time.Second)
	if gw, _ = c.Gateway(ctx, key, g.ID); gw.OSPF == nil || gw.OSPF.AreaID != "0.0.0.0" || gw.OSPF.Version != 2 || gw.OSPF.Cost != 10 {
		t.Fatalf("OSPF: %+v", gw.OSPF)
	}
	off := true
	if gw, err = c.PatchGateway(ctx, key, g.ID, CRGatewayPatch{Disabled: &off}); err != nil || !gw.Disabled || gw.State != CRApplying {
		t.Fatalf("stoppen: %+v %v", gw, err)
	}
	fws, _ := c.PortForwards(ctx, key, g.ID)
	full, _ := c.CloudRouter(ctx, key, r.ID)
	if len(fws) != 1 || len(full.PublicIPs) != 1 || len(full.Gateways[0].Peers) != 2 {
		t.Fatalf("Stand: %+v %+v", fws, full)
	}
	if acc, _ = c.CloudAccount(ctx, key); acc.Routers.Used != 1 || acc.Gateways.Used != 1 || acc.Peers.Used != 2 {
		t.Fatalf("Zaehler: %+v", acc)
	}

	// Grenze der Kontoklasse und aelterer Stand der API
	srv.Peers = 2
	srv.Advance(5 * time.Second)
	if _, err := c.CreatePeer(ctx, key, g.ID, "zu viel"); !CRLimit(err) {
		t.Fatalf("Grenze: %v", err)
	}
	srv.NoCounts = true
	if acc, _ = c.CloudAccount(ctx, key); acc.Counted || acc.Routers.Limit != -1 || acc.Routers.Full() {
		t.Fatalf("ohne Zaehler: %+v", acc)
	}
	srv.FailOnce("GET /cloud-routers", 429)
	_, err = c.CloudRouters(ctx, key)
	var re *APIError
	if !RateLimited(err) || !errors.As(err, &re) || re.RetryAfter != time.Second {
		t.Fatalf("zu viele Anfragen: %v", err)
	}

	// loeschen: Peer, dann das Gateway - mit dem letzten Gateway verschwindet der Cloud Router
	if err := c.DeletePeer(ctx, key, p.ID); err != nil {
		t.Fatal(err)
	}
	if err := c.DeletePeer(ctx, key, p.ID); !CRGone(err) {
		t.Fatalf("zweimal loeschen: %v", err)
	}
	if err := c.DeleteGateway(ctx, key, g.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CreatePeer(ctx, key, g.ID, "x"); !CRGone(err) {
		t.Fatalf("Peer am Gateway, das geloescht wird: %v", err)
	}
	srv.Advance(14 * time.Second)
	if _, err := c.Gateway(ctx, key, g.ID); !CRGone(err) {
		t.Fatalf("Gateway noch da: %v", err)
	}
	if list, err := c.CloudRouters(ctx, key); err != nil || len(list) != 0 {
		t.Fatalf("Cloud Router noch da: %+v %v", list, err)
	}
	if nr, ng, np := srv.Count(); nr+ng+np != 0 {
		t.Fatalf("Rest: %d %d %d", nr, ng, np)
	}
}
