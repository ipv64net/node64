package vpn64

import (
	"context"
	"net/netip"
	"strings"

	"github.com/ipv64net/node64/internal/ipv64api"
)

// Routing dieser Node an einer Stelle (Reiter "Routing"): wohin sie welches Netz schickt. Die Tabelle fasst zusammen,
// was sich aus den Teilen ergibt - Heimnetze, VPN-Netze der Server, Netze hinter einem Geraet an einem VPN-Server
// (Route zu diesem Geraet) und Netze hinter der Cloud-Verbindung (lokale Routen, sites.go). Was der CloudRouter wohin
// schickt, ist dessen eigene Tabelle (cloud.go); welche Routen der Router im Heimnetz braucht, steht in routecheck.go.

// Arten einer Zeile der Routing-Tabelle.
const (
	RouteHome    = "home"    // Heimnetz: ermittelt oder von Hand eingetragen (homenets.go)
	RouteVPN     = "vpn"     // VPN-Netz eines VPN-Servers
	RouteDevice  = "device"  // Netz hinter einem Geraet an einem VPN-Server (von Hand)
	RouteGateway = "gateway" // Netz eines Gateways am CloudRouter (eigenes und andere)
	RoutePeer    = "peer"    // Netz hinter einem Peer am CloudRouter (aus dessen Routen)
	RouteCloud   = "cloud"   // von Hand in die Cloud-Verbindung
	RouteClient  = "client"  // Netz hinter einer Client-Verbindung (Reiter VPN-Client)
)

// RouteRow ist eine Zeile der Routing-Tabelle dieser Node.
type RouteRow struct {
	Net    netip.Prefix
	Kind   string
	Via    string     // Name: VPN-Server, Geraet bzw. Peer
	ViaSub string     // Zusatz: VPN-Server des Geraets, Adresse des Peers, Gegenstelle der Client-Verbindung
	Hop    netip.Addr // naechster Halt: an diese Adresse schickt die Node das Paket; ungueltig = liegt an (Direct) bzw. unbekannt
	Direct bool       // das Netz liegt an einer Schnittstelle dieser Node an, es gibt keinen Halt dazwischen
	UID    string     // Geraet (RouteDevice), VPN-Server (RouteVPN) bzw. Gateway (RouteGateway)
	Peer   string     // Kennung des Peers (RoutePeer)
	Router string     // CloudRouter (RouteGateway, RoutePeer, RouteCloud)
	Manual bool       // von Hand gesetzt (laesst sich entfernen)
	Switch bool       // RouteGateway: Netz eines anderen Gateways, laesst sich ab- und anschalten
	Drop   bool       // RouteHome: laesst sich herausnehmen (auch ein ermitteltes; nie das einzige)
	State  string     // LocalOn, LocalOff, LocalPaused, LocalConfirm, LocalRejected
	Why    string
	Routed bool // RouteCloud: der CloudRouter kennt den Weg
	Busy   bool // die Route am CloudRouter wird noch uebertragen (setzt die Oberflaeche)
}

// hopAddr waehlt die Adresse passend zum Netz: IPv4 oder IPv6 (ungueltig, wenn es keine gibt).
func hopAddr(net netip.Prefix, v4, v6 string) netip.Addr {
	v := v6
	if net.Addr().Is4() {
		v = v4
	}
	a, _ := addrOf(v)
	return a
}

// hopProbe: die Adresse im Netz, nach deren Weg der Kernel gefragt wird - die erste, bei einer einzelnen sie selbst.
func hopProbe(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr()
	if p.IsSingleIP() {
		return a
	}
	return a.Next()
}

// RoutingTable liefert die Routing-Tabelle dieser Node.
func (m *Module) RoutingTable(ctx context.Context) ([]RouteRow, error) {
	servers, devices, links, rated, err := m.direct(ctx)
	if err != nil {
		return nil, err
	}
	var out []RouteRow
	nets := m.Nets(ctx)
	var attached []netip.Prefix // Netze an den Schnittstellen der Node
	for _, u := range nets.Local {
		attached = append(attached, u.Prefix)
	}
	for _, p := range nets.Home {
		own := containsPrefix(nets.HomeOwn, p)
		row := RouteRow{Net: p, Kind: RouteHome, State: LocalOn, Manual: own, Drop: len(nets.Home) > 1 || own && nets.Detected, Direct: !own || withinAny(p, attached)}
		if !row.Direct { // z. B. ein VLAN hinter dem Router: dorthin geht es ueber ihn
			if hop, ok := m.homeHop(p); ok {
				row.Hop, row.Direct = hop, !hop.IsValid()
			} else if p.Addr().Is4() {
				row.Hop = nets.Gateway
			}
		}
		out = append(out, row)
	}
	for _, p := range nets.Global6 {
		out = append(out, RouteRow{Net: p, Kind: RouteHome, State: LocalOn, Direct: true})
	}
	byUID := map[string]Server{}
	for _, s := range servers {
		byUID[s.UID] = s
		st := LocalOn
		if !s.Enabled {
			st = LocalOff
		}
		for _, p := range []netip.Prefix{s.Net4, s.Net6} {
			if p.IsValid() {
				out = append(out, RouteRow{Net: p, Kind: RouteVPN, Via: s.Name, Direct: true, UID: s.UID, State: st})
			}
		}
	}
	for _, d := range devices {
		if d.IsSite() {
			continue
		}
		s := byUID[d.Server]
		a4, a6 := s.DeviceAddrs(d)
		for _, n := range rated[d.UID] {
			out = append(out, RouteRow{Net: n.Prefix, Kind: RouteDevice, Via: d.Name, ViaSub: s.Name, Hop: hopAddr(n.Prefix, a4.String(), a6.String()), UID: d.UID, Manual: true, State: n.State, Why: n.Why})
		}
	}
	for _, l := range links { // Netze hinter den Client-Verbindungen (aus deren Konfiguration)
		for _, n := range rated[l.UID] {
			out = append(out, RouteRow{Net: n.Prefix, Kind: RouteClient, Via: l.Name, ViaSub: l.Endpoint, UID: l.UID, State: n.State, Why: n.Why})
		}
	}
	row, has, err := m.st.Uplink(ctx)
	if err != nil || !has {
		return out, err
	}
	cs := m.CloudPeek(ctx)
	if cs == nil {
		return out, nil
	}
	r := cs.Router(row.Router)
	if r == nil {
		return out, nil
	}
	// Alles hinter der Cloud-Verbindung geht zuerst zum Gateway, an dem diese Node haengt - auch die Netze der anderen
	// Gateways und der Peers. Nur dessen eigenes Netz liegt am Tunnel an.
	hop := func(p netip.Prefix) netip.Addr { return hopAddr(p, row.GW4, row.GW6) }
	peers := map[string]ipv64api.CRPeer{}
	for _, g := range r.Gateways {
		for _, p := range g.Peers {
			peers[p.ID] = p
		}
		if g.ID == row.Gateway {
			for _, n := range []string{g.IPv4, g.IPv6} {
				if p, err := netip.ParsePrefix(n); err == nil {
					out = append(out, RouteRow{Net: p.Masked(), Kind: RouteGateway, Via: g.Name, Direct: true, UID: g.ID, Router: r.ID, State: LocalOn})
				}
			}
		}
	}
	for _, g := range m.GatewayNets(ctx) {
		out = append(out, RouteRow{Net: g.Net, Kind: RouteGateway, Via: g.Name, Hop: hop(g.Net), UID: g.Gateway, Router: r.ID, State: g.State, Why: g.Why, Busy: g.Busy, Switch: true})
	}
	_, local := m.LocalRoutes(ctx)
	for _, rt := range r.Routes {
		l, ok := local[rt.ID]
		if !ok || l.State == LocalSelf || l.State == LocalAlways || rt.Peer == "" {
			continue
		}
		p := peers[rt.Peer]
		out = append(out, RouteRow{Net: l.Net, Kind: RoutePeer, Via: p.Name, ViaSub: bare(p.IPv4), Hop: hop(l.Net), Peer: rt.Peer, Router: r.ID, State: l.State, Why: l.Why})
	}
	for _, mr := range m.ManualRoutes(ctx) {
		out = append(out, RouteRow{Net: mr.Net, Kind: RouteCloud, Hop: hop(mr.Net), Router: r.ID, Manual: true, State: mr.State, Why: mr.Why, Routed: mr.Routed})
	}
	return out, nil
}

// AddDeviceRoute schickt ein Netz zu einem Geraet an einem VPN-Server: Der Server nimmt Verkehr aus diesem Netz vom
// Geraet an und schickt Verkehr dorthin durch dessen Tunnel. Das Geraet muss das Netz selbst weiterleiten (ein Router,
// ein Rechner mit Weiterleitung). Fuer Verkehr aus dem Netz gilt dieselbe Auswahl "Darf erreichen" wie fuer das Geraet.
func (m *Module) AddDeviceRoute(ctx context.Context, uid, network string) (Device, netip.Prefix, error) {
	d, p, err := m.addDeviceRoute(ctx, uid, network)
	if err == nil {
		m.uplinkDrift(ctx) // das Netz am CloudRouter melden
	}
	return d, p, err
}

func (m *Module) addDeviceRoute(ctx context.Context, uid, network string) (Device, netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(network))
	if err != nil || p.Bits() == 0 {
		return Device{}, p, ErrRouteDest
	}
	p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked()
	m.write.Lock()
	defer m.write.Unlock()
	d, err := m.st.Device(ctx, uid)
	if err != nil {
		return d, p, err
	}
	if d.IsSite() || !d.Direct() { // nur Geraete mit einem Peer am lokalen VPN-Server
		return d, p, ErrRouteDevice
	}
	servers, devices, links, _, err := m.direct(ctx)
	if err != nil {
		return d, p, err
	}
	if overlapsAny(p, ownNets(m.Nets(ctx), servers)) {
		return d, p, ErrLocalOwn
	}
	// schon vergeben: Netz hinter einem anderen Geraet, hinter der Cloud-Verbindung oder einer anderen Verbindung
	taken := m.cloudNets(ctx)
	for _, o := range devices {
		taken = append(taken, o.Nets...)
	}
	for _, l := range links {
		taken = append(taken, l.Nets...)
	}
	if overlapsAny(p, taken) {
		return d, p, ErrRouteDup
	}
	if len(d.Nets) >= maxSiteNets {
		return d, p, ErrSiteNets
	}
	d.Nets = append(d.Nets, p)
	sortPrefixes(d.Nets)
	if err := m.st.SetDeviceNets(ctx, d.UID, d.Nets); err != nil {
		return d, p, err
	}
	m.Sync(ctx)
	return d, p, nil
}

// RemoveDeviceRoute nimmt die Route zu einem Geraet zurueck.
func (m *Module) RemoveDeviceRoute(ctx context.Context, uid, network string) (Device, error) {
	d, err := m.removeDeviceRoute(ctx, uid, network)
	if err == nil {
		m.uplinkDrift(ctx) // am CloudRouter zuruecknehmen
	}
	return d, err
}

func (m *Module) removeDeviceRoute(ctx context.Context, uid, network string) (Device, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(network))
	if err != nil {
		return Device{}, ErrRouteDest
	}
	p = p.Masked()
	m.write.Lock()
	defer m.write.Unlock()
	d, err := m.st.Device(ctx, uid)
	if err != nil {
		return d, err
	}
	if d.IsSite() || !containsPrefix(d.Nets, p) {
		return d, ErrNotFound
	}
	var rest []netip.Prefix
	for _, q := range d.Nets {
		if q != p {
			rest = append(rest, q)
		}
	}
	d.Nets = rest
	if err := m.st.SetDeviceNets(ctx, d.UID, rest); err != nil {
		return d, err
	}
	m.Sync(ctx)
	return d, nil
}
