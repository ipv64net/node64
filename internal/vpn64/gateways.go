package vpn64

import (
	"context"
	"net/netip"

	"github.com/ipv64net/node64/internal/ipv64api"
)

// Netze der anderen Gateways. Ein CloudRouter kann mehrere VPN Gateways haben und leitet zwischen ihnen von selbst
// weiter (am Original geprueft, IPv4 und IPv6, auch zu Netzen hinter Peers an einem anderen Gateway) - er nennt dafuer
// aber keine Route. Diese Node haengt an einem davon und nimmt die Netze der anderen deshalb selbst dazu, nach denselben
// Regeln wie Netze hinter einem Peer: nie ein eigenes, oeffentliche erst nach Bestaetigung, einzeln abschaltbar.

// setGatewayAddrs: Adressen der anderen Gateways (Liste). Mit ihnen als Absender kommt Verkehr aus dem Internet ueber ein
// Portmapping an; die Regeln brauchen sie auch, wenn der CloudRouter gerade nicht gelesen ist.
const setGatewayAddrs = "vpn64.gateway_addrs"

// GatewayNet ist ein Netz eines anderen Gateways am CloudRouter der Cloud-Verbindung.
type GatewayNet struct {
	Gateway string // Kennung
	Name    string
	Net     netip.Prefix
	Addr    netip.Addr // Adresse des Gateways in diesem Netz
	State   string     // LocalOn, LocalOff, LocalPaused (Gateway gestoppt), LocalConfirm, LocalRejected
	Why     string     // "own", "gateway" (ueberschneidet sich mit einem anderen Gateway), "public", "default"
	Busy    bool       // der CloudRouter uebertraegt noch
}

// gatewayPrefixes: die Netze eines Gateways.
func gatewayPrefixes(g *CloudGateway) []netip.Prefix {
	var out []netip.Prefix
	for _, n := range []string{g.IPv4, g.IPv6} {
		if p, err := netip.ParsePrefix(n); err == nil {
			out = append(out, p.Masked())
		}
	}
	return out
}

// otherGateways ordnet die Netze der Gateways ein, an denen diese Node nicht haengt.
func otherGateways(r *CloudRouter, gateway string, own []netip.Prefix, sel SiteSel) []GatewayNet {
	_, taken := routerNets(r, gateway)
	var out []GatewayNet
	for i := range r.Gateways {
		g := &r.Gateways[i]
		if g.ID == gateway || g.State == ipv64api.CRDeleting {
			continue
		}
		for _, p := range gatewayPrefixes(g) {
			n := GatewayNet{Gateway: g.ID, Name: g.Name, Net: p, Addr: viaAddr(p, g.IPv4, g.IPv6), State: LocalOn, Busy: g.State != ipv64api.CRReady}
			switch {
			case p.Bits() == 0:
				n.State, n.Why = LocalRejected, "default"
			case overlapsAny(p, own):
				n.State, n.Why = LocalRejected, "own"
			case overlapsAny(p, taken):
				n.State, n.Why = LocalRejected, "gateway"
			case g.Disabled:
				n.State = LocalPaused
			case sel.OffNet[p]:
				n.State = LocalOff
			case !p.Addr().IsPrivate() && !sel.OK[p] && !containsPrefix(sel.Manual, p): // von Hand eingetragen zaehlt als bestaetigt
				n.State, n.Why = LocalConfirm, "public"
			default:
				taken = append(taken, p)
			}
			out = append(out, n)
		}
	}
	return out
}

// GatewayNets liefert die Netze der anderen Gateways mit dem, was diese Node damit macht (leer ohne Cloud-Verbindung
// bzw. ohne gelesenen Stand).
func (m *Module) GatewayNets(ctx context.Context) []GatewayNet {
	row, has, err := m.st.Uplink(ctx)
	if err != nil || !has {
		return nil
	}
	cs := m.CloudPeek(ctx)
	if cs == nil {
		return nil
	}
	r := cs.Router(row.Router)
	if r == nil {
		return nil
	}
	servers, err := m.st.Servers(ctx)
	if err != nil {
		return nil
	}
	return otherGateways(r, row.Gateway, ownNets(m.Nets(ctx), servers), m.siteSel(ctx))
}

// rememberGateways merkt die Adressen der anderen Gateways fuer die Regeln; true = es hat sich etwas geaendert.
func (m *Module) rememberGateways(ctx context.Context, r *CloudRouter, gateway string) bool {
	var list []string
	for _, g := range r.Gateways {
		if g.ID == gateway {
			continue // steht an der Cloud-Verbindung selbst
		}
		for _, n := range []string{g.IPv4, g.IPv6} {
			if a, ok := addrOf(n); ok {
				list = append(list, a.String())
			}
		}
	}
	before := m.core.SettingOr(ctx, setGatewayAddrs, "")
	if err := m.saveList(ctx, setGatewayAddrs, list); err != nil {
		m.logErr("gateway addresses not saved", err)
		return false
	}
	return m.core.SettingOr(ctx, setGatewayAddrs, "") != before
}

// otherGatewayAddrs: die gemerkten Adressen der anderen Gateways.
func (m *Module) otherGatewayAddrs(ctx context.Context) []netip.Addr {
	var out []netip.Addr
	for _, v := range listSetting(m.core.SettingOr(ctx, setGatewayAddrs, "")) {
		if a, err := netip.ParseAddr(v); err == nil {
			out = append(out, a)
		}
	}
	return out
}
