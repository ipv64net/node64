package vpn64

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/ipv64net/node64/internal/ipv64api"
)

// Standorte ueber das VPN Gateway (Teil C): Haengen mehrere Standorte am selben Cloud Router, meldet jeder seine Netze
// als Routen ueber seine Tunnel-Adresse - und jeder lernt die Netze der anderen aus der API und traegt sie in die
// AllowedIPs seiner Cloud-Verbindung ein. Niemand tippt etwas: kommt ein Standort dazu oder aendert sich ein Netz,
// ziehen alle beim naechsten Abgleich nach. Welche Standorte diese Node annimmt, ist waehlbar (Vorgabe: alle).

// Einstellungen der Auswahl.
const (
	setSitesOff       = "vpn64.sites_off"       // abgewaehlte Standorte (Kennungen der Peers, durch Komma getrennt)
	setSitesOK        = "vpn64.sites_ok"        // ausdruecklich bestaetigte Netze (durch Komma getrennt)
	setRoutesOff      = "vpn64.routes_off"      // einzeln abgewaehlte Netze: dorthin schickt diese Node nichts in die Cloud-Verbindung
	setRoutesLocal    = "vpn64.routes_local"    // von Hand gesetzte lokale Routen (Netze, durch Komma getrennt)
	setRoutesAnnounce = "vpn64.routes_announce" // von Hand gemeldete Netze: Routen am CloudRouter zum Peer dieser Node
)

// ClashError: ein Heimnetz dieser Node meldet schon ein anderer Standort am selben Cloud Router.
type ClashError struct {
	Net    netip.Prefix
	Direct bool // beim direkten Verbinden (sonst: am Cloud Router)
}

func (e *ClashError) Error() string {
	return fmt.Sprintf("vpn64: home network %s is already announced by another site", e.Net)
}

func listSetting(v string) []string {
	return strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' })
}

// siteSel liest die Auswahl der Standorte.
func (m *Module) siteSel(ctx context.Context) SiteSel {
	sel := SiteSel{Off: map[string]bool{}, OffNet: map[netip.Prefix]bool{}, OK: map[netip.Prefix]bool{}}
	for _, n := range listSetting(m.core.SettingOr(ctx, setRoutesLocal, "")) {
		if p, err := netip.ParsePrefix(n); err == nil {
			sel.Manual = append(sel.Manual, p.Masked())
		}
	}
	sortPrefixes(sel.Manual)
	for _, n := range listSetting(m.core.SettingOr(ctx, setRoutesAnnounce, "")) {
		if p, err := netip.ParsePrefix(n); err == nil {
			sel.Announce = append(sel.Announce, p.Masked())
		}
	}
	sortPrefixes(sel.Announce)
	for _, n := range listSetting(m.core.SettingOr(ctx, setRoutesOff, "")) {
		if p, err := netip.ParsePrefix(n); err == nil {
			sel.OffNet[p.Masked()] = true
		}
	}
	for _, id := range listSetting(m.core.SettingOr(ctx, setSitesOff, "")) {
		sel.Off[id] = true
	}
	for _, n := range listSetting(m.core.SettingOr(ctx, setSitesOK, "")) {
		if p, err := netip.ParsePrefix(n); err == nil {
			sel.OK[p.Masked()] = true
		}
	}
	return sel
}

// wantSel: die Auswahl samt der Netze hinter Geraeten - fuer alles, was ausrechnet, was diese Node am CloudRouter
// meldet (WantUplink).
func (m *Module) wantSel(ctx context.Context) SiteSel {
	sel := m.siteSel(ctx)
	sel.Behind = m.behindNets(ctx)
	return sel
}

// behindNets: die angenommenen Netze hinter aktiven Geraeten an laufenden VPN-Servern (Routen zu einem Geraet). Die
// Node ist der Weg dorthin - auch fuer alles am CloudRouter.
func (m *Module) behindNets(ctx context.Context) []netip.Prefix {
	servers, devices, _, rated, err := m.direct(ctx)
	if err != nil {
		return nil
	}
	on := map[string]bool{}
	for _, s := range servers {
		on[s.UID] = s.Enabled
	}
	now := m.now()
	var out []netip.Prefix
	for _, d := range devices {
		if on[d.Server] && d.Direct() && d.Active(now) {
			out = append(out, acceptedNets(rated[d.UID])...)
		}
	}
	out = compact(out)
	sortPrefixes(out)
	return out
}

// sitesFor: was ein Geraet ueber diese Node hinaus erreicht (Netze am CloudRouter, Netze hinter anderen Geraeten) -
// ohne seine eigenen Netze: Die duerfen nie in seiner Konfiguration stehen, sonst schickt es sein eigenes Netz in den
// Tunnel.
func (m *Module) sitesFor(ctx context.Context, d Device) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range m.siteNets(ctx) {
		if !overlapsAny(p, d.Nets) {
			out = append(out, p)
		}
	}
	return out
}

func (m *Module) saveList(ctx context.Context, key string, list []string) error {
	sort.Strings(list)
	if len(list) == 0 {
		return m.core.DeleteSetting(ctx, key)
	}
	return m.core.SetSetting(ctx, key, strings.Join(list, ","))
}

// SetSite nimmt die Netze eines Standorts an bzw. waehlt ihn ab und zieht die Cloud-Verbindung nach.
func (m *Module) SetSite(ctx context.Context, peer string, on bool) error {
	if peer == "" || len(peer) > 64 || strings.ContainsAny(peer, ", ") {
		return ErrCloudUnknown
	}
	sel := m.siteSel(ctx)
	if on {
		delete(sel.Off, peer)
	} else {
		sel.Off[peer] = true
	}
	var list []string
	for id := range sel.Off {
		list = append(list, id)
	}
	if err := m.saveList(ctx, setSitesOff, list); err != nil {
		return err
	}
	m.uplinkDrift(ctx)
	return nil
}

// Zustand einer Route des CloudRouters aus Sicht dieser Node ("lokale Route").
const (
	LocalSelf     = "self"     // das Netz meldet diese Node selbst
	LocalAlways   = "always"   // Netz des Gateways: liegt immer in der Cloud-Verbindung
	LocalOn       = "on"       // diese Node schickt Verkehr dorthin in die Cloud-Verbindung
	LocalOff      = "off"      // abgewaehlt
	LocalPaused   = "paused"   // die Route ist am CloudRouter ausgeschaltet
	LocalConfirm  = "confirm"  // oeffentliche Adressen: erst nach Bestaetigung
	LocalRejected = "rejected" // nie (Grund in Why)
)

// LocalRoute: was diese Node mit einer Route des CloudRouters macht.
type LocalRoute struct {
	Net    netip.Prefix
	State  string
	Why    string
	Manual bool // LocalSelf: von Hand gemeldet (sonst meldet die Node das Netz von selbst)
}

// withinAny: p liegt ganz in einem der Netze.
func withinAny(p netip.Prefix, list []netip.Prefix) bool {
	for _, x := range list {
		if x.IsValid() && x.Bits() <= p.Bits() && x.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// LocalRoutes ordnet die Routen des CloudRouters ein, an dem diese Node haengt: Kennung des CloudRouters und je
// Kennung einer Route ihr Zustand. Ohne Cloud-Verbindung bzw. ohne gelesenen Stand ist das Ergebnis leer.
func (m *Module) LocalRoutes(ctx context.Context) (string, map[int64]LocalRoute) {
	row, has, err := m.st.Uplink(ctx)
	if err != nil || !has {
		return "", nil
	}
	cs := m.CloudPeek(ctx)
	if cs == nil {
		return row.Router, nil
	}
	r := cs.Router(row.Router)
	if r == nil {
		return row.Router, nil
	}
	servers, err := m.st.Servers(ctx)
	if err != nil {
		return row.Router, nil
	}
	sel := m.siteSel(ctx)
	own := ownNets(m.Nets(ctx), servers)
	gwNets, mine := routerNets(r, row.Gateway)
	out := map[int64]LocalRoute{}
	for _, rt := range r.Routes {
		p, err := netip.ParsePrefix(rt.Destination)
		if err != nil || rt.State == ipv64api.CRDeleting {
			continue
		}
		n := LocalRoute{Net: p.Masked(), State: LocalOn}
		switch why := classifyNet(n.Net, own, gwNets, sel); {
		case rt.System || rt.Peer == "":
			if !withinAny(n.Net, mine) {
				continue // Standardroute des CloudRouters bzw. Netz eines anderen Gateways
			}
			n.State = LocalAlways
		case rt.Peer == row.Peer:
			n.State, n.Manual = LocalSelf, containsPrefix(sel.Announce, n.Net)
		case rt.Disabled:
			n.State = LocalPaused
		case sel.Off[rt.Peer] || sel.OffNet[n.Net]:
			n.State = LocalOff
		case why == "public":
			n.State, n.Why = LocalConfirm, why
		case why == "gateway" && withinAny(n.Net, mine):
			n.State = LocalAlways
		case why == "gateway":
			n.State, n.Why = LocalRejected, why
		case why != "":
			n.State, n.Why = LocalRejected, why
		}
		out[rt.ID] = n
	}
	return row.Router, out
}

// SetLocalRoute schaltet die lokale Route zu einem Netz hinter der Cloud-Verbindung an oder aus und zieht die
// Cloud-Verbindung nach. Anschalten hebt auch eine fruehere Abwahl des ganzen Peers auf.
func (m *Module) SetLocalRoute(ctx context.Context, network string, on bool) error {
	p, err := netip.ParsePrefix(strings.TrimSpace(network))
	if err != nil || p.Bits() == 0 {
		return ErrRouteDest
	}
	p = p.Masked()
	sel := m.siteSel(ctx)
	if on {
		delete(sel.OffNet, p)
		if row, has, err := m.st.Uplink(ctx); err == nil && has && len(sel.Off) > 0 {
			if cs := m.CloudPeek(ctx); cs != nil {
				if r := cs.Router(row.Router); r != nil {
					for _, rt := range r.Routes {
						if q, err := netip.ParsePrefix(rt.Destination); err == nil && q.Masked() == p {
							delete(sel.Off, rt.Peer)
						}
					}
				}
			}
		}
	} else {
		sel.OffNet[p] = true
	}
	var nets, peers []string
	for n := range sel.OffNet {
		nets = append(nets, n.String())
	}
	for id := range sel.Off {
		peers = append(peers, id)
	}
	if err := m.saveList(ctx, setRoutesOff, nets); err != nil {
		return err
	}
	if err := m.saveList(ctx, setSitesOff, peers); err != nil {
		return err
	}
	m.uplinkDrift(ctx)
	return nil
}

// ManualRoute ist eine von Hand gesetzte lokale Route.
type ManualRoute struct {
	Net    netip.Prefix
	State  string // LocalOn oder LocalRejected (mit Why)
	Why    string
	Routed bool // der CloudRouter kennt den Weg: Route zu einem Peer oder Netz eines Gateways
}

// ManualRoutes liefert die von Hand gesetzten lokalen Routen mit Zustand.
func (m *Module) ManualRoutes(ctx context.Context) []ManualRoute {
	sel := m.siteSel(ctx)
	if len(sel.Manual) == 0 {
		return nil
	}
	row, has, err := m.st.Uplink(ctx)
	if err != nil || !has {
		return nil
	}
	servers, _ := m.st.Servers(ctx)
	own := ownNets(m.Nets(ctx), servers)
	var known, gwNets []netip.Prefix // was der CloudRouter zustellen kann; darunter die Netze seiner Gateways
	if cs := m.CloudPeek(ctx); cs != nil {
		if r := cs.Router(row.Router); r != nil {
			gwNets, _ = routerNets(r, row.Gateway)
			known = append(known, gwNets...)
			for _, rt := range r.Routes {
				if p, err := netip.ParsePrefix(rt.Destination); err == nil && !rt.System && !rt.Disabled && rt.Peer != "" && rt.Peer != row.Peer && rt.State != ipv64api.CRDeleting {
					known = append(known, p.Masked())
				}
			}
		}
	}
	out := make([]ManualRoute, 0, len(sel.Manual))
	for _, p := range sel.Manual {
		if containsPrefix(gwNets, p) { // Netz eines Gateways: steht schon mit dessen Namen in der Tabelle
			continue
		}
		n := ManualRoute{Net: p, State: LocalOn, Routed: withinAny(p, known)}
		switch {
		case p.Bits() == 0:
			n.State, n.Why = LocalRejected, "default"
		case overlapsAny(p, own):
			n.State, n.Why = LocalRejected, "own"
		}
		out = append(out, n)
	}
	return out
}

// AddLocalRoute setzt eine lokale Route: Verkehr zu diesem Netz schickt die Node in die Cloud-Verbindung, Verkehr von
// dort laesst sie ins Heimnetz und in die VPN-Netze. Gibt es am CloudRouter schon eine Route zu genau diesem Netz, wird
// nur deren lokale Seite angeschaltet (und ein oeffentliches Netz damit bestaetigt).
func (m *Module) AddLocalRoute(ctx context.Context, network string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(network))
	if err != nil || p.Bits() == 0 {
		return p, ErrRouteDest
	}
	p = p.Masked()
	row, has, err := m.st.Uplink(ctx)
	if err != nil {
		return p, err
	} else if !has {
		return p, ErrNoUplink
	}
	servers, err := m.st.Servers(ctx)
	if err != nil {
		return p, err
	}
	if overlapsAny(p, ownNets(m.Nets(ctx), servers)) {
		return p, ErrLocalOwn
	}
	sel := m.siteSel(ctx)
	exists := false // der CloudRouter hat schon eine Route zu genau diesem Netz
	if cs := m.CloudPeek(ctx); cs != nil {
		if r := cs.Router(row.Router); r != nil {
			gwNets, _ := routerNets(r, row.Gateway)
			exists = containsPrefix(gwNets, p) // Netz eines Gateways: kommt von selbst, hier nur wieder an bzw. bestaetigt
			for _, rt := range r.Routes {
				if q, err := netip.ParsePrefix(rt.Destination); err == nil && q.Masked() == p && !rt.System && rt.Peer != "" && rt.Peer != row.Peer && rt.State != ipv64api.CRDeleting {
					exists = true
					delete(sel.Off, rt.Peer)
				}
			}
		}
	}
	if exists {
		delete(sel.OffNet, p)
		if !p.Addr().IsPrivate() {
			sel.OK[p] = true
		}
	} else if !containsPrefix(sel.Manual, p) {
		sel.Manual = append(sel.Manual, p)
	}
	if err := m.saveSel(ctx, sel); err != nil {
		return p, err
	}
	m.uplinkDrift(ctx)
	return p, nil
}

// RemoveLocalRoute entfernt eine von Hand gesetzte lokale Route.
func (m *Module) RemoveLocalRoute(ctx context.Context, network string) error {
	p, err := netip.ParsePrefix(strings.TrimSpace(network))
	if err != nil {
		return ErrRouteDest
	}
	p = p.Masked()
	sel := m.siteSel(ctx)
	if !containsPrefix(sel.Manual, p) {
		return ErrNotFound
	}
	var rest []netip.Prefix
	for _, q := range sel.Manual {
		if q != p {
			rest = append(rest, q)
		}
	}
	sel.Manual = rest
	if err := m.saveSel(ctx, sel); err != nil {
		return err
	}
	m.uplinkDrift(ctx)
	return nil
}

func containsPrefix(list []netip.Prefix, p netip.Prefix) bool {
	for _, q := range list {
		if q == p {
			return true
		}
	}
	return false
}

// saveSel speichert die ganze Auswahl.
func (m *Module) saveSel(ctx context.Context, sel SiteSel) error {
	var off, offNet, ok, manual, announce []string
	for _, n := range sel.Announce {
		announce = append(announce, n.String())
	}
	for id := range sel.Off {
		off = append(off, id)
	}
	for n := range sel.OffNet {
		offNet = append(offNet, n.String())
	}
	for n := range sel.OK {
		ok = append(ok, n.String())
	}
	for _, n := range sel.Manual {
		manual = append(manual, n.String())
	}
	for key, list := range map[string][]string{setSitesOff: off, setRoutesOff: offNet, setSitesOK: ok, setRoutesLocal: manual, setRoutesAnnounce: announce} {
		if err := m.saveList(ctx, key, list); err != nil {
			return err
		}
	}
	return nil
}

// AddAnnounce meldet ein frei angegebenes Netz am CloudRouter: eine Route zum Peer dieser Node. Die Node haelt sie
// gemeldet (der Abgleich legt sie an und raeumt sie nicht weg) und laesst Verkehr aus der Cloud-Verbindung zu diesem
// Netz durch - es muss nicht im Heimnetz liegen, die Node muss es nur erreichen. Was die Node ohnehin meldet
// (Heimnetz, VPN-Netz), braucht keinen Eintrag.
func (m *Module) AddAnnounce(ctx context.Context, network string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(network))
	if err != nil || p.Bits() == 0 {
		return p, ErrRouteDest
	}
	p = p.Masked()
	row, has, err := m.st.Uplink(ctx)
	if err != nil {
		return p, err
	} else if !has {
		return p, ErrNoUplink
	}
	servers, err := m.st.Servers(ctx)
	if err != nil {
		return p, err
	}
	sel := m.siteSel(ctx)
	if cs := m.CloudPeek(ctx); cs != nil {
		if r := cs.Router(row.Router); r != nil {
			if gw, _ := routerNets(r, row.Gateway); overlapsAny(p, gw) {
				return p, ErrRouteOverlap
			}
			for _, rt := range r.Routes {
				if q, err := netip.ParsePrefix(rt.Destination); err == nil && !rt.System && rt.Peer != "" && rt.Peer != row.Peer && rt.State != ipv64api.CRDeleting && q.Masked().Overlaps(p) {
					return p, ErrRouteDup
				}
			}
			for _, q := range WantUplink(m.Nets(ctx), servers, r, row.Gateway, row.Peer, SiteSel{Behind: m.behindNets(ctx)}).Routes {
				if q == p {
					return p, nil // meldet die Node schon von selbst
				}
			}
		}
	}
	if !containsPrefix(sel.Announce, p) {
		sel.Announce = append(sel.Announce, p)
	}
	if err := m.saveSel(ctx, sel); err != nil {
		return p, err
	}
	m.Sync(ctx) // Regeln: Verkehr aus der Cloud-Verbindung darf zu diesem Netz
	m.uplinkDrift(ctx)
	return p, nil
}

// RemoveAnnounce nimmt ein von Hand gemeldetes Netz zurueck; der Abgleich entfernt die Route am CloudRouter.
func (m *Module) RemoveAnnounce(ctx context.Context, network string) error {
	p, err := netip.ParsePrefix(strings.TrimSpace(network))
	if err != nil {
		return ErrRouteDest
	}
	p = p.Masked()
	sel := m.siteSel(ctx)
	if !containsPrefix(sel.Announce, p) {
		return ErrNotFound
	}
	var rest []netip.Prefix
	for _, q := range sel.Announce {
		if q != p {
			rest = append(rest, q)
		}
	}
	sel.Announce = rest
	if err := m.saveSel(ctx, sel); err != nil {
		return err
	}
	m.Sync(ctx)
	m.uplinkDrift(ctx)
	return nil
}

// ConfirmNet bestaetigt ein fremdes Netz, das Node64 nicht von sich aus annimmt (oeffentliche Adressen), bzw. nimmt
// die Bestaetigung zurueck. Eine Standardroute und Netze, die dieser Node gehoeren, lassen sich nie bestaetigen.
func (m *Module) ConfirmNet(ctx context.Context, network string, on bool) error {
	p, err := netip.ParsePrefix(strings.TrimSpace(network))
	if err != nil || p.Bits() == 0 {
		return ErrRouteDest
	}
	sel := m.siteSel(ctx)
	if on {
		sel.OK[p.Masked()] = true
	} else {
		delete(sel.OK, p.Masked())
	}
	var list []string
	for n := range sel.OK {
		list = append(list, n.String())
	}
	if err := m.saveList(ctx, setSitesOK, list); err != nil {
		return err
	}
	m.Sync(ctx) // direkt verbundene Standorte
	m.uplinkDrift(ctx)
	return nil
}

// siteNets: alles, was bei anderen Standorten erreichbar ist - ueber die Cloud-Verbindung und ueber direkte Verbindungen.
func (m *Module) siteNets(ctx context.Context) []netip.Prefix {
	return compact(append(m.cloudNets(ctx), m.directAccepted(ctx)...))
}

// cloudNets: was ueber die Cloud-Verbindung erreichbar ist (Netz des Gateways und angenommene Netze anderer Standorte),
// so wie es in der Konfiguration vom Cloud Router steht. Leer ohne Cloud-Verbindung.
func (m *Module) cloudNets(ctx context.Context) []netip.Prefix {
	row, ok, err := m.st.Uplink(ctx)
	if err != nil || !ok {
		return nil
	}
	c, err := ParseWGConf(row.Config)
	if err != nil {
		return nil
	}
	return c.Allowed
}

// siteUses: die Netze aller anderen Standorte als belegte Netze - damit ein neuer VPN-Server gleich ein Netz bekommt,
// das kein anderer Standort nutzt.
func (m *Module) siteUses(ctx context.Context) []NetUse {
	return append(m.cloudUses(ctx), m.directUses(ctx)...)
}

// cloudUses: die Netze hinter der Cloud-Verbindung als belegte Netze.
func (m *Module) cloudUses(ctx context.Context) []NetUse {
	var out []NetUse
	for _, p := range m.cloudNets(ctx) {
		out = append(out, NetUse{p, "site:"})
	}
	if cs := m.cloudCached(); cs != nil { // auch was andere melden, diese Node aber (noch) nicht annimmt
		if row, ok, err := m.st.Uplink(ctx); err == nil && ok {
			if r := cs.Router(row.Router); r != nil {
				for _, rt := range r.Routes {
					if p, err := netip.ParsePrefix(rt.Destination); err == nil && !rt.System && rt.Peer != row.Peer && p.Bits() > 0 {
						out = append(out, NetUse{p.Masked(), "site:"})
					}
				}
			}
		}
	}
	return out
}

// hiddenNets: eigene Netze, die diese Node am Cloud Router nicht meldet, weil ein anderer Standort sie schon meldet
// oder sie sich mit dem Netz des Gateways ueberschneiden. Verkehr von dort geht mit der Tunnel-Adresse der Node in die
// Cloud-Verbindung (NAT): die Geraete erreichen die anderen Standorte, sind von dort aber nicht erreichbar.
func (m *Module) hiddenNets(ctx context.Context, row UplinkRow, servers []Server) []netip.Prefix {
	cs := m.cloudCached()
	if cs == nil {
		return nil
	}
	r := cs.Router(row.Router)
	if r == nil {
		return nil
	}
	var out []netip.Prefix
	for _, u := range WantUplink(m.Nets(ctx), servers, r, row.Gateway, row.Peer, m.wantSel(ctx)).Unsent {
		out = append(out, u.Prefix)
	}
	return out
}

// cloudCached liefert den zuletzt gelesenen Stand des Cloud Routers, ohne etwas anzustossen.
func (m *Module) cloudCached() *CloudState {
	m.cmu.Lock()
	defer m.cmu.Unlock()
	return m.cstate
}

// SiteNet ist ein Netz, das ein anderer Standort meldet, mit dem, was diese Node daraus macht.
type SiteNet struct {
	Prefix netip.Prefix
	State  string // on (angenommen), off (Standort abgewaehlt), confirm (braucht eine Bestaetigung), rejected, paused (Route am Cloud Router aus)
	Why    string // bei rejected: default, own; bei confirm: public
}

// Site ist ein anderer Standort am selben Cloud Router: ein Peer, hinter dem Netze liegen.
type Site struct {
	Peer      string
	Name      string
	Addr4     string
	Enabled   bool // diese Node nimmt seine Netze an
	Connected bool
	Last      string
	Nets      []SiteNet
}

// Sites liefert die anderen Standorte am Cloud Router der Cloud-Verbindung, wie zuletzt gelesen. ok = es gibt eine
// Cloud-Verbindung und einen gelesenen Stand.
func (m *Module) Sites(ctx context.Context) ([]Site, bool, error) {
	row, has, err := m.st.Uplink(ctx)
	if err != nil || !has {
		return nil, false, err
	}
	cs := m.CloudPeek(ctx)
	if cs == nil {
		return nil, false, nil
	}
	r := cs.Router(row.Router)
	if r == nil {
		return nil, true, nil
	}
	servers, err := m.st.Servers(ctx)
	if err != nil {
		return nil, false, err
	}
	devices, err := m.st.Devices(ctx, "")
	if err != nil {
		return nil, false, err
	}
	mineDev := map[string]bool{}
	for _, d := range devices {
		if d.CloudPeer != "" {
			mineDev[d.CloudPeer] = true
		}
	}
	sel := m.siteSel(ctx)
	own := ownNets(m.Nets(ctx), servers)
	gwNets, _ := routerNets(r, row.Gateway)
	routes := map[string][]ipv64api.CRRoute{}
	for _, rt := range r.Routes {
		if !rt.System && rt.Peer != "" && rt.State != ipv64api.CRDeleting {
			routes[rt.Peer] = append(routes[rt.Peer], rt)
		}
	}
	var out []Site
	for _, g := range r.Gateways {
		up := g.State == ipv64api.CRReady && !g.Disabled
		for _, p := range g.Peers {
			if p.ID == row.Peer || mineDev[p.ID] || (!p.SiteToSite && len(routes[p.ID]) == 0) {
				continue // diese Node, eigene Geraete und einfache Geraete ohne Netz dahinter
			}
			pv := toPeerView(p, up)
			site := Site{Peer: p.ID, Name: p.Name, Addr4: pv.IPv4, Enabled: !sel.Off[p.ID], Connected: pv.Connected, Last: pv.Last}
			for _, rt := range routes[p.ID] {
				pfx, err := netip.ParsePrefix(rt.Destination)
				if err != nil {
					continue
				}
				n := SiteNet{Prefix: pfx.Masked(), State: "on"}
				switch why := classifyNet(n.Prefix, own, gwNets, sel); {
				case rt.Disabled:
					n.State = "paused"
				case !site.Enabled:
					n.State = "off"
				case why == "public":
					n.State, n.Why = "confirm", why
				case why == "gateway":
				case why != "":
					n.State, n.Why = "rejected", why
				}
				site.Nets = append(site.Nets, n)
			}
			out = append(out, site)
		}
	}
	return out, true, nil
}
