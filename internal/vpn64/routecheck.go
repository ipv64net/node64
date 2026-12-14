package vpn64

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

// Routen im Router zu Hause: welche der Router braucht und die Pruefung, ob sie sitzen.
//
// Die Pruefung fragt den Router (das Standard-Gateway) so, wie es ein Geraet aus dem jeweiligen Netz taete: ein
// TCP-Verbindungsversuch an einen Port, auf dem der Router antwortet, mit einer Absender-Adresse aus dem Netz der
// Route. Die Antwort findet nur zurueck, wenn der Router dieses Netz zu dieser Node schickt. Den Absender setzt eine
// eigene Regel (snat) fuer Pakete mit der Marke der Probe; sonst aendert die Pruefung nichts und es geht kein Paket in
// einen Tunnel.
//
// Der Absender ist nie eine Adresse der Node selbst: Fuer ihre eigenen Adressen beantwortet die Node ARP-Anfragen im
// Heimnetz, und manche Router (gemessen an einem UniFi-Gateway) erreichen sie darueber auch ohne Route - die Probe
// meldete dann eine Route, die es nicht gibt.

const (
	// probeMark: Marken der Proben (SO_MARK), je Route eine: probeMark + laufende Nummer.
	probeMark = 0x6e360000
	// maxProbes: so viele Routen prueft Node64 hoechstens.
	maxProbes = 32

	probeControlWait = 1500 * time.Millisecond
	probeWait        = 2500 * time.Millisecond // laesst dem Kernel eine Wiederholung
)

// probePorts: darauf antworten Router im Heimnetz ueblicherweise (DNS, Oberflaeche, SSH).
var probePorts = []uint16{53, 80, 443, 22}

// Ergebnis der Pruefung einer Route.
const (
	RouteOK      = "ok"      // die Antwort des Routers kam zurueck
	RouteMissing = "missing" // keine Antwort: die Route fehlt (oder der Router antwortet fremden Netzen nicht)
	RouteUnknown = "unknown" // nicht pruefbar, Grund in Why
)

// Gruende fuer "nicht pruefbar".
const (
	WhyV6          = "v6"          // IPv6 wird nicht geprueft
	WhyBridge      = "bridge"      // Container im Bridge-Netz: das Gateway ist der Docker-Host, nicht der Router
	WhyGateway     = "gateway"     // kein Standard-Gateway bekannt
	WhySilent      = "silent"      // der Router antwortet auf keinem der Ports
	WhyPending     = "pending"     // die Regel der Probe steht (noch) nicht
	WhyUnsupported = "unsupported" // nicht Linux bzw. NET_ADMIN fehlt
)

// RouterRoute ist eine Route, die der Router im Heimnetz braucht: Ziel ist das Netz, Gateway diese Node.
type RouterRoute struct {
	Net    netip.Prefix
	Server string // Name des VPN-Servers, dessen Netz das ist (NAT aus); leer = Netz eines anderen Standorts
	State  string // Ergebnis der letzten Pruefung, leer = nicht geprueft
	Why    string
}

// Probe ist die Probe zu einer Route: Absender-Adresse aus dem Netz und die Marke, an der die Regel sie erkennt.
type Probe struct {
	Net  netip.Prefix
	Src  netip.Addr
	Mark uint32
}

// RouteCheck ist das Ergebnis einer Pruefung.
type RouteCheck struct {
	At      time.Time
	Gateway netip.Addr // der gefragte Router
	Port    int        // Port, auf dem er antwortet (0 = keiner)
	Results map[netip.Prefix]RouterRoute
}

// homeRoutes: die Routen fuer den Router - die Netze der anderen Standorte und die VPN-Netze der eingeschalteten
// VPN-Server ohne NAT (deren Geraete treten im Heimnetz mit ihrer eigenen Adresse auf).
func homeRoutes(sites []netip.Prefix, servers []Server) []RouterRoute {
	var out []RouterRoute
	seen := map[netip.Prefix]bool{}
	add := func(p netip.Prefix, server string) {
		if !p.IsValid() || p.Bits() == 0 {
			return
		}
		if p = p.Masked(); !seen[p] {
			seen[p] = true
			out = append(out, RouterRoute{Net: p, Server: server})
		}
	}
	nets := compact(append([]netip.Prefix{}, sites...))
	sortPrefixes(nets)
	for _, p := range nets {
		add(p, "")
	}
	for _, s := range servers {
		if s.Enabled && !s.NAT {
			add(s.Net4, s.Name)
			add(s.Net6, s.Name)
		}
	}
	return out
}

// probeSrc waehlt den Absender der Probe: die letzte Adresse des Netzes, die keine eigene der Node ist.
func probeSrc(p netip.Prefix, own map[netip.Addr]bool) (netip.Addr, bool) {
	p = p.Masked()
	b := p.Addr().As4()
	base := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	first, last := base, base|(1<<(32-p.Bits())-1)
	if p.Bits() < 31 { // ohne Netz- und Broadcast-Adresse
		first, last = first+1, last-1
	}
	for n := last; n >= first && n <= last; n-- {
		if a := netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}); !own[a] {
			return a, true
		}
	}
	return netip.Addr{}, false
}

// buildProbes legt je IPv4-Route eine Probe fest; own sind die Adressen der Node selbst (VPN-Server, Verbindungen).
func buildProbes(routes []RouterRoute, own []netip.Addr) []Probe {
	mine := map[netip.Addr]bool{}
	for _, a := range own {
		mine[a.Unmap()] = true
	}
	var out []Probe
	for _, r := range routes {
		if !r.Net.Addr().Is4() || len(out) >= maxProbes {
			continue
		}
		if src, ok := probeSrc(r.Net, mine); ok {
			out = append(out, Probe{Net: r.Net, Src: src, Mark: probeMark + uint32(len(out)) + 1})
		}
	}
	return out
}

// probeRules: Pakete mit der Marke einer Probe an den Router bekommen deren Absender. Die Regeln stehen vor allen
// anderen der Kette, damit kein NAT eines VPN-Servers sie vorher trifft.
func probeRules(probes []Probe, gateway netip.Addr) []Rule {
	if !gateway.Is4() {
		return nil
	}
	var out []Rule
	for _, p := range probes {
		out = append(out, Rule{Chain: ChainPostrouting, Mark: p.Mark, Dst: netip.PrefixFrom(gateway, 32), To: p.Src, Verdict: VerdictSNAT})
	}
	return out
}

// answered: die Gegenstelle hat geantwortet - verbunden oder abgelehnt, beides kommt von ihr.
func answered(err error) bool { return err == nil || errors.Is(err, syscall.ECONNREFUSED) }

// RouterRoutes liefert die Routen fuer den Router mit dem Ergebnis der letzten Pruefung (nil = noch nie geprueft).
func (m *Module) RouterRoutes(ctx context.Context) ([]RouterRoute, *RouteCheck) {
	servers, err := m.st.Servers(ctx)
	if err != nil {
		m.log.Error("servers not readable", "err", err)
	}
	routes := homeRoutes(m.siteNets(ctx), servers)
	m.mu.Lock()
	chk := m.checked
	m.mu.Unlock()
	if chk != nil {
		for i, r := range routes {
			if res, ok := chk.Results[r.Net]; ok {
				routes[i].State, routes[i].Why = res.State, res.Why
			}
		}
	}
	return routes, chk
}

// CheckRoutes prueft die Routen im Router und merkt sich das Ergebnis.
func (m *Module) CheckRoutes(ctx context.Context) RouteCheck {
	m.Sync(ctx) // die Regeln der Proben auf den Stand der Liste bringen
	routes, _ := m.RouterRoutes(ctx)
	nets := m.Nets(ctx)
	pr := m.prereq()
	m.mu.Lock()
	probes, probeGW := m.probes, m.probeGW
	m.mu.Unlock()
	byNet := map[netip.Prefix]Probe{}
	for _, p := range probes {
		byNet[p.Net] = p
	}
	chk := RouteCheck{At: m.now(), Gateway: nets.Gateway, Results: map[netip.Prefix]RouterRoute{}}
	all := func(why string) RouteCheck { // nichts pruefbar: derselbe Grund fuer alle IPv4-Routen
		for _, r := range routes {
			r.State, r.Why = RouteUnknown, why
			if !r.Net.Addr().Is4() {
				r.Why = WhyV6
			}
			chk.Results[r.Net] = r
		}
		m.mu.Lock()
		m.checked = &chk
		m.mu.Unlock()
		return chk
	}
	switch {
	case !pr.Supported || !pr.NetAdmin || m.routeDial == nil:
		return all(WhyUnsupported)
	case pr.Bridge:
		return all(WhyBridge)
	case !nets.Gateway.Is4():
		return all(WhyGateway)
	}
	// Auf welchem Port antwortet der Router ueberhaupt? Gefragt mit der eigenen Adresse im Heimnetz.
	open := make([]bool, len(probePorts))
	var wg sync.WaitGroup
	for i, port := range probePorts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, cancel := context.WithTimeout(ctx, probeControlWait)
			defer cancel()
			open[i] = answered(m.routeDial(c, 0, netip.AddrPortFrom(nets.Gateway, port)))
		}()
	}
	wg.Wait()
	for i, ok := range open {
		if ok {
			chk.Port = int(probePorts[i])
			break
		}
	}
	if chk.Port == 0 {
		return all(WhySilent)
	}
	dst := netip.AddrPortFrom(nets.Gateway, uint16(chk.Port))
	var rmu sync.Mutex
	for _, r := range routes {
		p, ok := byNet[r.Net]
		switch {
		case !r.Net.Addr().Is4():
			r.State, r.Why = RouteUnknown, WhyV6
		case !ok || probeGW != nets.Gateway:
			r.State, r.Why = RouteUnknown, WhyPending
		default:
			wg.Add(1)
			go func() {
				defer wg.Done()
				c, cancel := context.WithTimeout(ctx, probeWait)
				defer cancel()
				err := m.routeDial(c, p.Mark, dst)
				switch {
				case answered(err):
					r.State = RouteOK
				case errors.Is(err, syscall.EPERM), errors.Is(err, ErrUnsupported): // die Marke liess sich nicht setzen
					r.State, r.Why = RouteUnknown, WhyUnsupported
				default:
					r.State = RouteMissing
				}
				rmu.Lock()
				chk.Results[r.Net] = r
				rmu.Unlock()
			}()
			continue
		}
		rmu.Lock()
		chk.Results[r.Net] = r
		rmu.Unlock()
	}
	wg.Wait()
	m.mu.Lock()
	m.checked = &chk
	m.mu.Unlock()
	return chk
}
