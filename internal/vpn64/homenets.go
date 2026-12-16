package vpn64

import (
	"context"
	"errors"
	"net/netip"
	"strings"
)

// Heimnetze: Netze hinter dieser Node, die Geraete erreichen duerfen und die sie am CloudRouter meldet. Node64 ermittelt
// sie (Netz an der Schnittstelle mit der Standardroute); weitere - etwa ein VLAN hinter dem Router - traegt man in der
// Routing-Tabelle ein. Gespeichert wird beides in einer Einstellung (setHome):
//
//	""                         ermittelte Netze
//	"auto, 192.168.20.0/24"    ermittelte Netze und dieses dazu
//	"192.168.20.0/24"          genau diese, nichts ermitteln (Bridge-Netz; Stand von frueher)

// homeAuto steht in der Liste fuer "die ermittelten Netze".
const homeAuto = "auto"

var (
	// ErrHomeKnown: das Netz gehoert schon zu den Heimnetzen.
	ErrHomeKnown = errors.New("vpn64: this network is already a home network")
	// ErrHomeLast: das einzige Heimnetz laesst sich nicht entfernen.
	ErrHomeLast = errors.New("vpn64: the only detected home network cannot be removed")
)

// homeSet ist die Einstellung der Heimnetze.
type homeSet struct {
	Auto bool           // ermittelte Netze gelten
	Own  []netip.Prefix // von Hand eingetragen
}

func parseHome(list string) (homeSet, error) {
	var h homeSet
	var rest []string
	for _, f := range strings.FieldsFunc(list, netSep) {
		if strings.EqualFold(f, homeAuto) {
			h.Auto = true
		} else {
			rest = append(rest, f)
		}
	}
	var err error
	if h.Own, err = ParseNets(strings.Join(rest, ",")); err != nil {
		return homeSet{Auto: true}, err
	}
	h.Auto = h.Auto || len(h.Own) == 0
	return h, nil
}

// String ist die gespeicherte Form ("" = nur ermitteln).
func (h homeSet) String() string {
	switch {
	case len(h.Own) == 0:
		return ""
	case h.Auto:
		return homeAuto + ", " + joinPrefixes(h.Own)
	}
	return joinPrefixes(h.Own)
}

func (m *Module) homeSet(ctx context.Context) homeSet {
	h, _ := parseHome(m.core.SettingOr(ctx, setHome, "")) // unlesbar = ermitteln
	return h
}

func (m *Module) saveHome(ctx context.Context, h homeSet) error {
	if v := h.String(); v != "" {
		return m.core.SetSetting(ctx, setHome, v)
	}
	return m.core.DeleteSetting(ctx, setHome)
}

// Nets liefert die Netze der Node mit den Heimnetzen, die gelten: ermittelte und von Hand eingetragene.
func (m *Module) Nets(ctx context.Context) HostNets {
	hn, h := m.hostNets(), m.homeSet(ctx)
	hn.HomeOwn, hn.Detected = h.Own, h.Auto
	if !h.Auto {
		hn.Home = h.Own
	} else if len(h.Own) > 0 {
		hn.Home = compact(append(append([]netip.Prefix{}, hn.Home...), h.Own...))
	}
	return hn
}

// SetHomeNets speichert die Heimnetze als Liste (leer = wieder ermitteln, "auto" darin = die ermittelten dazu) und
// gleicht ab.
func (m *Module) SetHomeNets(ctx context.Context, list string) error {
	h, err := parseHome(list)
	if err != nil {
		return err
	}
	if err := m.saveHome(ctx, h); err != nil {
		return err
	}
	m.Sync(ctx)
	return nil
}

// AddHomeNet traegt ein Heimnetz ein. Ermittelte Netze bleiben daneben bestehen - ausser im Bridge-Netz: Dort sieht die
// Node nur das Netz von Docker, und das soll niemand erreichen oder am CloudRouter gemeldet bekommen.
func (m *Module) AddHomeNet(ctx context.Context, network string) (netip.Prefix, error) {
	p, err := m.addHomeNet(ctx, network)
	if err == nil {
		m.uplinkDrift(ctx) // am CloudRouter melden
	}
	return p, err
}

func (m *Module) addHomeNet(ctx context.Context, network string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(network))
	if err != nil || p.Bits() == 0 {
		return p, ErrRouteDest
	}
	p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits())
	if !p.IsValid() {
		return p, ErrRouteDest
	}
	p = p.Masked()
	m.write.Lock()
	defer m.write.Unlock()
	nets, h := m.Nets(ctx), m.homeSet(ctx)
	if h.Auto && len(h.Own) == 0 && m.prereq().Bridge {
		h.Auto, nets.Home = false, nil
	}
	if withinAny(p, nets.Home) || withinAny(p, nets.Global6) {
		return p, ErrHomeKnown
	}
	servers, devices, links, _, err := m.direct(ctx)
	if err != nil {
		return p, err
	}
	// liegt schon woanders: VPN-Netz, hinter einem Geraet, einer Client-Verbindung oder der Cloud-Verbindung
	taken := m.cloudNets(ctx)
	for _, s := range servers {
		taken = append(taken, s.Net4, s.Net6)
	}
	for _, d := range devices {
		taken = append(taken, d.Nets...)
	}
	for _, l := range links {
		taken = append(taken, l.Nets...)
	}
	if overlapsAny(p, taken) {
		return p, ErrRouteDup
	}
	h.Own = compact(append(append([]netip.Prefix{}, h.Own...), p))
	if len(h.Own) > maxHomeNets {
		return p, ErrHomeNets
	}
	if err := m.saveHome(ctx, h); err != nil {
		return p, err
	}
	m.Sync(ctx)
	return p, nil
}

// RemoveHomeNet nimmt ein Heimnetz heraus, nie das einzige. Bei einem ermittelten gelten danach nur noch die uebrigen als
// feste Liste (erst AutoHomeNets kehrt das um).
func (m *Module) RemoveHomeNet(ctx context.Context, network string) error {
	err := m.removeHomeNet(ctx, network)
	if err == nil {
		m.uplinkDrift(ctx) // am CloudRouter zuruecknehmen
	}
	return err
}

func (m *Module) removeHomeNet(ctx context.Context, network string) error {
	p, err := netip.ParsePrefix(strings.TrimSpace(network))
	if err != nil {
		return ErrRouteDest
	}
	p = p.Masked()
	without := func(list []netip.Prefix) (out []netip.Prefix) {
		for _, q := range list {
			if q != p {
				out = append(out, q)
			}
		}
		return out
	}
	m.write.Lock()
	defer m.write.Unlock()
	nets, h := m.Nets(ctx), m.homeSet(ctx)
	switch {
	case containsPrefix(h.Own, p):
		// ohne ermittelte Netze bleibt das letzte stehen: sonst waere das abgewaehlte (bzw. das Netz von Docker) wieder offen
		if h.Own = without(h.Own); len(h.Own) == 0 && !h.Auto {
			return ErrHomeLast
		}
	case containsPrefix(nets.Home, p):
		if h = (homeSet{Own: without(nets.Home)}); len(h.Own) == 0 {
			return ErrHomeLast
		}
	default:
		return ErrNotFound
	}
	if err := m.saveHome(ctx, h); err != nil {
		return err
	}
	m.Sync(ctx)
	return nil
}

// AutoHomeNets nimmt die ermittelten Heimnetze wieder dazu; von Hand eingetragene bleiben.
func (m *Module) AutoHomeNets(ctx context.Context) error {
	m.write.Lock()
	h := m.homeSet(ctx)
	h.Auto = true
	found := m.hostNets().Home
	var own []netip.Prefix
	for _, p := range h.Own {
		if !withinAny(p, found) {
			own = append(own, p)
		}
	}
	h.Own = own
	err := m.saveHome(ctx, h)
	if err == nil {
		m.Sync(ctx)
	}
	m.write.Unlock()
	if err == nil {
		m.uplinkDrift(ctx)
	}
	return err
}
