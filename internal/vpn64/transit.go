package vpn64

import (
	"context"
	"net/netip"
)

// Weiterleitung zwischen Client-Verbindungen: Haben zwei Verbindungen den Schalter an, vermittelt diese Node zwischen
// den Netzen hinter ihren Gegenstellen - nur zwischen den angenommenen Netzen, alles andere bleibt verworfen. Weil ein
// Netz nur hinter einer Verbindung angenommen sein kann (directNets), gibt es dabei keine Ueberschneidungen.
//
// In den Tunnel der anderen Verbindung geht der Verkehr wie der aus den eigenen Netzen: mit deren Schalter "Eigene Netze
// hinter der Tunnel-Adresse" mit der Tunnel-Adresse der Node, ohne ihn mit der echten Adresse. "NAT ins Heimnetz" gilt
// dafuer nicht.

// TransitTo ist das Ziel einer Weiterleitung aus Sicht einer Verbindung.
type TransitTo struct {
	Iface string
	Nets  []netip.Prefix
	Hide  bool // mit der Tunnel-Adresse der Node hinaus
}

func (l Link) transitOn() bool {
	return l.IsClient() && l.Enabled && l.Transit && len(l.Accepted) > 0
}

// transitTo: wohin Verkehr aus der Verbindung l weitergeleitet wird.
func transitTo(l Link, links []Link) []TransitTo {
	if !l.transitOn() {
		return nil
	}
	var out []TransitTo
	for _, o := range links {
		if o.UID != l.UID && o.transitOn() {
			out = append(out, TransitTo{Iface: o.IfName(), Nets: o.Accepted, Hide: o.Hide})
		}
	}
	return out
}

// transitRules: die Regeln fuer Verkehr von src aus der Schnittstelle in. Die NAT-Regel steht vor dem NAT der
// Verbindung, das sonst auch diesen Verkehr traefe.
func transitRules(in string, src netip.Prefix, to []TransitTo) []Rule {
	var out []Rule
	for _, t := range to {
		nat := VerdictAccept
		if t.Hide {
			nat = VerdictMasquerade
		}
		for _, dst := range t.Nets {
			if dst.Addr().Is4() != src.Addr().Is4() {
				continue
			}
			out = append(out, Rule{Chain: ChainForward, In: in, Out: t.Iface, Src: src, Dst: dst, Verdict: VerdictAccept},
				Rule{Chain: ChainPostrouting, Out: t.Iface, Src: src, Dst: dst, Verdict: nat})
		}
	}
	return out
}

// TransitPair sind zwei Verbindungen, die beide den Schalter haben.
type TransitPair struct {
	A, B  TransitEnd
	State string // LocalOn, LocalOff (eine Verbindung ist aus), LocalRejected
	Why   string // "nonets": auf einer Seite ist kein passendes Netz angenommen
}

// TransitEnd ist eine Seite der Weiterleitung.
type TransitEnd struct {
	UID  string
	Name string
	Nets []netip.Prefix // angenommene Netze hinter der Gegenstelle
}

// Transit liefert die Weiterleitungen zwischen Client-Verbindungen.
func (m *Module) Transit(ctx context.Context) ([]TransitPair, error) {
	_, _, links, rated, err := m.direct(ctx)
	if err != nil {
		return nil, err
	}
	var with []Link
	for _, l := range links {
		if l.IsClient() && l.Transit {
			l.Accepted = acceptedNets(rated[l.UID])
			with = append(with, l)
		}
	}
	var out []TransitPair
	for i, a := range with {
		for _, b := range with[i+1:] {
			p := TransitPair{A: TransitEnd{a.UID, a.Name, a.Accepted}, B: TransitEnd{b.UID, b.Name, b.Accepted}, State: LocalRejected, Why: "nonets"}
			for _, n := range a.Accepted {
				if len(transitRules("", n, transitTo(a, []Link{b}))) > 0 {
					p.State, p.Why = LocalOn, ""
				}
			}
			if !a.Enabled || !b.Enabled {
				p.State, p.Why = LocalOff, ""
			}
			out = append(out, p)
		}
	}
	return out, nil
}
