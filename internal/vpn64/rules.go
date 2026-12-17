package vpn64

import (
	"net/netip"
	"time"
)

// Regeln von VPN64 in einer neutralen Form: rules.go legt fest, WAS gilt (rein, getestet), engine_linux.go setzt es
// als nftables-Tabelle "inet node64_vpn64" um.

// Ketten der Tabelle.
const (
	ChainForward     = "forward"     // Weiterleitung aus dem und in den Tunnel
	ChainInput       = "input"       // Zugriff auf die Node selbst
	ChainPostrouting = "postrouting" // NAT
)

// Urteile einer Regel.
const (
	VerdictAccept     = "accept"
	VerdictDrop       = "drop"
	VerdictMasquerade = "masquerade"
	VerdictSNAT       = "snat" // Absender auf To setzen (nur fuer die Proben der Routenpruefung)
)

// Rule ist eine Regel. Leere Felder treffen immer zu.
type Rule struct {
	Chain       string
	In          string       // Schnittstelle, ueber die das Paket kam
	Out         string       // Schnittstelle, ueber die es geht
	OutNot      bool         // Out trifft zu, wenn es NICHT diese Schnittstelle ist
	Src         netip.Prefix // Absender
	Dst         netip.Prefix // Ziel
	Proto       string       // "udp" oder "tcp"
	DPort       int          // Ziel-Port
	Established bool         // gehoert zu einer bestehenden Verbindung
	Mark        uint32       // Marke am Paket (SO_MARK), 0 = egal
	To          netip.Addr   // neue Absender-Adresse bei VerdictSNAT
	Verdict     string
}

// ServerState ist ein VPN-Server mit den Geraeten, die in den Kernel gehoeren.
type ServerState struct {
	Server  Server
	Devices []Device
}

// HostNets ist, was die Node ueber ihre eigenen Netze weiss.
type HostNets struct {
	Home     []netip.Prefix // Heimnetze fuer die Geraete: IPv4 und feste IPv6-Netze (aus der Einstellung, sonst ermittelt)
	Global6  []netip.Prefix // oeffentliche IPv6-Netze der Node (wechseln; nie in Geraete-Konfigurationen)
	Local    []NetUse       // alle Netze an den Schnittstellen der Node (fuer die Pruefung auf Ueberschneidung)
	Gateway  netip.Addr     // Standard-Gateway (IPv4), ungueltig = unbekannt
	Addr4    netip.Addr     // IPv4-Adresse der Node an der Schnittstelle mit der Standardroute (Ziel der Portweiterleitung)
	Detected bool           // ermittelte Heimnetze gelten (sonst nur die eingetragenen)
	HomeOwn  []netip.Prefix // von Hand eingetragene Heimnetze (stehen auch in Home)
	Sites    []netip.Prefix // ueber die Cloud-Verbindung erreichbar: Netz des Gateways und angenommene Netze anderer Standorte
}

// private4 und private6: Ziele, die ein Geraet mit "nur Internet" nie erreicht.
var (
	private4 = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("169.254.0.0/16")}
	private6 = []netip.Prefix{netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10")}
)

// States waehlt aus, was in den Kernel gehoert: eingeschaltete Server und ihre aktiven Geraete.
func States(servers []Server, devices []Device, now time.Time) []ServerState {
	var out []ServerState
	for _, s := range servers {
		if !s.Enabled {
			continue
		}
		st := ServerState{Server: s}
		for _, d := range devices {
			if d.Server == s.UID && d.Active(now) && d.Direct() { // nur ueber den Cloud Router: kein Peer am lokalen Server
				st.Devices = append(st.Devices, d)
			}
		}
		out = append(out, st)
	}
	return out
}

// BuildRules erzeugt alle Regeln. Grundsatz: Aus einem VPN-Netz kommt nur durch, was die Auswahl des Geraets erlaubt;
// alles andere von dieser Schnittstelle wird verworfen.
func BuildRules(states []ServerState, nets HostNets, up *UplinkRules, links ...*UplinkRules) []Rule {
	rules := []Rule{{Chain: ChainForward, Established: true, Verdict: VerdictAccept}}
	var home4, home6 []netip.Prefix
	for _, p := range compact(nets.Home) {
		if p.Addr().Is4() {
			home4 = append(home4, p)
		} else {
			home6 = append(home6, p)
		}
	}
	// oeffentliche IPv6-Netze der Node gehoeren zum Heimnetz (Ziel fuer "Heimnetz", gesperrt fuer "nur Internet")
	global6 := compact(nets.Global6)
	// alle Netze an der Node selbst sind fuer "nur Internet" gesperrt - auch oeffentliche (z. B. ein Netz des Anbieters)
	var local4, local6 []netip.Prefix
	for _, u := range nets.Local {
		if !u.Prefix.IsValid() {
			continue
		}
		if u.Prefix.Addr().Is4() {
			local4 = append(local4, u.Prefix)
		} else {
			local6 = append(local6, u.Prefix)
		}
	}
	// und jedes Heimnetz, auch ein eingetragenes mit oeffentlichen Adressen
	blocked4 := compact(append(append(append([]netip.Prefix{}, private4...), local4...), home4...))
	blocked6 := compact(append(append(append(append([]netip.Prefix{}, private6...), global6...), local6...), home6...))
	// "VPN-Netz und Internet" erreicht auch bestaetigte oeffentliche Netze anderer Standorte nicht; sehr grosse Netze sind
	// kein Standort, sondern der Weg ins Internet (z. B. 0.0.0.0/1 einer Client-Verbindung)
	var sites4, sites6 []netip.Prefix
	for _, p := range nets.Sites {
		switch {
		case !p.IsValid() || p.Bits() < 8:
		case p.Addr().Is4():
			sites4 = append(sites4, p)
		default:
			sites6 = append(sites6, p)
		}
	}
	noSites4 := compact(append(append([]netip.Prefix{}, blocked4...), sites4...))
	noSites6 := compact(append(append([]netip.Prefix{}, blocked6...), sites6...))

	for _, st := range states {
		s, ifn := st.Server, st.Server.IfName()
		var siteNets []netip.Prefix // Netze hinter Standorten an diesem Server (fuer NAT)
		for _, d := range st.Devices {
			a4, a6 := s.DeviceAddrs(d)
			if d.IsSite() {
				// Ein anderer Standort: seine Tunnel-Adresse und die angenommenen Netze dahinter erreichen das VPN-Netz und die
				// Heimnetze - nicht das Internet und nicht andere Standorte (kein Durchgang).
				for _, src := range append([]netip.Prefix{a4, a6}, d.Accepted...) {
					if !src.IsValid() {
						continue
					}
					targets := append([]netip.Prefix{s.Net4}, home4...)
					if !src.Addr().Is4() {
						targets = append(append([]netip.Prefix{s.Net6}, home6...), global6...)
					}
					for _, dst := range compact(targets) {
						rules = append(rules, Rule{Chain: ChainForward, In: ifn, Src: src, Dst: dst, Verdict: VerdictAccept})
					}
				}
				siteNets = append(siteNets, d.Accepted...)
				continue
			}
			type famRule struct {
				src     netip.Prefix
				vpn     netip.Prefix
				home    []netip.Prefix
				blocked []netip.Prefix
			}
			homeAll6 := append(append([]netip.Prefix{}, home6...), global6...)
			fams := []famRule{{a4, s.Net4, home4, blocked4}, {a6, s.Net6, homeAll6, blocked6}}
			for _, p := range d.Accepted { // Netze hinter dem Geraet (Route zu ihm): fuer sie gilt dieselbe Auswahl
				if p.Addr().Is4() {
					fams = append(fams, famRule{p, s.Net4, home4, blocked4})
				} else {
					fams = append(fams, famRule{p, s.Net6, homeAll6, blocked6})
				}
			}
			siteNets = append(siteNets, d.Accepted...)
			for _, fam := range fams {
				if !fam.src.IsValid() {
					continue
				}
				switch d.Access {
				case AccessAll:
					rules = append(rules, Rule{Chain: ChainForward, In: ifn, Src: fam.src, Verdict: VerdictAccept})
				case AccessInet:
					for _, b := range fam.blocked {
						rules = append(rules, Rule{Chain: ChainForward, In: ifn, Src: fam.src, Dst: b, Verdict: VerdictDrop})
					}
					rules = append(rules, Rule{Chain: ChainForward, In: ifn, Src: fam.src, Verdict: VerdictAccept})
					// auf der Node selbst nur DNS
					rules = append(rules, Rule{Chain: ChainInput, In: ifn, Src: fam.src, Proto: "udp", DPort: 53, Verdict: VerdictAccept},
						Rule{Chain: ChainInput, In: ifn, Src: fam.src, Proto: "tcp", DPort: 53, Verdict: VerdictAccept},
						Rule{Chain: ChainInput, In: ifn, Src: fam.src, Verdict: VerdictDrop})
				case AccessVPNInet: // VPN-Netz (vor den Sperren: es ist selbst privat) und Internet; die Node wie bei "nur VPN-Netz"
					if fam.vpn.IsValid() {
						rules = append(rules, Rule{Chain: ChainForward, In: ifn, Src: fam.src, Dst: fam.vpn, Verdict: VerdictAccept})
					}
					list := noSites4
					if !fam.src.Addr().Is4() {
						list = noSites6
					}
					for _, b := range list {
						rules = append(rules, Rule{Chain: ChainForward, In: ifn, Src: fam.src, Dst: b, Verdict: VerdictDrop})
					}
					rules = append(rules, Rule{Chain: ChainForward, In: ifn, Src: fam.src, Verdict: VerdictAccept})
				case AccessVPN:
					rules = append(rules, Rule{Chain: ChainForward, In: ifn, Src: fam.src, Dst: fam.vpn, Verdict: VerdictAccept})
				default: // Heimnetz; mit "Heimnetz und Standorte" dazu die Netze hinter der Cloud-Verbindung
					targets := append([]netip.Prefix{fam.vpn}, fam.home...)
					if d.Access == AccessSites {
						for _, p := range nets.Sites {
							if p.IsValid() && p.Addr().Is4() == fam.src.Addr().Is4() {
								targets = append(targets, p)
							}
						}
					}
					for _, dst := range compact(targets) {
						rules = append(rules, Rule{Chain: ChainForward, In: ifn, Src: fam.src, Dst: dst, Verdict: VerdictAccept})
					}
				}
			}
		}
		// was keine Regel getroffen hat (unbekannter Absender, nicht erlaubtes Ziel), kommt aus dem Tunnel nicht weiter
		rules = append(rules, Rule{Chain: ChainForward, In: ifn, Verdict: VerdictDrop})
		if s.NAT {
			rules = append(rules, Rule{Chain: ChainPostrouting, Src: s.Net4, Out: ifn, OutNot: true, Verdict: VerdictMasquerade},
				Rule{Chain: ChainPostrouting, Src: s.Net6, Out: ifn, OutNot: true, Verdict: VerdictMasquerade})
			for _, p := range compact(siteNets) {
				rules = append(rules, Rule{Chain: ChainPostrouting, Src: p, Out: ifn, OutNot: true, Verdict: VerdictMasquerade})
			}
		}
	}
	for _, u := range append([]*UplinkRules{up}, links...) { // Cloud-Verbindung und direkte Verbindungen zu anderen Standorten
		if u != nil {
			rules = append(rules, uplinkRules(states, home4, append(append([]netip.Prefix{}, home6...), global6...), u)...)
		}
	}
	return rules
}

// uplinkRules: was aus der Cloud-Verbindung (n64cr0) bzw. aus der Verbindung zu einem anderen Standort (n64s2s<n>)
// durchkommt. Wer sein Heimnetz an den Cloud Router meldet, oeffnet
// es fuer dessen Peers - deshalb filtert Node64 selbst: durch kommt nur, was von erlaubten Absendern stammt (Netz des
// Gateways, angenommene Netze anderer Standorte), und nur zu Heimnetzen und VPN-Netzen. Verkehr aus dem Internet ueber
// ein Portmapping kommt mit der Adresse des Gateways selbst als Absender an und wird verworfen.
func uplinkRules(states []ServerState, home4, home6 []netip.Prefix, up *UplinkRules) []Rule {
	ifn := up.Iface
	if ifn == "" {
		ifn = UplinkIface
	}
	rules := []Rule{{Chain: ChainInput, In: ifn, Established: true, Verdict: VerdictAccept}}
	for _, g := range up.Gateways {
		p := netip.PrefixFrom(g, g.BitLen())
		if up.Portmap { // Portmapping des CloudRouters ausdruecklich zugelassen: die Adresse des Gateways zaehlt als Absender
			continue
		}
		rules = append(rules, Rule{Chain: ChainForward, In: ifn, Src: p, Verdict: VerdictDrop}, Rule{Chain: ChainInput, In: ifn, Src: p, Verdict: VerdictDrop})
	}
	rules = append(rules, cloudDevRules(up.Devices, home4, home6)...) // Geraete ueber den Cloud Router: vor den allgemeinen Regeln
	targets := append(append([]netip.Prefix{}, home4...), home6...)
	for _, st := range states {
		targets = append(targets, st.Server.Net4, st.Server.Net6)
	}
	targets = append(targets, up.Extra...) // von Hand gemeldete Netze hinter dieser Node
	for _, s := range up.Senders {
		if !s.IsValid() || s.Bits() == 0 {
			continue
		}
		for _, t := range targets {
			if t.IsValid() && t.Addr().Is4() == s.Addr().Is4() {
				rules = append(rules, Rule{Chain: ChainForward, In: ifn, Src: s, Dst: t, Verdict: VerdictAccept})
			}
		}
		rules = append(rules, Rule{Chain: ChainInput, In: ifn, Src: s, Verdict: VerdictAccept})
		rules = append(rules, transitRules(ifn, s, up.Transit)...)
		if up.NAT {
			rules = append(rules, Rule{Chain: ChainPostrouting, Src: s, Out: ifn, OutNot: true, Verdict: VerdictMasquerade})
		}
	}
	for _, p := range up.Hidden {
		if p.IsValid() {
			rules = append(rules, Rule{Chain: ChainPostrouting, Src: p, Out: ifn, Verdict: VerdictMasquerade})
		}
	}
	return append(rules, Rule{Chain: ChainForward, In: ifn, Verdict: VerdictDrop}, Rule{Chain: ChainInput, In: ifn, Verdict: VerdictDrop})
}
