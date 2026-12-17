package vpn64

import (
	"net/netip"
	"testing"
	"time"
)

func find(rules []Rule, match func(Rule) bool) []Rule {
	var out []Rule
	for _, r := range rules {
		if match(r) {
			out = append(out, r)
		}
	}
	return out
}

func testNets() HostNets {
	return HostNets{Home: pfxs("192.168.178.0/24", "fd00:0:0:178::/64"), Global6: pfxs("2a02:8071:5c20:c901::/64"),
		Local: []NetUse{{pfx("192.168.178.0/24"), "iface:eth0"}, {pfx("172.17.0.0/16"), "iface:docker0"}, {pfx("203.0.113.0/24"), "iface:wan0"}}}
}

func TestStates(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	on, off := testServer(), testServer()
	off.UID, off.Enabled = "s2", false
	devs := []Device{
		{UID: "a", Server: "s1", Host: 2, Enabled: true},
		{UID: "b", Server: "s1", Host: 3, Enabled: false},
		{UID: "c", Server: "s1", Host: 4, Enabled: true, Expires: now.Add(-time.Minute)},
		{UID: "d", Server: "s1", Host: 5, Enabled: true, Expires: now.Add(time.Hour)},
		{UID: "e", Server: "s2", Host: 2, Enabled: true},
	}
	st := States([]Server{on, off}, devs, now)
	if len(st) != 1 || st[0].Server.UID != "s1" || len(st[0].Devices) != 2 || st[0].Devices[0].UID != "a" || st[0].Devices[1].UID != "d" {
		t.Fatalf("Auswahl: %+v", st)
	}
}

func TestBuildRules(t *testing.T) {
	s := testServer()
	guestSrv := testServer()
	guestSrv.UID, guestSrv.Name, guestSrv.Iface, guestSrv.Port, guestSrv.Net4, guestSrv.Net6, guestSrv.NAT = "s2", "Gäste", 1, 51821, pfx("10.9.0.0/24"), pfx("fd64:a1b2:c3d4:1::/64"), false
	states := []ServerState{
		{Server: s, Devices: []Device{{Host: 2, Access: AccessHome}, {Host: 3, Access: AccessAll}, {Host: 4, Access: AccessVPN}}},
		{Server: guestSrv, Devices: []Device{{Host: 2, Access: AccessInet}}},
	}
	rules := BuildRules(states, testNets(), nil)

	if r := rules[0]; r.Chain != ChainForward || !r.Established || r.Verdict != VerdictAccept {
		t.Fatalf("erste Regel: %+v", r)
	}
	src := func(a string) func(Rule) bool {
		return func(r Rule) bool { return r.Src == pfx(a) && r.Chain == ChainForward }
	}
	dsts := func(rs []Rule) string {
		var ps []netip.Prefix
		for _, r := range rs {
			ps = append(ps, r.Dst)
		}
		return joinPrefixes(ps)
	}
	// Heimnetz: VPN-Netz und Heimnetze, sonst nichts; IPv6 auch das oeffentliche Netz der Node
	h4 := find(rules, src("10.8.0.2/32"))
	if dsts(h4) != "10.8.0.0/24, 192.168.178.0/24" {
		t.Errorf("Heimnetz IPv4: %s", dsts(h4))
	}
	h6 := find(rules, src("fd64:a1b2:c3d4::2/128"))
	if dsts(h6) != "fd64:a1b2:c3d4::/64, fd00:0:0:178::/64, 2a02:8071:5c20:c901::/64" {
		t.Errorf("Heimnetz IPv6: %s", dsts(h6))
	}
	for _, r := range append(h4, h6...) {
		if r.Verdict != VerdictAccept || r.In != "n64vpn0" {
			t.Errorf("Heimnetz-Regel: %+v", r)
		}
	}
	// alles: eine Regel je Familie ohne Ziel
	if a := find(rules, src("10.8.0.3/32")); len(a) != 1 || a[0].Dst.IsValid() || a[0].Verdict != VerdictAccept {
		t.Errorf("alles: %+v", a)
	}
	// nur VPN: nur das eigene VPN-Netz
	if v := find(rules, src("10.8.0.4/32")); len(v) != 1 || v[0].Dst != pfx("10.8.0.0/24") {
		t.Errorf("nur VPN: %+v", v)
	}
	// nur Internet: private und lokale Ziele verworfen (auch das oeffentliche Netz an der Node), danach alles erlaubt
	g4 := find(rules, src("10.9.0.2/32"))
	if n := len(g4); n < 2 || g4[n-1].Verdict != VerdictAccept || g4[n-1].Dst.IsValid() {
		t.Fatalf("nur Internet IPv4: %+v", g4)
	}
	if got := dsts(g4[:len(g4)-1]); got != "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16, 203.0.113.0/24" {
		t.Errorf("gesperrt IPv4: %s", got)
	}
	for _, r := range g4[:len(g4)-1] {
		if r.Verdict != VerdictDrop {
			t.Errorf("Sperre ohne drop: %+v", r)
		}
	}
	g6 := find(rules, src("fd64:a1b2:c3d4:1::2/128"))
	if got := dsts(g6[:len(g6)-1]); got != "fc00::/7, fe80::/10, 2a02:8071:5c20:c901::/64" {
		t.Errorf("gesperrt IPv6: %s", got)
	}
	// Gast erreicht auf der Node nur DNS
	in := find(rules, func(r Rule) bool { return r.Chain == ChainInput && r.Src == pfx("10.9.0.2/32") })
	if len(in) != 3 || in[0].Proto != "udp" || in[0].DPort != 53 || in[1].Proto != "tcp" || in[1].DPort != 53 || in[2].Verdict != VerdictDrop || in[2].Proto != "" {
		t.Errorf("Zugriff auf die Node: %+v", in)
	}
	if other := find(rules, func(r Rule) bool { return r.Chain == ChainInput && r.In == "n64vpn0" }); len(other) != 0 {
		t.Errorf("Regeln fuer die Node ohne Gast: %+v", other)
	}
	// je Schnittstelle am Ende: alles Uebrige aus dem Tunnel verwerfen - und zwar NACH den Regeln der Geraete
	for _, ifn := range []string{"n64vpn0", "n64vpn1"} {
		last, drop := -1, -1
		for i, r := range rules {
			if r.Chain == ChainForward && r.In == ifn {
				if !r.Src.IsValid() && r.Verdict == VerdictDrop {
					drop = i
				} else {
					last = i
				}
			}
		}
		if drop < 0 || drop < last {
			t.Errorf("%s: Schlussregel fehlt oder steht zu frueh (%d, %d)", ifn, drop, last)
		}
	}
	// NAT nur fuer den Server mit NAT, IPv4 und IPv6, nie auf der eigenen Schnittstelle
	nat := find(rules, func(r Rule) bool { return r.Chain == ChainPostrouting })
	if len(nat) != 2 || nat[0].Src != pfx("10.8.0.0/24") || nat[1].Src != pfx("fd64:a1b2:c3d4::/64") || nat[0].Out != "n64vpn0" || !nat[0].OutNot || nat[0].Verdict != VerdictMasquerade {
		t.Errorf("NAT: %+v", nat)
	}
	// ohne Server nur die eine Regel fuer bestehende Verbindungen
	if empty := BuildRules(nil, testNets(), nil); len(empty) != 1 {
		t.Errorf("ohne Server: %+v", empty)
	}
}

// TestRulesVPNInet: "VPN-Netz und Internet" (#342) - die Node, andere Geraete des VPN-Servers und das Internet, aber kein
// Heimnetz, kein anderes Netz an der Node und keines am CloudRouter; auch nicht ueber den CloudRouter selbst.
func TestRulesVPNInet(t *testing.T) {
	s := testServer()
	nets := testNets()
	nets.Home = append(nets.Home, pfx("198.51.100.0/24"), pfx("2001:db8:77::/48")) // eingetragen, oeffentliche Adressen
	nets.Sites = pfxs("10.7.0.0/24", "192.168.50.0/24", "8.8.8.0/24", "0.0.0.0/1", "2001:db8:99::/48")
	up := &UplinkRules{Senders: pfxs("10.7.0.0/24"), Devices: []CloudDev{{Addr4: netip.MustParseAddr("10.7.0.11"), Net4: s.Net4, Net6: s.Net6, Access: AccessVPNInet, Active: true}}}
	rules := BuildRules([]ServerState{{Server: s, Devices: []Device{{Host: 2, Access: AccessVPNInet}, {Host: 3, Access: AccessInet}}}}, nets, up)
	const me, me6, guest = "10.8.0.2", "fd64:a1b2:c3d4::2", "10.8.0.3"
	for _, c := range []struct{ src, dst, want string }{
		{me, "10.8.0.7", VerdictAccept}, {me, "1.1.1.1", VerdictAccept}, {me, "9.9.9.9", VerdictAccept},
		{me, "192.168.178.10", VerdictDrop}, {me, "192.168.50.4", VerdictDrop}, {me, "10.7.0.1", VerdictDrop}, {me, "10.9.0.2", VerdictDrop},
		{me, "198.51.100.5", VerdictDrop}, {me, "203.0.113.9", VerdictDrop}, {me, "8.8.8.8", VerdictDrop}, {me, "169.254.1.1", VerdictDrop},
		{me6, "fd64:a1b2:c3d4::7", VerdictAccept}, {me6, "2606:4700::1111", VerdictAccept},
		{me6, "fd00:0:0:178::5", VerdictDrop}, {me6, "2a02:8071:5c20:c901::5", VerdictDrop}, {me6, "2001:db8:77::1", VerdictDrop}, {me6, "2001:db8:99::1", VerdictDrop},
		{guest, "10.8.0.7", VerdictDrop}, {guest, "198.51.100.5", VerdictDrop}, {guest, "1.1.1.1", VerdictAccept},
	} {
		if got := verdict(rules, ChainForward, s.IfName(), "eth0", c.src, c.dst); got != c.want {
			t.Errorf("%s nach %s: %s", c.src, c.dst, got)
		}
	}
	if got := verdict(rules, ChainInput, s.IfName(), "", me, "10.8.0.1"); got != VerdictAccept {
		t.Errorf("die Node selbst: %s", got)
	}
	// ueber den CloudRouter: nur das VPN-Netz
	for dst, want := range map[string]string{"10.8.0.7": VerdictAccept, "192.168.178.10": VerdictDrop, "1.1.1.1": VerdictDrop} {
		if got := verdict(rules, ChainForward, UplinkIface, "eth0", "10.7.0.11", dst); got != want {
			t.Errorf("CloudRouter nach %s: %s", dst, got)
		}
	}
}
