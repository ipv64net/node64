package vpn64

import "testing"

func TestHasCapAndKernel(t *testing.T) {
	st := "Name:\tnode64\nCapPrm:\t0000000000001000\nCapEff:\t0000000000001000\nCapBnd:\t00000000a80435fb\n"
	if !hasCap(st, capNetAdmin) {
		t.Fatal("NET_ADMIN nicht erkannt")
	}
	for _, none := range []string{"CapEff:\t0000000000000000\n", "CapPrm:\t0000000000001000\n", "", "CapEff:\tkaputt\n", "CapEff:\t0000000000000400\n"} {
		if hasCap(none, capNetAdmin) {
			t.Errorf("%q: NET_ADMIN faelschlich erkannt", none)
		}
	}
	if !hasCap("CapEff:\t00000000a80435fb\n", capNetAdmin) { // root im Container: viele Rechte, NET_ADMIN dabei
		t.Fatal("NET_ADMIN unter mehreren Rechten nicht erkannt")
	}
	for rel, want := range map[string]bool{"6.1.0-53-amd64": true, "5.6.0": true, "5.10.0-rc1": true, "5.5.19": false, "4.4.302+": false, "": false, "kaputt": false, "10.0.1": true} {
		if got := kernelAtLeast(rel, 5, 6); got != want {
			t.Errorf("%q: %v", rel, got)
		}
	}
}

func TestBuildPrereq(t *testing.T) {
	state := func(p Prereq, key string) string {
		for _, c := range p.Checks {
			if c.Key == key {
				return c.State
			}
		}
		return ""
	}
	// Host-Netz mit allem: bereit
	p := buildPrereq(true, "6.1.0-53-amd64", false, true, true, false, false)
	if !p.Ready() || state(p, "net_admin") != CheckOK || state(p, "kernel_autoload") != CheckOK || state(p, "hostnet") != CheckInfo || state(p, "bridge") != "" {
		t.Fatalf("bereit: %+v", p)
	}
	// ohne NET_ADMIN: nicht bereit
	if p := buildPrereq(false, "6.1.0", true, true, true, false, false); p.Ready() || state(p, "net_admin") != CheckFail || state(p, "kernel") != CheckOK {
		t.Fatalf("ohne NET_ADMIN: %+v", p)
	}
	// ohne IPv4-Weiterleitung: nicht bereit; ohne IPv6-Weiterleitung: nur ein Hinweis
	if p := buildPrereq(true, "6.1.0", true, false, true, true, false); p.Ready() || state(p, "forward4") != CheckFail || state(p, "bridge") != CheckInfo {
		t.Fatalf("ohne IPv4-Weiterleitung: %+v", p)
	}
	if p := buildPrereq(true, "6.1.0", true, true, false, true, false); !p.Ready() || state(p, "forward6") != CheckWarn {
		t.Fatalf("ohne IPv6-Weiterleitung: %+v", p)
	}
	// alter Kernel ohne geladenes Modul: Hinweis, kein Abbruch (manche Distributionen bringen WireGuard mit)
	if p := buildPrereq(true, "6.1.0", true, true, true, true, true); !p.Ready() || state(p, "ipv6_off") != CheckWarn || state(p, "forward6") != "" || p.Forward6 {
		t.Errorf("abgeschaltetes IPv6 muss ein Hinweis sein und die IPv6-Weiterleitung ersetzen: %+v", p.Checks)
	}
	if p := buildPrereq(true, "4.19.0", false, true, true, false, false); !p.Ready() || state(p, "kernel_old") != CheckWarn {
		t.Fatalf("alter Kernel: %+v", p)
	}
	// nicht Linux
	if (Prereq{}).Ready() {
		t.Fatal("ohne Linux nicht bereit")
	}
}
