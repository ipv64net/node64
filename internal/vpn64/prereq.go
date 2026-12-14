package vpn64

import (
	"fmt"
	"strconv"
	"strings"
)

// Voraussetzungen fuer lokale VPN-Server: WireGuard im Kernel und das Recht NET_ADMIN. Die Pruefung liest nur; sie
// aendert nichts am System. Was fehlt, nennt die Oberflaeche mit der passenden Abhilfe.

// Zustand einer Voraussetzung.
const (
	CheckOK   = "ok"
	CheckWarn = "warn" // geht, aber mit Einschraenkung bzw. Hinweis
	CheckFail = "fail" // ohne das laeuft kein VPN-Server
	CheckInfo = "info"
)

// Check ist eine geprueft Voraussetzung. Key und HintKey sind Schluessel der Sprachdateien (vpn64.prereq.<key>).
type Check struct {
	Key   string
	State string
	Value string // gemessener Wert, z. B. Kernel-Version
}

// Prereq ist das Ergebnis der Pruefung.
type Prereq struct {
	Checks    []Check
	Supported bool // false: nicht Linux
	NetAdmin  bool
	Bridge    bool // Container im Docker-Bridge-Netz
	Forward4  bool
	Forward6  bool
	IPv6Off   bool // IPv6 ist in diesem Netz-Namensraum abgeschaltet
}

// Ready: lokale VPN-Server koennen laufen (kein Check auf "fail").
func (p Prereq) Ready() bool {
	if !p.Supported {
		return false
	}
	for _, c := range p.Checks {
		if c.State == CheckFail {
			return false
		}
	}
	return true
}

// capNetAdmin: Bit von CAP_NET_ADMIN in den wirksamen Rechten.
const capNetAdmin = 12

// hasCap wertet die Zeile CapEff aus /proc/self/status aus (Wert hexadezimal).
func hasCap(status string, bit uint) bool {
	for _, l := range strings.Split(status, "\n") {
		if v, ok := strings.CutPrefix(l, "CapEff:"); ok {
			n, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			return err == nil && n&(1<<bit) != 0
		}
	}
	return false
}

// kernelAtLeast: Kernel-Version (z. B. "6.1.0-53-amd64") ist mindestens major.minor.
func kernelAtLeast(release string, major, minor int) bool {
	var a, b int
	if n, _ := fmt.Sscanf(release, "%d.%d", &a, &b); n != 2 {
		return false
	}
	return a > major || (a == major && b >= minor)
}

// buildPrereq setzt die Liste aus den gelesenen Werten zusammen (rein, damit testbar).
func buildPrereq(netAdmin bool, kernel string, wgLoaded bool, fwd4, fwd6, bridge, ipv6Off bool) Prereq {
	p := Prereq{Supported: true, NetAdmin: netAdmin, Bridge: bridge, Forward4: fwd4, Forward6: fwd6 && !ipv6Off, IPv6Off: ipv6Off}
	add := func(key, state, value string) {
		p.Checks = append(p.Checks, Check{Key: key, State: state, Value: value})
	}
	if netAdmin {
		add("net_admin", CheckOK, "")
	} else {
		add("net_admin", CheckFail, "")
	}
	switch {
	case wgLoaded:
		add("kernel", CheckOK, kernel)
	case kernelAtLeast(kernel, 5, 6):
		add("kernel_autoload", CheckOK, kernel) // Modul wird beim ersten VPN-Server geladen
	default:
		add("kernel_old", CheckWarn, kernel) // aeltere Kernel haben WireGuard nur, wenn die Distribution es mitbringt
	}
	if fwd4 {
		add("forward4", CheckOK, "")
	} else {
		add("forward4", CheckFail, "")
	}
	switch {
	case ipv6Off:
		add("ipv6_off", CheckWarn, "") // IPv6 im Netz-Namensraum aus: VPN-Server laufen nur mit IPv4
	case fwd6:
		add("forward6", CheckOK, "")
	default:
		add("forward6", CheckWarn, "") // ohne IPv6-Weiterleitung nur IPv4 ins Heimnetz und Internet
	}
	if bridge {
		add("bridge", CheckInfo, "")
	} else {
		add("hostnet", CheckInfo, "")
	}
	return p
}
