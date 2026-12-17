package vpn64

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func pfxs(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = pfx(s)
	}
	return out
}

// testServer: der Beispiel-Server "Familie" aus dem Plan.
func testServer() Server {
	priv, _ := NewPrivateKey()
	pub, _ := PublicKey(priv)
	return Server{UID: "s1", Name: "Familie", Iface: 0, Port: 51820, Net4: pfx("10.8.0.0/24"), Net6: pfx("fd64:a1b2:c3d4::/64"), MTU: 1420, NAT: true,
		Enabled: true, Access: AccessHome, PrivateKey: priv, PublicKey: pub}
}

func testDevice(host int, access string) Device {
	priv, _ := NewPrivateKey()
	pub, _ := PublicKey(priv)
	psk, _ := NewPSK()
	return Device{UID: "d1", Server: "s1", Name: "Handy", Host: host, Access: access, PrivateKey: priv, PublicKey: pub, PSK: psk, Enabled: true}
}

func TestKeys(t *testing.T) {
	priv, err := NewPrivateKey()
	if err != nil || !ValidKey(priv) || len(priv) != 44 {
		t.Fatalf("privater Schluessel: %q %v", priv, err)
	}
	pub, err := PublicKey(priv)
	if err != nil || !ValidKey(pub) || pub == priv {
		t.Fatalf("oeffentlicher Schluessel: %q %v", pub, err)
	}
	if again, _ := PublicKey(priv); again != pub {
		t.Fatal("Ableitung nicht stabil")
	}
	// Pruefwert aus RFC 7748 (Abschnitt 6.1, Schluessel von Alice)
	if got, _ := PublicKey("dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo="); got != "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=" {
		t.Fatalf("Ableitung falsch: %s", got)
	}
	for _, bad := range []string{"", "abc", "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo", strings.Repeat("A", 44), "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LC!="} {
		if ValidKey(bad) {
			t.Errorf("%q gilt als Schluessel", bad)
		}
	}
	if _, err := PublicKey("kein schluessel"); !errors.Is(err, ErrKey) {
		t.Fatalf("Fehler erwartet: %v", err)
	}
	psk, _ := NewPSK()
	psk2, _ := NewPSK()
	if !ValidKey(psk) || psk == psk2 {
		t.Fatal("Preshared Key")
	}
	ula, err := NewULA()
	if err != nil || ula.Bits() != 48 || ula.Addr().As16()[0] != 0xfd || ula != ula.Masked() {
		t.Fatalf("ULA: %v %v", ula, err)
	}
}

func TestAddresses(t *testing.T) {
	s := testServer()
	if s.IfName() != "n64vpn0" || !IsOurIface("n64vpn12") || IsOurIface("n64vpn") || IsOurIface("wg0") || IsOurIface("n64vpnx") {
		t.Fatal("Schnittstellenname")
	}
	if got := s.Addr4().String(); got != "10.8.0.1/24" {
		t.Fatalf("Addr4 %s", got)
	}
	if got := s.Addr6().String(); got != "fd64:a1b2:c3d4::1/64" {
		t.Fatalf("Addr6 %s", got)
	}
	a4, a6 := s.DeviceAddrs(Device{Host: 2})
	if a4.String() != "10.8.0.2/32" || a6.String() != "fd64:a1b2:c3d4::2/128" {
		t.Fatalf("Geraet 2: %s %s", a4, a6)
	}
	a4, a6 = s.DeviceAddrs(Device{Host: 254})
	if a4.String() != "10.8.0.254/32" || a6.String() != "fd64:a1b2:c3d4::fe/128" {
		t.Fatalf("Geraet 254: %s %s", a4, a6)
	}
	if a4, _ := s.DeviceAddrs(Device{Host: 255}); a4.IsValid() {
		t.Fatal("Broadcast-Adresse vergeben")
	}
	if s.MaxHost() != 254 {
		t.Fatalf("MaxHost %d", s.MaxHost())
	}
	big := s
	big.Net4 = pfx("10.9.0.0/22")
	a4, a6 = big.DeviceAddrs(Device{Host: 300})
	if a4.String() != "10.9.1.44/32" || a6.String() != "fd64:a1b2:c3d4::12c/128" || big.MaxHost() != 1022 {
		t.Fatalf("/22: %s %s %d", a4, a6, big.MaxHost())
	}
	small := s
	small.Net4 = pfx("10.9.0.0/30")
	if small.MaxHost() != 2 {
		t.Fatalf("/30: %d", small.MaxHost())
	}
}

func TestNextHost(t *testing.T) {
	s := testServer()
	for _, c := range []struct {
		used []int
		want int
	}{{nil, 2}, {[]int{2, 3}, 4}, {[]int{3, 4}, 2}, {[]int{2, 4}, 3}} {
		if got, err := NextHost(s, c.used); err != nil || got != c.want {
			t.Errorf("%v: %d %v, want %d", c.used, got, err, c.want)
		}
	}
	s.Net4 = pfx("10.8.0.0/30")
	if _, err := NextHost(s, []int{2}); !errors.Is(err, ErrNetFull) {
		t.Fatalf("volles Netz: %v", err)
	}
}

func TestValidateServer(t *testing.T) {
	ok := testServer()
	if err := ValidateServer(ok); err != nil {
		t.Fatal(err)
	}
	other := ok
	other.Net4, other.Port, other.Endpoint, other.DNS = pfx("10.9.0.0/24"), 51821, "zuhause.home64.de", "10.9.0.1, fd64::1"
	if err := ValidateServer(other); err != nil {
		t.Fatalf("frei gewaehltes Netz: %v", err)
	}
	for name, c := range map[string]struct {
		mod  func(*Server)
		want error
	}{
		"Name leer":            {func(s *Server) { s.Name = " " }, ErrName},
		"Name zu lang":         {func(s *Server) { s.Name = strings.Repeat("x", 65) }, ErrName},
		"Port 0":               {func(s *Server) { s.Port = 0 }, ErrPort},
		"Port zu gross":        {func(s *Server) { s.Port = 70000 }, ErrPort},
		"Netz oeffentlich":     {func(s *Server) { s.Net4 = pfx("8.8.8.0/24") }, ErrNet4},
		"Netz zu gross":        {func(s *Server) { s.Net4 = pfx("10.0.0.0/8") }, ErrNet4},
		"Netz zu klein":        {func(s *Server) { s.Net4 = pfx("10.8.0.0/31") }, ErrNet4},
		"Netz nicht maskiert":  {func(s *Server) { s.Net4 = pfx("10.8.0.5/24") }, ErrNet4},
		"Netz4 ist IPv6":       {func(s *Server) { s.Net4 = pfx("fd00::/64") }, ErrNet4},
		"Netz6 kein /64":       {func(s *Server) { s.Net6 = pfx("fd64::/48") }, ErrNet6},
		"Netz6 ist IPv4":       {func(s *Server) { s.Net6 = pfx("10.9.0.0/24") }, ErrNet6},
		"Netz6 fehlt":          {func(s *Server) { s.Net6 = netip.Prefix{} }, ErrNet6},
		"MTU zu klein":         {func(s *Server) { s.MTU = 1200 }, ErrMTU},
		"MTU zu gross":         {func(s *Server) { s.MTU = 9000 }, ErrMTU},
		"Endpoint mit Port":    {func(s *Server) { s.Endpoint = "host.example:51820" }, ErrEndpoint},
		"Endpoint mit Schema":  {func(s *Server) { s.Endpoint = "https://host.example" }, ErrEndpoint},
		"Zugriff unbekannt":    {func(s *Server) { s.Access = "alles" }, ErrAccess},
		"DNS kein IP":          {func(s *Server) { s.DNS = "dns.example" }, ErrDNS},
		"DNS zu viele":         {func(s *Server) { s.DNS = "1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4 9.9.9.9" }, ErrDNS},
		"Endpoint Leerzeichen": {func(s *Server) { s.Endpoint = "host example" }, ErrEndpoint},
	} {
		s := ok
		c.mod(&s)
		if err := ValidateServer(s); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	for _, good := range []string{"zuhause.home64.de", "192.0.2.10", "2001:db8::1", "node", "a-b.example"} {
		if !ValidEndpoint(good) {
			t.Errorf("Endpoint %q abgelehnt", good)
		}
	}
}

func TestValidateDevice(t *testing.T) {
	s := testServer()
	d := testDevice(2, AccessHome)
	if err := ValidateDevice(s, d); err != nil {
		t.Fatal(err)
	}
	nopriv := d
	nopriv.PrivateKey = "" // Schluessel bleibt auf dem Geraet
	if err := ValidateDevice(s, nopriv); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		mod  func(*Device)
		want error
	}{
		"Name":               {func(d *Device) { d.Name = "" }, ErrName},
		"Zugriff":            {func(d *Device) { d.Access = "x" }, ErrAccess},
		"Adresse der Node":   {func(d *Device) { d.Host = 1 }, ErrHost},
		"ausserhalb":         {func(d *Device) { d.Host = 255 }, ErrHost},
		"Schluessel":         {func(d *Device) { d.PublicKey = "x" }, ErrKey},
		"Preshared Key":      {func(d *Device) { d.PSK = "" }, ErrKey},
		"privater kaputt":    {func(d *Device) { d.PrivateKey = "x" }, ErrKey},
		"Adresse 0 (Netz)":   {func(d *Device) { d.Host = 0 }, ErrHost},
		"negative Adresse":   {func(d *Device) { d.Host = -3 }, ErrHost},
		"Name nur Leerraum":  {func(d *Device) { d.Name = "   " }, ErrName},
		"Name ueber 64":      {func(d *Device) { d.Name = strings.Repeat("n", 65) }, ErrName},
		"Zugriff leer":       {func(d *Device) { d.Access = "" }, ErrAccess},
		"Schluessel zu kurz": {func(d *Device) { d.PublicKey = "QUJD" }, ErrKey},
	} {
		x := d
		c.mod(&x)
		if err := ValidateDevice(s, x); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
}

func TestCheckOverlap(t *testing.T) {
	s := testServer()
	known := []NetUse{{pfx("192.168.178.0/24"), "iface:eth0"}, {pfx("172.17.0.0/16"), "iface:docker0"}, {pfx("fd00::/64"), "iface:eth0"}}
	if err := CheckOverlap(s, known); err != nil {
		t.Fatalf("keine Ueberschneidung erwartet: %v", err)
	}
	for _, k := range []NetUse{{pfx("10.8.0.0/24"), "server:Familie"}, {pfx("10.0.0.0/8"), "iface:eth0"}, {pfx("10.8.0.128/25"), "route"}, {pfx("fd64:a1b2:c3d4::/48"), "server:x"}} {
		var oe *OverlapError
		if err := CheckOverlap(s, append(known, k)); !errors.As(err, &oe) || oe.With.What != k.What {
			t.Errorf("%s: %v", k.Prefix, err)
		}
	}
}

func TestSuggest(t *testing.T) {
	ula := pfx("fd64:a1b2:c3d4::/48")
	n4, n6, err := SuggestNets(ula, nil)
	if err != nil || n4.String() != "10.8.0.0/24" || n6.String() != "fd64:a1b2:c3d4::/64" {
		t.Fatalf("erster Vorschlag: %s %s %v", n4, n6, err)
	}
	// 10.8.0.0/24 belegt (z. B. wg-easy auf demselben Host): das naechste freie
	n4, n6, _ = SuggestNets(ula, pfxs("10.8.0.0/24", "192.168.178.0/24"))
	if n4.String() != "10.8.1.0/24" || n6.String() != "fd64:a1b2:c3d4:1::/64" {
		t.Fatalf("zweiter Vorschlag: %s %s", n4, n6)
	}
	// IPv6-Netz Nummer 1 belegt, IPv4 nicht: beide Nummern muessen frei sein
	n4, n6, _ = SuggestNets(ula, pfxs("10.8.0.0/24", "fd64:a1b2:c3d4:1::/64"))
	if n4.String() != "10.8.2.0/24" || n6.String() != "fd64:a1b2:c3d4:2::/64" {
		t.Fatalf("dritter Vorschlag: %s %s", n4, n6)
	}
	if _, _, err := SuggestNets(ula, pfxs("10.0.0.0/8")); !errors.Is(err, ErrNetFull) {
		t.Fatalf("alles belegt: %v", err)
	}
	if SuggestPort(nil) != 51820 || SuggestPort([]int{51820, 51821}) != 51822 || SuggestPort([]int{51821}) != 51820 {
		t.Fatal("Port-Vorschlag")
	}
	if NextIface(nil) != 0 || NextIface([]int{0, 1}) != 2 || NextIface([]int{1}) != 0 {
		t.Fatal("Schnittstellen-Nummer")
	}
}

func TestClientAllowed(t *testing.T) {
	s := testServer()
	home := pfxs("192.168.178.0/24", "fd00:0:0:178::/64")
	join := func(a string) string { return joinPrefixes(ClientAllowed(a, s, home)) }
	if got := join(AccessHome); got != "10.8.0.0/24, 192.168.178.0/24, fd64:a1b2:c3d4::/64, fd00:0:0:178::/64" {
		t.Errorf("Heimnetz: %s", got)
	}
	if got := join(AccessAll); got != "0.0.0.0/0, ::/0" {
		t.Errorf("alles: %s", got)
	}
	if got := join(AccessInet); got != "0.0.0.0/0, ::/0" {
		t.Errorf("nur Internet: %s", got)
	}
	if got := join(AccessVPNInet); got != "0.0.0.0/0, ::/0" {
		t.Errorf("VPN-Netz und Internet: %s", got)
	}
	if got := join(AccessVPN); got != "10.8.0.0/24, fd64:a1b2:c3d4::/64" {
		t.Errorf("nur VPN: %s", got)
	}
	// doppelte Netze und Netze innerhalb eines anderen fallen weg; ungueltige auch
	dup := append(pfxs("192.168.178.0/24", "192.168.178.0/25", "10.8.0.0/24"), netip.Prefix{})
	if got := joinPrefixes(ClientAllowed(AccessHome, s, dup)); got != "10.8.0.0/24, 192.168.178.0/24, fd64:a1b2:c3d4::/64" {
		t.Errorf("bereinigt: %s", got)
	}
	// am Server steht immer nur die eigene Adresse des Geraets
	if got := joinPrefixes(ServerAllowed(s, Device{Host: 7})); got != "10.8.0.7/32, fd64:a1b2:c3d4::7/128" {
		t.Errorf("Server-Seite: %s", got)
	}
}

func TestRenderConfig(t *testing.T) {
	s := testServer()
	d := testDevice(2, AccessHome)
	in := ConfigInput{Endpoint: "zuhause.home64.de", Home: pfxs("192.168.178.0/24"), DNS: []netip.Addr{netip.MustParseAddr("10.8.0.1"), netip.MustParseAddr("fd64:a1b2:c3d4::1")}}
	got, err := RenderConfig(s, d, in)
	if err != nil {
		t.Fatal(err)
	}
	want := "[Interface]\nPrivateKey = " + d.PrivateKey + "\nAddress = 10.8.0.2/32, fd64:a1b2:c3d4::2/128\nDNS = 10.8.0.1, fd64:a1b2:c3d4::1\nMTU = 1420\n\n" +
		"[Peer]\nPublicKey = " + s.PublicKey + "\nPresharedKey = " + d.PSK + "\nEndpoint = zuhause.home64.de:51820\n" +
		"AllowedIPs = 10.8.0.0/24, 192.168.178.0/24, fd64:a1b2:c3d4::/64\nPersistentKeepalive = 25\n"
	if got != want {
		t.Fatalf("Konfiguration:\n%s\nerwartet:\n%s", got, want)
	}
	// eigener Endpoint und eigener DNS des Servers gehen vor; IPv6-Adresse als Endpoint in Klammern
	s2 := s
	s2.Endpoint, s2.DNS, s2.Port, s2.MTU = "2001:db8::10", "192.168.178.1", 51821, 1380
	got, _ = RenderConfig(s2, testDevice(3, AccessAll), in)
	for _, part := range []string{"Endpoint = [2001:db8::10]:51821\n", "DNS = 192.168.178.1\n", "MTU = 1380\n", "AllowedIPs = 0.0.0.0/0, ::/0\n", "Address = 10.8.0.3/32, fd64:a1b2:c3d4::3/128\n"} {
		if !strings.Contains(got, part) {
			t.Errorf("fehlt %q in:\n%s", part, got)
		}
	}
	// ohne DNS keine DNS-Zeile; ohne privaten Schluessel ein Platzhalter; ohne Endpoint ein Fehler
	nodns, _ := RenderConfig(s, d, ConfigInput{Endpoint: "node.example"})
	if strings.Contains(nodns, "DNS =") {
		t.Error("DNS-Zeile ohne DNS")
	}
	keep := d
	keep.PrivateKey = ""
	if cfg, _ := RenderConfig(s, keep, in); !strings.Contains(cfg, "PrivateKey = <private key of this device>") {
		t.Error("Platzhalter fuer den privaten Schluessel fehlt")
	}
	if _, err := RenderConfig(s, d, ConfigInput{}); !errors.Is(err, ErrNoEndpoint) {
		t.Fatalf("ohne Endpoint: %v", err)
	}
	if _, err := RenderConfig(s, Device{Host: 999, Access: AccessHome}, in); !errors.Is(err, ErrHost) {
		t.Fatalf("Adresse ausserhalb: %v", err)
	}
}

func TestDeviceActive(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	d := Device{Enabled: true}
	if !d.Active(now) || d.Expired(now) {
		t.Fatal("ohne Ablauf aktiv")
	}
	d.Expires = now.Add(time.Hour)
	if !d.Active(now) {
		t.Fatal("vor dem Ablauf aktiv")
	}
	d.Expires = now
	if d.Active(now) || !d.Expired(now) {
		t.Fatal("zum Ablauf nicht mehr aktiv")
	}
	d.Expires, d.Enabled = time.Time{}, false
	if d.Active(now) {
		t.Fatal("ausgeschaltet nicht aktiv")
	}
}
