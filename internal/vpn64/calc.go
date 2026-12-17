package vpn64

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Rechenlogik von VPN64: Adressen, AllowedIPs, Pruefungen und die Konfiguration der Geraete. Ohne Netzwerk und ohne
// Datenbank - hier liegen die Fehler, die Nutzer treffen wuerden (falsche AllowedIPs, doppelte Netze), deshalb ist
// alles in dieser Datei rein und vollstaendig getestet (calc_test.go).

// Was ein Geraet erreichen darf.
const (
	AccessHome  = "home"  // VPN-Netz und Heimnetze (Vorgabe)
	AccessSites = "sites" // wie Heimnetz, dazu die Netze der anderen Standorte (ueber die Cloud-Verbindung)
	AccessAll   = "all"   // alles ueber Zuhause, auch Internet
	AccessInet  = "inet"  // nur Internet (Gast): private und lokale Ziele gesperrt
	AccessVPN   = "vpn"   // nur andere Geraete desselben VPN-Servers

	// AccessVPNInet: VPN-Netz und Internet ueber Zuhause, ohne Heimnetz (#342)
	AccessVPNInet = "vpn_inet"
)

// Accesses in der Reihenfolge der Auswahl.
var Accesses = []string{AccessHome, AccessSites, AccessAll, AccessVPNInet, AccessInet, AccessVPN}

// reachesHome: mit dieser Auswahl sind die Heimnetze erreichbar.
func reachesHome(access string) bool {
	return access != AccessVPN && access != AccessVPNInet && access != AccessInet
}

// Vorgaben und Grenzen.
const (
	DefaultPort = 51820
	DefaultMTU  = 1420
	MinMTU      = 1280 // kleinste MTU, mit der IPv6 im Tunnel geht
	MaxMTU      = 1500
	Keepalive   = 25 // Sekunden, steht in jeder Geraete-Konfiguration (Geraete sitzen hinter NAT)
	minBits4    = 16 // groesstes VPN-Netz
	maxBits4    = 30 // kleinstes (zwei Adressen: Node und ein Geraet)
	bits6       = 64
	maxName     = 64
	ifacePrefix = "n64vpn"
)

// Fehler der Pruefungen (Oberflaeche und API uebersetzen sie).
var (
	ErrName     = errors.New("vpn64: name missing or too long")
	ErrPort     = errors.New("vpn64: port must be between 1 and 65535")
	ErrNet4     = errors.New("vpn64: ipv4 network must be a private network between /16 and /30")
	ErrNet6     = errors.New("vpn64: ipv6 network must be a /64")
	ErrMTU      = errors.New("vpn64: mtu must be between 1280 and 1500")
	ErrEndpoint = errors.New("vpn64: endpoint must be a host name or an ip address")
	ErrAccess   = errors.New("vpn64: unknown access")
	ErrDNS      = errors.New("vpn64: dns must be a list of ip addresses")
	ErrNetFull  = errors.New("vpn64: no free address left in the vpn network")
	ErrHost     = errors.New("vpn64: address is outside the vpn network")
)

// OverlapError: ein Netz ueberschneidet sich mit einem, das die Node schon kennt.
type OverlapError struct {
	Net  netip.Prefix
	With NetUse
}

func (e *OverlapError) Error() string {
	return fmt.Sprintf("vpn64: network %s overlaps %s (%s)", e.Net, e.With.Prefix, e.With.What)
}

// NetUse ist ein Netz, das schon vergeben ist, mit dem Grund (Schluessel fuer die Oberflaeche, z. B. "iface:eth0").
type NetUse struct {
	Prefix netip.Prefix
	What   string
}

// Server ist ein lokaler VPN-Server (eine WireGuard-Schnittstelle).
type Server struct {
	UID        string
	Name       string
	Iface      int // Nummer der Schnittstelle (n64vpn0, n64vpn1 ...)
	Port       int
	Net4, Net6 netip.Prefix
	MTU        int
	NAT        bool   // Verkehr ins Heimnetz mit der Adresse der Node (keine Route im Router noetig)
	Local      bool   // Geraete gelten fuer die Oberflaeche als eigenes Netz
	Enabled    bool   // laeuft
	Endpoint   string // Name bzw. Adresse, unter der die Geraete die Node erreichen (ohne Port); leer = Vorgabe der Node
	DNS        string // DNS fuer die Geraete (Adressen, durch Komma getrennt); leer = automatisch
	Access     string // Vorgabe fuer neue Geraete
	PrivateKey string
	PublicKey  string
	Created    time.Time
	Updated    time.Time
}

// Device ist ein Geraet an einem VPN-Server (ein WireGuard-Peer).
type Device struct {
	UID        string
	Server     string // UID des VPN-Servers
	Name       string
	Host       int // Nummer im VPN-Netz: 10.8.0.<Host> bzw. <Netz>::<Host>
	Access     string
	PrivateKey string // leer = Schluessel bleibt auf dem Geraet (dann gibt es keinen QR-Code)
	PublicKey  string
	PSK        string
	Enabled    bool
	Expires    time.Time // Null = laeuft nicht ab
	Way        string    // direct | cloud | both (devcloud.go)
	CloudPeer  string    // Kennung des Peers am Cloud Router (leer = keiner bzw. noch nicht angelegt)
	Cloud4     string    // seine Adressen im Netz des Gateways
	Cloud6     string
	Created    time.Time
	Updated    time.Time

	// Standort (direct.go): ein anderer Standort als Peer an diesem VPN-Server, mit Netzen dahinter
	Kind     string         // device | site
	Nets     []netip.Prefix // Netze hinter der Gegenstelle, wie gemeldet bzw. eingetragen
	SyncHash string         // Pruefsumme des Geheimnisses fuer den Abgleich (leer = Gegenstelle ohne Node64)
	Pending  bool           // Einladung noch nicht eingeloest
	Synced   time.Time      // letzter Abgleich
	Accepted []netip.Prefix // nur zur Laufzeit: die davon angenommenen Netze (Kernel und Regeln)
}

// IsSite: der Eintrag ist ein anderer Standort, kein Geraet.
func (d Device) IsSite() bool { return d.Kind == KindSite }

// IfName ist der Name der Schnittstelle im Kernel.
func (s Server) IfName() string { return ifacePrefix + strconv.Itoa(s.Iface) }

// IsOurIface: Schnittstelle gehoert VPN64 (zum Aufraeumen und fuer Regeln).
func IsOurIface(name string) bool {
	if name == UplinkIface {
		return true
	}
	n, ok := strings.CutPrefix(name, ifacePrefix)
	if !ok {
		n, ok = strings.CutPrefix(name, linkPrefix)
	}
	if !ok || n == "" {
		return false
	}
	_, err := strconv.Atoi(n)
	return err == nil
}

// Addr4 und Addr6: Adresse der Node im VPN-Netz (immer die erste), mit der Laenge des Netzes.
func (s Server) Addr4() netip.Prefix { return hostPrefix(s.Net4, 1, s.Net4.Bits()) }
func (s Server) Addr6() netip.Prefix { return hostPrefix(s.Net6, 1, s.Net6.Bits()) }

// MaxHost ist die hoechste vergebbare Nummer im IPv4-Netz (ohne Netz- und Broadcast-Adresse).
func (s Server) MaxHost() int {
	if !s.Net4.IsValid() {
		return 0
	}
	return 1<<(32-s.Net4.Bits()) - 2
}

// DeviceAddrs: Adressen eines Geraets als /32 und /128 (so stehen sie am Server und in der Konfiguration).
func (s Server) DeviceAddrs(d Device) (a4, a6 netip.Prefix) {
	return hostPrefix(s.Net4, d.Host, 32), hostPrefix(s.Net6, d.Host, 128)
}

// hostPrefix: Adresse Nummer host im Netz, mit bits als Laenge; ungueltig, wenn das Netz fehlt oder host nicht passt.
func hostPrefix(n netip.Prefix, host, bits int) netip.Prefix {
	if !n.IsValid() || host < 1 {
		return netip.Prefix{}
	}
	a := n.Masked().Addr()
	if a.Is4() {
		if host > 1<<(32-n.Bits())-2 {
			return netip.Prefix{}
		}
		b := a.As4()
		v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
		v += uint32(host)
		return netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}), bits)
	}
	b := a.As16()
	b[12], b[13], b[14], b[15] = byte(host>>24), byte(host>>16), byte(host>>8), byte(host)
	return netip.PrefixFrom(netip.AddrFrom16(b), bits)
}

// NextHost liefert die kleinste freie Nummer fuer ein neues Geraet (1 gehoert der Node).
func NextHost(s Server, used []int) (int, error) {
	taken := map[int]bool{1: true}
	for _, h := range used {
		taken[h] = true
	}
	for h := 2; h <= s.MaxHost(); h++ {
		if !taken[h] {
			return h, nil
		}
	}
	return 0, ErrNetFull
}

// ValidateServer prueft die Angaben eines VPN-Servers (ohne Ueberschneidungen, siehe CheckOverlap).
func ValidateServer(s Server) error {
	if n := strings.TrimSpace(s.Name); n == "" || len(n) > maxName {
		return ErrName
	}
	if s.Port < 1 || s.Port > 65535 {
		return ErrPort
	}
	if !s.Net4.IsValid() || !s.Net4.Addr().Is4() || s.Net4.Bits() < minBits4 || s.Net4.Bits() > maxBits4 || !s.Net4.Addr().IsPrivate() || s.Net4 != s.Net4.Masked() {
		return ErrNet4
	}
	if !s.Net6.IsValid() || !s.Net6.Addr().Is6() || s.Net6.Addr().Is4In6() || s.Net6.Bits() != bits6 || s.Net6 != s.Net6.Masked() {
		return ErrNet6
	}
	if s.MTU < MinMTU || s.MTU > MaxMTU {
		return ErrMTU
	}
	if s.Endpoint != "" && !ValidEndpoint(s.Endpoint) {
		return ErrEndpoint
	}
	if !validAccess(s.Access) {
		return ErrAccess
	}
	if _, err := ParseDNS(s.DNS); err != nil {
		return err
	}
	return nil
}

// ValidateDevice prueft die Angaben eines Geraets gegen seinen Server.
func ValidateDevice(s Server, d Device) error {
	if n := strings.TrimSpace(d.Name); n == "" || len(n) > maxName {
		return ErrName
	}
	if !validAccess(d.Access) {
		return ErrAccess
	}
	if d.Way != "" && !validWay(d.Way) { // leer gilt als direkt
		return ErrWay
	}
	if d.Host < 2 || d.Host > s.MaxHost() {
		return ErrHost
	}
	if !ValidKey(d.PublicKey) || !ValidKey(d.PSK) || (d.PrivateKey != "" && !ValidKey(d.PrivateKey)) {
		return ErrKey
	}
	return nil
}

func validAccess(a string) bool {
	for _, x := range Accesses {
		if a == x {
			return true
		}
	}
	return false
}

// ValidEndpoint: Rechnername (ASCII, mit Punkten) oder IP-Adresse, ohne Port und ohne Schema.
func ValidEndpoint(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// ParseDNS liest eine Liste von DNS-Adressen (Komma oder Leerzeichen); leer = keine Angabe.
func ParseDNS(s string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
		a, err := netip.ParseAddr(f)
		if err != nil {
			return nil, ErrDNS
		}
		out = append(out, a.Unmap())
	}
	if len(out) > 4 {
		return nil, ErrDNS
	}
	return out, nil
}

// CheckOverlap meldet das erste bekannte Netz, mit dem sich eines der Netze des Servers ueberschneidet.
func CheckOverlap(s Server, known []NetUse) error {
	for _, n := range []netip.Prefix{s.Net4, s.Net6} {
		for _, k := range known {
			if k.Prefix.IsValid() && n.IsValid() && n.Overlaps(k.Prefix) {
				return &OverlapError{Net: n, With: k}
			}
		}
	}
	return nil
}

// SuggestNets schlaegt die naechsten freien Netze vor: 10.8.<n>.0/24 und aus dem ULA-Praefix der Node das /64 mit
// derselben Nummer. taken sind alle Netze, die die Node schon kennt.
func SuggestNets(ula netip.Prefix, taken []netip.Prefix) (net4, net6 netip.Prefix, err error) {
	free := func(p netip.Prefix) bool {
		for _, t := range taken {
			if t.IsValid() && p.Overlaps(t) {
				return false
			}
		}
		return true
	}
	for n := 0; n < 256; n++ {
		p4 := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 8, byte(n), 0}), 24)
		b := ula.Masked().Addr().As16()
		b[6], b[7] = byte(n>>8), byte(n)
		p6 := netip.PrefixFrom(netip.AddrFrom16(b), bits6)
		if free(p4) && free(p6) {
			return p4, p6, nil
		}
	}
	return netip.Prefix{}, netip.Prefix{}, ErrNetFull
}

// SuggestPort: der naechste freie Port ab 51820.
func SuggestPort(used []int) int {
	taken := map[int]bool{}
	for _, p := range used {
		taken[p] = true
	}
	for p := DefaultPort; p < 65535; p++ {
		if !taken[p] {
			return p
		}
	}
	return DefaultPort
}

// NextIface: die kleinste freie Nummer fuer eine Schnittstelle.
func NextIface(used []int) int {
	taken := map[int]bool{}
	for _, i := range used {
		taken[i] = true
	}
	for i := 0; ; i++ {
		if !taken[i] {
			return i
		}
	}
}

// ClientAllowed: was das Geraet in den Tunnel schickt (AllowedIPs in seiner Konfiguration). home sind die Heimnetze
// der Node (IPv4 und feste IPv6-Netze). IPv4 und IPv6 immer zusammen, damit nichts am Tunnel vorbeilaeuft.
func ClientAllowed(access string, s Server, home []netip.Prefix, sites ...netip.Prefix) []netip.Prefix {
	switch access {
	case AccessSites: // sites: Netz des Gateways und die angenommenen Netze der anderen Standorte
		return compact(append(append([]netip.Prefix{s.Net4, s.Net6}, home...), sites...))
	case AccessAll, AccessInet, AccessVPNInet:
		return []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	case AccessVPN:
		return compact([]netip.Prefix{s.Net4, s.Net6})
	}
	return compact(append([]netip.Prefix{s.Net4, s.Net6}, home...))
}

// ServerAllowed: was der Server von diesem Geraet annimmt und zu ihm schickt - seine eigenen Adressen und die
// angenommenen Netze dahinter (Routen zu diesem Geraet, Reiter Routing).
func ServerAllowed(s Server, d Device) []netip.Prefix {
	a4, a6 := s.DeviceAddrs(d)
	out := append([]netip.Prefix{a4, a6}, d.Accepted...)
	return compact(out)
}

// compact: ungueltige und doppelte Netze entfernen, Netze innerhalb eines anderen weglassen; IPv4 vor IPv6, sonst in
// der gegebenen Reihenfolge.
func compact(in []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range in {
		if !p.IsValid() {
			continue
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked()
		covered := false
		for _, o := range in {
			if !o.IsValid() {
				continue
			}
			o = netip.PrefixFrom(o.Addr().Unmap(), o.Bits()).Masked()
			if o != p && o.Bits() < p.Bits() && o.Contains(p.Addr()) {
				covered = true
			}
		}
		dup := false
		for _, o := range out {
			if o == p {
				dup = true
			}
		}
		if !covered && !dup {
			out = append(out, p)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Addr().Is4() && !out[j].Addr().Is4() })
	return out
}

// ClientDNS: DNS-Adressen fuer die Konfiguration des Geraets. Eigene Angabe am Server geht vor; sonst auto (die
// Adressen der Node im VPN, wenn DNS64 laeuft, sonst was die Node selbst nutzt).
func ClientDNS(s Server, auto []netip.Addr) []netip.Addr {
	if own, err := ParseDNS(s.DNS); err == nil && len(own) > 0 {
		return own
	}
	return auto
}

// ConfigInput ist alles, was fuer die Konfiguration eines Geraets ausser Server und Geraet noetig ist.
type ConfigInput struct {
	Endpoint string         // Name bzw. Adresse der Node von aussen (ohne Port); gilt, wenn der Server keinen eigenen hat
	Home     []netip.Prefix // Heimnetze
	DNS      []netip.Addr   // automatische DNS-Adressen
	Sites    []netip.Prefix // Netze der anderen Standorte (fuer den Zugriff "Heimnetz und Standorte")
	Offer    []netip.Prefix // fuer einen Standort ohne Node64: was diese Node meldet (seine AllowedIPs)
}

// ErrNoEndpoint: weder der Server noch die Node hat einen Namen fuer die Geraete.
var ErrNoEndpoint = errors.New("vpn64: no endpoint configured")

// RenderConfig erzeugt die Konfiguration eines Geraets im Format von wg-quick (so nimmt sie jede WireGuard-App, auch
// als QR-Code). Fehlt der private Schluessel (Schluessel bleibt auf dem Geraet), steht dort ein Platzhalter.
func RenderConfig(s Server, d Device, in ConfigInput) (string, error) {
	ep := s.Endpoint
	if ep == "" {
		ep = in.Endpoint
	}
	if !ValidEndpoint(ep) {
		return "", ErrNoEndpoint
	}
	if a, err := netip.ParseAddr(ep); err == nil && a.Is6() {
		ep = "[" + ep + "]"
	}
	a4, a6 := s.DeviceAddrs(d)
	if !a4.IsValid() || !a6.IsValid() {
		return "", ErrHost
	}
	priv := d.PrivateKey
	if priv == "" {
		priv = "<private key of this device>"
	}
	var b strings.Builder
	b.WriteString("[Interface]\n")
	b.WriteString("PrivateKey = " + priv + "\n")
	b.WriteString("Address = " + a4.String() + ", " + a6.String() + "\n")
	if dns := ClientDNS(s, in.DNS); len(dns) > 0 && !d.IsSite() {
		b.WriteString("DNS = " + joinAddrs(dns) + "\n")
	}
	b.WriteString("MTU = " + strconv.Itoa(s.MTU) + "\n\n")
	b.WriteString("[Peer]\n")
	b.WriteString("PublicKey = " + s.PublicKey + "\n")
	b.WriteString("PresharedKey = " + d.PSK + "\n")
	b.WriteString("Endpoint = " + ep + ":" + strconv.Itoa(s.Port) + "\n")
	allowed := ClientAllowed(d.Access, s, in.Home, in.Sites...)
	if d.IsSite() {
		allowed = compact(append([]netip.Prefix{s.Net4, s.Net6}, in.Offer...))
	}
	b.WriteString("AllowedIPs = " + joinPrefixes(allowed) + "\n")
	b.WriteString("PersistentKeepalive = " + strconv.Itoa(Keepalive) + "\n")
	return b.String(), nil
}

func joinPrefixes(ps []netip.Prefix) string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return strings.Join(out, ", ")
}

func joinAddrs(as []netip.Addr) string {
	out := make([]string, len(as))
	for i, a := range as {
		out[i] = a.String()
	}
	return strings.Join(out, ", ")
}

// Expired: das Geraet ist abgelaufen (Gast-Zugang).
func (d Device) Expired(now time.Time) bool { return !d.Expires.IsZero() && !now.Before(d.Expires) }

// Active: das Geraet gehoert in den Kernel (eingeschaltet und nicht abgelaufen).
func (d Device) Active(now time.Time) bool { return d.Enabled && !d.Expired(now) }
