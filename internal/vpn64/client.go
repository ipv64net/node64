package vpn64

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// VPN-Client: Diese Node verbindet sich als WireGuard-Client mit einem anderen WireGuard-Server - einer zweiten Node64
// (dort ein Geraet am VPN-Server anlegen und dessen Konfiguration hier einfuegen), einer FRITZ!Box, einem Server im
// Rechenzentrum. Jede Verbindung ist eine eigene Schnittstelle (n64s2s<n>) mit genau einer Gegenstelle; sie nutzt den
// Unterbau der direkten Verbindungen (Link in direct.go), nur ohne Einladung und ohne Abgleich durch den Tunnel:
// Schluessel, Adressen und Netze kommen aus der eingefuegten Konfiguration.
//
// Was die Konfiguration als AllowedIPs nennt, sind die Netze hinter der Gegenstelle. Sie werden wie ueberall nie blind
// uebernommen (directNets): keine Standardroute, nichts, was dieser Node selbst gehoert, oeffentliche Netze erst nach
// Bestaetigung. "Alles in den Tunnel" (0.0.0.0/0) gibt es fuer die Node selbst also nicht.

// maxClients: so viele Client-Verbindungen fuehrt eine Node hoechstens.
const maxClients = 16

// Fehler rund um Client-Verbindungen.
var (
	ErrClientOwn = errors.New("vpn64: this configuration belongs to a VPN server of this node")
	ErrClientDup = errors.New("vpn64: this configuration is already in use on this node")
	ErrClientMax = errors.New("vpn64: too many client connections")
)

// keepKey steht im Text der Konfiguration an der Stelle eines Schluessels, den Node64 nicht anzeigt: bleibt die Stelle
// so, bleibt der Schluessel.
const keepKey = "********"

// IsClient: aus einer eingefuegten Konfiguration (ohne Abgleich mit der Gegenstelle).
func (l Link) IsClient() bool { return l.Secret == "" }

// hostPrefixes macht aus den Adressen einer Konfiguration einzelne Adressen (/32, /128): Die Routen ins Netz der
// Gegenstelle kommen aus den angenommenen Netzen, nicht aus der Maske der eigenen Adresse.
func hostPrefixes(in []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range in {
		a := p.Addr().Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out
}

// clientName: Vorschlag fuer den Namen aus der Gegenstelle ("zuhause.home64.de:51820" -> "zuhause.home64.de").
func clientName(endpoint string) string {
	if host, _, err := net.SplitHostPort(endpoint); err == nil && host != "" {
		return host
	}
	return endpoint
}

// ClientAdd legt eine Client-Verbindung aus einer WireGuard-Konfiguration an ([Interface] und genau ein [Peer]) und
// baut sie auf. Die eigene Adresse im Tunnel muss hier frei sein: liegt sie in einem Netz dieser Node (z. B. haben
// beide Seiten einen VPN-Server mit 10.8.0.0/24), gibt es einen OverlapError - dann auf einer Seite das Netz aendern.
func (m *Module) ClientAdd(ctx context.Context, name, conf string) (Link, error) {
	c, err := ParseWGConf(conf)
	if err != nil {
		return Link{}, err
	}
	m.write.Lock()
	defer m.write.Unlock()
	known, servers, err := m.known(ctx, "")
	if err != nil {
		return Link{}, err
	}
	pub, err := PublicKey(c.PrivateKey)
	if err != nil {
		return Link{}, ErrConfig
	}
	for _, s := range servers {
		if s.PublicKey == c.PeerKey || s.PublicKey == pub {
			return Link{}, ErrClientOwn
		}
	}
	links, err := m.st.Links(ctx)
	if err != nil {
		return Link{}, err
	}
	if len(links) >= maxClients {
		return Link{}, ErrClientMax
	}
	for _, l := range links {
		if l.PrivateKey == c.PrivateKey {
			return Link{}, ErrClientDup
		}
	}
	if name = strings.TrimSpace(name); name == "" {
		name = clientName(c.Endpoint)
	}
	if len(name) > maxName {
		return Link{}, ErrName
	}
	l := Link{Name: name, PrivateKey: c.PrivateKey, PeerKey: c.PeerKey, PSK: c.PSK, Endpoint: c.Endpoint, Addrs: hostPrefixes(c.Addrs), NAT: true, Hide: true, Enabled: true,
		MTU: DefaultMTU, Keepalive: Keepalive}
	if c.Keepalive > 0 && c.Keepalive <= 3600 { // ohne Angabe 25 s: die Node sitzt meist hinter NAT
		l.Keepalive = c.Keepalive
	}
	if c.IfaceMTU >= MinMTU && c.IfaceMTU <= MaxMTU {
		l.MTU = c.IfaceMTU
	}
	l.Nets = compactKeep(c.Allowed)
	if len(l.Nets) > maxSiteNets {
		l.Nets = l.Nets[:maxSiteNets]
	}
	for _, a := range l.Addrs { // die eigene Adresse im Tunnel darf hier nichts anderem gehoeren
		for _, k := range known {
			if k.Prefix.IsValid() && k.Prefix.Overlaps(a) {
				return l, &OverlapError{Net: a, With: k}
			}
		}
	}
	if l, err = m.st.SaveLink(ctx, l); err != nil {
		return l, err
	}
	m.Sync(ctx)
	return l, nil
}

// compactKeep: doppelte Netze entfernen, die Reihenfolge und auch 0.0.0.0/0 bleiben (die Oberflaeche zeigt dann, dass
// die Standardroute nicht angenommen wird).
func compactKeep(in []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	seen := map[netip.Prefix]bool{}
	for _, p := range in {
		if !p.IsValid() {
			continue
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked()
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// ClientEdit: was sich an einer Client-Verbindung aendern laesst (nil = bleibt).
type ClientEdit struct {
	Name     *string
	Endpoint *string // Gegenstelle als host:port
	Nets     *string // Netze hinter der Gegenstelle, durch Komma oder Leerzeichen getrennt
	Enabled  *bool
	NAT      *bool // Verkehr von der Gegenstelle ins Heimnetz mit der Adresse der Node
	Hide     *bool // eigene Netze im Tunnel hinter der Tunnel-Adresse der Node (NAT)
	Transit  *bool // Verkehr zu anderen Client-Verbindungen mit diesem Schalter weiterleiten

	Address    *string // eigene Adressen im Tunnel (IPv4 und/oder IPv6), durch Komma getrennt
	Keepalive  *int    // Sekunden, 0 = aus
	MTU        *int
	PrivateKey *string         // eigener privater Schluessel
	PeerKey    *string         // oeffentlicher Schluessel der Gegenstelle
	PSK        *string         // Preshared Key; leer = keiner
	NewKey     bool            // neues eigenes Schluesselpaar erzeugen (der neue oeffentliche Schluessel muss zur Gegenstelle)
	nets       *[]netip.Prefix // Netze schon gelesen (auch mit Standardroute, wie aus einer Konfiguration)
}

// ClientSave aendert eine Client-Verbindung.
func (m *Module) ClientSave(ctx context.Context, uid string, in ClientEdit) (Link, error) {
	m.write.Lock()
	defer m.write.Unlock()
	l, err := m.st.Link(ctx, uid)
	if err != nil {
		return l, err
	}
	if in.Name != nil {
		if l.Name = strings.TrimSpace(*in.Name); l.Name == "" || len(l.Name) > maxName {
			return l, ErrName
		}
	}
	if in.Endpoint != nil {
		ep := strings.TrimSpace(*in.Endpoint)
		host, port, err := net.SplitHostPort(ep)
		if err != nil || host == "" || port == "" || !ValidEndpoint(host) {
			return l, ErrEndpoint
		}
		l.Endpoint = ep
	}
	if in.Nets != nil {
		nets, err := ParseNets(*in.Nets)
		if err != nil {
			return l, ErrSiteNets
		}
		if nets = compactKeep(nets); len(nets) > maxSiteNets {
			return l, ErrSiteNets
		}
		l.Nets = nets
	}
	if in.nets != nil {
		if l.Nets = compactKeep(*in.nets); len(l.Nets) > maxSiteNets {
			return l, ErrSiteNets
		}
	}
	if in.Enabled != nil {
		l.Enabled = *in.Enabled
	}
	if in.NAT != nil {
		l.NAT = *in.NAT
	}
	if in.Hide != nil {
		l.Hide = *in.Hide
	}
	if in.Transit != nil {
		l.Transit = *in.Transit
	}
	if in.Keepalive != nil {
		if *in.Keepalive < 0 || *in.Keepalive > 3600 {
			return l, ErrKeepalive
		}
		l.Keepalive = *in.Keepalive
	}
	if in.MTU != nil {
		if *in.MTU < MinMTU || *in.MTU > MaxMTU {
			return l, ErrMTU
		}
		l.MTU = *in.MTU
	}
	servers, err := m.st.Servers(ctx)
	if err != nil {
		return l, err
	}
	if in.Address != nil {
		addrs, err := parseAddrs(*in.Address)
		if err != nil {
			return l, err
		}
		own := append([]NetUse{}, m.Nets(ctx).Local...) // Netze an der Node und ihre VPN-Netze; die Netze hinter dieser Verbindung zaehlen hier nicht
		for _, s := range servers {
			own = append(own, NetUse{s.Net4, "server:" + s.Name}, NetUse{s.Net6, "server:" + s.Name})
		}
		for _, a := range addrs {
			for _, k := range own {
				if k.Prefix.IsValid() && k.Prefix.Overlaps(a) {
					return l, &OverlapError{Net: a, With: k}
				}
			}
		}
		l.Addrs = addrs
	}
	if in.NewKey {
		if l.PrivateKey, err = NewPrivateKey(); err != nil {
			return l, err
		}
	} else if in.PrivateKey != nil {
		if !ValidKey(*in.PrivateKey) {
			return l, ErrKey
		}
		l.PrivateKey = *in.PrivateKey
	}
	if in.PeerKey != nil {
		if !ValidKey(*in.PeerKey) {
			return l, ErrKey
		}
		l.PeerKey = *in.PeerKey
	}
	if in.PSK != nil {
		if *in.PSK != "" && !ValidKey(*in.PSK) {
			return l, ErrKey
		}
		l.PSK = *in.PSK
	}
	if in.NewKey || in.PrivateKey != nil || in.PeerKey != nil { // Schluessel duerfen weder dieser Node noch einer anderen Verbindung gehoeren
		pub, err := PublicKey(l.PrivateKey)
		if err != nil || pub == l.PeerKey {
			return l, ErrKey
		}
		for _, s := range servers {
			if s.PublicKey == l.PeerKey || s.PublicKey == pub {
				return l, ErrClientOwn
			}
		}
		links, err := m.st.Links(ctx)
		if err != nil {
			return l, err
		}
		for _, o := range links {
			if o.UID != l.UID && o.PrivateKey == l.PrivateKey {
				return l, ErrClientDup
			}
		}
	}
	if l, err = m.st.SaveLink(ctx, l); err != nil {
		return l, err
	}
	m.Sync(ctx)
	return l, nil
}

// parseAddrs liest die eigenen Adressen im Tunnel: einzelne Adressen oder Adressen mit Netzlaenge, hoechstens je eine
// fuer IPv4 und IPv6. Gespeichert wird immer die einzelne Adresse (/32, /128).
func parseAddrs(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	v4, v6 := 0, 0
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == ';' || r == '\n' || r == '\r' || r == '\t' }) {
		var a netip.Addr
		if p, err := netip.ParsePrefix(f); err == nil {
			a = p.Addr()
		} else if a, err = netip.ParseAddr(f); err != nil {
			return nil, ErrHost
		}
		if a = a.Unmap(); a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() {
			return nil, ErrHost
		}
		if a.Is4() {
			v4++
		} else {
			v6++
		}
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	if len(out) == 0 || v4 > 1 || v6 > 1 {
		return nil, ErrHost
	}
	return out, nil
}

// ClientNew beschreibt eine Client-Verbindung, die von Hand angelegt wird (ohne fertige Konfiguration).
type ClientNew struct {
	Name       string
	Endpoint   string // Gegenstelle als host:port
	Address    string // eigene Adresse(n) im Tunnel
	PeerKey    string // oeffentlicher Schluessel der Gegenstelle
	PrivateKey string // leer = Node64 erzeugt ein Schluesselpaar (der oeffentliche Schluessel steht danach an der Verbindung)
	PSK        string // leer = keiner
	Nets       string // Netze hinter der Gegenstelle, durch Komma getrennt
	Keepalive  *int   // nil = 25
	MTU        *int   // nil = 1420
}

// ClientAddManual legt eine Client-Verbindung aus einzelnen Angaben an. Sie wird als Text zusammengesetzt und geht
// dann denselben Weg wie eine eingefuegte Konfiguration - mit denselben Pruefungen.
func (m *Module) ClientAddManual(ctx context.Context, in ClientNew) (Link, error) {
	priv := strings.TrimSpace(in.PrivateKey)
	if priv == "" {
		var err error
		if priv, err = NewPrivateKey(); err != nil {
			return Link{}, err
		}
	}
	if !ValidKey(priv) || !ValidKey(strings.TrimSpace(in.PeerKey)) || (strings.TrimSpace(in.PSK) != "" && !ValidKey(strings.TrimSpace(in.PSK))) {
		return Link{}, ErrKey
	}
	addrs, err := parseAddrs(in.Address)
	if err != nil {
		return Link{}, err
	}
	nets, err := ParseNets(in.Nets)
	if err != nil {
		return Link{}, ErrSiteNets
	}
	ka, mtu := Keepalive, DefaultMTU
	if in.Keepalive != nil {
		if ka = *in.Keepalive; ka < 0 || ka > 3600 {
			return Link{}, ErrKeepalive
		}
	}
	if in.MTU != nil {
		if mtu = *in.MTU; mtu < MinMTU || mtu > MaxMTU {
			return Link{}, ErrMTU
		}
	}
	ep := strings.TrimSpace(in.Endpoint)
	if host, port, err := net.SplitHostPort(ep); err != nil || host == "" || port == "" || !ValidEndpoint(host) {
		return Link{}, ErrEndpoint
	}
	l, err := m.ClientAdd(ctx, in.Name, renderClientConf(Link{PrivateKey: priv, Addrs: addrs, MTU: mtu, PeerKey: strings.TrimSpace(in.PeerKey), PSK: strings.TrimSpace(in.PSK),
		Endpoint: ep, Nets: nets, Keepalive: ka}, false))
	if err != nil {
		return l, err
	}
	if ka == 0 { // "aus" kennt die Konfiguration nur als fehlende Zeile; ClientAdd setzt dann die Vorgabe
		zero := 0
		return m.ClientSave(ctx, l.UID, ClientEdit{Keepalive: &zero})
	}
	return l, nil
}

// renderClientConf schreibt eine Client-Verbindung als WireGuard-Konfiguration. hide ersetzt den privaten Schluessel
// und den Preshared Key durch keepKey (fuer die Anzeige - Schluessel verlassen die Node nie).
func renderClientConf(l Link, hide bool) string {
	priv, psk := l.PrivateKey, l.PSK
	if hide {
		if priv = keepKey; psk != "" {
			psk = keepKey
		}
	}
	var b strings.Builder
	b.WriteString("[Interface]\nPrivateKey = " + priv + "\nAddress = " + joinPrefixes(l.Addrs) + "\n")
	if l.MTU > 0 {
		b.WriteString("MTU = " + strconv.Itoa(l.MTU) + "\n")
	}
	b.WriteString("\n[Peer]\nPublicKey = " + l.PeerKey + "\n")
	if psk != "" {
		b.WriteString("PresharedKey = " + psk + "\n")
	}
	b.WriteString("Endpoint = " + l.Endpoint + "\n")
	if len(l.Nets) > 0 {
		b.WriteString("AllowedIPs = " + joinPrefixes(l.Nets) + "\n")
	}
	if l.Keepalive > 0 {
		b.WriteString("PersistentKeepalive = " + strconv.Itoa(l.Keepalive) + "\n")
	}
	return b.String()
}

// ClientConfig liefert die Konfiguration einer Client-Verbindung als Text zum Bearbeiten - ohne Schluessel: an ihrer
// Stelle steht keepKey.
func (m *Module) ClientConfig(ctx context.Context, uid string) (string, error) {
	l, err := m.st.Link(ctx, uid)
	if err != nil {
		return "", err
	}
	return renderClientConf(l, true), nil
}

// ClientSetConfig uebernimmt eine als Text bearbeitete Konfiguration: Adressen, MTU, Schluessel, Gegenstelle, Netze,
// Keepalive. Steht an der Stelle eines Schluessels noch keepKey, bleibt er, wie er ist; fehlt die Zeile PresharedKey,
// gibt es danach keinen mehr; fehlt PersistentKeepalive, ist Keepalive aus.
func (m *Module) ClientSetConfig(ctx context.Context, uid, text string) (Link, error) {
	cur, err := m.st.Link(ctx, uid)
	if err != nil {
		return cur, err
	}
	keepPSK := cur.PSK
	if keepPSK == "" { // nichts zu behalten: der Platzhalter waere dann kein gueltiger Schluessel
		keepPSK = keepKey
	}
	var lines []string
	for _, line := range strings.Split(text, "\n") { // Platzhalter durch die gespeicherten Schluessel ersetzen, nur an ihren Zeilen
		k, v, ok := strings.Cut(line, "=")
		if ok && strings.TrimSpace(v) == keepKey {
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "privatekey":
				line = k + "= " + cur.PrivateKey
			case "presharedkey":
				line = k + "= " + keepPSK
			}
		}
		lines = append(lines, line)
	}
	c, err := ParseWGConf(strings.Join(lines, "\n"))
	if err != nil {
		return cur, err
	}
	var addr []string
	for _, a := range c.Addrs {
		addr = append(addr, a.Addr().String())
	}
	address, mtu := strings.Join(addr, ", "), cur.MTU
	if c.IfaceMTU != 0 {
		mtu = c.IfaceMTU
	}
	return m.ClientSave(ctx, uid, ClientEdit{Endpoint: &c.Endpoint, nets: &c.Allowed, Address: &address, Keepalive: &c.Keepalive, MTU: &mtu, PrivateKey: &c.PrivateKey,
		PeerKey: &c.PeerKey, PSK: &c.PSK})
}

// ClientAddNet nimmt ein Netz hinter der Gegenstelle dazu.
func (m *Module) ClientAddNet(ctx context.Context, uid, network string) (Link, netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(network))
	if err != nil || p.Bits() == 0 {
		return Link{}, p, ErrRouteDest
	}
	p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked()
	l, err := m.st.Link(ctx, uid)
	if err != nil {
		return l, p, err
	}
	nets := append(append([]netip.Prefix{}, l.Nets...), p)
	l, err = m.ClientSave(ctx, uid, ClientEdit{nets: &nets})
	return l, p, err
}

// ClientRemoveNet nimmt ein Netz hinter der Gegenstelle heraus (auch eine Standardroute aus der Konfiguration).
func (m *Module) ClientRemoveNet(ctx context.Context, uid, network string) (Link, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(network))
	if err != nil {
		return Link{}, ErrRouteDest
	}
	p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked()
	l, err := m.st.Link(ctx, uid)
	if err != nil {
		return l, err
	}
	var nets []netip.Prefix
	found := false
	for _, n := range l.Nets {
		if n == p {
			found = true
			continue
		}
		nets = append(nets, n)
	}
	if !found {
		return l, ErrNotFound
	}
	if nets == nil {
		nets = []netip.Prefix{}
	}
	return m.ClientSave(ctx, uid, ClientEdit{nets: &nets})
}

// Clients liefert die Client-Verbindungen mit Zustand (ohne Schluessel).
func (m *Module) Clients(ctx context.Context) ([]DirectSite, error) {
	all, err := m.DirectSites(ctx)
	if err != nil {
		return nil, err
	}
	var out []DirectSite
	for _, s := range all {
		if !s.Host {
			out = append(out, s)
		}
	}
	return out, nil
}
