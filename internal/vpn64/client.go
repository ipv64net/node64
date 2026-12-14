package vpn64

import (
	"context"
	"errors"
	"net"
	"net/netip"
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
		MTU: DefaultMTU}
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
	if in.Enabled != nil {
		l.Enabled = *in.Enabled
	}
	if in.NAT != nil {
		l.NAT = *in.NAT
	}
	if in.Hide != nil {
		l.Hide = *in.Hide
	}
	if l, err = m.st.SaveLink(ctx, l); err != nil {
		return l, err
	}
	m.Sync(ctx)
	return l, nil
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
