package vpn64

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/ipv64net/node64/internal/module"
	"github.com/ipv64net/node64/internal/ports"
)

// Export und Import der Node (module.Exporter): das lokale VPN64 - Adresse von aussen, eingestellte Heimnetze, die
// VPN-Server und ihre Geraete samt den Netzen dahinter (Routen zu einem Geraet).
//
// Nicht dabei ist alles, was am CloudRouter64 haengt: die Cloud-Verbindung dieser Node, Cloud-Profile von Geraeten,
// lokale Routen, von Hand gemeldete Netze und Auftraege. Der CloudRouter bleibt bei ipv64, wie er ist; nach einem
// Import verbindet man die Node dort mit einem Knopf neu. Geraete kommen deshalb immer mit dem direkten Weg an.
//
// Schluessel (private Schluessel der VPN-Server und Geraete, Preshared Keys) gehen nur in einen Export mit Passwort,
// verschluesselt mit dem Export-Passwort. Ohne Passwort fehlen sie: Beim Import auf eine Node, die den VPN-Server noch
// nicht hat, entstehen dann neue Schluessel - die Geraete brauchen einen neuen QR-Code. Was es auf der Node schon gibt
// (gleiche Kennung), behaelt ohne Schluessel im Export seine eigenen.

const exportVersion = 1

type exportData struct {
	Version  int            `json:"version"`
	Endpoint string         `json:"endpoint,omitempty"`
	HomeNets string         `json:"home_nets,omitempty"` // nur eingetragene ("auto" = dazu die ermittelten der Node)
	Servers  []exportServer `json:"servers"`
	Clients  []exportClient `json:"clients,omitempty"` // Client-Verbindungen (Reiter VPN-Client); nur mit Export-Passwort
}

type exportServer struct {
	UID        string         `json:"uid"`
	Name       string         `json:"name"`
	Port       int            `json:"port"`
	Net4       string         `json:"net4"`
	Net6       string         `json:"net6"`
	MTU        int            `json:"mtu"`
	NAT        bool           `json:"nat"`
	Local      bool           `json:"local"`
	Enabled    bool           `json:"enabled"`
	Endpoint   string         `json:"endpoint,omitempty"`
	DNS        string         `json:"dns,omitempty"`
	Access     string         `json:"access"`
	PublicKey  string         `json:"public_key"`
	PrivateKey string         `json:"private_key,omitempty"` // mit Export-Passwort verschluesselt
	Devices    []exportDevice `json:"devices"`
}

// exportClient ist eine Client-Verbindung zu einem anderen WireGuard-Server. Ohne ihren privaten Schluessel ist sie
// nichts wert - sie steht deshalb nur in einem Export mit Passwort.
type exportClient struct {
	UID        string   `json:"uid"`
	Name       string   `json:"name"`
	Endpoint   string   `json:"endpoint"`
	Addrs      []string `json:"addresses"`
	Nets       []string `json:"networks,omitempty"`
	PeerKey    string   `json:"peer_public_key"`
	NAT        bool     `json:"nat"`
	Hide       bool     `json:"hide_own_networks"`
	Transit    bool     `json:"transit,omitempty"`
	Enabled    bool     `json:"enabled"`
	MTU        int      `json:"mtu,omitempty"`
	Keepalive  *int     `json:"keepalive,omitempty"` // Sekunden, 0 = aus; fehlt (Export vor 0.19.0) = 25
	PrivateKey string   `json:"private_key"`         // mit Export-Passwort verschluesselt
	PSK        string   `json:"psk,omitempty"`       // mit Export-Passwort verschluesselt
}

type exportDevice struct {
	UID        string   `json:"uid"`
	Name       string   `json:"name"`
	Host       int      `json:"host"`
	Access     string   `json:"access"`
	Enabled    bool     `json:"enabled"`
	Expires    string   `json:"expires,omitempty"` // RFC 3339
	Nets       []string `json:"nets,omitempty"`    // Netze hinter dem Geraet (Routen zu ihm)
	PublicKey  string   `json:"public_key"`
	OwnKey     bool     `json:"own_key,omitempty"`     // der private Schluessel bleibt auf dem Geraet
	PrivateKey string   `json:"private_key,omitempty"` // mit Export-Passwort verschluesselt
	PSK        string   `json:"psk,omitempty"`         // mit Export-Passwort verschluesselt
}

// Export liefert die Daten des lokalen VPN64.
func (m *Module) Export(ctx context.Context) (any, error) {
	seal := module.SecretSealerOf(ctx)
	enc := func(v string) string {
		if seal == nil || v == "" {
			return ""
		}
		return seal.Encrypt(v)
	}
	out := exportData{Version: exportVersion, Endpoint: m.Endpoint(ctx), HomeNets: m.core.SettingOr(ctx, setHome, ""), Servers: []exportServer{}}
	servers, err := m.st.Servers(ctx)
	if err != nil {
		return nil, err
	}
	for _, s := range servers {
		es := exportServer{UID: s.UID, Name: s.Name, Port: s.Port, Net4: s.Net4.String(), Net6: s.Net6.String(), MTU: s.MTU, NAT: s.NAT, Local: s.Local,
			Enabled: s.Enabled, Endpoint: s.Endpoint, DNS: s.DNS, Access: s.Access, PublicKey: s.PublicKey, PrivateKey: enc(s.PrivateKey), Devices: []exportDevice{}}
		devices, err := m.st.Devices(ctx, s.UID)
		if err != nil {
			return nil, err
		}
		for _, d := range devices {
			if d.IsSite() { // Gegenstelle einer direkten Verbindung zweier Standorte: gehoert nicht zum Export
				continue
			}
			ed := exportDevice{UID: d.UID, Name: d.Name, Host: d.Host, Access: d.Access, Enabled: d.Enabled, Nets: prefixStrings(d.Nets), PublicKey: d.PublicKey,
				OwnKey: d.PrivateKey == "", PrivateKey: enc(d.PrivateKey), PSK: enc(d.PSK)}
			if !d.Expires.IsZero() {
				ed.Expires = d.Expires.UTC().Format(time.RFC3339)
			}
			es.Devices = append(es.Devices, ed)
		}
		out.Servers = append(out.Servers, es)
	}
	if seal != nil {
		links, err := m.st.Links(ctx)
		if err != nil {
			return nil, err
		}
		for _, l := range links {
			if !l.IsClient() {
				continue
			}
			ka := l.Keepalive
			out.Clients = append(out.Clients, exportClient{UID: l.UID, Name: l.Name, Endpoint: l.Endpoint, Addrs: prefixStrings(l.Addrs), Nets: prefixStrings(l.Nets), PeerKey: l.PeerKey,
				NAT: l.NAT, Hide: l.Hide, Transit: l.Transit, Enabled: l.Enabled, MTU: l.MTU, Keepalive: &ka, PrivateKey: enc(l.PrivateKey), PSK: enc(l.PSK)})
		}
	}
	return out, nil
}

var exportUIDRe = regexp.MustCompile(`^[0-9a-f]{16}$`)

var errImportUID = errors.New("vpn64: this device id already belongs to another VPN server")

// errImportPassword: die Schluessel im Export lassen sich mit dem angegebenen Passwort nicht lesen.
var errImportPassword = errors.New("vpn64: wrong export password - VPN servers and devices were not imported")

// Import uebernimmt VPN-Server und Geraete aus einem Export: gleiche Kennung = ersetzen, sonst anlegen. Liefert die Zahl
// der uebernommenen VPN-Server und Geraete; was nicht passt (Port belegt, Netz ueberschneidet sich, ungueltige Werte),
// wird ausgelassen und im Fehler genannt, der Rest kommt trotzdem an.
func (m *Module) Import(ctx context.Context, raw json.RawMessage) (int, error) {
	var d exportData
	if err := json.Unmarshal(raw, &d); err != nil {
		return 0, fmt.Errorf("vpn64: %w", err)
	}
	seal := module.SecretSealerOf(ctx)
	dec := func(v string) string { // leer, wenn es kein Passwort gibt oder der Wert nicht passt
		if seal == nil || v == "" {
			return ""
		}
		p, err := seal.Decrypt(v)
		if err != nil || !ValidKey(p) {
			return ""
		}
		return p
	}
	if seal != nil { // falsches Passwort: nichts uebernehmen, statt still neue Schluessel zu erzeugen
		for _, es := range d.Servers {
			vals := []string{es.PrivateKey}
			for _, ed := range es.Devices {
				vals = append(vals, ed.PrivateKey, ed.PSK)
			}
			for _, v := range vals {
				if v == "" {
					continue
				}
				if _, err := seal.Decrypt(v); err != nil {
					return 0, errImportPassword
				}
			}
		}
		for _, ec := range d.Clients {
			for _, v := range []string{ec.PrivateKey, ec.PSK} {
				if v == "" {
					continue
				}
				if _, err := seal.Decrypt(v); err != nil {
					return 0, errImportPassword
				}
			}
		}
	}
	var problems []string
	fail := func(what string, err error) { problems = append(problems, what+": "+err.Error()) }
	if d.Endpoint != "" && m.Endpoint(ctx) == "" { // eine schon eingestellte Adresse von aussen gehoert zu dieser Node
		if ValidEndpoint(d.Endpoint) {
			if err := m.core.SetSetting(ctx, setEndpoint, d.Endpoint); err != nil {
				return 0, err
			}
		}
	}
	if d.HomeNets != "" && m.core.SettingOr(ctx, setHome, "") == "" {
		if h, err := parseHome(d.HomeNets); err == nil {
			if err := m.saveHome(ctx, h); err != nil {
				return 0, err
			}
		}
	}
	n := 0
	m.write.Lock()
	for _, es := range d.Servers {
		s, err := m.importServer(ctx, es, dec(es.PrivateKey))
		if err != nil {
			fail("VPN server "+es.Name, err)
			continue
		}
		n++
		for _, ed := range es.Devices {
			if err := m.st.importDevice(ctx, s, ed, dec(ed.PrivateKey), dec(ed.PSK)); err != nil {
				fail("device "+ed.Name, err)
				continue
			}
			n++
		}
	}
	for _, ec := range d.Clients {
		if err := m.importClient(ctx, ec, dec(ec.PrivateKey), dec(ec.PSK)); err != nil {
			fail("client connection "+ec.Name, err)
			continue
		}
		n++
	}
	m.write.Unlock()
	m.Sync(ctx)
	if len(problems) > 0 {
		return n, errors.New("vpn64: " + strings.Join(problems, "; "))
	}
	return n, nil
}

// importServer prueft einen VPN-Server aus dem Export wie beim Speichern (Werte, Ueberschneidung mit anderen Netzen,
// freier Port) und legt ihn an bzw. ersetzt den mit derselben Kennung.
func (m *Module) importServer(ctx context.Context, es exportServer, priv string) (Server, error) {
	net4, err4 := netip.ParsePrefix(es.Net4)
	net6, err6 := netip.ParsePrefix(es.Net6)
	if err4 != nil {
		return Server{}, ErrNet4
	}
	if err6 != nil {
		return Server{}, ErrNet6
	}
	s := Server{UID: es.UID, Name: strings.TrimSpace(es.Name), Port: es.Port, Net4: net4.Masked(), Net6: net6.Masked(), MTU: es.MTU, NAT: es.NAT, Local: es.Local,
		Enabled: es.Enabled, Endpoint: strings.TrimSpace(es.Endpoint), DNS: strings.TrimSpace(es.DNS), Access: es.Access, PrivateKey: priv}
	if !exportUIDRe.MatchString(s.UID) {
		s.UID = newUID()
	}
	if err := ValidateServer(s); err != nil {
		return s, err
	}
	known, servers, err := m.known(ctx, s.UID)
	if err != nil {
		return s, err
	}
	if err := CheckOverlap(s, known); err != nil {
		return s, err
	}
	oldPort := 0
	for _, o := range servers {
		if o.UID == s.UID {
			oldPort = o.Port
		}
	}
	if s.Port != oldPort { // neuer Port: frei von anderen Teilen der Node und von fremden Programmen
		if m.ports != nil {
			if err := m.ports.Check(ctx, Name, []ports.Claim{{Owner: Name, Purpose: "VPN64", Proto: ports.UDP, Port: s.Port}}); err != nil {
				return s, fmt.Errorf("%w: %v", ErrPortBusy, err)
			}
		}
		if err := m.probe(s.Port); err != nil {
			return s, fmt.Errorf("%w: %v", ErrPortBusy, err)
		}
	}
	return m.st.importServer(ctx, s)
}

// importServer schreibt einen VPN-Server mit vorgegebener Kennung. Mit privatem Schluessel (Export mit Passwort) gilt
// dieser; ohne behaelt ein vorhandener Server seinen, ein neuer bekommt ein frisches Paar.
func (s *Store) importServer(ctx context.Context, x Server) (Server, error) {
	all, err := s.Servers(ctx)
	if err != nil {
		return x, err
	}
	var ifaces []int
	var old *Server
	for i, o := range all {
		if o.UID == x.UID {
			old = &all[i]
			continue
		}
		if o.Port == x.Port {
			return x, ErrPortUsed
		}
		ifaces = append(ifaces, o.Iface)
	}
	switch {
	case x.PrivateKey != "":
		if x.PublicKey, err = PublicKey(x.PrivateKey); err != nil {
			return x, ErrKey
		}
	case old != nil:
		x.PrivateKey, x.PublicKey = old.PrivateKey, old.PublicKey
	default:
		if x.PrivateKey, err = NewPrivateKey(); err != nil {
			return x, err
		}
		if x.PublicKey, err = PublicKey(x.PrivateKey); err != nil {
			return x, err
		}
	}
	now := s.now().UTC().Truncate(time.Second)
	if old == nil {
		x.Iface, x.Created, x.Updated = NextIface(ifaces), now, now
		_, err = s.core.Writer().ExecContext(ctx, `INSERT INTO vpn64_servers (`+serverCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			x.UID, x.Name, x.Iface, x.Port, x.Net4.String(), x.Net6.String(), x.MTU, b2i(x.NAT), b2i(x.Local), b2i(x.Enabled), x.Endpoint, x.DNS, x.Access,
			s.seal(x.PrivateKey), x.PublicKey, toUnix(x.Created), toUnix(x.Updated))
		return x, err
	}
	devs, err := s.Devices(ctx, x.UID)
	if err != nil {
		return x, err
	}
	for _, d := range devs { // ein kleineres Netz muss alle vorhandenen Geraete noch fassen
		if d.Host > x.MaxHost() {
			return x, ErrNetSmall
		}
	}
	x.Iface, x.Created, x.Updated = old.Iface, old.Created, now
	_, err = s.core.Writer().ExecContext(ctx, `UPDATE vpn64_servers SET name = ?, port = ?, net4 = ?, net6 = ?, mtu = ?, nat = ?, local = ?, enabled = ?, endpoint = ?,
		dns = ?, access = ?, private_key = ?, public_key = ?, updated = ? WHERE uid = ?`,
		x.Name, x.Port, x.Net4.String(), x.Net6.String(), x.MTU, b2i(x.NAT), b2i(x.Local), b2i(x.Enabled), x.Endpoint, x.DNS, x.Access,
		s.seal(x.PrivateKey), x.PublicKey, toUnix(x.Updated), x.UID)
	return x, err
}

// importDevice schreibt ein Geraet mit vorgegebener Kennung an den VPN-Server srv. Mit Preshared Key aus dem Export
// (Export mit Passwort) gelten dessen Schluessel; ohne behaelt ein vorhandenes Geraet seine, ein neues bekommt frische -
// ausser der private Schluessel liegt ohnehin auf dem Geraet (dann bleibt sein oeffentlicher). Ein neues Geraet kommt mit
// dem direkten Weg an; ein vorhandenes behaelt Weg und Cloud-Profil.
func (s *Store) importDevice(ctx context.Context, srv Server, ed exportDevice, priv, psk string) error {
	list, err := s.Devices(ctx, srv.UID)
	if err != nil {
		return err
	}
	var old *Device
	used := map[int]bool{}
	var hosts []int
	for i, o := range list {
		if o.UID == ed.UID {
			old = &list[i]
			continue
		}
		used[o.Host] = true
		hosts = append(hosts, o.Host)
	}
	d := Device{UID: ed.UID, Server: srv.UID, Name: strings.TrimSpace(ed.Name), Host: ed.Host, Access: ed.Access, Enabled: ed.Enabled, Way: WayDirect, Kind: KindDevice}
	if !exportUIDRe.MatchString(d.UID) {
		d.UID = newUID()
	} else if old == nil {
		if other, err := s.Device(ctx, d.UID); err == nil && other.Server != srv.UID { // dieselbe Kennung an einem anderen VPN-Server
			return errImportUID
		}
	}
	if d.Access == "" {
		d.Access = srv.Access
	}
	if ed.Expires != "" {
		if t, err := time.Parse(time.RFC3339, ed.Expires); err == nil {
			d.Expires = t.UTC()
		}
	}
	for _, n := range ed.Nets {
		if p, err := netip.ParsePrefix(n); err == nil && p.Bits() > 0 && len(d.Nets) < maxSiteNets {
			d.Nets = append(d.Nets, netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked())
		}
	}
	if d.Host < 2 || d.Host > srv.MaxHost() || used[d.Host] { // Nummer passt nicht mehr: die alte behalten bzw. die naechste freie
		if old != nil && !used[old.Host] {
			d.Host = old.Host
		} else if d.Host, err = NextHost(srv, hosts); err != nil {
			return err
		}
	}
	switch {
	case psk != "": // Export mit Passwort: die Schluessel des Exports
		d.PSK, d.PublicKey, d.PrivateKey = psk, ed.PublicKey, priv
		if priv != "" {
			if d.PublicKey, err = PublicKey(priv); err != nil {
				return ErrKey
			}
		}
	case old != nil:
		d.PSK, d.PublicKey, d.PrivateKey = old.PSK, old.PublicKey, old.PrivateKey
	default:
		if d.PSK, err = NewPSK(); err != nil {
			return err
		}
		if ed.OwnKey && ValidKey(ed.PublicKey) {
			d.PublicKey = ed.PublicKey
		} else {
			if d.PrivateKey, err = NewPrivateKey(); err != nil {
				return err
			}
			if d.PublicKey, err = PublicKey(d.PrivateKey); err != nil {
				return err
			}
		}
	}
	if err := ValidateDevice(srv, d); err != nil {
		return err
	}
	if err := s.keyFree(ctx, d.PublicKey, d.UID); err != nil {
		return err
	}
	now := s.now().UTC().Truncate(time.Second)
	if old == nil {
		d.Created, d.Updated = now, now
		_, err = s.core.Writer().ExecContext(ctx, `INSERT INTO vpn64_devices (`+deviceCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			d.UID, d.Server, d.Name, d.Host, d.Access, s.seal(d.PrivateKey), d.PublicKey, s.seal(d.PSK), b2i(d.Enabled), toUnix(d.Expires), toUnix(d.Created), toUnix(d.Updated),
			d.Way, "", "", "", d.Kind, joinPrefixes(d.Nets), "", 0, 0)
		return err
	}
	_, err = s.core.Writer().ExecContext(ctx, `UPDATE vpn64_devices SET name = ?, host = ?, access = ?, private_key = ?, public_key = ?, psk = ?, enabled = ?, expires = ?,
		nets = ?, updated = ? WHERE uid = ?`,
		d.Name, d.Host, d.Access, s.seal(d.PrivateKey), d.PublicKey, s.seal(d.PSK), b2i(d.Enabled), toUnix(d.Expires), joinPrefixes(d.Nets), toUnix(now), d.UID)
	return err
}

// importClient legt eine Client-Verbindung aus dem Export an bzw. ersetzt die mit derselben Kennung. Ohne privaten
// Schluessel (Export ohne Passwort) gibt es nichts zu uebernehmen.
func (m *Module) importClient(ctx context.Context, ec exportClient, priv, psk string) error {
	if priv == "" || !ValidKey(ec.PeerKey) || strings.TrimSpace(ec.Name) == "" || len(ec.Name) > maxName {
		return ErrConfig
	}
	if host, port, err := net.SplitHostPort(ec.Endpoint); err != nil || host == "" || port == "" {
		return ErrEndpoint
	}
	l := Link{UID: ec.UID, Name: strings.TrimSpace(ec.Name), PrivateKey: priv, PeerKey: ec.PeerKey, PSK: psk, Endpoint: ec.Endpoint, NAT: ec.NAT, Hide: ec.Hide, Transit: ec.Transit, Enabled: ec.Enabled, MTU: ec.MTU}
	for _, a := range ec.Addrs {
		p, err := netip.ParsePrefix(a)
		if err != nil {
			return ErrConfig
		}
		l.Addrs = append(l.Addrs, p)
	}
	if l.Addrs = hostPrefixes(l.Addrs); len(l.Addrs) == 0 {
		return ErrConfig
	}
	for _, n := range ec.Nets {
		if p, err := netip.ParsePrefix(n); err == nil && len(l.Nets) < maxSiteNets {
			l.Nets = append(l.Nets, p)
		}
	}
	l.Nets = compactKeep(l.Nets)
	if l.MTU == 0 {
		l.MTU = DefaultMTU
	}
	if l.Keepalive = Keepalive; ec.Keepalive != nil && *ec.Keepalive >= 0 && *ec.Keepalive <= 3600 {
		l.Keepalive = *ec.Keepalive
	}
	links, err := m.st.Links(ctx)
	if err != nil {
		return err
	}
	var old *Link
	for i, o := range links {
		if (o.UID == l.UID && exportUIDRe.MatchString(l.UID)) || o.PrivateKey == l.PrivateKey { // dieselbe Verbindung: ersetzen
			old = &links[i]
		}
	}
	known, servers, err := m.known(ctx, "")
	if err != nil {
		return err
	}
	pub, _ := PublicKey(priv)
	for _, s := range servers {
		if s.PublicKey == l.PeerKey || s.PublicKey == pub {
			return ErrClientOwn
		}
	}
	for _, a := range l.Addrs {
		for _, k := range known {
			if k.Prefix.IsValid() && k.Prefix.Overlaps(a) {
				return &OverlapError{Net: a, With: k}
			}
		}
	}
	if old != nil {
		l.UID, l.Iface, l.Created = old.UID, old.Iface, old.Created
	} else {
		if len(links) >= maxClients {
			return ErrClientMax
		}
		l.UID = "" // SaveLink vergibt Kennung und Schnittstelle
	}
	_, err = m.st.SaveLink(ctx, l)
	return err
}
