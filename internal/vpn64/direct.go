package vpn64

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Standorte direkt verbinden (Teil C, ohne Cloud Router): Zwei Node64 bauen einen WireGuard-Tunnel zueinander auf,
// sobald eine von beiden von aussen erreichbar ist.
//
//   - Die erreichbare Seite ("A") fuehrt den anderen Standort als Peer an einem ihrer VPN-Server: ein Eintrag bei den
//     Geraeten vom Typ Standort, mit den Netzen dahinter. Sie erstellt eine Einladung.
//   - Die andere Seite ("B") fuegt die Einladung ein und bekommt eine eigene Schnittstelle (n64s2s<n>), die sich wie ein
//     Geraet mit A verbindet.
//   - Danach gleichen beide ihre Netze durch den Tunnel ab (directsync.go): B fragt jede Minute bei A an, gesichert mit
//     dem Geheimnis aus der Einladung. Beim ersten Mal ersetzt B dabei den Schluessel aus der Einladung durch einen
//     eigenen - den privaten Schluessel kennt dann nur noch B.
//
// Netze der Gegenstelle werden wie beim Cloud Router nie blind uebernommen (directNets).

// Art eines Eintrags bei den Geraeten.
const (
	KindDevice = "device"
	KindSite   = "site"
)

const (
	linkPrefix     = "n64s2s"                // Schnittstellen der Seite, die sich verbindet
	SyncPort       = 51819                   // TCP, nur auf der Tunnel-Adresse des VPN-Servers
	inviteTTL      = 24 * time.Hour          // so lange gilt eine Einladung
	invitePrefix   = "n64site1-"             // Kennung und Version am Anfang einer Einladung
	maxSiteNets    = 32                      // so viele Netze meldet ein Standort hoechstens
	keySwitchDelay = 1500 * time.Millisecond // so lange nach der Antwort gilt bei A noch der Schluessel aus der Einladung
)

// Fehler rund um direkte Standorte.
var (
	ErrInvite        = errors.New("vpn64: the invitation is not valid")
	ErrInviteExpired = errors.New("vpn64: the invitation has expired")
	ErrInviteOwn     = errors.New("vpn64: the invitation was created by this node")
	ErrInviteUsed    = errors.New("vpn64: this node is already connected to that site")
	ErrSiteNets      = errors.New("vpn64: networks must be a list of networks in CIDR notation")
	ErrSyncAuth      = errors.New("vpn64: site sync not authorized")
	ErrSiteKey       = errors.New("vpn64: a connected node64 holds its own key; disconnect and invite again instead")
)

// prefixList liest eine gespeicherte Liste von Netzen; Ungueltiges faellt weg.
func prefixList(s string) []netip.Prefix {
	var out []netip.Prefix
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		if p, err := netip.ParsePrefix(f); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func prefixStringsOf(ps []netip.Prefix) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return out
}

// siteNetList prueft die Netze, die ein Standort meldet bzw. die jemand eintraegt.
func siteNetList(in []string) ([]netip.Prefix, error) {
	if len(in) > maxSiteNets {
		return nil, ErrSiteNets
	}
	var out []netip.Prefix
	for _, n := range in {
		p, err := netip.ParsePrefix(strings.TrimSpace(n))
		if err != nil {
			return nil, ErrSiteNets
		}
		out = append(out, netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked())
	}
	return out, nil
}

func secretHash(secret string) string {
	h := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(h[:])
}

// ---------------------------------------------------------------- Einladung

// Invite ist die Einladung: alles, was die andere Node braucht, um sich zu verbinden. Wie ein Passwort zu behandeln -
// sie enthaelt einen privaten Schluessel, der beim ersten Abgleich ersetzt wird.
type Invite struct {
	V        int      `json:"v"`
	Name     string   `json:"n"` // Name der einladenden Node
	Endpoint string   `json:"e"` // Name bzw. Adresse mit Port
	Pub      string   `json:"p"` // oeffentlicher Schluessel des VPN-Servers
	PSK      string   `json:"s"`
	Key      string   `json:"k"` // privater Schluessel fuer den Anfang
	Addrs    []string `json:"a"` // Tunnel-Adressen der eingeladenen Node
	Peer     []string `json:"r"` // Tunnel-Adressen der einladenden Node (dort laeuft der Abgleich)
	Port     int      `json:"t"` // Port des Abgleichs
	Nets     []string `json:"l"` // Netze der einladenden Node
	Secret   string   `json:"g"` // Geheimnis fuer den Abgleich
	Exp      int64    `json:"x"` // gueltig bis (Unix)
	MTU      int      `json:"m"`
}

// Encode liefert die Einladung als eine Zeile Text.
func (i Invite) Encode() string {
	b, _ := json.Marshal(i)
	return invitePrefix + base64.RawURLEncoding.EncodeToString(b)
}

// DecodeInvite liest eine Einladung und prueft ihre Form (nicht, ob sie noch gilt).
func DecodeInvite(text string) (Invite, error) {
	var inv Invite
	text = strings.Join(strings.Fields(text), "") // Zeilenumbrueche vom Kopieren
	raw, ok := strings.CutPrefix(text, invitePrefix)
	if !ok {
		return inv, ErrInvite
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(raw, "="))
	if err != nil || json.Unmarshal(b, &inv) != nil {
		return inv, ErrInvite
	}
	host, port, err := net.SplitHostPort(inv.Endpoint)
	p, perr := strconv.Atoi(port)
	if inv.V != 1 || err != nil || perr != nil || p < 1 || p > 65535 || !ValidEndpoint(host) || !ValidKey(inv.Pub) || !ValidKey(inv.PSK) || !ValidKey(inv.Key) ||
		len(inv.Secret) < 16 || inv.Port < 1 || inv.Port > 65535 || len(inv.Addrs) == 0 || len(inv.Addrs) > 2 || len(inv.Peer) == 0 || len(inv.Peer) > 2 {
		return inv, ErrInvite
	}
	if inv.MTU < MinMTU || inv.MTU > MaxMTU {
		inv.MTU = DefaultMTU
	}
	for _, list := range [][]string{inv.Addrs, inv.Peer} {
		for _, a := range list {
			if _, err := netip.ParseAddr(a); err != nil {
				return inv, ErrInvite
			}
		}
	}
	if _, err := siteNetList(inv.Nets); err != nil {
		return inv, ErrInvite
	}
	if n := strings.TrimSpace(inv.Name); n == "" || len(n) > maxName {
		inv.Name = "Node64"
	}
	return inv, nil
}

// ---------------------------------------------------------------- Seite, die sich verbindet: Datenhaltung

// Link ist die Verbindung zu einem anderen Standort auf der Seite, die sich verbindet: eine eigene Schnittstelle mit
// genau einer Gegenstelle.
type Link struct {
	UID        string
	Name       string
	Iface      int
	PrivateKey string
	NextKey    string // eigener neuer Schluessel, bis die Gegenstelle ihn uebernommen hat
	PeerKey    string
	PSK        string
	Endpoint   string
	Addrs      []netip.Prefix // eigene Adressen im Tunnel (/32, /128)
	PeerAddrs  []netip.Prefix // Adressen der Gegenstelle im Tunnel
	Nets       []netip.Prefix // Netze hinter der Gegenstelle, wie gemeldet
	Secret     string
	SyncPort   int
	Fresh      bool // laeuft noch mit dem Schluessel aus der Einladung
	NAT        bool
	Hide       bool // eigene Netze im Tunnel hinter der Tunnel-Adresse dieser Node (NAT): die Gegenstelle braucht keine Route zurueck
	Transit    bool // Verkehr zu anderen Client-Verbindungen mit diesem Schalter weiterleiten (transit.go)
	Keepalive  int  // Sekunden zwischen Lebenszeichen an die Gegenstelle, 0 = aus (nur Client-Verbindungen; sonst fest)
	Enabled    bool
	MTU        int
	Synced     time.Time
	Error      string
	Created    time.Time
	Updated    time.Time

	Accepted []netip.Prefix // nur zur Laufzeit: die angenommenen Netze
}

// IfName ist der Name der Schnittstelle im Kernel.
func (l Link) IfName() string { return linkPrefix + strconv.Itoa(l.Iface) }

// Kernel leitet ab, was Kernel und Regeln fuer diese Verbindung brauchen.
func (l Link) Kernel() (Uplink, *UplinkRules) {
	allowed := compact(append(append([]netip.Prefix{}, l.PeerAddrs...), l.Accepted...))
	mtu := l.MTU
	if mtu == 0 {
		mtu = DefaultMTU
	}
	ka := Keepalive
	if l.IsClient() { // einstellbar; 0 = aus (die Gegenstelle muss dann von sich aus senden)
		ka = l.Keepalive
	}
	up := Uplink{Iface: l.IfName(), MTU: mtu, WGConf: WGConf{PrivateKey: l.PrivateKey, Addrs: l.Addrs, PeerKey: l.PeerKey, PSK: l.PSK, Endpoint: l.Endpoint,
		Allowed: allowed, Keepalive: ka}}
	return up, &UplinkRules{Iface: l.IfName(), Senders: allowed, NAT: l.NAT}
}

const linkCols = `uid, name, iface, private_key, next_key, peer_key, psk, endpoint, addrs, peer_addrs, nets, secret, sync_port, fresh, nat, enabled, mtu, synced, error, created, updated, hide, keepalive, transit`

func (s *Store) scanLink(sc interface{ Scan(...any) error }) (Link, error) {
	var l Link
	var priv, next, psk, secret, addrs, peers, nets string
	var fresh, nat, enabled, hide, transit int
	var synced, created, updated int64
	if err := sc.Scan(&l.UID, &l.Name, &l.Iface, &priv, &next, &l.PeerKey, &psk, &l.Endpoint, &addrs, &peers, &nets, &secret, &l.SyncPort, &fresh, &nat, &enabled, &l.MTU,
		&synced, &l.Error, &created, &updated, &hide, &l.Keepalive, &transit); err != nil {
		return l, err
	}
	l.Addrs, l.PeerAddrs, l.Nets = prefixList(addrs), prefixList(peers), prefixList(nets)
	l.Fresh, l.NAT, l.Enabled, l.Hide, l.Transit = fresh == 1, nat == 1, enabled == 1, hide == 1, transit == 1
	l.Synced, l.Created, l.Updated = fromUnix(synced), fromUnix(created), fromUnix(updated)
	var err error
	for _, f := range []struct {
		dst *string
		src string
	}{{&l.PrivateKey, priv}, {&l.NextKey, next}, {&l.PSK, psk}, {&l.Secret, secret}} {
		if *f.dst, err = s.open(f.src); err != nil {
			return l, err
		}
	}
	return l, nil
}

// Links liefert die Verbindungen zu anderen Standorten in der Reihenfolge ihrer Schnittstellen.
func (s *Store) Links(ctx context.Context) ([]Link, error) {
	rows, err := s.core.Reader().QueryContext(ctx, `SELECT `+linkCols+` FROM vpn64_links ORDER BY iface`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Link
	for rows.Next() {
		l, err := s.scanLink(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// Link liefert eine Verbindung (ErrNotFound, wenn es sie nicht gibt).
func (s *Store) Link(ctx context.Context, uid string) (Link, error) {
	l, err := s.scanLink(s.core.Reader().QueryRowContext(ctx, `SELECT `+linkCols+` FROM vpn64_links WHERE uid = ?`, uid))
	if errors.Is(err, sql.ErrNoRows) {
		return l, ErrNotFound
	}
	return l, err
}

// SaveLink legt eine Verbindung an (UID leer) oder speichert ihren Stand.
func (s *Store) SaveLink(ctx context.Context, l Link) (Link, error) {
	now := s.now().UTC().Truncate(time.Second)
	l.Updated = now
	if l.UID == "" {
		all, err := s.Links(ctx)
		if err != nil {
			return l, err
		}
		used := make([]int, 0, len(all))
		for _, o := range all {
			used = append(used, o.Iface)
		}
		l.UID, l.Iface, l.Created = newUID(), NextIface(used), now
	}
	_, err := s.core.Writer().ExecContext(ctx, `INSERT INTO vpn64_links (`+linkCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(uid) DO UPDATE SET name = excluded.name, private_key = excluded.private_key, next_key = excluded.next_key, peer_key = excluded.peer_key, psk = excluded.psk,
		endpoint = excluded.endpoint, addrs = excluded.addrs, peer_addrs = excluded.peer_addrs, nets = excluded.nets, fresh = excluded.fresh, nat = excluded.nat,
		enabled = excluded.enabled, mtu = excluded.mtu, synced = excluded.synced, error = excluded.error, updated = excluded.updated, hide = excluded.hide, keepalive = excluded.keepalive, transit = excluded.transit`,
		l.UID, l.Name, l.Iface, s.seal(l.PrivateKey), s.seal(l.NextKey), l.PeerKey, s.seal(l.PSK), l.Endpoint, joinPrefixes(l.Addrs), joinPrefixes(l.PeerAddrs), joinPrefixes(l.Nets),
		s.seal(l.Secret), l.SyncPort, b2i(l.Fresh), b2i(l.NAT), b2i(l.Enabled), l.MTU, toUnix(l.Synced), l.Error, toUnix(l.Created), toUnix(l.Updated), b2i(l.Hide), l.Keepalive, b2i(l.Transit))
	return l, err
}

// DeleteLink entfernt eine Verbindung.
func (s *Store) DeleteLink(ctx context.Context, uid string) error {
	res, err := s.core.Writer().ExecContext(ctx, `DELETE FROM vpn64_links WHERE uid = ?`, uid)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetDeviceNets speichert die Netze hinter einem Geraet (Routen zu ihm).
func (s *Store) SetDeviceNets(ctx context.Context, uid string, nets []netip.Prefix) error {
	_, err := s.core.Writer().ExecContext(ctx, `UPDATE vpn64_devices SET nets = ?, updated = ? WHERE uid = ?`, joinPrefixes(nets), toUnix(s.now().UTC()), uid)
	return err
}

// SetSiteNets speichert, was der Standort an einem VPN-Server zuletzt gemeldet hat.
func (s *Store) SetSiteNets(ctx context.Context, uid string, nets []netip.Prefix, synced time.Time) error {
	_, err := s.core.Writer().ExecContext(ctx, `UPDATE vpn64_devices SET nets = ?, synced = ? WHERE uid = ? AND kind = ?`, joinPrefixes(nets), toUnix(synced), uid, KindSite)
	return err
}

// SetSiteKey uebernimmt den eigenen Schluessel der Gegenstelle: damit ist die Einladung eingeloest und laeuft nicht mehr ab.
func (s *Store) SetSiteKey(ctx context.Context, uid, pub string) error {
	if err := s.keyFree(ctx, pub, uid); err != nil {
		return err
	}
	_, err := s.core.Writer().ExecContext(ctx, `UPDATE vpn64_devices SET public_key = ?, pending = 0, expires = 0, updated = ? WHERE uid = ? AND kind = ?`,
		pub, toUnix(s.now().UTC()), uid, KindSite)
	return err
}

// ---------------------------------------------------------------- Rechenlogik

// offerNets: was diese Node einem direkt verbundenen Standort meldet - Heimnetze, das wechselnde IPv6-Praefix und die
// Netze der laufenden VPN-Server.
func offerNets(nets HostNets, servers []Server) []netip.Prefix {
	out := append(append([]netip.Prefix{}, nets.Home...), nets.Global6...)
	for _, s := range servers {
		if s.Enabled {
			out = append(out, s.Net4, s.Net6)
		}
	}
	out = compact(out)
	sortPrefixes(out)
	return out
}

// directNets ordnet ein, was die direkt verbundenen Standorte melden: je Standort (UID des Eintrags bzw. der
// Verbindung) seine Netze mit Zustand. taken sind die Netze, die schon vergeben sind (eigene, Cloud Router). Wer zuerst
// da war, behaelt ein Netz: Standorte an VPN-Servern in ihrer Reihenfolge, dann die Verbindungen.
//
// peers nennt je Standort die Adresse, unter der seine Gegenstelle fuer diese Node erreichbar ist (WireGuard-Endpoint).
// Ein Netz, in dem diese Adresse liegt, wird nie angenommen: Mit der Route dorthin liefen auch die WireGuard-Pakete an
// die Gegenstelle in den Tunnel - er riss ab (zwei Standorte im selben gerouteten Netz, ohne NAT dazwischen).
func directNets(taken []netip.Prefix, devices []Device, links []Link, sel SiteSel, now time.Time, peers map[string]netip.Addr) map[string][]SiteNet {
	taken = append([]netip.Prefix{}, taken...)
	out := map[string][]SiteNet{}
	rate := func(uid string, nets []netip.Prefix, on bool) {
		peer := peers[uid]
		seen := map[netip.Prefix]bool{}
		for _, p := range nets {
			if !p.IsValid() || seen[p.Masked()] {
				continue
			}
			p = p.Masked()
			seen[p] = true
			n := SiteNet{Prefix: p, State: "on"}
			switch {
			case !on:
				n.State = "off"
			case p.Bits() == 0:
				n.State, n.Why = "rejected", "default"
			case peer.IsValid() && p.Contains(peer):
				n.State, n.Why = "rejected", "endpoint"
			case overlapsAny(p, taken):
				n.State, n.Why = "rejected", "own"
			case !p.Addr().IsPrivate() && !sel.OK[p]:
				n.State, n.Why = "confirm", "public"
			default:
				taken = append(taken, p)
			}
			out[uid] = append(out[uid], n)
		}
	}
	for _, d := range devices {
		if len(d.Nets) > 0 || d.IsSite() { // Standorte und Geraete mit Netzen dahinter (Routen zu ihnen)
			rate(d.UID, d.Nets, d.Active(now) && d.Direct())
		}
	}
	for _, l := range links {
		rate(l.UID, l.Nets, l.Enabled)
	}
	return out
}

func acceptedNets(list []SiteNet) []netip.Prefix {
	var out []netip.Prefix
	for _, n := range list {
		if n.State == "on" {
			out = append(out, n.Prefix)
		}
	}
	return out
}

// ---------------------------------------------------------------- Dienst

// direct liest alles, was zu den direkten Standorten gehoert, und ordnet ihre Netze ein.
func (m *Module) direct(ctx context.Context) (servers []Server, devices []Device, links []Link, rated map[string][]SiteNet, err error) {
	if servers, err = m.st.Servers(ctx); err != nil {
		return
	}
	if devices, err = m.st.Devices(ctx, ""); err != nil {
		return
	}
	if links, err = m.st.Links(ctx); err != nil {
		return
	}
	rated = m.rateDirect(ctx, servers, devices, links)
	return
}

// rateDirect ordnet die Netze der direkt verbundenen Standorte ein; vergeben ist, was dieser Node gehoert und was
// hinter der Cloud-Verbindung liegt.
func (m *Module) rateDirect(ctx context.Context, servers []Server, devices []Device, links []Link) map[string][]SiteNet {
	taken := ownNets(m.Nets(ctx), servers)
	for _, u := range m.cloudUses(ctx) {
		taken = append(taken, u.Prefix)
	}
	return directNets(taken, devices, links, m.siteSel(ctx), m.now(), m.sitePeers(ctx, servers, devices, links))
}

// sitePeers: je direkt verbundenem Standort die Adresse seiner Gegenstelle, so wie der Kernel sie kennt; fuer eine
// Verbindung, die noch nicht steht, die Adresse aus der Einladung (wenn es eine Adresse ist, kein Name). Kennt der
// Kernel gerade keine (neuer Schluessel der Gegenstelle, noch kein Handshake), gilt die zuletzt bekannte weiter.
func (m *Module) sitePeers(ctx context.Context, servers []Server, devices []Device, links []Link) map[string]netip.Addr {
	stats, _ := m.stats(ctx)
	out := map[string]netip.Addr{}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.peerAddrs == nil {
		m.peerAddrs = map[string]netip.Addr{}
	}
	set := func(uid, endpoint string) bool {
		ap, err := netip.ParseAddrPort(endpoint)
		if err == nil {
			out[uid] = ap.Addr().Unmap()
			m.peerAddrs[uid] = out[uid]
		}
		return err == nil
	}
	last := func(uid string) {
		if a, ok := m.peerAddrs[uid]; ok {
			out[uid] = a
		}
	}
	iface := map[string]string{}
	for _, s := range servers {
		iface[s.UID] = s.IfName()
	}
	for _, d := range devices {
		if (d.IsSite() || len(d.Nets) > 0) && !set(d.UID, stats[iface[d.Server]][d.PublicKey].Endpoint) {
			last(d.UID)
		}
	}
	for _, l := range links {
		if !set(l.UID, stats[l.IfName()][l.PeerKey].Endpoint) && !set(l.UID, l.Endpoint) {
			last(l.UID)
		}
	}
	return out
}

// directAccepted: alle Netze, die diese Node von direkt verbundenen Standorten annimmt, samt den Tunnel-Adressen der
// Gegenstellen (fuer Geraete mit "Heimnetz und alle Standorte").
func (m *Module) directAccepted(ctx context.Context) []netip.Prefix {
	_, _, links, rated, err := m.direct(ctx)
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, list := range rated {
		out = append(out, acceptedNets(list)...)
	}
	for _, l := range links {
		if l.Enabled {
			out = append(out, l.PeerAddrs...)
		}
	}
	out = compact(out)
	sortPrefixes(out)
	return out
}

// directUses: was direkt verbundene Standorte melden, als belegte Netze (fuer neue VPN-Server).
func (m *Module) directUses(ctx context.Context) []NetUse {
	var out []NetUse
	if devices, err := m.st.Devices(ctx, ""); err == nil {
		for _, d := range devices {
			for _, p := range d.Nets {
				out = append(out, NetUse{p, "site:"})
			}
		}
	}
	if links, err := m.st.Links(ctx); err == nil {
		for _, l := range links {
			for _, p := range l.Nets {
				out = append(out, NetUse{p, "site:"})
			}
		}
	}
	return out
}

func newSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// SiteInvite legt an einem VPN-Server einen Standort an und liefert die Einladung fuer die andere Node64. Die
// Einladung gibt es nur dieses eine Mal - gespeichert wird von ihrem Geheimnis nur eine Pruefsumme.
func (m *Module) SiteInvite(ctx context.Context, name, server string) (string, Device, error) {
	m.write.Lock()
	defer m.write.Unlock()
	srv, err := m.st.Server(ctx, server)
	if err != nil {
		return "", Device{}, err
	}
	ep := srv.Endpoint
	if ep == "" {
		ep = m.Endpoint(ctx)
	}
	if ep == "" {
		return "", Device{}, ErrNoEndpoint
	}
	priv, err := NewPrivateKey()
	if err != nil {
		return "", Device{}, err
	}
	pub, err := PublicKey(priv)
	if err != nil {
		return "", Device{}, err
	}
	secret, err := newSecret()
	if err != nil {
		return "", Device{}, err
	}
	exp := m.now().Add(inviteTTL).UTC().Truncate(time.Second)
	d, err := m.st.AddDevice(ctx, Device{Server: srv.UID, Name: name, Kind: KindSite, Access: AccessHome, Way: WayDirect, PublicKey: pub, Enabled: true, Expires: exp,
		SyncHash: secretHash(secret), Pending: true})
	if err != nil {
		return "", d, err
	}
	servers, err := m.st.Servers(ctx)
	if err != nil {
		return "", d, err
	}
	a4, a6 := srv.DeviceAddrs(d)
	inv := Invite{V: 1, Name: m.siteName(ctx), Endpoint: net.JoinHostPort(ep, strconv.Itoa(srv.Port)), Pub: srv.PublicKey, PSK: d.PSK, Key: priv, Port: SyncPort,
		Nets: prefixStringsOf(offerNets(m.Nets(ctx), servers)), Secret: secret, Exp: exp.Unix(), MTU: srv.MTU}
	for _, a := range []netip.Prefix{a4, a6} {
		if a.IsValid() {
			inv.Addrs = append(inv.Addrs, a.Addr().String())
		}
	}
	for _, a := range []netip.Prefix{srv.Addr4(), srv.Addr6()} {
		if a.IsValid() {
			inv.Peer = append(inv.Peer, a.Addr().String())
		}
	}
	m.Sync(ctx)
	return inv.Encode(), d, nil
}

// siteName: so heisst diese Node bei der Gegenstelle.
func (m *Module) siteName(ctx context.Context) string {
	if n := strings.TrimSpace(m.core.SettingOr(ctx, "node.name", "")); n != "" && len(n) <= maxName {
		return n
	}
	return "Node64"
}

// SiteManual legt an einem VPN-Server einen Standort ohne Node64 an (ein Router mit WireGuard): die Netze dahinter
// werden eingetragen, die Konfiguration fuer den Router gibt es auf der Seite des Eintrags.
func (m *Module) SiteManual(ctx context.Context, name, server, nets string) (Device, error) {
	list, err := siteNetList(strings.FieldsFunc(nets, func(r rune) bool { return r == ',' || r == ' ' || r == ';' || r == '\n' || r == '\r' || r == '\t' }))
	if err != nil || len(list) == 0 {
		return Device{}, ErrSiteNets
	}
	m.write.Lock()
	defer m.write.Unlock()
	d, err := m.st.AddDevice(ctx, Device{Server: server, Name: name, Kind: KindSite, Access: AccessHome, Way: WayDirect, Enabled: true, Nets: list})
	if err != nil {
		return d, err
	}
	m.Sync(ctx)
	return d, nil
}

// SiteJoin loest eine Einladung ein: prueft die Netze, legt die Verbindung an und baut sie auf. Der Abgleich mit der
// Gegenstelle (eigener Schluessel, Netze) folgt gleich danach durch den Tunnel.
func (m *Module) SiteJoin(ctx context.Context, text string) (Link, error) {
	inv, err := DecodeInvite(text)
	if err != nil {
		return Link{}, err
	}
	if !m.now().Before(time.Unix(inv.Exp, 0)) {
		return Link{}, ErrInviteExpired
	}
	m.write.Lock()
	defer m.write.Unlock()
	known, servers, err := m.known(ctx, "")
	if err != nil {
		return Link{}, err
	}
	for _, s := range servers {
		if s.PublicKey == inv.Pub {
			return Link{}, ErrInviteOwn
		}
	}
	links, err := m.st.Links(ctx)
	if err != nil {
		return Link{}, err
	}
	for _, l := range links {
		if l.PeerKey == inv.Pub {
			return Link{}, ErrInviteUsed
		}
	}
	l := Link{Name: strings.TrimSpace(inv.Name), PrivateKey: inv.Key, PeerKey: inv.Pub, PSK: inv.PSK, Endpoint: inv.Endpoint, Secret: inv.Secret, SyncPort: inv.Port,
		Fresh: true, NAT: true, Enabled: true, MTU: inv.MTU}
	for _, a := range inv.Addrs {
		ad := netip.MustParseAddr(a).Unmap()
		l.Addrs = append(l.Addrs, netip.PrefixFrom(ad, ad.BitLen()))
	}
	for _, a := range inv.Peer {
		ad := netip.MustParseAddr(a).Unmap()
		l.PeerAddrs = append(l.PeerAddrs, netip.PrefixFrom(ad, ad.BitLen()))
	}
	l.Nets, _ = siteNetList(inv.Nets)
	// Der Tunnel selbst braucht Adressen, die hier frei sind; dasselbe Heimnetz an beiden Standorten geht nicht.
	hit := func(p netip.Prefix) (NetUse, bool) {
		for _, k := range known {
			if k.Prefix.IsValid() && k.Prefix.Overlaps(p) {
				return k, true
			}
		}
		return NetUse{}, false
	}
	home := m.Nets(ctx).Home
	for _, n := range l.Nets {
		k, bad := hit(n)
		if !bad {
			continue
		}
		for _, a := range l.PeerAddrs {
			if n.Contains(a.Addr()) {
				return l, &OverlapError{Net: n, With: k}
			}
		}
		if overlapsAny(n, home) {
			return l, &ClashError{Net: n, Direct: true}
		}
	}
	for _, a := range append(append([]netip.Prefix{}, l.Addrs...), l.PeerAddrs...) {
		if k, bad := hit(a); bad {
			return l, &OverlapError{Net: a, With: k}
		}
	}
	if l, err = m.st.SaveLink(ctx, l); err != nil {
		return l, err
	}
	m.Sync(ctx)
	m.wakeLinks()
	return l, nil
}

// SetLink schaltet eine Verbindung ein oder aus bzw. stellt NAT ins Heimnetz um (nil = bleibt).
func (m *Module) SetLink(ctx context.Context, uid string, enabled, nat *bool) (Link, error) {
	m.write.Lock()
	defer m.write.Unlock()
	l, err := m.st.Link(ctx, uid)
	if err != nil {
		return l, err
	}
	if enabled != nil {
		l.Enabled = *enabled
	}
	if nat != nil {
		l.NAT = *nat
	}
	if l, err = m.st.SaveLink(ctx, l); err != nil {
		return l, err
	}
	m.Sync(ctx)
	return l, nil
}

// DeleteLink trennt die Verbindung zu einem anderen Standort. Der Eintrag auf der Gegenseite bleibt dort stehen.
func (m *Module) DeleteLink(ctx context.Context, uid string) error {
	m.write.Lock()
	defer m.write.Unlock()
	if err := m.st.DeleteLink(ctx, uid); err != nil {
		return err
	}
	m.Sync(ctx)
	return nil
}

// ---------------------------------------------------------------- Ansicht

// DirectSite ist ein direkt verbundener Standort, von welcher Seite auch immer.
type DirectSite struct {
	UID       string
	Name      string
	Host      bool   // die Gegenstelle verbindet sich mit einem VPN-Server dieser Node (sonst: diese Node verbindet sich)
	Manual    bool   // Gegenstelle ohne Node64: Netze von Hand eingetragen
	Server    string // Name des VPN-Servers (Host)
	IfName    string
	Addr      string // Tunnel-Adresse der Gegenstelle
	Endpoint  string // wohin sich diese Node verbindet
	Enabled   bool
	Pending   bool // Einladung noch nicht eingeloest
	Expires   time.Time
	Expired   bool
	NAT       bool
	Connected bool
	Last      time.Time
	Synced    time.Time
	Error     string
	Nets      []SiteNet
	Client    bool   // Client-Verbindung aus einer eingefuegten Konfiguration (VPN-Client)
	Hide      bool   // eigene Netze im Tunnel hinter der Tunnel-Adresse (NAT)
	Transit   bool   // Verkehr zu anderen Client-Verbindungen mit diesem Schalter weiterleiten
	Self      string // eigene Adresse im Tunnel
	PeerKey   string // oeffentlicher Schluessel der Gegenstelle
	PublicKey string // eigener oeffentlicher Schluessel dieser Verbindung (den braucht die Gegenstelle)
	HasPSK    bool   // ein Preshared Key ist hinterlegt
	Keepalive int    // Sekunden, 0 = aus
	MTU       int
	SelfAddrs string  // eigene Adressen im Tunnel, wie gespeichert (fuer das Formular)
	Rx, Tx    int64   // Verkehr, seit die Schnittstelle steht
	Total     Traffic // dauerhafte Summe
}

// DirectSites liefert die direkt verbundenen Standorte mit Zustand.
func (m *Module) DirectSites(ctx context.Context) ([]DirectSite, error) {
	servers, devices, links, rated, err := m.direct(ctx)
	if err != nil {
		return nil, err
	}
	stats, _ := m.stats(ctx)
	now := m.now()
	byUID := map[string]Server{}
	for _, s := range servers {
		byUID[s.UID] = s
	}
	var out []DirectSite
	for _, d := range devices {
		if !d.IsSite() {
			continue
		}
		s := byUID[d.Server]
		a4, _ := s.DeviceAddrs(d)
		st := stats[s.IfName()][d.PublicKey]
		ds := DirectSite{UID: d.UID, Name: d.Name, Host: true, Manual: d.SyncHash == "", Server: s.Name, IfName: s.IfName(), Enabled: d.Enabled, Pending: d.Pending,
			Expires: d.Expires, Expired: d.Expired(now), NAT: s.NAT, Connected: s.Enabled && d.Active(now) && st.Connected(now), Last: st.LastHandshake, Synced: d.Synced, Nets: rated[d.UID]}
		if a4.IsValid() {
			ds.Addr = a4.Addr().String()
		}
		out = append(out, ds)
	}
	m.mu.Lock()
	last := m.last
	m.mu.Unlock()
	for _, l := range links {
		st := stats[l.IfName()][l.PeerKey]
		ds := DirectSite{UID: l.UID, Name: l.Name, IfName: l.IfName(), Endpoint: l.Endpoint, Enabled: l.Enabled, Pending: l.Fresh, NAT: l.NAT,
			Connected: l.Enabled && st.Connected(now), Last: st.LastHandshake, Synced: l.Synced, Error: l.Error, Nets: rated[l.UID]}
		ds.Client, ds.Hide, ds.PeerKey, ds.Rx, ds.Tx = l.IsClient(), l.Hide, l.PeerKey, st.Rx, st.Tx
		ds.Total, ds.Transit = m.trafficOf(trafLink(l.UID), st), l.Transit
		ds.PublicKey, _ = PublicKey(l.PrivateKey)
		ds.HasPSK, ds.Keepalive, ds.MTU = l.PSK != "", l.Keepalive, l.MTU
		var own []string
		for _, a := range l.Addrs {
			own = append(own, a.Addr().String())
		}
		ds.SelfAddrs = strings.Join(own, ", ")
		if l.IsClient() {
			ds.Pending = false // keine Einladung, kein Schluesseltausch
		}
		if len(l.Addrs) > 0 {
			ds.Self = l.Addrs[0].Addr().String()
		}
		if len(l.PeerAddrs) > 0 {
			ds.Addr = l.PeerAddrs[0].Addr().String()
		}
		if e := last.Links[l.IfName()]; e != nil {
			ds.Error = e.Error()
		}
		out = append(out, ds)
	}
	return out, nil
}

// ---------------------------------------------------------------- Abgleich: erreichbare Seite

// syncReq ist die Anfrage der Seite, die sich verbindet; syncResp die Antwort.
type syncReq struct {
	Name      string   `json:"name"`
	PublicKey string   `json:"public_key,omitempty"` // eigener Schluessel, der den aus der Einladung ersetzt
	Nets      []string `json:"nets"`
}

type syncResp struct {
	Name string   `json:"name"`
	Nets []string `json:"nets"`
	Key  string   `json:"key,omitempty"` // "switch": der neue Schluessel gilt gleich
}

// siteSync beantwortet den Abgleich eines Standorts an einem VPN-Server: remote ist seine Adresse im Tunnel, secret
// das Geheimnis aus der Einladung. Die gemeldeten Netze werden gespeichert und neu eingeordnet; beim ersten Mal
// uebernimmt die Node danach den eigenen Schluessel der Gegenstelle.
func (m *Module) siteSync(ctx context.Context, remote netip.Addr, secret string, req syncReq) (syncResp, error) {
	var resp syncResp
	nets, err := siteNetList(req.Nets)
	if err != nil {
		return resp, err
	}
	if req.PublicKey != "" && !ValidKey(req.PublicKey) {
		return resp, ErrKey
	}
	m.write.Lock()
	defer m.write.Unlock()
	servers, err := m.st.Servers(ctx)
	if err != nil {
		return resp, err
	}
	devices, err := m.st.Devices(ctx, "")
	if err != nil {
		return resp, err
	}
	sum, now := secretHash(secret), m.now()
	var site *Device
	for i, d := range devices {
		if !d.IsSite() || d.SyncHash == "" || subtle.ConstantTimeCompare([]byte(d.SyncHash), []byte(sum)) != 1 || !d.Active(now) {
			continue
		}
		for _, s := range servers {
			if s.UID != d.Server {
				continue
			}
			a4, a6 := s.DeviceAddrs(d)
			if (a4.IsValid() && a4.Addr() == remote) || (a6.IsValid() && a6.Addr() == remote) {
				site = &devices[i]
			}
		}
	}
	if site == nil {
		return resp, ErrSyncAuth
	}
	if err := m.st.SetSiteNets(ctx, site.UID, nets, now); err != nil {
		return resp, err
	}
	if joinPrefixes(nets) != joinPrefixes(site.Nets) {
		m.Sync(ctx)
	}
	if req.PublicKey != "" && req.PublicKey != site.PublicKey && site.Pending {
		// erst antworten, dann umstellen: die Antwort laeuft noch ueber den Schluessel aus der Einladung
		uid, pub := site.UID, req.PublicKey
		m.after(keySwitchDelay, func() {
			m.write.Lock()
			defer m.write.Unlock()
			c := context.Background()
			if err := m.st.SetSiteKey(c, uid, pub); err != nil {
				m.log.Warn("site key not replaced", "err", err)
				return
			}
			m.log.Info("site connected with its own key", "site", uid)
			m.Sync(c)
		})
		resp.Key = "switch"
	}
	resp.Name, resp.Nets = m.siteName(ctx), prefixStringsOf(offerNets(m.Nets(ctx), servers))
	return resp, nil
}

// ---------------------------------------------------------------- Abgleich: Seite, die sich verbindet

// wakeLinks stoesst den Abgleich gleich an (nach dem Einfuegen einer Einladung).
func (m *Module) wakeLinks() {
	select {
	case m.linkWake <- struct{}{}:
	default:
	}
}

// linkSyncAll gleicht alle Verbindungen mit ihren Gegenstellen ab; true = alle haben geantwortet.
func (m *Module) linkSyncAll(ctx context.Context) bool {
	links, err := m.st.Links(ctx)
	if err != nil {
		return false
	}
	ok := true
	for _, l := range links {
		if l.Enabled && !l.IsClient() && !m.linkSync(ctx, l) { // Client-Verbindungen aus einer Konfiguration gleichen nichts ab
			ok = false
		}
	}
	return ok
}

// linkSync fragt bei der Gegenstelle an: meldet die eigenen Netze, holt ihre - und ersetzt beim ersten Mal den
// Schluessel aus der Einladung durch einen eigenen.
func (m *Module) linkSync(ctx context.Context, l Link) bool {
	servers, err := m.st.Servers(ctx)
	if err != nil {
		return false
	}
	req := syncReq{Name: m.siteName(ctx), Nets: prefixStringsOf(offerNets(m.Nets(ctx), servers))}
	save := func(l Link) bool {
		m.write.Lock()
		defer m.write.Unlock()
		cur, err := m.st.Link(ctx, l.UID)
		if err != nil { // inzwischen geloescht
			return false
		}
		l.Enabled, l.NAT = cur.Enabled, cur.NAT // was inzwischen in der Oberflaeche umgestellt wurde, bleibt
		if _, err := m.st.SaveLink(ctx, l); err != nil {
			m.log.Error("site link not saved", "err", err)
			return false
		}
		m.Sync(ctx)
		return true
	}
	if l.Fresh {
		if l.NextKey == "" {
			if l.NextKey, err = NewPrivateKey(); err != nil || !save(l) {
				return false
			}
		}
		req.PublicKey, _ = PublicKey(l.NextKey)
	}
	resp, err := m.s2sDo(ctx, l, req)
	if err != nil && l.Fresh {
		// Vielleicht hat die Gegenstelle den neuen Schluessel schon uebernommen und nur die Antwort ging verloren:
		// einmal mit dem neuen versuchen, sonst zurueck zum alten.
		probe := l
		probe.PrivateKey, probe.NextKey, probe.Fresh = l.NextKey, "", false
		if save(probe) {
			m.pause(keySwitchDelay)
			if r2, e2 := m.s2sDo(ctx, probe, syncReq{Name: req.Name, Nets: req.Nets}); e2 == nil {
				l, resp, err = probe, r2, nil
			} else if !save(l) {
				return false
			}
		}
	}
	if err != nil {
		if l.Error != err.Error() {
			m.log.Warn("site sync failed", "site", l.Name, "err", err)
			l.Error = err.Error()
			save(l)
		}
		return false
	}
	if l.Fresh && resp.Key == "switch" {
		m.pause(keySwitchDelay + time.Second) // die Gegenstelle stellt kurz nach ihrer Antwort um
		l.PrivateKey, l.NextKey, l.Fresh = l.NextKey, "", false
	}
	nets, err := siteNetList(resp.Nets)
	if err != nil {
		nets = l.Nets
	}
	l.Nets, l.Synced, l.Error = nets, m.now().UTC(), ""
	return save(l)
}
