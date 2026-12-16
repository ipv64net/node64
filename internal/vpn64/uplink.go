package vpn64

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ipv64net/node64/internal/ipv64api"
)

// Hybrid (Teil C): die Cloud-Verbindung. Node64 wird Peer an einem VPN Gateway des Cloud Router 64, meldet Heimnetze
// und VPN-Netze als Routen und laesst Verkehr von dort ins Heimnetz - gefiltert. Der Tunnel wird von innen aufgebaut
// und geht deshalb auch hinter DS-Lite und CGNAT ohne Portweiterleitung. Der Cloud Router bleibt, wie er ist: Schluessel
// erzeugt er, Node64 holt die fertige Konfiguration ab und nutzt genau sie.

// UplinkIface ist die Schnittstelle der Cloud-Verbindung im Kernel.
const UplinkIface = "n64cr0"

// UplinkName: so heisst der Peer dieser Node am Cloud Router (mit dem Namen der Node dahinter).
const UplinkName = "Node64"

// uplinkKeepalive: die Verbindung wird von innen offen gehalten.
const uplinkKeepalive = 25

// ErrNoUplink: es gibt keine Cloud-Verbindung.
var ErrNoUplink = errors.New("vpn64: no cloud connection")

// ErrUplinkExists: es gibt schon eine Cloud-Verbindung.
var ErrUplinkExists = errors.New("vpn64: cloud connection already exists")

// ErrConfig: die Konfiguration vom Cloud Router ist nicht lesbar.
var ErrConfig = errors.New("vpn64: wireguard configuration not readable")

// WGConf ist eine WireGuard-Konfiguration fuer einen Client, wie der Cloud Router sie liefert.
type WGConf struct {
	PrivateKey string
	Addrs      []netip.Prefix
	DNS        []netip.Addr
	PeerKey    string
	PSK        string
	Endpoint   string // host:port
	Allowed    []netip.Prefix
	Keepalive  int
	IfaceMTU   int // MTU aus [Interface], 0 = keine Angabe
}

// ParseWGConf liest eine Client-Konfiguration ([Interface] und genau ein [Peer]). Listen mit oder ohne Leerzeichen.
func ParseWGConf(conf string) (WGConf, error) {
	var c WGConf
	sec, peers := "", 0
	list := func(v string) []string {
		return strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
	}
	for _, line := range strings.Split(conf, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			sec = strings.ToLower(strings.Trim(line, "[] "))
			if sec == "peer" {
				peers++
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return c, ErrConfig
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch sec + "." + k {
		case "interface.privatekey":
			c.PrivateKey = v
		case "interface.address":
			for _, a := range list(v) {
				p, err := netip.ParsePrefix(a)
				if err != nil {
					addr, aerr := netip.ParseAddr(a)
					if aerr != nil {
						return c, ErrConfig
					}
					p = netip.PrefixFrom(addr, addr.BitLen())
				}
				c.Addrs = append(c.Addrs, p)
			}
		case "interface.dns":
			for _, a := range list(v) {
				if addr, err := netip.ParseAddr(a); err == nil {
					c.DNS = append(c.DNS, addr)
				}
			}
		case "peer.publickey":
			c.PeerKey = v
		case "peer.presharedkey":
			c.PSK = v
		case "peer.endpoint":
			c.Endpoint = v
		case "peer.allowedips":
			for _, a := range list(v) {
				p, err := netip.ParsePrefix(a)
				if err != nil {
					return c, ErrConfig
				}
				c.Allowed = append(c.Allowed, p.Masked())
			}
		case "peer.persistentkeepalive":
			c.Keepalive, _ = strconv.Atoi(v)
		case "interface.mtu":
			c.IfaceMTU, _ = strconv.Atoi(v)
		}
	}
	if peers != 1 || !ValidKey(c.PrivateKey) || !ValidKey(c.PeerKey) || (c.PSK != "" && !ValidKey(c.PSK)) || len(c.Addrs) == 0 || c.Endpoint == "" {
		return c, ErrConfig
	}
	if _, port, ok := strings.Cut(c.Endpoint[strings.LastIndex(c.Endpoint, "]")+1:], ":"); !ok || port == "" {
		return c, ErrConfig
	}
	return c, nil
}

// Uplink ist die Cloud-Verbindung fuer den Kernel: ein WireGuard-Client mit genau einer Gegenstelle. Fuer Allowed legt
// der Kernel Routen ueber die Schnittstelle an.
type Uplink struct {
	WGConf
	MTU   int
	Iface string // Schnittstelle; leer = Cloud-Verbindung (n64cr0)
}

// IfName ist der Name der Schnittstelle im Kernel.
func (u Uplink) IfName() string {
	if u.Iface == "" {
		return UplinkIface
	}
	return u.Iface
}

// UplinkRules: was die Regeln ueber die Cloud-Verbindung wissen muessen.
type UplinkRules struct {
	Gateways []netip.Addr   // Adressen des Gateways selbst: so kommt Verkehr aus dem Internet ueber ein Portmapping an
	Senders  []netip.Prefix // erlaubte Absender: Netz des Gateways und die angenommenen Netze anderer Standorte
	NAT      bool           // ins Heimnetz mit der Adresse der Node
	Devices  []CloudDev     // eigene Geraete mit einem Peer am Gateway: fuer sie gilt ihre Auswahl
	Hidden   []netip.Prefix // eigene Netze, die am Cloud Router nicht gemeldet sind: von dort mit der Tunnel-Adresse hinaus (NAT)
	Portmap  bool           // Verkehr ueber ein Portmapping des CloudRouters (Absender = Adresse des Gateways) durchlassen
	Transit  []TransitTo    // andere Client-Verbindungen, zu deren Netzen Verkehr weitergeleitet wird (transit.go)
	Extra    []netip.Prefix // von Hand gemeldete Netze: auch dorthin darf Verkehr aus der Cloud-Verbindung
	Iface    string         // Schnittstelle; leer = Cloud-Verbindung (n64cr0)
}

// UplinkRow ist die gespeicherte Cloud-Verbindung.
type UplinkRow struct {
	Router   string
	Gateway  string
	Peer     string
	GW4, GW6 string // Adresse des Gateways im Tunnel (CIDR)
	NAT      bool
	MTU      int
	Config   string // Konfiguration vom Cloud Router (Klartext; in der Datenbank verschluesselt)
	ConfigAt time.Time
	Created  time.Time
}

// Kernel leitet aus der gespeicherten Verbindung ab, was Kernel und Regeln brauchen.
func (u UplinkRow) Kernel() (*Uplink, *UplinkRules, error) {
	c, err := ParseWGConf(u.Config)
	if err != nil {
		return nil, nil, err
	}
	if c.Keepalive == 0 {
		c.Keepalive = uplinkKeepalive
	}
	mtu := u.MTU
	if mtu == 0 {
		mtu = DefaultMTU
	}
	r := &UplinkRules{Senders: c.Allowed, NAT: u.NAT}
	for _, g := range []string{u.GW4, u.GW6} {
		if a, ok := addrOf(g); ok {
			r.Gateways = append(r.Gateways, a)
		}
	}
	return &Uplink{WGConf: c, MTU: mtu}, r, nil
}

// ---------------------------------------------------------------- Datenhaltung

// Uplink liefert die Cloud-Verbindung (ok = es gibt eine).
func (s *Store) Uplink(ctx context.Context) (UplinkRow, bool, error) {
	var u UplinkRow
	var nat int
	var conf string
	var at, created int64
	err := s.core.Reader().QueryRowContext(ctx, `SELECT router, gateway, peer, gw4, gw6, nat, mtu, config, config_at, created FROM vpn64_uplinks WHERE id = 1`).
		Scan(&u.Router, &u.Gateway, &u.Peer, &u.GW4, &u.GW6, &nat, &u.MTU, &conf, &at, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return u, false, nil
	}
	if err != nil {
		return u, false, err
	}
	if u.Config, err = s.open(conf); err != nil {
		return u, false, err
	}
	u.NAT, u.ConfigAt, u.Created = nat == 1, fromUnix(at), fromUnix(created)
	return u, true, nil
}

// SaveUplink speichert die Cloud-Verbindung (legt sie an oder ersetzt sie).
func (s *Store) SaveUplink(ctx context.Context, u UplinkRow) error {
	if u.Created.IsZero() {
		u.Created = s.now().UTC()
	}
	_, err := s.core.Writer().ExecContext(ctx, `INSERT INTO vpn64_uplinks (id, router, gateway, peer, gw4, gw6, nat, mtu, config, config_at, created) VALUES (1,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET router = excluded.router, gateway = excluded.gateway, peer = excluded.peer, gw4 = excluded.gw4, gw6 = excluded.gw6, nat = excluded.nat,
		mtu = excluded.mtu, config = excluded.config, config_at = excluded.config_at`,
		u.Router, u.Gateway, u.Peer, u.GW4, u.GW6, b2i(u.NAT), u.MTU, s.seal(u.Config), toUnix(u.ConfigAt), toUnix(u.Created))
	return err
}

// DeleteUplink vergisst die Cloud-Verbindung.
func (s *Store) DeleteUplink(ctx context.Context) error {
	_, err := s.core.Writer().ExecContext(ctx, `DELETE FROM vpn64_uplinks WHERE id = 1`)
	return err
}

// ---------------------------------------------------------------- Rechenlogik

// SkippedNet ist ein Netz, das Node64 nicht meldet bzw. nicht annimmt, mit dem Grund (Schluessel fuer die Oberflaeche).
type SkippedNet struct {
	Prefix netip.Prefix
	Why    string // gateway (ueberschneidet das Netz des Gateways), own (gehoert dieser Node), public, default
}

// UplinkWant: was am Cloud Router fuer diese Node stehen soll.
type UplinkWant struct {
	Routes   []netip.Prefix // melden: Heimnetze (auch das wechselnde IPv6-Praefix) und die VPN-Netze der laufenden Server
	Allowed  []netip.Prefix // AllowedIPs des eigenen Peers: Netz des Gateways und angenommene Netze anderer Standorte
	Unsent   []SkippedNet   // eigene Netze, die nicht gemeldet werden
	Rejected []SkippedNet   // fremde Netze, die nicht angenommen werden
}

func sortPrefixes(ps []netip.Prefix) {
	sort.Slice(ps, func(i, j int) bool {
		a, b := ps[i], ps[j]
		if a.Addr().Is4() != b.Addr().Is4() {
			return a.Addr().Is4()
		}
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c < 0
		}
		return a.Bits() < b.Bits()
	})
}

func overlapsAny(p netip.Prefix, list []netip.Prefix) bool {
	for _, x := range list {
		if x.IsValid() && x.Overlaps(p) {
			return true
		}
	}
	return false
}

// SiteSel: welche fremden Netze diese Node annimmt. Vorgabe ist "alle Standorte"; einzelne lassen sich abwaehlen, und
// Netze, die Node64 nicht von sich aus annimmt (oeffentliche Adressen), lassen sich ausdruecklich bestaetigen.
type SiteSel struct {
	Off      map[string]bool       // abgewaehlte Standorte (Kennung des Peers)
	OffNet   map[netip.Prefix]bool // einzeln abgewaehlte Netze (lokale Route aus)
	OK       map[netip.Prefix]bool // ausdruecklich bestaetigte Netze
	Manual   []netip.Prefix        // von Hand gesetzte lokale Routen: Netze, die diese Node in die Cloud-Verbindung schickt
	Announce []netip.Prefix        // von Hand gemeldete Netze: Routen am CloudRouter zum Peer dieser Node, ueber Heimnetze und VPN-Netze hinaus
	Behind   []netip.Prefix        // Netze hinter Geraeten an den VPN-Servern (Routen zu einem Geraet): meldet die Node von selbst (wantSel)
}

// classifyNet ordnet ein fremdes Netz ein: "" = wird angenommen, sonst der Grund der Ablehnung. own sind alle Netze,
// die dieser Node gehoeren; gwNets die Netze der Gateways (liegen ohnehin im Tunnel).
func classifyNet(p netip.Prefix, own, gwNets []netip.Prefix, sel SiteSel) string {
	switch {
	case p.Bits() == 0:
		return "default"
	case overlapsAny(p, own):
		return "own"
	case overlapsAny(p, gwNets):
		return "gateway"
	case !p.Addr().IsPrivate() && !sel.OK[p]:
		return "public"
	}
	return ""
}

// ownNets: alle Netze, die dieser Node gehoeren (Heimnetze, Praefix, VPN-Netze aller Server, alles an ihren Schnittstellen).
func ownNets(nets HostNets, servers []Server) []netip.Prefix {
	own := append(append([]netip.Prefix{}, nets.Home...), nets.Global6...)
	for _, s := range servers {
		own = append(own, s.Net4, s.Net6)
	}
	for _, u := range nets.Local {
		own = append(own, u.Prefix)
	}
	return own
}

// routerNets: die Netze aller Gateways eines Cloud Routers; mine sind die des Gateways, an dem diese Node haengt.
func routerNets(r *CloudRouter, gateway string) (all, mine []netip.Prefix) {
	for _, g := range r.Gateways {
		for _, n := range []string{g.IPv4, g.IPv6} {
			if p, err := netip.ParsePrefix(n); err == nil {
				all = append(all, p.Masked())
				if g.ID == gateway {
					mine = append(mine, p.Masked())
				}
			}
		}
	}
	return all, mine
}

// WantUplink rechnet aus, was diese Node am Cloud Router melden soll und welche fremden Netze sie annimmt. Gemeldete
// Netze anderer werden nie blind uebernommen: automatisch gilt nur ein privates Netz (RFC 1918, ULA), das sich mit
// nichts Eigenem ueberschneidet - sonst koennte eine Gegenstelle Verkehr an sich ziehen (z. B. den zu einem DNS-Server).
// Ein eigenes Netz, das ein anderer Standort schon meldet (zwei Mal 192.168.178.0/24), meldet diese Node nicht.
func WantUplink(nets HostNets, servers []Server, r *CloudRouter, gateway, self string, sel ...SiteSel) UplinkWant {
	var w UplinkWant
	var pick SiteSel
	if len(sel) > 0 {
		pick = sel[0]
	}
	gwNets, mine := routerNets(r, gateway)
	w.Allowed = append(w.Allowed, mine...)
	var others []netip.Prefix            // was andere Peers schon melden
	announced := map[netip.Prefix]bool{} // was diese Node schon meldet: bleibt, auch wenn spaeter ein anderer dasselbe meldet
	for _, rt := range r.Routes {
		p, err := netip.ParsePrefix(rt.Destination)
		if err != nil || rt.System || rt.Peer == "" || rt.State == ipv64api.CRDeleting || p.Bits() == 0 {
			continue
		}
		if self != "" && rt.Peer == self {
			announced[p.Masked()] = true
		} else {
			others = append(others, p.Masked())
		}
	}
	seen := map[netip.Prefix]bool{}
	add := func(p netip.Prefix) {
		if !p.IsValid() || seen[p.Masked()] {
			return
		}
		p = p.Masked()
		seen[p] = true
		switch {
		case overlapsAny(p, gwNets):
			w.Unsent = append(w.Unsent, SkippedNet{p, "gateway"})
		case !announced[p] && overlapsAny(p, others):
			w.Unsent = append(w.Unsent, SkippedNet{p, "taken"})
		default:
			w.Routes = append(w.Routes, p)
		}
	}
	for _, p := range nets.Home {
		add(p)
	}
	for _, p := range nets.Global6 {
		add(p)
	}
	for _, s := range servers {
		if s.Enabled {
			add(s.Net4)
			add(s.Net6)
		}
	}
	behind := append(append([]netip.Prefix{}, pick.Behind...), pick.Announce...) // hinter Geraeten und von Hand gemeldet
	for _, p := range behind {
		add(p)
	}
	own := ownNets(nets, servers)
	for _, p := range behind { // gilt als eigenes Netz - aber nur, wenn es auch gemeldet wird
		for _, q := range w.Routes {
			if q == p.Masked() {
				own = append(own, q)
			}
		}
	}
	taken := map[netip.Prefix]bool{}
	inTunnel := append([]netip.Prefix{}, mine...) // Netze von Gateways, die in die Cloud-Verbindung gehen
	for _, g := range otherGateways(r, gateway, own, pick) {
		switch g.State {
		case LocalOn:
			w.Allowed, inTunnel = append(w.Allowed, g.Net), append(inTunnel, g.Net)
		case LocalConfirm, LocalRejected:
			w.Rejected = append(w.Rejected, SkippedNet{g.Net, g.Why})
		}
	}
	for _, rt := range r.Routes {
		if rt.System || rt.Disabled || rt.Peer == self || rt.Peer == "" || rt.State == ipv64api.CRDeleting || pick.Off[rt.Peer] {
			continue
		}
		p, err := netip.ParsePrefix(rt.Destination)
		if err != nil || taken[p.Masked()] || pick.OffNet[p.Masked()] {
			continue
		}
		p = p.Masked()
		taken[p] = true
		switch why := classifyNet(p, own, gwNets, pick); why {
		case "":
			w.Allowed = append(w.Allowed, p)
		case "gateway": // liegt schon im Netz eines Gateways
		default:
			w.Rejected = append(w.Rejected, SkippedNet{p, why})
		}
	}
	// von Hand gesetzte lokale Routen: ausdruecklich gewollt, deshalb auch oeffentliche Netze - nie aber die
	// Standardroute oder ein Netz dieser Node
	for _, p := range pick.Manual {
		p = p.Masked()
		if !p.IsValid() || taken[p] || containsPrefix(gwNets, p) { // genau das Netz eines Gateways: oben schon eingeordnet
			continue
		}
		taken[p] = true
		switch {
		case p.Bits() == 0:
			w.Rejected = append(w.Rejected, SkippedNet{p, "default"})
		case overlapsAny(p, own):
			w.Rejected = append(w.Rejected, SkippedNet{p, "own"})
		case withinAny(p, inTunnel): // liegt schon im Netz eines Gateways
		default:
			w.Allowed = append(w.Allowed, p)
		}
	}
	sortPrefixes(w.Routes)
	sortPrefixes(w.Allowed)
	return w
}

// ---------------------------------------------------------------- Dienst

// UplinkStatus ist die Cloud-Verbindung mit ihrem Zustand.
type UplinkStatus struct {
	UplinkRow
	Conf      WGConf // ohne Schluessel
	Running   bool   // Schnittstelle steht
	Error     string
	Stat      PeerStat
	Total     Traffic // dauerhafte Summe, auch ueber Trennen und neu Verbinden
	Connected bool
	Routes    []netip.Prefix // was gemeldet sein soll
	Unsent    []SkippedNet
	Rejected  []SkippedNet
	Missing   []netip.Prefix // soll gemeldet sein, steht aber (noch) nicht am Cloud Router
	Lost      bool           // Cloud Router, Gateway oder Peer gibt es bei ipv64 nicht mehr
}

// Uplink liefert die Cloud-Verbindung mit Zustand aus dem Kernel und - soweit zuletzt gelesen - vom Cloud Router.
func (m *Module) Uplink(ctx context.Context) (UplinkStatus, bool, error) {
	row, ok, err := m.st.Uplink(ctx)
	if err != nil || !ok {
		return UplinkStatus{}, false, err
	}
	st := UplinkStatus{UplinkRow: row}
	st.Config = ""
	if c, err := ParseWGConf(row.Config); err == nil {
		c.PrivateKey, c.PSK = "", ""
		st.Conf = c
	} else {
		st.Error = err.Error()
	}
	m.mu.Lock()
	last, running := m.last, m.running
	m.mu.Unlock()
	switch {
	case last.Uplink != nil:
		st.Error = last.Uplink.Error()
	case running && last.UplinkUp:
		st.Running = true
	}
	if stats, err := m.stats(ctx); err == nil {
		st.Stat = stats[UplinkIface][st.Conf.PeerKey]
		st.Connected = st.Running && st.Stat.Connected(m.now())
	}
	st.Total = m.trafficOf(trafUp, st.Stat)
	if cs := m.CloudPeek(ctx); cs != nil && cs.Err == "" {
		r := cs.Router(row.Router)
		if _, _, p := cs.Peer(row.Peer); r == nil || p == nil {
			st.Lost = true
		} else {
			servers, _ := m.st.Servers(ctx)
			w := WantUplink(m.Nets(ctx), servers, r, row.Gateway, row.Peer, m.wantSel(ctx))
			st.Routes, st.Unsent, st.Rejected = w.Routes, w.Unsent, w.Rejected
			st.Missing = missingRoutes(r, row.Peer, w.Routes)
		}
	}
	return st, true, nil
}

// missingRoutes: gewuenschte Netze, zu denen es (noch) keine eingeschaltete Route zum eigenen Peer gibt.
func missingRoutes(r *CloudRouter, self string, want []netip.Prefix) []netip.Prefix {
	have := map[netip.Prefix]bool{}
	for _, rt := range r.Routes {
		if p, err := netip.ParsePrefix(rt.Destination); err == nil && rt.Peer == self && !rt.Disabled && rt.State != ipv64api.CRDeleting {
			have[p.Masked()] = true
		}
	}
	var out []netip.Prefix
	for _, p := range want {
		if !have[p] {
			out = append(out, p)
		}
	}
	return out
}

// UplinkInput: womit die Node sich verbindet. Entweder ein neuer Cloud Router (Name) oder ein vorhandenes Gateway.
type UplinkInput struct {
	NewRouter string // Name eines neuen Cloud Routers (dessen mitgelieferten Peer nimmt Node64 als seinen)
	Gateway   string // sonst: Kennung eines vorhandenen Gateways (dort legt Node64 einen Peer an)
	Peer      string // oder: Kennung eines vorhandenen Peers - "dieser Peer ist diese Node" (Node64 uebernimmt ihn)
	NodeName  string // Name der Node fuer den Peer am Cloud Router
}

// UplinkPreview: was das Verbinden anlegt und was es bedeutet.
type UplinkPreview struct {
	NewRouter bool
	NewPeer   bool
	Peers     []ipv64api.CRPeer // Peers, die es am Gateway schon gibt: sie erreichen danach das Heimnetz
	Want      UplinkWant
}

func uplinkPeerName(node string) string {
	node = strings.TrimSpace(node)
	if node == "" {
		return UplinkName
	}
	if n := UplinkName + " " + node; len(n) <= 100 {
		return n
	}
	return UplinkName
}

// uplinkCheck prueft, ob sich diese Node so verbinden kann, und liefert die Vorschau.
func (m *Module) uplinkCheck(ctx context.Context, in UplinkInput) (*CloudState, UplinkPreview, error) {
	var pv UplinkPreview
	if _, ok, err := m.st.Uplink(ctx); err != nil {
		return nil, pv, err
	} else if ok {
		return nil, pv, ErrUplinkExists
	}
	s, err := m.linked(ctx, true)
	if err != nil {
		return nil, pv, err
	}
	servers, err := m.st.Servers(ctx)
	if err != nil {
		return nil, pv, err
	}
	if in.Peer != "" { // einen vorhandenen Peer uebernehmen
		r, g, p := s.Peer(in.Peer)
		if p == nil {
			return nil, pv, ErrCloudUnknown
		}
		if devices, err := m.st.Devices(ctx, ""); err != nil {
			return nil, pv, err
		} else {
			for _, d := range devices {
				if d.CloudPeer == in.Peer { // gehoert einem Geraet dieser Node
					return nil, pv, ErrCloudUnknown
				}
			}
		}
		pv.Peers = g.Peers
		pv.Want = WantUplink(m.Nets(ctx), servers, r, g.ID, in.Peer, m.wantSel(ctx))
		return s, pv, uplinkClash(m.Nets(ctx), pv.Want)
	}
	if in.Gateway == "" {
		if _, err := cleanName(in.NewRouter); err != nil {
			return nil, pv, err
		}
		for what, c := range map[string]ipv64api.CRCount{"routers": s.Account.Routers, "gateways": s.Account.Gateways, "peers": s.Account.Peers} {
			if c.Full() {
				return nil, pv, &LimitError{what, c.Limit}
			}
		}
		pv.NewRouter = true
		// ein neuer Cloud Router bringt 10.7.0.1/24 und fd64::1/64 mit: damit schon einmal rechnen
		pv.Want = WantUplink(m.Nets(ctx), servers, &CloudRouter{Gateways: []CloudGateway{{CRGateway: ipv64api.CRGateway{ID: "new", IPv4: "10.7.0.1/24", IPv6: "fd64::1/64"}}}}, "new", "", SiteSel{Behind: m.behindNets(ctx)})
		return s, pv, nil
	}
	r, g := s.Gateway(in.Gateway)
	if g == nil {
		return nil, pv, ErrCloudUnknown
	}
	if s.Account.Peers.Full() {
		return nil, pv, &LimitError{"peers", s.Account.Peers.Limit}
	}
	pv.NewPeer, pv.Peers = true, g.Peers
	pv.Want = WantUplink(m.Nets(ctx), servers, r, g.ID, "", m.wantSel(ctx))
	return s, pv, uplinkClash(m.Nets(ctx), pv.Want)
}

// uplinkClash: gleiches Heimnetz an zwei Seiten - nicht einrichten, an einer muss das Heimnetz umgestellt werden.
func uplinkClash(nets HostNets, w UplinkWant) error {
	home := map[netip.Prefix]bool{}
	for _, p := range nets.Home {
		home[p.Masked()] = true
	}
	for _, u := range w.Unsent {
		if u.Why == "taken" && home[u.Prefix] {
			return &ClashError{Net: u.Prefix}
		}
	}
	return nil
}

// UplinkPlan zeigt, was das Verbinden anlegen wuerde.
func (m *Module) UplinkPlan(ctx context.Context, in UplinkInput) (UplinkPreview, error) {
	_, pv, err := m.uplinkCheck(ctx, in)
	return pv, err
}

// UplinkConnect verbindet diese Node mit dem Cloud Router - als ein Auftrag: Peer bereitstellen, einstellen, Netze
// melden und AllowedIPs setzen, Konfiguration abholen und die Verbindung starten.
func (m *Module) UplinkConnect(ctx context.Context, actor string, in UplinkInput) (Job, error) {
	if _, _, err := m.uplinkCheck(ctx, in); err != nil {
		return Job{}, err
	}
	name := uplinkPeerName(in.NodeName)
	patch := []string{"peer", "$peer", "name", name, "s2s", "1", "keepalive", keepaliveText(uplinkKeepalive), "dns", ""}
	var steps []Step
	if in.Peer != "" { // vorhandenen Peer uebernehmen: sein Name bleibt, er laeuft (wieder) und wird zum Peer der Node
		r, g, p := m.Cloud(ctx, false).Peer(in.Peer)
		if p == nil {
			return Job{}, ErrCloudUnknown
		}
		steps = []Step{step("peer.patch", "peer", in.Peer, "s2s", "1", "keepalive", keepaliveText(uplinkKeepalive), "dns", "", "disabled", "0"),
			step("uplink.sync", "router", r.ID, "gateway", g.ID, "peer", in.Peer), step("uplink.config", "router", r.ID, "gateway", g.ID, "peer", in.Peer)}
		return m.enqueue(ctx, actor, "uplink_connect", p.Name, steps...)
	}
	if in.Gateway == "" {
		router, _ := cleanName(in.NewRouter)
		steps = []Step{step("router.create", "name", router), step("peer.patch", patch...),
			step("uplink.sync", "router", "$router", "gateway", "$gateway", "peer", "$peer"), step("uplink.config", "router", "$router", "gateway", "$gateway", "peer", "$peer")}
	} else {
		s := m.Cloud(ctx, false)
		r, _ := s.Gateway(in.Gateway)
		steps = []Step{step("peer.create", "gateway", in.Gateway, "name", name), step("peer.patch", patch...),
			step("uplink.sync", "router", r.ID, "gateway", in.Gateway, "peer", "$peer"), step("uplink.config", "router", r.ID, "gateway", in.Gateway, "peer", "$peer")}
	}
	return m.enqueue(ctx, actor, "uplink_connect", name, steps...)
}

// UplinkDisconnect trennt die Cloud-Verbindung: lokal sofort, danach verschwinden die gemeldeten Routen und der Peer
// dieser Node am Cloud Router. Der Cloud Router selbst bleibt.
func (m *Module) UplinkDisconnect(ctx context.Context, actor string) (Job, error) {
	row, ok, err := m.st.Uplink(ctx)
	if err != nil {
		return Job{}, err
	}
	if !ok {
		return Job{}, ErrNoUplink
	}
	// Geraete mit einem Peer am Gateway: ihr Cloud-Profil geht mit, sie bleiben mit dem direkten Weg
	steps := []Step{step("uplink.forget"), step("uplink.unroute", "router", row.Router, "peer", row.Peer)}
	devices, err := m.st.Devices(ctx, "")
	if err != nil {
		return Job{}, err
	}
	for _, d := range devices {
		if d.CloudPeer != "" || d.ViaCloud() {
			steps = append(steps, step("device.cloud", "device", d.UID, "peer", "", "way", WayDirect))
		}
		if d.CloudPeer != "" {
			steps = append(steps, step("peer.delete", "peer", d.CloudPeer))
		}
	}
	return m.enqueue(ctx, actor, "uplink_disconnect", UplinkName, append(steps, step("peer.delete", "peer", row.Peer))...)
}

// UplinkSetNAT schaltet NAT ins Heimnetz fuer Verkehr aus der Cloud-Verbindung.
// setUplinkPortmap: Portmapping des CloudRouters zu dieser Node durchlassen ("1" = an).
const setUplinkPortmap = "vpn64.uplink_portmap"

// UplinkPortmap: laesst Node64 Verkehr durch, den der CloudRouter ueber ein Portmapping schickt?
func (m *Module) UplinkPortmap(ctx context.Context) bool {
	return m.core.SettingOr(ctx, setUplinkPortmap, "") == "1"
}

// UplinkSetPortmap schaltet das Durchlassen von Portmappings des CloudRouters. Solcher Verkehr kommt aus dem Internet
// und traegt die Adresse des Gateways als Absender; ohne den Schalter verwirft Node64 ihn.
func (m *Module) UplinkSetPortmap(ctx context.Context, on bool) error {
	if _, ok, err := m.st.Uplink(ctx); err != nil {
		return err
	} else if !ok {
		return ErrNoUplink
	}
	var err error
	if on {
		err = m.core.SetSetting(ctx, setUplinkPortmap, "1")
	} else {
		err = m.core.DeleteSetting(ctx, setUplinkPortmap)
	}
	if err != nil {
		return err
	}
	m.Sync(ctx)
	return nil
}

func (m *Module) UplinkSetNAT(ctx context.Context, on bool) error {
	row, ok, err := m.st.Uplink(ctx)
	if err != nil {
		return err
	}
	if !ok {
		return ErrNoUplink
	}
	row.NAT = on
	if err := m.st.SaveUplink(ctx, row); err != nil {
		return err
	}
	m.Sync(ctx)
	return nil
}

// enqueueDrift legt einen Auftrag aus dem Abgleich an - aber nur, wenn seit dessen Beginn (before: juengster Auftrag) kein
// anderer dazukam. Der Abgleich liest bei ipv64 und kann dafuer einige Sekunden brauchen; wer inzwischen trennt oder
// etwas aendert, hat den gelesenen Stand ueberholt. Der naechste Abgleich rechnet dann neu.
func (m *Module) enqueueDrift(ctx context.Context, before int64, kind, subject string, steps ...Step) error {
	m.driftMu.Lock()
	defer m.driftMu.Unlock()
	if last, err := m.st.LastJob(ctx); err != nil || last != before {
		return err
	}
	_, err := m.enqueue(ctx, "", kind, subject, steps...)
	return err
}

// uplinkDrift prueft, ob am Cloud Router fuer diese Node etwas nachzuziehen ist (neues Heimnetz, neues IPv6-Praefix,
// neuer VPN-Server, neuer Standort), und reiht dann einen Auftrag ein. Laeuft regelmaessig; nie neben einem anderen Auftrag.
func (m *Module) uplinkDrift(ctx context.Context) {
	row, ok, err := m.st.Uplink(ctx)
	if err != nil || !ok {
		return
	}
	before, err := m.st.LastJob(ctx)
	if err != nil {
		return
	}
	if _, busy, _ := m.st.NextJob(ctx); busy {
		return
	}
	// ein stehender Abgleich wird nicht doppelt angelegt
	if jobs, err := m.st.Jobs(ctx, jobsKeep); err == nil {
		for _, j := range jobs {
			if j.Kind == "uplink_sync" && j.State == JobFailed {
				return
			}
		}
	}
	s := m.Cloud(ctx, false)
	if !s.Linked || s.Err != "" {
		return
	}
	r := s.Router(row.Router)
	if r == nil {
		return // gibt es nicht mehr: zeigt die Oberflaeche (Lost)
	}
	if m.rememberGateways(ctx, r, row.Gateway) {
		m.Sync(ctx) // Regeln
	}
	key, c := m.cloudKey(ctx)
	p, err := c.Peer(ctx, key, row.Peer)
	if err != nil {
		return
	}
	servers, err := m.st.Servers(ctx)
	if err != nil {
		return
	}
	w := WantUplink(m.Nets(ctx), servers, r, row.Gateway, row.Peer, m.wantSel(ctx))
	var have []netip.Prefix
	for _, n := range p.AllowedIPs {
		if x, err := netip.ParsePrefix(n.Network); err == nil {
			have = append(have, x.Masked())
		}
	}
	sortPrefixes(have)
	if joinPrefixes(have) == joinPrefixes(w.Allowed) && len(missingRoutes(r, row.Peer, w.Routes)) == 0 && len(staleRoutes(r, row.Peer, w.Routes)) == 0 {
		m.peersDrift(ctx, row, r, c, key, before) // der eigene Peer stimmt: die AllowedIPs der anderen Peers nachziehen
		return
	}
	if err := m.enqueueDrift(ctx, before, "uplink_sync", UplinkName, step("uplink.sync", "router", row.Router, "gateway", row.Gateway, "peer", row.Peer),
		step("uplink.config", "router", row.Router, "gateway", row.Gateway, "peer", row.Peer)); err != nil {
		m.log.Error("cloud connection sync not queued", "err", err)
	}
}

// staleRoutes: Routen zum eigenen Peer, deren Ziel nicht mehr gemeldet werden soll.
func staleRoutes(r *CloudRouter, self string, want []netip.Prefix) []ipv64api.CRRoute {
	keep := map[netip.Prefix]bool{}
	for _, p := range want {
		keep[p] = true
	}
	var out []ipv64api.CRRoute
	for _, rt := range r.Routes {
		if rt.Peer != self || rt.State == ipv64api.CRDeleting {
			continue
		}
		if p, err := netip.ParsePrefix(rt.Destination); err != nil || !keep[p.Masked()] {
			out = append(out, rt)
		}
	}
	return out
}

// ---------------------------------------------------------------- Schritte der Auftraege

// uplinkSend fuehrt die Schritte uplink.* aus (aus send in cloudjobs.go).
func (m *Module) uplinkSend(ctx context.Context, c *ipv64api.Client, key string, st *Step, a map[string]string) error {
	switch st.Op {
	case "uplink.sync": // AllowedIPs des eigenen Peers setzen, fehlende Netze melden, ueberholte Routen entfernen
		r, err := m.routerNow(ctx, c, key, a["router"])
		if err != nil {
			return err
		}
		servers, err := m.st.Servers(ctx)
		if err != nil {
			return err
		}
		m.rememberGateways(ctx, r, a["gateway"])
		w := WantUplink(m.Nets(ctx), servers, r, a["gateway"], a["peer"], m.wantSel(ctx))
		if err := m.setAllowed(ctx, c, key, a["peer"], joinPrefixes(w.Allowed)); err != nil {
			return err
		}
		for _, rt := range staleRoutes(r, a["peer"], w.Routes) {
			if err := c.DeleteRoute(ctx, key, r.ID, rt.ID); err != nil && !ipv64api.CRGone(err) {
				return err
			}
		}
		_, _, self := (&CloudState{Routers: []CloudRouter{*r}}).Peer(a["peer"])
		if self == nil {
			return ErrCloudUnknown
		}
		for _, dst := range missingRoutes(r, a["peer"], w.Routes) {
			tunnel := self.IPv4
			if dst.Addr().Is6() {
				tunnel = self.IPv6
			}
			gw, ok := addrOf(tunnel)
			if !ok {
				continue // in dieser Familie hat der Peer keine Adresse
			}
			if _, err := c.CreateRoute(ctx, key, r.ID, ipv64api.CRRouteInput{Destination: dst.String(), Gateway: gw.String(), Peer: a["peer"], Distance: 1}); err != nil {
				return err
			}
		}
	case "uplink.unroute": // alle Routen zum eigenen Peer entfernen
		r, err := m.routerNow(ctx, c, key, a["router"])
		if ipv64api.CRGone(err) {
			return nil // den Cloud Router gibt es nicht mehr
		}
		if err != nil {
			return err
		}
		for _, rt := range staleRoutes(r, a["peer"], nil) {
			if err := c.DeleteRoute(ctx, key, r.ID, rt.ID); err != nil && !ipv64api.CRGone(err) {
				return err
			}
		}
	case "uplink.config": // Konfiguration abholen, speichern, Verbindung starten
		conf, err := c.PeerConfig(ctx, key, a["peer"])
		if err != nil {
			return err
		}
		if _, err := ParseWGConf(conf); err != nil {
			return err
		}
		g, err := c.Gateway(ctx, key, a["gateway"])
		if err != nil {
			return err
		}
		row, ok, err := m.st.Uplink(ctx)
		if err != nil {
			return err
		}
		if !ok {
			row = UplinkRow{NAT: true, MTU: DefaultMTU}
		}
		row.Router, row.Gateway, row.Peer, row.GW4, row.GW6, row.Config, row.ConfigAt = a["router"], a["gateway"], a["peer"], g.IPv4, g.IPv6, conf, m.now().UTC()
		if err := m.st.SaveUplink(ctx, row); err != nil {
			return err
		}
		m.Sync(ctx)
	case "uplink.forget": // lokal trennen
		if err := m.st.DeleteUplink(ctx); err != nil {
			return err
		}
		// Auswahl der Standorte und bestaetigte Netze gelten nur fuer diese Verbindung
		for _, key := range []string{setSitesOff, setSitesOK, setRoutesOff, setRoutesLocal, setRoutesAnnounce, setUplinkPortmap, setGatewayAddrs} {
			if err := m.core.DeleteSetting(ctx, key); err != nil {
				m.log.Warn("site selection not cleared", "err", err)
			}
		}
		m.Sync(ctx)
	default:
		return fmt.Errorf("vpn64: unknown job step %s", st.Op)
	}
	return nil
}

// routerNow liest einen Cloud Router mit Routen frisch (fuer Schritte, die auf dem aktuellen Stand rechnen muessen).
func (m *Module) routerNow(ctx context.Context, c *ipv64api.Client, key, router string) (*CloudRouter, error) {
	r, err := c.CloudRouter(ctx, key, router)
	if err != nil {
		return nil, err
	}
	cr := &CloudRouter{ID: r.ID, Name: r.Name, PublicIPs: r.PublicIPs}
	for _, g := range r.Gateways {
		cr.Gateways = append(cr.Gateways, CloudGateway{CRGateway: g})
	}
	if cr.Routes, err = c.Routes(ctx, key, router); err != nil {
		return nil, err
	}
	return cr, nil
}

// uplinkReady: die Schritte uplink.sync und uplink.unroute sind fertig, wenn keine Route zum eigenen Peer mehr
// uebertragen bzw. geloescht wird.
func (m *Module) uplinkReady(ctx context.Context, c *ipv64api.Client, key string, st *Step, a map[string]string) (bool, error) {
	if st.Op != "uplink.sync" && st.Op != "uplink.unroute" {
		return true, nil
	}
	list, err := c.Routes(ctx, key, a["router"])
	if err != nil {
		if ipv64api.CRGone(err) && st.Op == "uplink.unroute" {
			return true, nil
		}
		return false, err
	}
	for _, rt := range list {
		if rt.Peer == a["peer"] && (rt.State != ipv64api.CRReady || st.Op == "uplink.unroute") {
			return false, nil
		}
	}
	return true, nil
}
