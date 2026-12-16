package vpn64

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ipv64net/node64/internal/ipv64api"
)

// Cloud Router 64 verwalten (Teil B): Stand von ipv64 lesen, Eingaben pruefen, Aenderungen als Auftraege einreihen.
// Braucht nur den ipv64-Key der Node - keinen lokalen VPN-Dienst und kein NET_ADMIN. Der Cloud Router bleibt, wie er
// ist: Schluessel erzeugt er selbst, Node64 holt Konfigurationen nur bei Bedarf ab und speichert sie nicht.

// CloudKey ist der Zugang zur ipv64-API (in main.go der zentrale Key der Node).
type CloudKey interface {
	Get(ctx context.Context) string
	Client() *ipv64api.Client
	Plans(ctx context.Context) ([]ipv64api.Plan, bool)
}

// SetKey verbindet den ipv64-Key der Node (vor Start).
func (m *Module) SetKey(k CloudKey) { m.key = k }

// Fehler der Cloud-Verwaltung, die der Benutzer beheben kann.
var (
	ErrNoKey        = errors.New("vpn64: no ipv64 api key")
	ErrCloudUnknown = errors.New("vpn64: unknown cloud router, gateway or peer")
	ErrCloudAction  = errors.New("vpn64: unknown action")
	ErrPeerAddr     = errors.New("vpn64: address must be inside the network of the gateway")
	ErrKeepalive    = errors.New("vpn64: keepalive must be between 0 and 3600 seconds")
	ErrGatewayNet   = errors.New("vpn64: gateway address must be in CIDR notation, e.g. 10.7.0.1/24")
	ErrRouteDest    = errors.New("vpn64: destination must be a network in CIDR notation")
	ErrRouteGateway = errors.New("vpn64: the route gateway must be the tunnel address of the chosen peer")
	ErrRouteDup     = errors.New("vpn64: a route to this destination already exists")
	ErrRouteOverlap = errors.New("vpn64: the destination overlaps the network of a gateway")
	ErrRouteSystem  = errors.New("vpn64: system routes cannot be changed")
	ErrRouteSelf    = errors.New("vpn64: routes to this node are announced by the node itself")
	ErrLocalOwn     = errors.New("vpn64: this network belongs to this node")
	ErrRouteDevice  = errors.New("vpn64: a route needs a device with a peer on a local vpn server")
	ErrForward      = errors.New("vpn64: port forward needs an ip address, a port and tcp or udp")
	ErrOSPF         = errors.New("vpn64: ospf needs an area like 0.0.0.0, version 2 or 3 and a cost between 1 and 256")
)

// LimitError: die Grenze der Kontoklasse ist erreicht (What: routers, gateways, peers).
type LimitError struct {
	What  string
	Limit int
}

func (e *LimitError) Error() string {
	return fmt.Sprintf("vpn64: limit of the account class reached (%s: %d)", e.What, e.Limit)
}

// CloudGateway ist ein VPN Gateway mit seinen Peers und Portmappings.
type CloudGateway struct {
	ipv64api.CRGateway
	Forwards []ipv64api.CRPortForward `json:"port_forwards"`
}

// CloudRouter ist ein Cloud Router mit allem, was dazugehoert.
type CloudRouter struct {
	ID        string                `json:"id"`
	Name      string                `json:"name"`
	Throttled bool                  `json:"traffic_limited"`
	Gateways  []CloudGateway        `json:"gateways"`
	Routes    []ipv64api.CRRoute    `json:"routes"`
	PublicIPs []ipv64api.CRPublicIP `json:"public_ips"`
}

// CloudState ist der Stand bei ipv64, wie Node64 ihn zuletzt gelesen hat.
type CloudState struct {
	Linked        bool // ein ipv64-Key ist hinterlegt
	Err           string
	At            time.Time
	Account       ipv64api.CRAccount
	BandwidthMbit int    // 0 = unbekannt, -1 = unbegrenzt
	UpgradeURL    string // Preisseite bzw. naechste Kontoklasse
	Routers       []CloudRouter
	took          time.Duration // so lange hat das Lesen gedauert
	retry         time.Duration // so lange soll Node64 nach einer Ablehnung warten (nur mit Err)
}

// Router sucht einen Cloud Router.
func (s *CloudState) Router(id string) *CloudRouter {
	for i := range s.Routers {
		if s.Routers[i].ID == id {
			return &s.Routers[i]
		}
	}
	return nil
}

// Gateway sucht ein Gateway samt seinem Cloud Router.
func (s *CloudState) Gateway(id string) (*CloudRouter, *CloudGateway) {
	for i := range s.Routers {
		for j := range s.Routers[i].Gateways {
			if s.Routers[i].Gateways[j].ID == id {
				return &s.Routers[i], &s.Routers[i].Gateways[j]
			}
		}
	}
	return nil, nil
}

// Peer sucht einen Peer samt Gateway und Cloud Router.
func (s *CloudState) Peer(id string) (*CloudRouter, *CloudGateway, *ipv64api.CRPeer) {
	for i := range s.Routers {
		for j := range s.Routers[i].Gateways {
			g := &s.Routers[i].Gateways[j]
			for k := range g.Peers {
				if g.Peers[k].ID == id {
					return &s.Routers[i], g, &g.Peers[k]
				}
			}
		}
	}
	return nil, nil, nil
}

func (m *Module) cloudKey(ctx context.Context) (string, *ipv64api.Client) {
	if m.key == nil {
		return "", nil
	}
	return m.key.Get(ctx), m.key.Client()
}

// cloudDirty: der Stand hat sich geaendert - die naechste Abfrage liest neu.
func (m *Module) cloudDirty() {
	m.cmu.Lock()
	m.cdirty = true
	m.cmu.Unlock()
}

// Wie lange ein gelesener Stand gilt. Solange Auftraege laufen, ist er ohnehin "dirty".
const cloudMaxAge = 15 * time.Second

// cloudMaxRetry: laenger wartet Node64 auf Ansage von ipv64 nicht bis zum naechsten Lesen.
const cloudMaxRetry = 5 * time.Minute

// Cloud liefert den Stand bei ipv64. Ohne Aenderung hoechstens alle cloudMaxAge neu gelesen; fresh erzwingt es
// (vor dem Anlegen, damit die Grenzen stimmen). Bei einem Fehler bleibt der letzte Stand mit dem Fehlertext.
func (m *Module) Cloud(ctx context.Context, fresh bool) *CloudState {
	key, c := m.cloudKey(ctx)
	if key == "" {
		return &CloudState{At: m.now()}
	}
	m.cfetch.Lock() // nur eine Abfrage zur Zeit
	defer m.cfetch.Unlock()
	m.cmu.Lock()
	cur, dirty := m.cstate, m.cdirty
	m.cdirty = false
	m.cmu.Unlock()
	if cur != nil && !dirty && !fresh && m.now().Sub(cur.At) < cur.maxAge() {
		return cur
	}
	began := time.Now()
	s, err := m.fetchCloud(ctx, c, key)
	if err != nil {
		var ae *ipv64api.APIError
		var retry time.Duration
		if errors.As(err, &ae) {
			retry = ae.RetryAfter
		}
		if cur != nil && cur.Linked {
			cp := *cur
			cp.Err, cp.At = err.Error(), m.now()
			s = &cp
		} else {
			s = &CloudState{Linked: true, Err: err.Error(), At: m.now()}
		}
		s.retry = retry
	}
	s.took = time.Since(began)
	m.cmu.Lock()
	m.cstate = s
	m.cmu.Unlock()
	return s
}

// maxAge: wie lange ein gelesener Stand gilt. Dauert das Lesen laenger (viele Cloud Router: der Client haelt ein festes
// Tempo ein), gilt er entsprechend laenger - sonst wuerde Node64 ununterbrochen lesen. Nach einem Fehler geht es nach
// cloudMaxAge weiter, es sei denn, ipv64 hat eine laengere Wartezeit genannt.
func (s *CloudState) maxAge() time.Duration {
	if s.Err != "" {
		return max(cloudMaxAge, min(s.retry, cloudMaxRetry))
	}
	return max(cloudMaxAge, 4*s.took)
}

// CloudPeek liefert den zuletzt gelesenen Stand, ohne auf ipv64 zu warten (nil = kein Key oder noch nichts gelesen).
// Ist er veraltet, liest eine Abfrage im Hintergrund neu - so haelt die Uebersicht nie an, wenn ipv64 langsam ist.
func (m *Module) CloudPeek(ctx context.Context) *CloudState {
	if key, _ := m.cloudKey(ctx); key == "" {
		return nil
	}
	m.cmu.Lock()
	cur, dirty := m.cstate, m.cdirty
	m.cmu.Unlock()
	if (cur == nil || dirty || m.now().Sub(cur.At) >= cur.maxAge()) && m.cpeek.CompareAndSwap(false, true) {
		go func() {
			defer m.cpeek.Store(false)
			m.Cloud(context.WithoutCancel(ctx), false)
		}()
	}
	return cur
}

func (m *Module) fetchCloud(ctx context.Context, c *ipv64api.Client, key string) (*CloudState, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute) // samt Wartezeit fuer das Tempo (ipv64api/pace.go)
	defer cancel()
	acc, err := c.CloudAccount(ctx, key)
	if err != nil {
		return nil, err
	}
	s := &CloudState{Linked: true, At: m.now(), Account: *acc, UpgradeURL: ipv64api.PricingURL}
	list, err := c.CloudRouters(ctx, key)
	if err != nil {
		return nil, err
	}
	gws, peers := 0, 0
	for _, short := range list {
		r, err := c.CloudRouter(ctx, key, short.ID)
		if err != nil {
			if ipv64api.CRGone(err) { // gerade verschwunden
				continue
			}
			return nil, err
		}
		cr := CloudRouter{ID: r.ID, Name: r.Name, Throttled: r.TrafficLimited, PublicIPs: r.PublicIPs}
		if cr.Routes, err = c.Routes(ctx, key, r.ID); err != nil && !ipv64api.CRGone(err) {
			return nil, err
		}
		for _, g := range r.Gateways {
			cg := CloudGateway{CRGateway: g}
			if cg.Forwards, err = c.PortForwards(ctx, key, g.ID); err != nil && !ipv64api.CRGone(err) {
				return nil, err
			}
			cr.Gateways = append(cr.Gateways, cg)
			gws++
			peers += len(g.Peers)
		}
		s.Routers = append(s.Routers, cr)
	}
	// Grenzen: aus GET /me; fehlt dort der Stand (aelterer Stand der API), selbst zaehlen und die Grenzen der
	// Kontoklasse aus GET /plans nehmen
	var plan *ipv64api.Plan
	if plans, _ := m.key.Plans(ctx); len(plans) > 0 {
		plan = ipv64api.PlanFor(plans, acc.Plan)
	}
	limit := func(name string) int {
		if plan != nil {
			if v, ok := plan.Limits[name]; ok && v != nil {
				return *v
			}
		}
		return -1
	}
	if !acc.Counted {
		s.Account.Routers = ipv64api.CRCount{Used: len(s.Routers), Limit: limit("cloud_routers")}
		s.Account.Gateways = ipv64api.CRCount{Used: gws, Limit: limit("vpn_gateways")}
		s.Account.Peers = ipv64api.CRCount{Used: peers, Limit: limit("vpn_peers")}
	}
	if plan != nil {
		if v, ok := plan.Limits["vpn_bandwidth_mbit"]; ok {
			s.BandwidthMbit = -1
			if v != nil {
				s.BandwidthMbit = *v
			}
		}
		if plan.UpgradeURL != "" {
			s.UpgradeURL = plan.UpgradeURL
		}
	}
	return s, nil
}

// linked liefert den frisch gelesenen Stand oder den Grund, warum es keinen gibt.
func (m *Module) linked(ctx context.Context, fresh bool) (*CloudState, error) {
	s := m.Cloud(ctx, fresh)
	if !s.Linked {
		return nil, ErrNoKey
	}
	if s.Err != "" && fresh {
		return nil, errors.New(s.Err)
	}
	return s, nil
}

func cleanName(n string) (string, error) {
	n = strings.TrimSpace(n)
	if n == "" || len(n) > 100 {
		return "", ErrName
	}
	return n, nil
}

func step(op string, kv ...string) Step {
	a := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		a[kv[i]] = kv[i+1]
	}
	return Step{Op: op, Args: a}
}

func onOff(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// ---------------------------------------------------------------- Cloud Router und Gateways

// CloudAddRouter legt einen Cloud Router an (ipv64 legt ein Gateway und einen Peer gleich mit an).
func (m *Module) CloudAddRouter(ctx context.Context, actor, name string) (Job, error) {
	name, err := cleanName(name)
	if err != nil {
		return Job{}, err
	}
	s, err := m.linked(ctx, true)
	if err != nil {
		return Job{}, err
	}
	for what, c := range map[string]ipv64api.CRCount{"routers": s.Account.Routers, "gateways": s.Account.Gateways, "peers": s.Account.Peers} {
		if c.Full() {
			return Job{}, &LimitError{what, c.Limit}
		}
	}
	return m.enqueue(ctx, actor, "router_add", name, step("router.create", "name", name))
}

// CloudRenameRouter aendert den Namen eines Cloud Routers (wirkt sofort, kein Auftrag).
func (m *Module) CloudRenameRouter(ctx context.Context, router, name string) error {
	name, err := cleanName(name)
	if err != nil {
		return err
	}
	key, c := m.cloudKey(ctx)
	if key == "" {
		return ErrNoKey
	}
	_, err = c.RenameCloudRouter(ctx, key, router, name)
	m.cloudDirty()
	return cloudErr(err)
}

// cloudErr macht aus "gibt es nicht" der API den Fehler der Oberflaeche.
func cloudErr(err error) error {
	if err != nil && ipv64api.CRGone(err) {
		return ErrCloudUnknown
	}
	return err
}

// CloudAddGateway legt ein weiteres VPN Gateway in einem Cloud Router an.
func (m *Module) CloudAddGateway(ctx context.Context, actor, router, name string) (Job, error) {
	name, err := cleanName(name)
	if err != nil {
		return Job{}, err
	}
	s, err := m.linked(ctx, true)
	if err != nil {
		return Job{}, err
	}
	if s.Router(router) == nil {
		return Job{}, ErrCloudUnknown
	}
	if s.Account.Gateways.Full() {
		return Job{}, &LimitError{"gateways", s.Account.Gateways.Limit}
	}
	return m.enqueue(ctx, actor, "gateway_add", name, step("gateway.create", "router", router, "name", name))
}

// GatewayInput: was sich an einem Gateway aendern soll (nil = bleibt). IPv4/IPv6 in CIDR.
type GatewayInput struct {
	Name *string
	IPv4 *string
	IPv6 *string
}

// CloudSaveGateway aendert Name und Netze eines Gateways.
func (m *Module) CloudSaveGateway(ctx context.Context, actor, gateway string, in GatewayInput) (Job, error) {
	s, err := m.linked(ctx, false)
	if err != nil {
		return Job{}, err
	}
	_, g := s.Gateway(gateway)
	if g == nil {
		return Job{}, ErrCloudUnknown
	}
	kv := []string{"gateway", gateway}
	if in.Name != nil {
		n, err := cleanName(*in.Name)
		if err != nil {
			return Job{}, err
		}
		if n != g.Name {
			kv = append(kv, "name", n)
		}
	}
	for _, f := range []struct {
		name string
		val  *string
		cur  string
		v4   bool
	}{{"ipv4", in.IPv4, g.IPv4, true}, {"ipv6", in.IPv6, g.IPv6, false}} {
		if f.val == nil {
			continue
		}
		v := strings.TrimSpace(*f.val)
		p, err := netip.ParsePrefix(v)
		if err != nil || p.Addr().Is4() != f.v4 || p.Bits() < 1 || p.Addr() == p.Masked().Addr() {
			return Job{}, ErrGatewayNet
		}
		if v != f.cur {
			kv = append(kv, f.name, v)
		}
	}
	if len(kv) == 2 {
		return Job{}, nil // nichts zu tun
	}
	return m.enqueue(ctx, actor, "gateway_save", g.Name, step("gateway.patch", kv...))
}

// CloudGatewayAction: start, stop, rotate (neues Schluesselpaar), reset_traffic, ospf_off, delete.
func (m *Module) CloudGatewayAction(ctx context.Context, actor, gateway, action string) (Job, error) {
	s, err := m.linked(ctx, false)
	if err != nil {
		return Job{}, err
	}
	_, g := s.Gateway(gateway)
	if g == nil {
		return Job{}, ErrCloudUnknown
	}
	switch action {
	case "start", "stop":
		return m.enqueue(ctx, actor, "gateway_"+action, g.Name, step("gateway.patch", "gateway", gateway, "disabled", onOff(action == "stop")))
	case "rotate":
		return m.enqueue(ctx, actor, "gateway_rotate", g.Name, step("gateway.rotate", "gateway", gateway))
	case "ospf_off":
		return m.enqueue(ctx, actor, "gateway_ospf_off", g.Name, step("gateway.ospf_off", "gateway", gateway))
	case "delete":
		return m.enqueue(ctx, actor, "gateway_delete", g.Name, step("gateway.delete", "gateway", gateway))
	case "reset_traffic":
		key, c := m.cloudKey(ctx)
		err := c.ResetGatewayTraffic(ctx, key, gateway)
		m.cloudDirty()
		return Job{}, cloudErr(err)
	}
	return Job{}, ErrCloudAction
}

// CloudSetOSPF schaltet OSPF an einem Gateway ein bzw. aendert es.
func (m *Module) CloudSetOSPF(ctx context.Context, actor, gateway, area string, version, cost int) (Job, error) {
	s, err := m.linked(ctx, false)
	if err != nil {
		return Job{}, err
	}
	_, g := s.Gateway(gateway)
	if g == nil {
		return Job{}, ErrCloudUnknown
	}
	area = strings.TrimSpace(area)
	if area == "" {
		area = "0.0.0.0"
	}
	if a, err := netip.ParseAddr(area); err != nil || !a.Is4() || (version != 2 && version != 3) || cost < 1 || cost > 256 {
		return Job{}, ErrOSPF
	}
	return m.enqueue(ctx, actor, "gateway_ospf", g.Name, step("gateway.ospf", "gateway", gateway, "area", area, "version", strconv.Itoa(version), "cost", strconv.Itoa(cost)))
}

// ---------------------------------------------------------------- Peers

// PeerInput: Einstellungen eines Peers (nil = bleibt bzw. Vorgabe des Cloud Routers).
type PeerInput struct {
	Name         *string
	DNS          *string // eine IP-Adresse; leer = kein DNS in der Konfiguration
	Keepalive    *int    // Sekunden, 0 = aus
	Endpoint     *string // feste Gegenstelle (fuer Standorte mit fester Adresse); leer = keine
	EndpointPort *int
	IPv4         *string // Adresse im Netz des Gateways (ohne oder mit Maske)
	IPv6         *string
	SiteToSite   *bool
	Allowed      *string // AllowedIPs des Peers als Liste (Komma, Leerzeichen); leer = keine
}

// addrOf liest eine Adresse mit oder ohne Maske.
func addrOf(v string) (netip.Addr, bool) {
	v = strings.TrimSpace(v)
	if p, err := netip.ParsePrefix(v); err == nil {
		return p.Addr(), true
	}
	a, err := netip.ParseAddr(v)
	return a, err == nil
}

func keepaliveText(sec int) string { return fmt.Sprintf("%02d:%02d:%02d", sec/3600, sec/60%60, sec%60) }

// KeepaliveSeconds liest hh:mm:ss der API als Sekunden.
func KeepaliveSeconds(v string) int {
	var h, mi, s int
	if n, _ := fmt.Sscanf(v, "%d:%d:%d", &h, &mi, &s); n != 3 {
		return 0
	}
	return h*3600 + mi*60 + s
}

// peerPatch prueft die Eingabe und liefert die Angaben fuer peer.patch (nur was sich gegenueber cur aendert) und die
// Liste der AllowedIPs (ok = angegeben).
func peerPatch(g *CloudGateway, cur *ipv64api.CRPeer, in PeerInput) (kv []string, allowed string, setAllowed bool, err error) {
	if in.Name != nil {
		n, err := cleanName(*in.Name)
		if err != nil {
			return nil, "", false, err
		}
		if cur == nil || n != cur.Name {
			kv = append(kv, "name", n)
		}
	}
	if in.DNS != nil {
		d := strings.TrimSpace(*in.DNS)
		if d != "" {
			a, err := netip.ParseAddr(d)
			if err != nil {
				return nil, "", false, ErrDNS
			}
			d = a.String()
		}
		if cur == nil || d != cur.DNSServer {
			kv = append(kv, "dns", d)
		}
	}
	if in.Keepalive != nil {
		if *in.Keepalive < 0 || *in.Keepalive > 3600 {
			return nil, "", false, ErrKeepalive
		}
		if cur == nil || *in.Keepalive != KeepaliveSeconds(string(cur.Keepalive)) {
			kv = append(kv, "keepalive", keepaliveText(*in.Keepalive))
		}
	}
	if in.Endpoint != nil {
		e := strings.TrimSpace(*in.Endpoint)
		if e != "" && !ValidEndpoint(e) {
			return nil, "", false, ErrEndpoint
		}
		if cur == nil && e != "" || cur != nil && e != cur.Endpoint {
			kv = append(kv, "endpoint", e)
		}
	}
	if in.EndpointPort != nil {
		if *in.EndpointPort < 0 || *in.EndpointPort > 65535 {
			return nil, "", false, ErrPort
		}
		if cur == nil && *in.EndpointPort != 0 || cur != nil && *in.EndpointPort != int(cur.EndpointPort) {
			kv = append(kv, "endpoint_port", strconv.Itoa(*in.EndpointPort))
		}
	}
	for _, f := range []struct {
		name string
		val  *string
		net  string
		cur  string
		bits int
	}{{"ipv4", in.IPv4, g.IPv4, "", 32}, {"ipv6", in.IPv6, g.IPv6, "", 128}} {
		if f.val == nil || strings.TrimSpace(*f.val) == "" {
			continue
		}
		a, ok := addrOf(*f.val)
		gw, err := netip.ParsePrefix(f.net)
		if !ok || err != nil || !gw.Masked().Contains(a) || a == gw.Addr() || a == gw.Masked().Addr() {
			return nil, "", false, ErrPeerAddr
		}
		have := ""
		if cur != nil {
			have = cur.IPv4
			if f.bits == 128 {
				have = cur.IPv6
			}
		}
		if h, ok := addrOf(have); !ok || h != a {
			kv = append(kv, f.name, a.String()+"/"+strconv.Itoa(f.bits))
		}
	}
	if in.SiteToSite != nil && (cur == nil && *in.SiteToSite || cur != nil && *in.SiteToSite != cur.SiteToSite) {
		kv = append(kv, "s2s", onOff(*in.SiteToSite))
	}
	if in.Allowed != nil {
		nets, err := ParseNetsAny(*in.Allowed)
		if err != nil {
			return nil, "", false, err
		}
		return kv, joinPrefixes(nets), true, nil
	}
	return kv, "", false, nil
}

// ParseNetsAny liest eine Liste von Netzen; anders als ParseNets ist auch 0.0.0.0/0 bzw. ::/0 erlaubt (alles in den Tunnel).
func ParseNetsAny(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == ';' || r == '\n' || r == '\r' || r == '\t' }) {
		p, err := netip.ParsePrefix(f)
		if err != nil {
			a, aerr := netip.ParseAddr(f)
			if aerr != nil {
				return nil, ErrHomeNets
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, p.Masked())
	}
	if len(out) > 64 {
		return nil, ErrHomeNets
	}
	return out, nil
}

// CloudAddPeer legt einen Peer an und stellt ihn ein: anlegen, Einstellungen, AllowedIPs - als ein Auftrag.
func (m *Module) CloudAddPeer(ctx context.Context, actor, gateway string, in PeerInput) (Job, error) {
	s, err := m.linked(ctx, true)
	if err != nil {
		return Job{}, err
	}
	r, g := s.Gateway(gateway)
	if g == nil {
		return Job{}, ErrCloudUnknown
	}
	if s.Account.Peers.Full() {
		return Job{}, &LimitError{"peers", s.Account.Peers.Limit}
	}
	if in.Name == nil {
		return Job{}, ErrName
	}
	name, err := cleanName(*in.Name)
	if err != nil {
		return Job{}, err
	}
	in.Name = nil // der Name geht schon beim Anlegen mit
	kv, allowed, setAllowed, err := peerPatch(g, nil, in)
	if err != nil {
		return Job{}, err
	}
	steps := []Step{step("peer.create", "gateway", gateway, "name", name)}
	if len(kv) > 0 {
		steps = append(steps, step("peer.patch", append([]string{"peer", "$peer"}, kv...)...))
	}
	if setAllowed { // mit der Vorgabe (Netz des Gateways und alle Routen) angelegt: die AllowedIPs folgen dem Routing
		steps = append(steps, step("peer.allowed", "peer", "$peer", "networks", allowed, "auto", onOff(normNets(allowed) == peerWant(r, g, ""))))
	}
	return m.enqueue(ctx, actor, "peer_add", name, steps...)
}

// CloudPeer liefert einen Peer mit seinen AllowedIPs (Einzelabfrage) samt Gateway und Cloud Router.
func (m *Module) CloudPeer(ctx context.Context, peer string) (*CloudRouter, *CloudGateway, *ipv64api.CRPeer, error) {
	s, err := m.linked(ctx, false)
	if err != nil {
		return nil, nil, nil, err
	}
	r, g, _ := s.Peer(peer)
	if g == nil {
		if s = m.Cloud(ctx, true); s.Linked {
			r, g, _ = s.Peer(peer)
		}
		if g == nil {
			return nil, nil, nil, ErrCloudUnknown
		}
	}
	key, c := m.cloudKey(ctx)
	p, err := c.Peer(ctx, key, peer)
	if err != nil {
		return nil, nil, nil, cloudErr(err)
	}
	return r, g, p, nil
}

// CloudSavePeer aendert einen Peer (nur was sich aendert; AllowedIPs werden auf die Liste gebracht).
func (m *Module) CloudSavePeer(ctx context.Context, actor, peer string, in PeerInput) (Job, error) {
	r, g, cur, err := m.CloudPeer(ctx, peer)
	if err != nil {
		return Job{}, err
	}
	kv, allowed, setAllowed, err := peerPatch(g, cur, in)
	if err != nil {
		return Job{}, err
	}
	var steps []Step
	if len(kv) > 0 {
		steps = append(steps, step("peer.patch", append([]string{"peer", peer}, kv...)...))
	}
	if setAllowed {
		var have []string
		for _, n := range cur.AllowedIPs {
			have = append(have, n.Network)
		}
		sort.Strings(have)
		want := strings.Split(allowed, ", ")
		sort.Strings(want)
		if strings.Join(have, ",") != strings.Join(want, ",") { // von Hand geaendert: folgt dem Routing nur, wenn es genau das Soll ist
			steps = append(steps, step("peer.allowed", "peer", peer, "networks", allowed, "auto", onOff(normNets(allowed) == peerWant(r, g, peer))))
		}
	}
	if len(steps) == 0 {
		return Job{}, nil
	}
	return m.enqueue(ctx, actor, "peer_save", cur.Name, steps...)
}

// CloudPeerAction: start, stop, rotate (neues Schluesselpaar), rotate_psk, delete.
func (m *Module) CloudPeerAction(ctx context.Context, actor, peer, action string) (Job, error) {
	s, err := m.linked(ctx, false)
	if err != nil {
		return Job{}, err
	}
	_, _, p := s.Peer(peer)
	if p == nil {
		return Job{}, ErrCloudUnknown
	}
	switch action {
	case "start", "stop":
		return m.enqueue(ctx, actor, "peer_"+action, p.Name, step("peer.patch", "peer", peer, "disabled", onOff(action == "stop")))
	case "rotate":
		return m.enqueue(ctx, actor, "peer_rotate", p.Name, step("peer.rotate", "peer", peer))
	case "rotate_psk":
		return m.enqueue(ctx, actor, "peer_rotate", p.Name, step("peer.rotate_psk", "peer", peer))
	case "delete":
		// Routen zu diesem Peer gehen mit: ohne ihn fuehren sie ins Leere
		r, _, _ := s.Peer(peer)
		var steps []Step
		for _, rt := range r.Routes {
			if rt.Peer == peer {
				steps = append(steps, step("route.delete", "router", r.ID, "id", strconv.FormatInt(rt.ID, 10)))
			}
		}
		return m.enqueue(ctx, actor, "peer_delete", p.Name, append(steps, step("peer.delete", "peer", peer))...)
	}
	return Job{}, ErrCloudAction
}

// CloudPeerConfig holt die fertige Konfiguration eines Peers bei ipv64 (mit privatem Schluessel; wird nicht gespeichert).
func (m *Module) CloudPeerConfig(ctx context.Context, peer string) (string, error) {
	key, c := m.cloudKey(ctx)
	if key == "" {
		return "", ErrNoKey
	}
	conf, err := c.PeerConfig(ctx, key, peer)
	return conf, cloudErr(err)
}

// ---------------------------------------------------------------- Routen

// RouteInput ist eine neue Route: Ziel, Peer und - wenn nicht die Tunnel-Adresse des Peers - das Gateway.
type RouteInput struct {
	Destination string
	Peer        string
	Gateway     string // leer = Tunnel-Adresse des Peers in der Familie des Ziels
	Distance    int    // 0 = 1
}

// CheckRoute prueft eine neue Route gegen den Stand des Cloud Routers: Ziel und Gateway in derselben Familie, Gateway
// ist die Tunnel-Adresse des Peers, kein Ziel doppelt, keine Ueberschneidung mit dem Netz eines Gateways. except: eine
// Route, die dabei ersetzt wird. Liefert Ziel und Gateway in der Form fuer die API.
func CheckRoute(r *CloudRouter, in RouteInput, except int64) (dst netip.Prefix, gw netip.Addr, err error) {
	dst, err = netip.ParsePrefix(strings.TrimSpace(in.Destination))
	if err != nil || dst.Bits() == 0 {
		return dst, gw, ErrRouteDest
	}
	dst = dst.Masked()
	var peer *ipv64api.CRPeer
	for i := range r.Gateways {
		for k := range r.Gateways[i].Peers {
			if r.Gateways[i].Peers[k].ID == in.Peer {
				peer = &r.Gateways[i].Peers[k]
			}
		}
		for _, n := range []string{r.Gateways[i].IPv4, r.Gateways[i].IPv6} {
			if p, perr := netip.ParsePrefix(n); perr == nil && p.Masked().Overlaps(dst) {
				return dst, gw, ErrRouteOverlap
			}
		}
	}
	if peer == nil {
		return dst, gw, ErrCloudUnknown
	}
	tunnel := peer.IPv4
	if dst.Addr().Is6() {
		tunnel = peer.IPv6
	}
	own, ok := addrOf(tunnel)
	if !ok {
		return dst, gw, ErrRouteGateway // der Peer hat in dieser Familie keine Adresse
	}
	gw = own
	if g := strings.TrimSpace(in.Gateway); g != "" {
		a, perr := netip.ParseAddr(g)
		if perr != nil || a != own {
			return dst, gw, ErrRouteGateway
		}
	}
	for _, rt := range r.Routes {
		if rt.System || rt.ID == except || rt.State == ipv64api.CRDeleting {
			continue
		}
		if p, perr := netip.ParsePrefix(rt.Destination); perr == nil && p.Masked() == dst {
			return dst, gw, ErrRouteDup
		}
	}
	return dst, gw, nil
}

func routeStep(router string, dst netip.Prefix, gw netip.Addr, in RouteInput) Step {
	d := in.Distance
	if d < 1 || d > 255 {
		d = 1
	}
	return step("route.create", "router", router, "destination", dst.String(), "gateway", gw.String(), "peer", in.Peer, "distance", strconv.Itoa(d))
}

// CloudAddRoute legt eine Route an.
func (m *Module) CloudAddRoute(ctx context.Context, actor, router string, in RouteInput) (Job, error) {
	s, err := m.linked(ctx, true)
	if err != nil {
		return Job{}, err
	}
	r := s.Router(router)
	if r == nil {
		return Job{}, ErrCloudUnknown
	}
	dst, gw, err := CheckRoute(r, in, 0)
	if err != nil {
		return Job{}, err
	}
	return m.enqueue(ctx, actor, "route_add", dst.String(), routeStep(router, dst, gw, in))
}

// CloudChangeRoute ersetzt eine Route (die API kann Routen nicht aendern): loeschen, dann neu anlegen.
func (m *Module) CloudChangeRoute(ctx context.Context, actor, router string, id int64, in RouteInput) (Job, error) {
	s, err := m.linked(ctx, true)
	if err != nil {
		return Job{}, err
	}
	r := s.Router(router)
	if r == nil {
		return Job{}, ErrCloudUnknown
	}
	if rt := findRoute(r, id); rt == nil {
		return Job{}, ErrCloudUnknown
	} else if rt.System {
		return Job{}, ErrRouteSystem
	}
	dst, gw, err := CheckRoute(r, in, id)
	if err != nil {
		return Job{}, err
	}
	return m.enqueue(ctx, actor, "route_change", dst.String(), step("route.delete", "router", router, "id", strconv.FormatInt(id, 10)), routeStep(router, dst, gw, in))
}

func findRoute(r *CloudRouter, id int64) *ipv64api.CRRoute {
	for i := range r.Routes {
		if r.Routes[i].ID == id {
			return &r.Routes[i]
		}
	}
	return nil
}

// CloudRouteAction: on, off, delete.
func (m *Module) CloudRouteAction(ctx context.Context, actor, router string, id int64, action string) (Job, error) {
	s, err := m.linked(ctx, false)
	if err != nil {
		return Job{}, err
	}
	r := s.Router(router)
	if r == nil {
		return Job{}, ErrCloudUnknown
	}
	rt := findRoute(r, id)
	if rt == nil {
		return Job{}, ErrCloudUnknown
	}
	sid := strconv.FormatInt(id, 10)
	switch action {
	case "on", "off":
		return m.enqueue(ctx, actor, "route_"+action, rt.Destination, step("route.patch", "router", router, "id", sid, "disabled", onOff(action == "off")))
	case "delete":
		if rt.System {
			return Job{}, ErrRouteSystem
		}
		return m.enqueue(ctx, actor, "route_delete", rt.Destination, step("route.delete", "router", router, "id", sid))
	}
	return Job{}, ErrCloudAction
}

// ---------------------------------------------------------------- Portmapping und oeffentliche IPs

// ForwardInput ist ein neues Portmapping: von aussen auf Destination:Port hinter dem Gateway.
type ForwardInput struct {
	Name        string
	Destination string
	Port        int
	Protocol    string // tcp, udp
	OwnIP       bool   // ueber die eigene oeffentliche IP des Cloud Routers statt ueber die Adresse des Servers
}

// CloudAddForward legt ein Portmapping an.
func (m *Module) CloudAddForward(ctx context.Context, actor, gateway string, in ForwardInput) (Job, error) {
	s, err := m.linked(ctx, false)
	if err != nil {
		return Job{}, err
	}
	_, g := s.Gateway(gateway)
	if g == nil {
		return Job{}, ErrCloudUnknown
	}
	dst, err := netip.ParseAddr(strings.TrimSpace(in.Destination))
	proto := strings.ToLower(strings.TrimSpace(in.Protocol))
	if err != nil || in.Port < 1 || in.Port > 65499 || (proto != "tcp" && proto != "udp") || len(in.Name) > 100 {
		return Job{}, ErrForward
	}
	pub := "server"
	if in.OwnIP {
		pub = "router"
	}
	subject := proto + "/" + strconv.Itoa(in.Port) + " → " + dst.String()
	return m.enqueue(ctx, actor, "fwd_add", subject, step("fwd.create", "gateway", gateway, "destination", dst.String(), "port", strconv.Itoa(in.Port), "protocol", proto,
		"name", strings.TrimSpace(in.Name), "public_ip", pub))
}

// CloudForwardAction: on, off, delete.
func (m *Module) CloudForwardAction(ctx context.Context, actor, gateway string, id int64, action string) (Job, error) {
	s, err := m.linked(ctx, false)
	if err != nil {
		return Job{}, err
	}
	_, g := s.Gateway(gateway)
	if g == nil {
		return Job{}, ErrCloudUnknown
	}
	subject := ""
	for _, f := range g.Forwards {
		if f.ID == id {
			subject = f.Protocol + "/" + strconv.Itoa(f.TargetPort) + " → " + f.Destination
		}
	}
	if subject == "" {
		return Job{}, ErrCloudUnknown
	}
	sid := strconv.FormatInt(id, 10)
	switch action {
	case "on", "off":
		return m.enqueue(ctx, actor, "fwd_"+action, subject, step("fwd.patch", "gateway", gateway, "id", sid, "disabled", onOff(action == "off")))
	case "delete":
		return m.enqueue(ctx, actor, "fwd_delete", subject, step("fwd.delete", "gateway", gateway, "id", sid))
	}
	return Job{}, ErrCloudAction
}

// CloudAddPublicIP gibt einem Cloud Router eine eigene oeffentliche IPv6-Adresse.
func (m *Module) CloudAddPublicIP(ctx context.Context, actor, router string) (Job, error) {
	s, err := m.linked(ctx, false)
	if err != nil {
		return Job{}, err
	}
	r := s.Router(router)
	if r == nil {
		return Job{}, ErrCloudUnknown
	}
	return m.enqueue(ctx, actor, "ip_add", r.Name, step("ip.create", "router", router))
}

// CloudPublicIPAction: on, off, delete.
func (m *Module) CloudPublicIPAction(ctx context.Context, actor, router string, id int64, action string) (Job, error) {
	s, err := m.linked(ctx, false)
	if err != nil {
		return Job{}, err
	}
	r := s.Router(router)
	if r == nil {
		return Job{}, ErrCloudUnknown
	}
	subject := ""
	for _, i := range r.PublicIPs {
		if i.ID == id {
			subject = i.IP
		}
	}
	if subject == "" {
		return Job{}, ErrCloudUnknown
	}
	sid := strconv.FormatInt(id, 10)
	switch action {
	case "on", "off":
		return m.enqueue(ctx, actor, "ip_"+action, subject, step("ip.patch", "router", router, "id", sid, "disabled", onOff(action == "off")))
	case "delete":
		return m.enqueue(ctx, actor, "ip_delete", subject, step("ip.delete", "router", router, "id", sid))
	}
	return Job{}, ErrCloudAction
}
