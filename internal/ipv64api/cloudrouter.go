package ipv64api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// Cloud Router 64 ueber die API v2: Cloud Router, VPN Gateways, Peers, AllowedIPs, Routen, Portmapping, oeffentliche
// IPs und OSPF. Aenderungen uebernimmt der Cloud Router nicht sofort: die API antwortet mit 202 und fuehrt Zustaende
// (creating/applying/ready/deleting); solange etwas laeuft, lehnt sie weitere Aenderungen mit 409 ab (CRBusy).

// Zustaende der Eintraege am Cloud Router.
const (
	CRReady    = "ready"
	CRCreating = "creating"
	CRApplying = "applying"
	CRDeleting = "deleting"
)

// looseStr liest einen Text, den die API je nach Spalte als Zeichenkette, Zahl oder null liefert.
type looseStr string

func (s *looseStr) UnmarshalJSON(b []byte) error {
	v := strings.TrimSpace(string(b))
	if v == "null" || v == "" {
		*s = ""
		return nil
	}
	if strings.HasPrefix(v, `"`) {
		var x string
		if err := json.Unmarshal(b, &x); err != nil {
			return err
		}
		*s = looseStr(x)
		return nil
	}
	*s = looseStr(v)
	return nil
}

// looseInt liest eine Zahl, die die API als Zahl, Zeichenkette oder null liefert.
type looseInt int

func (i *looseInt) UnmarshalJSON(b []byte) error {
	v := strings.Trim(strings.TrimSpace(string(b)), `"`)
	if v == "null" || v == "" {
		*i = 0
		return nil
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return err
	}
	*i = looseInt(f)
	return nil
}

// CRTraffic ist der Verkehr eines Gateways oder Peers in Bytes.
type CRTraffic struct {
	In  float64 `json:"in"`
	Out float64 `json:"out"`
}

// CRServer ist der Server von ipv64, auf dem ein Gateway laeuft.
type CRServer struct {
	Name     string `json:"name"`
	Hostname string `json:"hostname"`
	Location string `json:"location"`
}

// CROSPF sind die OSPF-Einstellungen eines Gateways.
type CROSPF struct {
	AreaID  looseStr `json:"area_id"`
	Version looseInt `json:"ospf_version"`
	Cost    looseInt `json:"cost"`
}

// CRNetwork ist ein Eintrag der AllowedIPs eines Peers.
type CRNetwork struct {
	ID      int64  `json:"id"`
	Network string `json:"network"`
}

// CRPeer ist ein Peer an einem VPN Gateway. AllowedIPs sind nur in der Einzelabfrage gefuellt.
type CRPeer struct {
	ID              string      `json:"id"`
	Name            string      `json:"name"`
	State           string      `json:"state"`
	Disabled        bool        `json:"disabled"`
	SiteToSite      bool        `json:"site_to_site"`
	IPv4            string      `json:"ipv4"`
	IPv6            string      `json:"ipv6"`
	DNSServer       string      `json:"dns_server"`
	Endpoint        string      `json:"endpoint"`
	EndpointPort    looseInt    `json:"endpoint_port"`
	Keepalive       looseStr    `json:"keepalive"` // hh:mm:ss
	PublicKey       string      `json:"public_key"`
	HasPSK          bool        `json:"has_preshared_key"`
	CurrentEndpoint string      `json:"current_endpoint"`
	LastHandshake   looseStr    `json:"last_handshake"` // Text des Servers, z. B. "22s"
	Traffic         CRTraffic   `json:"traffic_bytes"`
	AllowedIPs      []CRNetwork `json:"allowed_ips"`
}

// CRGateway ist ein VPN Gateway eines Cloud Routers.
type CRGateway struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	State          string    `json:"state"`
	Disabled       bool      `json:"disabled"`
	TrafficLimited bool      `json:"traffic_limited"`
	Server         *CRServer `json:"server"`
	ListenPort     looseInt  `json:"listen_port"`
	IPv4           string    `json:"ipv4"` // Adresse des Gateways im Tunnel in CIDR, z. B. 10.7.0.1/24
	IPv6           string    `json:"ipv6"`
	PublicKey      string    `json:"public_key"`
	OSPF           *CROSPF   `json:"ospf"`
	Traffic        CRTraffic `json:"traffic_bytes"`
	CreatedAt      string    `json:"created_at"`
	Peers          []CRPeer  `json:"peers"`
}

// CRPublicIP ist eine oeffentliche Adresse eines Cloud Routers.
type CRPublicIP struct {
	ID       int64  `json:"id"`
	IP       string `json:"ip"`
	Type     string `json:"type"` // ipv4, ipv6
	Disabled bool   `json:"disabled"`
	State    string `json:"state"`
}

// CRRouter ist ein Cloud Router. In der Liste ohne Peers und oeffentliche IPs, in der Einzelabfrage mit.
type CRRouter struct {
	ID             string       `json:"id"`
	Name           string       `json:"name"`
	VRF            string       `json:"vrf"`
	TrafficLimited bool         `json:"traffic_limited"`
	Gateways       []CRGateway  `json:"gateways"`
	PublicIPs      []CRPublicIP `json:"public_ips"`
}

// CRRoute ist eine Route eines Cloud Routers. System-Routen (ohne Peer) lassen sich nicht loeschen.
type CRRoute struct {
	ID          int64  `json:"id"`
	Destination string `json:"destination"`
	Gateway     string `json:"gateway"`
	Distance    int    `json:"distance"`
	Peer        string `json:"peer"`
	System      bool   `json:"system"`
	Disabled    bool   `json:"disabled"`
	State       string `json:"state"`
}

// CRPortForward ist ein Portmapping eines Gateways.
type CRPortForward struct {
	ID          int64    `json:"id"`
	Name        string   `json:"name"`
	Destination string   `json:"destination"`
	TargetPort  int      `json:"target_port"`
	Protocol    string   `json:"protocol"`
	PublicPort  looseInt `json:"public_port"`
	PublicIP    string   `json:"public_ip"` // server oder router
	Disabled    bool     `json:"disabled"`
	State       string   `json:"state"`
}

// CRBusy: die API lehnt ab, weil am Eintrag noch etwas laeuft (spaeter erneut).
func CRBusy(err error) bool {
	var e *APIError
	if !errors.As(err, &e) || e.Status != http.StatusConflict {
		return false
	}
	switch e.Code {
	case "gateway_busy", "peer_busy", "router_busy", "busy":
		return true
	}
	return false
}

// CRGone: den Eintrag gibt es nicht (mehr) bzw. er wird schon geloescht.
func CRGone(err error) bool {
	var e *APIError
	if !errors.As(err, &e) {
		return false
	}
	if e.Status == http.StatusNotFound {
		return true
	}
	return e.Status == http.StatusConflict && (e.Code == "gateway_deleting" || e.Code == "peer_deleting")
}

// CRLimit: die Grenze der Kontoklasse ist erreicht.
func CRLimit(err error) bool { return ErrorCode(err) == "limit_reached" }

// RateLimited: zu viele Anfragen (429).
func RateLimited(err error) bool {
	var e *APIError
	return errors.As(err, &e) && e.Status == http.StatusTooManyRequests
}

func crPath(parts ...string) string {
	var b strings.Builder
	for _, p := range parts {
		b.WriteByte('/')
		b.WriteString(url.PathEscape(p))
	}
	return b.String()
}

func id64(id int64) string { return strconv.FormatInt(id, 10) }

// CloudRouters listet die Cloud Router mit ihren Gateways (ohne Peers).
func (c *Client) CloudRouters(ctx context.Context, key string) ([]CRRouter, error) {
	var out []CRRouter
	return out, c.get(ctx, key, "/cloud-routers", &out)
}

// CloudRouter liefert einen Cloud Router mit Gateways, Peers und oeffentlichen IPs.
func (c *Client) CloudRouter(ctx context.Context, key, router string) (*CRRouter, error) {
	var out CRRouter
	return &out, c.get(ctx, key, crPath("cloud-routers", router), &out)
}

// CreateCloudRouter legt einen Cloud Router an; ipv64 legt ein Gateway und einen Peer gleich mit an.
func (c *Client) CreateCloudRouter(ctx context.Context, key, name string) (*CRRouter, error) {
	var out CRRouter
	return &out, c.do(ctx, http.MethodPost, key, "/cloud-routers", map[string]string{"name": name}, &out)
}

// RenameCloudRouter aendert den Namen (wirkt sofort).
func (c *Client) RenameCloudRouter(ctx context.Context, key, router, name string) (*CRRouter, error) {
	var out CRRouter
	return &out, c.do(ctx, http.MethodPatch, key, crPath("cloud-routers", router), map[string]string{"name": name}, &out)
}

// CreateGateway legt ein weiteres VPN Gateway im Cloud Router an.
func (c *Client) CreateGateway(ctx context.Context, key, router, name string) (*CRGateway, error) {
	var out CRGateway
	return &out, c.do(ctx, http.MethodPost, key, crPath("cloud-routers", router, "gateways"), map[string]string{"name": name}, &out)
}

// Gateway liefert ein Gateway mit seinen Peers.
func (c *Client) Gateway(ctx context.Context, key, gateway string) (*CRGateway, error) {
	var out CRGateway
	return &out, c.get(ctx, key, crPath("gateways", gateway), &out)
}

// CRGatewayPatch: was sich an einem Gateway aendert (nil = bleibt). IPv4/IPv6 in CIDR.
type CRGatewayPatch struct {
	Name     *string `json:"name,omitempty"`
	IPv4     *string `json:"ipv4,omitempty"`
	IPv6     *string `json:"ipv6,omitempty"`
	Disabled *bool   `json:"disabled,omitempty"`
}

// PatchGateway aendert Name, Netze oder stoppt bzw. startet das Gateway.
func (c *Client) PatchGateway(ctx context.Context, key, gateway string, p CRGatewayPatch) (*CRGateway, error) {
	var out CRGateway
	return &out, c.do(ctx, http.MethodPatch, key, crPath("gateways", gateway), p, &out)
}

// DeleteGateway loescht ein Gateway mit allen Peers. Mit dem letzten Gateway verschwindet der Cloud Router.
func (c *Client) DeleteGateway(ctx context.Context, key, gateway string) error {
	return c.do(ctx, http.MethodDelete, key, crPath("gateways", gateway), nil, nil)
}

// RotateGatewayKeys erzeugt ein neues Schluesselpaar fuer das Gateway (alle Peers brauchen danach die neue Konfiguration).
func (c *Client) RotateGatewayKeys(ctx context.Context, key, gateway string) error {
	return c.do(ctx, http.MethodPost, key, crPath("gateways", gateway, "rotate-keys"), nil, nil)
}

// ResetGatewayTraffic setzt die Verkehrszaehler des Gateways zurueck.
func (c *Client) ResetGatewayTraffic(ctx context.Context, key, gateway string) error {
	return c.do(ctx, http.MethodPost, key, crPath("gateways", gateway, "reset-traffic"), nil, nil)
}

// SetOSPF schaltet OSPF am Gateway ein bzw. aendert es.
func (c *Client) SetOSPF(ctx context.Context, key, gateway, area string, version, cost int) error {
	return c.do(ctx, http.MethodPut, key, crPath("gateways", gateway, "ospf"), map[string]any{"area_id": area, "version": version, "cost": cost}, nil)
}

// DeleteOSPF schaltet OSPF am Gateway aus.
func (c *Client) DeleteOSPF(ctx context.Context, key, gateway string) error {
	return c.do(ctx, http.MethodDelete, key, crPath("gateways", gateway, "ospf"), nil, nil)
}

// CreatePeer legt einen Peer am Gateway an; Schluessel erzeugt der Cloud Router.
func (c *Client) CreatePeer(ctx context.Context, key, gateway, name string) (*CRPeer, error) {
	var out CRPeer
	return &out, c.do(ctx, http.MethodPost, key, crPath("gateways", gateway, "peers"), map[string]string{"name": name}, &out)
}

// Peer liefert einen Peer mit seinen AllowedIPs.
func (c *Client) Peer(ctx context.Context, key, peer string) (*CRPeer, error) {
	var out CRPeer
	return &out, c.get(ctx, key, crPath("peers", peer), &out)
}

// CRPeerPatch: was sich an einem Peer aendert (nil = bleibt). Keepalive als hh:mm:ss, IPv4/IPv6 in CIDR.
type CRPeerPatch struct {
	Name         *string `json:"name,omitempty"`
	DNSServer    *string `json:"dns_server,omitempty"`
	Keepalive    *string `json:"keepalive,omitempty"`
	Endpoint     *string `json:"endpoint,omitempty"`
	EndpointPort *int    `json:"endpoint_port,omitempty"`
	IPv4         *string `json:"ipv4,omitempty"`
	IPv6         *string `json:"ipv6,omitempty"`
	Disabled     *bool   `json:"disabled,omitempty"`
	SiteToSite   *bool   `json:"site_to_site,omitempty"`
}

// Empty: es aendert sich nichts.
func (p CRPeerPatch) Empty() bool {
	return p.Name == nil && p.DNSServer == nil && p.Keepalive == nil && p.Endpoint == nil && p.EndpointPort == nil && p.IPv4 == nil && p.IPv6 == nil &&
		p.Disabled == nil && p.SiteToSite == nil
}

// PatchPeer aendert einen Peer.
func (c *Client) PatchPeer(ctx context.Context, key, peer string, p CRPeerPatch) (*CRPeer, error) {
	var out CRPeer
	return &out, c.do(ctx, http.MethodPatch, key, crPath("peers", peer), p, &out)
}

// DeletePeer loescht einen Peer.
func (c *Client) DeletePeer(ctx context.Context, key, peer string) error {
	return c.do(ctx, http.MethodDelete, key, crPath("peers", peer), nil, nil)
}

// PeerConfig liefert die fertige WireGuard-Konfiguration eines Peers (mit privatem Schluessel).
func (c *Client) PeerConfig(ctx context.Context, key, peer string) (string, error) {
	var out struct {
		Config string `json:"config"`
	}
	return out.Config, c.get(ctx, key, crPath("peers", peer, "config"), &out)
}

// RotatePeerKeys erzeugt ein neues Schluesselpaar fuer den Peer.
func (c *Client) RotatePeerKeys(ctx context.Context, key, peer string) error {
	return c.do(ctx, http.MethodPost, key, crPath("peers", peer, "rotate-keys"), nil, nil)
}

// RotatePeerPSK erzeugt einen neuen Preshared Key fuer den Peer.
func (c *Client) RotatePeerPSK(ctx context.Context, key, peer string) error {
	return c.do(ctx, http.MethodPost, key, crPath("peers", peer, "rotate-preshared-key"), nil, nil)
}

// AddAllowedIP ergaenzt ein Netz in den AllowedIPs des Peers (wirkt sofort) und liefert den Peer.
func (c *Client) AddAllowedIP(ctx context.Context, key, peer, network string) (*CRPeer, error) {
	var out CRPeer
	return &out, c.do(ctx, http.MethodPost, key, crPath("peers", peer, "allowed-ips"), map[string]string{"network": network}, &out)
}

// DeleteAllowedIP entfernt einen Eintrag der AllowedIPs.
func (c *Client) DeleteAllowedIP(ctx context.Context, key, peer string, id int64) error {
	return c.do(ctx, http.MethodDelete, key, crPath("peers", peer, "allowed-ips", id64(id)), nil, nil)
}

// Routes listet die Routen eines Cloud Routers (auch System-Routen).
func (c *Client) Routes(ctx context.Context, key, router string) ([]CRRoute, error) {
	var out []CRRoute
	return out, c.get(ctx, key, crPath("cloud-routers", router, "routes"), &out)
}

// CRRouteInput ist eine neue Route: Ziel in CIDR, Gateway = Tunnel-Adresse des Peers, Peer = dessen Kennung.
type CRRouteInput struct {
	Destination string `json:"destination"`
	Gateway     string `json:"gateway"`
	Peer        string `json:"peer"`
	Distance    int    `json:"distance,omitempty"`
}

// CreateRoute legt eine Route an.
func (c *Client) CreateRoute(ctx context.Context, key, router string, in CRRouteInput) (*CRRoute, error) {
	var out CRRoute
	return &out, c.do(ctx, http.MethodPost, key, crPath("cloud-routers", router, "routes"), in, &out)
}

// SetRouteDisabled schaltet eine Route aus bzw. ein.
func (c *Client) SetRouteDisabled(ctx context.Context, key, router string, id int64, disabled bool) error {
	return c.do(ctx, http.MethodPatch, key, crPath("cloud-routers", router, "routes", id64(id)), map[string]bool{"disabled": disabled}, nil)
}

// DeleteRoute loescht eine Route.
func (c *Client) DeleteRoute(ctx context.Context, key, router string, id int64) error {
	return c.do(ctx, http.MethodDelete, key, crPath("cloud-routers", router, "routes", id64(id)), nil, nil)
}

// PortForwards listet die Portmappings eines Gateways.
func (c *Client) PortForwards(ctx context.Context, key, gateway string) ([]CRPortForward, error) {
	var out []CRPortForward
	return out, c.get(ctx, key, crPath("gateways", gateway, "port-forwards"), &out)
}

// CRPortForwardInput ist ein neues Portmapping. PublicIP: "server" (Adresse des Servers) oder "router" (eigene IP).
type CRPortForwardInput struct {
	Destination string `json:"destination"`
	TargetPort  int    `json:"target_port"`
	Protocol    string `json:"protocol"`
	Name        string `json:"name,omitempty"`
	PublicIP    string `json:"public_ip,omitempty"`
}

// CreatePortForward legt ein Portmapping an.
func (c *Client) CreatePortForward(ctx context.Context, key, gateway string, in CRPortForwardInput) (*CRPortForward, error) {
	var out CRPortForward
	return &out, c.do(ctx, http.MethodPost, key, crPath("gateways", gateway, "port-forwards"), in, &out)
}

// SetPortForwardDisabled schaltet ein Portmapping aus bzw. ein.
func (c *Client) SetPortForwardDisabled(ctx context.Context, key, gateway string, id int64, disabled bool) error {
	return c.do(ctx, http.MethodPatch, key, crPath("gateways", gateway, "port-forwards", id64(id)), map[string]bool{"disabled": disabled}, nil)
}

// DeletePortForward loescht ein Portmapping.
func (c *Client) DeletePortForward(ctx context.Context, key, gateway string, id int64) error {
	return c.do(ctx, http.MethodDelete, key, crPath("gateways", gateway, "port-forwards", id64(id)), nil, nil)
}

// CreatePublicIP gibt dem Cloud Router eine eigene oeffentliche IPv6-Adresse.
func (c *Client) CreatePublicIP(ctx context.Context, key, router string) (*CRPublicIP, error) {
	var out CRPublicIP
	return &out, c.do(ctx, http.MethodPost, key, crPath("cloud-routers", router, "public-ips"), nil, &out)
}

// SetPublicIPDisabled schaltet eine oeffentliche IP aus bzw. ein.
func (c *Client) SetPublicIPDisabled(ctx context.Context, key, router string, id int64, disabled bool) error {
	return c.do(ctx, http.MethodPatch, key, crPath("cloud-routers", router, "public-ips", id64(id)), map[string]bool{"disabled": disabled}, nil)
}

// DeletePublicIP entfernt eine oeffentliche IP.
func (c *Client) DeletePublicIP(ctx context.Context, key, router string, id int64) error {
	return c.do(ctx, http.MethodDelete, key, crPath("cloud-routers", router, "public-ips", id64(id)), nil, nil)
}

// CRCount ist ein Stand mit Grenze (Limit < 0 = unbekannt bzw. unbegrenzt).
type CRCount struct {
	Used  int
	Limit int
}

// Full: die Grenze ist erreicht.
func (c CRCount) Full() bool { return c.Limit >= 0 && c.Used >= c.Limit }

// CRAccount ist der Stand des Kontos fuer den Cloud Router (GET /me, Grenzen notfalls aus GET /plans).
type CRAccount struct {
	Plan           string
	Routers        CRCount
	Gateways       CRCount
	Peers          CRCount
	TrafficUsedGB  float64
	TrafficLimitGB float64 // 0 = unbekannt
	Throttled      bool    // Traffic aufgebraucht: der Cloud Router ist gedrosselt
	Counted        bool    // die API hat den Stand geliefert (sonst zaehlt der Aufrufer selbst)
}

// CloudAccount liest Kontoklasse, Traffic und - wenn die API sie liefert - den Stand von Cloud Routern, Gateways
// und Peers.
func (c *Client) CloudAccount(ctx context.Context, key string) (*CRAccount, error) {
	type count struct {
		Used    float64  `json:"used"`
		Limit   *float64 `json:"limit"`
		Limited bool     `json:"limited"`
	}
	var me struct {
		Plan struct {
			Name string `json:"name"`
		} `json:"plan"`
		Usage map[string]count `json:"usage"`
	}
	if err := c.get(ctx, key, "/me", &me); err != nil {
		return nil, err
	}
	a := &CRAccount{Plan: me.Plan.Name, Routers: CRCount{Limit: -1}, Gateways: CRCount{Limit: -1}, Peers: CRCount{Limit: -1}}
	set := func(dst *CRCount, name string) bool {
		u, ok := me.Usage[name]
		if !ok {
			return false
		}
		dst.Used = int(u.Used)
		if u.Limit != nil {
			dst.Limit = int(*u.Limit)
		}
		return true
	}
	r, g, p := set(&a.Routers, "cloud_routers"), set(&a.Gateways, "vpn_gateways"), set(&a.Peers, "vpn_peers")
	a.Counted = r && g && p
	if t, ok := me.Usage["vpn_traffic_gb"]; ok {
		a.TrafficUsedGB, a.Throttled = t.Used, t.Limited
		if t.Limit != nil {
			a.TrafficLimitGB = *t.Limit
		}
	}
	return a, nil
}
