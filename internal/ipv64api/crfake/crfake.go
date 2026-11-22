// Package crfake ist ein nachgebauter Cloud Router 64 fuer Tests: die Routen der API v2 (Cloud Router, Gateways,
// Peers, AllowedIPs, Routen, Portmapping, oeffentliche IPs, OSPF, GET /me) mit denselben Zustaenden und Ablehnungen
// wie das Original - 202 und "creating/applying/deleting", 409 solange etwas laeuft, 403 an der Grenze der
// Kontoklasse. Wartezeiten sind einstellbar, die Uhr laesst sich vorstellen (Advance), damit Tests nicht warten.
package crfake

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Key ist der API-Key, den der nachgebaute Server annimmt.
const Key = "crfakekey0123456789abcdefghijklmn"

// Server ist der nachgebaute Cloud Router.
type Server struct {
	*httptest.Server
	mu     sync.Mutex
	offset time.Duration
	seq    int64
	rs     []*router

	// Einstellungen (vor der ersten Anfrage setzen bzw. ueber die Methoden)
	Delay    map[string]time.Duration // router, peer, patch, route, route_patch, delete, gateway_delete, portfwd, publicip
	Routers  int                      // Grenzen der Kontoklasse
	Gateways int
	Peers    int
	Plan     string
	NoCounts bool // GET /me ohne den Stand von Cloud Routern, Gateways und Peers (aelterer Stand der API)
	Throttle bool // Traffic aufgebraucht

	calls  []string
	mkPeer func(g *gateway, name string, ready time.Time) *peer
	fail   map[string]int // "METHOD /pfad" -> Status, einmalig
}

type network struct {
	id  int64
	net string
}

type peer struct {
	tok, name       string
	gw              *gateway
	busyUntil       time.Time
	created         time.Time // ab dann gibt es Schluessel und Konfiguration
	deleting        bool
	goneAt          time.Time
	disabled, s2s   bool
	ip4, ip6        string
	dns, endpoint   string
	endpointPort    int
	keepalive       string
	pub             string
	psk             bool
	allowed         []network
	handshake       string
	currentEP       string
	trafIn, trafOut float64
}

type portfwd struct {
	id                int64
	name, dst, proto  string
	port              int
	pub               string
	disabled, del     bool
	busyUntil, goneAt time.Time
}

type gateway struct {
	tok, name       string
	r               *router
	created         time.Time
	busyUntil       time.Time
	deleting        bool
	goneAt          time.Time
	disabled        bool
	ip4, ip6        string
	port            int
	pub             string
	ospf            *[3]string // area, version, cost
	needPeer        bool       // der erste Peer entsteht, sobald das Gateway fertig ist
	peers           []*peer
	fwds            []*portfwd
	trafIn, trafOut float64
}

type route struct {
	id                int64
	dst, gw           string
	dist              int
	peer              *peer
	disabled, del     bool
	busyUntil, goneAt time.Time
}

type pubip struct {
	id                int64
	ip                string
	disabled, del     bool
	busyUntil, goneAt time.Time
}

type router struct {
	tok, name string
	gws       []*gateway
	routes    []*route
	ips       []*pubip
}

// New startet den nachgebauten Server mit den gemessenen Wartezeiten des Originals und der Kontoklasse Company.
func New() *Server {
	s := &Server{Routers: 25, Gateways: 32, Peers: 64, Plan: "Company", fail: map[string]int{}, Delay: map[string]time.Duration{
		"router": 6 * time.Second, "peer": 4 * time.Second, "patch": 3 * time.Second, "route": 34 * time.Second, "route_patch": 4 * time.Second,
		"delete": 6 * time.Second, "gateway_delete": 13 * time.Second, "portfwd": 4 * time.Second, "publicip": 4 * time.Second}}
	s.Server = httptest.NewServer(s.mux())
	return s
}

// Fast setzt alle Wartezeiten auf d (z. B. 0 fuer Tests ohne Warten).
func (s *Server) Fast(d time.Duration) *Server {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k := range s.Delay {
		s.Delay[k] = d
	}
	return s
}

// Advance stellt die Uhr des Servers vor.
func (s *Server) Advance(d time.Duration) {
	s.mu.Lock()
	s.offset += d
	s.mu.Unlock()
}

// FailOnce laesst die naechste Anfrage "METHOD /pfad" mit diesem Status scheitern.
func (s *Server) FailOnce(call string, status int) {
	s.mu.Lock()
	s.fail[call] = status
	s.mu.Unlock()
}

// Calls liefert die bisherigen Anfragen ("METHOD /pfad") und leert die Liste.
func (s *Server) Calls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.calls
	s.calls = nil
	return out
}

// Count zaehlt Cloud Router, Gateways und Peers (wie GET /me).
func (s *Server) Count() (routers, gateways, peers int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purge()
	if s.mkPeer != nil {
		s.firstPeers()
	}
	return s.count()
}

// Connect meldet einen Peer als verbunden (Handshake, Gegenstelle, Verkehr).
func (s *Server) Connect(peerTok, endpoint string, in, out float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p := s.peer(peerTok); p != nil {
		p.handshake, p.currentEP, p.trafIn, p.trafOut = "22s", endpoint, in, out
	}
}

// fakeKey ist ein gueltig geformter WireGuard-Schluessel (32 Byte, Base64), fest zu Art und Nummer.
func fakeKey(kind byte, n int64) string {
	var b [32]byte
	b[0] = kind
	binary.BigEndian.PutUint64(b[24:], uint64(n))
	return base64.StdEncoding.EncodeToString(b[:])
}

// tokNum ist die Nummer in einer Kennung.
func tokNum(tok string) int64 {
	n, _ := strconv.ParseInt(tok[1:], 10, 64)
	return n
}

func (s *Server) now() time.Time { return time.Now().Add(s.offset) }

func (s *Server) tok(prefix string) string {
	s.seq++
	return fmt.Sprintf("%s%031d", prefix, s.seq)
}

func (s *Server) count() (r, g, p int) {
	for _, x := range s.rs {
		r++
		for _, gw := range x.gws {
			g++
			p += len(gw.peers)
		}
	}
	return
}

// purge entfernt, was fertig geloescht ist; ein Cloud Router ohne Gateway verschwindet.
func (s *Server) purge() {
	now := s.now()
	var rs []*router
	for _, r := range s.rs {
		var gws []*gateway
		for _, g := range r.gws {
			if g.deleting && !now.Before(g.goneAt) {
				continue
			}
			var ps []*peer
			for _, p := range g.peers {
				if !(p.deleting && !now.Before(p.goneAt)) {
					ps = append(ps, p)
				}
			}
			g.peers = ps
			var fs []*portfwd
			for _, f := range g.fwds {
				if !(f.del && !now.Before(f.goneAt)) {
					fs = append(fs, f)
				}
			}
			g.fwds = fs
			gws = append(gws, g)
		}
		r.gws = gws
		var rts []*route
		for _, x := range r.routes {
			if !(x.del && !now.Before(x.goneAt)) {
				rts = append(rts, x)
			}
		}
		r.routes = rts
		var ips []*pubip
		for _, x := range r.ips {
			if !(x.del && !now.Before(x.goneAt)) {
				ips = append(ips, x)
			}
		}
		r.ips = ips
		if len(r.gws) > 0 {
			rs = append(rs, r)
		}
	}
	s.rs = rs
}

func (s *Server) router(tok string) *router {
	for _, r := range s.rs {
		if r.tok == tok {
			return r
		}
	}
	return nil
}

func (s *Server) gateway(tok string) *gateway {
	for _, r := range s.rs {
		for _, g := range r.gws {
			if g.tok == tok {
				return g
			}
		}
	}
	return nil
}

func (s *Server) peer(tok string) *peer {
	for _, r := range s.rs {
		for _, g := range r.gws {
			for _, p := range g.peers {
				if p.tok == tok {
					return p
				}
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------- Ausgabe

func nul(v string) any {
	if v == "" {
		return nil
	}
	return v
}

func (s *Server) gwState(g *gateway) string {
	now := s.now()
	switch {
	case g.deleting:
		return "deleting"
	case now.Before(g.created):
		return "creating"
	case now.Before(g.busyUntil):
		return "applying"
	}
	return "ready"
}

func (s *Server) peerState(p *peer) string {
	if p.deleting {
		return "deleting"
	}
	if s.now().Before(p.busyUntil) {
		return "applying"
	}
	return "ready"
}

func (s *Server) rowState(del bool, busyUntil time.Time) string {
	if del {
		return "deleting"
	}
	if s.now().Before(busyUntil) {
		return "applying"
	}
	return "ready"
}

func (s *Server) peerOut(p *peer, detail bool) map[string]any {
	o := map[string]any{"id": p.tok, "name": p.name, "state": s.peerState(p), "disabled": p.disabled, "site_to_site": p.s2s, "ipv4": nul(p.ip4), "ipv6": nul(p.ip6),
		"dns_server": nul(p.dns), "endpoint": nul(p.endpoint), "endpoint_port": nil, "keepalive": p.keepalive, "public_key": nil, "has_preshared_key": p.psk,
		"current_endpoint": nul(p.currentEP), "last_handshake": nul(p.handshake), "traffic_bytes": map[string]float64{"in": p.trafIn, "out": p.trafOut}}
	if p.endpointPort != 0 {
		o["endpoint_port"] = p.endpointPort
	}
	if !s.now().Before(p.created) {
		o["public_key"] = p.pub
	}
	if detail {
		list := []map[string]any{}
		for _, n := range p.allowed {
			list = append(list, map[string]any{"id": n.id, "network": n.net})
		}
		o["allowed_ips"] = list
	}
	return o
}

func (s *Server) gwOut(g *gateway, detail bool) map[string]any {
	o := map[string]any{"id": g.tok, "name": g.name, "state": s.gwState(g), "disabled": g.disabled, "traffic_limited": s.Throttle,
		"server": map[string]string{"name": "vpn-test1", "hostname": "vpn-test1.ipv64.net", "location": "Frankfurt"}, "listen_port": g.port,
		"ipv4": nul(g.ip4), "ipv6": nul(g.ip6), "public_key": g.pub, "ospf": nil, "traffic_bytes": map[string]float64{"in": g.trafIn, "out": g.trafOut},
		"created_at": "2026-11-22T12:00:00+01:00"}
	if g.ospf != nil { // wie das Original: Werte der Datenbank als Zeichenketten
		o["ospf"] = map[string]string{"area_id": g.ospf[0], "ospf_version": g.ospf[1], "cost": g.ospf[2]}
	}
	if detail {
		ps := []map[string]any{}
		for _, p := range g.peers {
			ps = append(ps, s.peerOut(p, false))
		}
		o["peers"] = ps
	}
	return o
}

func (s *Server) routerOut(r *router, detail bool) map[string]any {
	gws := []map[string]any{}
	for _, g := range r.gws {
		gws = append(gws, s.gwOut(g, detail))
	}
	o := map[string]any{"id": r.tok, "name": r.name, "vrf": "vrf-" + r.tok[len(r.tok)-4:], "traffic_limited": s.Throttle, "gateways": gws}
	if detail {
		ips := []map[string]any{}
		for _, i := range r.ips {
			ips = append(ips, s.ipOut(i))
		}
		o["public_ips"] = ips
	}
	return o
}

func (s *Server) routeOut(x *route) map[string]any {
	o := map[string]any{"id": x.id, "destination": x.dst, "gateway": x.gw, "distance": x.dist, "peer": nil, "system": x.peer == nil, "disabled": x.disabled,
		"state": s.rowState(x.del, x.busyUntil)}
	if x.peer != nil {
		o["peer"] = x.peer.tok
	}
	return o
}

func (s *Server) fwdOut(f *portfwd) map[string]any {
	return map[string]any{"id": f.id, "name": f.name, "destination": f.dst, "target_port": f.port, "protocol": f.proto, "public_port": 40000 + int(f.id), "public_ip": f.pub,
		"disabled": f.disabled, "state": s.rowState(f.del, f.busyUntil)}
}

func (s *Server) ipOut(i *pubip) map[string]any {
	return map[string]any{"id": i.id, "ip": i.ip, "type": "ipv6", "disabled": i.disabled, "state": s.rowState(i.del, i.busyUntil), "created_at": "2026-11-22T12:00:00+01:00"}
}

func send(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if status != http.StatusNoContent {
		_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
	}
}

func fail(w http.ResponseWriter, status int, code, detail string, extra map[string]any) {
	p := map[string]any{"type": "https://ipv64.net/api/v2/errors#" + code, "title": http.StatusText(status), "status": status, "detail": detail, "code": code}
	for k, v := range extra {
		p[k] = v
	}
	w.Header().Set("Content-Type", "application/problem+json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(p)
}

// ---------------------------------------------------------------- Routen

type body map[string]any

func (b body) has(k string) bool { _, ok := b[k]; return ok }

func (b body) str(k string) string {
	switch v := b[k].(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	return ""
}

func (b body) boolp(k string) *bool {
	if v, ok := b[k].(bool); ok {
		return &v
	}
	return nil
}

func (b body) num(k string, def int) int {
	if v, ok := b[k].(float64); ok {
		return int(v)
	}
	return def
}

// cidr prueft eine Adresse in CIDR-Schreibweise der Familie fam (4 oder 6).
func cidr(v string, fam int) bool {
	p, err := netip.ParsePrefix(v)
	if err != nil || p.Bits() < 1 {
		return false
	}
	return (fam == 4) == p.Addr().Is4()
}

type handler func(w http.ResponseWriter, r *http.Request, b body)

// wrap: Anmeldung, einmalige Fehler, Rumpf lesen, aufraeumen - alles unter der Sperre.
func (s *Server) wrap(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		call := r.Method + " " + r.URL.Path
		s.calls = append(s.calls, call)
		if r.Header.Get("Authorization") != "Bearer "+Key {
			fail(w, http.StatusUnauthorized, "unauthorized", "bad key", nil)
			return
		}
		if st, ok := s.fail[call]; ok {
			delete(s.fail, call)
			if st == http.StatusTooManyRequests {
				fail(w, st, "rate_limited", "Too many requests (account). Retry in 1 seconds.", map[string]any{"retry_after": 1})
			} else {
				fail(w, st, "unknown_result", "simulated failure", nil)
			}
			return
		}
		s.purge()
		s.firstPeers()
		b := body{}
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&b)
		}
		h(w, r, b)
	}
}

func (s *Server) mux() *http.ServeMux {
	m := http.NewServeMux()
	h := func(pattern string, fn handler) { m.HandleFunc(pattern, s.wrap(fn)) }
	busyGW := func(w http.ResponseWriter, g *gateway) bool {
		switch s.gwState(g) {
		case "deleting":
			fail(w, 409, "gateway_deleting", "This gateway is being deleted.", nil)
			return true
		case "creating", "applying":
			fail(w, 409, "gateway_busy", "The gateway is being configured. Try again shortly.", map[string]any{"retry_after": 10})
			return true
		}
		return false
	}
	busyPeer := func(w http.ResponseWriter, p *peer) bool {
		switch s.peerState(p) {
		case "deleting":
			fail(w, 409, "peer_deleting", "This peer is being deleted.", nil)
			return true
		case "applying":
			fail(w, 409, "peer_busy", "The peer is being configured. Try again shortly.", map[string]any{"retry_after": 10})
			return true
		}
		return false
	}
	findR := func(w http.ResponseWriter, r *http.Request) *router {
		x := s.router(r.PathValue("token"))
		if x == nil {
			fail(w, 404, "router_not_found", "Cloud router not found.", nil)
		}
		return x
	}
	findG := func(w http.ResponseWriter, r *http.Request) *gateway {
		x := s.gateway(r.PathValue("token"))
		if x == nil {
			fail(w, 404, "gateway_not_found", "Gateway not found.", nil)
		}
		return x
	}
	findP := func(w http.ResponseWriter, r *http.Request) *peer {
		x := s.peer(r.PathValue("token"))
		if x == nil {
			fail(w, 404, "peer_not_found", "Peer not found.", nil)
		}
		return x
	}
	rowID := func(r *http.Request) int64 {
		n, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
		return n
	}

	h("GET /me", func(w http.ResponseWriter, r *http.Request, _ body) {
		nr, ng, np := s.count()
		usage := map[string]any{"vpn_traffic_gb": map[string]any{"used": 12.4, "limit": 10240, "limited": s.Throttle}, "dyndns_updates_24h": map[string]any{"used": 1, "limit": nil}}
		if !s.NoCounts {
			usage["cloud_routers"] = map[string]int{"used": nr, "limit": s.Routers}
			usage["vpn_gateways"] = map[string]int{"used": ng, "limit": s.Gateways}
			usage["vpn_peers"] = map[string]int{"used": np, "limit": s.Peers}
		}
		send(w, 200, map[string]any{"id": 1, "email": "test@example.org", "username": "tester", "plan": map[string]any{"id": 5, "name": s.Plan, "valid_until": nil}, "usage": usage})
	})

	// Cloud Router
	h("GET /cloud-routers", func(w http.ResponseWriter, r *http.Request, _ body) {
		out := []map[string]any{}
		for _, x := range s.rs {
			out = append(out, s.routerOut(x, false))
		}
		send(w, 200, out)
	})
	newGateway := func(x *router, name string) *gateway {
		n := len(x.gws)
		g := &gateway{tok: s.tok("g"), name: name, r: x, created: s.now().Add(s.Delay["router"]), ip4: fmt.Sprintf("10.7.%d.1/24", n), ip6: fmt.Sprintf("fd64:%x::1/64", n),
			port: 23541 + int(s.seq), pub: fakeKey('G', s.seq)}
		if n == 0 {
			g.ip6 = "fd64::1/64"
		}
		if g.name == "" {
			g.name = "VPN Gateway"
		}
		x.gws = append(x.gws, g)
		return g
	}
	newPeer := func(g *gateway, name string, ready time.Time) *peer {
		g4, _ := netip.ParsePrefix(g.ip4)
		g6, _ := netip.ParsePrefix(g.ip6)
		host := 2
		used := map[string]bool{}
		for _, p := range g.peers {
			used[p.ip4] = true
		}
		a4 := g4.Addr()
		for ; ; host++ {
			b := g4.Masked().Addr().As4()
			b[3] = byte(host)
			a4 = netip.AddrFrom4(b)
			if !used[a4.String()] && !used[a4.String()+"/32"] {
				break
			}
		}
		b6 := g6.Masked().Addr().As16()
		b6[15] = byte(host)
		if name == "" {
			name = "Some Peer"
		}
		p := &peer{tok: s.tok("p"), name: name, gw: g, busyUntil: ready, created: ready, ip4: a4.String(), ip6: netip.AddrFrom16(b6).String(), dns: "86.54.11.100", keepalive: "00:00:00",
			pub: fakeKey('P', s.seq), psk: true}
		p.allowed = []network{{s.next(), "0.0.0.0/0"}, {s.next(), "::/0"}}
		g.peers = append(g.peers, p)
		return p
	}
	s.mkPeer = newPeer
	h("POST /cloud-routers", func(w http.ResponseWriter, r *http.Request, b body) {
		nr, ng, _ := s.count()
		if nr >= s.Routers {
			fail(w, 403, "limit_reached", "Cloud router limit of your plan is reached.", nil)
			return
		}
		if ng >= s.Gateways {
			fail(w, 403, "limit_reached", "Gateway limit of your plan is reached.", nil)
			return
		}
		x := &router{tok: s.tok("r"), name: b.str("name")}
		if x.name == "" {
			x.name = "Cloud Router"
		}
		x.routes = []*route{{id: s.next(), dst: "0.0.0.0/0", gw: "192.0.2.1", dist: 1}, {id: s.next(), dst: "::/0", gw: "2001:db8::1", dist: 1}}
		s.rs = append(s.rs, x)
		newGateway(x, "").needPeer = true // wie das Original: der Peer kommt erst mit dem fertigen Gateway
		send(w, 202, s.routerOut(x, true))
	})
	h("GET /cloud-routers/{token}", func(w http.ResponseWriter, r *http.Request, _ body) {
		if x := findR(w, r); x != nil {
			send(w, 200, s.routerOut(x, true))
		}
	})
	h("PATCH /cloud-routers/{token}", func(w http.ResponseWriter, r *http.Request, b body) {
		x := findR(w, r)
		if x == nil {
			return
		}
		if b.has("name") {
			if b.str("name") == "" {
				fail(w, 422, "missing_field", "Field 'name' is required.", map[string]any{"field": "name"})
				return
			}
			x.name = b.str("name")
		}
		send(w, 200, s.routerOut(x, true))
	})
	h("POST /cloud-routers/{token}/gateways", func(w http.ResponseWriter, r *http.Request, b body) {
		x := findR(w, r)
		if x == nil {
			return
		}
		if _, ng, _ := s.count(); ng >= s.Gateways {
			fail(w, 403, "limit_reached", "Gateway limit of your plan is reached.", nil)
			return
		}
		send(w, 202, s.gwOut(newGateway(x, b.str("name")), true))
	})

	// Gateways
	h("GET /gateways/{token}", func(w http.ResponseWriter, r *http.Request, _ body) {
		if g := findG(w, r); g != nil {
			send(w, 200, s.gwOut(g, true))
		}
	})
	h("PATCH /gateways/{token}", func(w http.ResponseWriter, r *http.Request, b body) {
		g := findG(w, r)
		if g == nil {
			return
		}
		dis := b.boolp("disabled")
		if (b.has("ipv4") || b.has("ipv6") || dis != nil) && busyGW(w, g) {
			return
		}
		for f, fam := range map[string]int{"ipv4": 4, "ipv6": 6} {
			if b.has(f) && b.str(f) != "" && !cidr(b.str(f), fam) {
				fail(w, 422, "invalid_field", "Field '"+f+"' must be an address in CIDR notation.", map[string]any{"field": f})
				return
			}
		}
		if b.has("name") {
			g.name = b.str("name")
		}
		if b.has("ipv4") {
			g.ip4, g.busyUntil = b.str("ipv4"), s.now().Add(s.Delay["patch"])
		}
		if b.has("ipv6") {
			g.ip6, g.busyUntil = b.str("ipv6"), s.now().Add(s.Delay["patch"])
		}
		if dis != nil && *dis != g.disabled {
			g.disabled, g.busyUntil = *dis, s.now().Add(s.Delay["patch"])
		}
		send(w, 200, s.gwOut(g, true))
	})
	h("DELETE /gateways/{token}", func(w http.ResponseWriter, r *http.Request, _ body) {
		g := findG(w, r)
		if g == nil || busyGW(w, g) {
			return
		}
		g.deleting, g.goneAt = true, s.now().Add(s.Delay["gateway_delete"])
		send(w, 202, s.gwOut(g, false))
	})
	h("POST /gateways/{token}/rotate-keys", func(w http.ResponseWriter, r *http.Request, _ body) {
		g := findG(w, r)
		if g == nil || busyGW(w, g) {
			return
		}
		g.pub, g.busyUntil = fakeKey('G', s.next()), s.now().Add(s.Delay["patch"])
		send(w, 202, s.gwOut(g, false))
	})
	h("POST /gateways/{token}/reset-traffic", func(w http.ResponseWriter, r *http.Request, _ body) {
		if g := findG(w, r); g != nil {
			g.trafIn, g.trafOut = 0, 0
			send(w, 200, s.gwOut(g, false))
		}
	})
	h("PUT /gateways/{token}/ospf", func(w http.ResponseWriter, r *http.Request, b body) {
		g := findG(w, r)
		if g == nil || busyGW(w, g) {
			return
		}
		area := b.str("area_id")
		if area == "" {
			area = "0.0.0.0"
		}
		if a, err := netip.ParseAddr(area); err != nil || !a.Is4() {
			fail(w, 422, "invalid_field", "Field 'area_id' must look like 0.0.0.0.", map[string]any{"field": "area_id"})
			return
		}
		g.ospf = &[3]string{area, strconv.Itoa(b.num("version", 2)), strconv.Itoa(b.num("cost", 1))}
		g.busyUntil = s.now().Add(s.Delay["patch"])
		send(w, 202, s.gwOut(g, false))
	})
	h("DELETE /gateways/{token}/ospf", func(w http.ResponseWriter, r *http.Request, _ body) {
		g := findG(w, r)
		if g == nil || busyGW(w, g) {
			return
		}
		if g.ospf == nil {
			fail(w, 404, "not_found", "OSPF is not enabled on this gateway.", nil)
			return
		}
		g.ospf, g.busyUntil = nil, s.now().Add(s.Delay["patch"])
		send(w, 202, s.gwOut(g, false))
	})

	// Portmapping
	h("GET /gateways/{token}/port-forwards", func(w http.ResponseWriter, r *http.Request, _ body) {
		if g := findG(w, r); g != nil {
			out := []map[string]any{}
			for _, f := range g.fwds {
				out = append(out, s.fwdOut(f))
			}
			send(w, 200, out)
		}
	})
	h("POST /gateways/{token}/port-forwards", func(w http.ResponseWriter, r *http.Request, b body) {
		g := findG(w, r)
		if g == nil {
			return
		}
		dst, port, proto, pub := b.str("destination"), b.num("target_port", 0), strings.ToLower(b.str("protocol")), b.str("public_ip")
		if pub == "" {
			pub = "server"
		}
		switch {
		case func() bool { _, err := netip.ParseAddr(dst); return err != nil }():
			fail(w, 422, "invalid_field", "Field 'destination' must be an IP address.", map[string]any{"field": "destination"})
			return
		case port < 1 || port > 65499:
			fail(w, 422, "invalid_field", "Field 'target_port' is out of range.", map[string]any{"field": "target_port"})
			return
		case proto != "tcp" && proto != "udp":
			fail(w, 422, "invalid_field", "Field 'protocol' must be tcp or udp.", map[string]any{"field": "protocol"})
			return
		case pub != "server" && pub != "router":
			fail(w, 422, "invalid_field", "Field 'public_ip' must be server or router.", map[string]any{"field": "public_ip"})
			return
		case pub == "router" && len(g.r.ips) == 0:
			fail(w, 409, "no_public_ip", "The cloud router has no public ipv6 address. Add one first.", nil)
			return
		}
		for _, f := range g.fwds {
			if f.dst == dst && f.port == port && f.proto == proto {
				fail(w, 409, "duplicate", "This port forward already exists.", nil)
				return
			}
		}
		f := &portfwd{id: s.next(), name: b.str("name"), dst: dst, port: port, proto: proto, pub: pub, busyUntil: s.now().Add(s.Delay["portfwd"])}
		g.fwds = append(g.fwds, f)
		send(w, 202, s.fwdOut(f))
	})
	findFwd := func(w http.ResponseWriter, r *http.Request) *portfwd {
		g := findG(w, r)
		if g == nil {
			return nil
		}
		for _, f := range g.fwds {
			if f.id == rowID(r) {
				if s.rowState(f.del, f.busyUntil) != "ready" {
					fail(w, 409, "busy", "This port forward is being applied. Try again shortly.", nil)
					return nil
				}
				return f
			}
		}
		fail(w, 404, "not_found", "Port forward not found.", nil)
		return nil
	}
	h("PATCH /gateways/{token}/port-forwards/{id}", func(w http.ResponseWriter, r *http.Request, b body) {
		if f := findFwd(w, r); f != nil {
			if d := b.boolp("disabled"); d != nil {
				f.disabled, f.busyUntil = *d, s.now().Add(s.Delay["route_patch"])
			}
			send(w, 202, s.fwdOut(f))
		}
	})
	h("DELETE /gateways/{token}/port-forwards/{id}", func(w http.ResponseWriter, r *http.Request, _ body) {
		if f := findFwd(w, r); f != nil {
			f.del, f.goneAt = true, s.now().Add(s.Delay["delete"])
			send(w, 202, map[string]any{"id": f.id, "state": "deleting"})
		}
	})

	// Peers
	h("GET /gateways/{token}/peers", func(w http.ResponseWriter, r *http.Request, _ body) {
		if g := findG(w, r); g != nil {
			out := []map[string]any{}
			for _, p := range g.peers {
				out = append(out, s.peerOut(p, false))
			}
			send(w, 200, out)
		}
	})
	h("POST /gateways/{token}/peers", func(w http.ResponseWriter, r *http.Request, b body) {
		g := findG(w, r)
		if g == nil || busyGW(w, g) {
			return
		}
		if _, _, np := s.count(); np >= s.Peers {
			fail(w, 403, "limit_reached", "Peer limit of your plan is reached.", nil)
			return
		}
		send(w, 202, s.peerOut(newPeer(g, b.str("name"), s.now().Add(s.Delay["peer"])), true))
	})
	h("GET /peers/{token}", func(w http.ResponseWriter, r *http.Request, _ body) {
		if p := findP(w, r); p != nil {
			send(w, 200, s.peerOut(p, true))
		}
	})
	h("PATCH /peers/{token}", func(w http.ResponseWriter, r *http.Request, b body) {
		p := findP(w, r)
		if p == nil {
			return
		}
		if b.has("dns_server") && b.str("dns_server") != "" {
			if _, err := netip.ParseAddr(b.str("dns_server")); err != nil {
				fail(w, 422, "invalid_field", "Field 'dns_server' must be an IP address or empty.", map[string]any{"field": "dns_server"})
				return
			}
		}
		ka := b.str("keepalive")
		if b.has("keepalive") {
			if ka == "" || ka == "0" {
				ka = "00:00:00"
			}
			if len(ka) != 8 || ka[2] != ':' || ka[5] != ':' {
				fail(w, 422, "invalid_field", "Field 'keepalive' must be hh:mm:ss.", map[string]any{"field": "keepalive"})
				return
			}
		}
		for f, fam := range map[string]int{"ipv4": 4, "ipv6": 6} {
			if !b.has(f) || b.str(f) == "" {
				continue
			}
			if !cidr(b.str(f), fam) {
				fail(w, 422, "invalid_field", "Field '"+f+"' must be an address in CIDR notation.", map[string]any{"field": f})
				return
			}
			for _, o := range p.gw.peers {
				if o != p && ((fam == 4 && o.ip4 == b.str(f)) || (fam == 6 && o.ip6 == b.str(f))) {
					fail(w, 409, "address_in_use", "This "+f+" address is already used by another peer.", nil)
					return
				}
			}
		}
		slow := b.has("keepalive") || b.has("endpoint") || b.has("endpoint_port") || b.has("ipv4") || b.has("ipv6") || b.boolp("disabled") != nil || b.boolp("site_to_site") != nil
		if slow && busyPeer(w, p) {
			return
		}
		if b.has("name") {
			p.name = b.str("name")
			if p.name == "" {
				p.name = "Some Peer"
			}
		}
		if b.has("dns_server") {
			p.dns = b.str("dns_server")
		}
		if b.has("keepalive") {
			p.keepalive = ka
		}
		if b.has("endpoint") {
			p.endpoint = b.str("endpoint")
		}
		if b.has("endpoint_port") {
			p.endpointPort = b.num("endpoint_port", 0)
		}
		if b.has("ipv4") {
			p.ip4 = b.str("ipv4")
		}
		if b.has("ipv6") {
			p.ip6 = b.str("ipv6")
		}
		if d := b.boolp("disabled"); d != nil {
			p.disabled = *d
		}
		if d := b.boolp("site_to_site"); d != nil {
			p.s2s = *d
		}
		if slow {
			p.busyUntil = s.now().Add(s.Delay["patch"])
			send(w, 202, s.peerOut(p, true))
			return
		}
		send(w, 200, s.peerOut(p, true))
	})
	h("DELETE /peers/{token}", func(w http.ResponseWriter, r *http.Request, _ body) {
		p := findP(w, r)
		if p == nil {
			return
		}
		if p.deleting {
			fail(w, 409, "peer_deleting", "This peer is already being deleted.", nil)
			return
		}
		p.deleting, p.goneAt = true, s.now().Add(s.Delay["delete"])
		send(w, 202, s.peerOut(p, false))
	})
	h("GET /peers/{token}/config", func(w http.ResponseWriter, r *http.Request, _ body) {
		p := findP(w, r)
		if p == nil {
			return
		}
		if s.now().Before(p.created) {
			fail(w, 409, "peer_busy", "The peer is still being created.", nil)
			return
		}
		send(w, 200, map[string]string{"peer": p.tok, "config": s.config(p)})
	})
	rotate := func(w http.ResponseWriter, r *http.Request, _ body) {
		p := findP(w, r)
		if p == nil || busyPeer(w, p) {
			return
		}
		p.pub, p.busyUntil = fakeKey('P', s.next()), s.now().Add(s.Delay["patch"])
		send(w, 202, s.peerOut(p, false))
	}
	h("POST /peers/{token}/rotate-keys", rotate)
	h("POST /peers/{token}/rotate-preshared-key", func(w http.ResponseWriter, r *http.Request, _ body) {
		p := findP(w, r)
		if p == nil || busyPeer(w, p) {
			return
		}
		p.psk, p.busyUntil = true, s.now().Add(s.Delay["patch"])
		send(w, 202, s.peerOut(p, false))
	})
	h("POST /peers/{token}/allowed-ips", func(w http.ResponseWriter, r *http.Request, b body) {
		p := findP(w, r)
		if p == nil {
			return
		}
		n := b.str("network")
		if a, err := netip.ParseAddr(n); err == nil {
			n += map[bool]string{true: "/32", false: "/128"}[a.Is4()]
		} else if _, err := netip.ParsePrefix(n); err != nil {
			fail(w, 422, "invalid_field", "Field 'network' must be an IP address or CIDR network.", map[string]any{"field": "network"})
			return
		}
		for _, x := range p.allowed {
			if x.net == n {
				fail(w, 409, "exists", "This network is already listed.", nil)
				return
			}
		}
		p.allowed = append(p.allowed, network{s.next(), n})
		send(w, 201, s.peerOut(p, true))
	})
	h("DELETE /peers/{token}/allowed-ips/{id}", func(w http.ResponseWriter, r *http.Request, _ body) {
		p := findP(w, r)
		if p == nil {
			return
		}
		for i, x := range p.allowed {
			if x.id == rowID(r) {
				p.allowed = append(p.allowed[:i], p.allowed[i+1:]...)
				send(w, 204, nil)
				return
			}
		}
		fail(w, 404, "not_found", "Network not found.", nil)
	})

	// Routen
	h("GET /cloud-routers/{token}/routes", func(w http.ResponseWriter, r *http.Request, _ body) {
		if x := findR(w, r); x != nil {
			out := []map[string]any{}
			for _, rt := range x.routes {
				out = append(out, s.routeOut(rt))
			}
			send(w, 200, out)
		}
	})
	h("POST /cloud-routers/{token}/routes", func(w http.ResponseWriter, r *http.Request, b body) {
		x := findR(w, r)
		if x == nil {
			return
		}
		dst, err := netip.ParsePrefix(b.str("destination"))
		if err != nil {
			fail(w, 422, "invalid_field", "Field 'destination' must be in CIDR notation.", map[string]any{"field": "destination"})
			return
		}
		gw, err := netip.ParseAddr(b.str("gateway"))
		if err != nil || gw.Is4() != dst.Addr().Is4() {
			fail(w, 422, "invalid_field", "Field 'gateway' must be an IP address of the same family as the destination.", map[string]any{"field": "gateway"})
			return
		}
		p := s.peer(b.str("peer"))
		if p == nil {
			fail(w, 404, "peer_not_found", "Peer not found.", nil)
			return
		}
		if p.gw.r != x {
			fail(w, 422, "invalid_field", "The peer does not belong to this cloud router.", map[string]any{"field": "peer"})
			return
		}
		rt := &route{id: s.next(), dst: b.str("destination"), gw: b.str("gateway"), dist: b.num("distance", 1), peer: p, busyUntil: s.now().Add(s.Delay["route"])}
		x.routes = append(x.routes, rt)
		send(w, 202, s.routeOut(rt))
	})
	findRoute := func(w http.ResponseWriter, r *http.Request) *route {
		x := findR(w, r)
		if x == nil {
			return nil
		}
		for _, rt := range x.routes {
			if rt.id == rowID(r) {
				if s.rowState(rt.del, rt.busyUntil) != "ready" {
					fail(w, 409, "busy", "This route is being applied. Try again shortly.", nil)
					return nil
				}
				return rt
			}
		}
		fail(w, 404, "not_found", "Route not found.", nil)
		return nil
	}
	h("PATCH /cloud-routers/{token}/routes/{id}", func(w http.ResponseWriter, r *http.Request, b body) {
		if rt := findRoute(w, r); rt != nil {
			if d := b.boolp("disabled"); d != nil {
				rt.disabled, rt.busyUntil = *d, s.now().Add(s.Delay["route_patch"])
			}
			send(w, 202, s.routeOut(rt))
		}
	})
	h("DELETE /cloud-routers/{token}/routes/{id}", func(w http.ResponseWriter, r *http.Request, _ body) {
		rt := findRoute(w, r)
		if rt == nil {
			return
		}
		if rt.peer == nil {
			fail(w, 409, "system_route", "System routes cannot be deleted.", nil)
			return
		}
		rt.del, rt.goneAt = true, s.now().Add(s.Delay["delete"])
		send(w, 202, map[string]any{"id": rt.id, "state": "deleting"})
	})

	// oeffentliche IPs
	h("GET /cloud-routers/{token}/public-ips", func(w http.ResponseWriter, r *http.Request, _ body) {
		if x := findR(w, r); x != nil {
			out := []map[string]any{}
			for _, i := range x.ips {
				out = append(out, s.ipOut(i))
			}
			send(w, 200, out)
		}
	})
	h("POST /cloud-routers/{token}/public-ips", func(w http.ResponseWriter, r *http.Request, _ body) {
		x := findR(w, r)
		if x == nil {
			return
		}
		if len(x.ips) > 0 {
			fail(w, 409, "limit_reached", "Maximum of 1 public IPv6 address per cloud router.", nil)
			return
		}
		i := &pubip{id: s.next(), ip: fmt.Sprintf("2001:db8:64::%x:1", s.seq), busyUntil: s.now().Add(s.Delay["publicip"])}
		x.ips = append(x.ips, i)
		send(w, 202, s.ipOut(i))
	})
	findIP := func(w http.ResponseWriter, r *http.Request) *pubip {
		x := findR(w, r)
		if x == nil {
			return nil
		}
		for _, i := range x.ips {
			if i.id == rowID(r) {
				if s.rowState(i.del, i.busyUntil) != "ready" {
					fail(w, 409, "busy", "This address is being applied. Try again shortly.", nil)
					return nil
				}
				return i
			}
		}
		fail(w, 404, "not_found", "Public IP not found.", nil)
		return nil
	}
	h("PATCH /cloud-routers/{token}/public-ips/{id}", func(w http.ResponseWriter, r *http.Request, b body) {
		if i := findIP(w, r); i != nil {
			if d := b.boolp("disabled"); d != nil {
				i.disabled, i.busyUntil = *d, s.now().Add(s.Delay["route_patch"])
			}
			send(w, 202, s.ipOut(i))
		}
	})
	h("DELETE /cloud-routers/{token}/public-ips/{id}", func(w http.ResponseWriter, r *http.Request, _ body) {
		if i := findIP(w, r); i != nil {
			i.del, i.goneAt = true, s.now().Add(s.Delay["delete"])
			send(w, 202, map[string]any{"id": i.id, "state": "deleting"})
		}
	})
	m.HandleFunc("/", s.wrap(func(w http.ResponseWriter, r *http.Request, _ body) { fail(w, 404, "not_found", "no such route", nil) }))
	return m
}

// firstPeers legt den mitgelieferten Peer an, sobald ein neues Gateway fertig ist.
func (s *Server) firstPeers() {
	for _, r := range s.rs {
		for _, g := range r.gws {
			if g.needPeer && !g.deleting && !s.now().Before(g.created) {
				g.needPeer = false
				s.mkPeer(g, "", g.created)
			}
		}
	}
}

func (s *Server) next() int64 {
	s.seq++
	return s.seq
}

// config baut die Konfiguration eines Peers, wie der Cloud Router sie liefert (ohne MTU; Site-to-Site mit dem Netz
// des Gateways als Adresse).
func (s *Server) config(p *peer) string {
	bare := func(v string) string { a, _, _ := strings.Cut(v, "/"); return a }
	a4, a6 := bare(p.ip4)+"/32", bare(p.ip6)+"/128"
	if p.s2s {
		g4, _ := netip.ParsePrefix(p.gw.ip4)
		g6, _ := netip.ParsePrefix(p.gw.ip6)
		a4, a6 = bare(p.ip4)+"/"+strconv.Itoa(g4.Bits()), bare(p.ip6)+"/"+strconv.Itoa(g6.Bits())
	}
	var nets []string
	for _, n := range p.allowed {
		nets = append(nets, n.net)
	}
	var b strings.Builder
	b.WriteString("[Interface]\nPrivateKey = " + fakeKey('S', tokNum(p.tok)) + "\nAddress = " + a4 + ", " + a6 + "\n")
	if p.dns != "" {
		b.WriteString("DNS = " + p.dns + "\n")
	}
	b.WriteString("\n[Peer]\nPublicKey = " + p.gw.pub + "\n")
	if p.psk {
		b.WriteString("PresharedKey = " + fakeKey('K', tokNum(p.tok)) + "\n")
	}
	b.WriteString("AllowedIPs = " + strings.Join(nets, ", ") + "\nEndpoint = vpn-test1.ipv64.net:" + strconv.Itoa(p.gw.port) + "\n")
	if p.keepalive != "" && p.keepalive != "00:00:00" {
		var hh, mm, ss int
		_, _ = fmt.Sscanf(p.keepalive, "%d:%d:%d", &hh, &mm, &ss)
		b.WriteString("PersistentKeepalive = " + strconv.Itoa(hh*3600+mm*60+ss) + "\n")
	}
	return b.String()
}
