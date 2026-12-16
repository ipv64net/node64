package vpn64

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/ipv64net/node64/internal/module"
)

// Routen im Router zu Hause (Karte im Reiter Routing): welche Routen der Router braucht - die Netze hinter der
// Cloud-Verbindung und die VPN-Netze der VPN-Server ohne NAT - und die Pruefung, ob sie sitzen. Dazu die Ansicht
// direkt verbundener Standorte fuer die Karten der Uebersicht (das direkte Verbinden selbst hat zurzeit keine
// Oberflaeche; direct.go ruht).

func (m *Module) routesRoutes(mux *http.ServeMux, g module.Guards) {
	page := func(h http.HandlerFunc) http.Handler { return g.Enabled(g.Auth(h)) }
	mux.Handle("POST /vpn64/routes/check", page(m.postRoutesCheck))
}

const routesPath = routingPath + "#vpn64-home-routes"

type siteNetView struct {
	Net   string
	State string
	Why   string
}

// directView ist ein direkt verbundener Standort auf der Seite.
type directView struct {
	UID       string
	Name      string
	Host      bool
	Manual    bool
	Server    string
	IfName    string
	Addr      string
	Sub       string // fuer die Karte der Uebersicht: erstes angenommenes Netz, sonst die Adresse
	Line      string // Zustand der Linie in der Uebersicht
	Endpoint  string
	Dot       string
	State     string // on, off, wait (Einladung offen), expired, fresh (verbindet sich), idle
	Enabled   bool
	NAT       bool
	Expires   time.Time
	Last      time.Time
	Error     string
	Nets      []siteNetView
	Connected bool
	Client    bool // Client-Verbindung aus einer eingefuegten Konfiguration
	Hide      bool // eigene Netze hinter der Tunnel-Adresse (NAT in den Tunnel)
	Transit   bool // Schalter "Verkehr zu anderen Gegenstellen weiterleiten" (nur Seite VPN-Client)
	// ... womit gerade weitergeleitet wird und welche Netze die Gegenstelle dafuer in ihren AllowedIPs braucht
	TransitWith []string
	TransitNeed []string
	Self        string // eigene Adresse im Tunnel
	PeerKey     string
	PublicKey   string // eigener oeffentlicher Schluessel der Verbindung
	HasPSK      bool
	Keepalive   int
	MTU         int
	SelfAddrs   string // eigene Adressen im Tunnel (fuer das Formular)
	Config      string // Konfiguration als Text, Schluessel verdeckt (nur Seite VPN-Client)
	Routes      string // angenommene Netze, kurz (Karte der Uebersicht)
	Rx, Tx      int64
}

func toDirectView(s DirectSite) directView {
	v := directView{UID: s.UID, Name: s.Name, Host: s.Host, Manual: s.Manual, Server: s.Server, IfName: s.IfName, Addr: s.Addr, Sub: s.Addr, Endpoint: s.Endpoint, Enabled: s.Enabled,
		NAT: s.NAT, Expires: s.Expires, Last: s.Last, Error: s.Error, Connected: s.Connected, Dot: dotOff, State: "idle", Line: dotIdle}
	switch {
	case !s.Enabled:
		v.State = "off"
	case s.Host && s.Expired:
		v.State, v.Dot = "expired", dotErr
	case s.Connected:
		v.State, v.Dot = "on", dotOn
	case s.Host && s.Pending:
		v.State, v.Dot = "wait", dotWait
	case s.Pending:
		v.State, v.Dot = "fresh", dotWait
	}
	v.Client, v.Hide, v.Self, v.PeerKey, v.Rx, v.Tx = s.Client, s.Hide, s.Self, s.PeerKey, s.Total.Rx, s.Total.Tx
	v.Transit = s.Transit
	v.PublicKey, v.HasPSK, v.Keepalive, v.MTU, v.SelfAddrs = s.PublicKey, s.HasPSK, s.Keepalive, s.MTU, s.SelfAddrs
	on := 0
	for _, n := range s.Nets {
		v.Nets = append(v.Nets, siteNetView{n.Prefix.String(), n.State, n.Why})
		if n.State == "on" {
			if on++; on == 1 {
				v.Sub = n.Prefix.String()
			}
		}
	}
	if on > 1 {
		v.Sub += " +" + strconv.Itoa(on-1)
	}
	if on > 0 {
		v.Routes = v.Sub
	}
	switch {
	case !s.Enabled:
		v.Line = dotOff
	case s.Connected:
		v.Line = dotOn
	case s.Error != "":
		v.Dot, v.Line = dotErr, dotErr
	}
	return v
}

// routerRoute ist eine Zeile der Liste "Routen im Router zu Hause".
type routerRoute struct {
	Net    string
	Via    string // Adresse der Node im Heimnetz; leer = unbekannt bzw. IPv6 (dort zaehlt die IPv6-Adresse der Node)
	V6     bool
	Server string // VPN-Server ohne NAT, dessen Netz das ist; leer = Netz hinter der Cloud-Verbindung
	State  string // Ergebnis der letzten Pruefung: ok, missing, unknown; leer = nicht geprueft
	Why    string
}

// homeRoutesView ist die Karte "Routen im Router zu Hause".
type homeRoutesView struct {
	Routes     []routerRoute // was der Router braucht, Gateway ist die Node
	SiteRoutes bool          // darunter Netze hinter der Cloud-Verbindung
	OwnRoutes  bool          // ... und VPN-Netze dieser Node
	NAT        bool          // NAT ins Heimnetz an der Cloud-Verbindung
	Checked    time.Time     // letzte Pruefung (Null = noch nie)
	CheckGW    string        // der gefragte Router
	CheckPort  int
	Missing    bool // mindestens eine Route blieb ohne Antwort
}

func (m *Module) homeRoutesView(ctx context.Context) homeRoutesView {
	d := homeRoutesView{NAT: true}
	if up, ok, err := m.st.Uplink(ctx); err == nil && ok {
		d.NAT = up.NAT
	}
	node := m.Nets(ctx).Addr4
	routes, chk := m.RouterRoutes(ctx)
	for _, p := range routes {
		rt := routerRoute{Net: p.Net.String(), V6: p.Net.Addr().Is6(), Server: p.Server, State: p.State, Why: p.Why}
		if !rt.V6 && node.IsValid() {
			rt.Via = node.String()
		}
		d.SiteRoutes, d.OwnRoutes = d.SiteRoutes || p.Server == "", d.OwnRoutes || p.Server != ""
		d.Missing = d.Missing || p.State == RouteMissing
		d.Routes = append(d.Routes, rt)
	}
	if chk != nil {
		d.Checked, d.CheckPort = chk.At, chk.Port
		if chk.Gateway.IsValid() {
			d.CheckGW = chk.Gateway.String()
		}
	}
	return d
}

// postRoutesCheck prueft, ob die Routen im Router sitzen (aendert nichts; das Ergebnis steht danach in der Liste).
func (m *Module) postRoutesCheck(w http.ResponseWriter, r *http.Request) {
	m.CheckRoutes(r.Context())
	http.Redirect(w, r, routesPath, http.StatusSeeOther)
}
