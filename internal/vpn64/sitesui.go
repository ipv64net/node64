package vpn64

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ipv64net/node64/internal/module"
)

// Reiter "Standorte": die anderen Standorte - am selben Cloud Router und direkt verbunden - mit ihren Netzen und dem,
// was diese Node daraus macht (annehmen, abwaehlen, bestaetigen), was diese Node selbst meldet und welche Routen der
// Router im Heimnetz braucht, damit auch Geraete dort die anderen Standorte erreichen.

func (m *Module) sitesRoutes(mux *http.ServeMux, g module.Guards) {
	page := func(h http.HandlerFunc) http.Handler { return g.Enabled(g.Auth(h)) }
	admin := func(h http.HandlerFunc) http.Handler { return g.Enabled(g.AdminAuth(h)) }
	mux.Handle("GET /vpn64/sites", page(m.pageSites))
	mux.Handle("POST /vpn64/sites/nets", page(m.postSiteNet))
	mux.Handle("POST /vpn64/sites/routes/check", page(m.postRoutesCheck))
	mux.Handle("POST /vpn64/sites/{peer}/toggle", page(m.postSiteToggle))
	mux.Handle("POST /vpn64/sites/direct/invite", admin(m.postDirectInvite)) // zeigt ein Geheimnis: nur Administratoren
	mux.Handle("POST /vpn64/sites/direct/join", page(m.postDirectJoin))
	mux.Handle("POST /vpn64/sites/direct/manual", page(m.postDirectManual))
	mux.Handle("POST /vpn64/sites/direct/{uid}/toggle", page(m.postDirectToggle))
	mux.Handle("POST /vpn64/sites/direct/{uid}/nat", page(m.postDirectNAT))
	mux.Handle("POST /vpn64/sites/direct/{uid}/delete", page(m.postDirectDelete))
}

const (
	sitesPath  = "/vpn64/sites"
	directPath = sitesPath + "#vpn64-direct"
	routesPath = sitesPath + "#vpn64-sites-router"
)

type siteNetView struct {
	Net   string
	State string
	Why   string
}

type siteView struct {
	Peer      string
	Name      string
	Addr4     string
	Dot       string
	Last      string
	Enabled   bool
	Connected bool
	Nets      []siteNetView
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
}

type serverOpt struct {
	UID  string
	Name string
}

// routerRoute ist eine Zeile der Liste "Routen im Router zu Hause".
type routerRoute struct {
	Net    string
	Via    string // Adresse der Node im Heimnetz; leer = unbekannt bzw. IPv6 (dort zaehlt die IPv6-Adresse der Node)
	V6     bool
	Server string // VPN-Server ohne NAT, dessen Netz das ist; leer = Netz eines anderen Standorts
	State  string // Ergebnis der letzten Pruefung: ok, missing, unknown; leer = nicht geprueft
	Why    string
}

type sitesData struct {
	Tab        string
	CrumbText  string
	Uplink     *uplinkView
	Sites      []siteView
	Known      bool          // der Stand des Cloud Routers ist gelesen
	Direct     []directView  // direkt verbundene Standorte
	Servers    []serverOpt   // VPN-Server, an denen sich ein Standort einladen laesst
	Invite     string        // gerade erstellte Einladung (nur dieses eine Mal)
	InviteName string        // fuer wen
	Routes     []routerRoute // was der Router braucht: Netze anderer Standorte und VPN-Netze ohne NAT, Gateway ist die Node
	SiteRoutes bool          // darunter Netze anderer Standorte
	OwnRoutes  bool          // ... und VPN-Netze dieser Node
	Checked    time.Time     // letzte Pruefung der Routen (Null = noch nie)
	CheckGW    string        // der gefragte Router
	CheckPort  int
	Missing    bool // mindestens eine Route blieb ohne Antwort
	Bridge     bool
	NAT        bool
	ReadOnly   bool
}

// Crumb liefert die letzte Stufe der Brotkrumen.
func (d sitesData) Crumb() string { return d.CrumbText }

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

func (m *Module) sitesData(r *http.Request) sitesData {
	ctx := r.Context()
	d := sitesData{Tab: "sites", CrumbText: m.g.T(r, "vpn64.tabs.sites"), Uplink: m.uplinkView(ctx), Bridge: m.prereq().Bridge, NAT: true, ReadOnly: m.readOnly(r)}
	if d.Uplink != nil {
		sites, known, err := m.Sites(ctx)
		if err != nil {
			m.log.Error("sites", "err", err)
		}
		d.Known, d.NAT = known, d.Uplink.NAT
		for _, s := range sites {
			v := siteView{Peer: s.Peer, Name: s.Name, Addr4: s.Addr4, Last: s.Last, Enabled: s.Enabled, Connected: s.Connected, Dot: dotOff}
			if s.Connected {
				v.Dot = dotOn
			}
			for _, n := range s.Nets {
				v.Nets = append(v.Nets, siteNetView{n.Prefix.String(), n.State, n.Why})
			}
			d.Sites = append(d.Sites, v)
		}
	}
	direct, err := m.DirectSites(ctx)
	if err != nil {
		m.log.Error("direct sites", "err", err)
	}
	for _, s := range direct {
		d.Direct = append(d.Direct, toDirectView(s))
	}
	if servers, err := m.st.Servers(ctx); err == nil {
		for _, s := range servers {
			d.Servers = append(d.Servers, serverOpt{s.UID, s.Name})
		}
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

func (m *Module) pageSites(w http.ResponseWriter, r *http.Request) {
	m.g.Render(w, r, http.StatusOK, "vpn64/sites", "vpn64.title", m.sitesData(r))
}

func (m *Module) postSiteToggle(w http.ResponseWriter, r *http.Request) {
	on := r.PostFormValue("on") == "1"
	if err := m.SetSite(r.Context(), r.PathValue("peer"), on); err != nil {
		m.g.Flash(w, r, "danger", m.cloudErrText(r, err))
	} else {
		m.audit(r, "vpn64.cloud_change", r.PostFormValue("name"), map[bool]string{true: "site_on", false: "site_off"}[on])
		m.g.Flash(w, r, "success", m.g.T(r, map[bool]string{true: "vpn64.sites.flash_on", false: "vpn64.sites.flash_off"}[on], "name", r.PostFormValue("name")))
	}
	http.Redirect(w, r, sitesPath, http.StatusSeeOther)
}

func (m *Module) postSiteNet(w http.ResponseWriter, r *http.Request) {
	on := r.PostFormValue("on") == "1"
	if err := m.ConfirmNet(r.Context(), r.PostFormValue("network"), on); err != nil {
		m.g.Flash(w, r, "danger", m.cloudErrText(r, err))
	} else {
		m.audit(r, "vpn64.cloud_change", r.PostFormValue("network"), map[bool]string{true: "site_net_confirm", false: "site_net_revoke"}[on])
		m.g.Flash(w, r, "success", m.g.T(r, "vpn64.sites.flash_net", "net", r.PostFormValue("network")))
	}
	http.Redirect(w, r, sitesPath, http.StatusSeeOther)
}

// postRoutesCheck prueft, ob die Routen im Router sitzen (aendert nichts; das Ergebnis steht danach in der Liste).
func (m *Module) postRoutesCheck(w http.ResponseWriter, r *http.Request) {
	m.CheckRoutes(r.Context())
	http.Redirect(w, r, routesPath, http.StatusSeeOther)
}

// ---------------------------------------------------------------- direkt verbundene Standorte

// postDirectInvite legt den Standort an und zeigt die Einladung - auf dieser einen Antwort, nirgends sonst.
func (m *Module) postDirectInvite(w http.ResponseWriter, r *http.Request) {
	text, d, err := m.SiteInvite(r.Context(), strings.TrimSpace(r.PostFormValue("name")), r.PostFormValue("server"))
	if err != nil {
		m.fail(w, r, err, directPath)
		return
	}
	m.audit(r, "vpn64.site_invite", d.Name, "")
	data := m.sitesData(r)
	data.Invite, data.InviteName = text, d.Name
	w.Header().Set("Cache-Control", "no-store")
	m.g.Render(w, r, http.StatusOK, "vpn64/sites", "vpn64.title", data)
}

func (m *Module) postDirectJoin(w http.ResponseWriter, r *http.Request) {
	l, err := m.SiteJoin(r.Context(), r.PostFormValue("invite"))
	if err != nil {
		m.fail(w, r, err, directPath)
		return
	}
	m.audit(r, "vpn64.site_join", l.Name, l.Endpoint)
	m.g.Flash(w, r, "success", m.g.T(r, "vpn64.direct.flash_joined", "name", l.Name))
	http.Redirect(w, r, directPath, http.StatusSeeOther)
}

func (m *Module) postDirectManual(w http.ResponseWriter, r *http.Request) {
	d, err := m.SiteManual(r.Context(), strings.TrimSpace(r.PostFormValue("name")), r.PostFormValue("server"), r.PostFormValue("nets"))
	if err != nil {
		m.fail(w, r, err, directPath)
		return
	}
	m.audit(r, "vpn64.site_save", d.Name, joinPrefixes(d.Nets))
	http.Redirect(w, r, devicePath(d.UID), http.StatusSeeOther)
}

// postDirectSet stellt an der eigenen Verbindung zu einem Standort etwas um.
func (m *Module) postDirectSet(w http.ResponseWriter, r *http.Request, what string) {
	l, err := m.st.Link(r.Context(), r.PathValue("uid"))
	if err == nil {
		on := !l.Enabled
		enabled, nat := &on, (*bool)(nil)
		if what == "nat" {
			on = !l.NAT
			enabled, nat = nil, &on
		}
		if l, err = m.SetLink(r.Context(), l.UID, enabled, nat); err == nil {
			m.audit(r, "vpn64.site_save", l.Name, what+"="+onOff(on))
		}
	}
	if err != nil {
		m.fail(w, r, err, directPath)
		return
	}
	http.Redirect(w, r, directPath, http.StatusSeeOther)
}

func (m *Module) postDirectToggle(w http.ResponseWriter, r *http.Request) {
	m.postDirectSet(w, r, "enabled")
}
func (m *Module) postDirectNAT(w http.ResponseWriter, r *http.Request) { m.postDirectSet(w, r, "nat") }

// DeleteDirect trennt einen direkt verbundenen Standort - die eigene Verbindung dorthin bzw. den Eintrag am VPN-Server.
func (m *Module) DeleteDirect(ctx context.Context, uid string) (string, error) {
	if l, err := m.st.Link(ctx, uid); err == nil {
		return l.Name, m.DeleteLink(ctx, uid)
	} else if !errors.Is(err, ErrNotFound) {
		return "", err
	}
	d, err := m.st.Device(ctx, uid)
	if err != nil {
		return "", err
	}
	if !d.IsSite() {
		return "", ErrNotFound
	}
	return d.Name, m.DeleteDevice(ctx, uid)
}

func (m *Module) postDirectDelete(w http.ResponseWriter, r *http.Request) {
	name, err := m.DeleteDirect(r.Context(), r.PathValue("uid"))
	if err != nil {
		m.fail(w, r, err, directPath)
		return
	}
	m.audit(r, "vpn64.site_delete", name, "")
	m.g.Flash(w, r, "success", m.g.T(r, "vpn64.direct.flash_deleted", "name", name))
	http.Redirect(w, r, directPath, http.StatusSeeOther)
}
