package vpn64

import (
	"net/http"
	"strings"

	"github.com/ipv64net/node64/internal/module"
)

// Reiter "Standorte": die anderen Standorte am selben Cloud Router mit ihren Netzen und dem, was diese Node daraus
// macht (annehmen, abwaehlen, bestaetigen), was diese Node selbst meldet und welche Routen der Router im Heimnetz
// braucht, damit auch Geraete dort die anderen Standorte erreichen.

func (m *Module) sitesRoutes(mux *http.ServeMux, g module.Guards) {
	page := func(h http.HandlerFunc) http.Handler { return g.Enabled(g.Auth(h)) }
	mux.Handle("GET /vpn64/sites", page(m.pageSites))
	mux.Handle("POST /vpn64/sites/nets", page(m.postSiteNet))
	mux.Handle("POST /vpn64/sites/{peer}/toggle", page(m.postSiteToggle))
}

const sitesPath = "/vpn64/sites"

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

// routerRoute ist eine Zeile der Liste "Routen im Router zu Hause".
type routerRoute struct {
	Net string
	Via string // Adresse der Node im Heimnetz; leer = unbekannt bzw. IPv6 (dort zaehlt die IPv6-Adresse der Node)
	V6  bool
}

type sitesData struct {
	Tab       string
	CrumbText string
	Uplink    *uplinkView
	Sites     []siteView
	Known     bool          // der Stand des Cloud Routers ist gelesen
	Routes    []routerRoute // Netze hinter der Cloud-Verbindung, mit der Adresse der Node als Gateway
	Bridge    bool
	NAT       bool
	ReadOnly  bool
}

// Crumb liefert die letzte Stufe der Brotkrumen.
func (d sitesData) Crumb() string { return d.CrumbText }

func (m *Module) pageSites(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d := sitesData{Tab: "sites", CrumbText: m.g.T(r, "vpn64.tabs.sites"), Uplink: m.uplinkView(ctx), Bridge: m.prereq().Bridge, ReadOnly: m.readOnly(r)}
	if d.Uplink != nil {
		sites, known, err := m.Sites(ctx)
		if err != nil {
			m.log.Error("sites", "err", err)
		}
		d.Known = known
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
		d.NAT = d.Uplink.NAT
		node := m.Nets(ctx).Addr4
		for _, n := range d.Uplink.Allowed {
			rt := routerRoute{Net: n, V6: strings.Contains(n, ":")}
			if !rt.V6 && node.IsValid() {
				rt.Via = node.String()
			}
			d.Routes = append(d.Routes, rt)
		}
	}
	m.g.Render(w, r, http.StatusOK, "vpn64/sites", "vpn64.title", d)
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
