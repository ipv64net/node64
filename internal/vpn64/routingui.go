package vpn64

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/ipv64net/node64/internal/ipv64api"
	"github.com/ipv64net/node64/internal/module"
)

// Reiter "Routing": alles zum Routing dieser Node an einer Stelle - ihre eigene Routing-Tabelle (wohin sie welches Netz
// schickt, mit Routen von Hand zu einem Geraet an einem VPN-Server oder in die Cloud-Verbindung), die Routen des
// CloudRouters (wohin er welches Netz schickt) und die Routen, die der Router im Heimnetz braucht.

const routingPath = "/vpn64/routing"

func (m *Module) routingRoutes(mux *http.ServeMux, g module.Guards) {
	page := func(h http.HandlerFunc) http.Handler { return g.Enabled(g.Auth(h)) }
	mux.Handle("GET /vpn64/routing", page(m.pageRouting))
	mux.Handle("POST /vpn64/routing/add", page(m.postRouteAdd))
	mux.Handle("POST /vpn64/routing/delete", page(m.postRouteDelete))
	mux.Handle("POST /vpn64/routing/home/auto", page(m.postHomeAuto))
}

// viaOpt ist eine Auswahl im Feld "Ueber" einer neuen Route.
type viaOpt struct {
	Value string // home, dev:<uid>, peer:<id>, cloud
	Label string
}

type routingData struct {
	Tab        string
	CrumbText  string
	ReadOnly   bool
	Bridge     bool
	Rows       []RouteRow
	Transit    []TransitPair  // Weiterleitung zwischen Client-Verbindungen
	Devices    []viaOpt       // Geraete mit einem Peer an einem VPN-Server
	Peers      []viaOpt       // andere Peers am CloudRouter der Cloud-Verbindung
	Uplink     bool           // die Cloud-Verbindung steht zur Wahl
	HomeFixed  bool           // es gelten nur eingetragene Heimnetze: Knopf "wieder ermitteln"
	Cloud      cloudData      // CloudRouter mit ihren Routen
	HomeRoutes homeRoutesView // Routen im Router zu Hause
	Shape      string
}

// Crumb liefert die letzte Stufe der Brotkrumen.
func (d routingData) Crumb() string { return d.CrumbText }

func (m *Module) routingData(r *http.Request) routingData {
	ctx := r.Context()
	d := routingData{Tab: "routing", CrumbText: m.g.T(r, "vpn64.tabs.routing"), ReadOnly: m.readOnly(r), Bridge: m.prereq().Bridge, Cloud: m.cloudData(r), HomeRoutes: m.homeRoutesView(ctx)}
	rows, err := m.RoutingTable(ctx)
	if err != nil {
		m.logErr("routing table", err)
	}
	d.Rows = rows
	if d.Transit, err = m.Transit(ctx); err != nil {
		m.logErr("transit not readable", err)
	}
	d.HomeFixed = !m.Nets(ctx).Detected && !d.Bridge
	if servers, devices, _, _, err := m.direct(ctx); err == nil {
		byUID := map[string]Server{}
		for _, s := range servers {
			byUID[s.UID] = s
		}
		for _, dv := range devices {
			if dv.IsSite() || !dv.Direct() {
				continue
			}
			s := byUID[dv.Server]
			label := dv.Name
			if a4, _ := s.DeviceAddrs(dv); a4.IsValid() {
				label += " (" + a4.Addr().String() + ")"
			}
			d.Devices = append(d.Devices, viaOpt{"dev:" + dv.UID, label + " · " + s.Name})
		}
	}
	if up := d.Cloud.Uplink; up != nil {
		d.Uplink = true
		for _, cr := range d.Cloud.Routers {
			if !cr.Local {
				continue
			}
			for _, rt := range cr.Routes { // wird die Route am CloudRouter noch uebertragen, dreht auch die Zeile der Node
				if rt.Busy || rt.State != ipv64api.CRReady {
					for i := range d.Rows {
						if (d.Rows[i].Kind == RoutePeer || d.Rows[i].Kind == RouteCloud) && d.Rows[i].Net.String() == rt.Destination {
							d.Rows[i].Busy = true
						}
					}
				}
			}
			for _, p := range cr.Peers {
				if p.Own != "node" {
					d.Peers = append(d.Peers, viaOpt{"peer:" + p.ID, p.Name + " (" + p.IPv4 + ")"})
				}
			}
		}
	}
	d.Shape = d.Cloud.Shape + "|" + strconv.Itoa(len(d.Rows)+len(d.Transit))
	return d
}

func (m *Module) pageRouting(w http.ResponseWriter, r *http.Request) {
	m.g.Render(w, r, http.StatusOK, "vpn64/routing", "vpn64.title", m.routingData(r))
}

// postRouteAdd setzt eine Route dieser Node: ein Heimnetz (via = home), zu einem Geraet an einem VPN-Server (via = dev:<uid>), in die
// Cloud-Verbindung (cloud) oder ueber einen Peer am CloudRouter (peer:<id> - legt die Route am CloudRouter an; die
// Node schickt Verkehr dorthin danach von selbst in die Cloud-Verbindung).
func (m *Module) postRouteAdd(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	net, via := strings.TrimSpace(r.PostFormValue("network")), r.PostFormValue("via")
	back := routingPath + "#vpn64-routing"
	fail := func(err error) {
		m.g.Flash(w, r, "danger", m.cloudErrText(r, err))
		http.Redirect(w, r, back, http.StatusSeeOther)
	}
	switch kind, id, _ := strings.Cut(via, ":"); kind {
	case "home":
		p, err := m.AddHomeNet(ctx, net)
		if err != nil {
			fail(err)
			return
		}
		m.audit(r, "vpn64.settings", p.String(), "home_net_add")
		m.g.Flash(w, r, "success", m.g.T(r, "vpn64.routing.flash_home_added", "net", p.String()))
	case "dev":
		d, p, err := m.AddDeviceRoute(ctx, id, net)
		if err != nil {
			fail(err)
			return
		}
		m.audit(r, "vpn64.device_save", d.Name, "route_add="+p.String())
		m.g.Flash(w, r, "success", m.g.T(r, "vpn64.routing.flash_added", "net", p.String(), "via", d.Name))
	case "cloud":
		p, err := m.AddLocalRoute(ctx, net)
		if err != nil {
			fail(err)
			return
		}
		m.audit(r, "vpn64.cloud_change", p.String(), "local_route_add")
		m.g.Flash(w, r, "success", m.g.T(r, "vpn64.routing.flash_added", "net", p.String(), "via", m.g.T(r, "vpn64.uplink.title_short")))
	case "peer":
		up, ok, err := m.st.Uplink(ctx)
		if err != nil || !ok {
			fail(ErrNoUplink)
			return
		}
		j, err := m.CloudAddRoute(ctx, m.actor(r), up.Router, RouteInput{Destination: net, Peer: id, Distance: 1})
		m.queued(w, r, j, err, back)
		return
	default:
		fail(ErrCloudAction)
		return
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

// postRouteDelete nimmt eine Route zurueck (kind = home, device mit uid, sonst cloud).
func (m *Module) postRouteDelete(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	net := strings.TrimSpace(r.PostFormValue("network"))
	var err error
	done := "vpn64.routing.flash_removed"
	switch r.PostFormValue("kind") {
	case RouteHome:
		done = "vpn64.routing.flash_home_removed"
		if err = m.RemoveHomeNet(ctx, net); err == nil {
			m.audit(r, "vpn64.settings", net, "home_net_delete")
		}
	case RouteDevice:
		var d Device
		if d, err = m.RemoveDeviceRoute(ctx, r.PostFormValue("uid"), net); err == nil {
			m.audit(r, "vpn64.device_save", d.Name, "route_delete="+net)
		}
	default:
		if err = m.RemoveLocalRoute(ctx, net); err == nil {
			m.audit(r, "vpn64.cloud_change", net, "local_route_delete")
		}
	}
	if err != nil {
		m.g.Flash(w, r, "danger", m.cloudErrText(r, err))
	} else {
		m.g.Flash(w, r, "success", m.g.T(r, done, "net", net))
	}
	http.Redirect(w, r, routingPath+"#vpn64-routing", http.StatusSeeOther)
}

// postHomeAuto: ermittelte Heimnetze gelten wieder, eingetragene bleiben.
func (m *Module) postHomeAuto(w http.ResponseWriter, r *http.Request) {
	if err := m.AutoHomeNets(r.Context()); err != nil {
		m.g.Flash(w, r, "danger", m.cloudErrText(r, err))
	} else {
		m.audit(r, "vpn64.settings", "", "home_net_auto")
		m.g.Flash(w, r, "success", m.g.T(r, "vpn64.routing.flash_home_auto"))
	}
	http.Redirect(w, r, routingPath+"#vpn64-routing", http.StatusSeeOther)
}
