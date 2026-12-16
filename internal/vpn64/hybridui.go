package vpn64

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/ipv64net/node64/internal/ipv64api"
	"github.com/ipv64net/node64/internal/module"
)

// Oberflaeche fuer den Hybrid: die Cloud-Verbindung dieser Node (Karte im Reiter Cloud Router 64), die Uebersicht mit
// vier Spalten (direkt verbunden - diese Node64 - Cloud Router - ueber den Cloud Router) und die Kennzeichnung dessen,
// was Node64 am Cloud Router selbst angelegt hat.

func (m *Module) hybridRoutes(mux *http.ServeMux, g module.Guards) {
	page := func(h http.HandlerFunc) http.Handler { return g.Enabled(g.Auth(h)) }
	mux.Handle("POST /vpn64/cloud/uplink", page(m.postUplink))
	mux.Handle("POST /vpn64/cloud/uplink/disconnect", page(m.postUplinkDisconnect))
	mux.Handle("POST /vpn64/cloud/uplink/nat", page(m.postUplinkNAT))
}

type netView struct {
	Net     string
	Missing bool // soll gemeldet sein, steht aber (noch) nicht am Cloud Router
}

type skipView struct {
	Net string
	Why string
}

// uplinkView ist die Cloud-Verbindung fuer die Seiten.
type uplinkView struct {
	Router      string
	Gateway     string
	GatewayName string
	RouterName  string
	Server      string
	Peer        string
	Addrs       string
	Endpoint    string
	Dot         string
	Running     bool
	Connected   bool
	Lost        bool
	Busy        bool // ein Auftrag fuer die Cloud-Verbindung laeuft
	Error       string
	Last        time.Time
	RemoteAddr  string
	Rx, Tx      int64
	NAT         bool
	Portmap     bool   // Portmapping des CloudRouters durchlassen
	Addr4       string // Tunnel-Adresse der Node (IPv4, ohne Netzlaenge)
	Routes      []netView
	Allowed     []string
	Unsent      []skipView
	Rejected    []skipView
}

func skipViews(list []SkippedNet) []skipView {
	out := make([]skipView, 0, len(list))
	for _, s := range list {
		out = append(out, skipView{s.Prefix.String(), s.Why})
	}
	return out
}

// uplinkBusy: ein Auftrag baut die Cloud-Verbindung gerade auf, zieht sie nach oder trennt sie.
func (m *Module) uplinkBusy(ctx context.Context) bool {
	j, ok, err := m.st.NextJob(ctx)
	return err == nil && ok && strings.HasPrefix(j.Kind, "uplink_")
}

// uplinkView liefert die Cloud-Verbindung fuer die Seiten (nil = keine).
func (m *Module) uplinkView(ctx context.Context) *uplinkView {
	st, ok, err := m.Uplink(ctx)
	if err != nil || !ok {
		return nil
	}
	v := &uplinkView{Router: st.Router, Gateway: st.Gateway, Peer: st.Peer, Addrs: joinPrefixes(st.Conf.Addrs), Endpoint: st.Conf.Endpoint, Running: st.Running,
		Connected: st.Connected, Lost: st.Lost, Error: st.Error, Last: st.Stat.LastHandshake, RemoteAddr: st.Stat.Endpoint, Rx: st.Total.Rx, Tx: st.Total.Tx, NAT: st.NAT,
		Busy: m.uplinkBusy(ctx), Unsent: skipViews(st.Unsent), Rejected: skipViews(st.Rejected), Dot: dotOff}
	v.Portmap = m.UplinkPortmap(ctx)
	for _, a := range st.Conf.Addrs {
		if a.Addr().Is4() && v.Addr4 == "" {
			v.Addr4 = a.Addr().String()
		}
	}
	missing := map[string]bool{}
	for _, p := range st.Missing {
		missing[p.String()] = true
	}
	for _, p := range st.Routes {
		v.Routes = append(v.Routes, netView{p.String(), missing[p.String()]})
	}
	for _, p := range st.Conf.Allowed {
		v.Allowed = append(v.Allowed, p.String())
	}
	if cs := m.CloudPeek(ctx); cs != nil {
		if r, g := cs.Gateway(st.Gateway); g != nil {
			v.RouterName, v.GatewayName = r.Name, g.Name
			if g.Server != nil {
				v.Server = g.Server.Hostname
			}
		}
	}
	switch {
	case v.Busy:
		v.Dot = dotWait
	case v.Lost || v.Error != "":
		v.Dot = dotErr
	case v.Connected:
		v.Dot = dotOn
	}
	return v
}

// topoPeer ist eine Karte in der Spalte "Ueber den Cloud Router": ein eigenes Geraet mit Cloud-Profil oder ein
// anderer Peer am Gateway.
type topoPeer struct {
	ID     string
	Name   string
	Icon   string
	Sub    string
	Routes string // Netze hinter dem Peer (kurz)
	Href   string
	Dot    string
	State  string // on, off, wait, disabled (Textschluessel vpn64.topo.peer_<state>)
	Down   int64  // Verkehr aus Sicht des Peers: zu ihm, von ihm
	Up     int64
}

// hybridTopo stellt die Uebersicht auf vier Spalten um, sobald es eine Cloud-Verbindung gibt: links, was direkt
// verbunden ist, in der Mitte diese Node64 mit VPN-Servern und Cloud-Verbindung, dann das VPN Gateway und rechts, was
// ueber den Cloud Router kommt.
func hybridTopo(t *topology, servers []serverView, up *uplinkView, cs *CloudState) {
	t.Hybrid, t.Uplink = true, up
	var ann []string
	for _, n := range up.Routes {
		if !n.Missing {
			ann = append(ann, n.Net)
		}
	}
	t.Announced = shortNets(ann)
	var left []deviceView
	var right []topoPeer
	own := map[string]bool{up.Peer: true}
	for _, s := range servers {
		for _, d := range s.Devices {
			if d.CloudPeer != "" {
				own[d.CloudPeer] = true
			}
			if d.Way == WayCloud || (d.Way == WayBoth && d.CloudOn && !d.Direct) {
				p := topoPeer{ID: "vpn64-c-" + d.UID, Name: d.Name, Icon: d.Icon, Sub: d.Cloud4, Href: devicePath(d.UID), Dot: dotOff, State: "off", Down: d.CloudTx, Up: d.CloudRx}
				switch {
				case !d.Enabled || d.Expired:
					p.State = "disabled"
				case d.CloudPending:
					p.Dot, p.State = dotWait, "wait"
				case d.CloudOn:
					p.Dot, p.State = dotOn, "on"
				}
				right = append(right, p)
				continue
			}
			left = append(left, d)
		}
	}
	if cs != nil {
		if r, g := cs.Gateway(up.Gateway); g != nil {
			gv := toGatewayView(*g, nil)
			t.GatewayNet, t.GwDown, t.GwUp = gv.IPv4, gv.Tx, gv.Rx
			siteNets := map[string][]string{} // Netze hinter einem Peer: ein anderer Standort
			for _, rt := range r.Routes {
				if !rt.System && rt.Peer != "" && !rt.Disabled && rt.State != ipv64api.CRDeleting {
					siteNets[rt.Peer] = append(siteNets[rt.Peer], rt.Destination)
				}
			}
			for _, p := range gv.Peers {
				if own[p.ID] {
					continue
				}
				tp := topoPeer{ID: "vpn64-c-" + p.ID, Name: p.Name, Icon: "bi-person-badge", Sub: p.IPv4, Href: cloudPeerPath(p.ID), Dot: p.Dot, State: "off", Down: p.Tx, Up: p.Rx}
				if p.S2S {
					tp.Icon = "bi-buildings"
				}
				if n := siteNets[p.ID]; len(n) > 0 { // Peer mit Netzen dahinter: seine Netze zeigen
					tp.Icon, tp.Routes = "bi-buildings", shortNets(n)
				}
				switch {
				case p.Disabled:
					tp.State = "disabled"
				case p.State != ipv64api.CRReady:
					tp.State = "wait"
				case p.Connected:
					tp.State = "on"
				}
				right = append(right, tp)
			}
		}
	}
	rank := func(dot string) int { // verbundene zuerst, dann was gerade eingerichtet wird
		switch dot {
		case dotOn:
			return 0
		case dotWait:
			return 1
		}
		return 2
	}
	sort.SliceStable(left, func(i, j int) bool { return rank(left[i].Dot) < rank(left[j].Dot) })
	sort.SliceStable(right, func(i, j int) bool { return rank(right[i].Dot) < rank(right[j].Dot) })
	t.More, t.CloudMore = 0, 0
	if len(left) > topoMax {
		t.More, left = len(left)-topoMax, left[:topoMax]
	}
	if len(right) > topoMax {
		t.CloudMore, right = len(right)-topoMax, right[:topoMax]
	}
	t.Devices, t.CloudPeers = left, right
	links := []topoLink{}
	for _, d := range left {
		links = append(links, topoLink{"vpn64-n-" + d.UID, "vpn64-n-" + d.Server, d.Dot})
	}
	links = append(links, topoLink{"vpn64-n-up", "vpn64-n-gw", up.Dot})
	for _, p := range right {
		links = append(links, topoLink{"vpn64-n-gw", p.ID, p.Dot})
	}
	b, _ := json.Marshal(links)
	t.Links = string(b)
}

// ---------------------------------------------------------------- Formulare

func (m *Module) postUplink(w http.ResponseWriter, r *http.Request) {
	in := UplinkInput{Gateway: r.PostFormValue("gateway"), Peer: r.PostFormValue("peer"), NewRouter: r.PostFormValue("name"), NodeName: m.nodeName(r.Context())}
	j, err := m.UplinkConnect(r.Context(), m.actor(r), in)
	m.queued(w, r, j, err, cloudPath)
}

func (m *Module) postUplinkDisconnect(w http.ResponseWriter, r *http.Request) {
	j, err := m.UplinkDisconnect(r.Context(), m.actor(r))
	m.queued(w, r, j, err, cloudPath)
}

func (m *Module) postUplinkNAT(w http.ResponseWriter, r *http.Request) {
	on, pm := r.PostFormValue("nat") != "", r.PostFormValue("portmap") != ""
	err := m.UplinkSetNAT(r.Context(), on)
	if err == nil {
		err = m.UplinkSetPortmap(r.Context(), pm)
	}
	if err != nil {
		m.queued(w, r, Job{}, err, cloudPath)
		return
	}
	m.audit(r, "vpn64.uplink_save", UplinkName, "nat="+onOff(on)+" portmap="+onOff(pm))
	m.g.Flash(w, r, "success", m.g.T(r, "vpn64.flash.settings_saved"))
	http.Redirect(w, r, cloudPath, http.StatusSeeOther)
}
