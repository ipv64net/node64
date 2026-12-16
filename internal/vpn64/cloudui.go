package vpn64

import (
	"errors"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ipv64net/node64/internal/ipv64api"
	"github.com/ipv64net/node64/internal/module"
)

// Oberflaeche fuer den Cloud Router 64: Reiter mit Konto, Auftraegen, Cloud Routern, Gateways, Peers, Routen,
// Portmapping und oeffentlichen IPs sowie die Seite eines Peers (QR-Code, Einstellungen, Routing-Hilfe). Jede Aenderung
// wird ein Auftrag; die Seite zeigt ihn und laedt den Stand nach.

func (m *Module) cloudRoutes(mux *http.ServeMux, g module.Guards) {
	page := func(h http.HandlerFunc) http.Handler { return g.Enabled(g.Auth(h)) }
	admin := func(h http.HandlerFunc) http.Handler { return g.Enabled(g.AdminAuth(h)) }
	mux.Handle("GET /vpn64/cloud", page(m.pageCloud))
	mux.Handle("POST /vpn64/cloud/routers", page(m.postCloudRouter))
	mux.Handle("POST /vpn64/cloud/routers/{id}/rename", page(m.postCloudRename))
	mux.Handle("POST /vpn64/cloud/routers/{id}/gateways", page(m.postCloudGatewayAdd))
	mux.Handle("POST /vpn64/cloud/routers/{id}/routes", page(m.postCloudRoute))
	mux.Handle("POST /vpn64/cloud/routers/{id}/routes/{row}/{action}", page(m.postCloudRouteAction))
	mux.Handle("POST /vpn64/cloud/routers/{id}/ips", page(m.postCloudIP))
	mux.Handle("POST /vpn64/cloud/routers/{id}/ips/{row}/{action}", page(m.postCloudIPAction))
	mux.Handle("POST /vpn64/cloud/gateways/{id}", page(m.postCloudGateway))
	mux.Handle("POST /vpn64/cloud/gateways/{id}/peers", page(m.postCloudPeerAdd))
	mux.Handle("POST /vpn64/cloud/local", page(m.postCloudLocal))
	mux.Handle("POST /vpn64/cloud/gateways/{id}/do/{action}", page(m.postCloudGatewayAction))
	mux.Handle("GET /vpn64/cloud/peers/{id}", page(m.pageCloudPeer))
	mux.Handle("GET /vpn64/cloud/peers/{id}/config", admin(m.downloadCloudConfig))
	mux.Handle("POST /vpn64/cloud/peers/{id}", page(m.postCloudPeer))
	mux.Handle("POST /vpn64/cloud/peers/{id}/do/{action}", page(m.postCloudPeerAction))
	mux.Handle("POST /vpn64/cloud/peers/{id}/follow", page(m.postCloudPeerFollow))
	mux.Handle("POST /vpn64/cloud/jobs/{id}/{action}", page(m.postCloudJob))
}

const cloudPath = "/vpn64/cloud"

// Zustand "wird eingerichtet" (CSS-Klasse von .vpn-dot).
const dotWait = "wait"

// handshakeAge liest die Angabe des Cloud Routers zum letzten Handshake ("22s", "1m5s", "2h3m") als Dauer.
func handshakeAge(v string) (time.Duration, bool) {
	v = strings.ReplaceAll(strings.TrimSpace(v), " ", "")
	if v == "" {
		return 0, false
	}
	d, err := time.ParseDuration(v)
	return d, err == nil
}

// bare ist eine Adresse ohne Maske.
func bare(v string) string { a, _, _ := strings.Cut(v, "/"); return a }

type cloudPeerView struct {
	ID        string
	Name      string
	IPv4      string
	IPv6      string
	State     string
	Dot       string
	Last      string // Angabe des Cloud Routers, leer = noch nie
	Endpoint  string
	Disabled  bool
	Busy      bool // ein Auftrag aendert diesen Peer gerade
	S2S       bool
	Connected bool
	Rx, Tx    int64
	Own       string // "node" = die Cloud-Verbindung dieser Node, "device" = Cloud-Profil eines eigenen Geraets, leer = im Portal bzw. von Hand angelegt
	DeviceUID string
}

type cloudGatewayView struct {
	ID        string
	Name      string
	State     string
	Dot       string
	Server    string
	Location  string
	Port      int
	IPv4      string
	IPv6      string
	Net4      string // Netz des Gateways (fuer die Vorgabe der AllowedIPs)
	Net6      string
	Disabled  bool
	Busy      bool // ein Auftrag aendert dieses Gateway gerade
	Throttled bool
	OSPF      *ipv64api.CROSPF
	PublicKey string
	Rx, Tx    int64
	Connected int
	Peers     []cloudPeerView
	Forwards  []ipv64api.CRPortForward
	Allowed   string // Vorgabe der AllowedIPs fuer einen neuen Peer: Netze des Gateways und alle gemeldeten Netze
}

type cloudRouteView struct {
	ID          int64
	Destination string
	Gateway     string
	PeerID      string
	PeerName    string
	Distance    int
	System      bool
	Disabled    bool
	Busy        bool // ein Auftrag aendert diese Route gerade
	State       string
	Local       string // was diese Node mit der Route macht (LocalOn ...); leer = nichts bzw. nicht verbunden
	LocalManual bool   // LocalSelf: von Hand gemeldet
	LocalWhy    string
}

type cloudRouterView struct {
	ID        string
	Name      string
	Throttled bool
	Busy      bool          // ein Auftrag aendert diesen CloudRouter gerade
	Local     bool          // an diesem CloudRouter haengt die Cloud-Verbindung dieser Node
	Manual    []ManualRoute // von Hand gesetzte lokale Routen (nur am CloudRouter der Cloud-Verbindung)
	Gateways  []cloudGatewayView
	Routes    []cloudRouteView
	PublicIPs []ipv64api.CRPublicIP
	Peers     []cloudPeerView // alle Peers des Cloud Routers (Auswahl fuer Routen)
}

// meter ist eine Zeile "3 von 10" mit Balken (Limit < 0 = unbekannt bzw. unbegrenzt).
type meter struct {
	Key   string
	Used  int
	Limit int
	Pct   int
	Class string
	Full  bool
}

func newMeter(key string, c ipv64api.CRCount) meter {
	mt := meter{Key: key, Used: c.Used, Limit: c.Limit, Full: c.Full()}
	if c.Limit > 0 {
		mt.Pct = min(100, c.Used*100/c.Limit)
	}
	mt.Class = module.BarClassOf(float64(mt.Pct), false)
	return mt
}

type jobView struct {
	ID         int64
	Kind       string
	Subject    string
	State      string
	Dot        string
	Pos, Total int
	StepOp     string // Art des laufenden Schritts mit "_" (fuer den Textschluessel)
	Error      string
	Code       string
	Updated    time.Time
	CanRetry   bool
	CanCancel  bool
	CanDismiss bool
}

func toJobView(j Job) jobView {
	v := jobView{ID: j.ID, Kind: j.Kind, Subject: j.Subject, State: j.State, Pos: j.Pos(), Total: j.Total(), StepOp: strings.ReplaceAll(j.StepOp(), ".", "_"),
		Error: j.Error, Code: j.Code, Updated: j.Updated, Dot: dotIdle}
	switch {
	case j.Active():
		v.Dot, v.CanCancel = dotWait, true
	case j.State == JobFailed:
		v.Dot, v.CanRetry, v.CanCancel, v.CanDismiss = dotErr, !j.Cleaned, !j.Cleaned, j.Cleaned
	case j.State == JobCanceled:
		v.Dot, v.CanDismiss = dotOff, true
	default:
		v.CanDismiss = true
	}
	return v
}

type cloudData struct {
	Tab        string
	CrumbText  string
	Linked     bool
	Err        string
	At         time.Time
	Plan       string
	Meters     []meter
	TrafficGB  float64
	TrafficMax float64
	TrafficPct int
	Throttled  bool
	Bandwidth  int // Mbit/s; 0 = unbekannt, -1 = unbegrenzt
	UpgradeURL string
	CanAdd     bool // Cloud Router, Gateway und Peer passen noch in die Kontoklasse
	Routers    []cloudRouterView
	Jobs       []jobView
	Busy       bool   // ein Auftrag laeuft
	Shape      string // welche Cloud Router und Gateways es gibt (aendert es sich, laedt die Seite neu)
	ReadOnly   bool
	Uplink     *uplinkView     // Cloud-Verbindung dieser Node (nil = keine)
	Gateways   []gatewayOption // vorhandene Gateways zum Verbinden
	Announce   []string        // was Node64 beim Verbinden melden wuerde
	NodeName   string
}

type gatewayOption struct {
	ID    string
	Label string
}

// Crumb liefert die letzte Stufe der Brotkrumen.
func (d cloudData) Crumb() string { return d.CrumbText }

func toPeerView(p ipv64api.CRPeer, gatewayUp bool) cloudPeerView {
	v := cloudPeerView{ID: p.ID, Name: p.Name, IPv4: bare(p.IPv4), IPv6: bare(p.IPv6), State: p.State, Last: string(p.LastHandshake), Endpoint: p.CurrentEndpoint,
		Disabled: p.Disabled, S2S: p.SiteToSite, Rx: int64(p.Traffic.In), Tx: int64(p.Traffic.Out), Dot: dotOff}
	age, ok := handshakeAge(v.Last)
	v.Connected = ok && age < connectedFor && !p.Disabled && gatewayUp && p.State == ipv64api.CRReady
	switch {
	case p.State != ipv64api.CRReady:
		v.Dot = dotWait
	case v.Connected:
		v.Dot = dotOn
	}
	return v
}

func toGatewayView(g CloudGateway, routes []ipv64api.CRRoute) cloudGatewayView {
	v := cloudGatewayView{ID: g.ID, Name: g.Name, State: g.State, Port: int(g.ListenPort), IPv4: g.IPv4, IPv6: g.IPv6, Disabled: g.Disabled, Throttled: g.TrafficLimited,
		OSPF: g.OSPF, PublicKey: g.PublicKey, Rx: int64(g.Traffic.In), Tx: int64(g.Traffic.Out), Forwards: g.Forwards, Dot: dotIdle}
	if g.Server != nil {
		v.Server, v.Location = g.Server.Hostname, g.Server.Location
	}
	up := g.State == ipv64api.CRReady && !g.Disabled
	for _, p := range g.Peers {
		pv := toPeerView(p, up)
		if pv.Connected {
			v.Connected++
		}
		v.Peers = append(v.Peers, pv)
	}
	switch {
	case g.State != ipv64api.CRReady:
		v.Dot = dotWait
	case g.Disabled:
		v.Dot = dotOff
	case v.Connected > 0:
		v.Dot = dotOn
	}
	var nets []string
	for _, n := range []string{g.IPv4, g.IPv6} {
		if p, err := netipPrefix(n); err == nil {
			nets = append(nets, p)
		}
	}
	if len(nets) > 0 {
		v.Net4 = nets[0]
	}
	if len(nets) > 1 {
		v.Net6 = nets[1]
	}
	for _, rt := range routes { // wie peerWant: Netz des Gateways und alle Routen
		if !rt.System && rt.State != ipv64api.CRDeleting {
			nets = append(nets, rt.Destination)
		}
	}
	v.Allowed = strings.Join(nets, ", ")
	return v
}

// netipPrefix: das Netz zu einer Adresse in CIDR ("10.7.0.1/24" -> "10.7.0.0/24").
func netipPrefix(v string) (string, error) {
	nets, err := ParseNetsAny(v)
	if err != nil || len(nets) != 1 {
		return "", ErrGatewayNet
	}
	return nets[0].String(), nil
}

func toRouterView(r CloudRouter) cloudRouterView {
	v := cloudRouterView{ID: r.ID, Name: r.Name, Throttled: r.Throttled, PublicIPs: r.PublicIPs}
	names := map[string]string{}
	for _, g := range r.Gateways {
		gv := toGatewayView(g, r.Routes)
		for i := range r.Gateways { // Vorgabe fuer neue Peers wie peerWant: auch die Netze der anderen Gateways
			if o := &r.Gateways[i]; o.ID != g.ID && o.State != ipv64api.CRDeleting {
				for _, p := range gatewayPrefixes(o) {
					gv.Allowed += ", " + p.String()
				}
			}
		}
		v.Gateways = append(v.Gateways, gv)
		for _, p := range gv.Peers {
			names[p.ID] = p.Name
			v.Peers = append(v.Peers, p)
		}
	}
	for _, rt := range r.Routes {
		v.Routes = append(v.Routes, cloudRouteView{ID: rt.ID, Destination: rt.Destination, Gateway: rt.Gateway, PeerID: rt.Peer, PeerName: names[rt.Peer], Distance: rt.Distance,
			System: rt.System, Disabled: rt.Disabled, State: rt.State})
	}
	return v
}

func (m *Module) cloudData(r *http.Request) cloudData {
	s := m.Cloud(r.Context(), false)
	d := cloudData{Tab: "cloud", CrumbText: m.g.T(r, "vpn64.tabs.cloud"), Linked: s.Linked, Err: s.Err, At: s.At, Plan: s.Account.Plan, Throttled: s.Account.Throttled,
		TrafficGB: s.Account.TrafficUsedGB, TrafficMax: s.Account.TrafficLimitGB, Bandwidth: s.BandwidthMbit, UpgradeURL: s.UpgradeURL, ReadOnly: m.readOnly(r)}
	if !s.Linked {
		return d
	}
	d.Meters = []meter{newMeter("routers", s.Account.Routers), newMeter("gateways", s.Account.Gateways), newMeter("peers", s.Account.Peers)}
	d.CanAdd = !s.Account.Routers.Full() && !s.Account.Gateways.Full() && !s.Account.Peers.Full()
	if d.TrafficMax > 0 {
		d.TrafficPct = min(100, int(d.TrafficGB*100/d.TrafficMax))
	}
	var shape []string
	for _, cr := range s.Routers {
		rv := toRouterView(cr)
		d.Routers = append(d.Routers, rv)
		shape = append(shape, cr.ID)
		for _, g := range cr.Gateways {
			shape = append(shape, g.ID)
		}
	}
	// was Node64 selbst angelegt hat, ist gekennzeichnet: die eigene Cloud-Verbindung und die Cloud-Profile der Geraete
	own, devOf := map[string]string{}, map[string]string{}
	if d.Uplink = m.uplinkView(r.Context()); d.Uplink != nil {
		own[d.Uplink.Peer] = "node"
		shape = append(shape, "up")
	}
	if devices, err := m.st.Devices(r.Context(), ""); err == nil {
		for _, dv := range devices {
			if dv.CloudPeer != "" {
				own[dv.CloudPeer], devOf[dv.CloudPeer] = "device", dv.UID
			}
		}
	}
	if id, local := m.LocalRoutes(r.Context()); d.Uplink != nil {
		for i := range d.Routers {
			if d.Routers[i].ID != id {
				continue
			}
			d.Routers[i].Local, d.Routers[i].Manual = true, m.ManualRoutes(r.Context())
			for k := range d.Routers[i].Routes {
				rt := &d.Routers[i].Routes[k]
				rt.Local, rt.LocalWhy, rt.LocalManual = local[rt.ID].State, local[rt.ID].Why, local[rt.ID].Manual
			}
		}
	}
	for i := range d.Routers {
		for k := range d.Routers[i].Peers { // Auswahl fuer Routen: der eigene Peer der Node steht dort nicht zur Wahl
			d.Routers[i].Peers[k].Own = own[d.Routers[i].Peers[k].ID]
		}
		for j := range d.Routers[i].Gateways {
			g := &d.Routers[i].Gateways[j]
			for k := range g.Peers {
				g.Peers[k].Own, g.Peers[k].DeviceUID = own[g.Peers[k].ID], devOf[g.Peers[k].ID]
			}
			if d.Uplink == nil && g.State != ipv64api.CRDeleting {
				d.Gateways = append(d.Gateways, gatewayOption{g.ID, d.Routers[i].Name + " › " + g.Name})
			}
		}
	}
	if d.Uplink == nil { // Vorschau: diese Netze wuerde Node64 melden
		servers, _ := m.st.Servers(r.Context())
		w := WantUplink(m.Nets(r.Context()), servers, &CloudRouter{Gateways: []CloudGateway{{CRGateway: ipv64api.CRGateway{ID: "new", IPv4: "10.7.0.1/24", IPv6: "fd64::1/64"}}}}, "new", "", SiteSel{Behind: m.behindNets(r.Context())})
		d.Announce = prefixStrings(w.Routes)
	}
	d.NodeName = m.nodeName(r.Context())
	d.Shape = strings.Join(shape, ",")
	jobs, err := m.Jobs(r.Context())
	if err != nil {
		m.logErr("jobs not readable", err)
	}
	for _, j := range jobs {
		jv := toJobView(j)
		d.Busy = d.Busy || j.Active()
		d.Jobs = append(d.Jobs, jv)
	}
	// Peers, deren AllowedIPs noch nachgezogen werden, zeigen das schon, bevor ihr Auftrag an der Reihe ist
	pend := m.loadPend(r.Context())
	for i := range d.Routers {
		for j := range d.Routers[i].Gateways {
			g := &d.Routers[i].Gateways[j]
			for k := range g.Peers {
				g.Peers[k].Busy = pend.peer(r.Context(), g.Peers[k].ID) == pendBusy
			}
		}
	}
	// woran gerade ein Auftrag arbeitet, zeigt dort einen Spinner - auch solange der CloudRouter noch "bereit" meldet
	if busy := jobTargets(jobs); len(busy) > 0 {
		for i := range d.Routers {
			rv := &d.Routers[i]
			rv.Busy = busy["router:"+rv.ID]
			for k := range rv.Routes {
				rv.Routes[k].Busy = busy["route:"+rv.ID+":"+strconv.FormatInt(rv.Routes[k].ID, 10)]
			}
			for j := range rv.Gateways {
				g := &rv.Gateways[j]
				g.Busy = busy["gateway:"+g.ID]
				for k := range g.Peers {
					g.Peers[k].Busy = g.Peers[k].Busy || busy["peer:"+g.Peers[k].ID]
				}
			}
		}
	}
	return d
}

// jobTargets: woran die offenen Auftraege noch arbeiten - "router:<id>", "gateway:<id>", "peer:<id>",
// "route:<router>:<id>". Ein Anlegen zaehlt fuer das, worin angelegt wird (neuer Peer: das Gateway).
func jobTargets(jobs []Job) map[string]bool {
	out := map[string]bool{}
	for _, j := range jobs {
		if !j.Active() {
			continue
		}
		for _, st := range j.Steps {
			if st.State == stepDone {
				continue
			}
			val := func(k string) string {
				v := st.Args[k]
				if strings.HasPrefix(v, "$") {
					v = j.Vars[v[1:]]
				}
				return v
			}
			kind, _, _ := strings.Cut(st.Op, ".")
			key := ""
			switch {
			case st.Op == "gateway.create" || st.Op == "route.create" || kind == "router" || kind == "ip":
				key = "router:" + val("router")
			case st.Op == "peer.create" || kind == "gateway" || kind == "fwd":
				key = "gateway:" + val("gateway")
			case kind == "peer" || st.Op == "uplink.sync" || st.Op == "uplink.config" || st.Op == "uplink.unroute":
				key = "peer:" + val("peer")
			case kind == "route":
				key = "route:" + val("router") + ":" + val("id")
			}
			if key != "" && !strings.HasSuffix(key, ":") {
				out[key] = true
			}
		}
	}
	return out
}

func (m *Module) pageCloud(w http.ResponseWriter, r *http.Request) {
	m.g.Render(w, r, http.StatusOK, "vpn64/cloud", "vpn64.title", m.cloudData(r))
}

// ---------------------------------------------------------------- Meldungen

// cloudErrText: Fehler der Cloud-Verwaltung in der Sprache des Benutzers.
func (m *Module) cloudErrText(r *http.Request, err error) string {
	var le *LimitError
	if errors.As(err, &le) {
		return m.g.T(r, "vpn64.cloud.err.limit", "what", m.g.T(r, "vpn64.cloud.meter."+le.What), "limit", le.Limit)
	}
	var ce *ClashError
	if errors.As(err, &ce) {
		if ce.Direct {
			return m.g.T(r, "vpn64.direct.err_clash", "net", ce.Net.String())
		}
		return m.g.T(r, "vpn64.cloud.err.clash", "net", ce.Net.String())
	}
	for key, e := range map[string]error{"uplink_exists": ErrUplinkExists, "no_uplink": ErrNoUplink, "way": ErrWay, "way_no_uplink": ErrWayNoUplink, "way_access": ErrWayAccess,
		"way_busy": ErrWayBusy, "no_key": ErrNoKey, "unknown": ErrCloudUnknown, "action": ErrCloudAction, "peer_addr": ErrPeerAddr, "keepalive": ErrKeepalive,
		"gateway_net": ErrGatewayNet, "route_dest": ErrRouteDest, "route_gateway": ErrRouteGateway, "route_dup": ErrRouteDup, "route_overlap": ErrRouteOverlap,
		"route_system": ErrRouteSystem, "route_self": ErrRouteSelf, "local_own": ErrLocalOwn, "route_device": ErrRouteDevice, "forward": ErrForward, "ospf": ErrOSPF, "job_state": ErrJobState, "nets": ErrHomeNets, "home_known": ErrHomeKnown, "home_last": ErrHomeLast, "pending": ErrPending} {
		if errors.Is(err, e) {
			return m.g.T(r, "vpn64.cloud.err."+key)
		}
	}
	if errors.Is(err, ipv64api.ErrUnauthorized) {
		return m.g.T(r, "vpn64.cloud.err.no_key")
	}
	var ae *ipv64api.APIError
	if errors.As(err, &ae) && ae.Detail != "" {
		return m.g.T(r, "vpn64.cloud.err.api", "detail", ae.Detail)
	}
	if _, code := errCode(err); code != "" {
		return m.g.T(r, "vpn64.err."+code)
	}
	m.log.Warn("cloud router", "err", err)
	return m.g.T(r, "vpn64.cloud.err.api", "detail", err.Error())
}

// queued meldet den angelegten Auftrag (oder dass nichts zu aendern war bzw. den Fehler) und leitet zurueck.
func (m *Module) queued(w http.ResponseWriter, r *http.Request, j Job, err error, back string) {
	switch {
	case err != nil:
		m.g.Flash(w, r, "danger", m.cloudErrText(r, err))
	case j.ID == 0:
		m.g.Flash(w, r, "success", m.g.T(r, "vpn64.cloud.flash.unchanged"))
	default:
		m.audit(r, "vpn64.cloud_change", j.Subject, j.Kind)
		m.g.Flash(w, r, "success", m.g.T(r, "vpn64.cloud.flash.queued", "title", m.g.T(r, "vpn64.job."+j.Kind, "name", j.Subject)))
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

func (m *Module) actor(r *http.Request) string {
	if m.g.Actor != nil {
		return m.g.Actor(r)
	}
	return ""
}

func formInt(r *http.Request, name string, def int) int {
	n, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue(name)))
	if err != nil {
		return def
	}
	return n
}

func rowOf(r *http.Request) int64 {
	n, _ := strconv.ParseInt(r.PathValue("row"), 10, 64)
	return n
}

// ---------------------------------------------------------------- Formulare

func (m *Module) postCloudRouter(w http.ResponseWriter, r *http.Request) {
	j, err := m.CloudAddRouter(r.Context(), m.actor(r), r.PostFormValue("name"))
	m.queued(w, r, j, err, cloudPath)
}

func (m *Module) postCloudRename(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := m.CloudRenameRouter(r.Context(), id, r.PostFormValue("name")); err != nil {
		m.queued(w, r, Job{}, err, cloudPath)
		return
	}
	m.audit(r, "vpn64.cloud_change", r.PostFormValue("name"), "router_rename")
	m.g.Flash(w, r, "success", m.g.T(r, "vpn64.cloud.flash.renamed"))
	http.Redirect(w, r, cloudPath+"#cr-"+id, http.StatusSeeOther)
}

func (m *Module) postCloudGatewayAdd(w http.ResponseWriter, r *http.Request) {
	j, err := m.CloudAddGateway(r.Context(), m.actor(r), r.PathValue("id"), r.PostFormValue("name"))
	m.queued(w, r, j, err, cloudPath+"#cr-"+r.PathValue("id"))
}

func (m *Module) postCloudGateway(w http.ResponseWriter, r *http.Request) {
	name, v4, v6 := r.PostFormValue("name"), r.PostFormValue("ipv4"), r.PostFormValue("ipv6")
	j, err := m.CloudSaveGateway(r.Context(), m.actor(r), r.PathValue("id"), GatewayInput{Name: &name, IPv4: &v4, IPv6: &v6})
	m.queued(w, r, j, err, cloudPath+"#gw-"+r.PathValue("id"))
}

func (m *Module) postCloudGatewayAction(w http.ResponseWriter, r *http.Request) {
	id, action := r.PathValue("id"), r.PathValue("action")
	j, err := m.CloudGatewayAction(r.Context(), m.actor(r), id, action)
	if err == nil && action == "reset_traffic" {
		m.audit(r, "vpn64.cloud_change", id, "gateway_reset_traffic")
		m.g.Flash(w, r, "success", m.g.T(r, "vpn64.cloud.flash.traffic_reset"))
		http.Redirect(w, r, cloudPath+"#gw-"+id, http.StatusSeeOther)
		return
	}
	m.queued(w, r, j, err, cloudPath+"#gw-"+id)
}

// formPeer liest das Formular eines Peers. full: alle Felder des Formulars zaehlen (auch leere und der Schalter).
func formPeer(r *http.Request, full bool) (PeerInput, error) {
	var in PeerInput
	str := func(name string) *string {
		if _, ok := r.PostForm[name]; !ok {
			return nil
		}
		v := strings.TrimSpace(r.PostFormValue(name))
		return &v
	}
	in.Name, in.DNS, in.Allowed = str("name"), str("dns"), str("allowed")
	if v := str("keepalive"); v != nil {
		n, err := strconv.Atoi(*v)
		if *v == "" {
			n, err = 0, nil
		}
		if err != nil {
			return in, ErrKeepalive
		}
		in.Keepalive = &n
	}
	if full {
		in.Endpoint, in.IPv4, in.IPv6 = str("endpoint"), str("ipv4"), str("ipv6")
		if v := str("endpoint_port"); v != nil {
			n, err := strconv.Atoi(*v)
			if *v == "" {
				n, err = 0, nil
			}
			if err != nil {
				return in, ErrPort
			}
			in.EndpointPort = &n
		}
	}
	s2s := r.PostFormValue("s2s") != ""
	in.SiteToSite = &s2s
	return in, nil
}

func (m *Module) postCloudPeerAdd(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	_ = r.ParseForm()
	in, err := formPeer(r, false)
	var j Job
	if err == nil {
		j, err = m.CloudAddPeer(r.Context(), m.actor(r), id, in)
	}
	m.queued(w, r, j, err, cloudPath+"#gw-"+id)
}

func cloudPeerPath(id string) string { return cloudPath + "/peers/" + id }

func (m *Module) postCloudPeer(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	_ = r.ParseForm()
	in, err := formPeer(r, true)
	var j Job
	if err == nil {
		j, err = m.CloudSavePeer(r.Context(), m.actor(r), id, in)
	}
	m.queued(w, r, j, err, cloudPeerPath(id))
}

// postCloudPeerFollow: die AllowedIPs dieses Peers folgen (wieder) dem Routing.
func (m *Module) postCloudPeerFollow(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	j, err := m.CloudFollowPeer(r.Context(), m.actor(r), id)
	if err == nil && j.ID == 0 {
		m.g.Flash(w, r, "success", m.g.T(r, "vpn64.cloud.flash.follow"))
		http.Redirect(w, r, cloudPeerPath(id), http.StatusSeeOther)
		return
	}
	m.queued(w, r, j, err, cloudPeerPath(id))
}

func (m *Module) postCloudPeerAction(w http.ResponseWriter, r *http.Request) {
	id, action := r.PathValue("id"), r.PathValue("action")
	back := cloudPath
	if r.PostFormValue("back") == "peer" && action != "delete" {
		back = cloudPeerPath(id)
	}
	j, err := m.CloudPeerAction(r.Context(), m.actor(r), id, action)
	m.queued(w, r, j, err, back)
}

func (m *Module) postCloudRoute(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	in := RouteInput{Destination: r.PostFormValue("destination"), Peer: r.PostFormValue("peer"), Distance: formInt(r, "distance", 1)}
	var j Job
	var err error
	// Route zum eigenen Peer: Node64 meldet das Netz selbst und haelt es gemeldet (eine Route nur am CloudRouter haette
	// der naechste Abgleich wieder entfernt)
	if up, ok, _ := m.st.Uplink(r.Context()); ok && up.Peer != "" && in.Peer == up.Peer {
		p, err := m.AddAnnounce(r.Context(), in.Destination)
		if err != nil {
			m.queued(w, r, j, err, routingPath+"#rt-"+id)
			return
		}
		m.audit(r, "vpn64.cloud_change", p.String(), "announce_add")
		m.g.Flash(w, r, "success", m.g.T(r, "vpn64.cloud.flash.announce_on", "net", p.String()))
		http.Redirect(w, r, routingPath+"#rt-"+id, http.StatusSeeOther)
		return
	}
	if old, _ := strconv.ParseInt(r.PostFormValue("replace"), 10, 64); old > 0 {
		j, err = m.CloudChangeRoute(r.Context(), m.actor(r), id, old, in)
	} else {
		j, err = m.CloudAddRoute(r.Context(), m.actor(r), id, in)
	}
	m.queued(w, r, j, err, routingPath+"#rt-"+id)
}

func (m *Module) postCloudRouteAction(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	// Routen zum eigenen Peer verwaltet Node64: von Hand gemeldete lassen sich zuruecknehmen, die uebrigen meldet sie von selbst
	if up, ok, _ := m.st.Uplink(r.Context()); ok && up.Peer != "" && up.Router == id {
		if cs := m.CloudPeek(r.Context()); cs != nil {
			if cr := cs.Router(id); cr != nil {
				if rt := findRoute(cr, rowOf(r)); rt != nil && rt.Peer == up.Peer {
					err := ErrRouteSelf
					if r.PathValue("action") == "delete" {
						if err = m.RemoveAnnounce(r.Context(), rt.Destination); errors.Is(err, ErrNotFound) {
							err = ErrRouteSelf
						}
					}
					if err != nil {
						m.queued(w, r, Job{}, err, routingPath+"#rt-"+id)
						return
					}
					m.audit(r, "vpn64.cloud_change", rt.Destination, "announce_delete")
					m.g.Flash(w, r, "success", m.g.T(r, "vpn64.cloud.flash.announce_off", "net", rt.Destination))
					http.Redirect(w, r, routingPath+"#rt-"+id, http.StatusSeeOther)
					return
				}
			}
		}
	}
	j, err := m.CloudRouteAction(r.Context(), m.actor(r), id, rowOf(r), r.PathValue("action"))
	m.queued(w, r, j, err, routingPath+"#rt-"+id)
}

func (m *Module) postCloudIP(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	j, err := m.CloudAddPublicIP(r.Context(), m.actor(r), id)
	m.queued(w, r, j, err, cloudPath+"#cr-"+id)
}

func (m *Module) postCloudIPAction(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	j, err := m.CloudPublicIPAction(r.Context(), m.actor(r), id, rowOf(r), r.PathValue("action"))
	m.queued(w, r, j, err, cloudPath+"#cr-"+id)
}

// postCloudLocal schaltet die lokale Route zu einem Netz hinter der Cloud-Verbindung an oder aus bzw. bestaetigt ein
// Netz mit oeffentlichen Adressen (confirm=1).
func (m *Module) postCloudLocal(w http.ResponseWriter, r *http.Request) {
	net, on := strings.TrimSpace(r.PostFormValue("network")), r.PostFormValue("on") == "1"
	back := routingPath + "#vpn64-routing"
	var err error
	what := "local_route=" + onOff(on)
	if r.PostFormValue("confirm") == "1" {
		what = "local_route_confirm=" + onOff(on)
		err = m.ConfirmNet(r.Context(), net, on)
	} else {
		err = m.SetLocalRoute(r.Context(), net, on)
	}
	if err != nil {
		m.g.Flash(w, r, "danger", m.cloudErrText(r, err))
	} else {
		m.audit(r, "vpn64.cloud_change", net, what)
		m.g.Flash(w, r, "success", m.g.T(r, map[bool]string{true: "vpn64.cloud.flash.local_on", false: "vpn64.cloud.flash.local_off"}[on], "net", net))
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

func (m *Module) postCloudJob(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var err error
	key := ""
	switch r.PathValue("action") {
	case "retry":
		err, key = m.RetryJob(r.Context(), id), "job_retry"
	case "cancel":
		err, key = m.CancelJob(r.Context(), id), "job_cancel"
	case "dismiss":
		err = m.DismissJob(r.Context(), id)
	default:
		err = ErrCloudAction
	}
	switch {
	case errors.Is(err, ErrNotFound):
	case err != nil:
		m.g.Flash(w, r, "danger", m.cloudErrText(r, err))
	case key != "":
		m.audit(r, "vpn64.cloud_change", strconv.FormatInt(id, 10), key)
		m.g.Flash(w, r, "success", m.g.T(r, "vpn64.cloud.flash."+key))
	}
	http.Redirect(w, r, cloudPath+"#vpn64-jobs", http.StatusSeeOther)
}

// ---------------------------------------------------------------- Seite eines Peers

type cloudPeerData struct {
	Tab       string
	CrumbText string
	Router    cloudRouterView
	Gateway   cloudGatewayView
	Peer      cloudPeerView
	DNS       string
	Keepalive int
	Endpoint  string
	EPPort    int
	Allowed   []string         // AllowedIPs: was der Peer in den Tunnel schickt
	Follow    string           // "auto" = die AllowedIPs folgen dem Routing, "manual" = von Hand gesetzt, leer = nicht zutreffend
	RoutesTo  []cloudRouteView // Routen: was der Cloud Router zu diesem Peer schickt
	Secrets   bool
	Busy      bool   // der Peer wird gerade eingerichtet: Konfiguration folgt
	Pend      string // am CloudRouter laeuft noch etwas, das seine Konfiguration aendert (pendBusy, pendStuck)
	Shape     string // aendert sich, wenn die Konfiguration fertig ist bzw. sich aendert: dann laedt die Seite neu
	QR        template.URL
	Config    string
	ConfigErr string
	Jobs      []jobView
	ReadOnly  bool
}

// Crumb: der Name des Peers als letzte Stufe der Brotkrumen.
func (d cloudPeerData) Crumb() string { return d.CrumbText }

// pageCloudPeer zeigt einen Peer: QR-Code und Konfiguration (frisch von ipv64 geholt, nie gespeichert; nur fuer
// Administratoren, mit Eintrag im Audit-Log), Einstellungen und die Routing-Hilfe. Mit ?live=1 ohne Konfiguration.
func (m *Module) pageCloudPeer(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	cr, cg, p, err := m.CloudPeer(r.Context(), id)
	if err != nil {
		m.g.Flash(w, r, "danger", m.cloudErrText(r, err))
		http.Redirect(w, r, cloudPath, http.StatusSeeOther)
		return
	}
	rv := toRouterView(*cr)
	d := cloudPeerData{Tab: "cloud", CrumbText: p.Name, Router: rv, DNS: p.DNSServer, Keepalive: KeepaliveSeconds(string(p.Keepalive)), Endpoint: p.Endpoint,
		EPPort: int(p.EndpointPort), ReadOnly: m.readOnly(r)}
	for _, g := range rv.Gateways {
		if g.ID == cg.ID {
			d.Gateway = g
		}
	}
	d.Peer = toPeerView(*p, cg.State == ipv64api.CRReady && !cg.Disabled)
	for _, n := range p.AllowedIPs {
		d.Allowed = append(d.Allowed, n.Network)
	}
	d.Follow = m.PeerFollow(r.Context(), cr.ID, id)
	for _, rt := range rv.Routes {
		if rt.PeerID == id {
			d.RoutesTo = append(d.RoutesTo, rt)
		}
	}
	jobs, _ := m.Jobs(r.Context())
	for _, j := range jobs {
		if j.Active() || j.State == JobFailed {
			d.Jobs = append(d.Jobs, toJobView(j))
		}
	}
	d.Secrets, d.Busy = !d.ReadOnly, p.State != ipv64api.CRReady
	d.Pend = m.loadPend(r.Context()).peer(r.Context(), id)
	d.Shape = p.State + ":" + d.Pend
	if d.Secrets && !d.Busy && d.Pend != pendBusy && r.URL.Query().Get("live") == "" {
		conf, err := m.CloudPeerConfig(r.Context(), id)
		switch {
		case err != nil && ipv64api.CRBusy(err):
			d.Busy = true
			d.Shape += ":wait"
		case err != nil:
			d.ConfigErr = m.cloudErrText(r, err)
		default:
			d.Config, d.QR = conf, qrPNG(conf)
			m.audit(r, "vpn64.cloud_peer_config", p.Name, "")
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	m.g.Render(w, r, http.StatusOK, "vpn64/cloudpeer", "vpn64.title", d)
}

// downloadCloudConfig liefert die Konfiguration eines Peers als Datei (nur Administratoren, mit Eintrag im Audit-Log).
func (m *Module) downloadCloudConfig(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	_, _, p, err := m.CloudPeer(r.Context(), id)
	var conf string
	if err == nil && m.loadPend(r.Context()).peer(r.Context(), id) == pendBusy {
		err = ErrPending
	}
	if err == nil {
		conf, err = m.CloudPeerConfig(r.Context(), id)
	}
	if err != nil {
		m.g.Flash(w, r, "danger", m.cloudErrText(r, err))
		http.Redirect(w, r, cloudPeerPath(id), http.StatusSeeOther)
		return
	}
	m.audit(r, "vpn64.cloud_peer_config", p.Name, "file")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+fileName(p.Name)+`"`)
	_, _ = w.Write([]byte(conf))
}
