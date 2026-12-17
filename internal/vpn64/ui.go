package vpn64

import (
	"context"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"io/fs"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	qrcode "github.com/skip2/go-qrcode"

	"github.com/ipv64net/node64/internal/module"
)

// Oberflaeche des Moduls: Uebersicht (verbundene Karten), VPN-Server mit ihren Geraeten, Einstellungen und die Seite
// eines Geraets mit QR-Code. Die Seiten kommen fertig vom Server; vpn64.js zeichnet nur die Linien und laedt den
// Zustand nach. Schluessel stehen ausschliesslich auf der Seite eines Geraets (nur Administratoren, mit Audit-Eintrag).

//go:embed templates
var templateFS embed.FS

// Templates liefert die Seiten des Moduls (module.Templater).
func (m *Module) Templates() fs.FS {
	sub, _ := fs.Sub(templateFS, "templates")
	return sub
}

func (m *Module) uiRoutes(mux *http.ServeMux, g module.Guards) {
	page := func(h http.HandlerFunc) http.Handler { return g.Enabled(g.Auth(h)) }
	admin := func(h http.HandlerFunc) http.Handler { return g.Enabled(g.AdminAuth(h)) }
	mux.Handle("GET /vpn64", page(m.pageOverview))
	mux.Handle("GET /vpn64/servers", page(m.pageServers))
	mux.Handle("GET /vpn64/settings", page(m.pageSettings))
	mux.Handle("POST /vpn64/settings", page(m.postSettings))
	mux.Handle("POST /vpn64/servers", page(m.postServer))
	mux.Handle("POST /vpn64/servers/{uid}", page(m.postServer))
	mux.Handle("POST /vpn64/servers/{uid}/toggle", page(m.postServerToggle))
	mux.Handle("POST /vpn64/servers/{uid}/rotate", page(m.postServerRotate))
	mux.Handle("POST /vpn64/servers/{uid}/delete", page(m.postServerDelete))
	mux.Handle("POST /vpn64/servers/{uid}/devices", page(m.postDeviceAdd))
	mux.Handle("GET /vpn64/devices/{uid}", page(m.pageDevice))
	mux.Handle("GET /vpn64/devices/{uid}/config", admin(m.downloadConfig))
	mux.Handle("POST /vpn64/devices/{uid}", page(m.postDevice))
	mux.Handle("POST /vpn64/devices/{uid}/toggle", page(m.postDeviceToggle))
	mux.Handle("POST /vpn64/devices/{uid}/rotate", page(m.postDeviceRotate))
	mux.Handle("POST /vpn64/devices/{uid}/delete", page(m.postDeviceDelete))
}

// Zustand eines Punktes (CSS-Klasse von .vpn-dot).
const (
	dotOn   = "on"   // verbunden
	dotIdle = "idle" // bereit, niemand verbunden
	dotOff  = "off"  // getrennt, ausgeschaltet
	dotErr  = "err"
)

// topoMax: so viele Geraete zeigt die Uebersicht als Karte; der Rest steht als Zahl darunter.
const topoMax = 12

// deviceView ist ein Geraet fuer die Seiten (ohne Schluessel).
type deviceView struct {
	UID          string
	Name         string
	Server       string
	Icon         string
	Addr4        string
	Addr6        string
	Access       string
	Enabled      bool
	Expired      bool
	Connected    bool
	HasKey       bool
	Dot          string
	Endpoint     string
	Last         time.Time // letzter Handshake, Null = noch nie
	Rx, Tx       int64
	Expires      time.Time
	ExpiresDay   string // fuer das Datumsfeld (JJJJ-MM-TT in der Zeitzone des Benutzers)
	PublicKey    string
	Way          string // direct | cloud | both
	Direct       bool   // gerade direkt verbunden
	CloudPeer    string // Kennung des Peers am Cloud Router
	Cloud4       string
	Cloud6       string
	CloudOn      bool   // ueber den Cloud Router verbunden
	CloudPending bool   // der Peer am Cloud Router wird noch eingerichtet
	CloudLost    bool   // den Peer gibt es am Cloud Router nicht mehr
	CloudLast    string // letzter Handshake laut Cloud Router ("22s")
	CloudRx      int64  // Verkehr des Cloud-Profils laut Cloud Router
	CloudTx      int64
	Site         bool   // ein anderer Standort an diesem VPN-Server, kein Geraet
	SiteNode     bool   // ... dessen Gegenstelle eine Node64 ist (Einladung)
	SitePending  bool   // ... und die Einladung ist noch nicht eingeloest
	SiteNets     string // Netze dahinter
	Routes       string // Netze, die diese Node zu diesem Geraet schickt (Routen, kurz: erstes Netz und Anzahl)
}

// serverView ist ein VPN-Server mit seinen Geraeten fuer die Seiten (ohne Schluessel).
type serverView struct {
	UID       string
	Name      string
	IfName    string
	Net4      string
	Net6      string
	Port      int
	MTU       int
	NAT       bool
	Enabled   bool
	Running   bool
	Endpoint  string
	DNS       string
	Access    string
	Error     string
	Dot       string
	Connected int
	Rx, Tx    int64 // dauerhafte Summe ueber die Geraete
	Devices   []deviceView
}

// topoLink ist eine Linie zwischen zwei Karten (IDs der Elemente).
type topoLink struct {
	A  string `json:"a"`
	B  string `json:"b"`
	St string `json:"st"`
}

// topology: was die Uebersicht zeichnet.
type topology struct {
	Devices   []deviceView // gezeigte Geraete (verbundene zuerst)
	More      int          // weitere, nicht gezeigte
	Home      string       // Zustand der Karte Heimnetz ("" = keine Linie dorthin)
	Inet      string       // Zustand der Karte Internet
	Links     string       // JSON fuer vpn64.js
	Announced string       // was diese Node am CloudRouter meldet (kurz)
	Direct    []directView // Standorte, zu denen diese Node die Verbindung selbst aufbaut (n64s2s<n>)
	// mit Cloud-Verbindung (hybridui.go): vier Spalten
	Hybrid     bool
	Uplink     *uplinkView
	GatewayNet string
	GwDown     int64 // Verkehr des Gateways laut Cloud Router (wie im Reiter CloudRouter64)
	GwUp       int64
	CloudPeers []topoPeer // was ueber den Cloud Router kommt
	CloudMore  int
}

type pageData struct {
	Tab          string
	Prereq       Prereq
	Ready        bool
	Servers      []serverView
	Endpoint     string
	Home         []string
	HomeDetected bool // ermittelte Heimnetze gelten
	Bridge       bool
	NodeIP       string
	New          serverView // Vorschlag fuer einen neuen VPN-Server
	Hints        []string   // Vorschlaege fuer die Adresse von aussen (DynDNS)
	Running      int
	Devices      int
	Connected    int
	Ports        string
	Topo         topology
	Accesses     []string
	RulesError   string
	ReadOnly     bool
	CrumbText    string            // letzte Stufe der Brotkrumen (Reiter), leer = Modulname
	Cloud        []cloudRouterView // Cloud Router 64 (zuletzt gelesener Stand), fuer die Karte der Uebersicht
	CloudBusy    bool              // am Cloud Router wird gerade etwas uebertragen
	Uplink       *uplinkView       // Cloud-Verbindung dieser Node (nil = keine): dann gibt es den Weg ueber den Cloud Router
	Ways         []string
	Traffic      Traffic // Gesamtsumme ueber alle Tunnel dieser Node
	CanConnect   bool    // ipv64-Key hinterlegt, aber noch keine Cloud-Verbindung: Knopf "Mit CloudRouter64 verbinden"
}

// Crumb liefert die letzte Stufe der Brotkrumen.
func (d pageData) Crumb() string { return d.CrumbText }

// deviceIcon raet aus dem Namen ein passendes Symbol. Kurze Kuerzel zaehlen nur als ganzes Wort.
func deviceIcon(name string) string {
	n := strings.ToLower(name)
	words := strings.FieldsFunc(n, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	has := func(parts ...string) bool {
		for _, w := range parts {
			if strings.Contains(n, w) {
				return true
			}
		}
		return false
	}
	word := func(list ...string) bool {
		for _, w := range words {
			for _, l := range list {
				if w == l {
					return true
				}
			}
		}
		return false
	}
	switch {
	case has("laptop", "notebook", "macbook", "thinkpad"):
		return "bi-laptop"
	case has("tablet", "ipad"):
		return "bi-tablet"
	case has("desktop", "rechner", "computer", "imac") || word("pc"):
		return "bi-pc-display"
	case has("server", "router") || word("nas"):
		return "bi-hdd-network"
	case has("fernseh") || word("tv"):
		return "bi-tv"
	}
	return "bi-phone"
}

func (m *Module) readOnly(r *http.Request) bool { return m.g.ReadOnly != nil && m.g.ReadOnly(r) }

func (m *Module) location(r *http.Request) *time.Location {
	if m.g.Timezone != nil {
		if loc := m.g.Timezone(r); loc != nil {
			return loc
		}
	}
	return time.UTC
}

func toDeviceView(d DeviceStatus, hasKey bool, loc *time.Location) deviceView {
	v := deviceView{UID: d.Device.UID, Name: d.Device.Name, Server: d.Device.Server, Icon: deviceIcon(d.Device.Name), Addr4: d.Addr4.String(), Addr6: d.Addr6.String(),
		Access: d.Device.Access, Enabled: d.Device.Enabled, Expired: d.Expired, Connected: d.Connected, HasKey: hasKey, Dot: dotOff, Endpoint: d.Stat.Endpoint,
		Last: d.Stat.LastHandshake, Rx: d.Total.Rx, Tx: d.Total.Tx, Expires: d.Device.Expires, PublicKey: d.Device.PublicKey}
	v.Way, v.Direct = d.Device.Way, d.Direct
	if c := d.Cloud; c != nil {
		v.CloudPeer, v.Cloud4, v.Cloud6, v.CloudOn, v.CloudPending, v.CloudLost, v.CloudLast = c.Peer, c.Addr4, c.Addr6, c.Connected, c.Pending, c.Lost, c.Last
		v.CloudRx, v.CloudTx = c.Rx, c.Tx
	}
	v.Routes = shortNets(prefixStrings(d.Device.Nets))
	if d.Device.IsSite() { // ein anderer Standort an diesem VPN-Server
		v.Site, v.SiteNode, v.SitePending, v.SiteNets, v.Icon = true, d.Device.SyncHash != "", d.Device.Pending, joinPrefixes(d.Device.Nets), "bi-buildings"
	}
	switch {
	case d.Connected:
		v.Dot = dotOn
	case v.CloudPending && v.Enabled:
		v.Dot = dotWait
	}
	if !v.Expires.IsZero() {
		v.ExpiresDay = v.Expires.In(loc).Format("2006-01-02")
	}
	return v
}

func toServerView(st ServerStatus) serverView {
	s := st.Server
	v := serverView{UID: s.UID, Name: s.Name, IfName: st.IfName, Net4: s.Net4.String(), Net6: s.Net6.String(), Port: s.Port, MTU: s.MTU, NAT: s.NAT, Enabled: s.Enabled,
		Running: st.Running, Endpoint: s.Endpoint, DNS: s.DNS, Access: s.Access, Error: st.Error, Connected: st.Connected, Dot: dotIdle}
	switch {
	case !s.Enabled:
		v.Dot = dotOff
	case st.Error != "" || !st.Running:
		v.Dot = dotErr
	case st.Connected > 0:
		v.Dot = dotOn
	}
	return v
}

// serverViews liest den Zustand und formt ihn fuer die Seiten.
func (m *Module) serverViews(r *http.Request) ([]serverView, error) {
	status, err := m.Status(r.Context())
	if err != nil {
		return nil, err
	}
	all, err := m.st.Devices(r.Context(), "")
	if err != nil {
		return nil, err
	}
	withKey := make(map[string]bool, len(all))
	for _, d := range all {
		withKey[d.UID] = d.PrivateKey != ""
	}
	loc := m.location(r)
	out := make([]serverView, 0, len(status))
	for _, st := range status {
		v := toServerView(st)
		v.Rx, v.Tx = st.Total.Rx, st.Total.Tx
		direct := 0 // an der Karte des Servers zaehlt, wer direkt an ihm haengt - nicht, wer ueber den Cloud Router kommt
		for _, d := range st.Devices {
			v.Devices = append(v.Devices, toDeviceView(d, withKey[d.Device.UID], loc))
			if d.Direct {
				direct++
			}
		}
		if v.Connected = direct; v.Dot == dotOn && direct == 0 {
			v.Dot = dotIdle
		}
		out = append(out, v)
	}
	return out, nil
}

// usesHome und usesInet: wohin ein Geraet mit diesem Zugriff ueber die Node kommt.
func usesHome(access string) bool { return access == AccessHome || access == AccessAll }
func usesInet(access string) bool {
	return access == AccessAll || access == AccessInet || access == AccessVPNInet
}

// buildTopo legt Karten und Linien der Uebersicht fest: Geraet - VPN-Server - Heimnetz bzw. Internet.
func buildTopo(servers []serverView) topology {
	var t topology
	var links []topoLink
	better := func(old, st string) string { // verbunden schlaegt bereit
		if old == dotOn || st == dotOn {
			return dotOn
		}
		return st
	}
	var devs []deviceView
	for _, s := range servers {
		home, inet := "", ""
		for _, d := range s.Devices {
			devs = append(devs, d)
			if !d.Enabled || d.Expired || !s.Enabled {
				continue
			}
			st := dotIdle
			if d.Connected {
				st = dotOn
			}
			if usesHome(d.Access) {
				home = better(home, st)
			}
			if usesInet(d.Access) {
				inet = better(inet, st)
			}
		}
		if home != "" {
			links = append(links, topoLink{"vpn64-n-" + s.UID, "vpn64-t-home", home})
			t.Home = better(t.Home, home)
		}
		if inet != "" {
			links = append(links, topoLink{"vpn64-n-" + s.UID, "vpn64-t-inet", inet})
			t.Inet = better(t.Inet, inet)
		}
	}
	sort.SliceStable(devs, func(i, j int) bool {
		a, b := devs[i], devs[j]
		if a.Connected != b.Connected {
			return a.Connected
		}
		if a.Enabled != b.Enabled {
			return a.Enabled
		}
		return false
	})
	if len(devs) > topoMax {
		t.More = len(devs) - topoMax
		devs = devs[:topoMax]
	}
	t.Devices = devs
	for _, d := range devs {
		links = append(links, topoLink{"vpn64-n-" + d.UID, "vpn64-n-" + d.Server, d.Dot})
	}
	if links == nil {
		links = []topoLink{}
	}
	b, _ := json.Marshal(links)
	t.Links = string(b)
	return t
}

// shortNets: das erste Netz und, wie viele es noch gibt ("192.168.100.0/24 +1").
func shortNets(nets []string) string {
	if len(nets) == 0 {
		return ""
	}
	if len(nets) == 1 {
		return nets[0]
	}
	return nets[0] + " +" + strconv.Itoa(len(nets)-1)
}

// directTopo ergaenzt die Uebersicht um die Verbindungen, die diese Node selbst zu anderen Standorten aufbaut: links
// der Standort, in der Mitte die Verbindung, von dort (ohne Cloud-Verbindung) die Linie ins Heimnetz - was vom
// anderen Standort kommt, erreicht das Heimnetz. Standorte an einem VPN-Server stehen schon bei dessen Geraeten.
func directTopo(t *topology, sites []DirectSite) {
	var links []topoLink
	_ = json.Unmarshal([]byte(t.Links), &links)
	for _, s := range sites {
		if s.Host {
			continue
		}
		v := toDirectView(s)
		t.Direct = append(t.Direct, v)
		links = append(links, topoLink{"vpn64-s-" + v.UID, "vpn64-l-" + v.UID, v.Line})
		if !t.Hybrid && v.Enabled {
			st := dotIdle
			if v.Connected {
				st = dotOn
			}
			links = append(links, topoLink{"vpn64-l-" + v.UID, "vpn64-t-home", st})
			if t.Home != dotOn {
				t.Home = st
			}
		}
	}
	if links == nil {
		links = []topoLink{}
	}
	b, _ := json.Marshal(links)
	t.Links = string(b)
}

// load sammelt, was die drei Reiter brauchen.
func (m *Module) load(r *http.Request, tab string) (pageData, error) {
	ctx := r.Context()
	d := pageData{Tab: tab, Prereq: m.prereq(), Accesses: Accesses, ReadOnly: m.readOnly(r)}
	d.Ready, d.Bridge = d.Prereq.Ready(), d.Prereq.Bridge
	servers, err := m.serverViews(r)
	if err != nil {
		return d, err
	}
	d.Servers = servers
	var ports []string
	for _, s := range servers {
		d.Devices += len(s.Devices)
		for _, dv := range s.Devices {
			if dv.Connected { // direkt oder ueber den Cloud Router
				d.Connected++
			}
		}
		if s.Running {
			d.Running++
		}
		if s.Enabled {
			ports = append(ports, strconv.Itoa(s.Port))
		}
	}
	if len(ports) > 0 {
		d.Ports = "UDP " + strings.Join(ports, ", ")
	}
	nets := m.Nets(ctx)
	for _, n := range nets.Home {
		d.Home = append(d.Home, n.String())
	}
	d.HomeDetected = nets.Detected
	if nets.Addr4.IsValid() {
		d.NodeIP = nets.Addr4.String()
	}
	d.Traffic = m.TrafficTotal(ctx)
	d.Endpoint = m.Endpoint(ctx)
	if m.hints != nil {
		d.Hints = m.hints(ctx)
	}
	if sug, err := m.Suggest(ctx); err == nil {
		d.New = serverView{Net4: sug.Net4.String(), Net6: sug.Net6.String(), Port: sug.Port, MTU: sug.MTU, NAT: sug.NAT, Access: sug.Access}
	}
	m.mu.Lock()
	if m.last.Rules != nil {
		d.RulesError = m.last.Rules.Error()
	}
	m.mu.Unlock()
	d.Topo = buildTopo(servers)
	if d.Uplink = m.uplinkView(ctx); d.Uplink != nil {
		d.Ways = Ways
		hybridTopo(&d.Topo, servers, d.Uplink, m.CloudPeek(ctx))
	}
	if direct, err := m.DirectSites(ctx); err == nil {
		directTopo(&d.Topo, direct)
	}
	if cs := m.CloudPeek(ctx); cs != nil {
		d.CanConnect = cs.Linked && d.Uplink == nil && !d.ReadOnly
		for _, cr := range cs.Routers {
			d.Cloud = append(d.Cloud, toRouterView(cr))
		}
		d.CloudBusy = m.loadPend(ctx).router()
	}
	return d, nil
}

func (m *Module) renderTab(w http.ResponseWriter, r *http.Request, tab, page string) {
	d, err := m.load(r, tab)
	if err != nil {
		m.log.Error("page", "err", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if tab != "overview" {
		d.CrumbText = m.g.T(r, "vpn64.tabs."+tab)
	}
	m.g.Render(w, r, http.StatusOK, "vpn64/"+page, "vpn64.title", d)
}

func (m *Module) pageOverview(w http.ResponseWriter, r *http.Request) {
	m.renderTab(w, r, "overview", "overview")
}

func (m *Module) pageServers(w http.ResponseWriter, r *http.Request) {
	m.renderTab(w, r, "servers", "servers")
}

func (m *Module) pageSettings(w http.ResponseWriter, r *http.Request) {
	m.renderTab(w, r, "settings", "settings")
}

// ---------------------------------------------------------------- Meldungen

// errText: Fehler in der Sprache des Benutzers.
func (m *Module) errText(r *http.Request, err error) string {
	var oe *OverlapError
	if errors.As(err, &oe) {
		with := oe.With.Prefix.String()
		if kind, name, ok := strings.Cut(oe.With.What, ":"); ok {
			switch kind {
			case "server":
				with = m.g.T(r, "vpn64.err.with_server", "name", name, "net", oe.With.Prefix.String())
			case "iface":
				with = m.g.T(r, "vpn64.err.with_iface", "name", name, "net", oe.With.Prefix.String())
			case "site":
				with = m.g.T(r, "vpn64.err.with_site", "net", oe.With.Prefix.String())
			}
		}
		return m.g.T(r, "vpn64.err.network_overlap", "net", oe.Net.String(), "with", with)
	}
	if errors.Is(err, errExpires) {
		return m.g.T(r, "vpn64.err.invalid_expires")
	}
	var le *LimitError
	var ce *ClashError
	if errors.As(err, &le) || errors.As(err, &ce) || errors.Is(err, ErrWay) || errors.Is(err, ErrWayNoUplink) || errors.Is(err, ErrWayAccess) || errors.Is(err, ErrWayBusy) || errors.Is(err, ErrNoKey) || errors.Is(err, ErrPending) {
		return m.cloudErrText(r, err)
	}
	_, code := errCode(err)
	if code == "" {
		m.log.Error("form", "err", err)
		code = "internal"
	}
	return m.g.T(r, "vpn64.err."+code)
}

func (m *Module) fail(w http.ResponseWriter, r *http.Request, err error, back string) {
	m.g.Flash(w, r, "danger", m.errText(r, err))
	http.Redirect(w, r, back, http.StatusSeeOther)
}

func (m *Module) ok(w http.ResponseWriter, r *http.Request, key, back string, args ...any) {
	m.g.Flash(w, r, "success", m.g.T(r, "vpn64.flash."+key, args...))
	http.Redirect(w, r, back, http.StatusSeeOther)
}

// ---------------------------------------------------------------- Einstellungen und VPN-Server

func (m *Module) postSettings(w http.ResponseWriter, r *http.Request) {
	const back = "/vpn64/settings"
	if err := m.SetEndpoint(r.Context(), r.PostFormValue("endpoint")); err != nil {
		m.fail(w, r, err, back)
		return
	}
	m.audit(r, "vpn64.settings", "", "")
	m.ok(w, r, "settings_saved", back)
}

// formServer liest das Formular eines VPN-Servers in die Form der API. Leere Felder bleiben beim Anlegen beim
// Vorschlag; das vollstaendige Formular (full=1) setzt auch die Schalter.
func formServer(r *http.Request, create bool) (serverIn, error) {
	var in serverIn
	str := func(name string) *string {
		v := strings.TrimSpace(r.PostFormValue(name))
		if _, ok := r.PostForm[name]; !ok || (create && v == "") {
			return nil
		}
		return &v
	}
	num := func(name string, bad error) (*int, error) {
		v := str(name)
		if v == nil {
			return nil, nil
		}
		n, err := strconv.Atoi(*v)
		if err != nil {
			return nil, bad
		}
		return &n, nil
	}
	var err error
	in.Name, in.Net4, in.Net6, in.Access = str("name"), str("net4"), str("net6"), str("access")
	if in.Port, err = num("port", ErrPort); err != nil {
		return in, err
	}
	if in.MTU, err = num("mtu", ErrMTU); err != nil {
		return in, err
	}
	if r.PostFormValue("full") == "1" {
		nat := r.PostFormValue("nat") != ""
		ep, dns := strings.TrimSpace(r.PostFormValue("endpoint")), strings.TrimSpace(r.PostFormValue("dns"))
		in.NAT, in.Endpoint, in.DNS = &nat, &ep, &dns
	}
	return in, nil
}

func (m *Module) postServer(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	uid := r.PathValue("uid")
	back := "/vpn64/servers"
	if uid == "" && r.PostFormValue("from") == "overview" {
		back = "/vpn64"
	}
	// der Assistent fragt die Adresse von aussen gleich mit ab
	if ep := strings.TrimSpace(r.PostFormValue("node_endpoint")); ep != "" {
		if err := m.SetEndpoint(ctx, ep); err != nil {
			m.fail(w, r, err, back)
			return
		}
	}
	var s Server
	var err error
	if uid == "" {
		s, err = m.Suggest(ctx)
	} else {
		s, err = m.st.Server(ctx, uid)
	}
	if err != nil {
		m.fail(w, r, err, back)
		return
	}
	in, err := formServer(r, uid == "")
	if err == nil {
		err = in.apply(&s)
	}
	if err != nil {
		m.fail(w, r, err, back)
		return
	}
	saved, err := m.SaveServer(ctx, s)
	if err != nil {
		m.fail(w, r, err, back)
		return
	}
	m.audit(r, "vpn64.server_save", saved.Name, saved.Net4.String()+" "+saved.Net6.String()+" udp/"+strconv.Itoa(saved.Port))
	key := "server_saved"
	if uid == "" {
		key = "server_created"
	}
	m.ok(w, r, key, "/vpn64/servers#srv-"+saved.UID, "name", saved.Name)
}

func (m *Module) postServerToggle(w http.ResponseWriter, r *http.Request) {
	const back = "/vpn64/servers"
	s, err := m.st.Server(r.Context(), r.PathValue("uid"))
	if err != nil {
		m.fail(w, r, err, back)
		return
	}
	s.Enabled = !s.Enabled
	saved, err := m.SaveServer(r.Context(), s)
	if err != nil {
		m.fail(w, r, err, back)
		return
	}
	state, key := "stopped", "server_stopped"
	if saved.Enabled {
		state, key = "started", "server_started"
	}
	m.audit(r, "vpn64.server_save", saved.Name, state)
	m.ok(w, r, key, back+"#srv-"+saved.UID, "name", saved.Name)
}

func (m *Module) postServerRotate(w http.ResponseWriter, r *http.Request) {
	const back = "/vpn64/servers"
	s, err := m.RotateServerKey(r.Context(), r.PathValue("uid"))
	if err != nil {
		m.fail(w, r, err, back)
		return
	}
	m.audit(r, "vpn64.server_rotate", s.Name, "")
	m.ok(w, r, "server_rotated", back+"#srv-"+s.UID, "name", s.Name)
}

func (m *Module) postServerDelete(w http.ResponseWriter, r *http.Request) {
	const back = "/vpn64/servers"
	s, err := m.st.Server(r.Context(), r.PathValue("uid"))
	if err == nil {
		err = m.DeleteServer(WithActor(r.Context(), m.actor(r)), s.UID)
	}
	if err != nil {
		m.fail(w, r, err, back)
		return
	}
	m.audit(r, "vpn64.server_delete", s.Name, "")
	m.ok(w, r, "server_deleted", back, "name", s.Name)
}

// ---------------------------------------------------------------- Geraete

var errExpires = errors.New("vpn64: invalid expiry date")

// formExpires liest das Datumsfeld: gueltig bis zum Ende dieses Tages in der Zeitzone des Benutzers; leer = ohne Ablauf.
func formExpires(v string, loc *time.Location) (time.Time, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return time.Time{}, nil
	}
	day, err := time.ParseInLocation("2006-01-02", v, loc)
	if err != nil {
		return time.Time{}, errExpires
	}
	return day.Add(24*time.Hour - time.Second).UTC(), nil
}

func devicePath(uid string) string { return "/vpn64/devices/" + uid }

// backOf: wohin nach einer Aktion an einem Geraet - zurueck auf seine Seite oder zur Liste.
func backOf(r *http.Request, d Device) string {
	if r.PostFormValue("back") == "device" {
		return devicePath(d.UID)
	}
	return "/vpn64/servers#srv-" + d.Server
}

func (m *Module) postDeviceAdd(w http.ResponseWriter, r *http.Request) {
	const back = "/vpn64/servers"
	d := Device{Server: r.PathValue("uid"), Name: r.PostFormValue("name"), Access: r.PostFormValue("access"), Way: r.PostFormValue("way"), Enabled: true}
	if pub := strings.TrimSpace(r.PostFormValue("public_key")); pub != "" { // das Geraet hat sein Schluesselpaar selbst: der private Schluessel bleibt dort
		if !ValidKey(pub) {
			m.fail(w, r, ErrKey, back)
			return
		}
		d.PublicKey = pub
	}
	exp, err := formExpires(r.PostFormValue("expires"), m.location(r))
	if err != nil {
		m.fail(w, r, err, back)
		return
	}
	d.Expires = exp
	saved, err := m.AddDevice(WithActor(r.Context(), m.actor(r)), d)
	if err != nil && saved.UID == "" {
		m.fail(w, r, err, back)
		return
	}
	if err != nil { // angelegt, aber der Weg ueber den Cloud Router liess sich nicht einreihen
		m.audit(r, "vpn64.device_add", saved.Name, saved.Access)
		m.fail(w, r, err, devicePath(saved.UID))
		return
	}
	m.audit(r, "vpn64.device_add", saved.Name, saved.Access)
	m.ok(w, r, "device_added", devicePath(saved.UID), "name", saved.Name)
}

func (m *Module) postDevice(w http.ResponseWriter, r *http.Request) {
	d, err := m.st.Device(r.Context(), r.PathValue("uid"))
	if err != nil {
		m.fail(w, r, err, "/vpn64/servers")
		return
	}
	back := devicePath(d.UID)
	d.Name, d.Access, d.Enabled = r.PostFormValue("name"), r.PostFormValue("access"), r.PostFormValue("enabled") != ""
	if w := r.PostFormValue("way"); w != "" {
		d.Way = w
	}
	if d.Expires, err = formExpires(r.PostFormValue("expires"), m.location(r)); err != nil {
		m.fail(w, r, err, back)
		return
	}
	saved, err := m.UpdateDevice(WithActor(r.Context(), m.actor(r)), d)
	if err != nil {
		m.fail(w, r, err, back)
		return
	}
	m.audit(r, "vpn64.device_save", saved.Name, saved.Access)
	m.ok(w, r, "device_saved", back, "name", saved.Name)
}

func (m *Module) postDeviceToggle(w http.ResponseWriter, r *http.Request) {
	d, err := m.st.Device(r.Context(), r.PathValue("uid"))
	if err != nil {
		m.fail(w, r, err, "/vpn64/servers")
		return
	}
	d.Enabled = !d.Enabled
	saved, err := m.UpdateDevice(r.Context(), d)
	if err != nil {
		m.fail(w, r, err, backOf(r, d))
		return
	}
	state, key := "off", "device_off"
	if saved.Enabled {
		state, key = "on", "device_on"
	}
	m.audit(r, "vpn64.device_save", saved.Name, state)
	m.ok(w, r, key, backOf(r, saved), "name", saved.Name)
}

func (m *Module) postDeviceRotate(w http.ResponseWriter, r *http.Request) {
	d, err := m.RotateDeviceKeys(r.Context(), r.PathValue("uid"))
	if err != nil {
		m.fail(w, r, err, "/vpn64/servers")
		return
	}
	m.audit(r, "vpn64.device_rotate", d.Name, "")
	m.ok(w, r, "device_rotated", devicePath(d.UID), "name", d.Name)
}

func (m *Module) postDeviceDelete(w http.ResponseWriter, r *http.Request) {
	d, err := m.st.Device(r.Context(), r.PathValue("uid"))
	if err == nil {
		err = m.DeleteDevice(WithActor(r.Context(), m.actor(r)), d.UID)
	}
	if err != nil {
		m.fail(w, r, err, "/vpn64/servers")
		return
	}
	m.audit(r, "vpn64.device_delete", d.Name, "")
	m.ok(w, r, "device_deleted", "/vpn64/servers#srv-"+d.Server, "name", d.Name)
}

type deviceData struct {
	Device      deviceView
	Server      serverView
	Accesses    []string
	Secrets     bool         // Administrator: QR-Code und Konfiguration stehen auf der Seite
	QR          template.URL // PNG als data:-Adresse
	Config      string
	NoEndpoint  bool
	ReadOnly    bool
	Ways        []string     // waehlbare Wege (leer = es gibt keine Cloud-Verbindung)
	CloudQR     template.URL // Profil ueber den Cloud Router, frisch von ipv64 geholt
	CloudConfig string
	CloudBusy   bool // der Peer am Cloud Router wird noch eingerichtet
	CloudErr    string
	Pend        string // am CloudRouter laeuft noch etwas, das die direkte Konfiguration aendert (pendBusy, pendStuck)
	CloudPend   string // ... bzw. das Cloud-Profil
	Shape       string // aendert sich, wenn das Cloud-Profil fertig ist: dann laedt die Seite neu
}

// Crumb: der Name des Geraets als letzte Stufe der Brotkrumen.
func (d deviceData) Crumb() string { return d.Device.Name }

// findDevice sucht ein Geraet samt Server in den Ansichten.
func findDevice(servers []serverView, uid string) (serverView, deviceView, bool) {
	for _, s := range servers {
		for _, d := range s.Devices {
			if d.UID == uid {
				return s, d, true
			}
		}
	}
	return serverView{}, deviceView{}, false
}

// qrPNG zeichnet die Konfiguration als QR-Code.
func qrPNG(conf string) template.URL {
	png, err := qrcode.Encode(conf, qrcode.Medium, 420)
	if err != nil {
		return ""
	}
	return template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(png)) //nolint:gosec // selbst erzeugtes PNG
}

// pageDevice zeigt ein Geraet: QR-Code und Konfiguration (ein vollstaendiger Zugang - nur fuer Administratoren, mit
// Eintrag im Audit-Log), Einstellungen und Zustand. Mit ?live=1 (Nachladen des Zustands) ohne Schluessel und ohne Eintrag.
func (m *Module) pageDevice(w http.ResponseWriter, r *http.Request) {
	servers, err := m.serverViews(r)
	if err != nil {
		m.log.Error("page", "err", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	s, d, ok := findDevice(servers, r.PathValue("uid"))
	if !ok {
		m.fail(w, r, ErrNotFound, "/vpn64/servers")
		return
	}
	data := deviceData{Device: d, Server: s, Accesses: Accesses, ReadOnly: m.readOnly(r)}
	data.Secrets = !data.ReadOnly
	if up, ok, _ := m.st.Uplink(r.Context()); ok && up.Peer != "" && !d.Site {
		data.Ways = Ways
	}
	data.CloudBusy = d.CloudPending
	pend := m.loadPend(r.Context())
	data.Pend, data.CloudPend = pend.direct(r.Context(), d.Access), pend.peer(r.Context(), d.CloudPeer)
	data.Shape = d.Way + ":" + d.CloudPeer + ":" + map[bool]string{true: "wait"}[d.CloudPending] + ":" + data.Pend + ":" + data.CloudPend
	live := r.URL.Query().Get("live") != ""
	if data.Secrets && !live && d.CloudPeer != "" && !d.CloudPending && !d.CloudLost && data.CloudPend != pendBusy {
		conf, _, err := m.DeviceCloudConfig(r.Context(), d.UID)
		switch {
		case errors.Is(err, ErrWayBusy):
			data.CloudBusy = true
		case err != nil:
			data.CloudErr = m.cloudErrText(r, err)
		default:
			data.CloudConfig, data.CloudQR = conf, qrPNG(conf)
			m.audit(r, "vpn64.device_config", d.Name, "cloud")
		}
	}
	if data.Secrets && !live && d.Way != WayCloud && !d.SiteNode && data.Pend != pendBusy { // eine Node64 als Gegenstelle hat ihre Konfiguration aus der Einladung
		conf, _, err := m.DeviceConfig(r.Context(), d.UID)
		switch {
		case errors.Is(err, ErrNoEndpoint):
			data.NoEndpoint = true
		case err != nil:
			m.log.Error("device config", "err", err)
		default:
			data.Config = conf
			if d.HasKey {
				data.QR = qrPNG(conf)
			}
			m.audit(r, "vpn64.device_config", d.Name, "")
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	m.g.Render(w, r, http.StatusOK, "vpn64/device", "vpn64.title", data)
}

// fileName macht aus dem Namen eines Geraets einen Dateinamen, den auch die WireGuard-Apps annehmen (hoechstens 15
// Zeichen aus Buchstaben, Ziffern, "_", "=", "+", ".", "-").
func fileName(name string) string {
	var b strings.Builder
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '-':
			b.WriteRune(c)
		case c == ' ' || c == '.':
			b.WriteByte('-')
		}
		if b.Len() >= 15 {
			break
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		out = "vpn64"
	}
	return out + ".conf"
}

// downloadConfig liefert die Konfiguration als Datei (nur Administratoren, mit Eintrag im Audit-Log).
func (m *Module) downloadConfig(w http.ResponseWriter, r *http.Request) {
	conf, d, err := m.DeviceConfig(r.Context(), r.PathValue("uid"))
	cloud := r.URL.Query().Get("way") == "cloud"
	if cloud {
		conf, d, err = m.DeviceCloudConfig(r.Context(), r.PathValue("uid"))
	}
	if err == nil && m.devicePending(r.Context(), d, cloud) {
		err = ErrPending
	}
	if err != nil {
		back := "/vpn64/servers"
		if d.UID != "" {
			back = devicePath(d.UID)
		}
		m.fail(w, r, err, back)
		return
	}
	m.audit(r, "vpn64.device_config", d.Name, map[bool]string{true: "file cloud", false: "file"}[cloud])
	name := d.Name
	if cloud {
		name = "cloud " + name
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+fileName(name)+`"`)
	_, _ = w.Write([]byte(conf))
}

// SetEndpointHints: Quelle fuer Vorschlaege der Adresse von aussen (z. B. die DynDNS-Namen dieser Node).
func (m *Module) SetEndpointHints(f func(context.Context) []string) { m.hints = f }
