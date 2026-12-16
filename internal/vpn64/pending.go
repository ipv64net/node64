package vpn64

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/ipv64net/node64/internal/ipv64api"
)

// Laeuft am CloudRouter noch etwas, das die Konfiguration eines Peers aendert? Eine neue Route braucht mehrere Schritte:
// die Route selbst, der Peer dieser Node, dann die AllowedIPs der anderen Peers (follow.go). Wer dazwischen einen QR-Code
// scannt, bekommt eine Konfiguration, die gleich nicht mehr stimmt. Die Seiten zeigen so lange einen Spinner statt der
// Konfiguration.

// Zustand der Konfiguration eines Peers ("" = stimmt).
const (
	pendBusy  = "busy"  // es wird noch uebertragen
	pendStuck = "stuck" // es muesste etwas uebertragen werden, geht aber nicht voran
)

// pendMax: so lange darf ohne Auftrag etwas offen sein; danach zeigt die Seite die Konfiguration mit einem Hinweis.
const pendMax = 5 * time.Minute

// ErrPending: die Konfiguration aendert sich gerade noch.
var ErrPending = errors.New("vpn64: a change on the cloud router is still being applied")

// cloudPend ist der Stand, gegen den die Peers geprueft werden (einmal je Seite gelesen).
type cloudPend struct {
	m          *Module
	jobs       []Job
	cs         *CloudState
	row        UplinkRow
	up         bool
	auto, seen map[string]string
	servers    []Server
	srv        map[string]Server
	dev        map[string]Device // je Cloud-Profil das Geraet
}

func (m *Module) loadPend(ctx context.Context) *cloudPend {
	c := &cloudPend{m: m, cs: m.CloudPeek(ctx), seen: map[string]string{}, srv: map[string]Server{}, dev: map[string]Device{}}
	c.jobs, _ = m.st.Jobs(ctx, jobsKeep)
	c.row, c.up, _ = m.st.Uplink(ctx)
	c.servers, _ = m.st.Servers(ctx)
	for _, s := range c.servers {
		c.srv[s.UID] = s
	}
	devices, _ := m.st.Devices(ctx, "")
	for _, d := range devices {
		if d.CloudPeer != "" {
			c.dev[d.CloudPeer] = d
		}
	}
	m.autoMu.Lock()
	defer m.autoMu.Unlock()
	c.auto = m.peersAuto(ctx)
	for k, v := range m.followSeen {
		c.seen[k] = v
	}
	return c
}

// touches: aendert dieser Schritt die Konfiguration des Peers? follows = seine AllowedIPs folgen dem Routing.
func touches(st Step, vars map[string]string, router, gateway, peer string, follows bool) bool {
	a := resolve(st.Args, vars)
	kind, _, _ := strings.Cut(st.Op, ".")
	switch kind {
	case "peer":
		return a["peer"] == peer
	case "gateway":
		return a["gateway"] == gateway
	case "route", "uplink":
		return follows && a["router"] == router
	case "router":
		return a["router"] == router
	}
	return false
}

// peer sagt, ob die Konfiguration dieses Peers stimmt.
func (c *cloudPend) peer(ctx context.Context, id string) string {
	if c.cs == nil || id == "" {
		return ""
	}
	r, g, p := c.cs.Peer(id)
	if p == nil {
		c.m.pendClear(id)
		return ""
	}
	d, managed := c.dev[id]
	own := c.up && c.row.Peer == id
	follows := own || managed || (c.up && c.row.Router == r.ID && c.auto[id] != "")
	failed := false
	for _, j := range c.jobs {
		failed = failed || (j.State == JobFailed && (j.Kind == "uplink_sync" || j.Kind == "peers_follow"))
		if !j.Active() {
			continue
		}
		for _, st := range j.Steps {
			if st.State != stepDone && touches(st, j.Vars, r.ID, g.ID, id, follows) {
				c.m.pendClear(id) // die Wartezeit zaehlt nur ohne Auftrag
				return pendBusy
			}
		}
	}
	if c.cs.Err != "" { // ipv64 antwortet nicht: der gelesene Stand sagt nichts
		return ""
	}
	open := g.State != ipv64api.CRReady || p.State != ipv64api.CRReady
	if follows && !open {
		for _, rt := range r.Routes {
			open = open || (!rt.System && rt.State != ipv64api.CRReady)
		}
		switch {
		case open:
		case own:
			open = c.uplinkOpen(ctx, r)
		case managed && (!c.up || c.row.Router != r.ID): // ohne Cloud-Verbindung zieht niemand nach
		default: // schon verglichen und seitdem anders geworden (peersDrift zieht nach)
			want := ""
			if managed {
				want = normNets(c.m.cloudAllowedFor(ctx, c.row, c.srv[d.Server], d))
				// die Netze am CloudRouter bekommt das Profil erst, wenn die Cloud-Verbindung sie angenommen hat
				open = (d.Access == AccessSites || d.Access == AccessAll) && c.uplinkOpen(ctx, r)
			} else {
				want = peerWant(r, g, id)
			}
			open = open || (c.seen[id] != "" && c.seen[id] != want)
		}
	}
	if !open {
		c.m.pendClear(id)
		return ""
	}
	c.m.pendMu.Lock()
	defer c.m.pendMu.Unlock()
	if c.m.pendSince == nil {
		c.m.pendSince = map[string]time.Time{}
	}
	since, ok := c.m.pendSince[id]
	if !ok {
		since = c.m.now()
		c.m.pendSince[id] = since
	}
	if failed || c.m.now().Sub(since) > pendMax {
		return pendStuck
	}
	return pendBusy
}

func (m *Module) pendClear(id string) {
	m.pendMu.Lock()
	defer m.pendMu.Unlock()
	delete(m.pendSince, id)
}

// pendTidy prueft die Peers, auf deren Uebertragung zuletzt jemand gewartet hat (Minutentakt): Ist sie fertig, faengt die
// Wartezeit bei der naechsten Aenderung von vorn an - auch wenn inzwischen niemand die Seite offen hat.
func (m *Module) pendTidy(ctx context.Context) {
	m.pendMu.Lock()
	ids := make([]string, 0, len(m.pendSince))
	for id := range m.pendSince {
		ids = append(ids, id)
	}
	m.pendMu.Unlock()
	if len(ids) == 0 {
		return
	}
	c := m.loadPend(ctx)
	for _, id := range ids {
		c.peer(ctx, id)
	}
}

// uplinkOpen: die Cloud-Verbindung dieser Node nimmt noch nicht an, was sie nach den Routen annehmen soll.
func (c *cloudPend) uplinkOpen(ctx context.Context, r *CloudRouter) bool {
	conf, err := ParseWGConf(c.row.Config)
	if err != nil {
		return false
	}
	want := WantUplink(c.m.Nets(ctx), c.servers, r, c.row.Gateway, c.row.Peer, c.m.wantSel(ctx)).Allowed
	return normNets(joinPrefixes(conf.Allowed)) != normNets(joinPrefixes(want))
}

// direct: dasselbe fuer die direkte Konfiguration eines Geraets. Nur die Auswahl mit den Netzen am CloudRouter haengt
// an dem, was die Cloud-Verbindung annimmt.
func (c *cloudPend) direct(ctx context.Context, access string) string {
	if !c.up || access != AccessSites {
		return ""
	}
	return c.peer(ctx, c.row.Peer)
}

// router: am CloudRouter der Cloud-Verbindung wird gerade etwas uebertragen.
func (c *cloudPend) router() bool {
	for _, j := range c.jobs {
		if j.Active() {
			return true
		}
	}
	if !c.up || c.cs == nil || c.cs.Err != "" {
		return false
	}
	r := c.cs.Router(c.row.Router)
	if r == nil {
		return false
	}
	for _, rt := range r.Routes {
		if !rt.System && rt.State != ipv64api.CRReady {
			return true
		}
	}
	for _, g := range r.Gateways {
		if g.State != ipv64api.CRReady {
			return true
		}
		for _, p := range g.Peers {
			if p.State != ipv64api.CRReady {
				return true
			}
		}
	}
	return false
}

// devicePending: die Konfiguration dieses Geraets (Cloud-Profil bzw. direkt) aendert sich gerade noch.
func (m *Module) devicePending(ctx context.Context, d Device, cloud bool) bool {
	c := m.loadPend(ctx)
	if cloud {
		return c.peer(ctx, d.CloudPeer) == pendBusy
	}
	return c.direct(ctx, d.Access) == pendBusy
}
