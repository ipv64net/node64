package vpn64

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"

	"github.com/ipv64net/node64/internal/ipv64api"
)

// AllowedIPs folgen dem Routing. Eine Route am CloudRouter allein reicht nicht: Jeder Peer schickt nur in den Tunnel,
// was in seinen AllowedIPs steht. Am CloudRouter, mit dem diese Node verbunden ist, haelt Node64 deshalb die
// AllowedIPs der Peers auf dem Stand der Routen:
//   - Cloud-Profile eigener Geraete immer (Auswahl "Darf erreichen" des Geraets),
//   - andere Peers, solange ihre AllowedIPs von Node64 stammen (mit der Vorgabe angelegt oder "Dem Routing folgen").
//     Wer die Liste von Hand aendert - hier oder im Portal -, behaelt sie.
//
// Die Konfiguration auf dem Geraet aendert sich dadurch nicht von selbst: Sie muss dort neu eingelesen werden.

// setPeersAuto: je Peer die AllowedIPs, die Node64 zuletzt selbst gesetzt hat (JSON, Kennung -> Liste).
const setPeersAuto = "vpn64.peers_auto"

func (m *Module) peersAuto(ctx context.Context) map[string]string {
	out := map[string]string{}
	_ = json.Unmarshal([]byte(m.core.SettingOr(ctx, setPeersAuto, "")), &out)
	return out
}

func (m *Module) savePeersAuto(ctx context.Context, auto map[string]string) error {
	if len(auto) == 0 {
		return m.core.DeleteSetting(ctx, setPeersAuto)
	}
	b, err := json.Marshal(auto)
	if err != nil {
		return err
	}
	return m.core.SetSetting(ctx, setPeersAuto, string(b))
}

// setPeerAuto merkt, dass die AllowedIPs eines Peers von Node64 stammen (list) bzw. von Hand gesetzt sind (leer).
func (m *Module) setPeerAuto(ctx context.Context, peer, list string) error {
	m.autoMu.Lock()
	defer m.autoMu.Unlock()
	delete(m.followSeen, peer) // beim naechsten Abgleich neu lesen
	auto := m.peersAuto(ctx)
	if list = normNets(list); list == auto[peer] {
		return nil
	}
	if list == "" {
		delete(auto, peer)
	} else {
		auto[peer] = list
	}
	return m.savePeersAuto(ctx, auto)
}

// normNets bringt eine Liste von Netzen in eine vergleichbare Form (maskiert, ohne Doppelte, sortiert).
func normNets(list string) string {
	var ps []netip.Prefix
	seen := map[netip.Prefix]bool{}
	for _, n := range strings.Split(list, ",") {
		if p, err := netip.ParsePrefix(strings.TrimSpace(n)); err == nil && !seen[p.Masked()] {
			seen[p.Masked()] = true
			ps = append(ps, p.Masked())
		}
	}
	sortPrefixes(ps)
	return joinPrefixes(ps)
}

func crAllowed(p *ipv64api.CRPeer) string {
	list := make([]string, 0, len(p.AllowedIPs))
	for _, n := range p.AllowedIPs {
		list = append(list, n.Network)
	}
	return normNets(strings.Join(list, ","))
}

// peerWant: was ein Peer an diesem Gateway in den Tunnel schicken soll - die Netze aller Gateways (der CloudRouter
// leitet zwischen ihnen weiter; ohne sie kaemen Antworten nicht zurueck) und alle Netze, zu
// denen der CloudRouter eine Route hat (ausser denen hinter dem Peer selbst). Abgeschaltete Routen bleiben stehen:
// sonst muesste jedes Geraet nach jedem Aus und An seine Konfiguration neu einlesen.
func peerWant(r *CloudRouter, g *CloudGateway, peer string) string {
	var list []string
	list = append(list, prefixStringsOf(gatewayPrefixes(g))...)
	for i := range r.Gateways { // auch gestoppte: wie abgeschaltete Routen
		if o := &r.Gateways[i]; o.ID != g.ID && o.State != ipv64api.CRDeleting {
			list = append(list, prefixStringsOf(gatewayPrefixes(o))...)
		}
	}
	for _, rt := range r.Routes {
		p, err := netip.ParsePrefix(rt.Destination)
		if err != nil || rt.System || p.Bits() == 0 || rt.State == ipv64api.CRDeleting || (peer != "" && rt.Peer == peer) {
			continue
		}
		list = append(list, p.Masked().String())
	}
	return normNets(strings.Join(list, ","))
}

// peersDrift zieht die AllowedIPs der Peers am CloudRouter der Cloud-Verbindung nach (aus uplinkDrift, wenn der eigene
// Peer stimmt und kein Auftrag laeuft). Abgefragt wird ein Peer nur, wenn sich sein Soll geaendert hat.
func (m *Module) peersDrift(ctx context.Context, row UplinkRow, r *CloudRouter, c *ipv64api.Client, key string, before int64) {
	servers, err := m.st.Servers(ctx)
	if err != nil {
		return
	}
	devices, err := m.st.Devices(ctx, "")
	if err != nil {
		return
	}
	srv := map[string]Server{}
	for _, s := range servers {
		srv[s.UID] = s
	}
	dev := map[string]Device{}
	for _, d := range devices {
		if d.CloudPeer != "" {
			dev[d.CloudPeer] = d
		}
	}
	// Die Abfragen bei ipv64 laufen ohne autoMu: Sie koennen dauern (Tempo, 429), und die Seiten lesen unter derselben
	// Sperre (pending.go). Was sich ergibt, gilt danach nur fuer Peers, die inzwischen niemand umgestellt hat.
	type result struct {
		id, name, want, was string // was: zuletzt selbst gesetzte AllowedIPs beim Nachsehen
		managed             bool
		have                string
	}
	m.autoMu.Lock()
	auto, seen := m.peersAuto(ctx), make(map[string]string, len(m.followSeen))
	for k, v := range m.followSeen {
		seen[k] = v
	}
	m.autoMu.Unlock()
	var found []result
	for gi := range r.Gateways {
		g := &r.Gateways[gi]
		for _, p := range g.Peers {
			if p.ID == row.Peer || p.State != ipv64api.CRReady {
				continue
			}
			d, managed := dev[p.ID]
			var want string
			if managed {
				want = normNets(m.cloudAllowedFor(ctx, row, srv[d.Server], d))
			} else if auto[p.ID] == "" {
				continue // von Hand gesetzt bzw. im Portal angelegt: bleibt, wie es ist
			} else {
				want = peerWant(r, g, p.ID)
			}
			if seen[p.ID] == want {
				continue
			}
			full, err := c.Peer(ctx, key, p.ID)
			if err != nil {
				return // spaeter noch einmal
			}
			found = append(found, result{id: p.ID, name: p.Name, want: want, was: auto[p.ID], managed: managed, have: crAllowed(full)})
		}
	}
	steps, names := m.peersApply(ctx, before, func(auto map[string]string) (steps []Step, names []string, dirty bool) {
		for _, f := range found {
			if !f.managed && auto[f.id] != f.was { // inzwischen von Hand umgestellt
				continue
			}
			switch {
			case f.have == f.want:
				m.followSeen[f.id] = f.want
				if !f.managed && f.was != f.want {
					auto[f.id], dirty = f.want, true
				}
			case f.managed || f.have == f.was:
				steps = append(steps, step("peer.allowed", "peer", f.id, "networks", f.want, "auto", onOff(!f.managed)))
				names = append(names, f.name)
			default: // ausserhalb von Node64 geaendert: ab jetzt von Hand
				delete(auto, f.id)
				dirty = true
			}
		}
		return steps, names, dirty
	})
	if len(steps) == 0 {
		return
	}
	if len(names) > 3 {
		names = append(names[:3], "…")
	}
	if err := m.enqueueDrift(ctx, before, "peers_follow", strings.Join(names, ", "), steps...); err != nil {
		m.log.Error("peers follow not queued", "err", err)
	}
}

// peersApply traegt das Ergebnis eines Abgleichs in die Liste der folgenden Peers ein (unter autoMu) und raeumt Eintraege
// geloeschter Peers weg. Kam seit dem Beginn (before) ein Auftrag dazu, ist das Gelesene ueberholt und zaehlt nicht: Ein
// Peer, den dieser Auftrag gerade umgestellt hat, saehe sonst aus wie von Hand geaendert und folgte dem Routing nicht mehr.
func (m *Module) peersApply(ctx context.Context, before int64, f func(auto map[string]string) ([]Step, []string, bool)) ([]Step, []string) {
	m.autoMu.Lock()
	defer m.autoMu.Unlock()
	if last, err := m.st.LastJob(ctx); err != nil || last != before {
		return nil, nil
	}
	if m.followSeen == nil {
		m.followSeen = map[string]string{}
	}
	auto := m.peersAuto(ctx)
	steps, names, dirty := f(auto)
	if cs := m.cloudCached(); cs != nil && cs.Linked && cs.Err == "" { // Eintraege geloeschter Peers wegraeumen
		for id := range auto {
			if _, _, p := cs.Peer(id); p == nil {
				delete(auto, id)
				delete(m.followSeen, id)
				dirty = true
			}
		}
	}
	if dirty {
		if err := m.savePeersAuto(ctx, auto); err != nil {
			m.log.Error("peer list not saved", "err", err)
		}
	}
	return steps, names
}

// PeerFollow sagt, ob die AllowedIPs eines Peers dem Routing folgen: "auto", "manual" oder "" (verwaltet Node64
// ohnehin bzw. der Peer haengt nicht am CloudRouter der Cloud-Verbindung).
func (m *Module) PeerFollow(ctx context.Context, router, peer string) string {
	row, ok, err := m.st.Uplink(ctx)
	if err != nil || !ok || row.Router != router || row.Peer == peer {
		return ""
	}
	if devices, err := m.st.Devices(ctx, ""); err == nil {
		for _, d := range devices {
			if d.CloudPeer == peer {
				return ""
			}
		}
	}
	m.autoMu.Lock()
	defer m.autoMu.Unlock()
	if m.peersAuto(ctx)[peer] != "" {
		return "auto"
	}
	return "manual"
}

// CloudFollowPeer laesst die AllowedIPs eines Peers (wieder) dem Routing folgen: jetzt angleichen, kuenftig nachziehen.
func (m *Module) CloudFollowPeer(ctx context.Context, actor, peer string) (Job, error) {
	r, g, cur, err := m.CloudPeer(ctx, peer)
	if err != nil {
		return Job{}, err
	}
	if m.PeerFollow(ctx, r.ID, peer) == "" {
		return Job{}, ErrCloudUnknown
	}
	want := peerWant(r, g, peer)
	if crAllowed(cur) == want {
		return Job{}, m.setPeerAuto(ctx, peer, want)
	}
	return m.enqueue(ctx, actor, "peer_save", cur.Name, step("peer.allowed", "peer", peer, "networks", want, "auto", "1"))
}
