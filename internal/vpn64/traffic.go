package vpn64

import (
	"context"
	"strings"
	"time"
)

// Dauerhafte Summen des Verkehrs. WireGuard zaehlt je Peer, solange es ihn gibt: Ein blosser Verbindungsabbruch aendert
// nichts, aber Geraet aus und an, VPN-Server gestoppt, Cloud-Verbindung getrennt, neue Schluessel oder ein Neustart des
// Hosts beginnen bei 0. VPN64 zaehlt deshalb mit: Jedes Lesen der Zaehler addiert den Zuwachs; ist der neue Wert kleiner
// als der letzte, hat der Peer neu begonnen und der ganze Wert zaehlt. Vor jedem Abgleich mit dem Kernel wird gelesen,
// damit nichts verloren geht, wenn er einen Peer entfernt.
//
// Summe und letzter Stand stehen zusammen in der Datenbank: Nach einem Neustart von Node64 laufen die Zaehler im Kernel
// weiter (Host-Netz), und der Zuwachs dazwischen zaehlt genau einmal.

const (
	trafUp    = "up"   // Cloud-Verbindung; bleibt auch nach dem Trennen stehen
	trafGone  = "gone" // geloeschte VPN-Server und Client-Verbindungen; "gone/<server>" geloeschte Geraete
	trafEvery = 5 * time.Minute
)

func trafDev(uid string) string  { return "dev/" + uid }
func trafLink(uid string) string { return "link/" + uid }

// Traffic ist eine dauerhafte Summe in Bytes aus Sicht dieser Node.
type Traffic struct {
	Rx, Tx int64
	Since  time.Time
}

func (t *Traffic) add(o Traffic) {
	t.Rx, t.Tx = t.Rx+o.Rx, t.Tx+o.Tx
	if t.Since.IsZero() || (!o.Since.IsZero() && o.Since.Before(t.Since)) {
		t.Since = o.Since
	}
}

type trafRow struct {
	Traffic
	iface, peer    string
	lastRx, lastTx int64
	dirty          bool
}

// count zaehlt den Zuwachs seit dem letzten Lesen.
func (r *trafRow) count(st PeerStat) {
	if st.Rx == r.lastRx && st.Tx == r.lastTx {
		return
	}
	if st.Rx < r.lastRx || st.Tx < r.lastTx { // neuer Peer: beide Zaehler haben neu begonnen
		r.lastRx, r.lastTx = 0, 0
	}
	r.Rx, r.Tx = r.Rx+st.Rx-r.lastRx, r.Tx+st.Tx-r.lastTx
	r.lastRx, r.lastTx, r.dirty = st.Rx, st.Tx, true
}

// loadTraffic liest die Summen einmal aus der Datenbank (tmu ist gehalten).
func (m *Module) loadTraffic(ctx context.Context) bool {
	if m.traffic != nil {
		return true
	}
	rows, err := m.st.Traffic(ctx)
	if err != nil {
		m.logErr("traffic totals not readable", err)
		return false
	}
	m.traffic, m.trafGone, m.trafSaved = rows, nil, m.now()
	return true
}

// stats liest die Zaehler aus dem Kernel und zaehlt die Summen weiter. Alle Stellen lesen hierueber: nacheinander, damit
// kein aelterer Stand nach einem neueren ankommt und als Neuanfang gilt.
func (m *Module) stats(ctx context.Context) (map[string]map[string]PeerStat, error) {
	m.tmu.Lock()
	defer m.tmu.Unlock()
	return m.statsLocked(ctx)
}

func (m *Module) statsLocked(ctx context.Context) (map[string]map[string]PeerStat, error) {
	stats, err := m.eng.Stats()
	if err != nil || !m.loadTraffic(ctx) {
		return stats, err
	}
	for _, r := range m.traffic {
		r.count(stats[r.iface][r.peer]) // fehlt der Peer im Kernel, ist sein Stand 0: danach zaehlt er von vorn
	}
	return stats, nil
}

// trackTraffic zaehlt weiter und stellt sich auf die vorhandenen Geraete und Verbindungen ein. Was es nicht mehr gibt,
// geht in einer gemeinsamen Summe auf - die Gesamtsumme sinkt nie.
func (m *Module) trackTraffic(ctx context.Context, servers []Server, devices []Device, links []Link, up *Uplink) {
	m.tmu.Lock()
	defer m.tmu.Unlock()
	if _, err := m.statsLocked(ctx); err != nil || m.traffic == nil {
		return
	}
	now := m.now()
	seen := map[string]bool{trafUp: true, trafGone: true}
	row := func(id string) *trafRow {
		r := m.traffic[id]
		if r == nil {
			r = &trafRow{Traffic: Traffic{Since: now}, dirty: true}
			m.traffic[id] = r
		}
		return r
	}
	want := func(id, iface, peer string) {
		seen[id] = true
		if r := row(id); r.iface != iface || r.peer != peer { // neu oder neue Schluessel
			r.iface, r.peer, r.lastRx, r.lastTx, r.dirty = iface, peer, 0, 0, true
		}
	}
	ifname := map[string]string{}
	for _, s := range servers {
		ifname[s.UID], seen[trafGone+"/"+s.UID] = s.IfName(), true
	}
	for _, d := range devices {
		want(trafDev(d.UID), ifname[d.Server], d.PublicKey)
	}
	for _, l := range links {
		want(trafLink(l.UID), l.IfName(), l.PeerKey)
	}
	if up != nil {
		want(trafUp, up.IfName(), up.PeerKey)
	}
	byIface := map[string]string{}
	for uid, n := range ifname {
		byIface[n] = uid
	}
	for id, r := range m.traffic {
		if seen[id] {
			continue
		}
		to := trafGone
		if uid := byIface[r.iface]; uid != "" && strings.HasPrefix(id, "dev/") { // der VPN-Server besteht weiter: bei ihm bleibt die Summe
			to = trafGone + "/" + uid
		}
		g := row(to)
		g.add(r.Traffic)
		g.dirty = true
		delete(m.traffic, id)
		m.trafGone = append(m.trafGone, id)
	}
	_, _ = m.statsLocked(ctx) // neu aufgenommene gleich mitzaehlen
}

// saveTraffic schreibt die Summen: hoechstens alle trafEvery, beim Beenden (force) und wenn etwas geloescht wurde.
// Dazwischen geht bei einem Absturz nichts verloren, solange der Kernel die Zaehler behaelt.
func (m *Module) saveTraffic(ctx context.Context, force bool) {
	m.tmu.Lock()
	defer m.tmu.Unlock()
	if m.traffic == nil || (!force && len(m.trafGone) == 0 && m.now().Sub(m.trafSaved) < trafEvery) {
		return
	}
	dirty := map[string]*trafRow{}
	for id, r := range m.traffic {
		if r.dirty {
			dirty[id] = r
		}
	}
	m.trafSaved = m.now()
	if len(dirty) == 0 && len(m.trafGone) == 0 {
		return
	}
	if err := m.st.SaveTraffic(ctx, dirty, m.trafGone); err != nil {
		m.logErr("traffic totals not saved", err)
		return
	}
	m.trafGone = nil
	for _, r := range dirty {
		r.dirty = false
	}
}

// trafficOf liefert die Summe zu einem Eintrag; gibt es noch keine (vor dem ersten Abgleich), gilt der Stand des Kernels.
func (m *Module) trafficOf(id string, st PeerStat) Traffic {
	m.tmu.Lock()
	defer m.tmu.Unlock()
	if r := m.traffic[id]; r != nil {
		return r.Traffic
	}
	return Traffic{Rx: st.Rx, Tx: st.Tx}
}

// TrafficTotal ist die Gesamtsumme ueber alle Tunnel dieser Node - VPN-Server, Client-Verbindungen und Cloud-Verbindung,
// auch geloeschte. Was aus einem Tunnel in einen anderen geht, zaehlt in beiden. Die Zahlen des CloudRouters sind nicht
// dabei.
func (m *Module) TrafficTotal(ctx context.Context) Traffic {
	m.tmu.Lock()
	defer m.tmu.Unlock()
	_, _ = m.statsLocked(ctx)
	var t Traffic
	for _, r := range m.traffic {
		t.add(r.Traffic)
	}
	return t
}

// ---------------------------------------------------------------- Datenhaltung

// Traffic liest die Summen des Verkehrs.
func (s *Store) Traffic(ctx context.Context) (map[string]*trafRow, error) {
	rows, err := s.core.Reader().QueryContext(ctx, `SELECT id, iface, peer, rx, tx, last_rx, last_tx, since FROM vpn64_traffic`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*trafRow{}
	for rows.Next() {
		var id string
		var since int64
		r := &trafRow{}
		if err := rows.Scan(&id, &r.iface, &r.peer, &r.Rx, &r.Tx, &r.lastRx, &r.lastTx, &since); err != nil {
			return nil, err
		}
		r.Since = fromUnix(since)
		out[id] = r
	}
	return out, rows.Err()
}

// SaveTraffic schreibt geaenderte Summen und entfernt aufgegangene - in einem Zug, damit nichts doppelt zaehlt.
func (s *Store) SaveTraffic(ctx context.Context, rows map[string]*trafRow, gone []string) error {
	tx, err := s.core.Writer().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // nach Commit ohne Wirkung
	for _, id := range gone {
		if _, err := tx.ExecContext(ctx, `DELETE FROM vpn64_traffic WHERE id = ?`, id); err != nil {
			return err
		}
	}
	for id, r := range rows {
		if _, err := tx.ExecContext(ctx, `INSERT INTO vpn64_traffic (id, iface, peer, rx, tx, last_rx, last_tx, since) VALUES (?,?,?,?,?,?,?,?)
			ON CONFLICT (id) DO UPDATE SET iface = excluded.iface, peer = excluded.peer, rx = excluded.rx, tx = excluded.tx, last_rx = excluded.last_rx, last_tx = excluded.last_tx, since = excluded.since`,
			id, r.iface, r.peer, r.Rx, r.Tx, r.lastRx, r.lastTx, toUnix(r.Since)); err != nil {
			return err
		}
	}
	return tx.Commit()
}
