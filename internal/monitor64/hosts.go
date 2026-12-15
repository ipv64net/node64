package monitor64

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/ipv64net/node64/internal/monitor64/eval"
)

// Laufzeit der Hosts: Schluessel der Node, Sammler je Zugang, Auftraege im Planer, Laufzeitstand speichern.

const (
	setNodeKey   = "monitor64.node_key" // privater Schluessel der Node (verschluesselt, OpenSSH-PEM)
	saveEvery    = 5 * time.Minute      // Laufzeitstand je Host hoechstens so oft speichern (ausser bei Zustandswechsel)
	smartEvery   = 30 * time.Minute     // SSH ohne Agent: SMART lesen
	updatesEvery = time.Hour            // SSH ohne Agent: Paket-Updates pruefen
	// SSH: Paketdatenbank geaendert (apt upgrade): Updates fruehestens so lange nach dem letzten Lauf neu (#159)
	updStampMinAge = time.Minute
)

// startHosts laedt alle Hosts und plant ihre Abfragen ein.
func (m *Module) startHosts(ctx context.Context) error {
	hosts, err := m.store.Hosts(ctx)
	if err != nil {
		return err
	}
	for _, h := range hosts {
		m.scheduleHost(ctx, h, nil)
	}
	return nil
}

// ReloadHost plant einen Host nach einer Aenderung neu ein (bzw. entfernt ihn). Der Laufzeitstand im Speicher
// (Tracker, Gedaechtnis der Meldungen) bleibt erhalten, damit eine Aenderung nichts doppelt meldet.
func (m *Module) ReloadHost(ctx context.Context, uid string) {
	m.reloadMu.Lock() // gleichzeitige Aenderungen nacheinander (sonst laufen Planer und Laufzeitstand auseinander)
	defer m.reloadMu.Unlock()
	defer m.kickTraps()                          // Absender des Trap-Empfaengers abgleichen
	defer m.syncPush(context.WithoutCancel(ctx)) // Lauscher fuer Agents im Push-Betrieb nur bei Bedarf
	h, err := m.store.Host(ctx, uid)
	if errors.Is(err, ErrNotFound) {
		m.removeHost(uid)
		m.notifyMu.Lock()
		if m.notifier != nil {
			m.notifier.Forget(uid)
		}
		m.notifyMu.Unlock()
		return
	}
	if err != nil {
		m.log.Warn("monitor64: reload host", "host", uid, "err", err)
		return
	}
	old := m.removeHost(uid)
	m.scheduleHost(ctx, h, old)
}

// deleteHost entfernt einen Host: erst aus dem Planer (wartet auf eine laufende Runde), dann der Loeschvermerk - eine
// gerade laufende Runde fande sonst keine Dienste und Zugaenge mehr und meldete fuer den geloeschten Host (#263).
// Schlaegt das Loeschen fehl, laeuft der Host mit seinem Stand weiter.
func (m *Module) deleteHost(ctx context.Context, h *Host, by Actor) error {
	m.reloadMu.Lock()
	old := m.removeHost(h.UID)
	err := m.store.DeleteHost(ctx, h.UID, by)
	if err != nil && old != nil {
		m.scheduleHost(ctx, h, old)
	}
	m.reloadMu.Unlock()
	if err != nil {
		return err
	}
	m.ReloadHost(ctx, h.UID) // vergisst das Gedaechtnis der Meldungen, gleicht Push-Lauscher und Trap-Absender ab
	return nil
}

// removeHost nimmt einen Host aus dem Planer; liefert den bisherigen Laufzeitstand (zum Weiterverwenden).
func (m *Module) removeHost(uid string) *hostRT {
	if s := m.scheduler(); s != nil {
		s.Remove("host:" + uid)
	}
	m.rtMu.Lock()
	rt := m.rts[uid]
	delete(m.rts, uid)
	m.rtMu.Unlock()
	if rt == nil {
		return nil
	}
	rt.mu.Lock() // wartet auf eine laufende Runde (die Zugaenge haben Zeitlimits)
	rt.removed = true
	for _, a := range rt.accs {
		if a.col != nil {
			a.col.close()
		}
	}
	rt.accs = nil
	rt.mu.Unlock()
	return rt
}

func (m *Module) scheduleHost(ctx context.Context, h *Host, old *hostRT) {
	sched := m.scheduler()
	if sched == nil {
		return
	}
	rt := &hostRT{host: h}
	if old != nil { // Stand im Speicher weiterverwenden (aktueller als m64_runtime)
		old.mu.Lock()
		rt.Trackers, rt.Kinds, rt.Failures, rt.Missing, rt.Provider = old.Trackers, old.Kinds, old.Failures, old.Missing, old.Provider
		rt.Rising, rt.Local, rt.Trend, rt.Traps, rt.SeenUp, rt.Moved = old.Rising, old.Local, old.Trend, old.Traps, old.SeenUp, old.Moved
		rt.Seen, rt.Back, rt.Away, rt.LastMetrics = old.Seen, old.Back, old.Away, old.LastMetrics
		old.mu.Unlock()
		if v := old.getView(); v != nil { // Ansicht mit dem neuen Host (Pause, Name, Gruppe gleich sichtbar)
			nv := *v
			nv.Host = h
			rt.view = &nv
		}
		rt.dirty = true
	} else if raw, _ := m.store.Runtime(ctx, h.UID); len(raw) > 0 {
		var saved struct {
			RT   json.RawMessage  `json:"rt"`
			Mem  *eval.HostMemory `json:"mem"`
			View *HostView        `json:"view"`
		}
		if json.Unmarshal(raw, &saved) == nil {
			_ = json.Unmarshal(saved.RT, rt)
			if v := saved.View; v != nil { // letzte Ansicht gleich zeigen, nicht erst nach der ersten Runde (Push-Agent: bis zu einem Intervall)
				v.Host, v.Cluster, v.Restored = h, nil, true
				rt.view, rt.lastSavedState, rt.lastSavedView = v, v.State, v.View
			}
			m.notifyMu.Lock()
			if m.notifier != nil && saved.Mem != nil {
				if _, inMem := m.notifier.Hosts[h.UID]; !inMem { // Gedaechtnis im Speicher geht vor
					m.notifier.Hosts[h.UID] = saved.Mem
				}
			}
			m.notifyMu.Unlock()
		}
	}
	rt.initMaps()
	if m.traps != nil {
		m.traps.restore(h.UID, rt.Traps)
	}
	rt.LastDisc = time.Time{} // nach dem (Neu-)Laden sofort erkennen (z. B. neuer Zugang)
	accs, err := m.store.Accesses(ctx, h.UID)
	if err != nil {
		m.log.Warn("monitor64: accesses", "host", h.Name, "err", err)
	}
	for _, a := range accs {
		if !a.Enabled {
			continue
		}
		col, err := m.newCollector(ctx, h, a)
		if err == nil {
			restoreMemo(col, rt.SeenUp[a.UID]) // merkbarer Zustand ueber Neustarts (SNMP: "schon verbunden", NUT: TLS gesehen)
		}
		ar := &accRT{row: a, col: col}
		if err != nil {
			ar.err = err.Error()
		}
		rt.accs = append(rt.accs, ar)
	}
	m.rtMu.Lock()
	if m.rts == nil {
		m.rts = map[string]*hostRT{}
	}
	m.rts[h.UID] = rt
	m.rtMu.Unlock()
	sched.Set("host:"+h.UID, time.Duration(h.IntervalSec)*time.Second, func(ctx context.Context) { m.poll(ctx, rt) })
}

// saveRuntime speichert den Laufzeitstand eines Hosts (Tracker, Fehlerzaehler, Gedaechtnis der Meldungen): bei einem
// Wechsel des Zustands oder des Gedaechtnisses (Meldung, Erinnerung) sofort, sonst hoechstens alle saveEvery. Im
// Cluster geht der Stand dabei an die anderen Nodes (die uebernehmende macht damit weiter).
func (m *Module) saveRuntime(ctx context.Context, rt *hostRT, mem []byte) {
	m.saveRuntimeAs(ctx, rt, mem, false)
}

// saveRuntimeAs: final = letzter Stand beim Abgeben an eine andere Node (publishFinal).
func (m *Module) saveRuntimeAs(ctx context.Context, rt *hostRT, mem []byte, final bool) {
	v := rt.getView()
	changed := v != nil && (rt.lastSavedState != v.State || rt.lastSavedView != v.View) || !bytes.Equal(mem, rt.lastMem)
	if !rt.dirty && !changed && time.Since(rt.lastSave) < saveEvery {
		return
	}
	rtJSON, _ := json.Marshal(rt)
	parts := map[string]json.RawMessage{"rt": rtJSON, "mem": mem}
	if v != nil { // Ansicht fuer den naechsten Start (ohne Host und Cluster-Hinweis: kommen beim Laden neu)
		cp := *v
		cp.Host, cp.Cluster, cp.Restored = nil, nil, false
		parts["view"], _ = json.Marshal(&cp)
	}
	b, _ := json.Marshal(parts)
	if err := m.store.SaveRuntime(ctx, rt.host.UID, b); err != nil {
		m.log.Warn("monitor64: save runtime", "host", rt.host.Name, "err", err)
		return
	}
	rt.dirty, rt.lastSave, rt.lastMem = false, time.Now(), mem
	if v != nil {
		rt.lastSavedState, rt.lastSavedView = v.State, v.View
	}
	m.publishState(ctx, rt, b, final) // Cluster: Zustand an die anderen Nodes (cluster_state.go)
}

// Views liefert den aktuellen Stand aller Hosts (fuer die Oberflaeche).
func (m *Module) Views() []*HostView {
	m.rtMu.Lock()
	rts := make([]*hostRT, 0, len(m.rts))
	for _, rt := range m.rts {
		rts = append(rts, rt)
	}
	m.rtMu.Unlock()
	out := make([]*HostView, 0, len(rts))
	for _, rt := range rts {
		v := rt.getView()
		if v == nil {
			v = &HostView{Host: rt.host, View: eval.ViewUnknown, State: eval.Unknown}
		}
		out = append(out, v)
	}
	return out
}

// repollAll stoesst alle Hosts sofort an (z. B. nach einer Aenderung an Schwellen, Benachrichtigung oder Wartung:
// "Neubewertung sofort").
func (m *Module) repollAll() {
	s := m.scheduler()
	if s == nil {
		return
	}
	for _, k := range s.Keys() {
		s.RunNow(k)
	}
}
