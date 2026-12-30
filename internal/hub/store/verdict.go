package store

import (
	"context"
	"database/sql"
	"strconv"
	"strings"
	"time"

	"github.com/ipv64net/node64/internal/checks"
	"github.com/ipv64net/node64/internal/scheduler"
	"github.com/ipv64net/node64/internal/wire"
)

// Reverdict berechnet den Gesamtzustand eines Checks aus allen Messstellen
// (Sync-Plan 3.12) und schreibt bei einem Wechsel Zustand, Ereignis und
// Stoerung. Laeuft in einer Transaktion mit Zeilensperre, damit zwei
// Instanzen nicht gleichzeitig entscheiden.
func (s *Store) Reverdict(ctx context.Context, token string) error {
	s.Metrics.add(&s.Metrics.Verdicts, 1)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	var userid int64
	var policy, state, name, ctype, target, channels string
	var intervalSec, critical, nd, nu, ndeg, paused int
	var incident sql.NullInt64
	var downSince, params sql.NullString
	var execution, nodesCol, locations string
	var ownerNode sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT userid, policy, state, name, interval_sec, incident_id, down_since, type, target, critical, channels, notify_down, notify_up, notify_degraded, execution, paused, nodes, node_id, params, locations
		FROM hc2_checks WHERE token = ? AND deleted_at IS NULL FOR UPDATE`, token).
		Scan(&userid, &policy, &state, &name, &intervalSec, &incident, &downSince, &ctype, &target, &critical, &channels, &nd, &nu, &ndeg, &execution, &paused, &nodesCol, &ownerNode, &params, &locations)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}

	rows, err := tx.QueryContext(ctx, `SELECT source, state, last_status, last_reason, last_message, last_latency_ms, updated_at, since FROM hc2_check_states WHERE token = ?`, token)
	if err != nil {
		return err
	}
	type src struct {
		scheduler.SourceState
		reason, message string
		latency         float64
		updated, since  time.Time
	}
	var srcs []src
	now := time.Now().UTC()
	fresh := freshWindow(ctype, intervalSec, []byte(params.String))
	for rows.Next() {
		var x src
		var st, ls, reason, msg sql.NullString
		var lat sql.NullFloat64
		var upd, since sql.NullString
		if err := rows.Scan(&x.Source, &st, &ls, &reason, &msg, &lat, &upd, &since); err != nil {
			rows.Close()
			return err
		}
		x.State, x.LastStatus = scheduler.State(st.String), checks.Status(ls.String)
		x.reason, x.message, x.latency, x.updated, x.since = reason.String, msg.String, lat.Float64, pt(upd), pt(since)
		// Nach dem Umhaengen zaehlen nur Messstellen des aktuellen Ausfuehrungsorts
		isNode := strings.HasPrefix(x.Source, "node:")
		if (execution == "online" && isNode) || (execution == "local" && !isNode) {
			continue
		}
		if isNode && !inList(measuringNodes(splitList(nodesCol), ownerNode.String), strings.TrimPrefix(x.Source, "node:")) {
			continue // Node misst den Check nicht (mehr)
		}
		// abgewaehlter Standort (Forum 5482): sein letzter Zustand bleibt bis zum Aufraeumen stehen (CleanupStaleSources,
		// 10 bis 15 min) und zaehlte so lange mit - ein Push-Check blieb "teilweise gestoert", obwohl nur noch ein
		// Standort misst und der OK meldet
		if loc, isLoc := strings.CutPrefix(x.Source, "loc:"); isLoc && !inList(splitList(locations), loc) {
			continue
		}
		// Node-Messstellen sind frisch, solange die Node online ist und den Check noch misst (Zustand nicht aelter
		// als 3 Intervalle, mind. 5 min); Standorte nach Alter des Zustands
		if strings.HasPrefix(x.Source, "node:") {
			x.Fresh = !x.updated.IsZero() && now.Sub(x.updated) <= fresh && s.NodeIsOnline(ctx, strings.TrimPrefix(x.Source, "node:"))
		} else {
			x.Fresh = !x.updated.IsZero() && now.Sub(x.updated) <= fresh
		}
		srcs = append(srcs, x)
	}
	rows.Close()

	states := make([]scheduler.SourceState, len(srcs))
	for i := range srcs {
		states[i] = srcs[i].SourceState
	}
	overall := scheduler.Overall(policy, states)
	if paused != 0 {
		overall = scheduler.StatePaused // pausiert statt "pending" (pausierte Messstellen zaehlen nicht)
	}
	// keine aktuelle Messstelle mehr: erst nach dem Fenster (3 Intervalle, mind. 5 min) als "nicht geprueft" werten,
	// bis dahin bleibt der Zustand stehen (ein kurzer Verbindungsabbruch einer Node aendert nichts)
	var newest time.Time
	anyFresh := false
	for _, x := range srcs {
		anyFresh = anyFresh || x.Fresh
		if x.updated.After(newest) {
			newest = x.updated
		}
	}
	if overall == scheduler.StatePending && paused == 0 && len(srcs) > 0 && !anyFresh && now.Sub(newest) <= fresh {
		return tx.Commit()
	}
	if string(overall) == state {
		return tx.Commit()
	}
	s.Metrics.add(&s.Metrics.OverallChanges, 1)

	// Bestimmende Messstelle: bei down/degraded eine gestoerte, sonst die zuletzt aktualisierte
	var lead *src
	for i := range srcs {
		x := &srcs[i]
		if !x.Fresh {
			continue
		}
		isDown := x.State == scheduler.StateDown || (x.State == scheduler.StateFlapping && x.LastStatus == checks.Down)
		if (overall == scheduler.StateDown || overall == scheduler.StateDegraded || overall == scheduler.StateFlapping) && !isDown {
			continue
		}
		if lead == nil || x.updated.After(lead.updated) {
			lead = x
		}
	}
	reason, message, latency, lastStatus := "", "", 0.0, ""
	if lead != nil {
		reason, message, latency = lead.reason, lead.message, lead.latency
		lastStatus = string(lead.LastStatus)
	}
	var downList, upList []string
	for _, x := range srcs {
		if !x.Fresh {
			continue
		}
		if x.State == scheduler.StateDown || (x.State == scheduler.StateFlapping && x.LastStatus == checks.Down) {
			downList = append(downList, x.Source)
		} else if x.State == scheduler.StateUp || x.State == scheduler.StateStabilizing || x.State == scheduler.StateFlapping {
			upList = append(upList, x.Source)
		}
	}
	diag := diagnosis(downList, upList, sourceNames(ctx, tx, append(append([]string(nil), downList...), upList...)))
	if diag != "" {
		message = strings.TrimSpace(message + " | " + diag)
	}

	old := scheduler.State(state)
	incidentOpen := incident.Valid && incident.Int64 > 0
	kind, silent := eventKind(old, overall, incidentOpen)
	// Keine Messstelle meldet mehr (z. B. die einzige messende Node ist offline): "wird nicht geprueft" melden statt
	// still auf "ausstehend" zu gehen; kommt wieder eine Messung, "wird wieder geprueft".
	lastCheck := nowStr()
	unchecked := overall == scheduler.StatePending && paused == 0 && len(srcs) > 0 && lead == nil
	if unchecked && old != scheduler.StatePending {
		kind, silent = "unchecked", false
		var nodeIDs []string
		for _, x := range srcs {
			if strings.HasPrefix(x.Source, "node:") {
				nodeIDs = append(nodeIDs, strings.TrimPrefix(x.Source, "node:"))
			}
		}
		reason, message = "unchecked", "keine Messung mehr seit "+newest.UTC().Format("02.01. 15:04")+" UTC"
		if names := nodeNames(ctx, tx, nodeIDs); len(names) > 0 {
			message += " – nicht erreichbar: " + strings.Join(names, ", ")
		} else if execution != "local" && s.DailyBlocked(userid) {
			// Tageskontingent erschoepft: die Standorte messen bis Mitternacht nicht. Dafuer gibt es schon die eine
			// Meldung "Kontingent erreicht", also hier still und mit dem eigentlichen Grund.
			reason, message, silent = "quota_exhausted", "Tageskontingent aufgebraucht – Online-Messung pausiert bis Mitternacht", true
		}
		if !newest.IsZero() {
			lastCheck = newest.UTC().Format(TimeFormat)
		}
	} else if old == scheduler.StatePending && overall == scheduler.StateUp {
		var last string
		var lastReason sql.NullString
		_ = tx.QueryRowContext(ctx, `SELECT kind, reason FROM hc2_events WHERE token = ? ORDER BY time DESC LIMIT 1`, token).Scan(&last, &lastReason)
		if last == "unchecked" {
			kind, silent = "rechecked", lastReason.String == "quota_exhausted" // nach dem Kontingent-Wechsel um Mitternacht still
		}
	}
	// Verspaetet gemeldeter Zustand einer Node (Node war offline oder der hub ohne Datenbank):
	// die Node hat in der Zeit selbst benachrichtigt, also hier still nachtragen statt doppelt melden.
	if lead != nil && strings.HasPrefix(lead.Source, "node:") && now.Sub(lead.updated) < 15*time.Second && !lead.since.IsZero() && now.Sub(lead.since) > 5*time.Minute {
		silent = true
	}
	// misst eine Stellvertreter-Node mit, benachrichtigt die lokale Gruppe (hier nur anzeigen)
	if !silent && execution != "online" {
		proxies, err := proxySet(ctx, tx, measuringNodes(splitList(nodesCol), ownerNode.String))
		if err != nil {
			return err
		}
		silent = len(proxies) > 0
	}
	// Wartungsfenster (Portal oder Node): still wie auf der Node; dauert der Ausfall nach dem Fenster an, meldet ihn
	// MaintenanceOver (auch "wird nicht geprueft"). Die Entwarnung eines so verschwiegenen Ausfalls bleibt ebenfalls
	// still; die eines vor der Wartung gemeldeten Ausfalls kommt auch in der Wartung (wie auf der Node), sonst bliebe
	// der Ausfall fuer den Empfaenger offen.
	maint := false
	if !silent && s.InMaintenanceOf(userid, token, now) {
		if !recoveryKind(kind) || unalerted(ctx, tx, token, kind) {
			silent, maint = true, true
		}
	} else if !silent && unalerted(ctx, tx, token, kind) {
		silent = true
	}
	// nur die Besitzer-Node misst (lokal): kann sie es, sendet sie ipv64-Kanaele und eigene Kanaele selbst
	directTo := ""
	if !silent && execution == "local" && directKind(kind) {
		if directTo, err = directNode(ctx, tx, measuringNodes(splitList(nodesCol), ownerNode.String), ownerNode.String); err != nil {
			return err
		}
	}
	// Zeile "Node:" der Meldung: die eine messende Node (der hub ist nur der Absender)
	nodeName, nodeLoc := "", ""
	if !silent {
		nodeName, nodeLoc = measuringNode(ctx, tx, execution, nodesCol, ownerNode.String)
	}
	nowS := now.Format(TimeFormat)
	var durationSec int64
	ds := pt(downSince)
	if old == scheduler.StateDown && !ds.IsZero() {
		durationSec = int64(now.Sub(ds).Seconds())
	}

	// Stoerung oeffnen/schliessen
	var incidentID any
	if incident.Valid && incident.Int64 > 0 {
		incidentID = incident.Int64
	}
	switch {
	case overall == scheduler.StateDown && incidentID == nil:
		res, err := tx.ExecContext(ctx, `INSERT INTO hc2_incidents (token, userid, started_at, reason, message, sources) VALUES (?,?,?,?,?,?)`,
			token, userid, nowS, nullStr(reason), truncate(message, 500), strings.Join(downList, ","))
		if err != nil {
			return err
		}
		id, _ := res.LastInsertId()
		incidentID = id
	case incidentID != nil && overall != scheduler.StateDown && overall != scheduler.StateFlapping && overall != scheduler.StateDegraded && overall != scheduler.StatePaused &&
		overall != scheduler.StatePending:
		// degraded nach down laesst die Stoerung offen: erst "up" beendet sie (ohne Messung bleibt sie offen)
		if _, err := tx.ExecContext(ctx, `UPDATE hc2_incidents SET ended_at = ? WHERE id = ? AND ended_at IS NULL`, nowS, incidentID); err != nil {
			return err
		}
		incidentID = nil
	case incidentID != nil:
		// Stoerung bleibt offen (down <-> degraded/flapping): betroffene Messstellen nachfuehren
		if _, err := tx.ExecContext(ctx, `UPDATE hc2_incidents SET sources = ? WHERE id = ? AND ended_at IS NULL`, strings.Join(downList, ","), incidentID); err != nil {
			return err
		}
	}

	newDownSince := any(nil)
	if overall == scheduler.StateDown || overall == scheduler.StateFlapping {
		if ds.IsZero() || (old != scheduler.StateDown && old != scheduler.StateFlapping) {
			newDownSince = nowS
		} else {
			newDownSince = ds.Format(TimeFormat)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE hc2_checks SET state = ?, state_since = ?, last_check_at = ?, last_status = ?, last_latency_ms = ?, last_reason = ?, last_message = ?,
			down_since = ?, incident_id = ? WHERE token = ?`,
		string(overall), nowS, lastCheck, nullStr(lastStatus), latency, nullStr(reason), truncate(message, 500), newDownSince, incidentID, token); err != nil {
		return err
	}
	flags := 0
	if silent {
		flags |= FlagSilent
	}
	if maint {
		flags |= FlagMaintenance
	}
	eventID := scheduler.NewID()
	if _, err := tx.ExecContext(ctx, `INSERT INTO hc2_events (event_id, token, userid, source, kind, time, from_state, to_state, reason, message, duration_sec, flaps, flags, incident_id)
		VALUES (?,?,?,'',?,?,?,?,?,?,?,0,?,?)`,
		eventID, token, userid, kind, nowS, string(old), string(overall), nullStr(reason), truncate(message, 500), durationSec, flags, incidentID); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.log.Info("overall state changed", "token", token, "name", name, "from", old, "to", overall, "down", downList, "up", upList)
	if !silent && s.OnOverall != nil {
		var chIDs []int64
		for _, c := range splitList(channels) {
			var id int64
			if _, err := fmtSscan(c, &id); err == nil {
				chIDs = append(chIDs, id)
			}
		}
		s.OnOverall(OverallEvent{EventID: eventID, Token: token, UserID: userid, Name: name, Type: ctype, Target: target, Kind: kind, Time: now,
			From: old, To: overall, Reason: reason, Message: message, Duration: time.Duration(durationSec) * time.Second,
			Critical: critical == 1, Channels: chIDs, NotifyDown: nd == 1, NotifyUp: nu == 1, NotifyDegraded: ndeg == 1, DirectNode: directTo,
			NodeName: nodeName, NodeLocation: nodeLoc})
	}
	return nil
}

// OverallEvent ist ein Wechsel des Gesamtzustands, der benachrichtigt werden soll.
type OverallEvent struct {
	EventID, Token       string
	UserID               int64
	Name, Type, Target   string
	Kind                 string // down, up, degraded, degraded_end, flapping_start, flapping_end
	Time                 time.Time
	From, To             scheduler.State
	Reason, Message      string
	Duration             time.Duration
	Critical             bool
	Channels             []int64
	NotifyDown, NotifyUp bool
	NotifyDegraded       bool
	Execution            string // nur bei Erinnerungen gesetzt (online, both, local)
	// DirectNode: diese Node sendet ipv64-Kanaele und eigene Kanaele selbst (wire.NotifyDirect), der hub nur den Rest
	DirectNode string
	// NodeName/NodeLocation: die eine Node, die den lokalen Check misst (Zeile "Node:"); leer = mehrere Messstellen
	// oder online, dann steht dort der Name des Portals
	NodeName, NodeLocation string
}

// measuringNode liefert Name und Standort der einen Node, die einen lokalen Check misst (Zeile "Node:" der Meldung,
// auch wenn der hub sie verschickt). Messen mehrere Nodes oder die Standorte von ipv64, bleibt es leer: der
// Gesamtzustand ist dann die Entscheidung von ipv64.net.
func measuringNode(ctx context.Context, q rowQuerier, execution, nodesCol, owner string) (name, location string) {
	if execution != "local" {
		return "", ""
	}
	ids := measuringNodes(splitList(nodesCol), owner)
	if len(ids) != 1 {
		return "", ""
	}
	rows, err := q.QueryContext(ctx, `SELECT name, location FROM hc2_nodes WHERE node_id = ?`, ids[0])
	if err != nil {
		return "", ""
	}
	defer rows.Close()
	if rows.Next() {
		var n, l sql.NullString
		if rows.Scan(&n, &l) == nil {
			return strings.TrimSpace(n.String), strings.TrimSpace(l.String)
		}
	}
	return "", ""
}

// directKind: Ereignisse, die eine Node bei ihren lokalen Checks selbst meldet ("nicht geprueft"/"wieder geprueft"
// kennt nur der hub).
func directKind(kind string) bool {
	return kind == "down" || kind == "up" || kind == "flapping_start" || kind == "flapping_end"
}

// directNode liefert die Node, die die Meldungen eines lokalen Checks selbst verschickt: sie ist die Besitzerin, misst
// als einzige und hat wire.NotifyDirect gemeldet (aeltere Nodes nicht: dann sendet der hub wie bisher alles).
func directNode(ctx context.Context, q rowQuerier, measuring []string, owner string) (string, error) {
	if owner == "" || len(measuring) != 1 || measuring[0] != owner {
		return "", nil
	}
	rows, err := q.QueryContext(ctx, `SELECT modules FROM hc2_nodes WHERE node_id = ? AND revoked_at IS NULL AND proxy_via IS NULL`, owner)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	for rows.Next() {
		var mods string
		if err := rows.Scan(&mods); err != nil {
			return "", err
		}
		if inList(splitList(mods), wire.NotifyDirect) {
			return owner, nil
		}
	}
	return "", rows.Err()
}

// unalerted: die Entwarnung gehoert zu einem Ausfall, der in einer Wartung begann und nicht gemeldet wurde (letztes
// Ereignis dieser Art im Gesamtzustand mit Wartungs-Flag) - dann ist auch sie still, wie auf der Node.
// recoveryKind: Entwarnungen (Gegenstueck zu einer Stoerungsmeldung).
func recoveryKind(kind string) bool {
	return kind == "up" || kind == "flapping_end" || kind == "degraded_end"
}

func unalerted(ctx context.Context, q interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}, token, kind string) bool {
	var kinds string
	switch kind {
	case "up", "flapping_end":
		kinds = "'down','flapping_start'"
	case "degraded_end":
		kinds = "'degraded'"
	default:
		return false
	}
	var flags int
	err := q.QueryRowContext(ctx, `SELECT flags FROM hc2_events WHERE token = ? AND source = '' AND kind IN (`+kinds+`) ORDER BY time DESC, id DESC LIMIT 1`, token).Scan(&flags)
	return err == nil && flags&FlagMaintenance != 0
}

// MaintenanceOver meldet Ausfaelle, die in einer Wartung begannen (still, mit Wartungs-Flag) und nach dem Fenster
// andauern - wie die Node. Ein neues Ereignis ohne Flag sorgt dafuer, dass es nur einmal geschieht. Nur der
// Housekeeper, einmal je Minute.
func (s *Store) MaintenanceOver(ctx context.Context) ([]OverallEvent, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT c.token, c.userid, c.state, c.state_since FROM hc2_checks c
		WHERE c.deleted_at IS NULL AND c.paused = 0 AND c.state IN ('down','flapping','degraded','pending')
		AND EXISTS (SELECT 1 FROM hc2_events e WHERE e.token = c.token AND e.source = '' AND e.time >= c.state_since AND e.flags & `+strconv.Itoa(FlagMaintenance)+` <> 0)
		AND NOT EXISTS (SELECT 1 FROM hc2_events e WHERE e.token = c.token AND e.source = '' AND e.time >= c.state_since AND e.flags & `+strconv.Itoa(FlagMaintenance)+` = 0)
		LIMIT 500`)
	if err != nil {
		s.Metrics.add(&s.Metrics.DBErrors, 1)
		return nil, err
	}
	type cand struct {
		token, state, since string
		uid                 int64
	}
	var list []cand
	for rows.Next() {
		var x cand
		var since sql.NullString
		if err := rows.Scan(&x.token, &x.uid, &x.state, &since); err != nil {
			rows.Close()
			return nil, err
		}
		x.since = since.String
		list = append(list, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	var out []OverallEvent
	for _, x := range list {
		if s.InMaintenanceOf(x.uid, x.token, now) {
			continue // Fenster laeuft noch (oder das naechste)
		}
		e, err := s.maintenanceOver(ctx, x.token, x.state, x.since, now)
		if err != nil {
			return out, err
		}
		if e != nil {
			out = append(out, *e)
		}
	}
	return out, nil
}

// maintenanceOver traegt fuer einen Check das Ereignis nach der Wartung ein (unter Zeilensperre, falls Reverdict
// inzwischen entschieden hat, passiert nichts) und liefert die Meldung.
func (s *Store) maintenanceOver(ctx context.Context, token, state, since string, now time.Time) (*OverallEvent, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	var e OverallEvent
	var curState, channels, execution, nodesCol, owner string
	var curSince, reason, message sql.NullString
	var incident sql.NullInt64
	var critical, nd, nu, ndeg int
	err = tx.QueryRowContext(ctx, `SELECT userid, name, type, target, critical, channels, notify_down, notify_up, notify_degraded, execution, nodes, COALESCE(node_id, ''),
			state, state_since, last_reason, last_message, incident_id
		FROM hc2_checks WHERE token = ? AND deleted_at IS NULL FOR UPDATE`, token).
		Scan(&e.UserID, &e.Name, &e.Type, &e.Target, &critical, &channels, &nd, &nu, &ndeg, &execution, &nodesCol, &owner, &curState, &curSince, &reason, &message, &incident)
	if err == sql.ErrNoRows || (err == nil && (curState != state || curSince.String != since)) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	switch state {
	case "down":
		e.Kind = "down"
	case "flapping":
		e.Kind = "flapping_start"
	case "pending": // in der Wartung verschwiegenes "wird nicht geprueft" (keine Messstelle mehr)
		e.Kind = "unchecked"
	default:
		e.Kind = "degraded"
	}
	if execution == "local" && directKind(e.Kind) {
		if e.DirectNode, err = directNode(ctx, tx, measuringNodes(splitList(nodesCol), owner), owner); err != nil {
			return nil, err
		}
	}
	e.NodeName, e.NodeLocation = measuringNode(ctx, tx, execution, nodesCol, owner)
	var incidentID any
	if incident.Valid && incident.Int64 > 0 {
		incidentID = incident.Int64
	}
	e.EventID, e.Token, e.Time, e.Reason, e.Message = scheduler.NewID(), token, now, reason.String, message.String
	e.From, e.To = scheduler.State(state), scheduler.State(state)
	if _, err := tx.ExecContext(ctx, `INSERT INTO hc2_events (event_id, token, userid, source, kind, time, from_state, to_state, reason, message, duration_sec, flaps, flags, incident_id)
		VALUES (?,?,?,'',?,?,?,?,?,?,0,0,0,?)`,
		e.EventID, token, e.UserID, e.Kind, now.Format(TimeFormat), state, state, nullStr(reason.String), truncate(message.String, 500), incidentID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	e.Critical, e.NotifyDown, e.NotifyUp, e.NotifyDegraded = critical == 1, nd == 1, nu == 1, ndeg == 1
	for _, c := range splitList(channels) {
		var id int64
		if _, err := fmtSscan(c, &id); err == nil {
			e.Channels = append(e.Channels, id)
		}
	}
	s.log.Info("outage continues after maintenance", "token", token, "name", e.Name, "state", state)
	return &e, nil
}

// eventKind leitet Ereignisart und Stille aus dem Wechsel ab. incidentOpen:
// vor dem Wechsel lief eine Stoerung (Check war down/flapping, evtl. inzwischen
// teilweise erholt). Erst "up" beendet sie; "degraded" dazwischen ist nur fuer
// Nutzer mit notify_degraded interessant.
func eventKind(from, to scheduler.State, incidentOpen bool) (string, bool) {
	switch {
	case to == scheduler.StateDown:
		return "down", false
	case to == scheduler.StateFlapping:
		return "flapping_start", false
	case to == scheduler.StateUp && from == scheduler.StateFlapping:
		return "flapping_end", false
	case to == scheduler.StateUp && incidentOpen:
		return "up", false
	case to == scheduler.StateUp && from == scheduler.StateDegraded:
		return "degraded_end", false
	case to == scheduler.StateUp && from == scheduler.StatePending:
		return "up", true // erster Zustand ist kein Alarm
	case to == scheduler.StateUp:
		return "up", true // z. B. aus paused/dependent
	case to == scheduler.StateDegraded:
		return "degraded", false
	default:
		return "state", true
	}
}

// diagnosis liefert den Hinweistext zu den beteiligten Messstellen. names: Anzeigenamen je Messstelle (Nodes), ohne
// Namen bleibt die Kennung (node:<id>, loc:<code>) stehen.
func diagnosis(down, up []string, names map[string]string) string {
	label := func(list []string) string {
		out := make([]string, len(list))
		for i, s := range list {
			if n := names[s]; n != "" {
				out[i] = n
			} else {
				out[i] = s
			}
		}
		return strings.Join(out, ", ")
	}
	if len(down) == 0 || len(up) == 0 {
		if len(down) > 1 {
			return "alle Messstellen gestört: " + label(down)
		}
		return ""
	}
	inside := func(list []string) bool {
		for _, s := range list {
			if strings.HasPrefix(s, "node:") {
				return true
			}
		}
		return false
	}
	outside := func(list []string) bool {
		for _, s := range list {
			if strings.HasPrefix(s, "loc:") {
				return true
			}
		}
		return false
	}
	switch {
	case inside(down) && !outside(down) && outside(up):
		return "innen gestört, außen OK → Heimnetz/Node"
	case outside(down) && !inside(down) && inside(up):
		return "außen gestört (" + label(down) + "), innen OK → Router/Portfreigabe/CDN"
	default:
		return "gestört: " + label(down) + "; OK: " + label(up)
	}
}

// sourceNames liefert die Namen der Node-Messstellen (node:<id> -> Name) fuer den Hinweistext; Nodes ohne Namen
// fehlen (dann bleibt die Kennung stehen).
func sourceNames(ctx context.Context, q rowQuerier, sources []string) map[string]string {
	var args []any
	for _, s := range sources {
		if id, ok := strings.CutPrefix(s, "node:"); ok && id != "" {
			args = append(args, id)
		}
	}
	if len(args) == 0 {
		return nil
	}
	rows, err := q.QueryContext(ctx, `SELECT node_id, name FROM hc2_nodes WHERE node_id IN (`+strings.TrimSuffix(strings.Repeat("?,", len(args)), ",")+`)`, args...)
	if err != nil {
		return nil
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id string
		var name sql.NullString
		if rows.Scan(&id, &name) == nil && strings.TrimSpace(name.String) != "" {
			out["node:"+id] = strings.TrimSpace(name.String)
		}
	}
	return out
}

// DueReminders liefert gestoerte Checks mit Wiederholung (repeat_minutes > 0).
// Time = down_since, Duration = Wiederholungsabstand.
func (s *Store) DueReminders(ctx context.Context) ([]OverallEvent, error) {
	// lokale Checks nur, wenn ihre Node die eigenen Erinnerungen selbst schickt (wire.NotifyDirect): hier dann nur die
	// uebrigen Portal-Kanaele (bei aelteren Nodes erinnert wie bisher niemand). Pausierte Checks nie: das Pausieren
	// setzt nur paused, der Zustand bleibt (ohne Messung kein neuer Gesamtzustand) auf down stehen.
	rows, err := s.db.QueryContext(ctx, `SELECT token, userid, name, type, target, critical, channels, notify_down, notify_up, notify_degraded, repeat_minutes, down_since, last_reason, last_message, execution,
			COALESCE(node_id, '')
		FROM hc2_checks WHERE deleted_at IS NULL AND paused = 0 AND repeat_minutes > 0 AND state IN ('down','flapping')
		AND (execution IN ('online','both') OR (execution = 'local' AND node_id IS NOT NULL AND (nodes = '' OR nodes = node_id)
			AND EXISTS (SELECT 1 FROM hc2_nodes d WHERE d.node_id = hc2_checks.node_id AND d.revoked_at IS NULL AND d.proxy_via IS NULL
				AND FIND_IN_SET('`+wire.NotifyDirect+`', d.modules) > 0)))
		AND NOT EXISTS (SELECT 1 FROM hc2_nodes n WHERE n.userid = hc2_checks.userid AND n.proxy_via IS NOT NULL AND n.revoked_at IS NULL
			AND (FIND_IN_SET(n.node_id, hc2_checks.nodes) > 0 OR n.node_id = hc2_checks.node_id))`) // Stellvertreter: die Gruppe erinnert
	if err != nil {
		s.Metrics.add(&s.Metrics.DBErrors, 1)
		return nil, err
	}
	defer rows.Close()
	var out []OverallEvent
	for rows.Next() {
		var e OverallEvent
		var critical, nd, nu, ndeg, repeat int
		var channels, owner string
		var ds, reason, msg sql.NullString
		if err := rows.Scan(&e.Token, &e.UserID, &e.Name, &e.Type, &e.Target, &critical, &channels, &nd, &nu, &ndeg, &repeat, &ds, &reason, &msg, &e.Execution, &owner); err != nil {
			return nil, err
		}
		if e.Execution == "local" {
			e.DirectNode = owner
		}
		e.Critical, e.NotifyDown, e.NotifyUp, e.NotifyDegraded = critical == 1, nd == 1, nu == 1, ndeg == 1
		e.Time, e.Duration, e.Reason, e.Message, e.Kind = pt(ds), time.Duration(repeat)*time.Minute, reason.String, msg.String, "reminder"
		for _, c := range splitList(channels) {
			var id int64
			if _, err := fmtSscan(c, &id); err == nil {
				e.Channels = append(e.Channels, id)
			}
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	for i := range out {
		if out[i].Execution == "local" { // lokal nur, wenn die Besitzerin allein misst (siehe oben)
			out[i].NodeName, out[i].NodeLocation = measuringNode(ctx, s.db, "local", "", out[i].DirectNode)
		}
	}
	return out, nil
}

func inList(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// freshWindow: so lange gilt der Zustand einer Messstelle als aktuell - 3 Intervalle, mind. 5 min. Push-Checks melden
// nur, wenn gepusht wird (bzw. die Frist ablaeuft): 3 x (Periode + Kulanz) wie in der Node (healthchecks.staleAt),
// sonst hiesse jeder Push-Check ~5 min nach dem Push "wird nicht mehr geprueft".
func freshWindow(ctype string, intervalSec int, params []byte) time.Duration {
	every := time.Duration(intervalSec) * time.Second
	if ctype == string(checks.TypePush) {
		period, grace := checks.PushWindow(params)
		every = time.Duration(period+grace) * time.Second
	}
	if w := 3 * every; w > 5*time.Minute {
		return w
	}
	return 5 * time.Minute
}

// freshSQL: dasselbe Fenster in Sekunden als SQL-Ausdruck fuer hc2_checks c (fehlende Push-Werte = Standard).
var freshSQL = "GREATEST(3 * IF(c.type = 'push', COALESCE(NULLIF(CAST(JSON_UNQUOTE(JSON_EXTRACT(c.params, '$.period_seconds')) AS UNSIGNED), 0), " +
	strconv.Itoa(checks.DefaultPushPeriod) + ") + COALESCE(CAST(JSON_UNQUOTE(JSON_EXTRACT(c.params, '$.grace_seconds')) AS UNSIGNED), " +
	strconv.Itoa(checks.DefaultPushGrace) + "), c.interval_sec), 300)"

// UncheckedSweep bewertet Checks neu, fuer die seit mehr als 3 Intervallen (mind. 5 min; Push: freshWindow) keine Messstelle mehr
// gemeldet hat, z. B. weil die einzige messende Node offline ist. Ohne neue Messungen liefe sonst keine Bewertung,
// und der Check bliebe beim letzten Zustand stehen. Auch reine Online-Checks (ohne Push): misst ipv64 sie nicht mehr,
// etwa weil das Tageskontingent aufgebraucht ist, steht das am Check. Nur der Housekeeper, einmal je Minute.
func (s *Store) UncheckedSweep(ctx context.Context) (int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT c.token FROM hc2_checks c WHERE c.deleted_at IS NULL AND c.paused = 0 AND (c.execution IN ('local','both') OR c.type <> 'push')
		AND c.state NOT IN ('pending','paused')
		AND NOT EXISTS (SELECT 1 FROM hc2_check_states st WHERE st.token = c.token AND st.updated_at > UTC_TIMESTAMP(3) - INTERVAL `+freshSQL+` SECOND)
		LIMIT 500`)
	if err != nil {
		s.Metrics.add(&s.Metrics.DBErrors, 1)
		return 0, err
	}
	var tokens []string
	for rows.Next() {
		var t string
		if rows.Scan(&t) == nil {
			tokens = append(tokens, t)
		}
	}
	rows.Close()
	n := 0
	for _, t := range tokens {
		if err := s.Reverdict(ctx, t); err != nil {
			s.log.Warn("verdict of unchecked check failed", "token", t[:min(6, len(t))]+"…", "err", err)
			continue
		}
		n++
	}
	return n, rows.Err()
}

// MismatchSweep bewertet Checks neu, deren Gesamtzustand nicht zu den aktuellen Messstellen passt: gestoert (auch
// teilweise bzw. instabil), obwohl keine aktuelle Messstelle gestoert meldet, oder OK, obwohl eine gestoert meldet. Die
// Bewertung laeuft sonst nur beim Zustandswechsel einer Messstelle; scheiterte sie dort (z. B. Sperre in der
// Datenbank) oder misst die einzige gestoerte Messstelle nicht mehr (Standort abgewaehlt, Node weg), blieb der Check
// gestoert, obwohl alle aktuellen Messungen OK sind (Meldung per E-Mail 2026-12-03). Checks ganz ohne aktuelle
// Messstelle uebernimmt UncheckedSweep. Nur der Housekeeper, einmal je Minute.
func (s *Store) MismatchSweep(ctx context.Context) (int, error) {
	// ohne abgewaehlte Standorte (wie Reverdict), sonst liefe die Bewertung bis zum Aufraeumen jede Minute ohne Ergebnis
	fresh := `st.updated_at > UTC_TIMESTAMP(3) - INTERVAL ` + freshSQL + ` SECOND
		AND NOT (st.source LIKE 'loc:%' AND FIND_IN_SET(SUBSTRING(st.source, 5), c.locations) = 0)`
	rows, err := s.db.QueryContext(ctx, `SELECT c.token FROM hc2_checks c WHERE c.deleted_at IS NULL AND c.paused = 0
		AND EXISTS (SELECT 1 FROM hc2_check_states st WHERE st.token = c.token AND `+fresh+`)
		AND ((c.state IN ('down','degraded','flapping')
				AND NOT EXISTS (SELECT 1 FROM hc2_check_states st WHERE st.token = c.token AND `+fresh+` AND st.state IN ('down','flapping')))
			OR (c.state = 'up' AND EXISTS (SELECT 1 FROM hc2_check_states st WHERE st.token = c.token AND `+fresh+` AND st.state = 'down')))
		LIMIT 500`)
	if err != nil {
		s.Metrics.add(&s.Metrics.DBErrors, 1)
		return 0, err
	}
	var tokens []string
	for rows.Next() {
		var t string
		if rows.Scan(&t) == nil {
			tokens = append(tokens, t)
		}
	}
	rows.Close()
	n := 0
	for _, t := range tokens {
		if err := s.Reverdict(ctx, t); err != nil {
			s.log.Warn("verdict of mismatched check failed", "token", t[:min(6, len(t))]+"…", "err", err)
			continue
		}
		n++
	}
	return n, rows.Err()
}

// nodeNames liefert die Namen der Nodes (fuer Meldungstexte).
func nodeNames(ctx context.Context, q rowQuerier, ids []string) []string {
	if len(ids) == 0 {
		return nil
	}
	args := make([]any, 0, len(ids))
	for _, id := range ids {
		args = append(args, id)
	}
	rows, err := q.QueryContext(ctx, `SELECT name FROM hc2_nodes WHERE node_id IN (`+strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")+`) ORDER BY name`, args...)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if rows.Scan(&n) == nil {
			out = append(out, n)
		}
	}
	return out
}
