package store

import (
	"context"
	"database/sql/driver"
	"strings"
	"testing"
	"time"
)

// Gesamtzustand eines lokalen Checks: misst nur die Besitzer-Node und hat sie notify-direct gemeldet, sendet sie
// selbst (DirectNode); sonst, bei mehreren Nodes und bei "nicht geprueft" sendet der hub wie bisher alles.
func TestReverdictDirectNode(t *testing.T) {
	now := time.Now().UTC()
	for _, tc := range []struct {
		name, nodes, modules string
		updated              time.Time
		wantKind, wantDirect string
	}{
		{"capable node", "a", "healthchecks,notify-direct", now, "down", "a"},
		{"owner only, empty list", "", "healthchecks,notify-direct", now, "down", "a"},
		{"older node", "a", "healthchecks", now, "down", ""},
		{"several nodes", "a,b", "healthchecks,notify-direct", now, "down", ""},
		{"unchecked stays with the hub", "a", "healthchecks,notify-direct", now.Add(-10 * time.Minute), "unchecked", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := fakeStore(func(q string, args []driver.NamedValue) fakeResult {
				switch {
				case strings.HasPrefix(q, "SELECT userid, policy"):
					return fakeResult{cols: []string{"userid", "policy", "state", "name", "interval_sec", "incident_id", "down_since", "type", "target", "critical", "channels",
						"notify_down", "notify_up", "notify_degraded", "execution", "paused", "nodes", "node_id", "params", "locations"},
						rows: [][]driver.Value{{int64(7), "all", "up", "Web", int64(60), nil, nil, "http", "https://x/", int64(0), "", int64(1), int64(1), int64(0), "local", int64(0), tc.nodes, "a", "{}", "nbg,fsn"}}}
				case strings.Contains(q, "FROM hc2_check_states"):
					var rows [][]driver.Value
					for _, n := range measuringNodes(splitList(tc.nodes), "a") {
						rows = append(rows, []driver.Value{"node:" + n, "down", "down", "timeout", "", 0.0, tc.updated.Format(TimeFormat), tc.updated.Add(-time.Minute).Format(TimeFormat)})
					}
					return fakeResult{cols: []string{"source", "state", "last_status", "last_reason", "last_message", "last_latency_ms", "updated_at", "since"}, rows: rows}
				case strings.HasPrefix(q, "SELECT online, last_seen"):
					return fakeResult{cols: []string{"online", "last_seen"}, rows: [][]driver.Value{{int64(1), now.Format(TimeFormat)}}}
				case strings.HasPrefix(q, "SELECT modules FROM hc2_nodes"):
					if args[0].Value != "a" {
						t.Errorf("capability of node %v", args[0].Value)
					}
					return fakeResult{cols: []string{"modules"}, rows: [][]driver.Value{{tc.modules}}}
				case strings.HasPrefix(q, "SELECT name FROM hc2_nodes"):
					return fakeResult{cols: []string{"name"}, rows: [][]driver.Value{{"Box"}}}
				case strings.HasPrefix(q, "SELECT"):
					return fakeResult{cols: []string{"x"}} // Stellvertreter, letztes Ereignis: keine
				}
				return fakeResult{affected: 1}
			})
			var got []OverallEvent
			s.OnOverall = func(e OverallEvent) { got = append(got, e) }
			if err := s.Reverdict(context.Background(), "tok"); err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 {
				t.Fatalf("events: %+v", got)
			}
			if got[0].Kind != tc.wantKind || got[0].DirectNode != tc.wantDirect {
				t.Fatalf("kind %q direct %q, want %q %q", got[0].Kind, got[0].DirectNode, tc.wantKind, tc.wantDirect)
			}
		})
	}
}

// #278: misst eine einzelne Node den lokalen Check (auch wenn er einer anderen gehoert und der hub die Meldung
// verschickt), nennt die Meldung sie in "Node:"; bei mehreren Nodes und online bleibt es beim Portal.
func TestReverdictMeasuringNodeName(t *testing.T) {
	now := time.Now().UTC()
	for _, tc := range []struct {
		name, execution, nodes string
		wantName, wantDirect   string
	}{
		{"cluster member measures the main node's check", "local", "b", "docker-netcup", ""},
		{"owner measures alone", "local", "a", "docker-netcup", "a"},
		{"several nodes", "local", "a,b", "", ""},
		{"online", "online", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := fakeStore(func(q string, args []driver.NamedValue) fakeResult {
				switch {
				case strings.HasPrefix(q, "SELECT userid, policy"):
					return fakeResult{cols: []string{"userid", "policy", "state", "name", "interval_sec", "incident_id", "down_since", "type", "target", "critical", "channels",
						"notify_down", "notify_up", "notify_degraded", "execution", "paused", "nodes", "node_id", "params", "locations"},
						rows: [][]driver.Value{{int64(7), "all", "up", "TEST", int64(60), nil, nil, "port", "192.168.177.1", int64(0), "", int64(1), int64(1), int64(0), tc.execution, int64(0), tc.nodes, "a", "{}", "nbg,fsn"}}}
				case strings.Contains(q, "FROM hc2_check_states"):
					src := []string{"loc:fsn"}
					if tc.execution == "local" {
						src = nil
						for _, n := range measuringNodes(splitList(tc.nodes), "a") {
							src = append(src, "node:"+n)
						}
					}
					var rows [][]driver.Value
					for _, x := range src {
						rows = append(rows, []driver.Value{x, "down", "down", "port_closed", "port 1234 closed", 0.0, now.Format(TimeFormat), now.Add(-time.Minute).Format(TimeFormat)})
					}
					return fakeResult{cols: []string{"source", "state", "last_status", "last_reason", "last_message", "last_latency_ms", "updated_at", "since"}, rows: rows}
				case strings.HasPrefix(q, "SELECT online, last_seen"):
					return fakeResult{cols: []string{"online", "last_seen"}, rows: [][]driver.Value{{int64(1), now.Format(TimeFormat)}}}
				case strings.HasPrefix(q, "SELECT modules FROM hc2_nodes"):
					return fakeResult{cols: []string{"modules"}, rows: [][]driver.Value{{"healthchecks,notify-direct"}}}
				case strings.HasPrefix(q, "SELECT name, location FROM hc2_nodes"):
					if args[0].Value != tc.nodes {
						t.Errorf("name of node %v, want %v", args[0].Value, tc.nodes)
					}
					return fakeResult{cols: []string{"name", "location"}, rows: [][]driver.Value{{"docker-netcup", "Netcup"}}}
				case strings.HasPrefix(q, "SELECT"):
					return fakeResult{cols: []string{"x"}}
				}
				return fakeResult{affected: 1}
			})
			var got []OverallEvent
			s.OnOverall = func(e OverallEvent) { got = append(got, e) }
			if err := s.Reverdict(context.Background(), "tok"); err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 || got[0].Kind != "down" {
				t.Fatalf("events: %+v", got)
			}
			if got[0].NodeName != tc.wantName || got[0].DirectNode != tc.wantDirect || (tc.wantName != "" && got[0].NodeLocation != "Netcup") {
				t.Fatalf("node %q (%q) direct %q, want %q direct %q", got[0].NodeName, got[0].NodeLocation, got[0].DirectNode, tc.wantName, tc.wantDirect)
			}
		})
	}
}

// Teilweise gestoert im Cluster (GitHub #273): der Hinweistext nennt die Nodes mit Namen statt node:<id>.
func TestReverdictNodeNames(t *testing.T) {
	now := time.Now().UTC()
	s, _ := fakeStore(func(q string, args []driver.NamedValue) fakeResult {
		switch {
		case strings.HasPrefix(q, "SELECT userid, policy"):
			return fakeResult{cols: []string{"userid", "policy", "state", "name", "interval_sec", "incident_id", "down_since", "type", "target", "critical", "channels",
				"notify_down", "notify_up", "notify_degraded", "execution", "paused", "nodes", "node_id", "params", "locations"},
				rows: [][]driver.Value{{int64(7), "all", "up", "DNS", int64(60), nil, nil, "dns", "8.8.8.8", int64(0), "", int64(1), int64(1), int64(1), "local", int64(0), "a,b", "a", "{}", "nbg,fsn"}}}
		case strings.Contains(q, "FROM hc2_check_states"):
			u := now.Format(TimeFormat)
			return fakeResult{cols: []string{"source", "state", "last_status", "last_reason", "last_message", "last_latency_ms", "updated_at", "since"},
				rows: [][]driver.Value{
					{"node:a", "down", "down", "timeout", "no answer from 8.8.8.8:53 after 5s", 0.0, u, u},
					{"node:b", "up", "up", "", "", 3.0, u, u},
				}}
		case strings.HasPrefix(q, "SELECT online, last_seen"):
			return fakeResult{cols: []string{"online", "last_seen"}, rows: [][]driver.Value{{int64(1), now.Format(TimeFormat)}}}
		case strings.HasPrefix(q, "SELECT node_id, name FROM hc2_nodes"):
			return fakeResult{cols: []string{"node_id", "name"}, rows: [][]driver.Value{{"a", "docker-netcup"}, {"b", "Box"}}}
		case strings.HasPrefix(q, "SELECT"):
			return fakeResult{cols: []string{"x"}}
		}
		return fakeResult{affected: 1}
	})
	var got []OverallEvent
	s.OnOverall = func(e OverallEvent) { got = append(got, e) }
	if err := s.Reverdict(context.Background(), "tok"); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Kind != "degraded" {
		t.Fatalf("events: %+v", got)
	}
	if want := "no answer from 8.8.8.8:53 after 5s | gestört: docker-netcup; OK: Box"; got[0].Message != want {
		t.Fatalf("message %q, want %q", got[0].Message, want)
	}
}

// Erinnerungen: lokale Checks nur mit notify-direct der Node (dann DirectNode: der hub sendet nur die uebrigen
// Portal-Kanaele), Online/Hybrid wie bisher.
func TestDueRemindersDirectNode(t *testing.T) {
	ds := time.Now().UTC().Add(-time.Hour).Format(TimeFormat)
	s, f := fakeStore(func(q string, args []driver.NamedValue) fakeResult {
		if strings.HasPrefix(q, "SELECT name, location FROM hc2_nodes") { // Zeile "Node:" (#278)
			if args[0].Value != "a" {
				t.Errorf("name of node %v", args[0].Value)
			}
			return fakeResult{cols: []string{"name", "location"}, rows: [][]driver.Value{{"docker-netcup", "Netcup"}}}
		}
		if !strings.Contains(q, "FIND_IN_SET('notify-direct', d.modules)") || !strings.Contains(q, "execution = 'local'") {
			t.Errorf("query without capability check: %s", q)
		}
		// pausierte Checks erinnern nie (Forum 5272: Zustand bleibt nach dem Pausieren auf down stehen)
		if !strings.Contains(q, "deleted_at IS NULL AND paused = 0 AND") {
			t.Errorf("query without pause check: %s", q)
		}
		return fakeResult{cols: []string{"token", "userid", "name", "type", "target", "critical", "channels", "notify_down", "notify_up", "notify_degraded", "repeat_minutes",
			"down_since", "last_reason", "last_message", "execution", "node_id"},
			rows: [][]driver.Value{
				{"loc", int64(7), "Lokal", "http", "", int64(0), "", int64(1), int64(1), int64(0), int64(30), ds, "timeout", "", "local", "a"},
				{"onl", int64(7), "Online", "http", "", int64(0), "4,5", int64(1), int64(1), int64(0), int64(30), ds, "timeout", "", "online", ""},
				{"hyb", int64(7), "Hybrid", "http", "", int64(0), "", int64(1), int64(1), int64(0), int64(30), ds, "timeout", "", "both", "a"},
			}}
	})
	list, err := s.DueReminders(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if f.count("SELECT token, userid") != 1 || len(list) != 3 {
		t.Fatalf("reminders: %+v", list)
	}
	want := map[string]string{"loc": "a", "onl": "", "hyb": ""}
	for _, e := range list {
		if e.DirectNode != want[e.Token] {
			t.Errorf("%s: direct node %q", e.Token, e.DirectNode)
		}
		if wantName := map[string]string{"loc": "docker-netcup"}[e.Token]; e.NodeName != wantName || (wantName != "" && e.NodeLocation != "Netcup") {
			t.Errorf("%s: node %q (%q)", e.Token, e.NodeName, e.NodeLocation)
		}
	}
	if len(list[1].Channels) != 2 || list[1].Duration != 30*time.Minute {
		t.Fatalf("online reminder: %+v", list[1])
	}
}

// Push-Checks melden nur beim Push: 10 min nach dem letzten Push ist der Zustand noch aktuell (kein "wird nicht mehr
// geprueft"), ein HTTP-Check mit 60 s Intervall dagegen nicht mehr.
func TestReverdictPushFresh(t *testing.T) {
	now := time.Now().UTC()
	for _, tc := range []struct {
		name, ctype, params string
		age                 time.Duration
		wantUnchecked       bool
	}{
		{"push, 10 min after the push", "push", `{"period_seconds":3600}`, 10 * time.Minute, false},
		{"push, weekly period", "push", `{"period_seconds":604800,"grace_seconds":3600}`, 6 * 24 * time.Hour, false},
		{"push, long overdue", "push", `{"period_seconds":900,"grace_seconds":0}`, 50 * time.Minute, true},
		{"http, 10 min old", "http", `{}`, 10 * time.Minute, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := fakeStore(func(q string, args []driver.NamedValue) fakeResult {
				switch {
				case strings.HasPrefix(q, "SELECT userid, policy"):
					return fakeResult{cols: []string{"userid", "policy", "state", "name", "interval_sec", "incident_id", "down_since", "type", "target", "critical", "channels",
						"notify_down", "notify_up", "notify_degraded", "execution", "paused", "nodes", "node_id", "params", "locations"},
						rows: [][]driver.Value{{int64(7), "all", "up", "Backup", int64(60), nil, nil, tc.ctype, "", int64(0), "", int64(1), int64(1), int64(0), "local", int64(0), "a", "a", tc.params, "nbg,fsn"}}}
				case strings.Contains(q, "FROM hc2_check_states"):
					u := now.Add(-tc.age)
					return fakeResult{cols: []string{"source", "state", "last_status", "last_reason", "last_message", "last_latency_ms", "updated_at", "since"},
						rows: [][]driver.Value{{"node:a", "up", "up", "", "", 0.0, u.Format(TimeFormat), u.Add(-time.Hour).Format(TimeFormat)}}}
				case strings.HasPrefix(q, "SELECT online, last_seen"):
					return fakeResult{cols: []string{"online", "last_seen"}, rows: [][]driver.Value{{int64(1), now.Format(TimeFormat)}}}
				case strings.HasPrefix(q, "SELECT name FROM hc2_nodes"):
					return fakeResult{cols: []string{"name"}, rows: [][]driver.Value{{"Box"}}}
				case strings.HasPrefix(q, "SELECT"):
					return fakeResult{cols: []string{"x"}}
				}
				return fakeResult{affected: 1}
			})
			var got []OverallEvent
			s.OnOverall = func(e OverallEvent) { got = append(got, e) }
			if err := s.Reverdict(context.Background(), "tok"); err != nil {
				t.Fatal(err)
			}
			unchecked := len(got) == 1 && got[0].Kind == "unchecked"
			if unchecked != tc.wantUnchecked {
				t.Fatalf("events %+v, want unchecked=%v", got, tc.wantUnchecked)
			}
		})
	}
}

func TestFreshWindow(t *testing.T) {
	for _, tc := range []struct {
		ctype  string
		iv     int
		params string
		want   time.Duration
	}{
		{"http", 60, `{}`, 5 * time.Minute},
		{"http", 600, `{}`, 30 * time.Minute},
		{"push", 60, `{}`, 3 * (3600 + 600) * time.Second},
		{"push", 60, `{"period_seconds":120,"grace_seconds":0}`, 6 * time.Minute},
		{"push", 60, `{"period_seconds":60,"grace_seconds":0}`, 5 * time.Minute},
	} {
		if got := freshWindow(tc.ctype, tc.iv, []byte(tc.params)); got != tc.want {
			t.Errorf("%s %d %s: %v, want %v", tc.ctype, tc.iv, tc.params, got, tc.want)
		}
	}
	if !strings.Contains(freshSQL, "c.type = 'push'") || !strings.Contains(freshSQL, "3600") || !strings.Contains(freshSQL, "600), c.interval_sec), 300)") {
		t.Errorf("freshSQL: %s", freshSQL)
	}
}
