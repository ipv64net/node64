package store

import (
	"context"
	"database/sql/driver"
	"strings"
	"testing"
	"time"
)

// Forum 5482: ein Push-Check lief an beiden Standorten und war gestoert; nach dem Abwaehlen von Nuernberg und einem
// OK-Push blieb er "teilweise gestoert", weil der letzte Zustand von Nuernberg bis zum Aufraeumen weiter zaehlte.
// Abgewaehlte Standorte zaehlen sofort nicht mehr.
func TestReverdictDeselectedLocation(t *testing.T) {
	now := time.Now().UTC()
	for _, tc := range []struct {
		name, locations, state string
		wantKind               string // "" = kein Wechsel
		wantSQL                bool
	}{
		{"Nuernberg abgewaehlt: der Check ist wieder OK", "fsn", "degraded", "up", true},
		{"beide Standorte gewaehlt: bleibt teilweise gestoert", "nbg,fsn", "degraded", "", false},
		{"Falkenstein abgewaehlt: nur Nuernberg zaehlt, gestoert", "nbg", "degraded", "down", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := fakeStore(func(q string, args []driver.NamedValue) fakeResult {
				switch {
				case strings.HasPrefix(q, "SELECT userid, policy"):
					if !strings.Contains(q, "params, locations") {
						t.Errorf("Abfrage ohne locations: %s", q)
					}
					return fakeResult{cols: []string{"userid", "policy", "state", "name", "interval_sec", "incident_id", "down_since", "type", "target", "critical", "channels",
						"notify_down", "notify_up", "notify_degraded", "execution", "paused", "nodes", "node_id", "params", "locations"},
						rows: [][]driver.Value{{int64(7), "all", tc.state, "Backup", int64(60), int64(3), now.Add(-time.Hour).Format(TimeFormat), "push", "", int64(0), "",
							int64(1), int64(1), int64(1), "online", int64(0), "", nil, `{"period_seconds":3600}`, tc.locations}}}
				case strings.Contains(q, "FROM hc2_check_states"):
					at := now.Add(-5 * time.Minute).Format(TimeFormat)
					return fakeResult{cols: []string{"source", "state", "last_status", "last_reason", "last_message", "last_latency_ms", "updated_at", "since"},
						rows: [][]driver.Value{
							{"loc:fsn", "up", "up", "", "", 0.0, now.Format(TimeFormat), at},
							{"loc:nbg", "down", "down", "push_down", "", 0.0, at, at}}}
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
			kind := ""
			if len(got) == 1 {
				kind = got[0].Kind
			}
			if len(got) > 1 || kind != tc.wantKind {
				t.Fatalf("Ereignisse %+v, erwartet %q", got, tc.wantKind)
			}
		})
	}
}

// Die Nachbewertung (MismatchSweep) laesst abgewaehlte Standorte ebenfalls aus.
func TestMismatchSweepSkipsDeselectedLocations(t *testing.T) {
	var sweep string
	s, _ := fakeStore(func(q string, args []driver.NamedValue) fakeResult {
		if strings.HasPrefix(q, "SELECT c.token FROM hc2_checks c WHERE c.deleted_at IS NULL AND c.paused = 0") {
			sweep = q
		}
		return fakeResult{cols: []string{"token"}}
	})
	if _, err := s.MismatchSweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(sweep, "FIND_IN_SET(SUBSTRING(st.source, 5), c.locations) = 0"); n != 3 {
		t.Fatalf("Bedingung %d-mal in der Abfrage, erwartet 3: %s", n, sweep)
	}
}
