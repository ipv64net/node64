package cdn64

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// #330: Scheitert das Laden einer eingeschalteten Liste (z. B. weil die Namensaufloesung beim Start noch nicht bereit
// ist), kam der naechste Versuch erst mit dem regulaeren Lauf nach 30 Minuten - bis dahin wurde niemand abgewiesen.
// Jetzt versucht es die Node in kurzen Abstaenden erneut, und die Liste gilt solange als "nicht geladen".
func TestBlocklistRetryAfterFailedLoad(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	var fail atomic.Bool
	var gets atomic.Int64
	fail.Store(true)
	lists := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ipv64_blocklist_all.txt" {
			http.Error(w, "<html>404</html>", http.StatusNotFound)
			return
		}
		gets.Add(1)
		if fail.Load() {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("198.51.100.0/24\n203.0.113.0/24\n"))
	}))
	defer lists.Close()
	e.m.bl.base = lists.URL + "/"
	e.m.bl.retry = slices.Repeat([]time.Duration{20 * time.Millisecond}, 200) // statt 30 s und laenger
	e.m.SetDataDir(t.TempDir())
	e.enable(t)
	if e.m.blPending(ctx) {
		t.Fatal("ohne eingeschaltete Liste steht nichts aus")
	}
	if err := e.m.blSave(ctx, []string{"all"}, ""); err != nil {
		t.Fatal(err)
	}
	wait := func(cond func() bool) bool {
		for i := 0; i < 250 && !cond(); i++ {
			time.Sleep(20 * time.Millisecond)
		}
		return cond()
	}
	// mehrere Versuche ohne den regulaeren Lauf (30 Minuten) und ohne "jetzt aktualisieren"
	if !wait(func() bool { return gets.Load() >= 4 }) {
		t.Fatalf("nach dem Fehlschlag nur %d Versuche - kein erneutes Laden", gets.Load())
	}
	if !e.m.blPending(ctx) {
		t.Fatal("Liste mit Ladefehler und ohne Eintraege muss als nicht geladen gelten")
	}
	var st BlocklistState
	for _, s := range e.m.blStates(ctx) {
		if s.ID == "all" {
			st = s
		}
	}
	if st.Error == "" || st.Entries != 0 {
		t.Fatalf("Stand waehrend des Ausfalls: %+v", st)
	}
	fail.Store(false)
	if !wait(func() bool { return !e.m.blPending(ctx) }) {
		t.Fatal("Liste nach dem Ausfall nicht von selbst geladen")
	}
	for _, s := range e.m.blStates(ctx) {
		if s.ID == "all" && (s.Entries != 2 || s.Error != "") {
			t.Fatalf("Stand nach dem Laden: %+v", s)
		}
	}
	// geladen: keine weiteren Versuche im kurzen Takt
	n := gets.Load()
	time.Sleep(200 * time.Millisecond)
	if d := gets.Load() - n; d > 1 {
		t.Fatalf("nach dem Laden noch %d Abrufe im kurzen Takt", d)
	}
}
