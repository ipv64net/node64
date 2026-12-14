package cdn64

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// Nachstellung Review-Fund 1: eine dauerhaft nicht ladbare Liste (404) darf den kurzen Takt nicht endlos ausloesen.
func TestBlocklistPermanentFailureBounded(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	var gets atomic.Int64
	lists := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ipv64_blocklist_all.txt" {
			gets.Add(1)
		}
		http.Error(w, "<html>404</html>", http.StatusNotFound)
	}))
	defer lists.Close()
	e.m.bl.base = lists.URL + "/"
	e.m.bl.retry = []time.Duration{10 * time.Millisecond, 10 * time.Millisecond, 10 * time.Millisecond}
	e.m.SetDataDir(t.TempDir())
	e.enable(t)
	if err := e.m.blSave(ctx, []string{"all"}, ""); err != nil {
		t.Fatal(err)
	}
	time.Sleep(700 * time.Millisecond)
	n := gets.Load()
	time.Sleep(500 * time.Millisecond)
	t.Logf("Abrufe der dauerhaft fehlenden Liste: %d nach 0,7 s, %d nach 1,2 s", n, gets.Load())
	if n > 6 || gets.Load() != n {
		t.Fatalf("kurzer Takt laeuft endlos weiter: %d, dann %d Abrufe (erwartet: erster Abruf plus hoechstens die Stufen, danach Ruhe)", n, gets.Load())
	}
}

// Nachstellung Review-Fund 4: bei 429 gilt Retry-After, der kurze Takt fragt vorher nicht erneut.
func TestBlocklistRetryAfterHonored(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	var gets atomic.Int64
	lists := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ipv64_blocklist_all.txt" {
			http.Error(w, "<html>404</html>", http.StatusNotFound)
			return
		}
		gets.Add(1)
		w.Header().Set("Retry-After", "2")
		http.Error(w, "slow down", http.StatusTooManyRequests)
	}))
	defer lists.Close()
	e.m.bl.base = lists.URL + "/"
	e.m.bl.retry = []time.Duration{10 * time.Millisecond, 10 * time.Millisecond, 10 * time.Millisecond, 10 * time.Millisecond, 10 * time.Millisecond, 10 * time.Millisecond}
	e.m.SetDataDir(t.TempDir())
	e.enable(t)
	if err := e.m.blSave(ctx, []string{"all"}, ""); err != nil {
		t.Fatal(err)
	}
	time.Sleep(800 * time.Millisecond)
	t.Logf("Abrufe innerhalb von 0,8 s trotz Retry-After: 2 -> %d", gets.Load())
	if n := gets.Load(); n > 2 {
		t.Fatalf("Retry-After missachtet: %d Abrufe in 0,8 s (erwartet hoechstens der erste und einer durch das Speichern)", n)
	}
}
