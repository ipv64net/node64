package ipv64api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// testPacer: eine Uhr, die beim Warten weiterlaeuft.
func testPacer() (*pacer, *time.Time) {
	clock := time.Unix(1_800_000_000, 0)
	p := newPacer()
	p.now = func() time.Time { return clock }
	p.sleep = func(ctx context.Context, d time.Duration) error { clock = clock.Add(d); return ctx.Err() }
	return p, &clock
}

// TestPacer: nie mehr als paceMax Anfragen in einem Fenster, und keine verlorene Zeit darunter.
func TestPacer(t *testing.T) {
	p, clock := testPacer()
	start := *clock
	var at []time.Time
	for i := 0; i < 200; i++ {
		if err := p.wait(context.Background()); err != nil {
			t.Fatal(err)
		}
		at = append(at, *clock)
		*clock = clock.Add(50 * time.Millisecond) // so lange dauert eine Anfrage
	}
	if at[paceMax-1].Sub(start) > 2*time.Second {
		t.Fatalf("die ersten %d warten unnoetig: %s", paceMax, at[paceMax-1].Sub(start))
	}
	for i := paceMax; i < len(at); i++ {
		if d := at[i].Sub(at[i-paceMax]); d < paceWindow {
			t.Fatalf("Anfrage %d: %d in %s", i, paceMax+1, d)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p.blocked(0)
	if err := p.wait(ctx); err == nil {
		t.Fatal("abgebrochen und trotzdem weitergewartet")
	}
}

// TestPacedRequests: nach 429 ohne Angabe wartet der Client und versucht es noch einmal; andere Aufrufe und andere
// Server laufen ohne Bremse.
func TestPacedRequests(t *testing.T) {
	n, reject := 0, 2
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n++; n <= reject {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte("<html><body><h1>429 Too Many Requests</h1></body></html>"))
			return
		}
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	defer srv.Close()
	c := NewClient(srv.URL, "test")
	if c.pace != nil {
		t.Fatal("Bremse bei einem fremden Server")
	}
	if NewClient("", "test").pace == nil {
		t.Fatal("keine Bremse bei ipv64.net")
	}
	ctx := context.Background()
	var clock *time.Time
	c.pace, clock = testPacer()
	start := *clock
	if _, err := c.CloudRouters(ctx, "k"); err != nil || n != 3 || clock.Sub(start) < 2*paceHold {
		t.Fatalf("nach zwei Ablehnungen: %v, %d Anfragen, %s", err, n, clock.Sub(start))
	}
	n, reject = 0, 100
	if _, err := c.CloudRouters(ctx, "k"); !RateLimited(err) || n != paceTries {
		t.Fatalf("dauerhaft abgelehnt: %v nach %d Anfragen", err, n)
	}
	n = 0
	if _, err := c.Domains(ctx, "k"); !RateLimited(err) || n != 1 {
		t.Fatalf("andere Aufrufe: %v nach %d Anfragen", err, n)
	}
}

// TestPacedLongWait: nennt ipv64.net eine laengere Wartezeit (Kontingent der API), kommt die Ablehnung sofort beim
// Aufrufer an - ohne weitere Versuche und ohne die Seite anzuhalten. Eine kurze haelt der Client ein.
func TestPacedLongWait(t *testing.T) {
	n, after := 0, "300"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n++; n == 1 {
			w.Header().Set("Retry-After", after)
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	defer srv.Close()
	c := NewClient(srv.URL, "test")
	var clock *time.Time
	c.pace, clock = testPacer()
	start := *clock
	_, err := c.CloudRouters(context.Background(), "k")
	var e *APIError
	if !errors.As(err, &e) || e.RetryAfter != 5*time.Minute || n != 1 || clock.Sub(start) != 0 {
		t.Fatalf("lange Wartezeit: %v, %d Anfragen, %s", err, n, clock.Sub(start))
	}
	n, after = 0, "10"
	if _, err := c.CloudRouters(context.Background(), "k"); err != nil || n != 2 || clock.Sub(start) < 10*time.Second {
		t.Fatalf("kurze Wartezeit: %v, %d Anfragen, %s", err, n, clock.Sub(start))
	}
}
