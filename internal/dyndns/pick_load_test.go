package dyndns

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/ipv64api"
)

// pickPortal ist fakeIPv64 mit zwei Schaltern: include=records (neues Portal) und "zu viele Anfragen" bei den
// ersten Abrufen je Domain. Gezaehlt werden die Abrufe je Domain.
type pickPortal struct {
	srv        *httptest.Server
	perDomain  atomic.Int64 // Abrufe von /domains/{name}/records
	include    bool         // Portal kennt include=records
	limitFirst int64        // so viele Abrufe je Domain mit 429 ablehnen
	retryAfter string       // Retry-After dazu
}

func newPickPortal(t *testing.T) *pickPortal {
	t.Helper()
	base := fakeIPv64(t)
	t.Cleanup(base.Close)
	inner := base.Config.Handler
	fetch := func(r *http.Request, path string, out any) {
		rec := httptest.NewRecorder()
		q := r.Clone(r.Context())
		q.URL.Path, q.URL.RawQuery = path, ""
		inner.ServeHTTP(rec, q)
		env := struct {
			Data json.RawMessage `json:"data"`
		}{}
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Errorf("fake %s: %v", path, err)
			return
		}
		_ = json.Unmarshal(env.Data, out)
	}
	p := &pickPortal{}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/records") {
			n := p.perDomain.Add(1)
			if n <= p.limitFirst {
				w.Header().Set("Content-Type", "application/problem+json")
				w.Header().Set("Retry-After", p.retryAfter)
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = io.WriteString(w, `{"status":429,"code":"rate_limited","detail":"Too many requests (account). Retry in 1 seconds."}`)
				return
			}
		}
		if r.URL.Path == "/domains" && p.include && r.URL.Query().Get("include") == "records" && r.Header.Get("Authorization") == "Bearer "+testKey {
			var doms []map[string]any
			fetch(r, "/domains", &doms)
			for _, d := range doms {
				recs := []map[string]any{} // wie das Portal: leere Liste statt null
				if d["active"] == true {
					fetch(r, "/domains/"+d["name"].(string)+"/records", &recs)
				}
				d["records"] = recs
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": doms})
			return
		}
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *pickPortal) module(t *testing.T) *Module {
	t.Helper()
	m, core := newTargetModule(t, false)
	m.SetKey(ipv64api.NewKey(core, nil, ipv64api.NewClient(p.srv.URL, "test"), slog.New(slog.NewTextHandler(io.Discard, nil))))
	if err := core.SetSetting(context.Background(), ipv64api.SetKey, testKey); err != nil {
		t.Fatal(err)
	}
	return m
}

// pickSummary ist das, was die Auswahl aus einem Namen macht (fuer den Vergleich beider Wege).
func pickSummary(m *Module, names []*pickName) []string {
	var out []string
	for _, p := range names {
		d := m.defaultsFor(p)
		out = append(out, strings.Join([]string{p.FQDN, strings.Join(p.A, ","), strings.Join(p.AAAA, ","), d.Token, d.Mode4, d.Mode6, p.Blocked}, "|"))
	}
	sort.Strings(out)
	return out
}

// Ein Account mit vielen Domains lief beim Oeffnen von "Ziel hinzufuegen" in die Anfragegrenze der API (429), weil
// die Records je Domain einzeln geholt wurden. Mit include=records ist es eine Anfrage - mit gleichem Ergebnis.
func TestAccountNamesOneRequest(t *testing.T) {
	old := newPickPortal(t)
	want, err := old.module(t).accountNames(context.Background(), testKey)
	if err != nil {
		t.Fatal(err)
	}
	if old.perDomain.Load() != 2 { // zwei aktive Domains, je eine Anfrage
		t.Fatalf("aelteres Portal: %d Abrufe je Domain, erwartet 2", old.perDomain.Load())
	}
	neu := newPickPortal(t)
	neu.include = true
	m := neu.module(t)
	got, err := m.accountNames(context.Background(), testKey)
	if err != nil {
		t.Fatal(err)
	}
	if n := neu.perDomain.Load(); n != 0 {
		t.Fatalf("neues Portal: %d Abrufe je Domain, erwartet 0", n)
	}
	if a, b := pickSummary(m, got), pickSummary(m, want); len(a) != 4 || !reflect.DeepEqual(a, b) {
		t.Fatalf("Auswahl weicht ab:\n neu %v\n alt %v", a, b)
	}
}

// Aelteres Portal: Bittet die API um eine kurze Pause, wartet die Auswahl und macht weiter; nennt sie eine lange
// Pause (oder keine), kommt der Fehler sofort zurueck.
func TestAccountNamesPaced(t *testing.T) {
	p := newPickPortal(t)
	p.limitFirst, p.retryAfter = 1, "1"
	start := time.Now()
	names, err := p.module(t).accountNames(context.Background(), testKey)
	if err != nil || len(names) != 4 {
		t.Fatalf("kurze Pause: %d Namen, %v", len(names), err)
	}
	if d := time.Since(start); d < 900*time.Millisecond {
		t.Fatalf("nicht gewartet: %s", d)
	}
	if n := p.perDomain.Load(); n != 3 { // ein abgelehnter Abruf, dann zwei Domains
		t.Fatalf("Abrufe: %d, erwartet 3", n)
	}

	long := newPickPortal(t)
	long.limitFirst, long.retryAfter = 1, "60"
	start = time.Now()
	_, err = long.module(t).accountNames(context.Background(), testKey)
	var ae *ipv64api.APIError
	if !errors.As(err, &ae) || ae.Status != http.StatusTooManyRequests || ae.RetryAfter != time.Minute {
		t.Fatalf("lange Pause: %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("lange Pause abgewartet: %s", d)
	}

	// Frist der Seite geht vor: laeuft sie waehrend der Pause ab, endet die Auswahl mit dem Fehler der API.
	stuck := newPickPortal(t)
	stuck.limitFirst, stuck.retryAfter = 1000, "2"
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	start = time.Now()
	if _, err = stuck.module(t).accountNames(ctx, testKey); !errors.As(err, &ae) || ae.Status != http.StatusTooManyRequests {
		t.Fatalf("Frist: %v", err)
	}
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Fatalf("Frist nicht eingehalten: %s", d)
	}
}
