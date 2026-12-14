package monitor64

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/m64proto"
	"github.com/ipv64net/node64/internal/metrics"
	"github.com/ipv64net/node64/internal/monitor64/eval"
)

// Swap-Aktivitaet und Speicherdruck (#327) durch den ganzen Kern: Bericht -> Dienste -> Bewertung -> Dialog und Export.

// ageSince laesst die Dauer aller laufenden Schwellen um d altern (als laege der Wert schon so lange darueber).
func ageSince(rt *hostRT, d time.Duration) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	for _, tr := range rt.Trackers {
		if !tr.WarnSince.IsZero() {
			tr.WarnSince = tr.WarnSince.Add(-d)
		}
		if !tr.CritSince.IsZero() {
			tr.CritSince = tr.CritSince.Add(-d)
		}
	}
}

// mustSvc liefert den Dienst aus dem aktuellen Stand (svcView) oder bricht ab.
func mustSvc(t *testing.T, rt *hostRT, key string) SvcView {
	t.Helper()
	s := svcView(rt, key)
	if s == nil {
		t.Fatalf("Dienst %s fehlt", key)
	}
	return *s
}

func ruleKindsOut(t *testing.T, m *Module, uid, key string) []string {
	t.Helper()
	d, err := m.hostDetail(context.Background(), uid)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range d.Services {
		if s.Key == key {
			var out []string
			for _, r := range s.Rules {
				out = append(out, r.Kind)
			}
			return out
		}
	}
	t.Fatalf("Dienst %s fehlt", key)
	return nil
}

// swapFull laesst einen Host ueber mehrere Runden mit zu 98 % belegtem Swap laufen (lange ueber der Dauer) und liefert
// den Stand danach. activity: der Bericht enthaelt die neuen Felder (Zaehler und Speicherdruck, beide ruhig).
func swapFull(t *testing.T, activity bool) (*testEnv, *hostRT) {
	t.Helper()
	ctx := context.Background()
	e := newEnv(t)
	rep := func(ts int64) []Service {
		mk := func(ts int64) *m64proto.Report {
			if activity {
				return memReport(ts, u64(1000), u64(50_000), f64(0), f64(0))
			}
			return memReport(ts, nil, nil, nil, nil)
		}
		r := mk(ts)
		r.Mem.SwapFree = 2 // 98 % belegt
		return MapReport(mk(ts-60_000), r)
	}
	fake := &fakeCol{svcs: rep(1_000_000)}
	rt := hostWithFake(t, e.m, fake)
	e.m.poll(ctx, rt)
	adoptAll(t, e.m, rt.host.UID)
	e.m.poll(ctx, rt)
	if s := mustSvc(t, rt, "swap"); s.State != eval.OK {
		t.Fatalf("vor der Dauer: %v %+v", s.State, s.Metrics)
	}
	for i := int64(1); i <= 4; i++ { // lange darueber, mehrere Runden
		ageSince(rt, 6*time.Minute)
		fake.set(rep(1_000_000+i*60_000), nil)
		e.m.poll(ctx, rt)
	}
	return e, rt
}

// stdOf: Standard-Stufe der Schwelle, wie sie der Dienst-Dialog fuer diesen Host zeigt.
func stdOf(t *testing.T, m *Module, uid, key, kind string) eval.Rule {
	t.Helper()
	d, err := m.hostDetail(context.Background(), uid)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range d.Services {
		if s.Key == key {
			for _, r := range s.Rules {
				if r.Kind == kind {
					return r.Std
				}
			}
		}
	}
	t.Fatalf("Stufen %s/%s fehlen", key, kind)
	return eval.Rule{}
}

// Quelle ohne Aktivitaetswerte (aelterer Agent, Windows, FreeBSD, SNMP - Bericht ohne die neuen Felder): Swap zu 98 %
// belegt wird wie bisher kritisch. Dort gibt es keinen Ersatz fuer diese Meldung (Review-Fund: sie fiel mit dem
// neuen Standard ersatzlos weg). Keine neuen Regel-Arten am Dienst, nichts wird "Unbekannt".
func TestSwapFullWithoutActivityStaysCritical(t *testing.T) {
	e, rt := swapFull(t, false)
	uid := rt.host.UID
	s := mustSvc(t, rt, "swap")
	if s.State != eval.Crit || len(s.Metrics) != 1 || s.Metrics[0].Name != "used" || s.Metrics[0].Value != 98 || s.Metrics[0].Soft ||
		s.Metrics[0].Status.Threshold.V != 80 || !slices.Equal(s.Firing, []string{eval.KindSwapUsed}) {
		t.Fatalf("98 %% belegt ohne Aktivitaetswerte: %v %+v", s.State, s.Metrics)
	}
	if m := mustSvc(t, rt, "mem"); m.State != eval.OK || len(m.Metrics) != 2 {
		t.Fatalf("mem: %v %+v", m.State, m.Metrics)
	}
	if k := ruleKindsOut(t, e.m, uid, "swap"); !slices.Equal(k, []string{eval.KindSwapUsed}) {
		t.Fatalf("Regel-Arten swap: %v", k)
	}
	if k := ruleKindsOut(t, e.m, uid, "mem"); !slices.Equal(k, []string{eval.KindMemUsed}) {
		t.Fatalf("Regel-Arten mem: %v", k)
	}
	if std := stdOf(t, e.m, uid, "swap", eval.KindSwapUsed); std.Warn == nil || std.Warn.V != 50 || std.Crit == nil || std.Crit.Off || std.Crit.V != 80 {
		t.Fatalf("Standard im Dialog: %+v %+v", std.Warn, std.Crit)
	}
}

// Host mit Aktivitaetswerten (Linux mit Agent ab 0.1.13 oder SSH), Swap zu 98 % belegt, aber ohne Einlagern und ohne
// Speicherdruck: nur Warnung ab 80 %, nie kritisch (#327) - und der Dialog zeigt genau diesen Standard.
func TestSwapFullWithActivityWarnsOnly(t *testing.T) {
	e, rt := swapFull(t, true)
	uid := rt.host.UID
	s := mustSvc(t, rt, "swap")
	if s.State != eval.Warn || s.Metrics[0].Name != "used" || s.Metrics[0].Value != 98 || !s.Metrics[0].Soft ||
		s.Metrics[0].Status.Threshold.V != 80 || !slices.Equal(s.Firing, []string{eval.KindSwapUsed}) {
		t.Fatalf("98 %% belegt mit Aktivitaetswerten: %v %+v", s.State, s.Metrics)
	}
	if std := stdOf(t, e.m, uid, "swap", eval.KindSwapUsed); std.Warn == nil || std.Warn.V != 80 || std.Crit == nil || !std.Crit.Off {
		t.Fatalf("Standard im Dialog: %+v %+v", std.Warn, std.Crit)
	}
}

// Neuer Agent: Einlagern ueber der Schwelle meldet erst nach der Dauer; die Schwelle ist am Dienst einstellbar; die
// Werte stehen im Prometheus-Export.
func TestSwapInEndToEnd(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	in := uint64(0)
	rep := func(ts int64, perSec uint64, psi float64) []Service {
		prev := memReport(ts-60_000, u64(in), u64(10), f64(psi), f64(0))
		in += perSec * 60
		return MapReport(prev, memReport(ts, u64(in), u64(10), f64(psi), f64(0)))
	}
	fake := &fakeCol{svcs: rep(1_000_000, 120, 2)}
	rt := hostWithFake(t, e.m, fake)
	uid := rt.host.UID
	e.m.poll(ctx, rt)
	adoptAll(t, e.m, uid)
	e.m.poll(ctx, rt)
	if k := ruleKindsOut(t, e.m, uid, "swap"); !slices.Equal(k, []string{eval.KindSwapUsed, eval.KindSwapIn, eval.KindSwapOut}) {
		t.Fatalf("Regel-Arten swap: %v", k)
	}
	if k := ruleKindsOut(t, e.m, uid, "mem"); !slices.Equal(k, []string{eval.KindMemUsed, eval.KindMemPressure}) {
		t.Fatalf("Regel-Arten mem: %v", k)
	}
	if s := mustSvc(t, rt, "swap"); s.State != eval.OK {
		t.Fatalf("120 Seiten/s, Dauer laeuft: %v", s.State)
	}
	ageSince(rt, 9*time.Minute)
	fake.set(rep(1_060_000, 120, 2), nil)
	e.m.poll(ctx, rt)
	if s := mustSvc(t, rt, "swap"); s.State != eval.OK {
		t.Fatalf("9 Minuten darueber: %v", s.State)
	}
	ageSince(rt, 2*time.Minute)
	fake.set(rep(1_120_000, 120, 2), nil)
	e.m.poll(ctx, rt)
	s := mustSvc(t, rt, "swap")
	if s.State != eval.Warn || !slices.Equal(s.Firing, []string{eval.KindSwapIn}) {
		t.Fatalf("nach 10 Minuten: %v %v %+v", s.State, s.Firing, s.Metrics)
	}
	if m := mustSvc(t, rt, "mem"); m.State != eval.OK {
		t.Fatalf("mem: %v", m.State)
	}
	// Prometheus-Export: Werte mit Einheit
	w := metrics.New()
	e.m.Metrics(ctx, w)
	var b bytes.Buffer
	_, _ = w.WriteTo(&b)
	for _, want := range []string{`metric="swapin",unit="pages_per_second"`, `metric="swapout",unit="pages_per_second"`, `metric="pressure",unit="percent"`, `metric="pressure_full",unit="percent"`} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("Export ohne %s", want)
		}
	}
	// Schwelle am Dienst (Zahnrad-Dialog): hoehere Warnschwelle nimmt die Warnung zurueck
	base := "/api/monitor64/hosts/" + uid
	if rec := e.do("PUT", base+"/service", map[string]any{"key": "swap", "rules": map[string]any{eval.KindSwapIn: map[string]any{"rule": map[string]any{"warn": 300}}}}); rec.Code != 200 {
		t.Fatalf("Schwelle setzen: %d %s", rec.Code, rec.Body)
	}
	fake.set(rep(1_180_000, 120, 2), nil)
	e.m.poll(ctx, rt)
	if s := mustSvc(t, rt, "swap"); s.State != eval.OK {
		t.Fatalf("eigene Schwelle 300: %v %+v", s.State, s.Metrics)
	}
	// Auslagern hat keine Schwelle, laesst sich aber eine geben; Warnung ueber Kritisch wird wie ueberall abgelehnt
	if rec := e.do("PUT", base+"/service", map[string]any{"key": "swap", "rules": map[string]any{eval.KindSwapOut: map[string]any{"rule": map[string]any{"warn": 1000, "crit": 5000}}}}); rec.Code != 200 {
		t.Fatalf("swap.out: %d %s", rec.Code, rec.Body)
	}
	if rec := e.do("PUT", base+"/service", map[string]any{"key": "mem", "rules": map[string]any{eval.KindMemPressure: map[string]any{"rule": map[string]any{"warn": 50}}}}); rec.Code != 400 {
		t.Fatalf("mem.pressure Warnung ueber Kritisch: %d %s", rec.Code, rec.Body)
	}
	// Standard-Tabelle: die neuen Arten lassen sich speichern
	if rec := e.do("PUT", "/api/monitor64/rules/std", map[string]any{"rules": map[string]any{eval.KindMemPressure: map[string]any{"warn": 20, "crit": 40, "for": 300}}}); rec.Code != 200 || !strings.Contains(rec.Body.String(), eval.KindMemPressure) {
		t.Fatalf("Standard speichern: %d %s", rec.Code, rec.Body)
	}
}
