package monitor64

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/monitor64/eval"
	"github.com/ipv64net/node64/internal/monitor64/model"
)

// Wird eine Platte aus dem Host entfernt (bzw. faellt sie aus und fehlt in der Liste), stand ihr Dienst bisher auf
// "Unbekannt": "Dienst verschwunden" warnte nur, die fehlenden Messwerte (Temperatur, Verschleiss) wurden "Unbekannt"
// und das zaehlt schwerer als eine Warnung. Eine fehlende Platte ist kritisch; andere verschwundene Dienste warnen
// (ebenfalls nicht mehr "Unbekannt").
func TestDiskVanishedIsCritical(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	disk := model.Service{Key: "disk:S1", Name: "Platte sda", Kind: "disk", Default: true, Text: "SMART gut",
		Metrics: []model.Metric{{Name: "temp", Value: 35, Unit: "°C", Rule: model.RuleDiskTemp}, {Name: "wear", Value: 3, Unit: "%", Rule: model.RuleWear}}}
	fs := svc("fs:/data", "fs", model.Metric{Name: "used", Value: 40, Unit: "%", Rule: model.RuleFS})
	cpu := svc("cpu", "cpu", model.Metric{Name: "util", Value: 5, Unit: "%", Rule: model.RuleCPU})
	fake := &fakeCol{svcs: []model.Service{cpu, disk, fs}}
	rt := hostWithFake(t, e.m, fake)
	uid := rt.host.UID
	e.m.poll(ctx, rt)
	adoptAll(t, e.m, uid)
	e.m.poll(ctx, rt)
	view := func(key string) SvcView {
		t.Helper()
		for _, s := range rt.getView().Services {
			if s.Key == key {
				return s
			}
		}
		t.Fatalf("Dienst %s fehlt", key)
		return SvcView{}
	}
	if s := view("disk:S1"); s.State != eval.OK {
		t.Fatalf("Ausgang: %s", s.State)
	}

	// Platte und Dateisystem fehlen, der Zugang antwortet vollstaendig
	fake.set([]model.Service{cpu}, nil)
	for range vanishRounds + 2 {
		ageTrackers(rt, 2*time.Minute)
		e.m.poll(ctx, rt)
	}
	d := view("disk:S1")
	if d.State != eval.Crit || !slices.Contains(d.Firing, eval.KindDiskGone) || !strings.Contains(d.Cause, "vanished") {
		t.Fatalf("Platte fehlt: %s %v %q", d.State, d.Firing, d.Cause)
	}
	if f := view("fs:/data"); f.State != eval.Warn || !slices.Contains(f.Firing, eval.KindServiceGone) {
		t.Fatalf("Dateisystem fehlt: %s %v", f.State, f.Firing)
	}
	if p := e.m.loadOpen(ctx, uid)["disk:S1"]; p == nil || p.State != "crit" {
		t.Fatalf("Problem der Platte: %+v", p)
	}

	// bestaetigen laesst es sich wie "Dienst verschwunden"
	if rec := e.do("PUT", "/api/monitor64/hosts/"+uid+"/service", map[string]any{"key": "disk:S1", "accept": map[string]any{"kind": eval.KindDiskGone, "mode": "change"}}); rec.Code != 200 {
		t.Fatalf("bestaetigen: %d %s", rec.Code, rec.Body)
	}
	e.m.poll(ctx, rt)
	if d := view("disk:S1"); d.State != eval.OK || !slices.Contains(d.Accepted, eval.KindDiskGone) {
		t.Fatalf("bestaetigt: %s %v", d.State, d.Accepted)
	}

	// Platte wieder da: OK, Bestaetigung erledigt; faellt sie erneut aus, meldet sie wieder kritisch
	fake.set([]model.Service{cpu, disk, fs}, nil)
	e.m.poll(ctx, rt)
	if d := view("disk:S1"); d.State != eval.OK || len(d.Accepted) != 0 {
		t.Fatalf("wieder da: %s %v", d.State, d.Accepted)
	}
	fake.set([]model.Service{cpu, fs}, nil)
	for range vanishRounds + 1 {
		ageTrackers(rt, 2*time.Minute)
		e.m.poll(ctx, rt)
	}
	if d := view("disk:S1"); d.State != eval.Crit {
		t.Fatalf("erneut weg: %s", d.State)
	}
}

// Eine bis 0.1.31 als "Dienst verschwunden" bestaetigte Platte meldet nach dem Update nicht ploetzlich kritisch.
func TestDiskVanishedKeepsOldAccept(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	disk := model.Service{Key: "disk:S1", Name: "Platte sda", Kind: "disk", Default: true}
	cpu := svc("cpu", "cpu")
	fake := &fakeCol{svcs: []model.Service{cpu, disk}}
	rt := hostWithFake(t, e.m, fake)
	uid := rt.host.UID
	e.m.poll(ctx, rt)
	adoptAll(t, e.m, uid)
	if _, err := e.m.st.Writer().ExecContext(ctx, `UPDATE m64_services SET host_rule = '{"svc.vanished":{"accepted":true}}' WHERE host_uid = ? AND key = 'disk:S1'`, uid); err != nil {
		t.Fatal(err)
	}
	fake.set([]model.Service{cpu}, nil)
	for range vanishRounds + 2 {
		e.m.poll(ctx, rt)
	}
	if !vanished(t, e.m, uid, "disk:S1") {
		t.Fatal("nicht verschwunden")
	}
	for _, s := range rt.getView().Services {
		if s.Key == "disk:S1" && (s.State != eval.OK || !slices.Contains(s.Accepted, eval.KindDiskGone)) {
			t.Fatalf("alte Bestaetigung: %s %v %v", s.State, s.Accepted, s.Firing)
		}
	}
}
