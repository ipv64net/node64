package monitor64

import (
	"context"
	"testing"

	"github.com/ipv64net/node64/internal/monitor64/eval"
	"github.com/ipv64net/node64/internal/monitor64/model"
)

// PBS: "letztes Backup zu alt" warnt; laeuft das Backup spaeter doch, muss der Dienst von selbst wieder OK werden und
// das Problem schliessen - auch wenn es quittiert bzw. der Zustand bestaetigt war.
func TestBackupOldRecovers(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	old := model.Service{Key: "backup:store/vm/101", Name: "Backup vm/101 (store)", Kind: "backup", Default: true, Text: "letztes Backup vor 40 Std.",
		Metrics: []model.Metric{{Name: "count", Value: 7}, {Name: "age", Value: 40, Unit: "h"}},
		Facts:   []model.Fact{{Code: "backup_old", Text: "letztes Backup vor 40 Std. (Grenze 26 Std.)"}}}
	fresh := old
	fresh.Text, fresh.Facts = "letztes Backup vor 10 Min.", nil
	fresh.Metrics = []model.Metric{{Name: "count", Value: 8}, {Name: "age", Value: 0.2, Unit: "h"}}
	fake := &fakeCol{svcs: []model.Service{fresh}}
	rt := hostWithFake(t, e.m, fake)
	uid := rt.host.UID
	e.m.poll(ctx, rt)
	adoptAll(t, e.m, uid)
	state := func() eval.State { e.m.poll(ctx, rt); return qhState(rt, "backup:store/vm/101") }
	if s := state(); s != eval.OK {
		t.Fatalf("Ausgang: %s", s)
	}
	for _, how := range []string{"", "ack", "accept"} {
		fake.set([]model.Service{old}, nil)
		if s := state(); s != eval.Warn {
			t.Fatalf("%s: zu alt: %s", how, s)
		}
		switch how {
		case "ack":
			if err := e.m.Ack(ctx, uid, "backup:store/vm/101", "weiss ich", SystemActor); err != nil {
				t.Fatal(err)
			}
		case "accept":
			if c := e.do("PUT", "/api/monitor64/hosts/"+uid+"/service", map[string]any{"key": "backup:store/vm/101", "accept": map[string]any{"kind": eval.KindBackupOld, "mode": "change"}}).Code; c != 200 {
				t.Fatalf("accept: %d", c)
			}
			if s := state(); s != eval.OK {
				t.Fatalf("bestaetigt: %s", s)
			}
		}
		fake.set([]model.Service{fresh}, nil)
		if s := state(); s != eval.OK {
			t.Fatalf("%s: Backup gelaufen, Dienst bleibt %s", how, s)
		}
		if open := e.m.loadOpen(ctx, uid); len(open) != 0 {
			t.Fatalf("%s: Problem bleibt offen: %+v", how, open)
		}
	}
}
