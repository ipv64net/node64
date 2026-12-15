package monitor64

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ipv64net/node64/internal/metrics"
	"github.com/ipv64net/node64/internal/monitor64/eval"
	"github.com/ipv64net/node64/internal/monitor64/model"
)

// Nach einem Neustart der Node stand bei jedem Host bis zur ersten Runde nichts - bei einem Agent im Push-Betrieb
// mit langem Intervall minutenlang. Jetzt kommt die letzte Ansicht aus dem gespeicherten Laufzeitstand, markiert als
// "Stand vor dem Neustart"; nicht im Prometheus-Export und kein Anlass fuer Agent-Updates.
func TestViewRestoredAfterRestart(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	cpu := svc("cpu", "cpu", model.Metric{Name: "util", Value: 42, Unit: "%", Rule: model.RuleCPU})
	fake := &fakeCol{svcs: []model.Service{cpu}}
	rt := hostWithFake(t, e.m, fake)
	uid := rt.host.UID
	e.m.poll(ctx, rt)
	adoptAll(t, e.m, uid)
	e.m.poll(ctx, rt)
	before := rt.getView()
	if before == nil || before.Restored || len(before.Services) != 1 {
		t.Fatalf("Ausgang: %+v", before)
	}
	rt.dirty = true
	e.m.saveRuntime(ctx, rt, rt.lastMem)

	// "Neustart": Host aus dem Speicher nehmen und aus m64_runtime neu laden. Der Planer laeuft dabei nicht (sonst
	// koennte die erste Runde die gespeicherte Ansicht schon ersetzt haben).
	e.m.removeHost(uid)
	e.m.mu.Lock()
	running := e.m.sched
	e.m.sched = NewScheduler(1)
	e.m.mu.Unlock()
	t.Cleanup(func() { e.m.mu.Lock(); e.m.sched = running; e.m.mu.Unlock() })
	e.m.scheduleHost(ctx, rt.host, nil)

	v := e.m.viewOf(uid)
	if !v.Restored || v.State != before.State || !v.Checked.Equal(before.Checked) || v.Host == nil || v.Host.UID != uid {
		t.Fatalf("Ansicht nach dem Neustart: %+v", v)
	}
	if len(v.Services) != 1 || len(v.Services[0].Metrics) != 1 || v.Services[0].Metrics[0].Value != 42 {
		t.Fatalf("Werte nach dem Neustart: %+v", v.Services)
	}

	var d struct {
		Checked  string `json:"checked"`
		Restored bool   `json:"restored"`
		State    string `json:"state"`
		Services []struct {
			Key     string `json:"key"`
			Metrics []struct {
				Value float64 `json:"value"`
			} `json:"metrics"`
		} `json:"services"`
	}
	w := e.do("GET", "/api/monitor64/hosts/"+uid, nil)
	if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if !d.Restored || d.Checked == "" || d.State != "ok" || len(d.Services) != 1 || len(d.Services[0].Metrics) != 1 || d.Services[0].Metrics[0].Value != 42 {
		t.Fatalf("Host-Seite nach dem Neustart: %s", w.Body.String())
	}

	mw := metrics.New()
	e.m.Metrics(ctx, mw)
	var b bytes.Buffer
	_, _ = mw.WriteTo(&b)
	if strings.Contains(b.String(), "node64_monitor_value{") {
		t.Fatal("Werte vor dem Neustart duerfen nicht als aktuell exportiert werden")
	}

	// erste Runde nach dem Start: wieder aktuelle Ansicht
	e.m.rtMu.Lock()
	rt2 := e.m.rts[uid]
	e.m.rtMu.Unlock()
	rt2.accs = []*accRT{{row: &Access{UID: "acc1", HostUID: uid, Type: "pve", Enabled: true}, col: fake}}
	e.m.poll(ctx, rt2)
	if v := rt2.getView(); v.Restored || v.State != eval.OK {
		t.Fatalf("nach der ersten Runde: %+v", v)
	}
}
