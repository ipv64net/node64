package apis

import (
	"context"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/monitor64/model"
)

func metricOf(s model.Service, name string) (float64, bool) {
	for _, m := range s.Metrics {
		if m.Name == name {
			return m.Value, true
		}
	}
	return 0, false
}

// #338: die erste Antwort eines neuen Proxmox-Arbeitsprozesses (cpu und wait genau 0) ist keine Messung.
func TestNodeCPUZero(t *testing.T) {
	for _, c := range []struct {
		cpu, wait num
		want      bool
	}{{0, 0, false}, {0.21, 0, true}, {0, 0.01, true}} {
		var st nodeStatus
		st.CPU, st.Wait, st.CPUInfo.CPUs = c.cpu, c.wait, 4
		s := svcByKey(t, nodeServices(st), "cpu")
		for _, name := range []string{"util", "iowait"} {
			if _, ok := metricOf(s, name); ok != c.want {
				t.Errorf("cpu %v wait %v: %s vorhanden = %v", c.cpu, c.wait, name, ok)
			}
		}
	}
}

// Gaeste: ein einzelner Nullwert faellt weg, der zweite in Folge gilt (Container ohne Last).
func TestGuestCPUZero(t *testing.T) {
	f, cfg := pveFake(t)
	cfg.Node = "pve1"
	clock := &testClock{t: time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)}
	p, err := NewPVE(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p.now = clock.now
	for i, c := range []struct {
		cpu  string
		want bool
	}{{"0", false}, {"0.2", true}, {"0", false}, {"0.3", true}, {"0", false}, {"0", true}, {"0", true}} {
		f.ok("/nodes/pve1/qemu?full=1", `[{"vmid":101,"name":"web01","status":"running","qmpstatus":"running","cpu":`+c.cpu+`,"cpus":2,"maxmem":4294967296,"uptime":100}]`)
		svcs, err := p.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if v, ok := metricOf(svcByKey(t, svcs, "vm:101"), "cpu"); ok != c.want {
			t.Errorf("Runde %d (cpu %s): Wert %v vorhanden = %v", i, c.cpu, v, ok)
		}
		clock.add(time.Minute)
	}
}
