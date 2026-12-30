package monitor64

import (
	"testing"

	"github.com/ipv64net/node64/internal/m64proto"
)

// Zaehler eines Containers (m64linux.containerCPU, Forum 5454): Leerlauf ist Gesamtzeit minus Verbrauch. Bei voller
// Last kann er durch Rundung minimal zuruecklaufen - das ist volle Last und keine Luecke in der Messung.
func TestMapCPUContainer(t *testing.T) {
	util := func(prev, cur *m64proto.CPU) (float64, bool) {
		s, ok := mapCPU(prev, cur)
		if !ok {
			t.Fatal("kein Dienst")
		}
		for _, m := range s.Metrics {
			if m.Name == "util" {
				return m.Value, true
			}
		}
		return 0, false
	}
	prev := &m64proto.CPU{Cores: 2, User: 2000, System: 1000, Idle: 197000}
	// 60 s spaeter, 2 Kerne: 60 s verbraucht = halbe Last
	if v, ok := util(prev, &m64proto.CPU{Cores: 2, User: 6000, System: 3000, Idle: 203000}); !ok || v != 50 {
		t.Errorf("halbe Last: %v %v", v, ok)
	}
	// volle Last: Verbrauch 120,02 s in 120 s Kernzeit, der Leerlauf laeuft um 2 zurueck
	if v, ok := util(prev, &m64proto.CPU{Cores: 2, User: 12000, System: 3002, Idle: 196998}); !ok || v != 100 {
		t.Errorf("volle Last: %v %v", v, ok)
	}
	// Leerlauf laeuft deutlich zurueck (kein Rundungsfehler): keine Rate
	if v, ok := util(prev, &m64proto.CPU{Cores: 2, User: 12000, System: 6000, Idle: 190000}); ok {
		t.Errorf("Leerlauf weit zurueck: %v", v)
	}
	// Neustart: alle Zaehler fangen neu an
	if v, ok := util(prev, &m64proto.CPU{Cores: 2, User: 10, System: 5, Idle: 1000}); ok {
		t.Errorf("Neustart: %v", v)
	}
}
