package vpn64

import (
	"context"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/module"
)

// TestCardCloud: die Dashboard-Karte zeigt Cloud-Verbindung, CloudRouter samt Verkehr und die Gesamtsumme; der Punkt im
// Menue steht nur da, solange an dieser Node etwas verbunden ist.
func TestCardCloud(t *testing.T) {
	c := cloudModule(t)
	m := c.m
	eng := m.eng.(*fakeEngine)
	c.srv.Fast(0)
	var shift atomic.Int64 // die Uhr laeuft weiter und laesst sich vorstellen
	m.now = func() time.Time { return time.Now().Add(time.Duration(shift.Load())) }
	m.running = false
	ctx := context.Background()
	stat := func(key string) (module.CardStat, bool) {
		t.Helper()
		card, err := m.Card(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range card.Stats {
			if s.LabelKey == key {
				return s, true
			}
		}
		return module.CardStat{}, false
	}

	m.cstate = nil
	m.cpeek.Store(true) // keine Abfrage im Hintergrund: noch nichts gelesen
	if s, ok := stat("vpn64.card.routers"); !ok || s.Text != "–" {
		t.Fatalf("CloudRouter vor dem ersten Lesen: %+v", s)
	}
	m.cpeek.Store(false)
	m.Cloud(ctx, true)
	if s, ok := stat("vpn64.card.routers"); !ok || s.Text != "" || s.Value != 0 {
		t.Fatalf("ohne CloudRouter: %+v", s)
	}
	if s, ok := stat("vpn64.card.uplink"); !ok || s.TextKey != "vpn64.card.uplink_off" || s.Class != "" {
		t.Fatalf("ohne Cloud-Verbindung: %+v", s)
	}
	if got := m.NavState(); got != "" {
		t.Fatalf("Punkt ohne Verbindung: %q", got)
	}

	w := newWeb(t, m)
	w.post("/vpn64/cloud/uplink", url.Values{"gateway": {""}, "name": {"Zuhause"}})
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(3 * time.Millisecond) {
		if j, ok, _ := m.st.NextJob(ctx); !ok {
			break
		} else if time.Now().After(end) {
			t.Fatalf("Auftrag wird nicht fertig: %+v", j)
		}
	}
	m.Cloud(ctx, true)
	m.cmu.Lock()
	cp := *m.cstate
	cp.Account.TrafficUsedGB, cp.Account.TrafficLimitGB, cp.At = 25, 100, m.now()
	m.cstate = &cp
	m.cmu.Unlock()
	if s, _ := stat("vpn64.card.uplink"); s.TextKey != "vpn64.card.uplink_off" || s.Class != "text-danger" {
		t.Fatalf("eingerichtet, nicht verbunden: %+v", s)
	}
	if s, _ := stat("vpn64.card.routers"); s.Value != 1 {
		t.Fatalf("CloudRouter: %+v", s)
	}
	if s, _ := stat("vpn64.card.traffic"); s.Value != 25<<30 || s.Max != 100<<30 || !s.Bar || s.BarPct != 25 || s.BarClass != "bg-success" {
		t.Fatalf("Verkehr der CloudRouter: %+v", s)
	}

	up, _, _ := m.Uplink(ctx)
	set := func(hs time.Time) {
		eng.mu.Lock()
		eng.stats = map[string]map[string]PeerStat{UplinkIface: {up.Conf.PeerKey: {LastHandshake: hs, Rx: 2048, Tx: 4096}}}
		eng.mu.Unlock()
	}
	set(m.now())
	shift.Add(int64(navEvery)) // die Merkzeit des Punkts ist um
	if got := m.NavState(); got != module.NavOn {
		t.Fatalf("Punkt mit Verbindung: %q", got)
	}
	if s, _ := stat("vpn64.card.uplink"); s.TextKey != "vpn64.card.uplink_on" || s.Class != "text-success" {
		t.Fatalf("verbunden: %+v", s)
	}
	rx, _ := stat("vpn64.stats.total_rx")
	tx, _ := stat("vpn64.stats.total_tx")
	if rx.Value != 2048 || tx.Value != 4096 || !rx.Bytes {
		t.Fatalf("Gesamtsumme: %+v %+v", rx, tx)
	}
	shift.Add(int64(10 * time.Minute)) // kein Handshake mehr
	if got := m.NavState(); got != "" {
		t.Fatalf("Punkt nach dem Abbruch: %q", got)
	}

	// ohne ipv64-Key und ohne Cloud-Verbindung: keine Zeilen dazu
	p, _ := testModule(t)
	card, err := p.Card(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range card.Stats {
		if s.LabelKey == "vpn64.card.uplink" || s.LabelKey == "vpn64.card.routers" || s.LabelKey == "vpn64.card.clients" {
			t.Fatalf("Zeile ohne Anlass: %+v", s)
		}
	}
}
