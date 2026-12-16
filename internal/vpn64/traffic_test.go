package vpn64

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// put setzt die Zaehler eines Peers im nachgebauten Kernel (rx < 0 = der Peer ist weg).
func (f *fakeEngine) put(iface, peer string, rx, tx int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	next := map[string]map[string]PeerStat{} // neue Karten: wer die alten gelesen hat, behaelt seinen Stand
	for i, ps := range f.stats {
		next[i] = map[string]PeerStat{}
		for k, v := range ps {
			next[i][k] = v
		}
	}
	if next[iface] == nil {
		next[iface] = map[string]PeerStat{}
	}
	if delete(next[iface], peer); rx >= 0 {
		next[iface][peer] = PeerStat{Rx: rx, Tx: tx, LastHandshake: time.Now()}
	}
	f.stats = next
}

// TestTrafficTotals: Die Summen wachsen mit den Zaehlern des Kernels und sinken nie - nicht beim Neuanfang eines Peers,
// nicht beim Neustart von Node64, nicht beim Loeschen.
func TestTrafficTotals(t *testing.T) {
	m, eng := testModule(t)
	ctx := context.Background()
	srv, err := m.SaveServer(ctx, func() Server { s, _ := m.Suggest(ctx); s.Name = "Familie"; return s }())
	if err != nil {
		t.Fatal(err)
	}
	handy, _ := m.AddDevice(ctx, Device{Server: srv.UID, Name: "Handy", Enabled: true, Access: AccessHome})
	laptop, err := m.AddDevice(ctx, Device{Server: srv.UID, Name: "Laptop", Enabled: true, Access: AccessHome})
	if err != nil {
		t.Fatal(err)
	}
	iface := srv.IfName()
	eng.prune = true
	check := func(what string, hrx, htx, srx, stx int64) {
		t.Helper()
		st, err := m.Status(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range st[0].Devices {
			if d.Device.UID == handy.UID && (d.Total.Rx != hrx || d.Total.Tx != htx) {
				t.Fatalf("%s: Handy %d/%d, erwartet %d/%d", what, d.Total.Rx, d.Total.Tx, hrx, htx)
			}
		}
		if st[0].Total.Rx != srx || st[0].Total.Tx != stx {
			t.Fatalf("%s: Server %d/%d, erwartet %d/%d", what, st[0].Total.Rx, st[0].Total.Tx, srx, stx)
		}
		if tot := m.TrafficTotal(ctx); tot.Rx != srx || tot.Tx != stx {
			t.Fatalf("%s: Gesamtsumme %d/%d, erwartet %d/%d", what, tot.Rx, tot.Tx, srx, stx)
		}
	}
	check("Anfang", 0, 0, 0, 0)
	eng.put(iface, handy.PublicKey, 100, 1000)
	eng.put(iface, laptop.PublicKey, 10, 20)
	check("erster Verkehr", 100, 1000, 110, 1020)
	check("noch einmal gelesen", 100, 1000, 110, 1020)
	eng.put(iface, handy.PublicKey, 150, 1500)
	check("mehr Verkehr", 150, 1500, 160, 1520)

	// Geraet aus: der Abgleich entfernt den Peer. Was seit dem letzten Lesen floss, zaehlt noch mit.
	eng.put(iface, handy.PublicKey, 160, 1600)
	h := handy
	h.Enabled = false
	if _, err := m.UpdateDevice(ctx, h); err != nil {
		t.Fatal(err)
	}
	check("Geraet aus", 160, 1600, 170, 1620)
	// wieder an: der neue Peer hat beim naechsten Lesen schon mehr als zuvor - er zaehlt trotzdem ganz
	h.Enabled = true
	if _, err := m.UpdateDevice(ctx, h); err != nil {
		t.Fatal(err)
	}
	eng.put(iface, handy.PublicKey, 500, 5000)
	check("wieder an", 660, 6600, 670, 6620)
	// Neuanfang, ohne dass der Peer dazwischen fehlte (kleinerer Wert)
	eng.put(iface, handy.PublicKey, 5, 6000)
	check("Neuanfang", 665, 12600, 675, 12620)

	// Neustart von Node64: der Kernel zaehlt weiter, der Zuwachs dazwischen zaehlt genau einmal
	m.mu.Lock()
	m.running, m.cancel = true, func() {}
	m.done, m.jobsDone = make(chan struct{}), make(chan struct{})
	close(m.done)
	close(m.jobsDone)
	m.mu.Unlock()
	if err := m.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	eng.put(iface, handy.PublicKey, 25, 6100)
	m2 := New(m.core, slog.Default(), nil)
	m2.st, m2.eng, m2.prereq, m2.hostNets, m2.running, m2.listen = m.st, eng, m.prereq, m.hostNets, true, nil
	old := m
	m = m2
	m.Sync(ctx)
	check("Neustart", 685, 12700, 695, 12720)
	if since := m.TrafficTotal(ctx).Since; since.IsZero() || since.Unix() != old.TrafficTotal(ctx).Since.Unix() {
		t.Fatalf("seit: %v", since)
	}

	// Geraet geloescht (mit einem letzten Stueck Verkehr): seine Summe bleibt beim Server und in der Gesamtsumme; ebenso der Server
	eng.put(iface, laptop.PublicKey, 12, 25)
	if err := m.DeleteDevice(ctx, laptop.UID); err != nil {
		t.Fatal(err)
	}
	check("Geraet geloescht", 685, 12700, 697, 12725)
	if err := m.DeleteServer(ctx, srv.UID); err != nil {
		t.Fatal(err)
	}
	if tot := m.TrafficTotal(ctx); tot.Rx != 697 || tot.Tx != 12725 {
		t.Fatalf("Server geloescht: %+v", tot)
	}
	rows, err := m.st.Traffic(ctx) // in der Datenbank steht nur noch die Sammelzeile
	if err != nil || len(rows) != 1 || rows[trafGone] == nil || rows[trafGone].Rx != 697 || rows[trafGone].Tx != 12725 {
		t.Fatalf("Datenbank: %v %+v", err, rows)
	}
}

// TestTrafficSaveInterval: nicht bei jedem Abgleich schreiben, nur alle trafEvery.
func TestTrafficSaveInterval(t *testing.T) {
	m, eng := testModule(t)
	ctx := context.Background()
	now := time.Now()
	m.now = func() time.Time { return now }
	srv, _ := m.SaveServer(ctx, func() Server { s, _ := m.Suggest(ctx); s.Name = "Familie"; return s }())
	d, err := m.AddDevice(ctx, Device{Server: srv.UID, Name: "Handy", Enabled: true, Access: AccessHome})
	if err != nil {
		t.Fatal(err)
	}
	stored := func() int64 {
		rows, err := m.st.Traffic(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if r := rows[trafDev(d.UID)]; r != nil {
			return r.Rx
		}
		return -1
	}
	now = now.Add(trafEvery)
	m.Sync(ctx)
	eng.put(srv.IfName(), d.PublicKey, 100, 0)
	now = now.Add(time.Minute)
	m.Sync(ctx)
	if got := stored(); got != 0 {
		t.Fatalf("nach einer Minute schon geschrieben: %d", got)
	}
	now = now.Add(trafEvery)
	m.Sync(ctx)
	if got := stored(); got != 100 {
		t.Fatalf("nach der Frist: %d", got)
	}
}

// TestTrafficParallel: Seiten und Abgleich lesen gleichzeitig, waehrend die Zaehler wachsen - kein aelterer Stand darf
// als Neuanfang gelten und doppelt zaehlen.
func TestTrafficParallel(t *testing.T) {
	m, eng := testModule(t)
	ctx := context.Background()
	srv, _ := m.SaveServer(ctx, func() Server { s, _ := m.Suggest(ctx); s.Name = "Familie"; return s }())
	d, err := m.AddDevice(ctx, Device{Server: srv.UID, Name: "Handy", Enabled: true, Access: AccessHome})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for n := 0; n < 40; n++ {
				if i == 0 {
					m.Sync(ctx)
				} else if _, err := m.Status(ctx); err != nil {
					t.Error(err)
				}
			}
		}(i)
	}
	for n := int64(1); n <= 2000; n++ {
		eng.put(srv.IfName(), d.PublicKey, n*10, n*20)
	}
	wg.Wait()
	if tot := m.TrafficTotal(ctx); tot.Rx != 20000 || tot.Tx != 40000 {
		t.Fatalf("Gesamtsumme: %+v", tot)
	}
}

// TestTrafficCloudAndPages: Die Cloud-Verbindung behaelt ihre Summe ueber Trennen und neu Verbinden; Uebersicht, API und
// Kennzahlen zeigen die Gesamtsumme.
func TestTrafficCloudAndPages(t *testing.T) {
	c := cloudModule(t)
	m := c.m
	eng := m.eng.(*fakeEngine)
	ctx := context.Background()
	connect := func() {
		t.Helper()
		j, err := m.UplinkConnect(ctx, "admin", UplinkInput{NewRouter: "Zuhause", NodeName: "pi"})
		if err != nil {
			t.Fatal(err)
		}
		c.run(3 * time.Second)
		c.job(j.ID, JobDone)
	}
	connect()
	up, _, _ := m.Uplink(ctx)
	eng.put(UplinkIface, up.Conf.PeerKey, 2048, 4096)
	if up, _, _ = m.Uplink(ctx); up.Total.Rx != 2048 || up.Total.Tx != 4096 {
		t.Fatalf("Cloud-Verbindung: %+v", up.Total)
	}
	first := up.Conf.PeerKey
	if _, err := m.UplinkDisconnect(ctx, "admin"); err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	eng.put(UplinkIface, first, -1, 0)
	m.Sync(ctx)
	if tot := m.TrafficTotal(ctx); tot.Rx != 2048 || tot.Tx != 4096 {
		t.Fatalf("nach dem Trennen: %+v", tot)
	}
	connect()
	up, _, _ = m.Uplink(ctx)
	eng.put(UplinkIface, up.Conf.PeerKey, 1024, 1024)
	if up, _, _ = m.Uplink(ctx); up.Total.Rx != 3072 || up.Total.Tx != 5120 || up.Stat.Rx != 1024 {
		t.Fatalf("neu verbunden: %+v %+v", up.Total, up.Stat)
	}

	m.running = false
	w := newWeb(t, m)
	body := w.page("/vpn64", `id="vpn64-total-rx"`, `id="vpn64-total-tx"`, "Empfangen gesamt", "Gesendet gesamt", "3,0 KB", "5,0 KB", "seit ", "zählt in beiden")
	if strings.Contains(body, "Geräte verbunden") {
		t.Fatal("Karten der VPN-Server ohne VPN-Server")
	}
	if code, b := w.json("GET", "/api/vpn64/status", ""); code != http.StatusOK || !strings.Contains(b, `"rx_total_bytes":3072`) || !strings.Contains(b, `"since":"`) {
		t.Fatalf("API: %d %s", code, b)
	}
	if code, b := w.json("GET", "/api/vpn64/uplink", ""); code != http.StatusOK || !strings.Contains(b, `"rx_bytes":1024`) || !strings.Contains(b, `"tx_total_bytes":5120`) {
		t.Fatalf("API Cloud-Verbindung: %d %s", code, b)
	}
}
