package snmp

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/monitor64/apis"
	"github.com/ipv64net/node64/internal/monitor64/model"
)

// OID-Praefixe, die nur die Abfragen von collectPrinter bzw. collectUPS treffen (nicht die Proben der Profile).
const (
	deafPrinter = ".1.3.6.1.2.1.43.11."
	deafUPS     = upsMIB + ".2."
)

// deafConn: Agent, der auf einzelne Teilbaeume gar nicht antwortet (Zeitueberschreitung); zaehlt die Anfragen dorthin.
type deafConn struct {
	*fakeConn
	deaf   map[string]string // OID-Praefix -> Gruppe
	hits   map[string]int    // Gruppe -> Anfragen ohne Antwort
	onDeaf func()            // bei jeder solchen Anfrage (z. B. Zeitlimit der Runde ablaufen lassen)
}

func (d *deafConn) timeout(oids []string) error {
	for _, o := range oids {
		for pre, group := range d.deaf {
			if strings.HasPrefix(normOID(o), pre) {
				d.hits[group]++
				if d.onDeaf != nil {
					d.onDeaf()
				}
				return errors.New("request timeout (after 1 retries): max retries exceeded")
			}
		}
	}
	return nil
}

func (d *deafConn) get(ctx context.Context, oids []string) ([]pdu, error) {
	if err := d.timeout(oids); err != nil {
		return nil, err
	}
	return d.fakeConn.get(ctx, oids)
}

func (d *deafConn) getNext(ctx context.Context, oids []string) ([]pdu, error) {
	if err := d.timeout(oids); err != nil {
		return nil, err
	}
	return d.fakeConn.getNext(ctx, oids)
}

func (d *deafConn) getBulk(ctx context.Context, oids []string, maxRep uint32) ([]pdu, error) {
	if err := d.timeout(oids); err != nil {
		return nil, err
	}
	return d.fakeConn.getBulk(ctx, oids, maxRep)
}

func newDeafCollector(t *testing.T, m *mib, cfg Config, deaf map[string]string) (*Collector, *deafConn, *time.Time) {
	t.Helper()
	c, fc, now := newTestCollector(t, m, cfg)
	dc := &deafConn{fakeConn: fc, deaf: deaf, hits: map[string]int{}}
	c.dial = func() (conn, error) { return dc, nil }
	return c, dc, now
}

// #320: Ein QNAP antwortet auf Printer- und UPS-MIB gar nicht. Das Profil wird vorher abgefragt und liefert seine
// Werte auch dann, wenn das Zeitlimit der Runde bei der Printer-MIB ablaeuft. Bleiben die beiden in einer laufenden
// Runde ohne Antwort, werden sie einmal gemeldet und dann uebersprungen; nach absentDeaf fragt der Sammler neu.
func TestNoAnswerPrinterUPS(t *testing.T) {
	c, dc, now := newDeafCollector(t, qnapMIB(), Config{}, map[string]string{deafPrinter: "printer", deafUPS: "ups"})
	fresh := func(what string, svcs []model.Service) {
		t.Helper()
		if h1 := svcByKey(t, svcs, "disk:HDD1"); !hasMetric(h1, "temp") || heldMetric(h1, "temp") {
			t.Fatalf("%s: Platte nicht frisch: %+v", what, h1)
		}
		svcByKey(t, svcs, "store:DataVol1")
		svcByKey(t, svcs, "temp:system")
	}
	hits := func(what string, printer, ups int) {
		t.Helper()
		if dc.hits["printer"] != printer || dc.hits["ups"] != ups {
			t.Fatalf("%s: Anfragen %v, erwartet Printer %d, UPS %d", what, dc.hits, printer, ups)
		}
	}

	// Runde 1: das Zeitlimit laeuft bei der Printer-MIB ab - das Profil war schon dran, gemerkt wird nichts
	ctx, cancel := context.WithCancel(t.Context())
	dc.onDeaf = cancel
	svcs, err := c.Collect(ctx)
	cancel()
	fresh("Runde 1", svcs)
	if e := deErr(err); !strings.Contains(e, "Printer-MIB") || !strings.Contains(e, "UPS-MIB") || strings.Contains(e, "Profil") {
		t.Fatalf("Runde 1: %v", err)
	}
	hits("Runde 1", 1, 0)
	dc.onDeaf = nil

	// Runde 2: beide ohne Antwort, die Runde laeuft noch - einmal als Teilfehler, ab jetzt gemerkt
	*now = now.Add(time.Minute)
	svcs, err = c.Collect(t.Context())
	fresh("Runde 2", svcs)
	if e := deErr(err); !strings.Contains(e, "Printer-MIB") || !strings.Contains(e, "UPS-MIB") || strings.Contains(e, "Profil") {
		t.Fatalf("Runde 2: %v", err)
	}
	hits("Runde 2", 2, 1)

	// Runde 3: nicht mehr gefragt, kein Teilfehler
	*now = now.Add(time.Minute)
	svcs, err = c.Collect(t.Context())
	fresh("Runde 3", svcs)
	if err != nil {
		t.Fatalf("Runde 3: %v", err)
	}
	hits("Runde 3", 2, 1)

	// kurz vor Ablauf der Frist noch nicht, danach wieder (ohne neuen Teilfehler) - und dann wieder uebersprungen
	*now = now.Add(absentDeaf - 2*time.Minute)
	if _, err = c.Collect(t.Context()); err != nil {
		t.Fatal(err)
	}
	hits("vor Ablauf", 2, 1)
	*now = now.Add(2 * time.Minute)
	svcs, err = c.Collect(t.Context())
	fresh("nach Ablauf", svcs)
	if err != nil {
		t.Fatalf("Nachpruefung meldet erneut: %v", err)
	}
	hits("nach Ablauf", 3, 2)
	*now = now.Add(time.Minute)
	if _, err = c.Collect(t.Context()); err != nil {
		t.Fatal(err)
	}
	hits("nach der Nachpruefung", 3, 2)

	// antwortet das Geraet wieder (hier: MIBs fehlen), gilt die uebliche Frist
	dc.deaf = nil
	*now = now.Add(absentDeaf)
	if _, err = c.Collect(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !c.isAbsent("printer", now.Add(absentRetry-time.Minute)) || !c.isAbsent("ups", now.Add(absentRetry-time.Minute)) {
		t.Fatalf("fehlende MIBs nicht fuer absentRetry gemerkt: %v", c.absent)
	}
}

// Laeuft das Zeitlimit der Runde ab, waehrend die Gruppe schon eine volle Anfrage lang nicht geantwortet hat, wird sie
// ebenfalls gemerkt (sonst liefe bei einem langsamen Geraet jede Runde wieder bis zum Zeitlimit).
func TestNoAnswerRoundExpired(t *testing.T) {
	c, dc, now := newDeafCollector(t, qnapMIB(), Config{Timeout: 5 * time.Millisecond, Retries: -1}, map[string]string{deafPrinter: "printer"})
	ctx, cancel := context.WithCancel(t.Context())
	dc.onDeaf = func() { time.Sleep(30 * time.Millisecond); cancel() }
	_, err := c.Collect(ctx)
	cancel()
	if !strings.Contains(deErr(err), "Printer-MIB") {
		t.Fatalf("Runde 1: %v", err)
	}
	dc.onDeaf = nil
	*now = now.Add(time.Minute)
	if _, err = c.Collect(t.Context()); err != nil {
		t.Fatalf("Runde 2: %v", err)
	}
	if dc.hits["printer"] != 1 {
		t.Fatalf("Printer-MIB trotzdem neu gefragt: %v", dc.hits)
	}
}

// Eine Gruppe, die schon Werte geliefert hat, wird bei Zeitueberschreitung nicht uebersprungen: Teilfehler in jeder
// Runde und jede Runde ein neuer Versuch (ein Drucker bzw. eine USV darf nicht still verschwinden).
func TestNoAnswerSeenGroup(t *testing.T) {
	for _, tc := range []struct {
		walk, prefix, group, what, key string
	}{
		{"testdata/printer.walk", deafPrinter, "printer", "Printer-MIB", "supply:1.1"},
		{"testdata/ups-mib.walk", deafUPS, "ups", "UPS-MIB", "ups"},
	} {
		c, dc, now := newDeafCollector(t, loadWalk(t, tc.walk), Config{}, nil)
		svcs, err := c.Collect(t.Context())
		if err != nil || !hasKey(svcs, tc.key) {
			t.Fatalf("%s Runde 1: %v", tc.what, err)
		}
		dc.deaf = map[string]string{tc.prefix: tc.group}
		for i := 1; i <= 3; i++ {
			*now = now.Add(time.Minute)
			_, err = c.Collect(t.Context())
			var pe *apis.PartialError
			if !strings.Contains(deErr(err), tc.what) || !errors.As(err, &pe) || !pe.Affects(tc.key) {
				t.Fatalf("%s Runde %d ohne Teilfehler: %v", tc.what, i+1, err)
			}
			if dc.hits[tc.group] != i {
				t.Fatalf("%s Runde %d: nicht neu gefragt (%v)", tc.what, i+1, dc.hits)
			}
		}
		dc.deaf = nil
		*now = now.Add(time.Minute)
		if svcs, err = c.Collect(t.Context()); err != nil || !hasKey(svcs, tc.key) {
			t.Fatalf("%s nach Erholung: %v", tc.what, err)
		}
	}
}
