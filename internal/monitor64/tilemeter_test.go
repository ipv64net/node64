package monitor64

import (
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/monitor64/model"
)

// Forum 5349: Fuer die Kachel gewaehlte Dienste ersetzen CPU, RAM und Datentraeger - Prozentwert mit Schwelle zuerst,
// alte Werte nicht; ohne Wahl wie bisher.
func TestTileMeters(t *testing.T) {
	cpu := SvcView{Key: "cpu", Kind: "cpu", Metrics: []MetricView{{Metric: model.Metric{Name: "util", Value: 12, Unit: "%"}}}}
	toner := SvcView{Key: "supply:1", Name: "Toner schwarz", Kind: "supply", Metrics: []MetricView{
		{Metric: model.Metric{Name: "pages", Value: 1200}}, {Metric: model.Metric{Name: "level", Value: 23, Unit: "%", Rule: "printer.supply"}}}}
	if got := hostMeters([]SvcView{cpu, toner}); len(got) != 1 || got[0].Label != "cpu" {
		t.Fatalf("default: %+v", got)
	}
	toner.Tile = true
	got := hostMeters([]SvcView{cpu, toner})
	if len(got) != 1 || got[0].Label != "svc" || got[0].Name != "Toner schwarz" || got[0].Key != "level" || got[0].Value != 23 || got[0].Unit != "%" {
		t.Fatalf("tile: %+v", got)
	}
	toner.Metrics[1].StaleAt = time.Now() // alter Wert: nicht als Balken, aber auch keine Standard-Balken
	if got := hostMeters([]SvcView{cpu, toner}); len(got) != 1 || got[0].Key != "pages" {
		t.Fatalf("stale: %+v", got)
	}
}
