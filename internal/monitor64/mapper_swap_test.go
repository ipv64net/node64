package monitor64

import (
	"encoding/json"
	"testing"

	"github.com/ipv64net/node64/internal/m64proto"
	"github.com/ipv64net/node64/internal/monitor64/eval"
)

// Swap-Aktivitaet und Speicherdruck (#327): Messwerte der Dienste Swap und RAM aus dem Bericht.

func metricOfSvc(s *Service, name string) *Metric {
	if s == nil {
		return nil
	}
	for i := range s.Metrics {
		if s.Metrics[i].Name == name {
			return &s.Metrics[i]
		}
	}
	return nil
}

func memReport(t int64, in, out *uint64, some, full *float64) *m64proto.Report {
	return &m64proto.Report{Time: t, Mem: &m64proto.Mem{Total: 1000, Available: 250, SwapTotal: 100, SwapFree: 50,
		SwapIn: in, SwapOut: out, PressureSome: some, PressureFull: full}}
}

// Rate aus zwei Berichten: Seiten je Sekunde am Dienst Swap, jede mit eigener Regel-Art; Speicherdruck am Dienst RAM.
func TestMapSwapActivityAndPressure(t *testing.T) {
	prev := memReport(1_000_000, u64(1000), u64(50_000), f64(0), f64(0))
	cur := memReport(1_060_000, u64(7000), u64(53_000), f64(12.345), f64(1.5)) // 60 s spaeter
	out := MapReport(prev, cur)
	swap, mem := svcBy(out, "swap"), svcBy(out, "mem")
	if swap == nil || mem == nil || len(out) != 2 {
		t.Fatalf("Dienste: %+v", out)
	}
	if swap.Metrics[0].Name != "used" || swap.Metrics[0].Rule != RuleSwap || mem.Metrics[0].Name != "used" || mem.Metrics[0].Rule != RuleMem {
		t.Fatalf("erste Messgroesse bleibt der Fuellstand: %+v %+v", swap.Metrics, mem.Metrics)
	}
	if m := metricOfSvc(swap, "swapin"); m == nil || m.Value != 100 || m.Unit != "pages/s" || m.Rule != eval.KindSwapIn { // 6000 Seiten in 60 s
		t.Fatalf("swapin: %+v", m)
	}
	if m := metricOfSvc(swap, "swapout"); m == nil || m.Value != 50 || m.Unit != "pages/s" || m.Rule != eval.KindSwapOut {
		t.Fatalf("swapout: %+v", m)
	}
	if m := metricOfSvc(mem, "pressure"); m == nil || m.Value != 12.35 || m.Unit != "%" || m.Rule != eval.KindMemPressure {
		t.Fatalf("pressure: %+v", m)
	}
	if m := metricOfSvc(mem, "pressure_full"); m == nil || m.Value != 1.5 || m.Unit != "%" || m.Rule != "" { // nur Anzeige
		t.Fatalf("pressure_full: %+v", m)
	}
	// keine Aktivitaet ist der Wert 0, kein fehlender Wert
	out = MapReport(cur, memReport(1_120_000, u64(7000), u64(53_000), f64(0), f64(0)))
	if m := metricOfSvc(svcBy(out, "swap"), "swapin"); m == nil || m.Value != 0 {
		t.Fatalf("swapin 0: %+v", m)
	}
	// Werte ausserhalb 0-100 von einem fremden Agent werden begrenzt
	out = MapReport(nil, memReport(1, nil, nil, f64(250), f64(-3)))
	if m := metricOfSvc(svcBy(out, "mem"), "pressure"); m == nil || m.Value != 100 {
		t.Fatalf("pressure begrenzt: %+v", m)
	}
	if m := metricOfSvc(svcBy(out, "mem"), "pressure_full"); m == nil || m.Value != 0 {
		t.Fatalf("pressure_full begrenzt: %+v", m)
	}
}

// Erster Bericht, Zaehler-Ruecksprung (Neustart) und gleiche Zeit ergeben keinen Wert statt eines Ausreissers; der
// Speicherdruck ist ein fertiger Wert und kommt sofort.
func TestMapSwapActivityFirstAndReset(t *testing.T) {
	cur := memReport(1_060_000, u64(500), u64(800), f64(3), f64(1))
	none := func(label string, out []Service) {
		t.Helper()
		swap := svcBy(out, "swap")
		if swap == nil || len(swap.Metrics) != 1 || swap.Metrics[0].Name != "used" {
			t.Fatalf("%s: %+v", label, swap)
		}
	}
	out := MapReport(nil, cur)
	none("erster Bericht", out)
	if m := metricOfSvc(svcBy(out, "mem"), "pressure"); m == nil || m.Value != 3 {
		t.Fatalf("pressure im ersten Bericht: %+v", m)
	}
	none("Neustart", MapReport(memReport(1_000_000, u64(900_000), u64(900_000), nil, nil), cur))
	none("gleiche Zeit", MapReport(memReport(1_060_000, u64(1), u64(1), nil, nil), cur))
	none("Uhr rueckwaerts", MapReport(memReport(2_000_000, u64(1), u64(1), nil, nil), cur))
	none("voriger Bericht ohne Mem", MapReport(&m64proto.Report{Time: 1_000_000}, cur))
	none("voriger Bericht ohne Zaehler (Agent gerade aktualisiert)", MapReport(memReport(1_000_000, nil, nil, nil, nil), cur))
	// nur ein Zaehler springt zurueck: der andere liefert weiter
	out = MapReport(memReport(1_000_000, u64(900_000), u64(200), nil, nil), cur)
	swap := svcBy(out, "swap")
	if metricOfSvc(swap, "swapin") != nil {
		t.Fatalf("swapin nach Ruecksprung: %+v", swap.Metrics)
	}
	if m := metricOfSvc(swap, "swapout"); m == nil || m.Value != 10 {
		t.Fatalf("swapout: %+v", m)
	}
	// ohne Swap gibt es den Dienst nicht, auch mit Zaehlern
	r := memReport(1_060_000, u64(5), u64(5), nil, nil)
	r.Mem.SwapTotal, r.Mem.SwapFree = 0, 0
	if svcBy(MapReport(memReport(1_000_000, u64(1), u64(1), nil, nil), r), "swap") != nil {
		t.Fatal("Dienst Swap ohne Swap")
	}
}

// Bericht eines aelteren Agents (0.1.12, ohne die Felder) mit neuer Node: dieselben Dienste und Werte wie bisher,
// keine neuen Messgroessen, nichts zu bewerten. Und umgekehrt: der Bericht eines neuen Agents ist fuer eine aeltere
// Node gueltiges JSON mit zusaetzlichen Feldern (encoding/json ohne DisallowUnknownFields).
func TestMapOldAgentReport(t *testing.T) {
	parse := func(ts string) *m64proto.Report {
		t.Helper()
		var r m64proto.Report
		if err := json.Unmarshal([]byte(`{"v":1,"t":`+ts+`,"mem":{"total":8000,"avail":2000,"swap_total":1000,"swap_free":20}}`), &r); err != nil {
			t.Fatal(err)
		}
		return &r
	}
	prev, cur := parse("1000000"), parse("1060000")
	if m := cur.Mem; m.SwapIn != nil || m.SwapOut != nil || m.PressureSome != nil || m.PressureFull != nil {
		t.Fatalf("alter Bericht: %+v", m)
	}
	out := MapReport(prev, cur)
	swap, mem := svcBy(out, "swap"), svcBy(out, "mem")
	if len(out) != 2 || swap == nil || mem == nil {
		t.Fatalf("Dienste: %+v", out)
	}
	if len(swap.Metrics) != 1 || swap.Metrics[0].Name != "used" || swap.Metrics[0].Value != 98 || swap.Metrics[0].Rule != RuleSwap {
		t.Fatalf("swap: %+v", swap.Metrics)
	}
	if len(mem.Metrics) != 2 || mem.Metrics[0].Name != "used" || mem.Metrics[1].Name != "avail" {
		t.Fatalf("mem: %+v", mem.Metrics)
	}
	for _, s := range out {
		for _, m := range s.Metrics {
			if m.Rule == eval.KindSwapIn || m.Rule == eval.KindSwapOut || m.Rule == eval.KindMemPressure {
				t.Fatalf("neue Regel-Art ohne Werte: %+v", m)
			}
		}
		if len(s.Facts) != 0 {
			t.Fatalf("Facts: %+v", s.Facts)
		}
	}
	// neuer Agent -> aeltere Node: Struktur ohne die neuen Felder liest den Bericht weiter
	b, err := json.Marshal(memReport(5, u64(1), u64(2), f64(3), f64(4)))
	if err != nil {
		t.Fatal(err)
	}
	var old struct {
		V   int `json:"v"`
		Mem *struct {
			Total     uint64 `json:"total"`
			Available uint64 `json:"avail"`
			SwapTotal uint64 `json:"swap_total"`
			SwapFree  uint64 `json:"swap_free"`
		} `json:"mem"`
	}
	if err := json.Unmarshal(b, &old); err != nil || old.Mem == nil || old.Mem.Total != 1000 || old.Mem.SwapFree != 50 {
		t.Fatalf("aeltere Node: %v %+v", err, old.Mem)
	}
}

// Die neuen Arten sind in der Oberflaeche bekannt (Schwellen-Seite, Dienst-Dialog, API): Zeile in ruleKinds, Standard
// in der Tabelle, Texte in beiden Sprachen; die Einheit Seiten/s ist uebersetzt.
func TestSwapKindsKnown(t *testing.T) {
	std := eval.Defaults()
	for kind, unit := range map[string]string{eval.KindSwapIn: unitPages, eval.KindSwapOut: unitPages, eval.KindMemPressure: "%"} {
		rk, ok := ruleKindOf(kind)
		if !ok || rk.Group != "system" || rk.Unit != unit || rk.State || !rk.Hint {
			t.Errorf("%s: %+v %v", kind, rk, ok)
		}
		if _, ok := std[kind]; !ok {
			t.Errorf("%s fehlt in der Standard-Tabelle", kind)
		}
	}
	if unitKey(unitPages) != "monitor64.unit.pages_s" || unitKey("days") != "monitor64.unit.days" || unitKey("min") != "monitor64.unit.min" || unitKey("%") != "" {
		t.Fatal("unitKey")
	}
	if promUnit(unitPages) != "pages_per_second" || unitOf("swap", "swapin") != unitPages || unitOf("swap", "swapout") != unitPages ||
		unitOf("mem", "pressure") != "%" || unitOf("mem", "pressure_full") != "%" || unitOf("if", "in") != "Mbit/s" {
		t.Fatal("Einheiten")
	}
}
