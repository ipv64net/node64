package eval

import (
	"testing"
	"time"
)

// Standards fuer Swap und Speicherdruck (#327): der Fuellstand allein ist nicht mehr kritisch, es zaehlt die
// Aktivitaet (Einlagern) bzw. der Speicherdruck.

// Swap zu 98 % belegt ist eine Warnung (nach 5 Minuten), auch dauerhaft nie kritisch.
func TestSwapUsedOnlyWarns(t *testing.T) {
	var tr Tracker
	e := eff(KindSwapUsed, nil)
	if w, c, _, _ := e.Levels(); w.Off || w.V != 80 || !c.Off {
		t.Fatalf("Standard: %v %v", w, c)
	}
	runSteps(t, e, &tr, []step{
		{0, 79, OK, "unter der Warnschwelle", false},
		{1, 98, OK, "Dauer laeuft", false},
		{5, 98, OK, "4 Minuten darueber", false},
		{6, 98, Warn, "5 Minuten darueber: Warnung, nicht kritisch", false},
		{600, 100, Warn, "auch nach Stunden und bei 100 % nur Warnung", false},
		{601, 50, OK, "wieder frei", false},
	})
	// eine am Host gesetzte kritische Schwelle gilt weiter
	tr = Tracker{}
	runSteps(t, eff(KindSwapUsed, &Rule{Crit: L(90)}), &tr, []step{
		{0, 98, OK, "Dauer laeuft", false},
		{5, 98, Crit, "eigene Schwelle Kritisch", false},
	})
}

// Einlagern ueber der Schwelle wird erst nach 10 Minuten Warnung bzw. kritisch; ein kurzer Schub meldet nichts.
func TestSwapInAfterDuration(t *testing.T) {
	e := eff(KindSwapIn, nil)
	if time.Duration(e.For) != 10*time.Minute {
		t.Fatalf("Dauer: %v", time.Duration(e.For))
	}
	var tr Tracker
	runSteps(t, e, &tr, []step{
		{0, 0, OK, "ruhig", false},
		{1, 120, OK, "ueber der Schwelle, Dauer laeuft", false},
		{10, 120, OK, "9 Minuten darueber", false},
		{11, 120, Warn, "10 Minuten darueber: Warnung", false},
		{12, 800, Warn, "ueber Kritisch, Dauer laeuft", false},
		{21, 800, Warn, "9 Minuten ueber Kritisch", false},
		{22, 800, Crit, "10 Minuten ueber Kritisch", false},
		{23, 0, OK, "Ruhe", false},
	})
	tr = Tracker{}
	runSteps(t, e, &tr, []step{
		{0, 0, OK, "ruhig", false},
		{1, 5000, OK, "kurzer Schub", false},
		{5, 5000, OK, "Schub haelt 4 Minuten", false},
		{6, 10, OK, "vorbei, keine Meldung", false},
		{30, 10, OK, "bleibt ruhig", false},
	})
}

// Auslagern ist nur Anzeige (keine Schwelle), bis jemand eine setzt; Speicherdruck warnt ab 10 %, kritisch ab 30 %,
// jeweils nach 5 Minuten.
func TestSwapOutAndPressureDefaults(t *testing.T) {
	var tr Tracker
	runSteps(t, eff(KindSwapOut, nil), &tr, []step{
		{0, 100000, OK, "ohne Schwelle", false},
		{60, 100000, OK, "auch dauerhaft", false},
	})
	tr = Tracker{}
	runSteps(t, eff(KindSwapOut, &Rule{Warn: L(1000), For: D(0)}), &tr, []step{
		{0, 2000, Warn, "eigene Schwelle", false},
	})
	tr = Tracker{}
	runSteps(t, eff(KindMemPressure, nil), &tr, []step{
		{0, 9.9, OK, "unter der Schwelle", false},
		{1, 12, OK, "Dauer laeuft", false},
		{6, 12, Warn, "5 Minuten ueber 10 %", false},
		{7, 35, Warn, "ueber Kritisch, Dauer laeuft", false},
		{12, 35, Crit, "5 Minuten ueber 30 %", false},
		{13, 9, Warn, "Hysterese: unter 28 % nicht mehr kritisch, ueber 8 % noch Warnung", false},
		{14, 7.9, OK, "unter 8 %", false},
	})
}
