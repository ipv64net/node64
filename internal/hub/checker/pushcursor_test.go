package checker

import (
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/hub/store"
)

// #309: Ein Heartbeat mit aelterem received_at, der erst nach einem juengeren sichtbar wird, darf nicht verloren
// gehen; schon verarbeitete kommen aus dem ueberlappenden Lesen nicht doppelt.
func TestPushCursorLateRow(t *testing.T) {
	t0 := time.Date(2026, 12, 3, 17, 35, 0, 0, time.UTC)
	row := func(tok string, ms int) store.PushRow {
		at := t0.Add(time.Duration(ms) * time.Millisecond)
		return store.PushRow{Token: tok, Time: at, ReceivedAt: at}
	}
	c := newPushCursor(t0)
	if !c.since().Equal(t0) {
		t.Fatalf("start: %v", c.since())
	}
	// Abruf 1 sieht nur B (1900 ms); A (1850 ms) ist noch nicht gespeichert
	if got := c.take([]store.PushRow{row("B", 1900)}); len(got) != 1 || got[0].Token != "B" {
		t.Fatalf("first poll: %+v", got)
	}
	c.prune()
	if !c.since().Equal(t0) { // nie vor den Start
		t.Fatalf("since before start: %v", c.since())
	}
	// Abruf 2 liest ueberlappend: A kommt jetzt, B nicht noch einmal
	got := c.take([]store.PushRow{row("A", 1850), row("B", 1900)})
	if len(got) != 1 || got[0].Token != "A" {
		t.Fatalf("late row lost or duplicate: %+v", got)
	}
	// derselbe Token mit neuer Messzeit ist ein neuer Heartbeat
	if got := c.take([]store.PushRow{row("A", 301850)}); len(got) != 1 {
		t.Fatalf("next push of the same check: %+v", got)
	}
	// Fenster: 1 Minute hinter dem juengsten; aeltere Merker fallen weg
	if want := t0.Add(301850*time.Millisecond - pushOverlap); !c.since().Equal(want) {
		t.Fatalf("since = %v, want %v", c.since(), want)
	}
	c.prune()
	if len(c.seen) != 1 {
		t.Fatalf("seen not pruned: %d", len(c.seen))
	}
}
