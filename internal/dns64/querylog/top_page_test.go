package querylog

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// Forum ToDo #90: Suche nach einer vollstaendigen IP zeigt nur diesen Client, nicht 10.0.2.178 bei 10.0.2.17;
// Teile einer Adresse und Domains bleiben Teilstring-Suche.
func TestRecentSearchExactIP(t *testing.T) {
	s := aggStore(t)
	now := time.Now()
	s.write([]Entry{
		{Time: now, Client: "10.0.2.17", Domain: "a.example", QType: "A", Status: StatusAllowed},
		{Time: now, Client: "10.0.2.178", Domain: "b.example", QType: "A", Status: StatusAllowed},
		{Time: now, Client: "10.0.2.179", Domain: "c.example", QType: "A", Status: StatusAllowed},
	})
	ctx := context.Background()
	rows, total, err := s.Recent(ctx, LogFilter{Search: "10.0.2.17", Limit: 50})
	if err != nil || total != 1 || len(rows) != 1 || rows[0].Client != "10.0.2.17" {
		t.Fatalf("exact ip: %+v total=%d err=%v", rows, total, err)
	}
	if _, total, _ = s.Recent(ctx, LogFilter{Search: "10.0.2.", Limit: 50}); total != 3 {
		t.Fatalf("partial address must stay a substring search: %d", total)
	}
	if _, total, _ = s.Recent(ctx, LogFilter{Search: "b.exam", Limit: 50}); total != 1 {
		t.Fatalf("domain search: %d", total)
	}
}

// TopPage: Seiten, Gesamtzahl, Suche und Sortierung der vollstaendigen Top-Liste (Seite "Alle anzeigen").
func TestTopPage(t *testing.T) {
	s := aggStore(t)
	now := time.Now()
	var b []Entry
	for i := 1; i <= 25; i++ { // d01 1x ... d25 25x
		for j := 0; j < i; j++ {
			b = append(b, Entry{Time: now, Client: "192.168.1.2", Domain: fmt.Sprintf("d%02d.example", i), QType: "A", Status: StatusAllowed})
		}
	}
	s.write(b)
	ctx := context.Background()
	since := now.Add(-time.Hour)
	items, total, err := s.TopPage(ctx, TopFilter{Kind: "allowed", Since: since, Desc: true, Limit: 10, Offset: 10, Total: true})
	if err != nil || total != 25 || len(items) != 10 || items[0].Name != "d15.example" || items[0].Count != 15 {
		t.Fatalf("page 2: %+v total=%d err=%v", items, total, err)
	}
	items, _, _ = s.TopPage(ctx, TopFilter{Kind: "allowed", Since: since, Sort: "name", Limit: 3})
	if len(items) != 3 || items[0].Name != "d01.example" || items[2].Name != "d03.example" {
		t.Fatalf("name asc: %+v", items)
	}
	items, total, _ = s.TopPage(ctx, TopFilter{Kind: "allowed", Since: since, Search: "D2", Desc: true, Limit: 50, Total: true})
	if total != 6 || len(items) != 6 || items[0].Name != "d25.example" { // d20..d25
		t.Fatalf("search: %+v total=%d", items, total)
	}
	if _, _, err := s.TopPage(ctx, TopFilter{Kind: "allowed", Since: since, Sort: "x; DROP TABLE agg_top", Limit: 5}); err != nil {
		t.Fatalf("unknown sort must fall back to count: %v", err)
	}
}
