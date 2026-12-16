package ipv64api

import (
	"context"
	"strings"
	"sync"
	"time"
)

// Tempo der Anfragen rund um den Cloud Router. Vor der API steht eine Grenze je Adresse (gemessen: etwa 50 Anfragen in
// 10 Sekunden, danach einige Sekunden 429 ohne Angabe im Rumpf) - unabhaengig vom Kontingent der API selbst. Ein Lesen
// des Standes braucht je Cloud Router und Gateway eigene Anfragen; bei vielen davon laege Node64 schnell darueber. Der
// Client haelt deshalb Abstand und laesst Platz fuer andere Module und andere Geraete am selben Anschluss.
const (
	paceMax    = 35
	paceWindow = 10 * time.Second
	paceHold   = 6 * time.Second  // Pause nach 429 ohne Angabe
	paceTries  = 3                // so oft insgesamt, bevor 429 beim Aufrufer ankommt
	paceLong   = 15 * time.Second // verlangt ipv64.net mehr, kommt 429 gleich beim Aufrufer an (Kontingent der API)
)

type pacer struct {
	mu    sync.Mutex
	hits  []time.Time
	hold  time.Time // bis dahin keine Anfrage
	now   func() time.Time
	sleep func(context.Context, time.Duration) error
}

func newPacer() *pacer {
	return &pacer{now: time.Now, sleep: func(ctx context.Context, d time.Duration) error {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			return nil
		}
	}}
}

// paced: Anfragen, fuer die das Tempo gilt.
func paced(path string) bool {
	for _, p := range []string{"/cloud-routers", "/gateways", "/peers", "/me"} {
		if path == p || strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	return false
}

// wait haelt an, bis die naechste Anfrage hinausdarf.
func (p *pacer) wait(ctx context.Context) error {
	for {
		p.mu.Lock()
		now := p.now()
		for len(p.hits) > 0 && now.Sub(p.hits[0]) >= paceWindow {
			p.hits = p.hits[1:]
		}
		var d time.Duration
		switch {
		case now.Before(p.hold):
			d = p.hold.Sub(now)
		case len(p.hits) >= paceMax:
			d = paceWindow - now.Sub(p.hits[0])
		default:
			p.hits = append(p.hits, now)
			p.mu.Unlock()
			return nil
		}
		p.mu.Unlock()
		if err := p.sleep(ctx, d); err != nil {
			return err
		}
	}
}

// blocked merkt eine Ablehnung wegen zu vieler Anfragen.
func (p *pacer) blocked(after time.Duration) {
	if after <= 0 {
		after = paceHold
	}
	p.mu.Lock()
	if t := p.now().Add(after); t.After(p.hold) {
		p.hold = t
	}
	p.mu.Unlock()
}
