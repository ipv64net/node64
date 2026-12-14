package checker

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"time"

	"github.com/ipv64net/node64/internal/checks"
)

// Namensaufloesung der Online-Checks mit zweitem Weg (#315): Antwortet der Resolver des Servers nicht (Zeitueberschreitung
// bzw. voruebergehender Fehler), fragt der hub oeffentliche Resolver direkt. Sonst meldeten Online-Checks "DNS lookup
// failed: i/o timeout", obwohl das Ziel erreichbar war. "Name existiert nicht" gilt weiter sofort (kein zweiter Weg).

// fallbackDNS: oeffentliche Resolver fuer den zweiten Weg (Cloudflare, Quad9), abwechselnd.
var fallbackDNS = []string{"1.1.1.1:53", "9.9.9.9:53", "[2606:4700:4700::1111]:53", "[2620:fe::fe]:53"}

type fallbackResolver struct {
	primary, alt checks.Resolver
	used         atomic.Int64 // so oft half der zweite Weg (Diagnose)
}

func newFallbackResolver() *fallbackResolver {
	var n atomic.Uint32
	d := net.Dialer{Timeout: 2 * time.Second}
	alt := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return d.DialContext(ctx, network, fallbackDNS[int(n.Add(1))%len(fallbackDNS)])
	}}
	return &fallbackResolver{primary: net.DefaultResolver, alt: alt}
}

// LookupIPAddr: erst der Resolver des Servers mit hoechstens der halben Frist, bei Zeitueberschreitung der zweite Weg
// mit dem Rest. Scheitert auch der, gilt der erste Fehler.
func (f *fallbackResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	pctx, cancel := ctx, context.CancelFunc(func() {})
	if dl, ok := ctx.Deadline(); ok {
		pctx, cancel = context.WithTimeout(ctx, time.Until(dl)/2)
	}
	addrs, err := f.primary.LookupIPAddr(pctx, host)
	cancel()
	if err == nil || !dnsRetryable(err) || ctx.Err() != nil {
		return addrs, err
	}
	if a2, err2 := f.alt.LookupIPAddr(ctx, host); err2 == nil {
		f.used.Add(1)
		return a2, nil
	}
	return nil, err
}

// dnsRetryable: der Fehler sagt nichts ueber den Namen (Zeitueberschreitung, Resolver nicht erreichbar, SERVFAIL).
func dnsRetryable(err error) bool {
	var de *net.DNSError
	if errors.As(err, &de) {
		return !de.IsNotFound && (de.IsTimeout || de.IsTemporary)
	}
	return errors.Is(err, context.DeadlineExceeded)
}
