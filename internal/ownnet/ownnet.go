// Package ownnet verbindet die Node mit ipv64.net, auch wenn der DNS-Server des Hosts gerade nicht antwortet (#334, #330).
//
// Viele Nodes tragen sich selbst als DNS-Server ein (DNS64 auf demselben Host). Laeuft der noch nicht oder kann er nicht
// aufloesen, scheiterten DynDNS, Blocklisten, Update-Pruefung und die ipv64-API mit "lookup ipv64.net ... connection
// refused". Antwortet der Resolver des Hosts nicht, fragt die Node fuer diese Abrufe oeffentliche Resolver direkt.
//
// Nur fuer eigene Abrufe und nur fuer Namen von ipv64.net: Andere Namen gehen nie an die oeffentlichen Resolver.
// Healthchecks benutzen das Paket nicht - ein Check soll einen Ausfall des DNS melden. "Name existiert nicht" gilt
// weiter sofort (z. B. gesperrt durch einen Filter), die Verbindung selbst ist wie immer per TLS geprueft.
package ownnet

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"
)

const (
	domain       = "ipv64.net"
	primaryWait  = 4 * time.Second // so lange darf der Resolver des Hosts brauchen
	fallbackWait = 5 * time.Second
	logEvery     = time.Hour // Hinweis im Log hoechstens so oft
)

// fallbackDNS: Cloudflare und Quad9, abwechselnd.
var fallbackDNS = []string{"1.1.1.1:53", "9.9.9.9:53", "[2606:4700:4700::1111]:53", "[2620:fe::fe]:53"}

type lookuper interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

var (
	primary  lookuper      = hostResolver{}
	fallback *net.Resolver = newFallback(fallbackDNS)
	lastLog  atomic.Int64
	logger   atomic.Pointer[slog.Logger]
)

// SetLogger: Log der Node fuer den Hinweis auf den zweiten Weg (ohne: slog.Default).
func SetLogger(l *slog.Logger) { logger.Store(l) }

// hostResolver: der Resolver des Hosts, erst beim Aufruf gelesen (net.DefaultResolver ist austauschbar).
type hostResolver struct{}

func (hostResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, network, host)
}

func newFallback(servers []string) *net.Resolver {
	var n atomic.Uint32
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		d := net.Dialer{Timeout: 2 * time.Second}
		start, err := int(n.Add(1)-1), error(nil)
		for i := range servers { // ohne IPv6 scheitert schon der Verbindungsaufbau zu den IPv6-Adressen: naechster
			c, derr := d.DialContext(ctx, network, servers[(start+i)%len(servers)])
			if derr == nil {
				return c, nil
			}
			err = derr
		}
		return nil, err
	}}
}

// own: Name von ipv64.net.
func own(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	return h == domain || strings.HasSuffix(h, "."+domain)
}

// unanswered: der Fehler sagt nichts ueber den Namen (Resolver nicht erreichbar, Zeitueberschreitung, SERVFAIL, REFUSED).
func unanswered(err error) bool {
	var de *net.DNSError
	if errors.As(err, &de) {
		return !de.IsNotFound
	}
	return errors.Is(err, context.DeadlineExceeded)
}

// resolver liefert nil (Resolver des Hosts) oder den zweiten Weg, wenn der Host fuer host keine Antwort bekommt.
func resolver(ctx context.Context, network, host string) (*net.Resolver, []netip.Addr, error) {
	pctx, cancel := context.WithTimeout(ctx, primaryWait)
	defer cancel()
	ips, err := primary.LookupNetIP(pctx, network, host)
	if err == nil || ctx.Err() != nil || !own(host) || !unanswered(err) {
		return nil, ips, err
	}
	note(host, err)
	return fallback, nil, err
}

func note(host string, err error) {
	now, last := time.Now().UnixNano(), lastLog.Load()
	if (last == 0 || now-last >= int64(logEvery)) && lastLog.CompareAndSwap(last, now) {
		l := logger.Load()
		if l == nil {
			l = slog.Default()
		}
		l.Warn("dns server of the host does not answer, asking public resolvers for ipv64.net", "host", host, "err", err)
	}
}

// LookupNetIP loest einen Namen von ipv64.net auf, notfalls ueber den zweiten Weg. Scheitert auch der, gilt der erste Fehler.
func LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	r, ips, err := resolver(ctx, network, host)
	if r == nil {
		return ips, err
	}
	fctx, cancel := context.WithTimeout(ctx, fallbackWait)
	defer cancel()
	if ips, ferr := r.LookupNetIP(fctx, network, host); ferr == nil {
		return ips, nil
	}
	return nil, err
}

// DialContext verbindet mit d; antwortet der DNS-Server des Hosts fuer einen Namen von ipv64.net nicht, ueber den zweiten
// Weg. Andere Ziele (auch Adressen und ein HTTP-Proxy) laufen unveraendert ueber d.
func DialContext(ctx context.Context, d *net.Dialer, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || !own(host) || d.Resolver != nil {
		return d.DialContext(ctx, network, addr)
	}
	r, _, lerr := resolver(ctx, ipNetwork(network), host)
	if r == nil {
		return d.DialContext(ctx, network, addr)
	}
	fd := *d
	fd.Resolver = r
	c, err := fd.DialContext(ctx, network, addr)
	var de *net.DNSError
	if errors.As(err, &de) { // auch der zweite Weg loest nicht auf: der erste Fehler nennt den DNS-Server des Hosts
		return nil, lerr
	}
	return c, err
}

// ipNetwork: "tcp4" -> "ip4", "tcp6" -> "ip6", sonst "ip".
func ipNetwork(network string) string {
	switch {
	case strings.HasSuffix(network, "4"):
		return "ip4"
	case strings.HasSuffix(network, "6"):
		return "ip6"
	}
	return "ip"
}

// transport: wie http.DefaultTransport (gemeinsame Verbindungen, Proxy aus der Umgebung), mit dem zweiten DNS-Weg.
var transport = func() *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return DialContext(ctx, d, network, addr)
	}
	return tr
}()

// Client ist ein HTTP-Client fuer Abrufe bei ipv64.net (timeout 0 = ohne).
func Client(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: transport}
}
