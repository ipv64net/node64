package ownnet

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// dnsServer: kleiner DNS-Server, der jeden A-Namen mit 127.0.0.1 beantwortet (AAAA leer), und zaehlt die Anfragen.
func dnsServer(t *testing.T, names *atomic.Value) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		names.Store(r.Question[0].Name)
		m := new(dns.Msg)
		m.SetReply(r)
		if r.Question[0].Qtype == dns.TypeA {
			rr, _ := dns.NewRR(r.Question[0].Name + " 60 IN A 127.0.0.1")
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

// refused: Adresse, an der nichts lauscht (wie DNS64 vor dem Start).
func refused(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().String()
}

func setup(t *testing.T, host lookuper, second string) {
	t.Helper()
	p, f := primary, fallback
	primary, fallback = host, newFallback([]string{second})
	t.Cleanup(func() { primary, fallback = p, f })
}

type fakeHost struct {
	ips []netip.Addr
	err error
}

func (f fakeHost) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return f.ips, f.err
}

// Der DNS-Server des Hosts lehnt ab (#334): Verbindung zu ipv64.net kommt ueber den zweiten Weg zustande.
func TestDialFallbackOnRefusedDNS(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	var name atomic.Value
	setup(t, newFallback([]string{refused(t)}), dnsServer(t, &name)) // echter Resolver an einem toten Port
	for _, network := range []string{"tcp", "tcp4"} {
		c, err := DialContext(t.Context(), &net.Dialer{Timeout: 5 * time.Second}, network, "ipv4.ipv64.net:"+port)
		if err != nil {
			t.Fatalf("%s: %v", network, err)
		}
		_ = c.Close()
	}
	if name.Load() != "ipv4.ipv64.net." {
		t.Fatalf("asked %v", name.Load())
	}
	ips, err := LookupNetIP(t.Context(), "ip4", "ipv64.net")
	if err != nil || len(ips) != 1 || ips[0].Unmap().String() != "127.0.0.1" {
		t.Fatalf("lookup: %v %v", ips, err)
	}
}

// Fremde Namen gehen nie an die oeffentlichen Resolver, "Name existiert nicht" bleibt ein Ergebnis.
func TestNoFallback(t *testing.T) {
	down := &net.DNSError{Err: "read: connection refused", IsTemporary: true}
	gone := &net.DNSError{Err: "no such host", IsNotFound: true}
	for _, tc := range []struct {
		host string
		err  error
	}{{"example.com", down}, {"meinipv64.net", down}, {"ipv64.net.example.com", down}, {"ipv64.net", gone}} {
		var name atomic.Value
		setup(t, fakeHost{err: tc.err}, dnsServer(t, &name))
		if _, err := LookupNetIP(t.Context(), "ip", tc.host); !errors.Is(err, tc.err) {
			t.Errorf("%s: %v", tc.host, err)
		}
		if name.Load() != nil {
			t.Errorf("%s: asked the public resolver for %v", tc.host, name.Load())
		}
	}
}

// Antwortet auch der zweite Weg nicht, nennt der Fehler den DNS-Server des Hosts.
func TestBothDown(t *testing.T) {
	setup(t, fakeHost{err: &net.DNSError{Err: "host resolver down", IsTemporary: true}}, refused(t))
	_, err := DialContext(t.Context(), &net.Dialer{Timeout: 3 * time.Second}, "tcp", "ipv64.net:443")
	if err == nil || !strings.Contains(err.Error(), "host resolver down") {
		t.Fatalf("err = %v", err)
	}
}

// Ein Abbruch durch den Aufrufer loest keine zweite Anfrage aus.
func TestCanceled(t *testing.T) {
	var name atomic.Value
	setup(t, fakeHost{err: &net.DNSError{Err: "timeout", IsTimeout: true}}, dnsServer(t, &name))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := LookupNetIP(ctx, "ip", "ipv64.net"); err == nil || name.Load() != nil {
		t.Fatalf("err=%v asked=%v", err, name.Load())
	}
}
