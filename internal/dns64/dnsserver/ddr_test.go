package dnsserver

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/ipv64net/node64/internal/dns64/cache"
	"github.com/ipv64net/node64/internal/dns64/filter"
	"github.com/ipv64net/node64/internal/dns64/querylog"
	"github.com/ipv64net/node64/internal/dns64/upstream"
)

// Forum 5314: _dns.resolver.arpa (DDR) geht nie an den Upstream - dessen Antwort wiese Geraete auf seinen eigenen
// verschluesselten Resolver. DNS64 antwortet selbst leer (NOERROR ohne Daten); andere Namen gehen weiter.
func TestDDRNotForwarded(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int64
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		hits.Add(1)
		m := new(dns.Msg)
		m.SetReply(r)
		if rr, err := dns.NewRR(r.Question[0].Name + " 60 IN A 203.0.113.5"); err == nil {
			m.Answer = []dns.RR{rr}
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	defer srv.Shutdown()

	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	a, _ := filter.LoadAllowlist(filepath.Join(dir, "allow.txt"))
	fm, err := filter.NewManager(filepath.Join(dir, "lists"), nil, 0, a, nil, log)
	if err != nil {
		t.Fatal(err)
	}
	st, err := querylog.Open(filepath.Join(dir, "q.db"), time.Hour, log)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go st.Run(ctx)
	defer st.CloseNow()
	up := upstream.New([]upstream.Server{{Name: "test", URL: "dns://" + pc.LocalAddr().String()}}, "")
	s := &Server{Logger: log, Log: st, Filter: fm, Cache: cache.New(100), Upstream: up}
	s.acl = newClientACL(nil)
	client := netip.MustParseAddr("127.0.0.1")

	for _, qt := range []uint16{dns.TypeSVCB, dns.TypeA} {
		q := new(dns.Msg)
		q.SetQuestion("_dns.resolver.arpa.", qt)
		resp := s.Answer(q, client, "udp")
		if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 0 {
			t.Fatalf("type %d: rcode %d answers %d", qt, resp.Rcode, len(resp.Answer))
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("resolver.arpa forwarded to the upstream: %d", hits.Load())
	}
	q := new(dns.Msg)
	q.SetQuestion("example.org.", dns.TypeA)
	if resp := s.Answer(q, client, "udp"); len(resp.Answer) != 1 || hits.Load() != 1 {
		t.Fatalf("normal name: answers %d hits %d", len(resp.Answer), hits.Load())
	}
}
