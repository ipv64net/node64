package dnsserver

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/ipv64net/node64/internal/dns64/filter"
	"github.com/ipv64net/node64/internal/dns64/querylog"
)

type aRecords map[string]string

func (a aRecords) Lookup(name string, qtype uint16) ([]dns.RR, bool) {
	ip, ok := a[name]
	if !ok {
		return nil, false
	}
	if qtype != dns.TypeA {
		return nil, true
	}
	return []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP(ip)}}, true
}

// Die Sperre einer Geraetegruppe gilt auch fuer eigene Eintraege, lokale Zonen (Namen, PTR, SOA), lokale Namen und die
// eigenen Namen im Heimnetz (Split) - ein abgeschottetes Netz erfaehrt die Namen eines anderen nicht (Forum 4974).
// Die Freigabe der Gruppe geht vor; Geraete ohne Gruppe bekommen alles wie bisher.
func TestGroupBlockLocalAnswers(t *testing.T) {
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	st, err := querylog.Open(filepath.Join(dir, "q.db"), time.Hour, log)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go st.Run(ctx)
	defer st.CloseNow()
	ptr := func(name string) []dns.RR {
		return []dns.RR{&dns.PTR{Hdr: dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 60}, Ptr: "dc1.lan.example."}}
	}
	soa := []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: "168.192.in-addr.arpa.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60}, Ns: "node.", Mbox: "h.node."}}
	s := &Server{Logger: log, Log: st,
		Records: aRecords{"dc1.lan.example": "192.168.241.1", "ok.lan.example": "192.168.241.2", "nas.lan": "192.168.241.3"},
		Zone: func(name string, qtype uint16) ([]dns.RR, []dns.RR, int, bool) {
			switch {
			case name == "1.241.168.192.in-addr.arpa" && qtype == dns.TypePTR:
				return ptr(name), nil, dns.RcodeSuccess, true
			case name == "168.192.in-addr.arpa" && qtype == dns.TypeSOA:
				return soa, nil, dns.RcodeSuccess, true
			}
			return nil, nil, 0, false
		},
		Split: func(name string, qtype uint16, _ netip.Addr) ([]dns.RR, bool) {
			if name != "cloud.example" || qtype != dns.TypeA {
				return nil, false
			}
			return []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "cloud.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("192.168.241.9")}}, true
		}}
	s.acl = newClientACL(nil)
	p := &Policy{Group: "Gast", Allow: filter.NewDomainSet([]string{"ok.lan.example"}),
		Block: filter.NewDomainSet([]string{"lan.example", "168.192.in-addr.arpa", "nas.lan", "cloud.example"})}
	if p.Block.Len() != 4 {
		t.Fatalf("block rules not accepted: %d", p.Block.Len())
	}
	guest, other := netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.3")
	s.Policy = func(ip netip.Addr) *Policy {
		if ip == guest {
			return p
		}
		return nil
	}
	ask := func(name string, qtype uint16, client netip.Addr) *dns.Msg {
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(name), qtype)
		return s.Answer(q, client, "udp")
	}
	first := func(m *dns.Msg) string {
		if len(m.Answer) == 0 {
			return ""
		}
		switch rr := m.Answer[0].(type) {
		case *dns.A:
			return rr.A.String()
		case *dns.PTR:
			return rr.Ptr
		case *dns.SOA:
			return "soa"
		}
		return "?"
	}
	// Schutz gegen Umgehen geht vor: der Firefox-Pruefname und iCloud Private Relay bleiben NXDOMAIN, auch wenn die
	// Gruppe sie (oder eine Domain darueber) sperrt - auf 0.0.0.0 hin schaltete Firefox sein eigenes DoH ein
	p.Bypass = true
	p.Block = filter.NewDomainSet([]string{"lan.example", "168.192.in-addr.arpa", "nas.lan", "cloud.example", "use-application-dns.net", "icloud.com"})
	for _, n := range []string{"use-application-dns.net", "mask.icloud.com"} {
		if m := ask(n, dns.TypeA, guest); m.Rcode != dns.RcodeNameError || len(m.Answer) != 0 {
			t.Errorf("%s with a group block: rcode %s, %d answers, want NXDOMAIN", n, dns.RcodeToString[m.Rcode], len(m.Answer))
		}
	}
	for _, c := range []struct {
		name         string
		qtype        uint16
		guest, other string
	}{
		{"dc1.lan.example", dns.TypeA, "0.0.0.0", "192.168.241.1"},          // eigener Eintrag
		{"ok.lan.example", dns.TypeA, "192.168.241.2", "192.168.241.2"},     // Freigabe der Gruppe geht vor
		{"nas.lan", dns.TypeA, "0.0.0.0", "192.168.241.3"},                  // lokaler Name
		{"1.241.168.192.in-addr.arpa", dns.TypePTR, "", "dc1.lan.example."}, // Rueckwaertssuche
		{"168.192.in-addr.arpa", dns.TypeSOA, "", "soa"},                    // SOA der Rueckwaertszone
		{"cloud.example", dns.TypeA, "0.0.0.0", "192.168.241.9"},            // eigener Name im Heimnetz (Split)
	} {
		g, o := ask(c.name, c.qtype, guest), ask(c.name, c.qtype, other)
		if g.Rcode != dns.RcodeSuccess || first(g) != c.guest {
			t.Errorf("%s %s for the group: rcode %s answer %q, want %q", c.name, dns.TypeToString[c.qtype], dns.RcodeToString[g.Rcode], first(g), c.guest)
		}
		if first(o) != c.other {
			t.Errorf("%s %s without group: answer %q, want %q", c.name, dns.TypeToString[c.qtype], first(o), c.other)
		}
	}

	// "Internet aus" fuer die Gruppe: gesperrte Namen bekommen weiter die Hinweisseite (Adresse der Node), auch lokale
	s.HintV4 = net.ParseIP("192.168.241.250")
	p.BlockUntil = Forever
	for _, n := range []string{"dc1.lan.example", "nas.lan"} {
		if got := first(ask(n, dns.TypeA, guest)); got != "192.168.241.250" {
			t.Errorf("%s with Internet off: %q, want the hint page", n, got)
		}
	}
	if got := first(ask("1.241.168.192.in-addr.arpa", dns.TypePTR, guest)); got != "" {
		t.Errorf("blocked PTR with Internet off: %q", got)
	}
}
