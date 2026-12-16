package vpn64

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

// threeNodes: Node m ist als Client mit zwei Gegenstellen verbunden - "Buero" (Netze 192.168.61.0/24, 10.21.0.0/24) und
// "Werk" (192.168.62.0/24, 10.22.0.0/24).
func threeNodes(t *testing.T) (m *Module, eng *fakeEngine, buero, werk Link) {
	t.Helper()
	m, eng = testModule(t)
	add := func(name, addr, ep, nets string) Link {
		t.Helper()
		priv, _ := NewPrivateKey()
		pub, _ := PublicKey(priv)
		l, err := m.ClientAddManual(context.Background(), ClientNew{Name: name, Endpoint: ep, Address: addr, PeerKey: pub, Nets: nets})
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	buero = add("Buero", "10.21.0.5", "203.0.113.1:51820", "192.168.61.0/24, 10.21.0.0/24")
	werk = add("Werk", "10.22.0.5", "203.0.113.2:51820", "192.168.62.0/24, 10.22.0.0/24")
	return
}

// verdict geht die Regeln einer Kette durch wie der Kernel: die erste passende Regel mit einem Urteil zaehlt.
func verdict(rules []Rule, chain, in, out, src, dst string) string {
	s, d := netip.MustParseAddr(src), netip.MustParseAddr(dst)
	for _, r := range rules {
		if r.Chain != chain || r.Established || r.Mark != 0 || r.Proto != "" || (r.In != "" && r.In != in) || (r.Out != "" && (r.Out == out) == r.OutNot) ||
			(r.Src.IsValid() && !r.Src.Contains(s)) || (r.Dst.IsValid() && !r.Dst.Contains(d)) {
			continue
		}
		return r.Verdict
	}
	return VerdictAccept // Vorgabe der Kette
}

// TestTransitRules: Weitergeleitet wird nur, wenn beide Verbindungen den Schalter haben, nur zwischen ihren
// angenommenen Netzen und mit dem NAT der Verbindung, in die es geht.
func TestTransitRules(t *testing.T) {
	m, eng, buero, werk := threeNodes(t)
	ctx := context.Background()
	a, b := buero.IfName(), werk.IfName()
	set := func(l Link, in ClientEdit) {
		t.Helper()
		if _, err := m.ClientSave(ctx, l.UID, in); err != nil {
			t.Fatal(err)
		}
	}
	fwd := func(in, out, src, dst string) string {
		_, rules, _, _ := eng.snapshot()
		return verdict(rules, ChainForward, in, out, src, dst)
	}
	nat := func(in, out, src, dst string) string {
		_, rules, _, _ := eng.snapshot()
		return verdict(rules, ChainPostrouting, in, out, src, dst)
	}
	expect := func(what, ab, ba string) {
		t.Helper()
		if got := fwd(a, b, "192.168.61.10", "192.168.62.10"); got != ab {
			t.Fatalf("%s, Buero -> Werk: %s", what, got)
		}
		if got := fwd(b, a, "192.168.62.10", "192.168.61.10"); got != ba {
			t.Fatalf("%s, Werk -> Buero: %s", what, got)
		}
	}
	expect("Vorgabe", VerdictDrop, VerdictDrop)
	set(buero, ClientEdit{Transit: bp(true)})
	expect("nur eine Seite", VerdictDrop, VerdictDrop)
	set(werk, ClientEdit{Transit: bp(true)})
	expect("beide Seiten", VerdictAccept, VerdictAccept)

	// alles andere bleibt verworfen: fremder Absender, fremdes Ziel, falscher Ausgang
	for _, c := range [][4]string{{a, b, "192.168.99.1", "192.168.62.10"}, {a, b, "192.168.61.10", "192.168.99.1"}, {a, "eth0", "192.168.61.10", "192.168.62.10"}, {a, "eth0", "192.168.61.10", "8.8.8.8"},
		{a, b, "192.168.62.10", "192.168.62.11"}} {
		if got := fwd(c[0], c[1], c[2], c[3]); got != VerdictDrop {
			t.Fatalf("%v: %s", c, got)
		}
	}
	if got := fwd(a, "eth0", "192.168.61.10", "192.168.178.20"); got != VerdictAccept { // das Heimnetz wie bisher
		t.Fatalf("Heimnetz: %s", got)
	}

	// NAT: "Eigene Netze hinter der Tunnel-Adresse" der Verbindung, in die es geht - nicht das NAT ins Heimnetz
	if got := nat(a, b, "192.168.61.10", "192.168.62.10"); got != VerdictMasquerade {
		t.Fatalf("mit Tunnel-Adresse: %s", got)
	}
	set(werk, ClientEdit{Hide: bp(false)})
	if got := nat(a, b, "192.168.61.10", "192.168.62.10"); got != VerdictAccept {
		t.Fatalf("echte Adresse ins Werk (NAT ins Heimnetz am Buero ist an): %s", got)
	}
	if got := nat(b, a, "192.168.62.10", "192.168.61.10"); got != VerdictMasquerade {
		t.Fatalf("ins Buero weiter mit Tunnel-Adresse: %s", got)
	}
	if got := nat(a, "eth0", "192.168.61.10", "192.168.178.20"); got != VerdictMasquerade {
		t.Fatalf("NAT ins Heimnetz: %s", got)
	}

	// ueberlappendes Netz: angenommen nur hinter der ersten Verbindung, also auch nur dort Ziel
	set(werk, ClientEdit{Nets: sp("192.168.62.0/24, 192.168.61.0/25")})
	if got := fwd(b, a, "192.168.61.5", "192.168.61.200"); got != VerdictDrop {
		t.Fatalf("ueberlappendes Netz als Absender: %s", got)
	}
	expect("nach der Ueberschneidung", VerdictAccept, VerdictAccept)

	set(werk, ClientEdit{Enabled: bp(false)})
	if got := fwd(a, b, "192.168.61.10", "192.168.62.10"); got != VerdictDrop {
		t.Fatalf("Verbindung aus: %s", got)
	}
	if p, _ := m.Transit(ctx); len(p) != 1 || p[0].State != LocalOff {
		t.Fatalf("Verbindung aus: %+v", p)
	}
	set(werk, ClientEdit{Enabled: bp(true), Nets: sp("fd12::/64")})
	if p, _ := m.Transit(ctx); len(p) != 1 || p[0].State != LocalRejected || p[0].Why != "nonets" { // IPv4 hier, IPv6 dort
		t.Fatalf("keine passenden Netze: %+v", p)
	}
}

// TestTransitPages: Schalter im Formular, Hinweis auf die AllowedIPs der Gegenstellen, eigene Zeile im Reiter Routing,
// lokale API und Export.
func TestTransitPages(t *testing.T) {
	m, _, buero, werk := threeNodes(t)
	m.running = false
	ctx := context.Background()
	w := newWeb(t, m)
	if body := w.page("/vpn64/client", `name="transit" value="1"`, "Verkehr zu anderen Gegenstellen weiterleiten"); strings.Contains(body, "data-cl-transit") {
		t.Fatal("Weiterleitung ohne Schalter gezeigt")
	}
	form := func(l Link, on bool) url.Values {
		v := url.Values{"name": {l.Name}, "endpoint": {l.Endpoint}, "address": {joinPrefixes(l.Addrs)}, "nat": {"1"}, "hide": {"1"}}
		if on {
			v.Set("transit", "1")
		}
		return v
	}
	w.post("/vpn64/client/"+buero.UID, form(buero, true))
	w.page("/vpn64/client", "wirkt erst, wenn eine zweite Verbindung")
	if body := w.page("/vpn64/routing"); strings.Contains(body, "data-transit=") {
		t.Fatal("Zeile mit nur einer Seite")
	}
	w.post("/vpn64/client/"+werk.UID, form(werk, true))
	w.page("/vpn64/client", "zu Werk", "zu Buero", "AllowedIPs in ihrem Eintrag für diese Node", "192.168.62.0/24, 10.22.0.0/24</span>", "192.168.61.0/24, 10.21.0.0/24</span>")
	w.page("/vpn64/routing", `data-transit="`+buero.UID+"-"+werk.UID+`" data-route-state="on"`, "Weiterleitung zwischen VPN-Clients")
	code, body := w.json("GET", "/api/vpn64/routing", "")
	if code != http.StatusOK || !strings.Contains(body, `"transit":[{"a":{"client":"`+buero.UID+`"`) || !strings.Contains(body, `"state":"on"`) {
		t.Fatalf("API: %d %s", code, body)
	}
	// als Text speichern laesst den Schalter stehen; ueber die API aus
	conf, _ := m.ClientConfig(ctx, werk.UID)
	if l, err := m.ClientSetConfig(ctx, werk.UID, conf); err != nil || !l.Transit {
		t.Fatalf("als Text: %v %+v", err, l.Transit)
	}
	if code, body = w.json("PUT", "/api/vpn64/clients/"+werk.UID, `{"transit":false}`); code != http.StatusOK || !strings.Contains(body, `"transit":false`) {
		t.Fatalf("API aus: %d %s", code, body)
	}
	if code, body = w.json("GET", "/api/vpn64/routing", ""); code != http.StatusOK || strings.Contains(body, `"transit"`) {
		t.Fatalf("API ohne Weiterleitung: %d %s", code, body)
	}
}
