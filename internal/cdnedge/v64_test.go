package cdnedge

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/shield"
	"github.com/ipv64net/node64/internal/tunnel"
)

func v64Set(nets ...string) *shield.Set {
	var list []netip.Prefix
	for _, n := range nets {
		list = append(list, netip.MustParsePrefix(n))
	}
	return shield.BuildSet([][]netip.Prefix{list}, nil)
}

// v64 Blocklist je Name: aus (Feld fehlt), nur zaehlen, sperren; die Freigabeliste der Node und eine Zugriffsliste
// "nur diese erlauben" gehen vor; gezaehlt wird als v64_hits und beim Sperren zusaetzlich als Blockliste.
func TestV64PerHost(t *testing.T) {
	s := &Server{stats: &stats{m: map[string]*hostStat{}}}
	s.v64.set.Store(v64Set("203.0.113.0/24", "2001:db8:bad::/64"))
	rs := newRoutes(nil, &apiConfig{
		Tunnels: []apiTunnel{{ID: "t1", Allow: []string{"203.0.113.7"}}, {ID: "t2"}},
		Hosts: []apiHost{
			{ID: 1, Name: "off.test", Mode: 1, Tunnels: []string{"t2"}},
			{ID: 2, Name: "count.test", Mode: 1, Tunnels: []string{"t2"}, V64: "count"},
			{ID: 3, Name: "block.test", Mode: 1, Tunnels: []string{"t1"}, V64: "block"},
			{ID: 4, Name: "only.test", Mode: 2, Tunnels: []string{"t2"}, V64: "block", ACL: &apiACL{Default: "deny", List: []string{"203.0.113.50"}}},
			{ID: 5, Name: "junk.test", Mode: 1, Tunnels: []string{"t2"}, V64: "alles"},
		}})
	s.routes.Store(rs)
	ip := netip.MustParseAddr
	for _, x := range []struct {
		host, ip      string
		reject        bool
		hits, blocked int64
	}{
		{"off.test", "203.0.113.9", false, 0, 0},
		{"junk.test", "203.0.113.9", false, 0, 0},         // unbekannter Wert = aus
		{"count.test", "203.0.113.9", false, 1, 0},        // nur zaehlen
		{"count.test", "198.51.100.1", false, 1, 0},       // nicht auf der Liste
		{"block.test", "203.0.113.9", true, 1, 1},         // sperren
		{"block.test", "::ffff:203.0.113.10", true, 2, 2}, // IPv4 als ::ffff:
		{"block.test", "2001:db8:bad::5", true, 3, 3},     // IPv6
		{"block.test", "203.0.113.7", false, 3, 3},        // Freigabeliste der Node geht vor
		{"only.test", "203.0.113.50", false, 0, 0},        // ausdruecklich erlaubt (Zugriffsliste)
		{"only.test", "203.0.113.9", true, 1, 1},          // (kaeme ueber die Zugriffsliste gar nicht bis hier)
	} {
		re := rs.lookup(x.host)
		st := s.stats.of(x.host)
		if got := s.v64Hit(re, nil, ip(x.ip)); got != x.reject || st.V64Hits.Load() != x.hits || st.BlockedList.Load() != x.blocked {
			t.Errorf("%s %s: reject %v hits %d blocked %d, want %v %d %d", x.host, x.ip, got, st.V64Hits.Load(), st.BlockedList.Load(), x.reject, x.hits, x.blocked)
		}
	}
	if c := s.stats.of("block.test").counters(); c[12] != 3 || c[5] != 3 {
		t.Fatalf("report counters: %v", c)
	}
	if n, block := s.v64Hosts(); n != 3 || block != 2 {
		t.Fatalf("hosts with v64: %d, block %d", n, block)
	}
	// ohne geladene Liste: nie ein Treffer
	s.v64.set.Store(nil)
	if s.v64Hit(rs.lookup("block.test"), nil, ip("203.0.113.9")) {
		t.Fatal("hit without list")
	}
}

// Die Server holen die Liste mit ihrer Anmeldung bei ipv64, nur solange sie fuer einen Namen eingeschaltet ist; der
// Zwischenspeicher gilt nach einem Neustart sofort; nach dem Ausschalten wird sie verworfen; ein Fehler laesst den
// geladenen Stand stehen und wird nicht sofort wiederholt.
func TestV64Loop(t *testing.T) {
	var calls, notMod atomic.Int64
	fail := atomic.Bool{}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cdn64o/edge/v64" || r.Header.Get("Authorization") != "Bearer "+strings.Repeat("s", 40) {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		calls.Add(1)
		if fail.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("ETag", `"l-1"`)
		if r.Header.Get("If-None-Match") == `"l-1"` {
			notMod.Add(1)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		_, _ = w.Write([]byte("# v64\n203.0.113.0/24\n198.51.100.7\n"))
	}))
	defer api.Close()
	dir := t.TempDir()
	s := New(&Config{Name: "A", DataDir: dir, APIURL: api.URL, APISecret: strings.Repeat("s", 40)}, slog.New(slog.NewTextHandler(io.Discard, nil)), "test")
	ctx := context.Background()
	var st v64Run
	on := func(mode string) {
		s.routes.Store(newRoutes(nil, &apiConfig{Hosts: []apiHost{{ID: 1, Name: "a.test", Mode: 1, V64: mode}}}))
	}
	// fuer keinen Namen eingeschaltet: kein Abruf
	on("")
	s.v64Step(ctx, &st)
	if calls.Load() != 0 || s.v64.set.Load() != nil {
		t.Fatalf("fetched without need: %d", calls.Load())
	}
	// eingeschaltet: geladen, im Zwischenspeicher, zweiter Schritt fragt nicht noch einmal
	on("count")
	s.v64Step(ctx, &st)
	s.v64Step(ctx, &st)
	if calls.Load() != 1 || s.v64.set.Load().Total() != 2 || !s.v64.set.Load().Has(netip.MustParseAddr("203.0.113.9")) {
		t.Fatalf("load: calls %d entries %d", calls.Load(), s.v64.set.Load().Total())
	}
	if _, err := os.Stat(filepath.Join(dir, "v64.txt")); err != nil {
		t.Fatalf("cache: %v", err)
	}
	if info := s.v64Info(); info == nil || info.Entries != 2 || info.Hosts != 1 || info.Block != 0 || info.Updated == "" {
		t.Fatalf("health: %+v", info)
	}
	// naechster faelliger Abruf: unveraendert (304)
	st.next = st.next.Add(-2 * v64Every)
	s.v64Step(ctx, &st)
	if calls.Load() != 2 || notMod.Load() != 1 || s.v64.set.Load().Total() != 2 {
		t.Fatalf("not modified: calls %d 304 %d", calls.Load(), notMod.Load())
	}
	// ipv64 antwortet nicht: Stand bleibt, kein sofortiger neuer Versuch
	fail.Store(true)
	st.next = st.next.Add(-2 * v64Every)
	s.v64Step(ctx, &st)
	s.v64Step(ctx, &st)
	if calls.Load() != 3 || s.v64.set.Load().Total() != 2 || s.v64Info().Error == "" {
		t.Fatalf("failure: calls %d entries %d", calls.Load(), s.v64.set.Load().Total())
	}
	fail.Store(false)
	// ausgeschaltet (Admin-Schalter): Liste sofort aus dem Speicher
	on("")
	s.v64Step(ctx, &st)
	if s.v64.set.Load() != nil {
		t.Fatal("list kept after switching off")
	}
	// wieder eingeschaltet, ipv64 gerade nicht erreichbar: der Zwischenspeicher gilt sofort
	fail.Store(true)
	on("block")
	s.v64Step(ctx, &st)
	if s.v64.set.Load().Total() != 2 {
		t.Fatal("cache not used")
	}
	// ipv64 seit mehr als einem Tag nicht erreichbar: die veraltete Liste wird verworfen und nicht aus dem
	// Zwischenspeicher zurueckgeholt
	s.v64.updated.Store(time.Now().Add(-25 * time.Hour).Unix())
	s.v64Step(ctx, &st)
	s.v64Step(ctx, &st)
	if s.v64.set.Load() != nil {
		t.Fatal("stale list kept")
	}
}

// Zu grosse Netze (Fehler bei ipv64) werden verworfen, Einzeladressen und kleine Netze bleiben.
func TestV64Nets(t *testing.T) {
	var in []netip.Prefix
	for _, p := range []string{"0.0.0.0/0", "10.0.0.0/8", "203.0.113.0/24", "198.51.100.7/32", "::/0", "2001:db8::/20", "2001:db8:1::/64"} {
		in = append(in, netip.MustParsePrefix(p))
	}
	out, skipped := v64Nets(in)
	if len(out) != 3 || skipped != 4 || out[0].String() != "203.0.113.0/24" || out[2].String() != "2001:db8:1::/64" {
		t.Fatalf("nets %v skipped %d", out, skipped)
	}
}

// Laufende Verbindungen: beim Umlegen auf sperren werden gelistete Besucher getrennt, ohne gezaehlt zu werden; bei
// nur zaehlen bleiben sie.
func TestV64RecheckLive(t *testing.T) {
	s := &Server{stats: &stats{m: map[string]*hostStat{}}, peers: map[string][]*tunnel.Peer{}}
	s.live.m = map[*liveConn]struct{}{}
	s.v64.set.Store(v64Set("203.0.113.0/24"))
	cut := 0
	add := func(ip string) {
		s.live.m[&liveConn{name: "a.test", mode: 1, client: netip.MustParseAddr(ip), cancel: func() { cut++ }}] = struct{}{}
	}
	set := func(mode string) {
		s.routes.Store(newRoutes(nil, &apiConfig{Hosts: []apiHost{{ID: 1, Name: "a.test", Mode: 1, V64: mode}}}))
	}
	add("203.0.113.9")
	add("198.51.100.1")
	set("count")
	if n := s.recheckLive(); n != 0 || cut != 0 {
		t.Fatalf("count mode cut %d", n)
	}
	set("block")
	if n := s.recheckLive(); n != 1 || cut != 1 || s.stats.of("a.test").V64Hits.Load() != 0 {
		t.Fatalf("block mode cut %d, hits %d", n, s.stats.of("a.test").V64Hits.Load())
	}
}

// Ueber den echten Weg (Modus 1, Port 80): mit Stufe sperren wird der Besucher abgewiesen und als Blockliste gezaehlt,
// mit nur zaehlen kommt er durch (hier: Tunnel nicht verbunden) und zaehlt nur als Treffer.
func TestV64Mode1(t *testing.T) {
	cf, kf, pool, _ := testCA(t, "edge.test")
	ec := &Config{Name: "A", ListenHTTP: freeAddr(t), ListenHTTPS: freeAddr(t), TLSCert: cf, TLSKey: kf, DataDir: t.TempDir(), Shield: ShieldConfig{ConnRate: -1, ReqRate: -1}}
	s := startEdge(t, ec, pool)
	s.v64.set.Store(v64Set("127.0.0.0/8"))
	host := func(mode string) {
		s.applyConfig(&apiConfig{Tunnels: []apiTunnel{{ID: "t1"}}, Hosts: []apiHost{{ID: 1, Name: "m1.test", Mode: 1, Tunnels: []string{"t1"}, V64: mode}}})
	}
	st := s.stats.of("m1.test")
	host("block")
	if code := rawHTTP(t, ec.ListenHTTP, "m1.test", "/", "x"); code != 503 {
		t.Fatalf("blocked: %d", code)
	}
	waitFor(t, "counted as blocklist", func() bool { return st.BlockedList.Load() == 1 && st.V64Hits.Load() == 1 })
	host("count")
	_ = rawHTTP(t, ec.ListenHTTP, "m1.test", "/", "x")
	waitFor(t, "counted as hit only", func() bool { return st.V64Hits.Load() == 2 })
	if st.BlockedList.Load() != 1 || st.BlockedACL.Load() != 0 {
		t.Fatalf("count mode rejected: list %d acl %d", st.BlockedList.Load(), st.BlockedACL.Load())
	}
	host("")
	_ = rawHTTP(t, ec.ListenHTTP, "m1.test", "/", "x")
	if st.V64Hits.Load() != 2 {
		t.Fatalf("switched off but counted: %d", st.V64Hits.Load())
	}
}
