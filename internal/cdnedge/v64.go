package cdnedge

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ipv64net/node64/internal/shield"
)

// v64 Blocklist auf den CDN64-Servern (cdn64-edge 0.23.0): Angreifer, die die Honeypot64-Sensoren der Community
// gemeldet haben, werden schon am Server abgewiesen - bevor sie den Tunnel oder das Ziel erreichen.
//
//   - Die Liste ist nicht oeffentlich; die Server holen sie mit ihrer eigenen Anmeldung bei ipv64
//     (GET /cdn64o/edge/v64, ETag), alle 30 Minuten, Zwischenspeicher in data_dir.
//   - Geschaltet wird bei ipv64 (Admin-Schalter, mit edge/config alle 10 s bei den Servern): je Name das Feld v64 =
//     "count" (nur zaehlen) oder "block"; fehlt es, ist die Liste fuer den Namen aus. Ohne einen Namen mit v64 wird
//     die Liste weder geladen noch im Speicher gehalten.
//   - Die Freigabeliste der Node (PROXY64, Reiter Zugriffslisten) und eine Zugriffsliste "nur diese erlauben" gehen
//     vor: wer dort ausdruecklich steht, wird nie ueber die v64 Blocklist abgewiesen. Ebenso der Anschluss der Node
//     selbst (fromNode).
//   - Sicherungen: Netze groesser als /16 (IPv4) bzw. /32 (IPv6) werden verworfen; eine Liste, die aelter als ein
//     Tag ist (ipv64 nicht erreichbar), ebenso. Ueber den Nachbarserver wird nicht noch einmal geprueft.
//   - Treffer zaehlen je Name als v64_hits (auch bei "nur zaehlen"), Abweisungen dazu als blocked_list.

const (
	v64Count = "count"
	v64Block = "block"
	v64Every = 30 * time.Minute
	v64Max   = 32 << 20
	v64Stale = 24 * time.Hour // aelter als das: Liste verwerfen (ausgetragene Adressen blieben sonst gesperrt)
	// kleinste erlaubte Praefixlaenge: die Liste fuehrt Einzeladressen und kleine Netze. Ein groesseres Netz (im
	// schlimmsten Fall 0.0.0.0/0 durch einen Fehler bei ipv64) wiese auf allen Servern zugleich Besucher ab.
	v64MinBits4 = 16
	v64MinBits6 = 32
)

// v64Nets: Netze der Liste ohne zu grosse (skipped = verworfen).
func v64Nets(list []netip.Prefix) (out []netip.Prefix, skipped int) {
	for _, p := range list {
		if p.Addr().Is4() && p.Bits() < v64MinBits4 || p.Addr().Is6() && p.Bits() < v64MinBits6 {
			skipped++
			continue
		}
		out = append(out, p)
	}
	return out, skipped
}

// v64Mode: gueltiger Wert aus edge/config ("" = aus).
func v64Mode(s string) string {
	if s == v64Count || s == v64Block {
		return s
	}
	return ""
}

// v64State: Stand der Liste (fuer /health).
type v64State struct {
	set     atomic.Pointer[shield.Set]
	updated atomic.Int64 // Unix-Zeit des letzten erfolgreichen Abrufs
	hits    atomic.Int64 // Treffer seit dem Start (alle Namen)
	blocked atomic.Int64 // davon abgewiesen
	lastErr atomic.Pointer[string]
}

// V64Info: Stand der v64 Blocklist in /health.
type V64Info struct {
	Entries int    `json:"entries"`
	Hosts   int    `json:"hosts"` // Namen, fuer die sie eingeschaltet ist
	Block   int    `json:"hosts_block"`
	Updated string `json:"updated,omitempty"`
	Hits    int64  `json:"hits"`
	Blocked int64  `json:"blocked"`
	Error   string `json:"error,omitempty"`
}

// v64Hosts: Namen mit eingeschalteter Liste (n) und davon mit Stufe sperren.
func (s *Server) v64Hosts() (n, block int) {
	rs := s.routes.Load()
	if rs == nil {
		return 0, 0
	}
	for _, re := range rs.exact {
		if re.V64 != "" {
			n++
			if re.V64 == v64Block {
				block++
			}
		}
	}
	return n, block
}

func (s *Server) v64Info() *V64Info {
	n, block := s.v64Hosts()
	set := s.v64.set.Load()
	if n == 0 && set == nil && s.v64.hits.Load() == 0 {
		return nil
	}
	out := &V64Info{Entries: set.Total(), Hosts: n, Block: block, Hits: s.v64.hits.Load(), Blocked: s.v64.blocked.Load()}
	if t := s.v64.updated.Load(); t > 0 {
		out.Updated = time.Unix(t, 0).UTC().Format(time.RFC3339)
	}
	if e := s.v64.lastErr.Load(); e != nil {
		out.Error = *e
	}
	return out
}

// v64Listed: die v64 Blocklist ist fuer den Namen eingeschaltet und der Besucher steht darauf (ohne zu zaehlen).
func (s *Server) v64Listed(re *route, ip netip.Addr) bool {
	if re == nil || re.V64 == "" || !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	return s.v64.set.Load().Has(ip) && !re.free(ip) && !s.fromNode(re, ip)
}

// fromNode: der Besucher kommt vom Anschluss einer Node, deren Tunnel den Namen bedient (IPv6 im selben /64) - der
// Besitzer erreicht seinen eigenen Namen auch dann, wenn sein Anschluss auf der Liste steht (geteilte Adresse,
// befallenes Geraet), und die Pruefungen der Node gegen den oeffentlichen Namen laufen weiter.
func (s *Server) fromNode(re *route, ip netip.Addr) bool {
	k := gkey(ip)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range re.Tunnels {
		for _, p := range s.peers[t] {
			if p.Session == nil {
				continue
			}
			if ap, err := netip.ParseAddrPort(p.Session.RemoteAddr().String()); err == nil && gkey(ap.Addr()) == k {
				return true
			}
		}
	}
	return false
}

// v64Hit: steht der Besucher auf der v64 Blocklist und ist sie fuer den Namen eingeschaltet? Zaehlt den Treffer;
// true = abweisen (Stufe sperren). st = nil: Zaehler des Namens holen.
func (s *Server) v64Hit(re *route, st *hostStat, ip netip.Addr) bool {
	if !s.v64Listed(re, ip) {
		return false
	}
	if st == nil {
		st = s.stats.of(re.Name)
	}
	st.V64Hits.Add(1)
	s.v64.hits.Add(1)
	if re.V64 != v64Block {
		return false
	}
	st.block(bList, ip.Unmap())
	s.v64.blocked.Add(1)
	return true
}

// free: der Besucher steht ausdruecklich auf der Freigabeliste einer Node hinter dem Namen oder auf einer
// Zugriffsliste "nur diese erlauben" - dann gilt die v64 Blocklist fuer ihn nicht.
func (re *route) free(ip netip.Addr) bool {
	for _, set := range re.Free {
		if set.Has(ip) {
			return true
		}
	}
	return re.ACL != nil && !re.ACL.allowAll && re.ACL.allows(ip)
}

// v64Loop laedt die Liste, solange sie fuer mindestens einen Namen eingeschaltet ist; sonst wird sie verworfen.
func (s *Server) v64Loop(ctx context.Context) {
	if s.cfg.APIURL == "" {
		return
	}
	var st v64Run
	t := time.NewTicker(15 * time.Second) // der Schalter soll schnell wirken: Bedarf alle 15 s pruefen
	defer t.Stop()
	for {
		s.v64Step(ctx, &st)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// v64Run: Zustand der Schleife (ETag und Zeit des naechsten Abrufs; Null = sofort).
type v64Run struct {
	etag string
	next time.Time
}

// v64Step: ein Durchlauf - ohne Bedarf die Liste verwerfen, sonst aus dem Zwischenspeicher bzw. von ipv64 laden.
func (s *Server) v64Step(ctx context.Context, st *v64Run) {
	cache := filepath.Join(s.cfg.DataDir, "v64.txt")
	if n, _ := s.v64Hosts(); n == 0 {
		if s.v64.set.Load() != nil {
			s.v64.set.Store(nil)
			s.log.Info("v64 blocklist switched off, list dropped")
		}
		st.etag, st.next = "", time.Time{}
		s.v64.updated.Store(0) // beim Wiedereinschalten gilt der Zwischenspeicher, wenn er frisch ist
		return
	}
	if t := s.v64.updated.Load(); t > 0 && time.Since(time.Unix(t, 0)) > v64Stale && s.v64.set.Load() != nil {
		s.v64.set.Store(nil) // ipv64 seit einem Tag nicht erreichbar: lieber ohne Liste als mit einer veralteten
		s.log.Warn("v64 blocklist older than a day, list dropped")
	}
	if s.v64.set.Load() == nil && s.v64.updated.Load() == 0 { // nach dem Start gleich aus dem Zwischenspeicher, wenn er frisch ist
		if fi, err := os.Stat(cache); err == nil && time.Since(fi.ModTime()) <= v64Stale {
			if f, err := os.Open(cache); err == nil {
				if list, err := shield.ParseList(io.LimitReader(f, v64Max)); err == nil {
					if nets, _ := v64Nets(list); len(nets) > 0 {
						s.v64.set.Store(shield.BuildSet([][]netip.Prefix{nets}, nil))
						s.v64.updated.Store(fi.ModTime().Unix())
					}
				}
				f.Close()
			}
		}
	}
	if time.Now().Before(st.next) {
		return
	}
	etag, err := s.v64Fetch(ctx, cache, st.etag)
	st.etag = etag
	if err != nil {
		if ctx.Err() == nil {
			msg := err.Error()
			s.v64.lastErr.Store(&msg)
			s.log.Warn("v64 blocklist not loaded", "err", err)
		}
		st.next = time.Now().Add(2 * time.Minute) // nach einem Fehler in zwei Minuten noch einmal
		return
	}
	s.v64.lastErr.Store(nil)
	st.next = time.Now().Add(v64Every)
}

// v64Fetch holt die Liste von ipv64 (unveraendert = 304) und legt sie in den Zwischenspeicher.
func (s *Server) v64Fetch(ctx context.Context, cache, etag string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(s.cfg.APIURL, "/")+"/cdn64o/edge/v64", nil)
	if err != nil {
		return etag, err
	}
	req.Header.Set("Authorization", "Bearer "+s.cfg.APISecret)
	req.Header.Set("User-Agent", "cdn64-edge/"+s.version)
	if etag != "" && s.v64.set.Load() != nil {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := s.apist.client.Do(req)
	if err != nil {
		return etag, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		s.v64.updated.Store(time.Now().Unix())
		return etag, nil
	}
	if resp.StatusCode != http.StatusOK {
		return etag, fmt.Errorf("http %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, v64Max+1))
	if err != nil {
		return etag, err
	}
	if len(raw) > v64Max || bytes.Contains(bytes.ToLower(raw[:min(len(raw), 512)]), []byte("<html")) {
		return etag, fmt.Errorf("no list (%d bytes)", len(raw))
	}
	list, err := shield.ParseList(bytes.NewReader(raw))
	if err != nil || len(list) == 0 {
		return etag, fmt.Errorf("empty list")
	}
	list, skipped := v64Nets(list)
	if skipped > 0 {
		s.log.Warn("v64 blocklist: networks too large, skipped", "count", skipped)
	}
	if len(list) == 0 {
		return etag, fmt.Errorf("no usable entries")
	}
	s.v64.set.Store(shield.BuildSet([][]netip.Prefix{list}, nil))
	s.v64.updated.Store(time.Now().Unix())
	if _, block := s.v64Hosts(); block > 0 { // neu gelistete Besucher: laufende Verbindungen trennen
		if n := s.recheckLive(); n > 0 {
			s.log.Info("connections closed after v64 blocklist update", "count", n)
		}
	}
	tmp := cache + ".tmp"
	if os.WriteFile(tmp, raw, 0o640) == nil {
		_ = os.Rename(tmp, cache)
	}
	s.log.Info("v64 blocklist loaded", "entries", len(list), "skipped", skipped)
	return resp.Header.Get("ETag"), nil
}
