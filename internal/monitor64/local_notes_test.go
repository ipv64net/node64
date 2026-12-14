package monitor64

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ipv64net/node64/internal/m64agent"
	"github.com/ipv64net/node64/internal/m64proto"
	"github.com/ipv64net/node64/internal/monitor64/eval"
	"github.com/ipv64net/node64/internal/monitor64/model"
	"github.com/ipv64net/node64/internal/monitor64/model/modeltest"
)

// #328: Hinweise des Agents zu eigenen Skripten (local.d abgelehnt, Skript abgelehnt, Zeitlimit ...) gingen an der
// Node verloren. Sie stehen jetzt am Zugang und bei "Verbindung testen" - als Hinweis, nicht als Fehler.

const (
	noteRejected = `check.ps1 ignored: owned by PC\dennis (not SYSTEM or Administrators)`
	noteFirstOld = "slow.ps1: running for the first time - result follows with the next query" // Text der Agents bis 0.1.12
	noteLabelDE  = "Hinweise des Agents zu eigenen Skripten (local.d): "
)

// scriptHost liefert Berichte eines Hosts mit eigenen Skripten: die Dienste local und die Hinweise notes dazu.
type scriptHost struct {
	mu    sync.Mutex
	t     int64
	local []m64proto.LocalCheck
	notes []string
}

func (s *scriptHost) Collect(context.Context, []string) *m64proto.Report {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.t += 60_000
	rep := &m64proto.Report{V: 1, Time: s.t, Mem: &m64proto.Mem{Total: 1000, Available: 500},
		FS: []m64proto.FS{{Mount: "/", Total: 100, Used: 40, Avail: 60}}, Local: append([]m64proto.LocalCheck(nil), s.local...)}
	for _, n := range s.notes {
		rep.Notes = append(rep.Notes, m64proto.SectionNote{Section: m64proto.SecLocal, Note: n})
	}
	return rep
}

func (s *scriptHost) set(notes ...string) { s.mu.Lock(); s.notes = notes; s.mu.Unlock() }

func TestLocalNote(t *testing.T) {
	rep := &m64proto.Report{Time: 1000, Notes: []m64proto.SectionNote{
		{Section: m64proto.SecUpdates, Note: m64proto.HintNoPkgManager}, // anderer Abschnitt: nicht am Zugang
		{Section: m64proto.SecLocal, Note: noteRejected},
		{Section: m64proto.SecLocal, Note: noteFirstOld},
		{Section: m64proto.SecLocal, Note: "300/new.ps1" + m64proto.LocalFirstRun},
		{Section: m64proto.SecLocal, Note: "big.ps1: 3 unreadable lines"},
	}}
	MapReport(nil, rep)
	got := localNote(rep)
	if de := modeltest.DE(got); de != noteLabelDE+noteRejected+"; big.ps1: 3 unreadable lines" {
		t.Fatalf("de %q", de)
	}
	if en := modeltest.EN(got); !strings.HasPrefix(en, "Agent notes on own scripts (local.d): check.ps1 ignored") {
		t.Fatalf("en %q", en)
	}
	if strings.Contains(got, "first time") {
		t.Fatalf("first run shown: %q", got)
	}
	// kein Fehler und kein Teilfehler: nichts haelt Dienste fest oder stoert den Zugang
	if err := sectionErrors(rep); err != nil {
		t.Fatalf("notes became an error: %v", err)
	}
	// nur der erste Lauf bzw. gar keine Hinweise: nichts; auch ohne MapReport davor
	for _, r := range []*m64proto.Report{nil, {}, {Notes: []m64proto.SectionNote{{Section: m64proto.SecLocal, Note: noteFirstOld}}},
		{Notes: []m64proto.SectionNote{{Section: m64proto.SecSmart, Note: "smartctl fehlt"}}}} {
		if got := localNote(r); got != "" {
			t.Errorf("%+v: %q", r, got)
		}
	}
	// viele bzw. lange Hinweise sind begrenzt, ein Token des Hosts wird nicht uebersetzt
	many := &m64proto.Report{}
	for i := range maxLocalNotes + 4 {
		many.Notes = append(many.Notes, m64proto.SectionNote{Section: m64proto.SecLocal, Note: string(rune('a'+i)) + ".txt ignored: i18n:monitor64.state.crit " + strings.Repeat("x", 500)})
	}
	got = localNote(many)
	if n := strings.Count(got, " ignored: "); n != maxLocalNotes || !strings.HasSuffix(got, "; +4") || len([]rune(got)) > maxLocalNotes*320+100 {
		t.Fatalf("limit: %d notes, %d runes", n, len([]rune(got)))
	}
	if keys := model.Keys(got); len(keys) != 1 || keys[0] != "monitor64.txt.local_notes" || strings.Contains(modeltest.DE(got), "Kritisch") {
		t.Fatalf("host token: %v", keys)
	}
}

// agentWith startet einen Agent im Prozess mit dem Schluessel der Node und liefert seinen Port.
func agentWith(t *testing.T, m *Module, col m64agent.Collector) (srv *m64agent.Server, port string) {
	t.Helper()
	line, err := m.PublicKeyLine(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keys := filepath.Join(dir, "keys")
	if err := os.WriteFile(keys, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hk, err := m64agent.LoadOrCreateHostKey(filepath.Join(dir, "hostkey"))
	if err != nil {
		t.Fatal(err)
	}
	srv, err = m64agent.New(m64agent.Config{HostKey: hk, KeysFile: keys, Collector: col, Version: "0.1.12"})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	_, port, _ = net.SplitHostPort(ln.Addr().String())
	return srv, port
}

// Abfrage-Betrieb: der Hinweis steht am Zugang und bei "Verbindung testen"; der Zugang gilt nicht als gestoert, es
// entsteht kein Problem und keine Meldung, die Dienste der uebrigen Skripte bleiben, wie sie sind.
func TestLocalNotesAtAccess(t *testing.T) {
	ctx := context.Background()
	m, alerts, amu := newTestModule(t)
	if err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Stop(ctx) })
	sh := &scriptHost{local: []m64proto.LocalCheck{{Name: "backup", State: 0, Text: "ok", Script: "backup.ps1"}}}
	sh.set(noteRejected, noteFirstOld)
	srv, port := agentWith(t, m, sh)
	h := &Host{Name: "win01", Address: "127.0.0.1", Kind: "windows-agent", IntervalSec: 60}
	if err := m.store.SaveHost(ctx, h, SystemActor); err != nil {
		t.Fatal(err)
	}
	acc := &Access{HostUID: h.UID, Type: "agent", Config: []byte(`{"port":` + port + `}`), Enabled: true}
	if err := m.store.SaveAccess(ctx, acc, false, SystemActor); err != nil {
		t.Fatal(err)
	}
	m.ReloadHost(ctx, h.UID)
	rt := m.rtOf(h.UID)
	m.poll(ctx, rt)
	adoptAll(t, m, h.UID)
	for range vanishRounds + eval.UnreachableRounds + 1 {
		m.poll(ctx, rt)
	}
	v := rt.getView()
	if v == nil || len(v.Accesses) != 1 {
		t.Fatalf("view %+v", v)
	}
	av := v.Accesses[0]
	if !av.OK || av.Error != "" || av.Failures != 0 {
		t.Fatalf("access counts as failing: %+v", av)
	}
	if de := modeltest.DE(av.Note); de != noteLabelDE+noteRejected {
		t.Fatalf("note at the access: %q", de)
	}
	if v.State != eval.OK || v.View != eval.ViewOK {
		t.Fatalf("host state %s / %s", v.State, v.View)
	}
	seen := false
	for _, s := range v.Services {
		if s.Kind == "access" || s.State != eval.OK || s.Vanished {
			t.Errorf("service %s: kind %s state %s vanished %v", s.Key, s.Kind, s.State, s.Vanished)
		}
		seen = seen || s.Key == "local:backup"
	}
	if !seen || vanished(t, m, h.UID, "local:backup") {
		t.Fatalf("local:backup missing or vanished: %+v", v.Services)
	}
	if open := m.loadOpen(ctx, h.UID); len(open) != 0 {
		t.Fatalf("open problems: %+v", open)
	}
	amu.Lock()
	n := len(*alerts)
	amu.Unlock()
	if n != 0 {
		t.Fatalf("%d alerts", n)
	}
	// Host-Seite (API): der Hinweis kommt beim Zugang an
	hd, err := m.hostDetail(ctx, h.UID)
	if err != nil || len(hd.Accesses) != 1 || hd.Accesses[0].Note != av.Note || hd.Accesses[0].Error != "" || !hd.Accesses[0].OK {
		t.Fatalf("host detail: %v %+v", err, hd.Accesses)
	}
	if b, _ := json.Marshal(hd.Accesses[0]); !strings.Contains(string(b), `"note":"`) {
		t.Fatalf("json: %s", b)
	}
	// "Verbindung testen": verbunden, ohne Fehler, Hinweis als Warnung
	res := m.testAccess(ctx, h, Access{Type: "agent", Config: acc.Config})
	if !res.OK || res.Error != "" || modeltest.DE(res.Warning) != noteLabelDE+noteRejected || len(res.Services) < 3 {
		t.Fatalf("test: %+v", res)
	}
	// nur noch der erste Lauf eines Skripts (alter und neuer Agent): kein Hinweis
	sh.set(noteFirstOld, "new.ps1"+m64proto.LocalFirstRun)
	m.poll(ctx, rt)
	if av := rt.getView().Accesses[0]; !av.OK || av.Note != "" || av.Error != "" {
		t.Fatalf("first run shown at the access: %+v", av)
	}
	if res := m.testAccess(ctx, h, Access{Type: "agent", Config: acc.Config}); !res.OK || res.Warning != "" || res.Error != "" {
		t.Fatalf("first run shown in the test: %+v", res)
	}
	// Agent nicht erreichbar: der alte Hinweis bleibt nicht stehen
	sh.set(noteRejected)
	m.poll(ctx, rt)
	if rt.getView().Accesses[0].Note == "" {
		t.Fatal("note missing again")
	}
	_ = srv.Close()
	m.poll(ctx, rt)
	if av := rt.getView().Accesses[0]; av.OK || av.Note != "" || av.Error == "" {
		t.Fatalf("agent gone: %+v", av)
	}
}

// Push-Betrieb: dasselbe ueber den laufenden Client des Zugangs.
func TestLocalNotesPush(t *testing.T) {
	ctx := context.Background()
	e, port, uid, acc := pushEnv(t)
	var cfg accessConfig
	_ = json.Unmarshal(acc.Config, &cfg)
	sh := &scriptHost{local: []m64proto.LocalCheck{{Name: "backup", State: 0, Text: "ok", Script: "backup.ps1"}}}
	sh.set(noteRejected, noteFirstOld)
	pushAgentWith(t, e.m, port, cfg.Token, sh)
	var res testResult
	rec := e.do("POST", "/api/monitor64/access/"+acc.UID+"/test", nil)
	decodeBody(t, rec.Body.Bytes(), &res)
	if rec.Code != 200 || !res.OK || res.Error != "" || modeltest.DE(res.Warning) != noteLabelDE+noteRejected {
		t.Fatalf("test: %d %+v", rec.Code, res)
	}
	rt := e.m.rtOf(uid)
	e.m.poll(ctx, rt)
	v := rt.getView()
	if v == nil || len(v.Accesses) != 1 {
		t.Fatalf("view %+v", v)
	}
	if av := v.Accesses[0]; !av.OK || av.Error != "" || av.Failures != 0 || av.Note != res.Warning {
		t.Fatalf("access: %+v", av)
	}
	if open := e.m.loadOpen(ctx, uid); len(open) != 0 {
		t.Fatalf("open problems: %+v", open)
	}
	sh.set(noteFirstOld)
	e.m.poll(ctx, rt)
	if av := rt.getView().Accesses[0]; !av.OK || av.Note != "" {
		t.Fatalf("first run shown: %+v", av)
	}
}
