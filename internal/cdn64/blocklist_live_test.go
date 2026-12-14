package cdn64

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/ipv64api"
	"github.com/ipv64net/node64/internal/secrets"
)

const testHoneypotIndex = `{"version":1,"lists":[
 {"id":"v64","name":"v64 blocklist","category":"honeypot","description":"Attackers seen by ipv64 Honeypot64 sensors","license":"ipv64","files":{"all":"ipv64_blocklist_v64.txt"}},
 {"id":"v64_ssh","name":"v64 SSH","category":"honeypot","description":"SSH attackers","files":{"all":"ipv64_blocklist_v64_ssh.txt"}},
 {"id":"v64_neu","name":"v64 new","category":"honeypot","description":"Something new","files":{"all":"ipv64_blocklist_v64_neu.txt"}},
 {"id":"feodo","name":"abuse.ch Feodo Tracker","category":"botnet","files":{"all":"ipv64_blocklist_feodo.txt"}}],
 "combined":[{"id":"all","name":"All","files":{"all":"ipv64_blocklist_all.txt"}}]}`

const (
	tokLive   = "LiveToken0123456789abcdefABCDEFx" // 32 Zeichen, berechtigt
	tokDaily  = "DailyToken123456789abcdefABCDEFx" // gueltig, aber ohne Berechtigung: aeltere Antwort von ipv64 (oeffentlicher Stand mit Kopfzeile daily)
	tokDenied = "DeniedToken23456789abcdefABCDEFx" // ohne Berechtigung: 403
	tokBusy   = "BusyToken0123456789abcdefABCDEFx" // gedrosselt: 429
)

// Katalog: Kategorie honeypot mit eigenen Namen/Uebersetzungen fuer bekannte IDs, Text aus index.json fuer neue.
func TestParseBlIndexHoneypot(t *testing.T) {
	cat, _, err := parseBlIndex([]byte(testHoneypotIndex))
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]BlocklistInfo{}
	for _, b := range cat {
		by[b.ID] = b
	}
	if v := by["v64"]; v.Category != blCatHoneypot || v.Name != "v64 Blocklist" || v.Desc != "cdn64.bl.desc.v64" || v.Text == "" {
		t.Fatalf("v64: %+v", v)
	}
	if v := by["v64_ssh"]; v.Name != "v64 SSH" || v.Desc != "" || v.Text != "SSH attackers" { // keine eigene Uebersetzung mehr
		t.Fatalf("v64_ssh: %+v", v)
	}
	if v := by["v64_neu"]; v.Category != blCatHoneypot || v.Desc != "" || v.Text != "Something new" || v.Name != "v64 new" {
		t.Fatalf("v64_neu: %+v", v)
	}
	if blKnown["v64"] == "" || blKnown["v64_ssh"] != "" {
		t.Error("blKnown: only v64 of the v64 lists")
	}
}

// syncBuf: Log-Ziel fuer Tests (die Schleife loggt nebenher).
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// Listen-Token: verschluesselt gespeichert, Live-URL mit Token; ohne Token oder ohne Berechtigung (403, Kopfzeile
// daily) wird die v64 Blocklist nicht verwendet und der oeffentliche Stand nie geladen; Token nie in Fehlern, Log,
// API oder Export.
func TestBlocklistLiveToken(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	box, _ := secrets.New(key)
	e.m.SetSecrets(box)
	logs := &syncBuf{}
	e.m.log = slog.New(slog.NewTextHandler(logs, nil))
	var paths sync.Map
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		paths.Store(r.URL.Path, true)
		w.Header().Set("Content-Type", "text/plain")
		switch r.URL.Path {
		case "/index.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(testHoneypotIndex))
		case "/ipv64_blocklist_v64.txt":
			_, _ = w.Write([]byte("198.51.100.1\n"))
		case "/live/" + tokLive + "/ipv64_blocklist_v64.txt":
			w.Header().Set("X-IPv64-List", "live")
			_, _ = w.Write([]byte("198.51.100.1\n198.51.100.2\n203.0.113.0/24\n"))
		case "/live/" + tokDaily + "/ipv64_blocklist_v64.txt":
			w.Header().Set("X-IPv64-List", "daily")
			_, _ = w.Write([]byte("198.51.100.1\n"))
		case "/live/" + tokBusy + "/ipv64_blocklist_v64.txt":
			w.Header().Set("Retry-After", "120")
			http.Error(w, "too many", http.StatusTooManyRequests)
		default:
			http.Error(w, "forbidden", http.StatusForbidden)
		}
	}))
	defer srv.Close()
	e.m.bl.base = srv.URL + "/"
	e.m.SetDataDir(t.TempDir())
	if err := e.m.blFetchIndex(ctx); err != nil {
		t.Fatal(err)
	}
	state := func() BlocklistState {
		e.m.bl.mu.Lock()
		defer e.m.bl.mu.Unlock()
		return *e.m.bl.stateOf("v64")
	}

	nets := func() int {
		e.m.bl.mu.Lock()
		defer e.m.bl.mu.Unlock()
		return len(e.m.bl.nets["v64"])
	}
	cache := filepath.Join(e.m.blCacheDir(), "v64.txt")

	// ohne Token: die Liste wird nicht verwendet, der oeffentliche Stand nicht geladen
	if err := e.m.blFetch(ctx, "v64"); err != nil {
		t.Fatal(err)
	}
	if st := state(); st.Edition != "" || st.Entries != 0 || !st.LiveDenied || st.LiveError != "" || st.Error != "" || nets() != 0 {
		t.Fatalf("no token: %+v", st)
	}

	// Format
	for _, bad := range []string{"kurz", tokLive + "x", strings.Repeat("a", 31) + "/", "../" + tokLive[3:]} {
		if err := e.m.blSetToken(ctx, bad); err == nil {
			t.Fatalf("token %q accepted", bad)
		}
	}

	// mit Token: live, verschluesselt gespeichert
	if err := e.m.blSetToken(ctx, " "+tokLive+" "); err != nil {
		t.Fatal(err)
	}
	if v := e.m.core.SettingOr(ctx, setBlockToken, ""); !strings.HasPrefix(v, "enc:v1:") || strings.Contains(v, tokLive) {
		t.Fatalf("token not encrypted: %q", v)
	}
	if e.m.blTokenOf(ctx, setBlockToken) != tokLive {
		t.Fatal("token not readable")
	}
	if err := e.m.blFetch(ctx, "v64"); err != nil {
		t.Fatal(err)
	}
	if _, ok := paths.Load("/live/" + tokLive + "/ipv64_blocklist_v64.txt"); !ok {
		t.Fatal("live url not used")
	}
	if st := state(); st.Edition != "live" || st.Entries != 3 || st.LiveDenied || st.LiveError != "" || st.Error != "" {
		t.Fatalf("live: %+v", st)
	}

	if _, err := os.Stat(cache); err != nil {
		t.Fatalf("live list not cached: %v", err)
	}

	// gedrosselt (429, Token gilt fuer alle Nodes): vorhandener Stand bleibt, kein Fehler
	if err := e.m.blSetToken(ctx, tokBusy); err != nil {
		t.Fatal(err)
	}
	if err := e.m.blFetch(ctx, "v64"); err != nil {
		t.Fatal(err)
	}
	if st := state(); st.Edition != "live" || st.Entries != 3 || st.Error != "" || st.LiveError != "" || st.LiveDenied {
		t.Fatalf("throttled with list: %+v", st)
	}

	// Token ohne Berechtigung, aeltere Antwort von ipv64 (oeffentlicher Stand mit X-IPv64-List: daily): Liste verworfen,
	// auch der Zwischenspeicher (sonst gaelte sie nach einem Neustart wieder)
	if err := e.m.blSetToken(ctx, tokDaily); err != nil {
		t.Fatal(err)
	}
	if err := e.m.blFetch(ctx, "v64"); err != nil {
		t.Fatal(err)
	}
	if st := state(); st.Edition != "" || !st.LiveDenied || st.LiveError != "HTTP 403" || st.Entries != 0 || st.Error != "" || nets() != 0 {
		t.Fatalf("daily header: %+v", st)
	}
	if _, err := os.Stat(cache); !os.IsNotExist(err) {
		t.Fatalf("cache kept after denial: %v", err)
	}
	e.m.blRebuild(ctx)
	if e.m.bl.Blocked(netip.MustParseAddr("198.51.100.1")) {
		t.Fatal("denied list still blocks")
	}

	// gedrosselt ohne geladenen Stand: Fehler, kein Rueckfall auf den oeffentlichen Stand
	if err := e.m.blSetToken(ctx, tokBusy); err != nil {
		t.Fatal(err)
	}
	if err := e.m.blFetch(ctx, "v64"); err == nil || nets() != 0 {
		t.Fatalf("throttled without list: err %v nets %d", err, nets())
	}

	// wieder berechtigt: Liste kommt zurueck
	if err := e.m.blSetToken(ctx, tokLive); err != nil {
		t.Fatal(err)
	}
	if err := e.m.blFetch(ctx, "v64"); err != nil {
		t.Fatal(err)
	}
	if st := state(); st.Edition != "live" || st.Entries != 3 || st.LiveDenied {
		t.Fatalf("entitled again: %+v", st)
	}

	// keine Berechtigung (403): Liste verworfen, Grund sichtbar
	if err := e.m.blSetToken(ctx, tokDenied); err != nil {
		t.Fatal(err)
	}
	if err := e.m.blFetch(ctx, "v64"); err != nil {
		t.Fatal(err)
	}
	if st := state(); st.Edition != "" || !st.LiveDenied || st.LiveError != "HTTP 403" || st.Entries != 0 || st.Error != "" || nets() != 0 {
		t.Fatalf("403: %+v", st)
	}
	if _, err := os.Stat(cache); !os.IsNotExist(err) {
		t.Fatalf("cache kept after 403: %v", err)
	}
	if _, ok := paths.Load("/ipv64_blocklist_v64.txt"); ok {
		t.Fatal("public v64 file loaded")
	}

	// andere Listen bleiben beim oeffentlichen Pfad
	if _, ok := paths.Load("/live/" + tokDenied + "/ipv64_blocklist_feodo.txt"); ok {
		t.Fatal("non-honeypot list loaded live")
	}

	// Netzfehler mit Token: Token nicht in Fehler, Zustand oder Log
	if err := e.m.blSetToken(ctx, tokLive); err != nil {
		t.Fatal(err)
	}
	// fruehere Teillisten der v64 Blocklist gelten als die Hauptliste (keine Luecke im Schutz)
	if err := e.m.core.SetSetting(ctx, setBlocklists, "v64_ssh,v64_web"); err != nil {
		t.Fatal(err)
	}
	if got := e.m.blEnabled(ctx); len(got) != 1 || got[0] != "v64" {
		t.Fatalf("old sub-lists: %v", got)
	}
	if err := e.m.core.SetSetting(ctx, setBlocklists, "v64"); err != nil {
		t.Fatal(err)
	}
	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close()
	e.m.bl.base = dead.URL + "/"
	err := e.m.blFetch(ctx, "v64")
	if err == nil || strings.Contains(err.Error(), tokLive) || !strings.Contains(err.Error(), "***") {
		t.Fatalf("masked error: %v", err)
	}
	e.m.blRefresh(ctx)
	if st := state(); st.Error == "" || strings.Contains(st.Error, tokLive) {
		t.Fatalf("state error: %+v", st)
	}
	for _, tok := range []string{tokLive, tokDaily, tokDenied} {
		if strings.Contains(logs.String(), tok) {
			t.Fatalf("token in log: %s", logs.String())
		}
	}
	if !strings.Contains(logs.String(), "blocklist not loaded") {
		t.Fatalf("no warning logged: %s", logs.String())
	}
	e.m.bl.base = srv.URL + "/"

	// Export: kein Token
	e.enable(t)
	exp, err := e.m.Export(ctx)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(exp)
	if strings.Contains(string(raw), setBlockToken) || strings.Contains(string(raw), tokLive) || strings.Contains(string(raw), "enc:v1:") {
		t.Fatalf("token exported: %s", raw)
	}
	b := newEnv(t)
	b.enable(t)
	if _, err := b.m.Import(ctx, json.RawMessage(`{"settings":{"cdn64.blocklist_token":"`+tokLive+`"}}`)); err != nil {
		t.Fatal(err)
	}
	if b.m.core.SettingOr(ctx, setBlockToken, "") != "" {
		t.Fatal("token imported")
	}

	// API: token_set, Token nie in der Antwort; PUT nur token laesst die Listen
	api := func(method, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		e.mux.ServeHTTP(rec, httptest.NewRequest(method, "/api/cdn64/blocklists", strings.NewReader(body)))
		return rec
	}
	rec := api("GET", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"token_set":true`) || strings.Contains(rec.Body.String(), tokLive) {
		t.Fatalf("get: %d %s", rec.Code, rec.Body)
	}
	if rec := api("PUT", `{"token":"zu-kurz"}`); rec.Code != 422 {
		t.Fatalf("bad token: %d %s", rec.Code, rec.Body)
	}
	rec = api("PUT", `{"token":"`+tokDaily+`"}`)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), tokDaily) || !strings.Contains(rec.Body.String(), `"token_set":true`) {
		t.Fatalf("put token: %d %s", rec.Code, rec.Body)
	}
	if e.m.blTokenOf(ctx, setBlockToken) != tokDaily || e.m.core.SettingOr(ctx, setBlocklists, "") != "v64" {
		t.Fatal("put token: token not set or lists changed")
	}
	rec = api("PUT", `{"token":""}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"token_set":false`) || e.m.core.SettingOr(ctx, setBlocklists, "") != "v64" {
		t.Fatalf("delete token: %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(logs.String(), tokDaily) {
		t.Fatal("token in log")
	}
	// Freigabeliste allein laesst die eingeschalteten Listen; enabled allein laesst die Freigabeliste
	rec = api("PUT", `{"allow":["192.0.2.7"]}`)
	if rec.Code != 200 || e.m.core.SettingOr(ctx, setBlocklists, "") != "v64" || e.m.core.SettingOr(ctx, setBlockAllow, "") != "192.0.2.7" {
		t.Fatalf("allow only: %d %s lists=%q", rec.Code, rec.Body, e.m.core.SettingOr(ctx, setBlocklists, ""))
	}
	// mit einer oeffentlichen Liste: die v64 Blocklist ist hier ohne Token je nach Stand des Hintergrund-Abrufs gerade
	// angeboten oder nicht und bliebe im zweiten Fall vorgemerkt (TestBlocklistAutoToken) - das machte den Test zeitabhaengig
	if err := e.m.core.SetSetting(ctx, setBlocklists, "feodo"); err != nil {
		t.Fatal(err)
	}
	rec = api("PUT", `{"enabled":[]}`)
	if rec.Code != 200 || e.m.core.SettingOr(ctx, setBlocklists, "") != "" || e.m.core.SettingOr(ctx, setBlockAllow, "") != "192.0.2.7" {
		t.Fatalf("enabled only: %d %s", rec.Code, rec.Body)
	}
	rec = api("PUT", `{}`)
	if rec.Code != 200 || e.m.core.SettingOr(ctx, setBlockAllow, "") != "192.0.2.7" {
		t.Fatalf("empty body: %d %s", rec.Code, rec.Body)
	}
}

// tokenAPI: ipv64 mit zentralem API-Key, liefert das Listen-Token und die Berechtigung (OnlineAPI eingebettet: andere
// Aufrufe nicht noetig).
type tokenAPI struct {
	OnlineAPI
	tok   atomic.Value // string
	deny  atomic.Bool  // Account bekommt die Liste nicht
	calls atomic.Int64
}

func (a *tokenAPI) Ready(context.Context) bool { return true }
func (a *tokenAPI) ListToken(context.Context) (*ipv64api.ListToken, error) {
	a.calls.Add(1)
	return &ipv64api.ListToken{Token: a.tok.Load().(string), Live: !a.deny.Load()}, nil
}

// v64 Blocklist ueber den zentralen API-Key: PROXY64 fragt die Berechtigung ab und holt das Listen-Token selbst. Die
// Liste wird nur angeboten, wenn der Account sie bekommt; ein bei ipv64 unbekanntes Token (404) wird sofort neu
// geholt; lehnt ipv64 das Token von Hand ab, gilt das des verbundenen Accounts.
func TestBlocklistAutoToken(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	box, _ := secrets.New(key)
	e.m.SetSecrets(box)
	logs := &syncBuf{}
	e.m.log = slog.New(slog.NewTextHandler(logs, nil))
	const tokNew = "NewToken00123456789abcdefABCDEFx" // im Account neu erzeugt
	gone := atomic.Bool{}
	var liveHits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/live/") {
			liveHits.Add(1)
		}
		switch r.URL.Path {
		case "/index.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(testHoneypotIndex))
		case "/ipv64_blocklist_v64.txt", "/ipv64_blocklist_feodo.txt":
			_, _ = w.Write([]byte("198.51.100.1\n"))
		case "/live/" + tokLive + "/ipv64_blocklist_v64.txt":
			if gone.Load() {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("X-IPv64-List", "live")
			_, _ = w.Write([]byte("198.51.100.1\n198.51.100.2\n"))
		case "/live/" + tokNew + "/ipv64_blocklist_v64.txt":
			w.Header().Set("X-IPv64-List", "live")
			_, _ = w.Write([]byte("198.51.100.1\n198.51.100.2\n198.51.100.3\n"))
		case "/live/" + tokDenied + "/ipv64_blocklist_v64.txt":
			w.Header().Set("X-IPv64-List", "denied")
			http.Error(w, "denied", http.StatusForbidden)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	e.m.bl.base = srv.URL + "/"
	e.m.SetDataDir(t.TempDir())
	state := func() BlocklistState {
		e.m.bl.mu.Lock()
		defer e.m.bl.mu.Unlock()
		return *e.m.bl.stateOf("v64")
	}
	listed := func() bool { // steht die v64 Blocklist in der Auswahl (Seite und API)?
		for _, st := range e.m.blStates(ctx) {
			if st.ID == "v64" {
				return true
			}
		}
		return false
	}
	view := func() blocklistsView { return e.m.blView(httptest.NewRequest(http.MethodGet, "/", nil)) }
	auto := func() string { return e.m.blTokenOf(ctx, setBlockTokenAuto) }

	// ohne API-Key und ohne Token: die Liste wird nicht angeboten, eine eingeschaltete bleibt vorgemerkt
	if err := e.m.core.SetSetting(ctx, setBlocklists, "feodo,v64"); err != nil {
		t.Fatal(err)
	}
	e.m.blRefresh(ctx)
	if listed() || view().V64 || liveHits.Load() != 0 {
		t.Fatalf("offered without account: listed %v hits %d", listed(), liveHits.Load())
	}
	if got := e.m.blKeepHidden(ctx, []string{"feodo"}, false); len(got) != 2 || got[1] != "v64" {
		t.Fatalf("hidden list dropped on save: %v", got)
	}
	// API: GET zeigt die Liste nicht, PUT mit der gesehenen Auswahl schaltet sie nicht ab
	rec := httptest.NewRecorder() // Handler direkt: mit eingeschaltetem Modul liefe die Schleife im Hintergrund mit
	e.m.apiBlocklistsPut(rec, httptest.NewRequest("PUT", "/api/cdn64/blocklists", strings.NewReader(`{"enabled":["feodo"]}`)))
	<-e.m.bl.kick
	if rec.Code != 200 || e.m.core.SettingOr(ctx, setBlocklists, "") != "feodo,v64" || strings.Contains(rec.Body.String(), `"id":"v64"`) {
		t.Fatalf("api put dropped the hidden list: %d lists=%q", rec.Code, e.m.core.SettingOr(ctx, setBlocklists, ""))
	}

	// API-Key, Account nicht berechtigt: weiter nicht angeboten, kein Abruf der Liste, kein Hinweis zum Token
	api := &tokenAPI{}
	api.tok.Store(tokLive)
	api.deny.Store(true)
	e.m.SetOnlineAPI(api)
	e.m.blRefresh(ctx)
	if v := view(); listed() || v.V64 || v.TokenBad != "" || liveHits.Load() != 0 || api.calls.Load() != 1 {
		t.Fatalf("offered without entitlement: listed %v hits %d calls %d", listed(), liveHits.Load(), api.calls.Load())
	}
	if st := state(); !st.LiveDenied || st.Entries != 0 {
		t.Fatalf("not entitled: %+v", st)
	}

	// berechtigt (z. B. Sensor meldet wieder): die vorgemerkte Liste laedt von selbst, Token verschluesselt gemerkt
	api.deny.Store(false)
	e.m.blRefresh(ctx)
	if v := view(); !listed() || !v.V64 || v.TokenSet || !v.TokenAuto {
		t.Fatalf("entitled: listed %v view %+v", listed(), v)
	}
	if st := state(); st.Edition != "live" || st.Entries != 2 || st.LiveDenied {
		t.Fatalf("live: %+v", st)
	}
	if v := e.m.core.SettingOr(ctx, setBlockTokenAuto, ""); !strings.HasPrefix(v, "enc:v1:") || strings.Contains(v, tokLive) {
		t.Fatalf("auto token not encrypted: %q", v)
	}
	if got := e.m.blKeepHidden(ctx, []string{"feodo"}, true); len(got) != 1 {
		t.Fatalf("offered list kept against the form: %v", got)
	}
	// Seite ohne die Liste aufgebaut, beim Speichern ist sie inzwischen angeboten: sie bleibt eingeschaltet
	if got := e.m.blKeepHidden(ctx, []string{"feodo"}, false); len(got) != 2 {
		t.Fatalf("stale form switched the list off: %v", got)
	}

	// ohne eingeschaltete v64-Liste fragt PROXY64 nicht bei jedem Lauf nach, nach "jetzt aktualisieren" schon
	if err := e.m.core.SetSetting(ctx, setBlocklists, "feodo"); err != nil {
		t.Fatal(err)
	}
	n := api.calls.Load()
	e.m.blRefresh(ctx)
	e.m.blRefresh(ctx)
	if api.calls.Load() != n || !listed() {
		t.Fatalf("asked without honeypot list: %d -> %d, listed %v", n, api.calls.Load(), listed())
	}
	e.m.blKick(ctx)
	<-e.m.bl.kick
	e.m.blRefresh(ctx)
	if api.calls.Load() != n+1 {
		t.Fatalf("kick did not ask again: %d -> %d", n, api.calls.Load())
	}
	if err := e.m.core.SetSetting(ctx, setBlocklists, "v64"); err != nil {
		t.Fatal(err)
	}
	e.m.blRefresh(ctx)

	// Token im Account neu erzeugt (das gemerkte ist bei ipv64 unbekannt, 404): im selben Lauf neu geholt und geladen
	gone.Store(true)
	api.tok.Store(tokNew)
	if err := e.m.core.SetSetting(ctx, setBlockTokenAuto, box.Encrypt(tokLive)); err != nil { // noch das alte gemerkt
		t.Fatal(err)
	}
	e.m.bl.mu.Lock()
	e.m.bl.v64At = time.Now() // die Abfrage zu Beginn des Laufs liefe sonst schon mit dem neuen Token
	e.m.bl.mu.Unlock()
	if err := e.m.blFetch(ctx, "v64"); err != nil {
		t.Fatal(err)
	}
	if st := state(); auto() != tokNew || st.Edition != "live" || st.Entries != 3 || st.LiveDenied {
		t.Fatalf("regenerated token: auto ok %v %+v", auto() == tokNew, st)
	}

	// ipv64 kennt auch das neu geholte Token nicht: Liste nicht verwendet, Token verworfen, Meldung statt "nicht berechtigt"
	api.tok.Store(tokLive)
	if err := e.m.core.SetSetting(ctx, setBlockTokenAuto, box.Encrypt(tokLive)); err != nil {
		t.Fatal(err)
	}
	if err := e.m.blFetch(ctx, "v64"); err != nil {
		t.Fatal(err)
	}
	if st := state(); auto() != "" || st.Edition != "" || !st.LiveDenied || st.LiveError != "HTTP 404" || st.Entries != 0 {
		t.Fatalf("404 twice: auto %q %+v", auto(), st)
	}
	if !listed() { // der Account ist berechtigt: die Liste bleibt sichtbar, mit der Antwort von ipv64
		t.Fatal("entitled account: list hidden after 404")
	}
	gone.Store(false)
	e.m.blRefresh(ctx)
	if st := state(); st.Edition != "live" || st.Entries != 2 {
		t.Fatalf("back: %+v", st)
	}

	// Token von Hand, das ipv64 ablehnt (veraltet bzw. Account dazu nicht berechtigt): Hinweis am Token, die Liste
	// laedt mit dem Token des verbundenen Accounts weiter
	if err := e.m.blSetToken(ctx, tokDenied); err != nil {
		t.Fatal(err)
	}
	e.m.blRefresh(ctx)
	if v := view(); !v.TokenSet || v.TokenBad != "HTTP 403" || !listed() {
		t.Fatalf("stale manual token: %+v listed %v", v, listed())
	}
	if st := state(); st.Edition != "live" || st.Entries != 2 || st.LiveDenied {
		t.Fatalf("fallback to the account token: %+v", st)
	}
	// ... und ohne berechtigten Account dahinter: nicht angeboten
	api.deny.Store(true)
	e.m.blRefresh(ctx)
	if v := view(); listed() || v.V64 || v.TokenBad != "HTTP 403" {
		t.Fatalf("stale manual token, account not entitled: %+v listed %v", v, listed())
	}
	// gueltiges Token von Hand (anderer Account): angeboten und geladen, auch wenn der verbundene nicht berechtigt ist
	if err := e.m.blSetToken(ctx, tokNew); err != nil {
		t.Fatal(err)
	}
	e.m.blRefresh(ctx)
	if v := view(); !listed() || v.TokenBad != "" || state().Entries != 3 {
		t.Fatalf("manual token of another account: %+v %+v", v, state())
	}
	for _, tok := range []string{tokLive, tokNew, tokDenied} {
		if strings.Contains(logs.String(), tok) {
			t.Fatal("token in log")
		}
	}
}
