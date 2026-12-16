package cdn64

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/tunnel"
)

// aclList legt eine Liste nur mit IP-Regeln an ("allow 10.0.0.0/8").
func aclList(t *testing.T, e *env, name string, rules ...string) *AccessList {
	t.Helper()
	a := &AccessList{Name: name, Rules: parseRules(strings.Join(rules, "\n"))}
	if err := e.m.saveAccessList(context.Background(), a, nil); err != nil {
		t.Fatal(err)
	}
	return a
}

// tcpEcho: eine Zeile an den Stream schicken; "" = abgewiesen.
func tcpEcho(t *testing.T, port int, pre string) string {
	t.Helper()
	c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(c, pre+"hallo\n")
	line, _ := bufio.NewReader(c).ReadString('\n')
	return line
}

func udpEcho(t *testing.T, port int) string {
	t.Helper()
	c, err := net.Dial("udp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(700 * time.Millisecond))
	_, _ = c.Write([]byte("ping"))
	b := make([]byte, 64)
	n, _ := c.Read(b)
	return string(b[:n])
}

func (e *env) run(id int64) *streamRun {
	e.m.smu.Lock()
	defer e.m.smu.Unlock()
	return e.m.runs[id]
}

// Zugriffsliste am Stream: TCP und UDP, Aenderung der Liste ohne Neustart, Listen mit Anmeldung nie offen.
func TestStreamACL(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.enable(t)
	a := aclList(t, e, "daheim", "allow 127.0.0.0/8", "deny all")
	s := newStream()
	s.Name, s.ListenPort, s.TargetHost, s.TargetPort, s.AccessListID = "echo", freePort(t), "127.0.0.1", echoTCP(t), a.ID
	if err := e.m.saveStream(ctx, s); err != nil {
		t.Fatal(err)
	}
	u := newStream()
	u.ListenPort, u.TCP, u.UDP, u.TargetHost, u.TargetPort, u.AccessListID = freePort(t), false, true, "127.0.0.1", echoUDP(t), a.ID
	if err := e.m.saveStream(ctx, u); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.m.stream(ctx, s.ID); got.AccessListID != a.ID {
		t.Fatalf("stored: %d", got.AccessListID)
	}
	if got := tcpEcho(t, s.ListenPort, ""); got != "echo:hallo\n" {
		t.Fatalf("tcp allowed: %q", got)
	}
	if got := udpEcho(t, u.ListenPort); got != "echo:ping" {
		t.Fatalf("udp allowed: %q", got)
	}
	run := e.run(s.ID)
	// Liste geaendert: gleicher Lauf, neue Regel
	a.Rules = parseRules("allow 10.0.0.0/8")
	if err := e.m.saveAccessList(ctx, a, nil); err != nil {
		t.Fatal(err)
	}
	if got := tcpEcho(t, s.ListenPort, ""); got != "" {
		t.Fatalf("tcp denied: %q", got)
	}
	if got := udpEcho(t, u.ListenPort); got != "" {
		t.Fatalf("udp denied: %q", got)
	}
	if e.run(s.ID) != run {
		t.Fatal("stream restarted for a list change")
	}
	// Anmeldung kommt dazu (beides noetig): zu, auch fuer erlaubte Adressen, und angezeigt
	a.Rules = parseRules("allow 127.0.0.0/8")
	if err := e.m.saveAccessList(ctx, a, []UserInput{{Username: "anna", Password: "geheim123"}}); err != nil {
		t.Fatal(err)
	}
	if got := tcpEcho(t, s.ListenPort, ""); got != "" {
		t.Fatalf("list with login must be closed: %q", got)
	}
	rows, _ := e.m.streamRows(ctx)
	if rows[0].ACLErr != "login" || rows[0].ACLName != "daheim" {
		t.Fatalf("row: %+v", rows[0])
	}
	var fe *FieldError
	if err := e.m.saveStream(ctx, s); !errors.As(err, &fe) || fe.Key != "cdn64.err.acl_stream" {
		t.Fatalf("list with login saved: %v", err)
	}
	// eine Bedingung genuegt: der IP-Teil gilt
	a.SatisfyAny = true
	if err := e.m.saveAccessList(ctx, a, []UserInput{{Username: "anna"}}); err != nil {
		t.Fatal(err)
	}
	if err := e.m.saveStream(ctx, s); err != nil {
		t.Fatal(err)
	}
	if got := tcpEcho(t, s.ListenPort, ""); got != "echo:hallo\n" {
		t.Fatalf("satisfy any: %q", got)
	}
	// benutzte Liste laesst sich nicht loeschen, unbekannte nicht waehlen, fehlende sperrt
	if err := e.m.deleteAccessList(ctx, a.ID); !errors.As(err, &fe) || !strings.Contains(fe.Name, "echo") {
		t.Fatalf("delete in use: %v", err)
	}
	bad := *s
	bad.AccessListID = 999
	if err := e.m.saveStream(ctx, &bad); !errors.As(err, &fe) || fe.Key != "cdn64.err.acl_unknown" {
		t.Fatalf("unknown list: %v", err)
	}
	if _, err := e.m.core.Writer().ExecContext(ctx, `DELETE FROM cdn_access_lists WHERE id = ?`, a.ID); err != nil {
		t.Fatal(err)
	}
	e.m.apply(ctx)
	if got := tcpEcho(t, s.ListenPort, ""); got != "" {
		t.Fatalf("missing list must be closed: %q", got)
	}
	if form := aiRender(t, "stream_form.html", e.m.streamFormData(ctx, s, false)); !strings.Contains(form, `<option value="`+strconv.FormatInt(a.ID, 10)+`" selected>`) {
		t.Fatal("form drops the missing list")
	}
}

// DNS-Namen in der Liste: TCP wartet auf die Abfrage, UDP nicht (die Schleife bedient alle), danach passt der Name.
func TestStreamACLDynamic(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.enable(t)
	e.m.dyn.lookup = func(context.Context, string) ([]netip.Addr, error) {
		time.Sleep(200 * time.Millisecond)
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	a := aclList(t, e, "dyn", "allow zuhause.ipv64.net")
	s := newStream()
	s.ListenPort, s.TargetHost, s.TargetPort, s.AccessListID = freePort(t), "127.0.0.1", echoTCP(t), a.ID
	if err := e.m.saveStream(ctx, s); err != nil {
		t.Fatal(err)
	}
	if got := tcpEcho(t, s.ListenPort, ""); got != "echo:hallo\n" {
		t.Fatalf("tcp waits for the name: %q", got)
	}
	e.m.dyn.mu.Lock()
	e.m.dyn.cache = map[string]*dynEntry{}
	e.m.dyn.mu.Unlock()
	r, ip := e.run(s.ID), netip.MustParseAddr("127.0.0.1")
	start := time.Now()
	if !e.m.streamACLBlocked(r, ip, "stream udp", false) || time.Since(start) > 150*time.Millisecond {
		t.Fatal("udp must not wait and stays closed without an answer")
	}
	for i := 0; i < 100 && e.m.streamACLBlocked(r, ip, "stream udp", false); i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if e.m.streamACLBlocked(r, ip, "stream udp", false) {
		t.Fatal("name resolved in the background must match")
	}
}

// Besucher aus dem CDN64-Tunnel: es zaehlt seine Adresse, nicht die des Servers (TCP und UDP).
func TestStreamACLTunnel(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.enable(t)
	a := aclList(t, e, "nur-einer", "allow 198.51.100.7", "allow 2001:db8:1::/64")
	s := newStream()
	s.ListenPort, s.UDP, s.TargetHost, s.TargetPort, s.AccessListID = freePort(t), true, "127.0.0.1", echoTCP(t), a.ID
	if err := e.m.saveStream(ctx, s); err != nil {
		t.Fatal(err)
	}
	idx := map[portKey]pmRef{{name: "app.test", port: 25}: {stream: s.ID}, {udp: true, name: "app.test", port: 25}: {stream: s.ID}}
	ask := func(kind, ip string) bool {
		e.m.online.portIdx.Store(&idx) // der Abgleich im Hintergrund leert ihn (ohne ipv64)
		x, y := net.Pipe()
		defer x.Close()
		go e.m.onlinePortStream(&visitorConn{Conn: y, ra: &net.TCPAddr{IP: net.ParseIP(ip), Port: 4000}}, tunnel.Header{Kind: kind, Host: "app.test", Port: 25})
		_ = x.SetDeadline(time.Now().Add(400 * time.Millisecond))
		if kind == tunnel.KindUDP { // angenommen = das Paket wird gelesen
			return tunnel.WriteDatagram(x, []byte("ping")) == nil
		}
		if _, err := io.WriteString(x, "hi\n"); err != nil {
			return false
		}
		line, _ := bufio.NewReader(x).ReadString('\n')
		return line == "echo:hi\n"
	}
	for _, kind := range []string{tunnel.KindTCP, tunnel.KindUDP} {
		for ip, want := range map[string]bool{"198.51.100.7": true, "2001:db8:1::99": true, "198.51.100.8": false, "127.0.0.1": false, "2001:db8:2::1": false} {
			if got := ask(kind, ip); got != want {
				t.Errorf("%s from %s: %v, want %v", kind, ip, got, want)
			}
		}
	}
}

// Vertrauter Proxy mit PROXY-Kopf: die Besucher-Adresse aus dem Kopf zaehlt, der Kopf geht unveraendert weiter; von
// anderen Quellen zaehlt er nicht.
func TestStreamACLProxyHeader(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.enable(t)
	a := aclList(t, e, "lan", "allow 127.0.0.0/8", "allow 203.0.113.5")
	s := newStream()
	s.ListenPort, s.TargetHost, s.TargetPort, s.AccessListID = freePort(t), "127.0.0.1", echoTCP(t), a.ID
	if err := e.m.saveStream(ctx, s); err != nil {
		t.Fatal(err)
	}
	good, foreign := "PROXY TCP4 203.0.113.5 192.0.2.1 4000 25\r\n", "PROXY TCP4 203.0.113.9 192.0.2.1 4000 25\r\n"
	if got := tcpEcho(t, s.ListenPort, foreign); !strings.HasPrefix(got, "echo:PROXY TCP4 203.0.113.9") {
		t.Fatalf("untrusted source: header is just data: %q", got)
	}
	cfg := e.edge.Config()
	cfg.ProxyProtocol = "127.0.0.1"
	if err := e.edge.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	if got := tcpEcho(t, s.ListenPort, foreign); got != "" {
		t.Fatalf("visitor behind the trusted proxy must be denied: %q", got)
	}
	if got := tcpEcho(t, s.ListenPort, good); !strings.HasPrefix(got, "echo:PROXY TCP4 203.0.113.5") {
		t.Fatalf("header must reach the target unchanged: %q", got)
	}
	if got := tcpEcho(t, s.ListenPort, ""); got != "echo:hallo\n" {
		t.Fatalf("trusted proxy without header: %q", got)
	}
	if got := tcpEcho(t, s.ListenPort, "PROXY TCP4 quatsch\r\n"); got != "" {
		t.Fatalf("broken header: %q", got)
	}
}

// Formular, Export und Import: Verweis folgt dem Namen der Liste, ohne Liste im Export bleibt der Stream aus.
func TestStreamACLFormExport(t *testing.T) {
	ctx := context.Background()
	a, b := newEnv(t), newEnv(t)
	a.enable(t)
	b.enable(t)
	aclList(t, b, "andere", "allow 10.0.0.0/8") // verschiebt die IDs
	l := aclList(t, a, "daheim", "allow 192.168.0.0/16")
	s := newStream()
	s.Name, s.ListenPort, s.TargetHost, s.TargetPort, s.AccessListID = "spiel", freePort(t), "127.0.0.1", 9, l.ID
	if err := a.m.saveStream(ctx, s); err != nil {
		t.Fatal(err)
	}
	if form := aiRender(t, "stream_form.html", a.m.streamFormData(ctx, s, false)); !strings.Contains(form, `name="access_list_id"`) || !strings.Contains(form, `selected>daheim`) {
		t.Fatal("form without the list")
	}
	post := func(v url.Values) *Stream {
		r := httptest.NewRequest("POST", "/", strings.NewReader(v.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		f := &Stream{AccessListID: 7}
		streamFromForm(r, f)
		return f
	}
	if f := post(url.Values{"access_list_id": {"3"}}); f.AccessListID != 3 {
		t.Fatalf("form: %d", f.AccessListID)
	}
	if f := post(url.Values{"name": {"x"}}); f.AccessListID != 7 {
		t.Fatal("a form without the field must keep the list")
	}
	x, err := a.m.Export(ctx)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(x)
	if _, err := b.m.Import(ctx, raw); err != nil {
		t.Fatal(err)
	}
	list, _ := b.m.streams(ctx)
	got, err := b.m.accessList(ctx, list[0].AccessListID)
	if err != nil || got.Name != "daheim" || !list[0].Enabled {
		t.Fatalf("import: %+v %v", list[0], err)
	}
	c := newEnv(t)
	c.enable(t)
	f := x.(exportFile)
	f.AccessLists = nil
	raw, _ = json.Marshal(f)
	if _, err := c.m.Import(ctx, raw); err == nil {
		t.Fatal("import without the list must report it")
	}
	if list, _ = c.m.streams(ctx); len(list) != 1 || list[0].Enabled {
		t.Fatalf("stream without its list must be off: %+v", list)
	}
}

// TestAbortedSaveKeepsACL: bricht der Browser die Anfrage beim Speichern ab, gelten die Zugriffslisten weiter - und der
// gespeicherte Stand wird trotzdem angewandt.
func TestAbortedSaveKeepsACL(t *testing.T) {
	e := newEnv(t)
	e.enable(t)
	a := aclList(t, e, "Heimnetz", "allow 192.168.0.0/16")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := e.m.core.Writer().ExecContext(context.Background(), `UPDATE cdn_access_lists SET rules = '[{"action":"allow","cidr":"10.0.0.0/8"}]' WHERE id = ?`, a.ID); err != nil {
		t.Fatal(err)
	}
	e.m.apply(ctx)
	g, bad := e.m.streamACL(a.ID)
	if bad != "" {
		t.Fatalf("Zugriffsliste nach abgebrochener Anfrage: %q", bad)
	}
	if !g.list.ipAllowed(netip.MustParseAddr("10.1.2.3")) || g.list.ipAllowed(netip.MustParseAddr("192.168.1.2")) {
		t.Fatalf("gespeicherter Stand gilt nicht: %+v", g.list.Rules)
	}
	// die Datenbank antwortet nicht: der letzte Stand bleibt
	if _, err := e.m.core.Writer().ExecContext(context.Background(), `ALTER TABLE cdn_access_lists RENAME TO cdn_access_lists_x`); err != nil {
		t.Fatal(err)
	}
	e.m.apply(context.Background())
	if _, bad := e.m.streamACL(a.ID); bad != "" {
		t.Fatalf("Zugriffsliste nach einem Lesefehler: %q", bad)
	}
}
