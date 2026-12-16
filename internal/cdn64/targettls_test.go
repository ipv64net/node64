package cdn64

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// caTarget: https-Ziel mit einem Zertifikat fuer names, signiert von einer eigenen CA; liefert Port und CA (PEM). Es
// antwortet mit dem SNI.
func caTarget(t *testing.T, names ...string) (int, string) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Heim-CA " + names[0]}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ws" {
			if c, err := websocket.Accept(w, r, nil); err == nil {
				_ = c.Write(r.Context(), websocket.MessageText, []byte("sni="+r.TLS.ServerName))
				_ = c.Close(websocket.StatusNormalClosure, "")
			}
			return
		}
		_, _ = io.WriteString(w, "sni="+r.TLS.ServerName)
	}))
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.EnableHTTP2 = true
	ts.StartTLS()
	t.Cleanup(ts.Close)
	u, _ := url.Parse(ts.URL)
	port, _ := strconv.Atoi(u.Port())
	return port, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
}

func TestTargetCA(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.enable(t)
	port, ca := caTarget(t, "service.test")
	_, otherCA := caTarget(t, "fremd.test")
	h := h2Host(t, e)
	h.Scheme, h.TargetPort = "https", port
	c := e.client(true)
	check := func(step string, code int, body string, up bool) {
		t.Helper()
		for _, timeout := range []int{0, 30} { // geteilter und eigener Transport
			h.Advanced.TimeoutSeconds = timeout
			if err := e.m.saveHost(ctx, h); err != nil {
				t.Fatal(step, err)
			}
			got, b, _ := do(t, c, "GET", "https://app.test/")
			if got != code || body != "" && b != body {
				t.Errorf("%s (timeout %d): %d %q, want %d %q", step, timeout, got, b, code, body)
			}
			if r := e.m.probe(ctx, h); (r.State != ReachDown) != up {
				t.Errorf("%s: reach %+v", step, r)
			}
		}
	}
	check("ohne Pruefung", 200, "sni=", true)
	h.VerifyTarget = true
	check("oeffentliche CAs", 502, "", false)
	h.VerifyTarget, h.Advanced.TargetCA = false, ca
	check("eigene CA, Ziel als IP ohne Namen", 502, "", false)
	if !h.VerifyTarget {
		t.Fatal("own CA must switch verification on")
	}
	h.Advanced.TargetTLSName = " Service.TEST "
	check("eigene CA und Name", 200, "sni=service.test", true)
	// WebSocket ueber denselben Weg
	wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(wctx, "wss://app.test/ws", &websocket.DialOptions{HTTPClient: e.client(false)})
	if err != nil {
		t.Fatal(err)
	}
	if _, b, err := ws.Read(wctx); err != nil || string(b) != "sni=service.test" {
		t.Fatalf("websocket: %q %v", b, err)
	}
	ws.CloseNow()
	h.Advanced.TargetTLSName = "anders.test"
	check("falscher Name", 502, "", false)
	h.Advanced.TargetTLSName, h.Advanced.TargetCA = "service.test", otherCA
	check("fremde CA", 502, "", false)
	if _, _, err := websocket.Dial(wctx, "wss://app.test/ws", &websocket.DialOptions{HTTPClient: e.client(false)}); err == nil {
		t.Fatal("websocket with a foreign CA must fail")
	}
	h.Advanced.TargetCA = otherCA + ca
	check("mehrere CAs", 200, "sni=service.test", true)
	// Schalter "pruefen" aus hilft nicht, solange die CA gesetzt ist
	h.Advanced.TargetCA, h.VerifyTarget = otherCA, false
	check("Pruefung laesst sich nicht abschalten", 502, "", false)
	// alte Transporte mit eigener CA sind weg
	e.m.mu.Lock()
	n := 0
	for k := range e.m.trProto {
		if strings.Contains(k, "service.test") {
			n++
		}
	}
	e.m.mu.Unlock()
	if n > 2 { // automatisch und HTTP/1.1 (Upgrades)
		t.Errorf("%d transports left", n)
	}
	// nur der Name, ohne eigene CA und Pruefung: SNI
	h.Advanced.TargetCA, h.VerifyTarget = "", false
	check("nur Name", 200, "sni=service.test", true)
	// unbrauchbarer gespeicherter Wert: nie ungeprueft
	if tc := (targetTLS{ca: "kaputt"}).config(); tc.InsecureSkipVerify || tc.RootCAs == nil {
		t.Fatal("broken CA must not disable verification")
	}
}

// Locations: CA und Pruefung wie der Host, der Name nur bei gleichem Ziel bzw. ein eigener.
func TestTargetCALocations(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.enable(t)
	port, ca := caTarget(t, "service.test", "localhost")
	plain, selfTLS := h2Targets(t)
	h := h2Host(t, e)
	h.TargetPort, h.Advanced.TargetCA, h.Advanced.TargetTLSName = plain, ca, "service.test" // Host selbst per http
	h.Locations = []Location{
		{Path: "/gleich", Scheme: "https", TargetHost: "127.0.0.1", TargetPort: port},
		{Path: "/eigen", Scheme: "https", TargetHost: "127.0.0.1", TargetPort: port, Advanced: &LocationAdvanced{TargetTLSName: "localhost"}},
		{Path: "/ziel", Scheme: "https", TargetHost: "localhost", TargetPort: port},
		{Path: "/fremd", Scheme: "https", TargetHost: "127.0.0.1", TargetPort: selfTLS},
	}
	if err := e.m.saveHost(ctx, h); err != nil {
		t.Fatal(err)
	}
	c := e.client(true)
	for p, want := range map[string]string{"/gleich": "sni=service.test", "/eigen": "sni=localhost", "/ziel": "sni=localhost", "/": "1 false"} {
		if code, body, _ := do(t, c, "GET", "https://app.test"+p); code != 200 || body != want {
			t.Errorf("%s: %d %q, want %q", p, code, body, want)
		}
	}
	if code, _, _ := do(t, c, "GET", "https://app.test/fremd"); code != 502 {
		t.Errorf("location with a foreign certificate: %d", code)
	}
}

func TestTargetCAInput(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.enable(t)
	_, ca := caTarget(t, "service.test")
	crt, key := selfSigned(t, "app.test")
	var fe *FieldError
	for name, x := range map[string]struct{ in, key string }{
		"Schluessel":            {key, "cdn64.err.target_ca_key"},
		"Zertifikat+Schluessel": {crt + key, "cdn64.err.target_ca_key"},
		"nur Kopfzeile":         {"-----begin rsa private key-----\nabc", "cdn64.err.target_ca_key"},
		"kein PEM":              {"hallo", "cdn64.err.target_ca"},
		"abgeschnitten":         {ca + ca[:len(ca)/2], "cdn64.err.target_ca"},
		"anderer Block":         {"-----BEGIN CERTIFICATE REQUEST-----\nMIIB\n-----END CERTIFICATE REQUEST-----\n", "cdn64.err.target_ca"},
		"zu gross":              {strings.Repeat("x", maxTargetCA+1) + ca, "cdn64.err.target_ca"},
	} {
		h := newHost()
		h.Names, h.Scheme, h.TargetHost, h.Advanced.TargetCA = []string{"a.test"}, "https", "127.0.0.1", x.in
		if err := e.m.saveHost(ctx, h); !errors.As(err, &fe) || fe.Field != "target_ca" || fe.Key != x.key || fe.Name != "" {
			t.Errorf("%s: %v", name, err)
		}
		if x.key == "cdn64.err.target_ca_key" && h.Advanced.TargetCA != "" {
			t.Errorf("%s: private key goes back into the form", name)
		}
	}
	if list, _ := e.m.hosts(ctx); len(list) != 0 {
		t.Fatalf("%d hosts saved", len(list))
	}
	// Text um die Zertifikate (openssl x509 -text), doppelte und Windows-Zeilen: Grundform
	h := newHost()
	h.Names, h.Scheme, h.TargetHost = []string{"a.test"}, "https", "127.0.0.1"
	h.Advanced.TargetCA = "subject=Heim-CA\r\n" + strings.ReplaceAll(ca, "\n", "\r\n") + ca
	h.Advanced.TargetTLSName = "nas"
	if err := e.m.saveHost(ctx, h); err != nil || h.Advanced.TargetCA != ca {
		t.Fatalf("normalized: %v\n%s", err, h.Advanced.TargetCA)
	}
	form := aiRender(t, "host_form.html", e.m.form(ctx, h, false))
	for _, want := range []string{"-----BEGIN CERTIFICATE-----", `name="target_tls_name" value="nas"`, "data-target-tls open"} {
		if !strings.Contains(form, want) {
			t.Errorf("form misses %s", want)
		}
	}
	// Export enthaelt CA und Namen, Import uebernimmt sie samt Pruefung
	x, err := e.m.Export(ctx)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(x)
	b := newEnv(t)
	b.enable(t)
	if _, err := b.m.Import(ctx, raw); err != nil {
		t.Fatal(err)
	}
	if list, _ := b.m.hosts(ctx); len(list) != 1 || list[0].Advanced.TargetCA != ca || list[0].Advanced.TargetTLSName != "nas" || !list[0].VerifyTarget {
		t.Fatalf("import: %+v", list)
	}
	h.Advanced.TargetTLSName = "*.test"
	if err := e.m.saveHost(ctx, h); !errors.As(err, &fe) || fe.Key != "cdn64.err.target_tls_name" {
		t.Fatalf("wildcard name: %v", err)
	}
	// andere Hostarten behalten nichts davon
	d := newHostKind(KindDead)
	d.Names, d.Advanced.TargetCA, d.Advanced.TargetTLSName = []string{"tot.test"}, ca, "x.test"
	if err := e.m.saveHost(ctx, d); err != nil || d.Advanced.TargetCA != "" || d.Advanced.TargetTLSName != "" {
		t.Fatalf("404 host: %v %+v", err, d.Advanced)
	}
}
