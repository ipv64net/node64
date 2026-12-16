package cdn64

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/ipv64net/node64/internal/edge"
)

// varTarget antwortet mit allen Kopfzeilen, die (fuer PHP) wie X-TLS, X-HTTP, X-Mix oder X-Fest heissen.
func varTarget(t *testing.T) int {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var out []string
		for k, v := range r.Header {
			n := strings.ToLower(strings.ReplaceAll(k, "_", "-"))
			if slices.Contains([]string{"x-tls", "x-http", "x-mix", "x-fest", "x-json"}, n) {
				out = append(out, n+"="+strings.Join(v, "|"))
			}
		}
		slices.Sort(out)
		_, _ = io.WriteString(w, strings.Join(out, ";"))
	}))
	t.Cleanup(ts.Close)
	u, _ := url.Parse(ts.URL)
	p, _ := strconv.Atoi(u.Port())
	return p
}

func TestHeaderVars(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.enable(t)
	h := h2Host(t, e)
	h.TargetPort = varTarget(t)
	h.Advanced.RequestHeaders = []Header{{"X-TLS", "{tls_version}"}, {"X-HTTP", "HTTP/{http_version}"}, {"X-Mix", "{tls_cipher} {http_version}"},
		{"X-Fest", "$ssl_protocol"}, {"X-JSON", `{"a":{b}}`}}
	h.Locations = []Location{{Path: "/loc", Scheme: "http", TargetHost: "127.0.0.1", TargetPort: h.TargetPort,
		Advanced: &LocationAdvanced{RequestHeaders: []Header{{"x-tls", "L-{tls_version}"}}}}}
	if err := e.m.saveHost(ctx, h); err != nil {
		t.Fatal(err)
	}
	const fest = `x-fest=$ssl_protocol;`
	const js = `;x-json={"a":{b}}`
	// was der Besucher mitschickt, kommt nie durch (auch mit Unterstrich oder anderer Schreibweise)
	fake := func(r *http.Request) {
		r.Header["X-Tls"], r.Header["X_TLS"], r.Header["x_http"], r.Header["X-Mix"] = []string{"gefaelscht"}, []string{"gefaelscht"}, []string{"gefaelscht"}, []string{"gefaelscht"}
	}
	ask := func(c *http.Client, u string) string {
		t.Helper()
		r, _ := http.NewRequest("GET", u, nil)
		fake(r)
		resp, err := c.Do(r)
		if err != nil {
			t.Fatal(u, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	tls12 := e.client(false)
	tls12.Transport.(*http.Transport).TLSClientConfig.MaxVersion = tls.VersionTLS12
	tls12.Transport.(*http.Transport).TLSClientConfig.CipherSuites = []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384}
	if got, want := ask(tls12, "https://app.test/"), fest+"x-http=HTTP/1.1"+js+";x-mix=TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 1.1;x-tls=TLSv1.2"; got != want {
		t.Errorf("h1 tls1.2: %s\nwant %s", got, want)
	}
	h2 := ask(e.client(true), "https://app.test/")
	if !strings.HasPrefix(h2, fest+"x-http=HTTP/2"+js+";x-mix=TLS_") || !strings.HasSuffix(h2, " 2;x-tls=TLSv1.3") {
		t.Errorf("h2 tls1.3: %s", h2)
	}
	if got := ask(e.client(true), "https://app.test/loc/x"); !strings.HasSuffix(got, ";x-tls=L-TLSv1.3") || !strings.Contains(got, "x-http=HTTP/2;") {
		t.Errorf("location: %s", got)
	}
	if got, want := ask(e.client(false), "http://app.test/"), fest+"x-http=HTTP/1.1"+js+";x-mix=1.1"; got != want { // Port 80
		t.Errorf("http: %s\nwant %s", got, want)
	}
	// HTTP/3
	h3 := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "app.test"}, //nolint:gosec // Test
		Dial: func(ctx context.Context, _ string, tc *tls.Config, qc *quic.Config) (*quic.Conn, error) {
			return quic.DialAddr(ctx, "127.0.0.1:"+strconv.Itoa(e.cfg.HTTPSPort), tc, qc)
		}}
	defer h3.Close()
	if got := ask(&http.Client{Transport: h3, Timeout: 5 * time.Second}, "https://app.test/"); !strings.HasPrefix(got, fest+"x-http=HTTP/3"+js+";x-mix=TLS_") || !strings.HasSuffix(got, " 3;x-tls=TLSv1.3") {
		t.Errorf("h3: %s", got)
	}
	// CDN64 Modus 1: TLS endet hier, die Werte stimmen. Modus 2: TLS endete beim Server - nichts behaupten
	tunnelled := func(port int, tc *tls.Config) *http.Client {
		return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: tc, DialContext: func(context.Context, string, string) (net.Conn, error) {
			served, cl := tunnelPair(t)
			e.edge.ServeConnFor(served, port, "app.test")
			return cl, nil
		}}}
	}
	if got := ask(tunnelled(443, &tls.Config{InsecureSkipVerify: true}), "https://app.test/"); !strings.Contains(got, "x-http=HTTP/1.1;") || !strings.HasSuffix(got, ";x-tls=TLSv1.3") { //nolint:gosec // Test
		t.Errorf("mode 1: %s", got)
	}
	if got, want := ask(tunnelled(edge.PortTerminated, nil), "http://app.test/"), strings.TrimSuffix(fest, ";")+js; got != want {
		t.Errorf("mode 2: %s\nwant %s", got, want)
	}
	// hinter einem vertrauenswuerdigen Proxy: dessen Verbindung, nicht die des Besuchers
	h.Advanced.TrustedProxies = []string{"127.0.0.1"}
	if err := e.m.saveHost(ctx, h); err != nil {
		t.Fatal(err)
	}
	if got, want := ask(e.client(true), "https://app.test/"), strings.TrimSuffix(fest, ";")+js; got != want {
		t.Errorf("trusted proxy: %s\nwant %s", got, want)
	}
	// Tippfehler werden beim Speichern gemeldet, am Host und je Location
	var fe *FieldError
	for _, v := range []string{"{tls_versoin}", "a {HTTP_VERSION}", "{ssl_protocol}"} {
		b := *h
		b.Advanced.RequestHeaders = []Header{{"X-A", v}}
		if err := e.m.saveHost(ctx, &b); !errors.As(err, &fe) || fe.Key != "cdn64.err.header_var" || !strings.Contains(v, fe.Name) {
			t.Errorf("%s: %v", v, err)
		}
	}
	b := *h
	b.Locations = []Location{{Path: "/x", Scheme: "http", TargetHost: "127.0.0.1", TargetPort: 80, Advanced: &LocationAdvanced{RequestHeaders: []Header{{"X-A", "{tls_foo}"}}}}}
	if err := e.m.saveHost(ctx, &b); !errors.As(err, &fe) || fe.Field != "locations" || fe.Key != "cdn64.err.header_var" {
		t.Errorf("location: %v", err)
	}
}
