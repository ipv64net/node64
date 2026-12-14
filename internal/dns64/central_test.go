package dns64

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/certs"
	"github.com/ipv64net/node64/internal/secrets"
)

// centralMgr: Zertifikatsverwaltung auf der Datenbank des Test-Moduls.
func centralMgr(t *testing.T, m *Module) *certs.Manager {
	t.Helper()
	ctx := context.Background()
	ms, err := certs.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	if err := m.core.Migrate(ctx, "certs", ms); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	box, _ := secrets.New(key)
	mgr, err := certs.New(ctx, certs.Deps{Store: m.core, Box: box, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.Close)
	return mgr
}

// dotLeaf: das Zertifikat, das DoT ausliefert.
func dotLeaf(t *testing.T, port int) *x509.Certificate {
	t.Helper()
	c, err := tls.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"dot"}}) //nolint:gosec // nur auslesen
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.ConnectionState().PeerCertificates[0]
}

// Umzug: Let's-Encrypt-Zertifikat und Heimnetz-CA gehen einmal in die Verwaltung, DNS64 nutzt danach das
// Zertifikat von dort (gleicher Schluessel), die Zustimmung zu den Nutzungsbedingungen wird uebernommen.
func TestCentralMigrationACME(t *testing.T) {
	m, _ := testModule(t)
	ctx := context.Background()
	if _, _, err := m.loadOrCreateCA(nil); err != nil { // vorhandene Heimnetz-CA
		t.Fatal(err)
	}
	// vorhandenes "Let's-Encrypt"-Zertifikat fuer dns.home.ipv64.de
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "dns.home.ipv64.de"}, DNSNames: []string{"dns.home.ipv64.de"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(60 * 24 * time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	_ = os.MkdirAll(m.acmeDir(), 0o700)
	_ = os.WriteFile(filepath.Join(m.acmeDir(), "cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	_ = os.WriteFile(filepath.Join(m.acmeDir(), "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)
	c := m.loadConfig(ctx)
	c.DoT, c.DoTPort = true, freePort(t)
	c.CertMode, c.ACMEDomain, c.ACMEPrefix, c.ACMEEmail = certACME, "home.ipv64.de", "dns", "admin@example.org"
	if err := m.saveConfig(ctx, c); err != nil {
		t.Fatal(err)
	}
	_ = m.core.SetSetting(ctx, setACMETOS, time.Now().UTC().Format(time.RFC3339))

	mgr := centralMgr(t, m)
	m.SetCerts(mgr)
	if err := m.Start(ctx); err != nil || m.running() == nil {
		t.Fatalf("start: %v %s", err, m.startError())
	}
	c = m.loadConfig(ctx)
	if c.CertMode != certCentral || c.CertID == 0 || m.core.SettingOr(ctx, setCentralDone, "") == "" {
		t.Fatalf("not moved: mode=%s id=%d", c.CertMode, c.CertID)
	}
	if !mgr.Account(ctx).TOSAccepted || mgr.Account(ctx).Email != "admin@example.org" {
		t.Fatalf("account = %+v", mgr.Account(ctx))
	}
	if leaf := dotLeaf(t, c.DoTPort); leaf.SerialNumber.Int64() != 42 {
		t.Fatalf("served serial %v, want the imported certificate", leaf.SerialNumber)
	}
	if m.certInUse.Load() != c.CertID {
		t.Fatalf("in use %d, want %d", m.certInUse.Load(), c.CertID)
	}
	// CA mit gleichem Fingerabdruck in der Verwaltung
	cas, err := mgr.CAs(ctx)
	if err != nil || len(cas) != 1 {
		t.Fatalf("cas = %v %v", cas, err)
	}
	b, _ := pem.Decode(mustRead(t, m.caFile()))
	if sum := sha256.Sum256(b.Bytes); cas[0].Fingerprint != hexColon(sum[:]) && cas[0].Fingerprint != hexPlain(sum[:]) {
		t.Fatalf("ca fingerprint %s", cas[0].Fingerprint)
	}
	// zweiter Start: kein zweiter Umzug, gleiches Zertifikat
	sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_ = m.Stop(sctx)
	if err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if list, _ := mgr.List(ctx); len(list) != 1 {
		t.Fatalf("certificates after restart: %d", len(list))
	}
}

// Heimnetz-CA in der Verwaltung: das Server-Zertifikat stellt die Verwaltung aus (von der bisherigen CA), ein
// Neustart stellt nicht neu aus; ein neu ausgestelltes gilt sofort (OnChange).
func TestCentralSelf(t *testing.T) {
	m, _ := testModule(t)
	ctx := context.Background()
	c := m.loadConfig(ctx)
	c.DoT, c.DoTPort, c.Names = true, freePort(t), []string{"dns.home.lan"}
	if err := m.saveConfig(ctx, c); err != nil {
		t.Fatal(err)
	}
	mgr := centralMgr(t, m)
	m.SetCerts(mgr)
	if err := m.Start(ctx); err != nil || m.running() == nil {
		t.Fatalf("start: %v %s", err, m.startError())
	}
	own, err := mgr.Owned(ctx, certOwner)
	if err != nil || m.certInUse.Load() != own.ID {
		t.Fatalf("owned %v %v, in use %d", own, err, m.certInUse.Load())
	}
	ca, _, err := m.loadOrCreateCA(nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf := dotLeaf(t, c.DoTPort)
	if leaf.CheckSignatureFrom(ca) != nil {
		t.Fatal("served certificate not from the home CA")
	}
	serial := leaf.SerialNumber.String()
	sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_ = m.Stop(sctx)
	if err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if got := dotLeaf(t, c.DoTPort).SerialNumber.String(); got != serial {
		t.Fatal("restart issued a new certificate")
	}
	// Verwaltung stellt neu aus (weiterer Name): DNS64 uebernimmt es ohne Zutun
	caID, _ := strconv.ParseInt(m.core.SettingOr(ctx, setCAID, ""), 10, 64)
	dnsNames, ips := wantedNames(c.Names)
	names := append(dnsNames, "extra.home.lan")
	for _, ip := range ips {
		names = append(names, ip.String())
	}
	if _, err := mgr.EnsureIssued(ctx, certOwner, caID, names, leafDays); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 200; i++ {
		if l := m.cur.Load(); l != nil && l.Leaf != nil && l.Leaf.SerialNumber.String() != serial {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("new certificate not picked up")
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func hexPlain(b []byte) string {
	const h = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, x := range b {
		out = append(out, h[x>>4], h[x&15])
	}
	return string(out)
}

func hexColon(b []byte) string {
	const h = "0123456789ABCDEF"
	out := make([]byte, 0, 3*len(b))
	for i, x := range b {
		if i > 0 {
			out = append(out, ':')
		}
		out = append(out, h[x>>4], h[x&15])
	}
	return string(out)
}

// #287: Wildcard-Zertifikat aus der Verwaltung (*.srv.lan): Geraete und Profil nutzen den eingestellten Namen
// (node64.srv.lan), nicht "*.srv.lan"; ein neu hochgeladenes Zertifikat mit denselben Namen liefert DoT sofort aus.
func TestCentralWildcardReplace(t *testing.T) {
	m, _ := testModule(t)
	ctx := context.Background()
	mgr := centralMgr(t, m)
	m.SetCerts(mgr)
	mk := func(serial int64, days int, issuer ...string) (string, string) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		cn := "*.srv.lan" // selbst signiert: Aussteller = Subject
		if len(issuer) > 0 {
			cn = issuer[0]
		}
		tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn}, DNSNames: []string{"*.srv.lan"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Duration(days) * 24 * time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		kd, _ := x509.MarshalECPrivateKey(key)
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}))
	}
	cp, kp := mk(101, 100)
	a, err := mgr.Upload(ctx, cp, kp)
	if err != nil {
		t.Fatal(err)
	}
	c := m.loadConfig(ctx)
	c.DoT, c.DoTPort, c.Names, c.CertMode, c.CertID = true, freePort(t), []string{"node64.srv.lan"}, certCentral, a.ID
	if err := m.saveConfig(ctx, c); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(ctx); err != nil || m.running() == nil {
		t.Fatalf("start: %v %s", err, m.startError())
	}
	if dotLeaf(t, c.DoTPort).SerialNumber.Int64() != 101 {
		t.Fatal("not serving the uploaded certificate")
	}
	c = m.loadConfig(ctx)
	v := m.encView(httptest.NewRequest("GET", "/dns64/encrypted", nil), c)
	if v.Host != "node64.srv.lan" || v.DoHURL != "https://node64.srv.lan/dns-query" || slices.Contains(v.Hosts, "*.srv.lan") || !slices.Contains(v.Hosts, "node64.srv.lan") || v.Over825 {
		t.Fatalf("host %q doh %q hosts %v over825 %v", v.Host, v.DoHURL, v.Hosts, v.Over825)
	}
	// Auswahl per ?host= mit einem abgedeckten Namen bleibt, "*.srv.lan" wird ersetzt
	if v := m.encView(httptest.NewRequest("GET", "/dns64/encrypted?host=other.srv.lan", nil), c); v.Host != "other.srv.lan" {
		t.Fatalf("covered ?host: %q", v.Host)
	}
	if v := m.encView(httptest.NewRequest("GET", "/dns64/encrypted?host=*.srv.lan", nil), c); v.Host != "node64.srv.lan" {
		t.Fatalf("wildcard ?host: %q", v.Host)
	}
	rec := httptest.NewRecorder()
	m.pageProfile(rec, httptest.NewRequest("GET", "/dns64/dns64.mobileconfig?proto=dot&host=*.srv.lan", nil))
	if body := rec.Body.String(); !strings.Contains(body, "<key>ServerName</key><string>node64.srv.lan</string>") || strings.Contains(body, "*.srv.lan") {
		t.Fatalf("profile: %s", body)
	}
	// gleiche Namen, laengerer Ablauf, aber andere CA: kein Nachfolger, die Wahl bleibt
	cp, kp = mk(103, 300, "Andere CA")
	if _, err := mgr.Upload(ctx, cp, kp); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if m.loadConfig(ctx).CertID != a.ID || dotLeaf(t, c.DoTPort).SerialNumber.Int64() != 101 {
		t.Fatalf("switched to a certificate of another CA: id %d", m.loadConfig(ctx).CertID)
	}
	// Ersatz derselben CA hochgeladen (neue Kennung, gleiche Namen, spaeterer Ablauf): DoT liefert ihn ohne Speichern
	cp, kp = mk(102, 200)
	b, err := mgr.Upload(ctx, cp, kp)
	if err != nil {
		t.Fatal(err)
	}
	ok := false
	for i := 0; i < 200 && !ok; i++ {
		ok = dotLeaf(t, c.DoTPort).SerialNumber.Int64() == 102 && m.loadConfig(ctx).CertID == b.ID && m.certInUse.Load() == b.ID
		time.Sleep(20 * time.Millisecond)
	}
	if !ok {
		t.Fatalf("replacement not picked up: serial %v, cert id %d (want %d)", dotLeaf(t, c.DoTPort).SerialNumber, m.loadConfig(ctx).CertID, b.ID)
	}
	// waehrend eines Neustarts ist der Port kurz zu: dann nil statt Abbruch
	try := func() *x509.Certificate {
		conn, err := tls.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(c.DoTPort)), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"dot"}}) //nolint:gosec // nur auslesen
		if err != nil {
			return nil
		}
		defer conn.Close()
		return conn.ConnectionState().PeerCertificates[0]
	}
	wait := func(what string, ok func(*x509.Certificate) bool) {
		t.Helper()
		for i := 0; i < 250; i++ {
			if l := try(); l != nil && ok(l) {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("%s: served %v", what, try())
	}
	// geloescht: das noch gueltige aeltere derselben CA (a) uebernimmt
	if err := mgr.Delete(ctx, b.ID, true); err != nil {
		t.Fatal(err)
	}
	wait("after deleting the replacement", func(l *x509.Certificate) bool {
		return l.SerialNumber.Int64() == 101 && m.loadConfig(ctx).CertID == a.ID
	})
	// auch a geloescht, kein Nachfolger derselben CA (das der anderen CA zaehlt nicht): Heimnetz-CA statt des geloeschten
	if err := mgr.Delete(ctx, a.ID, true); err != nil {
		t.Fatal(err)
	}
	ca, _, err := m.loadOrCreateCA(nil)
	if err != nil {
		t.Fatal(err)
	}
	wait("after deleting the last one", func(l *x509.Certificate) bool { return l.CheckSignatureFrom(ca) == nil })
}
