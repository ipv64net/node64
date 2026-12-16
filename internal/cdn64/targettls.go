package cdn64

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// TLS zum Ziel (https): ohne Pruefung, gegen die oeffentlichen CAs oder gegen eigene CA-Zertifikate des Hosts
// (Advanced.TargetCA, wie proxy_ssl_trusted_certificate bei nginx), dazu ein fester Name fuer SNI und Pruefung
// (Advanced.TargetTLSName, wie proxy_ssl_name). Mit eigener CA wird immer geprueft - auch bei einem unbrauchbaren
// gespeicherten Wert: dann scheitert die Verbindung, statt ungeprueft zu laufen.

const (
	maxTargetCA    = 64 << 10 // PEM je Host
	maxTargetCerts = 20
)

// targetTLS: TLS-Einstellung zu einem Ziel.
type targetTLS struct {
	verify bool
	ca     string // PEM, "" = oeffentliche CAs
	name   string // SNI und Name im Zertifikat, "" = Adresse des Ziels
}

// custom: eigene CA oder eigener Name (eigener Transport).
func (t targetTLS) custom() bool { return t.ca != "" || t.name != "" }

// key: gleicher Schluessel = gleiche Verbindungen (geteilter Transport).
func (t targetTLS) key() string {
	if !t.custom() {
		return strconv.FormatBool(t.verify)
	}
	return fmt.Sprintf("%v|%x|%s", t.verify, sha256.Sum256([]byte(t.ca)), t.name)
}

func (t targetTLS) config() *tls.Config {
	c := &tls.Config{InsecureSkipVerify: !t.verify && t.ca == "", MinVersion: tls.VersionTLS12, ServerName: t.name} //nolint:gosec // Heimnetz-Ziele oft selbstsigniert, abschaltbar je Host
	if t.ca != "" {
		c.RootCAs = x509.NewCertPool() // leer (PEM unbrauchbar) = nichts ist vertrauenswuerdig
		c.RootCAs.AppendCertsFromPEM([]byte(t.ca))
	}
	return c
}

// targetTLS des Hosts.
func (h *Host) targetTLS() targetTLS {
	return targetTLS{verify: h.VerifyTarget || h.Advanced.TargetCA != "", ca: h.Advanced.TargetCA, name: h.Advanced.TargetTLSName}
}

// locTLS: wie der Host (Pruefung, CA); der Name des Hosts gilt nur fuer dasselbe Ziel, sonst der eigene der Location.
func (h *Host) locTLS(l *Location) targetTLS {
	t := h.targetTLS()
	if l.TargetHost != h.TargetHost {
		t.name = ""
	}
	if l.Advanced != nil && l.Advanced.TargetTLSName != "" {
		t.name = l.Advanced.TargetTLSName
	}
	return t
}

// pruneTLS schliesst geteilte Transporte, deren eigene CA bzw. eigener Name nicht mehr vorkommt.
func (m *Module) pruneTLS(list []*Host) {
	want := map[string]bool{}
	for _, h := range list {
		want[h.targetTLS().key()] = true
		for i := range h.Locations {
			want[h.locTLS(&h.Locations[i]).key()] = true
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, tr := range m.trProto {
		if _, t, _ := strings.Cut(k, "|"); strings.Contains(t, "|") && !want[t] {
			tr.CloseIdleConnections()
			delete(m.trProto, k)
		}
	}
}

// cleanTargetCA prueft CA-Zertifikate (PEM, mehrere moeglich) und liefert sie in Grundform (nur die Zertifikate);
// sonst den Schluessel des Fehlertextes. Ein privater Schluessel wird immer abgelehnt.
func cleanTargetCA(s string) (string, string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", ""
	}
	if strings.Contains(strings.ToUpper(s), "PRIVATE KEY") {
		return "", "cdn64.err.target_ca_key"
	}
	if len(s) > maxTargetCA {
		return "", "cdn64.err.target_ca"
	}
	var out strings.Builder
	seen := map[[32]byte]bool{}
	rest := []byte(s)
	for {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return "", "cdn64.err.target_ca"
		}
		if _, err := x509.ParseCertificate(b.Bytes); err != nil {
			return "", "cdn64.err.target_ca"
		}
		if sum := sha256.Sum256(b.Bytes); !seen[sum] {
			seen[sum] = true
			_ = pem.Encode(&out, &pem.Block{Type: b.Type, Bytes: b.Bytes})
		}
	}
	if len(seen) == 0 || len(seen) > maxTargetCerts || strings.Contains(string(rest), "-----BEGIN") { // auch: Block abgeschnitten
		return "", "cdn64.err.target_ca"
	}
	return out.String(), ""
}

// caCert: ein hinterlegtes CA-Zertifikat fuer die Anzeige.
type caCert struct {
	Name     string
	NotAfter time.Time
	Expired  bool
}

func caCerts(s string) []caCert {
	var out []caCert
	for rest := []byte(s); ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			return out
		}
		if c, err := x509.ParseCertificate(b.Bytes); err == nil {
			n := c.Subject.CommonName
			if n == "" {
				n = c.Subject.String()
			}
			out = append(out, caCert{Name: n, NotAfter: c.NotAfter, Expired: time.Now().After(c.NotAfter)})
		}
	}
}
