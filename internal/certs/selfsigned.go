package certs

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"time"
)

// Selbst signierte Zertifikate: ohne Let's Encrypt und ohne eigene CA, z. B. fuer node64.home.local oder den Zugriff
// per IP. Browser warnen, bis man dem Zertifikat vertraut; fuer mehrere Geraete ist eine eigene CA bequemer (nur
// die CA muss man einmal vertrauen). Erneuert wird wie bei der eigenen CA (30 Tage vor Ablauf, bei kurzer Laufzeit
// im letzten Drittel) - nach einer Erneuerung muss man dem neuen Zertifikat erneut vertrauen.

// SourceSelf: selbst signiert (Namen und IPs, ohne Voraussetzung).
const SourceSelf = "self"

// Schluessel fuer selbst signierte und Let's-Encrypt-Zertifikate.
const (
	KeyECDSA    = "ecdsa"    // P-256 (Standard)
	KeyECDSA384 = "ecdsa384" // P-384, wenn Vorgaben es verlangen (#326)
	KeyRSA      = "rsa"      // 2048 Bit, fuer sehr alte Geraete
	KeyRSA4096  = "rsa4096"  // 4096 Bit (#62)
)

// validKeyType: bekannte Schluesselart ("" = ECDSA).
func validKeyType(kind string) bool {
	switch kind {
	case "", KeyECDSA, KeyECDSA384, KeyRSA, KeyRSA4096:
		return true
	}
	return false
}

func selfKey(kind string) (crypto.Signer, error) {
	switch kind {
	case KeyRSA:
		return rsa.GenerateKey(rand.Reader, 2048)
	case KeyRSA4096:
		return rsa.GenerateKey(rand.Reader, 4096)
	case KeyECDSA384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "", KeyECDSA:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	// unbekannte Art (z. B. von einer neueren Node im Cluster): nicht still mit P-256 ausstellen - bis 1.7.23 fiel
	// das auf den Standard zurueck, ein P-384-Zertifikat wurde so bei der Erneuerung unbemerkt zu P-256
	return nil, fmt.Errorf("unknown key type %q", kind)
}

// issueSelfSigned stellt das Zertifikat aus, sofort und ohne ACME.
func (m *Manager) issueSelfSigned(ctx context.Context, c *Cert) error {
	m.step(c.ID, "certificate")
	days := c.Days
	if days <= 0 {
		days = defaultCADays
	}
	key, err := selfKey(c.KeyType)
	if err != nil {
		return err
	}
	tpl := &x509.Certificate{
		SerialNumber:          serialNumber(),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Duration(days) * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, // CA:FALSE
	}
	if _, isRSA := key.(*rsa.PrivateKey); isRSA {
		tpl.KeyUsage |= x509.KeyUsageKeyEncipherment
	}
	for _, n := range c.Names {
		if ip := net.ParseIP(n); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else {
			tpl.DNSNames = append(tpl.DNSNames, n)
		}
	}
	tpl.Subject.CommonName = c.Names[0]
	tpl.Subject.Organization = []string{"Node64 (selbst signiert)"}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		return fmt.Errorf("certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	return m.storeIssued(ctx, c.ID, c.Names, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), leaf, key)
}
