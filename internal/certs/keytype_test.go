package certs

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"testing"
)

// #62: Schluesselart fuer Let's-Encrypt-Zertifikate waehlbar (ECDSA P-256, RSA 2048, RSA 4096) und nachtraeglich
// aenderbar - das vorhandene Zertifikat bleibt, die naechste Erneuerung nimmt die neue Art.
func TestKeyTypeLetsEncrypt(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, nil)
	if err := e.m.SetAccount(ctx, "admin@example.test", true); err != nil {
		t.Fatal(err)
	}
	bits := func(id int64) int {
		t.Helper()
		b, err := e.m.Bundle(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		switch k := b.Leaf.PublicKey.(type) {
		case *rsa.PublicKey:
			return k.N.BitLen()
		case *ecdsa.PublicKey:
			return k.Curve.Params().BitSize
		}
		return 0
	}
	c, err := e.m.Create(ctx, Request{Names: []string{"nas.home.ipv64.de"}, Source: SourceIPv64, KeyType: KeyRSA4096})
	if err != nil {
		t.Fatal(err)
	}
	c = wait(t, e.m, c.ID)
	if c.Status != StatusValid || c.KeyType != KeyRSA4096 || bits(c.ID) != 4096 || c.KeyTypeName() != "RSA 4096" {
		t.Fatalf("rsa4096: %+v (%d bit)", c, bits(c.ID))
	}

	d, err := e.m.Create(ctx, Request{Names: []string{"dsm.home.ipv64.de"}, Source: SourceIPv64})
	if err != nil {
		t.Fatal(err)
	}
	d = wait(t, e.m, d.ID)
	if d.KeyType != "" || bits(d.ID) != 256 || d.KeyTypeName() != "ECDSA P-256" {
		t.Fatalf("default: %+v", d)
	}
	// aendern: das vorhandene Zertifikat bleibt ECDSA, die Erneuerung holt RSA 2048
	if err := e.m.SetKeyType(ctx, d.ID, KeyRSA); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.m.Get(ctx, d.ID); got.KeyType != KeyRSA || bits(d.ID) != 256 {
		t.Fatalf("after change: %+v (%d bit)", got, bits(d.ID))
	}
	if err := e.m.Renew(ctx, d.ID); err != nil {
		t.Fatal(err)
	}
	if d = wait(t, e.m, d.ID); bits(d.ID) != 2048 {
		t.Fatalf("renewed: %d bit", bits(d.ID))
	}
	// zurueck auf ECDSA: gespeichert wie beim Anlegen (leer)
	if err := e.m.SetKeyType(ctx, d.ID, KeyECDSA); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.m.Get(ctx, d.ID); got.KeyType != "" {
		t.Fatalf("ecdsa: %q", got.KeyType)
	}
	var ve *ValidationError
	if err := e.m.SetKeyType(ctx, d.ID, "dsa"); !errors.As(err, &ve) || ve.Field != "key_type" {
		t.Fatalf("invalid: %v", err)
	}
	if _, err := e.m.Create(ctx, Request{Names: []string{"x.home.ipv64.de"}, Source: SourceIPv64, KeyType: "rsa1024"}); !errors.As(err, &ve) {
		t.Fatalf("create invalid: %v", err)
	}
	// hochgeladen: keine Wahl
	certPEM, keyPEM := selfSignedPEM(t, 30, "up.example.org")
	up, err := e.m.Upload(ctx, certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if up.KeyTypeChangeable() || e.m.SetKeyType(ctx, up.ID, KeyRSA) == nil {
		t.Fatal("upload must not change key type")
	}
	// selbst signiert: RSA 4096 und Wechsel
	s, err := e.m.Create(ctx, Request{Names: []string{"a.home.local"}, Source: SourceSelf, KeyType: KeyRSA4096})
	if err != nil {
		t.Fatal(err)
	}
	if s = wait(t, e.m, s.ID); bits(s.ID) != 4096 {
		t.Fatalf("self rsa4096: %d", bits(s.ID))
	}
	if err := e.m.SetKeyType(ctx, s.ID, ""); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.m.Get(ctx, s.ID); got.KeyType != KeyECDSA {
		t.Fatalf("self ecdsa: %q", got.KeyType)
	}
}

// #326: ECDSA P-384 als weitere Schluesselart - selbst signiert und bei Let's Encrypt, beim Anlegen und per Wechsel.
// P-256 bleibt der Standard.
func TestKeyTypeP384(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, nil)
	if err := e.m.SetAccount(ctx, "admin@example.test", true); err != nil {
		t.Fatal(err)
	}
	curve := func(id int64) string {
		t.Helper()
		b, err := e.m.Bundle(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		k, ok := b.Leaf.PublicKey.(*ecdsa.PublicKey)
		if !ok {
			return "kein ECDSA"
		}
		return k.Curve.Params().Name
	}
	if !validKeyType(KeyECDSA384) || validKeyType("ecdsa521") {
		t.Fatal("validKeyType")
	}
	// Let's Encrypt: gleich mit P-384 anlegen
	c, err := e.m.Create(ctx, Request{Names: []string{"p384.home.ipv64.de"}, Source: SourceIPv64, KeyType: KeyECDSA384})
	if err != nil {
		t.Fatal(err)
	}
	c = wait(t, e.m, c.ID)
	if c.Status != StatusValid || c.KeyType != KeyECDSA384 || curve(c.ID) != "P-384" || c.KeyTypeName() != "ECDSA P-384" {
		t.Fatalf("lets encrypt p384: %+v (%s)", c, curve(c.ID))
	}
	// Standard bleibt P-256; Wechsel auf P-384 gilt ab der Erneuerung
	d, err := e.m.Create(ctx, Request{Names: []string{"std.home.ipv64.de"}, Source: SourceIPv64})
	if err != nil {
		t.Fatal(err)
	}
	if d = wait(t, e.m, d.ID); curve(d.ID) != "P-256" {
		t.Fatalf("default: %s", curve(d.ID))
	}
	if err := e.m.SetKeyType(ctx, d.ID, KeyECDSA384); err != nil {
		t.Fatal(err)
	}
	if curve(d.ID) != "P-256" {
		t.Fatal("vorhandenes Zertifikat darf sich beim Wechsel nicht aendern")
	}
	if err := e.m.Renew(ctx, d.ID); err != nil {
		t.Fatal(err)
	}
	if d = wait(t, e.m, d.ID); curve(d.ID) != "P-384" || d.KeyTypeName() != "ECDSA P-384" {
		t.Fatalf("nach Erneuerung: %s %s", curve(d.ID), d.KeyTypeName())
	}
	// selbst signiert: P-384 anlegen, mit SHA-384 signiert
	s, err := e.m.Create(ctx, Request{Names: []string{"b.home.local"}, Source: SourceSelf, KeyType: KeyECDSA384})
	if err != nil {
		t.Fatal(err)
	}
	if s = wait(t, e.m, s.ID); curve(s.ID) != "P-384" {
		t.Fatalf("self p384: %s", curve(s.ID))
	}
	if b, _ := e.m.Bundle(ctx, s.ID); b.Leaf.SignatureAlgorithm != x509.ECDSAWithSHA384 {
		t.Fatalf("self p384 signature: %s", b.Leaf.SignatureAlgorithm)
	}
	// unbekannte Art wird abgelehnt
	if _, err := e.m.Create(ctx, Request{Names: []string{"c.home.local"}, Source: SourceSelf, KeyType: "ecdsa521"}); err == nil {
		t.Fatal("unbekannte Schluesselart angenommen")
	}
}

// Review-Fund: Eine aeltere Node im Cluster (bis 1.7.23) erneuert ein Zertifikat mit key_type "ecdsa384" still als
// P-256 (nachgestellt am Stand 1.7.23). ECDSA P-384 ist deshalb erst waehlbar, wenn alle Nodes, die Zertifikate
// abgleichen, die Art kennen; unbekannte Arten stellt diese Version nicht mehr mit dem Standard aus.
func TestKeyTypeP384NeedsCurrentCluster(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, nil)
	if err := e.m.SetAccount(ctx, "admin@example.test", true); err != nil {
		t.Fatal(err)
	}
	peers := []ClusterPeer{{Name: "alt", Version: "1.7.23"}}
	e.m.SetClusterPeers(func(context.Context) []ClusterPeer { return peers })
	var ve *ValidationError
	for _, src := range []string{SourceSelf, SourceIPv64} {
		_, err := e.m.Create(ctx, Request{Names: []string{"x.home.ipv64.de"}, Source: src, KeyType: KeyECDSA384})
		if !errors.As(err, &ve) || ve.Field != "key_type" {
			t.Fatalf("%s mit aelterer Node im Cluster: %v", src, err)
		}
	}
	// andere Schluesselarten bleiben moeglich, der Wechsel auf P-384 nicht
	c, err := e.m.Create(ctx, Request{Names: []string{"y.home.ipv64.de"}, Source: SourceIPv64, KeyType: KeyRSA})
	if err != nil {
		t.Fatal(err)
	}
	c = wait(t, e.m, c.ID)
	if err := e.m.SetKeyType(ctx, c.ID, KeyECDSA384); !errors.As(err, &ve) || ve.Field != "key_type" {
		t.Fatalf("Wechsel mit aelterer Node im Cluster: %v", err)
	}
	if err := e.m.SetKeyType(ctx, c.ID, KeyRSA4096); err != nil {
		t.Fatal(err)
	}
	// Version unbekannt (Node nie erreicht): zaehlt wie zu alt
	peers = []ClusterPeer{{Name: "neu", Version: "1.7.24"}, {Name: "stumm"}}
	if err := e.m.SetKeyType(ctx, c.ID, KeyECDSA384); err == nil {
		t.Fatal("Node ohne bekannte Version zugelassen")
	}
	// alle aktuell (auch Entwicklungsstand und neuere Version): erlaubt
	peers = []ClusterPeer{{Name: "a", Version: "1.7.24"}, {Name: "b", Version: "1.7.24-dev"}, {Name: "c", Version: "1.8.0"}}
	if err := e.m.SetKeyType(ctx, c.ID, KeyECDSA384); err != nil {
		t.Fatalf("aktueller Cluster: %v", err)
	}
	// kein Cluster bzw. Bereich Zertifikate aus: erlaubt
	peers = nil
	if _, err := e.m.Create(ctx, Request{Names: []string{"z.home.local"}, Source: SourceSelf, KeyType: KeyECDSA384}); err != nil {
		t.Fatalf("ohne Cluster: %v", err)
	}
	// unbekannte Art: Fehler statt still P-256
	if k, err := selfKey("ecdsa521"); err == nil || k != nil {
		t.Fatalf("selfKey mit unbekannter Art: %v %v", k, err)
	}
	for _, kind := range []string{"", KeyECDSA, KeyECDSA384, KeyRSA} {
		if _, err := selfKey(kind); err != nil {
			t.Fatalf("selfKey(%q): %v", kind, err)
		}
	}
}
