package honeypot

import (
	"bytes"
	"encoding/asn1"
	"encoding/hex"
	"net"
	"strings"
	"testing"
	"unicode/utf8"
)

// sensorLDAPReq baut eine LDAPMessage aus messageID und Operation.
func sensorLDAPReq(id byte, op []byte) []byte {
	return sensorLDAPTLV(0x30, []byte{0x02, 1, id}, op)
}

// sensorLDAPBindReq baut einen einfachen Bind (Version 3).
func sensorLDAPBindReq(id byte, dn, pass string) []byte {
	return sensorLDAPReq(id, sensorLDAPTLV(ldapBindReq, []byte{0x02, 1, 3}, sensorLDAPTLV(0x04, []byte(dn)),
		sensorLDAPTLV(ldapAuthSimple, []byte(pass))))
}

// sensorLDAPSASLReq baut einen SASL-Bind (Mechanismus und Zugangsdaten).
func sensorLDAPSASLReq(id byte, mech string, cred []byte) []byte {
	return sensorLDAPReq(id, sensorLDAPTLV(ldapBindReq, []byte{0x02, 1, 3}, []byte{0x04, 0},
		sensorLDAPTLV(ldapAuthSASL, sensorLDAPTLV(0x04, []byte(mech)), sensorLDAPTLV(0x04, cred))))
}

// sensorLDAPSearchReq baut eine Suche (filter ist das fertige Filter-Element, ohne Attributliste).
func sensorLDAPSearchReq(id byte, base string, scope byte, filter []byte) []byte {
	return sensorLDAPReq(id, sensorLDAPTLV(ldapSearchReq, sensorLDAPTLV(0x04, []byte(base)), []byte{0x0a, 1, scope},
		[]byte{0x0a, 1, 0, 0x02, 1, 0, 0x02, 1, 0, 0x01, 1, 0}, filter, []byte{0x30, 0}))
}

// sensorLDAPPresent ist der Filter (attr=*), sensorLDAPEq der Filter (attr=wert).
func sensorLDAPPresent(attr string) []byte { return sensorLDAPTLV(0x87, []byte(attr)) }

func sensorLDAPEq(attr, val string) []byte {
	return sensorLDAPTLV(0xa3, sensorLDAPTLV(0x04, []byte(attr)), sensorLDAPTLV(0x04, []byte(val)))
}

func sensorLDAPExtReq(id byte, oid string) []byte {
	return sensorLDAPReq(id, sensorLDAPTLV(ldapExtReq, sensorLDAPTLV(0x80, []byte(oid))))
}

func sensorLDAPHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// sensorLDAPRecv liest eine LDAPMessage und liefert die Bytes, messageID, Tag und Inhalt der Operation.
func sensorLDAPRecv(t *testing.T, c net.Conn) (raw []byte, id int, tag byte, op []byte) {
	t.Helper()
	raw = sensorDBRead(t, c, 2)
	if raw[0] != 0x30 {
		t.Fatalf("keine LDAPMessage: % x", raw)
	}
	n := int(raw[1])
	if n&0x80 != 0 {
		lb := sensorDBRead(t, c, n&0x7f)
		raw = append(raw, lb...)
		n = 0
		for _, x := range lb {
			n = n<<8 | int(x)
		}
	}
	body := sensorDBRead(t, c, n)
	raw = append(raw, body...)
	r := sensorLDAPBER{b: body}
	id, ok := sensorLDAPInt(r.want(0x02))
	tag, op = r.next()
	if r.bad || !ok || len(r.b) != 0 {
		t.Fatalf("Antwort kaputt: % x", raw)
	}
	return raw, id, tag, op
}

// sensorLDAPResultOf liest eine Antwort mit LDAPResult und prueft messageID und Tag; liefert resultCode und Text.
func sensorLDAPResultOf(t *testing.T, c net.Conn, id int, tag byte) (int, string) {
	t.Helper()
	raw, gotID, gotTag, op := sensorLDAPRecv(t, c)
	r := sensorLDAPBER{b: op}
	code, ok := sensorLDAPInt(r.want(0x0a))
	dn := r.want(0x04)
	text := r.want(0x04)
	if gotID != id || gotTag != tag || r.bad || !ok || len(dn) != 0 || len(r.b) != 0 {
		t.Fatalf("Antwort (id %d, Tag %#x erwartet): % x", id, tag, raw)
	}
	return code, string(text)
}

func TestSensorLDAPBind(t *testing.T) {
	sensorPlainNoDelay(t)
	p := sensorFreePort(t)
	s, rec := sensorStart(t, Config{Services: []Service{{SvcLDAP, p, ""}}})

	// einfacher Bind mit Passwort: gemeldet und abgelehnt (49), danach weiter auf derselben Verbindung
	c := sensorPGDial(t, p)
	_, _ = c.Write(sensorLDAPBindReq(1, "cn=admin,dc=example,dc=org", "s3cr et"))
	if raw, _, _, _ := sensorLDAPRecv(t, c); !bytes.Equal(raw, sensorLDAPHex(t, "300c 020101 6107 0a0131 0400 0400")) {
		t.Fatalf("Bind abgelehnt: % x", raw)
	}
	e := rec.wait(t, sensorKind(KindLDAPBrute))
	if e.Username != "cn=admin,dc=example,dc=org" || e.Password != "s3cr et" || e.Detail != "simple" ||
		e.Service != SvcLDAP || e.Port != p || len(e.Payload) != 0 {
		t.Fatalf("Ereignis: %+v", e)
	}
	// Name ohne Passwort ist kein anonymer Bind: gemeldet, unwillingToPerform
	_, _ = c.Write(sensorLDAPBindReq(2, "cn=backup", ""))
	if code, text := sensorLDAPResultOf(t, c, 2, ldapBindResp); code != 53 || !strings.Contains(text, "unauthenticated bind") {
		t.Fatalf("Name ohne Passwort: %d %q", code, text)
	}
	e = rec.wait(t, func(e Event) bool { return e.Kind == KindLDAPBrute && e.Username == "cn=backup" })
	if e.Password != "" || e.Detail != "simple" {
		t.Fatalf("Name ohne Passwort: %+v", e)
	}
	_, _ = c.Write(sensorLDAPReq(3, []byte{ldapUnbind, 0}))
	if rest := sensorDBRest(t, c); len(rest) != 0 {
		t.Fatalf("nach Unbind: % x", rest)
	}
	sensorWaitCounter(t, s.counters.Logins.Load, 2)
	if n := rec.count(sensorKind(KindProbe)); n != 0 {
		t.Fatalf("Proben nach Anmeldung: %d", n)
	}

	// anonymer Bind (Bytes wie von ldapsearch -x): success, kein Login-Ereignis, am Ende eine Probe
	c2 := sensorPGDial(t, p)
	anon := sensorLDAPHex(t, "300c 020101 6007 020103 0400 8000")
	if !bytes.Equal(anon, sensorLDAPBindReq(1, "", "")) {
		t.Fatalf("Test-Helfer: % x", sensorLDAPBindReq(1, "", ""))
	}
	_, _ = c2.Write(anon)
	if raw, _, _, _ := sensorLDAPRecv(t, c2); !bytes.Equal(raw, sensorLDAPHex(t, "300c 020101 6107 0a0100 0400 0400")) {
		t.Fatalf("anonymer Bind: % x", raw)
	}
	_, _ = c2.Write(sensorLDAPReq(2, []byte{ldapUnbind, 0}))
	sensorDBRest(t, c2)
	e = rec.wait(t, sensorKind(KindProbe))
	if e.Detail != "ldap bind=anonymous" || !bytes.HasPrefix(e.Payload, anon) {
		t.Fatalf("anonym: %+v", e)
	}
	if s.counters.Logins.Load() != 2 || rec.count(sensorKind(KindLDAPBrute)) != 2 {
		t.Fatalf("Logins = %d", s.counters.Logins.Load())
	}

	// hoechstens sensorLDAPTries Anmeldungen je Verbindung, dann getrennt
	c3 := sensorPGDial(t, p)
	for i := 0; i < sensorLDAPTries; i++ {
		_, _ = c3.Write(sensorLDAPBindReq(byte(i+1), "uid=root", "pw"+string(rune('a'+i))))
		if code, _ := sensorLDAPResultOf(t, c3, i+1, ldapBindResp); code != 49 {
			t.Fatalf("Versuch %d: %d", i, code)
		}
	}
	if rest := sensorDBRest(t, c3); len(rest) != 0 {
		t.Fatalf("nach %d Versuchen: % x", sensorLDAPTries, rest)
	}
	sensorWaitCounter(t, s.counters.Logins.Load, int64(2+sensorLDAPTries))

	// ueberlange Werte: Felder auf MaxText gekuerzt
	c4 := sensorPGDial(t, p)
	_, _ = c4.Write(sensorLDAPBindReq(7, "cn="+strings.Repeat("y", 1500), strings.Repeat("z", 9000)))
	if code, _ := sensorLDAPResultOf(t, c4, 7, ldapBindResp); code != 49 {
		t.Fatalf("lang: %d", code)
	}
	e = rec.wait(t, func(e Event) bool { return e.Kind == KindLDAPBrute && strings.HasPrefix(e.Username, "cn=yyy") })
	if len(e.Username) != MaxText || len(e.Password) != MaxText {
		t.Fatalf("lang: %d %d", len(e.Username), len(e.Password))
	}
}

func TestSensorLDAPSearch(t *testing.T) {
	sensorPlainNoDelay(t)
	p := sensorFreePort(t)
	_, rec := sensorStart(t, Config{Hostname: "files.example.org", Services: []Service{{SvcLDAP, p, ""}}})

	// rootDSE (Bytes wie von nmap/ldapsearch -s base -b ""): Entry und Done
	c := sensorPGDial(t, p)
	root := sensorLDAPHex(t, "3025 020102 6320 0400 0a0100 0a0100 020100 020100 010100 870b6f626a656374436c617373 3000")
	if !bytes.Equal(root, sensorLDAPSearchReq(2, "", 0, sensorLDAPPresent("objectClass"))) {
		t.Fatal("Test-Helfer weicht ab")
	}
	_, _ = c.Write(root)
	raw, id, tag, _ := sensorLDAPRecv(t, c)
	if id != 2 || tag != ldapEntry {
		t.Fatalf("Entry: % x", raw)
	}
	// unabhaengig mit encoding/asn1 gelesen
	var msg struct {
		ID int
		Op asn1.RawValue
	}
	if rest, err := asn1.Unmarshal(raw, &msg); err != nil || len(rest) != 0 || msg.Op.Class != asn1.ClassApplication || msg.Op.Tag != 4 {
		t.Fatalf("Entry (asn1): %v % x", err, raw)
	}
	var dn []byte
	var attrs []struct {
		Type []byte
		Vals [][]byte `asn1:"set"`
	}
	rest, err := asn1.Unmarshal(msg.Op.Bytes, &dn)
	if err == nil {
		rest, err = asn1.Unmarshal(rest, &attrs)
	}
	if err != nil || len(rest) != 0 || len(dn) != 0 {
		t.Fatalf("Entry (asn1): %v % x", err, raw)
	}
	got := map[string]string{}
	for _, a := range attrs {
		got[string(a.Type)] = string(bytes.Join(a.Vals, []byte("|")))
	}
	if len(got) != 4 || got["objectClass"] != "top|OpenLDAProotDSE" || got["namingContexts"] != "dc=example,dc=org" ||
		got["supportedLDAPVersion"] != "3" || got["subschemaSubentry"] != "cn=Subschema" {
		t.Fatalf("rootDSE: %v", got)
	}
	if code, _ := sensorLDAPResultOf(t, c, 2, ldapSearchDone); code != 0 {
		t.Fatalf("Done: %d", code)
	}

	// jede andere Suche: noSuchObject ohne Eintrag
	filter := sensorLDAPTLV(0xa0, sensorLDAPEq("objectClass", "person"),
		sensorLDAPTLV(0xa1, sensorLDAPEq("uid", "admin"), sensorLDAPEq("sAMAccountName", "admin"), sensorLDAPPresent("uid")))
	_, _ = c.Write(sensorLDAPSearchReq(3, "dc=example,dc=org", 2, filter))
	if code, _ := sensorLDAPResultOf(t, c, 3, ldapSearchDone); code != 32 {
		t.Fatalf("Suche: %d", code)
	}
	_, _ = c.Write(sensorLDAPSearchReq(4, "", 2, sensorLDAPPresent("objectClass"))) // Basis leer, aber nicht scope 0
	if code, _ := sensorLDAPResultOf(t, c, 4, ldapSearchDone); code != 32 {
		t.Fatalf("Suche ohne Basis: %d", code)
	}
	c.Close()
	e := rec.wait(t, sensorKind(KindProbe))
	if e.Detail != "ldap search base= scope=0 filter=present(objectClass) searches=3" || !bytes.HasPrefix(e.Payload, root) {
		t.Fatalf("Probe: %+v", e)
	}
	if n := len(rec.all()); n != 1 {
		t.Fatalf("Ereignisse: %d", n)
	}

	// Suche nach einer Anmeldung: Login und eine Probe (ohne Payload), Filter zusammengefasst
	c2 := sensorPGDial(t, p)
	_, _ = c2.Write(sensorLDAPBindReq(1, "cn=admin", "admin"))
	sensorLDAPResultOf(t, c2, 1, ldapBindResp)
	_, _ = c2.Write(sensorLDAPSearchReq(2, "dc=example,dc=org", 2, filter))
	sensorLDAPResultOf(t, c2, 2, ldapSearchDone)
	c2.Close()
	e = rec.wait(t, func(e Event) bool { return e.Kind == KindProbe && strings.Contains(e.Detail, "scope=2") })
	if e.Detail != "ldap search base=dc=example,dc=org scope=2 filter=and(objectClass,uid,sAMAccountName)" || len(e.Payload) != 0 {
		t.Fatalf("Probe nach Anmeldung: %+v", e)
	}
	if rec.count(sensorKind(KindLDAPBrute)) != 1 {
		t.Fatalf("Ereignisse: %+v", rec.all())
	}
}

func TestSensorLDAPOps(t *testing.T) {
	sensorPlainNoDelay(t)
	p := sensorFreePort(t)
	s, rec := sensorStart(t, Config{Services: []Service{{SvcLDAP, p, ""}}})
	clear := func() {
		rec.mu.Lock()
		rec.ev = nil
		rec.mu.Unlock()
	}

	// SASL: authMethodNotSupported und Probe mit dem Mechanismus, kein Login
	c := sensorPGDial(t, p)
	_, _ = c.Write(sensorLDAPSASLReq(1, "DIGEST-MD5", nil))
	if code, _ := sensorLDAPResultOf(t, c, 1, ldapBindResp); code != 7 {
		t.Fatalf("SASL: %d", code)
	}
	_, _ = c.Write(sensorLDAPSASLReq(2, "GSS\x00SPNEGO \xff"+strings.Repeat("x", 100), []byte("user\x00user\x00pass")))
	if code, _ := sensorLDAPResultOf(t, c, 2, ldapBindResp); code != 7 {
		t.Fatalf("SASL: %d", code)
	}
	// andere Anmeldeart (z. B. [10] bei NTLM): ebenfalls 7
	_, _ = c.Write(sensorLDAPReq(3, sensorLDAPTLV(ldapBindReq, []byte{0x02, 1, 3}, []byte{0x04, 0}, sensorLDAPTLV(0x8a, []byte("NTLMSSP\x00")))))
	if code, _ := sensorLDAPResultOf(t, c, 3, ldapBindResp); code != 7 {
		t.Fatalf("auth 10: %d", code)
	}
	c.Close()
	rec.wait(t, func(e Event) bool { return e.Kind == KindProbe && e.Detail == "ldap sasl DIGEST-MD5" })
	rec.wait(t, func(e Event) bool {
		return e.Kind == KindProbe && e.Detail == "ldap sasl GSS?SPNEGO??"+strings.Repeat("x", sensorLDAPMech-12)
	})
	rec.wait(t, func(e Event) bool { return e.Kind == KindProbe && e.Detail == "ldap auth=10" })
	sensorWaitCounter(t, s.counters.Events.Load, 3)
	if n := len(rec.all()); n != 3 || s.counters.Logins.Load() != 0 {
		t.Fatalf("SASL: %+v", rec.all())
	}
	clear()

	// StartTLS (Bytes wie von ldapsearch -ZZ) und WhoAmI: protocolError; eine Probe mit der ersten OID
	c2 := sensorPGDial(t, p)
	starttls := sensorLDAPHex(t, "301d 020101 7718 8016 312e332e362e312e342e312e313436362e3230303337")
	if !bytes.Equal(starttls, sensorLDAPExtReq(1, "1.3.6.1.4.1.1466.20037")) {
		t.Fatal("Test-Helfer weicht ab")
	}
	_, _ = c2.Write(starttls)
	if code, text := sensorLDAPResultOf(t, c2, 1, ldapExtResp); code != 2 || text == "" {
		t.Fatalf("StartTLS: %d %q", code, text)
	}
	_, _ = c2.Write(sensorLDAPExtReq(2, "1.3.6.1.4.1.4203.1.11.3"))
	if code, _ := sensorLDAPResultOf(t, c2, 2, ldapExtResp); code != 2 {
		t.Fatalf("WhoAmI: %d", code)
	}
	c2.Close()
	e := rec.wait(t, sensorKind(KindProbe))
	if e.Detail != "ldap extended 1.3.6.1.4.1.1466.20037" || !bytes.HasPrefix(e.Payload, starttls) {
		t.Fatalf("StartTLS: %+v", e)
	}
	clear()

	// Add, Modify, Delete, ModDN, Compare: insufficientAccessRights unter dem Tag der passenden Antwort
	c3 := sensorPGDial(t, p)
	for i, tag := range []byte{0x68, 0x66, 0x4a, 0x6c, 0x6e} {
		_, _ = c3.Write(sensorLDAPReq(byte(i+1), sensorLDAPTLV(tag, []byte("cn=x,dc=example,dc=org"))))
		if code, _ := sensorLDAPResultOf(t, c3, i+1, 0x60|(tag&0x1f+1)); code != 50 {
			t.Fatalf("Operation %#x: %d", tag, code)
		}
	}
	_, _ = c3.Write(sensorLDAPReq(6, []byte{ldapAbandon, 1, 5})) // ohne Antwort
	_, _ = c3.Write(sensorLDAPReq(7, []byte{0x79, 0}))           // IntermediateResponse vom Client: getrennt
	if rest := sensorDBRest(t, c3); len(rest) != 0 {
		t.Fatalf("unbekannte Operation: % x", rest)
	}
	e = rec.wait(t, sensorKind(KindProbe))
	if e.Detail != "ldap op=8" {
		t.Fatalf("Operationen: %+v", e)
	}
	clear()

	// hoechstens sensorLDAPMsgs Nachrichten je Verbindung
	c4 := sensorPGDial(t, p)
	for i := 0; i < sensorLDAPMsgs; i++ {
		_, _ = c4.Write(sensorLDAPSearchReq(byte(i+1), "o=x", 1, sensorLDAPPresent("cn")))
		sensorLDAPResultOf(t, c4, i+1, ldapSearchDone)
	}
	if rest := sensorDBRest(t, c4); len(rest) != 0 {
		t.Fatalf("nach %d Nachrichten: % x", sensorLDAPMsgs, rest)
	}
	e = rec.wait(t, sensorKind(KindProbe))
	if e.Detail != "ldap search base=o=x scope=1 filter=present(cn) searches=10" {
		t.Fatalf("Nachrichten: %+v", e)
	}
}

func TestSensorLDAPJunk(t *testing.T) {
	sensorPlainNoDelay(t)
	p := sensorFreePort(t)
	s, rec := sensorStart(t, Config{Services: []Service{{SvcLDAP, p, ""}}})

	probe := func(in []byte, detail string) {
		t.Helper()
		c := sensorPGDial(t, p)
		if len(in) > 0 {
			_, _ = c.Write(in)
		}
		_ = c.(*net.TCPConn).CloseWrite()
		sensorDBRest(t, c)
		e := rec.wait(t, func(e Event) bool { return e.Kind == KindProbe && e.Detail == detail })
		if len(e.Payload) > MaxPayload || !bytes.HasPrefix(in, e.Payload) || len(in) > 0 && len(e.Payload) == 0 {
			t.Fatalf("%s: Payload %q", detail, e.Payload)
		}
		if n := len(rec.all()); n != 1 {
			t.Fatalf("%s: %d Ereignisse", detail, n)
		}
		rec.mu.Lock()
		rec.ev = nil
		rec.mu.Unlock()
	}
	bind := sensorLDAPBindReq(1, "", "")
	nested := sensorLDAPPresent("cn")
	for i := 0; i < 200; i++ { // tief verschachteltes NOT
		nested = sensorLDAPTLV(0xa2, nested)
	}
	probe(nil, "ldap")
	probe([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"), "ldap no ber")                // anderes Protokoll
	probe(append([]byte{0x16, 3, 1}, make([]byte, 600)...), "ldap no ber")           // TLS, Payload gekuerzt
	probe([]byte{0x30}, "ldap short message")                                        // nur das Tag
	probe([]byte{0x30, 0x10, 0x02, 0x01}, "ldap short message")                      // abgebrochen
	probe([]byte{0x30, 0x82, 0x01}, "ldap short message")                            // Laenge abgebrochen
	probe([]byte{0x30, 0x80, 0x02, 0x01, 0x01, 0, 0}, "ldap bad length")             // unbestimmte Laenge
	probe([]byte{0x30, 0x85, 0, 0, 0, 0, 1, 0}, "ldap bad length")                   // 5 Laengenbytes
	probe([]byte{0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 0x02}, "ldap too long")         // riesige Laenge
	probe([]byte{0x30, 0x82, 0x40, 0x01, 0x02, 0x01, 0x01}, "ldap too long")         // 16 KiB + 1
	probe([]byte{0x30, 0x00}, "ldap bad message")                                    // leer
	probe([]byte{0x30, 0x03, 0xff, 0xff, 0xff}, "ldap bad message")                  // kein INTEGER
	probe([]byte{0x30, 0x05, 0x02, 0x01, 0x01, 0x04, 0x00}, "ldap bad message")      // keine Operation
	probe(sensorLDAPHex(t, "300c 020101 6007 020103 047f 8000"), "ldap bad message") // Laenge ueber das Ende
	probe(sensorLDAPHex(t, "300c 020101 6007 020103 0400 3000"), "ldap bad message") // Anmeldeart ohne Kontext-Tag
	probe(sensorLDAPHex(t, "3007 020101 6302 0400"), "ldap bad message")             // Suche abgeschnitten
	probe(sensorLDAPHex(t, "3005 0201ff 4200"), "ldap bad message")                  // messageID negativ
	probe(append(bind, 0x31, 0x00), "ldap bind=anonymous bad message")               // zweite Nachricht kein SEQUENCE
	probe(append(bind, 0x30, 0x7f, 0x02), "ldap bind=anonymous short message")
	probe(sensorLDAPSearchReq(1, "o=\x00\x1bx", 2, nested), "ldap search base=o=x scope=2 filter=not()")
	probe(sensorLDAPSearchReq(1, "", 0, []byte{0x30, 0x84, 0x7f, 0xff, 0xff, 0xff}), "ldap bad message")
	probe(sensorLDAPExtReq(1, "1.2\x00\n"+strings.Repeat("9", 200)), "ldap extended 1.2??"+strings.Repeat("9", sensorLDAPOID-5))
	if s.counters.Logins.Load() != 0 {
		t.Fatalf("Logins = %d", s.counters.Logins.Load())
	}

	// groesste erlaubte Nachricht (16 KiB): angenommen, Passwort gekuerzt
	big := sensorLDAPBindReq(1, "cn=big", strings.Repeat("p", sensorLDAPMax-32))
	c := sensorPGDial(t, p)
	_, _ = c.Write(big)
	if code, _ := sensorLDAPResultOf(t, c, 1, ldapBindResp); code != 49 {
		t.Fatalf("gross: %d", code)
	}
	if e := rec.wait(t, sensorKind(KindLDAPBrute)); e.Username != "cn=big" || len(e.Password) != MaxText {
		t.Fatalf("gross: %+v", e)
	}
}

// TestSensorLDAPParse prueft die reinen Funktionen: jede abgeschnittene oder veraenderte Nachricht ohne Panik.
func TestSensorLDAPParse(t *testing.T) {
	filter := sensorLDAPTLV(0xa0, sensorLDAPEq("objectClass", "user"), sensorLDAPTLV(0xa2, sensorLDAPPresent("mail")),
		sensorLDAPTLV(0xa4, sensorLDAPTLV(0x04, []byte("cn")), sensorLDAPTLV(0x30, sensorLDAPTLV(0x80, []byte("adm")))),
		sensorLDAPTLV(0xa9, sensorLDAPTLV(0x81, []byte("1.2.840.113556.1.4.803")), sensorLDAPTLV(0x82, []byte("userAccountControl")), sensorLDAPTLV(0x83, []byte("2"))),
		sensorLDAPEq("objectClass", "person"), sensorLDAPTLV(0xa5, sensorLDAPTLV(0x04, []byte("uid;x-1")), []byte{0x04, 0}),
		sensorLDAPEq("zu", "viel"))
	msgs := [][]byte{
		sensorLDAPBindReq(1, "cn=admin,dc=example,dc=org", "geheim"),
		sensorLDAPBindReq(2, "", ""),
		sensorLDAPSASLReq(3, "GSSAPI", []byte{1, 2, 3}),
		sensorLDAPSearchReq(4, "dc=example,dc=org", 2, filter),
		sensorLDAPExtReq(5, "1.3.6.1.4.1.1466.20037"),
		sensorLDAPReq(6, []byte{ldapUnbind, 0}),
		append([]byte{0x30, 0x81, 0x0e}, sensorLDAPBindReq(7, "x", "y")[2:]...), // Laenge in langer Form
	}
	body := func(b []byte) []byte {
		r := sensorLDAPBER{b: b}
		tag, v := r.next()
		if r.bad || tag != 0x30 || len(r.b) != 0 {
			t.Fatalf("Rahmen: % x", b)
		}
		return v
	}
	m, ok := sensorLDAPParse(body(msgs[0]))
	if !ok || m.tag != ldapBindReq || m.auth != ldapAuthSimple || m.anon || m.dn != "cn=admin,dc=example,dc=org" || m.pass != "geheim" || !bytes.Equal(m.id, []byte{1}) {
		t.Fatalf("Bind: %+v %v", m, ok)
	}
	if m, ok = sensorLDAPParse(body(msgs[1])); !ok || !m.anon {
		t.Fatalf("anonym: %+v %v", m, ok)
	}
	if m, ok = sensorLDAPParse(body(msgs[2])); !ok || m.auth != ldapAuthSASL || m.mech != "GSSAPI" || m.anon {
		t.Fatalf("SASL: %+v %v", m, ok)
	}
	if m, ok = sensorLDAPParse(body(msgs[3])); !ok || m.root || m.base != "dc=example,dc=org" || m.scope != 2 ||
		m.filter != "and(objectClass,mail,cn,userAccountControl,uid;x-1)" {
		t.Fatalf("Suche: %+v %v", m, ok)
	}
	if m, ok = sensorLDAPParse(body(msgs[4])); !ok || m.oid != "1.3.6.1.4.1.1466.20037" {
		t.Fatalf("Extended: %+v %v", m, ok)
	}
	// Controls hinter der Operation und 4 Bytes messageID
	ctl := sensorLDAPTLV(0x30, []byte{0x02, 4, 0x7f, 0xff, 0xff, 0xff}, []byte{ldapUnbind, 0}, sensorLDAPTLV(0xa0, sensorLDAPTLV(0x30, sensorLDAPTLV(0x04, []byte("1.2.3")))))
	if m, ok = sensorLDAPParse(body(ctl)); !ok || m.tag != ldapUnbind || len(m.id) != 4 {
		t.Fatalf("Controls: %+v %v", m, ok)
	}
	for _, bad := range []string{"", "02", "0201", "020101", "02050000000001 4200", "0200 4200", "020101 0400", "020101 a000",
		"020101 6000", "020101 6003 020103", "020101 6005 020103 0400", "020101 6007 0200 0400 8000", "020101 6009 020103 0400 a304 0c024142",
		"020101 7700", "020101 7702 0400", "020101 6380", "020101 63847fffffff", "020101 1f8101 00"} {
		if m, ok := sensorLDAPParse(sensorLDAPHex(t, bad)); ok {
			t.Errorf("%q angenommen: %+v", bad, m)
		}
	}
	// jede abgeschnittene und jede in einem Byte veraenderte Nachricht: keine Panik, Grenzen eingehalten
	for _, msg := range msgs {
		for i := 0; i <= len(msg); i++ {
			sensorLDAPCheck(t, msg[:i])
			if i < len(msg) {
				for _, x := range []byte{0x00, 0x7f, 0x80, 0x84, 0xff} {
					mod := append([]byte(nil), msg...)
					mod[i] = x
					sensorLDAPCheck(t, mod)
				}
			}
		}
	}
	// Laengen: lange Form bis 16 KiB, darueber und unbestimmt abgelehnt
	for in, want := range map[string]int{"0400": 0, "048100": 0, "04820000": 0, "0484000000017a": 1, "04830000017a": 1} {
		r := sensorLDAPBER{b: sensorLDAPHex(t, in)}
		if _, v := r.next(); r.bad || len(v) != want {
			t.Errorf("%s: %v %d", in, r.bad, len(v))
		}
	}
	for _, in := range []string{"", "04", "0401", "0480", "0481", "048201", "04850000000000", "0484ffffffff", "0484800000007a", "04824001", "1f0100", "048200057a"} {
		r := sensorLDAPBER{b: sensorLDAPHex(t, in)}
		if tag, v := r.next(); !r.bad || tag != 0 || v != nil {
			t.Errorf("%s angenommen", in)
		}
	}
	r := sensorLDAPBER{b: append([]byte{0x04, 0x82, 0x40, 0x00}, make([]byte, sensorLDAPMax)...)}
	if _, v := r.next(); r.bad || len(v) != sensorLDAPMax {
		t.Errorf("16 KiB: %v %d", r.bad, len(v))
	}
	// Namenskontext aus der Domain
	for in, want := range map[string]string{"example.org": "dc=example,dc=org", "lan": "dc=lan", "home.arpa": "dc=home,dc=arpa", "": "dc=local", "a..b,c": "dc=a,dc=b?c"} {
		if got := sensorLDAPBaseDN(in); got != want {
			t.Errorf("BaseDN(%q) = %q", in, got)
		}
	}
}

// sensorLDAPCheck laesst die reinen Funktionen ueber beliebige Bytes laufen und prueft die Grenzen der Felder und die
// Form der Antworten.
func sensorLDAPCheck(t *testing.T, b []byte) {
	t.Helper()
	check := func(in []byte) {
		m, ok := sensorLDAPParse(in)
		if !ok {
			return
		}
		ascii := func(s string) bool {
			return strings.IndexFunc(s, func(r rune) bool { return r < 0x20 || r > 0x7e }) < 0
		}
		if len(m.id) < 1 || len(m.id) > 4 || len(m.dn) > MaxText || len(m.pass) > MaxText || len(m.mech) > sensorLDAPMech ||
			len(m.base) > sensorLDAPBase || len(m.oid) > sensorLDAPOID || len(m.filter) > 8+sensorLDAPAttrs*(sensorLDAPAttr+1) {
			t.Fatalf("Grenzen: %+v", m)
		}
		if !utf8.ValidString(m.dn) || !utf8.ValidString(m.pass) || !utf8.ValidString(m.base) || !ascii(m.mech) || !ascii(m.oid) || !ascii(m.filter) ||
			strings.ContainsFunc(m.base, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			t.Fatalf("Zeichen: %+v", m)
		}
		// Antworten lassen sich wieder lesen und tragen die messageID
		for _, out := range [][]byte{sensorLDAPResult(ldapBindResp, m.id, ldapInvalidCreds, "x"), sensorLDAPRootDSE(m.id, "example.org")} {
			r := sensorLDAPBER{b: out}
			tag, v := r.next()
			q := sensorLDAPBER{b: v}
			if id := q.want(0x02); r.bad || tag != 0x30 || len(r.b) != 0 || q.bad || !bytes.Equal(id, m.id) {
				t.Fatalf("Antwort: % x", out)
			}
		}
	}
	r := sensorLDAPBER{b: b}
	for i := 0; i < 4 && len(r.b) > 0; i++ {
		tag, v := r.next()
		if r.bad {
			break
		}
		if len(v) > sensorLDAPMax {
			t.Fatalf("Element mit %d Bytes", len(v))
		}
		check(v)
		_ = sensorLDAPFilter(tag, v)
	}
	check(b)
	_ = sensorLDAPFilter(0xa0, b)
}

func FuzzLDAPParse(f *testing.F) {
	nested := sensorLDAPPresent("cn")
	for i := 0; i < 20; i++ {
		nested = sensorLDAPTLV(byte(0xa0+i%3), nested, sensorLDAPEq("uid", "x"))
	}
	for _, b := range [][]byte{
		sensorLDAPBindReq(1, "cn=admin,dc=example,dc=org", "geheim"),
		sensorLDAPBindReq(2, "", ""),
		sensorLDAPSASLReq(3, "DIGEST-MD5", nil),
		sensorLDAPSearchReq(4, "", 0, sensorLDAPPresent("objectClass")),
		sensorLDAPSearchReq(5, "dc=example,dc=org", 2, nested),
		sensorLDAPExtReq(6, "1.3.6.1.4.1.1466.20037"),
		sensorLDAPReq(7, []byte{ldapUnbind, 0}),
		sensorLDAPReq(8, sensorLDAPTLV(0x4a, []byte("cn=x"))),
		{0x30, 0x84, 0xff, 0xff, 0xff, 0xff}, {0x30, 0x80, 0, 0}, {0x02, 0x01, 0x01, 0x60, 0x00}, []byte("GET / HTTP/1.1\r\n\r\n"), {},
	} {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		sensorLDAPCheck(t, b)
	})
}
