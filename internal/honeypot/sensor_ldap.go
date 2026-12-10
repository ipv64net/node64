package honeypot

import (
	"bufio"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
)

// LDAP-Falle (Stufe 2, Port 389, nur TCP): liest LDAPMessages (BER, streng begrenzt) wie ein Verzeichnisserver ohne
// Inhalt. Ein einfacher Bind mit Zugangsdaten wird als ldap:bruteforce gemeldet (Username = Bind-DN, Password im
// Klartext, Detail "simple") und mit invalidCredentials (49) abgelehnt; der anonyme Bind (Name und Passwort leer)
// gelingt wie bei den meisten Servern. SASL und andere Anmeldearten: authMethodNotSupported (7) und generic:probe
// (Detail "ldap sasl <Mechanismus>"). Die Suche nach dem rootDSE (Basis "", scope 0) liefert einen Eintrag mit wenigen
// Attributen (namingContexts aus der Domain des Sensors), jede andere Suche noSuchObject (32) – es gibt kein
// Verzeichnis. StartTLS und andere Extended-Operationen: protocolError (2); Add, Modify, Delete, ModDN und Compare:
// insufficientAccessRights (50). Suchen, Extended-Operationen und andere Operationen stehen am Ende der Verbindung in
// EINEM generic:probe (Detail "ldap search base=<..> scope=<n> filter=<..>", "ldap extended <oid>", "ldap op=<n>"),
// ebenso Verbindungen ohne anderes Ereignis (Detail "ldap" und was gesehen wurde, erste Bytes als Payload). Hoechstens
// sensorLDAPMsgs Nachrichten und sensorLDAPTries Anmeldungen je Verbindung.

func init() {
	RegisterTCP(&TCPProto{Service: SvcLDAP, Budget: 64 << 10, Handle: (*Sensor).handleLDAP})
}

const (
	sensorLDAPWait  = 15 * time.Second // je Schritt
	sensorLDAPTotal = 30 * time.Second // je Verbindung
	sensorLDAPMax   = 16 << 10         // Bytes je Nachricht (Inhalt der aeusseren SEQUENCE)
	sensorLDAPMsgs  = 10               // Nachrichten je Verbindung
	sensorLDAPTries = 5                // Anmeldungen je Verbindung (Bind mit Zugangsdaten oder SASL)
	sensorLDAPDepth = 8                // Schachtelung im Filter, die noch gelesen wird
	sensorLDAPAttrs = 5                // Attributnamen in der Zusammenfassung des Filters
	sensorLDAPAttr  = 20               // Zeichen je Attributname
	sensorLDAPBase  = 80               // Zeichen der Suchbasis im Detail
	sensorLDAPOID   = 48               // Zeichen der OID einer Extended-Operation
	sensorLDAPMech  = 32               // Zeichen des SASL-Mechanismus

	// Tags der Operationen (APPLICATION n) und der Anmeldearten im Bind
	ldapBindReq    = 0x60
	ldapBindResp   = 0x61
	ldapUnbind     = 0x42
	ldapSearchReq  = 0x63
	ldapEntry      = 0x64
	ldapSearchDone = 0x65
	ldapAbandon    = 0x50
	ldapExtReq     = 0x77
	ldapExtResp    = 0x78
	ldapAuthSimple = 0x80
	ldapAuthSASL   = 0xa3

	// resultCode
	ldapSuccess          = 0
	ldapProtocolError    = 2
	ldapAuthNotSupported = 7
	ldapNoSuchObject     = 32
	ldapInvalidCreds     = 49
	ldapNoAccess         = 50
	ldapUnwilling        = 53
)

func (s *Sensor) handleLDAP(c *trapConn) {
	l := &sensorLDAP{s: s, c: c, br: bufio.NewReaderSize(c, 1024), end: time.Now().Add(sensorLDAPTotal)}
	defer l.probe()
	l.deadline()
	if b, err := l.br.Peek(1); err != nil {
		return
	} else if b[0] != 0x30 { // kein BER: anderes Protokoll (HTTP, TLS ...), erste Bytes melden
		l.why = "no ber"
		return
	}
	for n := 0; n < sensorLDAPMsgs && l.tries < sensorLDAPTries; n++ {
		body, why := l.message()
		if why != "" {
			if why != "-" { // "-": nichts mehr gesendet
				l.why = why
			}
			return
		}
		m, ok := sensorLDAPParse(body)
		if !ok {
			l.why = "bad message"
			return
		}
		if !l.serve(m) {
			return
		}
	}
}

// sensorLDAP ist eine LDAP-Sitzung mit Zeitlimits, den ersten Bytes des Clients und dem, was am Ende gemeldet wird.
type sensorLDAP struct {
	s        *Sensor
	c        *trapConn
	br       *bufio.Reader
	end      time.Time // Ende der Gesamtzeit
	head     []byte    // erste Bytes des Clients (hoechstens MaxPayload)
	tries    int       // Anmeldungen (Bind mit Zugangsdaten oder SASL)
	events   int       // schon gemeldete Ereignisse
	logged   bool      // Zugangsdaten gemeldet (dann keine Payload in der Probe)
	anon     bool      // anonymer Bind
	search   string    // erste Suche ("search base=.. scope=.. filter=..")
	searches int       // Zahl der Suchen
	ext      string    // erste Extended-Operation ("extended <oid>")
	op       string    // erste andere Operation ("op=<n>")
	why      string    // Grund fuer das Ende bei kaputten Daten
}

// deadline setzt das Zeitlimit fuer den naechsten Schritt (hoechstens bis zum Ende der Gesamtzeit).
func (l *sensorLDAP) deadline() {
	t := time.Now().Add(sensorLDAPWait)
	if t.After(l.end) {
		t = l.end
	}
	_ = l.c.SetDeadline(t)
}

// read liest genau n Bytes (n vom Aufrufer begrenzt) und merkt die ersten Bytes; bei Fehler das Gelesene.
func (l *sensorLDAP) read(n int) ([]byte, error) {
	l.deadline()
	b := make([]byte, n)
	k, err := io.ReadFull(l.br, b)
	if r := MaxPayload - len(l.head); r > 0 {
		l.head = append(l.head, b[:min(k, r)]...)
	}
	return b[:k], err
}

func (l *sensorLDAP) write(b []byte) error {
	l.deadline()
	_, err := l.c.Write(b)
	return err
}

// message liest eine LDAPMessage und liefert den Inhalt der aeusseren SEQUENCE; why ist bei Fehler der Grund fuer
// die Probe ("-" = nichts mehr gesendet). Der Rumpf wird erst nach der Pruefung der Laenge angelegt.
func (l *sensorLDAP) message() (body []byte, why string) {
	h, err := l.read(2)
	if err != nil {
		if len(h) == 0 {
			return nil, "-"
		}
		return nil, "short message"
	}
	if h[0] != 0x30 {
		return nil, "bad message"
	}
	n := int(h[1])
	if n&0x80 != 0 { // lange Form: 1 bis 4 Laengenbytes (0 = unbestimmte Laenge, nicht erlaubt)
		k := n & 0x7f
		if k == 0 || k > 4 {
			return nil, "bad length"
		}
		lb, err := l.read(k)
		if err != nil {
			return nil, "short message"
		}
		var ok bool
		if n, ok = sensorLDAPLen(lb); !ok {
			return nil, "too long"
		}
	}
	if body, err = l.read(n); err != nil {
		return nil, "short message"
	}
	return body, ""
}

// serve beantwortet eine Nachricht; false = trennen.
func (l *sensorLDAP) serve(m sensorLDAPMsg) bool {
	switch m.tag {
	case ldapBindReq:
		return l.bind(m)
	case ldapSearchReq:
		l.searches++
		if l.searches == 1 {
			l.search = "search base=" + m.base + " scope=" + strconv.Itoa(m.scope) + " filter=" + m.filter
		}
		if !m.root { // kein Verzeichnis: jede Basis ist unbekannt
			return l.write(sensorLDAPResult(ldapSearchDone, m.id, ldapNoSuchObject, "")) == nil
		}
		out := sensorLDAPRootDSE(m.id, l.s.personas().identFor(l.c.t.key).domain)
		return l.write(append(out, sensorLDAPResult(ldapSearchDone, m.id, ldapSuccess, "")...)) == nil
	case ldapExtReq: // auch StartTLS: wie ein Server ohne TLS
		if l.ext == "" {
			l.ext = strings.TrimSpace("extended " + m.oid)
		}
		return l.write(sensorLDAPResult(ldapExtResp, m.id, ldapProtocolError, "unsupported extended operation")) == nil
	case ldapUnbind:
		return false
	}
	op := m.tag & 0x1f
	if l.op == "" {
		l.op = "op=" + strconv.Itoa(int(op))
	}
	switch m.tag {
	case 0x66, 0x68, 0x4a, 0x6c, 0x6e: // Modify, Add, Delete, ModDN, Compare: Antwort ist APPLICATION n+1
		return l.write(sensorLDAPResult(0x60|(op+1), m.id, ldapNoAccess, "")) == nil
	case ldapAbandon: // ohne Antwort
		return true
	}
	return false
}

// bind beantwortet einen BindRequest: anonym gelingt, Zugangsdaten werden gemeldet und abgelehnt, alles andere
// (SASL, unbekannte Anmeldeart) wird als Probe gemeldet und nicht unterstuetzt.
func (l *sensorLDAP) bind(m sensorLDAPMsg) bool {
	code, text := byte(ldapInvalidCreds), ""
	switch {
	case m.auth == ldapAuthSimple && m.anon:
		l.anon = true
		return l.write(sensorLDAPResult(ldapBindResp, m.id, ldapSuccess, "")) == nil
	case m.auth == ldapAuthSimple:
		e := l.c.event(KindLDAPBrute)
		e.Username, e.Password, e.Detail = m.dn, m.pass, "simple"
		l.s.login(e)
		l.logged = true
		sensorPlainPause()
		if m.pass == "" { // Name ohne Passwort: wie ein Server, der das nicht als anonym durchgehen laesst
			code, text = ldapUnwilling, "unauthenticated bind (DN with no password) disallowed"
		}
	default:
		e := l.c.event(KindProbe)
		e.Detail = "ldap auth=" + strconv.Itoa(int(m.auth&0x1f))
		if m.auth == ldapAuthSASL {
			e.Detail = strings.TrimSpace("ldap sasl " + m.mech)
		}
		l.s.emit(e)
		code = ldapAuthNotSupported
	}
	l.tries++
	l.events++
	return l.write(sensorLDAPResult(ldapBindResp, m.id, code, text)) == nil
}

// probe meldet am Ende Suchen, Extended- und andere Operationen in einem Ereignis; ohne solche nur, wenn die
// Verbindung noch kein Ereignis hatte (Detail "ldap" und was gesehen wurde, erste Bytes als Payload).
func (l *sensorLDAP) probe() {
	if l.events > 0 && l.search == "" && l.ext == "" && l.op == "" {
		return
	}
	parts := []string{"ldap"}
	if l.search != "" {
		parts = append(parts, l.search)
		if l.searches > 1 {
			parts = append(parts, "searches="+strconv.Itoa(l.searches))
		}
	}
	if l.ext != "" {
		parts = append(parts, l.ext)
	}
	if l.op != "" {
		parts = append(parts, l.op)
	}
	if l.anon {
		parts = append(parts, "bind=anonymous")
	}
	if l.why != "" {
		parts = append(parts, l.why)
	}
	e := l.c.event(KindProbe)
	e.Detail = storeClip(strings.Join(parts, " "), MaxText)
	if !l.logged { // nach einer Anmeldung stuenden die Zugangsdaten noch einmal in der Payload
		if more, _ := l.br.Peek(min(l.br.Buffered(), MaxPayload-len(l.head))); len(more) > 0 {
			l.head = append(l.head, more...)
		}
		if len(l.head) > 0 {
			e.Payload = l.head
		}
	}
	l.s.emit(e)
}

// sensorLDAPMsg sind die erfassten Felder einer LDAPMessage (Texte schon gekuerzt).
type sensorLDAPMsg struct {
	id  []byte // messageID, wie gesendet (1 bis 4 Bytes) – geht unveraendert in die Antwort
	tag byte   // Tag der Operation (APPLICATION n)

	auth     byte   // Bind: Tag der Anmeldeart (ldapAuthSimple, ldapAuthSASL, sonst unbekannt)
	anon     bool   // Bind: Name und Passwort leer
	dn, pass string // Bind (simple): Name und Passwort
	mech     string // Bind (sasl): Mechanismus
	root     bool   // Suche: Basis leer und scope 0 (rootDSE)
	base     string // Suche: baseObject
	scope    int    // Suche: 0 = base, 1 = one, 2 = sub
	filter   string // Suche: Zusammenfassung des Filters
	oid      string // Extended: requestName
}

// sensorLDAPParse zerlegt den Inhalt einer LDAPMessage (messageID, Operation; Controls werden nicht gelesen). Von
// Bind, Suche und Extended werden die Felder erfasst, von allen anderen Operationen nur das Tag.
func sensorLDAPParse(b []byte) (m sensorLDAPMsg, ok bool) {
	r := sensorLDAPBER{b: b}
	id := r.want(0x02)
	tag, op := r.next()
	if r.bad || len(id) < 1 || len(id) > 4 || id[0]&0x80 != 0 || tag&0xc0 != 0x40 {
		return m, false
	}
	m.id, m.tag = id, tag
	p := sensorLDAPBER{b: op}
	switch tag {
	case ldapBindReq:
		_, vok := sensorLDAPInt(p.want(0x02)) // version (2 oder 3): hier egal
		name := p.want(0x04)
		auth, cred := p.next()
		if p.bad || !vok || auth&0xc0 != 0x80 {
			return m, false
		}
		m.auth = auth
		switch auth {
		case ldapAuthSimple:
			m.anon = len(name) == 0 && len(cred) == 0
			m.dn, m.pass = storeClip(string(name), MaxText), storeClip(string(cred), MaxText)
		case ldapAuthSASL: // SEQUENCE { mechanism, credentials }: nur der Mechanismus
			q := sensorLDAPBER{b: cred}
			m.mech = sensorLDAPToken(q.want(0x04), sensorLDAPMech)
			if q.bad {
				return m, false
			}
		}
	case ldapSearchReq:
		base := p.want(0x04)
		scope, sok := sensorLDAPInt(p.want(0x0a))
		p.want(0x0a) // derefAliases
		p.want(0x02) // sizeLimit
		p.want(0x02) // timeLimit
		p.want(0x01) // typesOnly
		ft, f := p.next()
		if p.bad || !sok {
			return m, false
		}
		m.root = len(base) == 0 && scope == 0
		m.base, m.scope, m.filter = sensorPlainClip(string(base), sensorLDAPBase), scope, sensorLDAPFilter(ft, f)
	case ldapExtReq:
		m.oid = sensorLDAPToken(p.want(0x80), sensorLDAPOID)
		if p.bad {
			return m, false
		}
	}
	return m, true
}

// sensorLDAPFilterNames sind die Arten eines Filters (Tag [0] bis [9]).
var sensorLDAPFilterNames = [...]string{"and", "or", "not", "eq", "substr", "ge", "le", "present", "approx", "ext"}

// sensorLDAPFilter fasst einen Filter zusammen: Art des obersten Filters und bis zu sensorLDAPAttrs Attributnamen,
// z. B. "and(objectClass,uid)". Werte werden nicht erfasst.
func sensorLDAPFilter(tag byte, b []byte) string {
	name := "?"
	if n := int(tag & 0x1f); tag&0xc0 == 0x80 && n < len(sensorLDAPFilterNames) {
		name = sensorLDAPFilterNames[n]
	}
	var attrs []string
	sensorLDAPFilterAttrs(tag, b, 0, &attrs)
	return name + "(" + strings.Join(attrs, ",") + ")"
}

// sensorLDAPFilterAttrs sammelt die Attributnamen eines Filters (ohne Doppelte); tiefer als sensorLDAPDepth wird
// nicht gelesen.
func sensorLDAPFilterAttrs(tag byte, b []byte, depth int, attrs *[]string) {
	if depth > sensorLDAPDepth {
		return
	}
	add := func(v []byte) {
		if a := sensorLDAPToken(v, sensorLDAPAttr); a != "" && len(*attrs) < sensorLDAPAttrs && !slices.Contains(*attrs, a) {
			*attrs = append(*attrs, a)
		}
	}
	r := sensorLDAPBER{b: b}
	switch tag {
	case 0xa0, 0xa1, 0xa2: // and, or, not: weitere Filter
		for len(r.b) > 0 && len(*attrs) < sensorLDAPAttrs {
			t, v := r.next()
			if r.bad {
				return
			}
			sensorLDAPFilterAttrs(t, v, depth+1, attrs)
		}
	case 0xa3, 0xa4, 0xa5, 0xa6, 0xa8: // Vergleich bzw. Teilstring: das Attribut steht vorn
		if v := r.want(0x04); !r.bad {
			add(v)
		}
	case 0x87: // present: nur das Attribut
		add(b)
	case 0xa9: // extensibleMatch: type [2] ist optional
		for len(r.b) > 0 {
			t, v := r.next()
			if r.bad {
				return
			}
			if t == 0x82 {
				add(v)
				return
			}
		}
	}
}

// sensorLDAPToken kuerzt einen Namen (Mechanismus, Attribut, OID) auf n Zeichen; alles ausser Buchstaben, Ziffern
// und ". - _ ;" wird zu "?".
func sensorLDAPToken(b []byte, n int) string {
	out := make([]byte, min(len(b), n))
	for i := range out {
		c := b[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '.' && c != '-' && c != '_' && c != ';' {
			c = '?'
		}
		out[i] = c
	}
	return string(out)
}

// sensorLDAPInt liest eine kleine Ganzzahl (INTEGER, ENUMERATED: 1 bis 4 Bytes, mit Vorzeichen).
func sensorLDAPInt(b []byte) (int, bool) {
	if len(b) < 1 || len(b) > 4 {
		return 0, false
	}
	v := int(int8(b[0]))
	for _, c := range b[1:] {
		v = v<<8 | int(c)
	}
	return v, true
}

// sensorLDAPLen liest die Laengenbytes der langen Form (1 bis 4 Bytes, Wert hoechstens sensorLDAPMax).
func sensorLDAPLen(b []byte) (int, bool) {
	if len(b) < 1 || len(b) > 4 {
		return 0, false
	}
	var n uint32 // uint32: 4 Laengenbytes laufen in int auf 32-Bit-Systemen (arm/v7) ins Negative
	for _, c := range b {
		n = n<<8 | uint32(c)
	}
	if n > sensorLDAPMax {
		return 0, false
	}
	return int(n), true
}

// sensorLDAPBER liest BER-Elemente aus einem Puffer (nur Tags mit einem Byte, nur bestimmte Laengen bis
// sensorLDAPMax, nie ueber das Ende hinaus); bei einem Fehler wird bad gesetzt und nur noch Leeres geliefert.
// Verschachtelte Elemente liest ein eigener Leser ueber dem Inhalt (die Tiefe begrenzt der Aufrufer).
type sensorLDAPBER struct {
	b   []byte
	bad bool
}

func (r *sensorLDAPBER) next() (byte, []byte) {
	if r.bad || len(r.b) < 2 || r.b[0]&0x1f == 0x1f {
		r.bad = true
		return 0, nil
	}
	tag, n, i := r.b[0], int(r.b[1]), 2
	if n&0x80 != 0 {
		k := n & 0x7f
		if k == 0 || k > 4 || len(r.b) < 2+k { // 0 = unbestimmte Laenge (nicht erlaubt)
			r.bad = true
			return 0, nil
		}
		var ok bool
		if n, ok = sensorLDAPLen(r.b[2 : 2+k]); !ok {
			r.bad = true
			return 0, nil
		}
		i += k
	}
	if n > len(r.b)-i {
		r.bad = true
		return 0, nil
	}
	v := r.b[i : i+n]
	r.b = r.b[i+n:]
	return tag, v
}

// want liest ein Element mit dem erwarteten Tag (ein anderes Tag ist ein Fehler).
func (r *sensorLDAPBER) want(tag byte) []byte {
	t, v := r.next()
	if r.bad || t != tag {
		r.bad = true
		return nil
	}
	return v
}

// sensorLDAPTLV baut ein BER-Element aus Tag und Inhalt (Laenge kurz oder lang mit 1 bis 2 Bytes; die Antworten der
// Falle bleiben weit unter 64 KiB).
func sensorLDAPTLV(tag byte, parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	b := make([]byte, 0, n+4)
	switch {
	case n < 0x80:
		b = append(b, tag, byte(n))
	case n < 0x100:
		b = append(b, tag, 0x81, byte(n))
	default:
		b = append(b, tag, 0x82, byte(n>>8), byte(n))
	}
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

// sensorLDAPResult baut eine Antwort mit LDAPResult (resultCode, matchedDN leer, diagnosticMessage) unter dem Tag
// der Antwort-Operation.
func sensorLDAPResult(tag byte, id []byte, code byte, text string) []byte {
	return sensorLDAPTLV(0x30, sensorLDAPTLV(0x02, id),
		sensorLDAPTLV(tag, []byte{0x0a, 1, code}, []byte{0x04, 0}, sensorLDAPTLV(0x04, []byte(text))))
}

// sensorLDAPRootDSE baut den SearchResultEntry des rootDSE (DN leer) mit wenigen Attributen.
func sensorLDAPRootDSE(id []byte, domain string) []byte {
	attr := func(name string, vals ...string) []byte {
		var set []byte
		for _, v := range vals {
			set = append(set, sensorLDAPTLV(0x04, []byte(v))...)
		}
		return sensorLDAPTLV(0x30, sensorLDAPTLV(0x04, []byte(name)), sensorLDAPTLV(0x31, set))
	}
	attrs := sensorLDAPTLV(0x30,
		attr("objectClass", "top", "OpenLDAProotDSE"),
		attr("namingContexts", sensorLDAPBaseDN(domain)),
		attr("supportedLDAPVersion", "3"),
		attr("subschemaSubentry", "cn=Subschema"))
	return sensorLDAPTLV(0x30, sensorLDAPTLV(0x02, id), sensorLDAPTLV(ldapEntry, []byte{0x04, 0}, attrs))
}

// sensorLDAPBaseDN macht aus der Domain des Sensors den Namenskontext ("example.org" -> "dc=example,dc=org",
// "lan" -> "dc=lan").
func sensorLDAPBaseDN(domain string) string {
	var dc []string
	for _, l := range strings.Split(domain, ".") {
		if l = sensorLDAPToken([]byte(l), 63); l != "" {
			dc = append(dc, "dc="+l)
		}
	}
	if len(dc) == 0 {
		return "dc=local"
	}
	return strings.Join(dc, ",")
}
