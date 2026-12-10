package honeypot

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand/v2"
	"strings"
	"time"
	"unicode/utf16"
)

// SMB-Falle (Stufe 2, Port 445, SMB2 direkt auf TCP): beantwortet NEGOTIATE mit SMB 2.1 (nur 2.0.2 angeboten: 2.0.2;
// kein SMB 3, keine Negotiate-Contexts, Signing "enabled, not required") und bietet per SPNEGO nur NTLMSSP an. Ein
// SMB1-Negotiate mit "SMB 2.002" bzw. "SMB 2.???" in der Dialektliste wird als Multi-Protocol-Negotiate mit SMB2
// beantwortet; reines SMB1 (alte Bots, EternalBlue-Scanner) ist generic:probe ("smb1 negotiate <Dialekte>" bzw.
// "smb1 cmd=0x.."), danach wird getrennt. SESSION_SETUP: auf NTLMSSP NEGOTIATE folgt eine CHALLENGE (Zufallswert,
// Rechnername des Sensors), das AUTHENTICATE wird als smb:bruteforce gemeldet (Username "DOMAIN\user", Client =
// Workstation, Detail ntlmv2/ntlmv1) und immer mit STATUS_LOGON_FAILURE abgelehnt. Die Antwort des Clients (Hash)
// wird nicht gespeichert, nur ihre Laenge gelesen. Anmeldung ohne Benutzer: generic:probe "smb anonymous". Alle
// anderen Befehle: STATUS_ACCESS_DENIED bzw. STATUS_USER_SESSION_DELETED – keine Freigaben, keine Dateien, keine
// Sitzung. Verbindungen ohne Anmeldung sind generic:probe mit dem Verlauf im Detail ("smb2 negotiate
// dialects=0202,0210 ...", erste Bytes als Payload). Hoechstens sensorSMBMsgs Nachrichten und sensorSMBTries
// Anmeldungen je Verbindung.

func init() {
	RegisterTCP(&TCPProto{Service: SvcSMB, Budget: 64 << 10, Handle: (*Sensor).handleSMB})
}

const (
	sensorSMBWait     = 15 * time.Second // je Schritt
	sensorSMBTotal    = 30 * time.Second // ganze Verbindung
	sensorSMBMax      = 64 << 10         // Bytes je Nachricht (NetBIOS-Laenge)
	sensorSMBMsgs     = 8                // Nachrichten je Verbindung
	sensorSMBTries    = 3                // Anmeldungen je Verbindung
	sensorSMBDialects = 8                // Dialekte im Detail
	sensorSMBDialect  = 32               // Zeichen je SMB1-Dialekt im Detail
	sensorSMBField    = 512              // Bytes je Textfeld des AUTHENTICATE, die dekodiert werden (Rest verworfen)
	sensorSMBUser     = 160              // Bytes des Benutzernamens (Domain und Workstation: sensorPlainClient)

	smb1Negotiate    = 0x72
	smb2Negotiate    = 0
	smb2SessionSetup = 1

	smb2Dialect202  = 0x0202
	smb2Dialect210  = 0x0210
	smb2DialectWild = 0x02ff // "SMB 2.???": der Client schickt danach ein SMB2 NEGOTIATE

	smbStatusMoreProcessing = 0xC0000016
	smbStatusLogonFailure   = 0xC000006D
	smbStatusAccessDenied   = 0xC0000022
	smbStatusSessionDeleted = 0xC0000203
	smbStatusNotSupported   = 0xC00000BB
	smbStatusInvalidParam   = 0xC000000D

	smbNTLMSig = "NTLMSSP\x00"

	// NTLMSSP NegotiateFlags
	smbNTLMUnicode       = 0x00000001
	smbNTLMOEM           = 0x00000002
	smbNTLMRequestTarget = 0x00000004
	smbNTLMSign          = 0x00000010
	smbNTLMSeal          = 0x00000020
	smbNTLMNTLM          = 0x00000200
	smbNTLMAnonymous     = 0x00000800
	smbNTLMAlwaysSign    = 0x00008000
	smbNTLMTargetServer  = 0x00020000
	smbNTLMExtSession    = 0x00080000
	smbNTLMTargetInfo    = 0x00800000
	smbNTLMVersion       = 0x02000000
	smbNTLM128           = 0x20000000
	smbNTLMKeyExch       = 0x40000000
	smbNTLM56            = 0x80000000
)

// Mechanismen fuer SPNEGO (DER, mit Tag und Laenge).
var (
	smbOIDSPNEGO = []byte{0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}                         // 1.3.6.1.5.5.2
	smbOIDNTLM   = []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a} // 1.3.6.1.4.1.311.2.2.10
)

// sensorSMB2Head sind die Felder eines SMB2-Kopfs, die in die Antwort uebernommen werden.
type sensorSMB2Head struct {
	charge    uint16 // CreditCharge
	cmd       uint16
	msgID     uint64
	pid, tree uint32 // Reserved (Prozess) und TreeId
	session   uint64
}

// sensorSMBAuth sind die Felder eines NTLMSSP AUTHENTICATE.
type sensorSMBAuth struct {
	domain, user, host string // host = Workstation
	nt                 int    // Laenge der NT-Antwort (24 = NTLMv1, mehr = NTLMv2)
	anonymous          bool
}

func (s *Sensor) handleSMB(c *trapConn) {
	end := time.Now().Add(sensorSMBTotal)
	deadline := func() { // Zeitlimit fuer den naechsten Schritt, hoechstens bis zum Ende der Gesamtzeit
		t := time.Now().Add(sensorSMBWait)
		if t.After(end) {
			t = end
		}
		_ = c.SetDeadline(t)
	}
	br := bufio.NewReaderSize(c, 1024)
	var (
		head  []byte   // erste Bytes der Verbindung (Probe)
		notes []string // Verlauf fuer die Probe am Ende
		done  bool     // Ereignis gemeldet, keine Probe am Ende
		anon  bool     // anonyme Anmeldung schon gemeldet
		tries int      // Anmeldungen (auch anonyme)
	)
	note := func(v string) {
		if len(notes) < sensorSMBMsgs {
			notes = append(notes, v)
		}
	}
	defer func() {
		if done {
			return
		}
		e := c.event(KindProbe)
		e.Detail = storeClip(strings.Join(notes, " "), MaxText)
		if len(head) > 0 {
			e.Payload = head
		}
		s.emit(e)
	}()
	send := func(msg []byte) bool {
		deadline()
		_, err := c.Write(sensorSMBFrame(msg))
		return err == nil
	}
	id := s.personas().identFor(c.t.key)
	var guid [16]byte // stabil je Sensor
	sum := id.sum("smb-guid")
	copy(guid[:], sum[:])
	for n := 0; n < sensorSMBMsgs && tries < sensorSMBTries; n++ {
		deadline()
		first := &head
		if n > 0 {
			first = nil
		}
		msg, why := sensorSMBRead(br, first)
		if msg == nil {
			if why != "" {
				note(why)
			}
			return
		}
		switch {
		case bytes.HasPrefix(msg, []byte("\xffSMB")):
			cmd, dialects, multi, ok := sensorSMB1Parse(msg)
			if !ok {
				note("smb1: bad packet")
				return
			}
			if cmd != smb1Negotiate {
				note(fmt.Sprintf("smb1 cmd=0x%02x", cmd))
				return
			}
			note(strings.TrimSpace("smb1 negotiate " + strings.Join(dialects, ",")))
			if multi == 0 { // reines SMB1: keine Antwort
				return
			}
			if !send(sensorSMB2NegotiateReply(sensorSMB2Head{}, multi, guid, time.Now())) {
				return
			}
		case bytes.HasPrefix(msg, []byte("\xfeSMB")):
			h, ok := sensorSMB2Parse(msg)
			if !ok {
				note("smb2: bad packet")
				return
			}
			switch h.cmd {
			case smb2Negotiate:
				dialects, ok := sensorSMB2Dialects(msg)
				if !ok {
					note("smb2: bad negotiate")
					return
				}
				notes = append(notes[:0], "smb2 negotiate dialects="+sensorSMB2DialectList(dialects))
				v := sensorSMB2Pick(dialects)
				if v == 0 { // nur SMB 3 oder Unbekanntes angeboten
					_ = send(sensorSMB2Error(h, smbStatusNotSupported))
					return
				}
				if !send(sensorSMB2NegotiateReply(h, v, guid, time.Now())) {
					return
				}
			case smb2SessionSetup:
				sec, _ := sensorSMB2Security(msg)
				tok := sensorSMBNTLMFind(sec)
				raw := len(tok) > 0 && len(tok) == len(sec) // NTLMSSP ohne SPNEGO: Antwort ebenso
				switch sensorSMBNTLMType(tok) {
				case 1:
					note("ntlm negotiate")
					if h.session == 0 {
						h.session = 1 + rand.Uint64N(1<<48)
					}
					var challenge [8]byte
					binary.LittleEndian.PutUint64(challenge[:], rand.Uint64())
					out := sensorSMBNTLMChallenge(sensorSMBNTLMFlags(tok), challenge, sensorSMBHost(id), id.domain, time.Now())
					if !raw {
						out = sensorSMBNegResp(out)
					}
					if !send(sensorSMB2SessionReply(h, out)) {
						return
					}
				case 3:
					m, ok := sensorSMBNTLMAuth(tok)
					if !ok {
						note("ntlm: bad authenticate")
						if !send(sensorSMB2Error(h, smbStatusInvalidParam)) {
							return
						}
						break
					}
					tries++
					if m.anonymous {
						if !anon {
							anon = true
							e := c.event(KindProbe)
							e.Detail, e.Client = "smb anonymous", m.host
							s.emit(e)
						}
					} else {
						e := c.event(KindSMBBrute)
						e.Username, e.Client, e.Detail = m.username(), m.host, m.kind()
						s.login(e)
					}
					done = true
					sensorPlainPause()
					if !send(sensorSMB2Error(h, smbStatusLogonFailure)) {
						return
					}
				default: // kein NTLMSSP (z. B. nur Kerberos) oder kaputter Security-Buffer
					note("session-setup")
					if !send(sensorSMB2Error(h, smbStatusInvalidParam)) {
						return
					}
				}
			default: // es gibt nie eine Sitzung
				note(fmt.Sprintf("cmd=0x%04x", h.cmd))
				status := uint32(smbStatusAccessDenied)
				if h.session != 0 {
					status = smbStatusSessionDeleted
				}
				if !send(sensorSMB2Error(h, status)) {
					return
				}
			}
		default:
			note("smb: unknown protocol")
			return
		}
	}
}

// sensorSMBHost ist der NetBIOS-Name des Sensors (Hostname in Grossbuchstaben, hoechstens 15 Zeichen).
func sensorSMBHost(id *sensorIdent) string {
	h := strings.ToUpper(id.host)
	if len(h) > 15 {
		h = h[:15]
	}
	if h == "" {
		h = "WORKGROUP"
	}
	return h
}

// username ist der Benutzer fuer das Ereignis ("DOMAIN\user", ohne Domain nur der Benutzer).
func (m sensorSMBAuth) username() string {
	if m.domain == "" {
		return m.user
	}
	return storeClip(m.domain+`\`+m.user, MaxText)
}

// kind ist das Verfahren nach der Laenge der NT-Antwort.
func (m sensorSMBAuth) kind() string {
	switch {
	case m.nt > 24:
		return "ntlmv2"
	case m.nt == 24:
		return "ntlmv1"
	}
	return "ntlm"
}

// sensorSMBFrameLen prueft den NetBIOS-Kopf (Typ 0 = Session Message, Laenge 3 Bytes) und liefert die Laenge der
// Nachricht; why ist bei Fehler der Grund fuer die Probe.
func sensorSMBFrameLen(h [4]byte) (n int, why string) {
	if h[0] != 0 {
		return 0, fmt.Sprintf("smb: netbios 0x%02x", h[0])
	}
	n = int(h[1])<<16 | int(h[2])<<8 | int(h[3])
	if n > sensorSMBMax {
		return 0, "smb: frame too long"
	}
	if n < 4 {
		return 0, "smb: short frame"
	}
	return n, ""
}

// sensorSMBRead liest eine Nachricht samt NetBIOS-Kopf. msg nil = Ende, why ist dann der Grund fuer die Probe ("" =
// nichts mehr gesendet). Der Puffer waechst mit den empfangenen Daten, nicht mit der angekuendigten Laenge. head
// (falls nicht nil) bekommt die ersten Bytes, wie empfangen.
func sensorSMBRead(br *bufio.Reader, head *[]byte) (msg []byte, why string) {
	var h [4]byte
	n, err := io.ReadFull(br, h[:])
	if head != nil {
		more, _ := br.Peek(min(br.Buffered(), MaxPayload-n))
		*head = append(append([]byte(nil), h[:n]...), more...)
	}
	if err != nil {
		if n == 0 {
			return nil, ""
		}
		return nil, "smb: short frame"
	}
	size, why := sensorSMBFrameLen(h)
	if why != "" {
		return nil, why
	}
	var b bytes.Buffer
	if _, err := io.CopyN(&b, br, int64(size)); err != nil {
		return nil, "smb: short frame"
	}
	return b.Bytes(), ""
}

// sensorSMBFrame setzt den NetBIOS-Kopf vor msg.
func sensorSMBFrame(msg []byte) []byte {
	p := make([]byte, 4, 4+len(msg))
	p[1], p[2], p[3] = byte(len(msg)>>16), byte(len(msg)>>8), byte(len(msg))
	return append(p, msg...)
}

// sensorSMB1Parse liest Befehl und, bei einem Negotiate, die Dialekte einer SMB1-Nachricht (Kopf 32 Bytes, dann
// WordCount, ByteCount und je Dialekt 0x02 + Text + NUL). dialects sind die ersten sensorSMBDialects (gekuerzt),
// multi der SMB2-Dialekt fuer die Antwort: smb2DialectWild bei "SMB 2.???", smb2Dialect202 bei "SMB 2.002", sonst 0.
func sensorSMB1Parse(msg []byte) (cmd byte, dialects []string, multi uint16, ok bool) {
	if len(msg) < 5 || string(msg[:4]) != "\xffSMB" {
		return 0, nil, 0, false
	}
	cmd = msg[4]
	if cmd != smb1Negotiate {
		return cmd, nil, 0, true
	}
	if len(msg) < 33 {
		return cmd, nil, 0, false
	}
	at := 33 + 2*int(msg[32]) // hinter den Parameter-Worten (beim Negotiate keine)
	if at+2 > len(msg) {
		return cmd, nil, 0, false
	}
	data := msg[at+2:]
	if n := int(binary.LittleEndian.Uint16(msg[at:])); n < len(data) {
		data = data[:n]
	}
	for len(data) > 0 && data[0] == 0x02 {
		d, rest, _ := bytes.Cut(data[1:], []byte{0})
		switch string(d) {
		case "SMB 2.???":
			multi = smb2DialectWild
		case "SMB 2.002":
			if multi == 0 {
				multi = smb2Dialect202
			}
		}
		if len(dialects) < sensorSMBDialects {
			dialects = append(dialects, sensorPlainClip(string(d[:min(len(d), 4*sensorSMBDialect)]), sensorSMBDialect))
		}
		data = rest
	}
	return cmd, dialects, multi, true
}

// sensorSMB2Parse liest den SMB2-Kopf (64 Bytes).
func sensorSMB2Parse(msg []byte) (h sensorSMB2Head, ok bool) {
	if len(msg) < 64 || string(msg[:4]) != "\xfeSMB" || binary.LittleEndian.Uint16(msg[4:]) != 64 {
		return h, false
	}
	h.charge = binary.LittleEndian.Uint16(msg[6:])
	h.cmd = binary.LittleEndian.Uint16(msg[12:])
	h.msgID = binary.LittleEndian.Uint64(msg[24:])
	h.pid = binary.LittleEndian.Uint32(msg[32:])
	h.tree = binary.LittleEndian.Uint32(msg[36:])
	h.session = binary.LittleEndian.Uint64(msg[40:])
	return h, true
}

// sensorSMB2Dialects liest die Dialekte eines SMB2 NEGOTIATE (fester Teil 36 Bytes hinter dem Kopf, dann je Dialekt
// 2 Bytes); hoechstens 32, eine zu gross angekuendigte Liste endet mit der Nachricht.
func sensorSMB2Dialects(msg []byte) ([]uint16, bool) {
	if len(msg) < 64+36 {
		return nil, false
	}
	n := min(int(binary.LittleEndian.Uint16(msg[64+2:])), (len(msg)-64-36)/2, 32)
	d := make([]uint16, n)
	for i := range d {
		d[i] = binary.LittleEndian.Uint16(msg[64+36+2*i:])
	}
	return d, true
}

// sensorSMB2DialectList sind die ersten Dialekte fuer das Detail ("0202,0210,0300").
func sensorSMB2DialectList(d []uint16) string {
	var b strings.Builder
	for i, v := range d[:min(len(d), sensorSMBDialects)] {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%04x", v)
	}
	return b.String()
}

// sensorSMB2Pick waehlt den Dialekt der Antwort: SMB 2.1, wenn angeboten, sonst SMB 2.0.2; 0 = keiner gemeinsam.
func sensorSMB2Pick(d []uint16) uint16 {
	var v uint16
	for _, x := range d {
		switch x {
		case smb2Dialect210:
			return smb2Dialect210
		case smb2Dialect202:
			v = smb2Dialect202
		}
	}
	return v
}

// sensorSMB2Security liefert den Security-Buffer eines SESSION_SETUP (fester Teil 24 Bytes hinter dem Kopf, Offset
// ab Beginn des Kopfs).
func sensorSMB2Security(msg []byte) ([]byte, bool) {
	if len(msg) < 64+24 {
		return nil, false
	}
	off, n := int(binary.LittleEndian.Uint16(msg[64+12:])), int(binary.LittleEndian.Uint16(msg[64+14:]))
	if n == 0 {
		return nil, true
	}
	if off < 64+24 || off+n > len(msg) {
		return nil, false
	}
	return msg[off : off+n], true
}

// sensorSMBNTLMFind sucht die NTLMSSP-Nachricht im Security-Buffer (roh oder in SPNEGO verpackt); nil = keine.
func sensorSMBNTLMFind(sec []byte) []byte {
	i := bytes.Index(sec, []byte(smbNTLMSig))
	if i < 0 {
		return nil
	}
	return sec[i:]
}

// sensorSMBNTLMType ist der Nachrichtentyp (1 NEGOTIATE, 2 CHALLENGE, 3 AUTHENTICATE), 0 = keine NTLMSSP-Nachricht.
func sensorSMBNTLMType(b []byte) uint32 {
	if len(b) < 12 || string(b[:8]) != smbNTLMSig {
		return 0
	}
	return binary.LittleEndian.Uint32(b[8:])
}

// sensorSMBNTLMFlags sind die NegotiateFlags eines NTLMSSP NEGOTIATE (0 = nicht vorhanden).
func sensorSMBNTLMFlags(b []byte) uint32 {
	if sensorSMBNTLMType(b) != 1 || len(b) < 16 {
		return 0
	}
	return binary.LittleEndian.Uint32(b[12:])
}

// sensorSMBNTLMAuth zerlegt ein NTLMSSP AUTHENTICATE: je Feld Laenge (2), MaxLaenge (2) und Offset (4) ab Beginn der
// Nachricht; Texte in UTF-16LE oder im OEM-Zeichensatz (NegotiateFlags). Von LM- und NT-Antwort wird nur die Lage
// geprueft, der Inhalt nicht gelesen.
func sensorSMBNTLMAuth(b []byte) (m sensorSMBAuth, ok bool) {
	if sensorSMBNTLMType(b) != 3 || len(b) < 52 {
		return m, false
	}
	first := uint64(len(b)) // Beginn der Nutzdaten (kleinster Offset eines nicht leeren Felds)
	field := func(at int) ([]byte, bool) {
		n, off := uint64(binary.LittleEndian.Uint16(b[at:])), uint64(binary.LittleEndian.Uint32(b[at+4:]))
		if n == 0 {
			return nil, true
		}
		if off+n > uint64(len(b)) {
			return nil, false
		}
		first = min(first, off)
		return b[off : off+n], true
	}
	_, okL := field(12)
	nt, okN := field(20)
	domain, okD := field(28)
	user, okU := field(36)
	host, okH := field(44)
	if !okL || !okN || !okD || !okU || !okH {
		return m, false
	}
	var flags uint32
	if len(b) >= 64 && first >= 64 { // sehr alte Clients senden den Kopf ohne NegotiateFlags
		flags = binary.LittleEndian.Uint32(b[60:])
	}
	text := func(raw []byte, n int) string {
		raw = raw[:min(len(raw), sensorSMBField)]
		if flags&smbNTLMUnicode != 0 {
			u := make([]uint16, len(raw)/2)
			for i := range u {
				u[i] = binary.LittleEndian.Uint16(raw[2*i:])
			}
			return sensorPlainClip(string(utf16.Decode(u)), n)
		}
		o := make([]byte, len(raw)) // OEM: Codepage unbekannt, nur ASCII uebernehmen
		for i, x := range raw {
			if x >= 0x80 {
				x = '?'
			}
			o[i] = x
		}
		return sensorPlainClip(string(o), n)
	}
	m.domain = text(domain, sensorPlainClient)
	m.user = text(user, sensorSMBUser)
	m.host = text(host, sensorPlainClient)
	m.nt = len(nt)
	m.anonymous = m.user == "" || flags&smbNTLMAnonymous != 0 && len(nt) == 0
	return m, true
}

// sensorSMB2Reply setzt den SMB2-Kopf der Antwort vor body (ein Credit, Flag SERVER_TO_REDIR, ohne Signatur).
func sensorSMB2Reply(h sensorSMB2Head, status uint32, body []byte) []byte {
	p := make([]byte, 64, 64+len(body))
	copy(p, "\xfeSMB")
	binary.LittleEndian.PutUint16(p[4:], 64)
	binary.LittleEndian.PutUint16(p[6:], h.charge)
	binary.LittleEndian.PutUint32(p[8:], status)
	binary.LittleEndian.PutUint16(p[12:], h.cmd)
	binary.LittleEndian.PutUint16(p[14:], 1)
	binary.LittleEndian.PutUint32(p[16:], 1)
	binary.LittleEndian.PutUint64(p[24:], h.msgID)
	binary.LittleEndian.PutUint32(p[32:], h.pid)
	binary.LittleEndian.PutUint32(p[36:], h.tree)
	binary.LittleEndian.PutUint64(p[40:], h.session)
	return append(p, body...)
}

// sensorSMB2Error ist eine Fehlerantwort (ERROR Response ohne Daten).
func sensorSMB2Error(h sensorSMB2Head, status uint32) []byte {
	return sensorSMB2Reply(h, status, []byte{9, 0, 0, 0, 0, 0, 0, 0, 0})
}

// sensorSMB2NegotiateReply ist die NEGOTIATE-Antwort: Signing "enabled" (nicht erforderlich), Dialekt, Server-GUID,
// ab SMB 2.1 Leasing und Large MTU mit 8 MiB je Transact/Read/Write (SMB 2.0.2: 64 KiB), Systemzeit, im
// Security-Buffer das SPNEGO-Angebot. Ein leerer Kopf (h) ist die Antwort auf ein SMB1-Negotiate.
func sensorSMB2NegotiateReply(h sensorSMB2Head, dialect uint16, guid [16]byte, now time.Time) []byte {
	sec := sensorSMBNegInit()
	b := make([]byte, 64, 64+len(sec))
	binary.LittleEndian.PutUint16(b, 65)
	binary.LittleEndian.PutUint16(b[2:], 1) // SecurityMode: SIGNING_ENABLED
	binary.LittleEndian.PutUint16(b[4:], dialect)
	copy(b[8:], guid[:])
	caps, size := uint32(0x06), uint32(8<<20) // LEASING, LARGE_MTU
	if dialect == smb2Dialect202 {
		caps, size = 0, 64<<10
	}
	binary.LittleEndian.PutUint32(b[24:], caps)
	binary.LittleEndian.PutUint32(b[28:], size) // MaxTransactSize
	binary.LittleEndian.PutUint32(b[32:], size) // MaxReadSize
	binary.LittleEndian.PutUint32(b[36:], size) // MaxWriteSize
	binary.LittleEndian.PutUint64(b[40:], sensorSMBFiletime(now))
	binary.LittleEndian.PutUint16(b[56:], 64+64) // SecurityBufferOffset ab Beginn des Kopfs
	binary.LittleEndian.PutUint16(b[58:], uint16(len(sec)))
	h.cmd = smb2Negotiate
	return sensorSMB2Reply(h, 0, append(b, sec...))
}

// sensorSMB2SessionReply ist die SESSION_SETUP-Antwort der ersten Runde (STATUS_MORE_PROCESSING_REQUIRED) mit dem
// Token im Security-Buffer.
func sensorSMB2SessionReply(h sensorSMB2Head, token []byte) []byte {
	b := make([]byte, 8, 8+len(token))
	binary.LittleEndian.PutUint16(b, 9)
	binary.LittleEndian.PutUint16(b[4:], 64+8) // SecurityBufferOffset ab Beginn des Kopfs
	binary.LittleEndian.PutUint16(b[6:], uint16(len(token)))
	return sensorSMB2Reply(h, smbStatusMoreProcessing, append(b, token...))
}

// sensorSMBFiletime ist t als Windows-FILETIME (100 ns seit 1601).
func sensorSMBFiletime(t time.Time) uint64 {
	return uint64(t.Unix()+11644473600)*10000000 + uint64(t.Nanosecond()/100)
}

// sensorSMBUTF16 kodiert s als UTF-16 (little endian).
func sensorSMBUTF16(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

// sensorSMBDER baut ein DER-Element aus Tag, Laenge und Inhalt (Inhalt unter 64 KiB).
func sensorSMBDER(tag byte, parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	b := []byte{tag}
	switch {
	case n < 0x80:
		b = append(b, byte(n))
	case n < 0x100:
		b = append(b, 0x81, byte(n))
	default:
		b = append(b, 0x82, byte(n>>8), byte(n))
	}
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

// sensorSMBNegInit ist das SPNEGO-Angebot der NEGOTIATE-Antwort (negTokenInit): einziger Mechanismus NTLMSSP, dazu
// der uebliche Hinweis-Text der Server (negHints).
func sensorSMBNegInit() []byte {
	hint := sensorSMBDER(0xa3, sensorSMBDER(0x30, sensorSMBDER(0xa0, sensorSMBDER(0x1b, []byte("not_defined_in_RFC4178@please_ignore")))))
	return sensorSMBDER(0x60, smbOIDSPNEGO, sensorSMBDER(0xa0, sensorSMBDER(0x30, sensorSMBDER(0xa0, sensorSMBDER(0x30, smbOIDNTLM)), hint)))
}

// sensorSMBNegResp verpackt die CHALLENGE in SPNEGO (negTokenResp: accept-incomplete, Mechanismus NTLMSSP, Token).
func sensorSMBNegResp(token []byte) []byte {
	return sensorSMBDER(0xa1, sensorSMBDER(0x30,
		sensorSMBDER(0xa0, []byte{0x0a, 0x01, 0x01}),
		sensorSMBDER(0xa1, smbOIDNTLM),
		sensorSMBDER(0xa2, sensorSMBDER(0x04, token))))
}

// sensorSMBNTLMChallenge baut die NTLMSSP CHALLENGE (Typ 2) auf ein NEGOTIATE mit den Flags client: Target Name =
// NetBIOS-Name (UTF-16LE oder OEM, wie vom Client gewuenscht), Target Info mit NetBIOS-Domain und -Rechner (ein
// eigenstaendiger Server nennt beide Male seinen Namen), DNS-Domain, DNS-Rechner und Zeitstempel. Von den Wuenschen
// des Clients (Signing, Sealing, Schluessellaengen) bleibt, was ein Server ueblicherweise bestaetigt.
func sensorSMBNTLMChallenge(client uint32, challenge [8]byte, host, domain string, now time.Time) []byte {
	flags := uint32(smbNTLMNTLM | smbNTLMRequestTarget | smbNTLMTargetServer | smbNTLMTargetInfo | smbNTLMVersion)
	flags |= client & (smbNTLMSign | smbNTLMSeal | smbNTLMAlwaysSign | smbNTLMExtSession | smbNTLM128 | smbNTLMKeyExch | smbNTLM56)
	name := []byte(host)
	if client&smbNTLMUnicode != 0 || client&smbNTLMOEM == 0 {
		flags |= smbNTLMUnicode
		name = sensorSMBUTF16(host)
	} else {
		flags |= smbNTLMOEM
	}
	fqdn := strings.ToLower(host)
	if domain != "" {
		fqdn += "." + domain
	}
	var info []byte
	av := func(id uint16, v []byte) {
		info = binary.LittleEndian.AppendUint16(info, id)
		info = binary.LittleEndian.AppendUint16(info, uint16(len(v)))
		info = append(info, v...)
	}
	av(2, sensorSMBUTF16(host))   // MsvAvNbDomainName
	av(1, sensorSMBUTF16(host))   // MsvAvNbComputerName
	av(4, sensorSMBUTF16(domain)) // MsvAvDnsDomainName
	av(3, sensorSMBUTF16(fqdn))   // MsvAvDnsComputerName
	av(7, binary.LittleEndian.AppendUint64(nil, sensorSMBFiletime(now)))
	av(0, nil) // MsvAvEOL
	b := make([]byte, 56, 56+len(name)+len(info))
	copy(b, smbNTLMSig)
	binary.LittleEndian.PutUint32(b[8:], 2)
	binary.LittleEndian.PutUint16(b[12:], uint16(len(name)))
	binary.LittleEndian.PutUint16(b[14:], uint16(len(name)))
	binary.LittleEndian.PutUint32(b[16:], 56)
	binary.LittleEndian.PutUint32(b[20:], flags)
	copy(b[24:], challenge[:])
	binary.LittleEndian.PutUint16(b[40:], uint16(len(info)))
	binary.LittleEndian.PutUint16(b[42:], uint16(len(info)))
	binary.LittleEndian.PutUint32(b[44:], uint32(56+len(name)))
	copy(b[48:], []byte{6, 1, 0, 0, 0, 0, 0, 15}) // Version 6.1, NTLM-Revision 15
	return append(append(b, name...), info...)
}
