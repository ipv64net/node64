package honeypot

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"math/rand/v2"
	"net"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// smbTestRaw baut eine SMB2-Anfrage (Kopf und body, ohne NetBIOS-Kopf).
func smbTestRaw(cmd uint16, msgID, session uint64, body []byte) []byte {
	p := make([]byte, 64, 64+len(body))
	copy(p, "\xfeSMB")
	binary.LittleEndian.PutUint16(p[4:], 64)
	binary.LittleEndian.PutUint16(p[12:], cmd)
	binary.LittleEndian.PutUint16(p[14:], 31) // CreditRequest
	binary.LittleEndian.PutUint64(p[24:], msgID)
	binary.LittleEndian.PutUint32(p[32:], 0xfeff)
	binary.LittleEndian.PutUint64(p[40:], session)
	return append(p, body...)
}

// smbTestNegotiate baut ein SMB2 NEGOTIATE mit den Dialekten.
func smbTestNegotiate(dialects ...uint16) []byte {
	b := make([]byte, 36, 36+2*len(dialects))
	binary.LittleEndian.PutUint16(b, 36)
	binary.LittleEndian.PutUint16(b[2:], uint16(len(dialects)))
	binary.LittleEndian.PutUint16(b[4:], 1)
	for _, d := range dialects {
		b = binary.LittleEndian.AppendUint16(b, d)
	}
	return smbTestRaw(smb2Negotiate, 0, 0, b)
}

// smbTestSessionSetup baut ein SESSION_SETUP mit sec als Security-Buffer.
func smbTestSessionSetup(msgID, session uint64, sec []byte) []byte {
	b := make([]byte, 24, 24+len(sec))
	binary.LittleEndian.PutUint16(b, 25)
	b[3] = 1 // SecurityMode
	binary.LittleEndian.PutUint16(b[12:], 64+24)
	binary.LittleEndian.PutUint16(b[14:], uint16(len(sec)))
	return smbTestRaw(smb2SessionSetup, msgID, session, append(b, sec...))
}

// smbTestSMB1 baut eine SMB1-Nachricht; beim Negotiate mit den Dialekten.
func smbTestSMB1(cmd byte, dialects ...string) []byte {
	p := make([]byte, 32, 64)
	copy(p, "\xffSMB")
	p[4], p[9] = cmd, 0x18
	var data []byte
	for _, d := range dialects {
		data = append(append(append(data, 0x02), d...), 0)
	}
	p = append(p, 0) // WordCount
	p = binary.LittleEndian.AppendUint16(p, uint16(len(data)))
	return append(p, data...)
}

// smbTestType1 baut ein NTLMSSP NEGOTIATE.
func smbTestType1(flags uint32) []byte {
	b := make([]byte, 40)
	copy(b, smbNTLMSig)
	binary.LittleEndian.PutUint32(b[8:], 1)
	binary.LittleEndian.PutUint32(b[12:], flags)
	copy(b[32:], []byte{10, 0, 0x61, 0x4a, 0, 0, 0, 15})
	return b
}

// smbTestType3 baut ein NTLMSSP AUTHENTICATE (Texte je nach flags in UTF-16LE oder OEM, NT-Antwort mit nt Bytes).
func smbTestType3(domain, user, host string, nt int, flags uint32) []byte {
	b := make([]byte, 88) // mit Version und MIC
	copy(b, smbNTLMSig)
	binary.LittleEndian.PutUint32(b[8:], 3)
	binary.LittleEndian.PutUint32(b[60:], flags)
	enc := func(s string) []byte {
		if flags&smbNTLMUnicode != 0 {
			return sensorSMBUTF16(s)
		}
		return []byte(s)
	}
	put := func(at int, v []byte) {
		binary.LittleEndian.PutUint16(b[at:], uint16(len(v)))
		binary.LittleEndian.PutUint16(b[at+2:], uint16(len(v)))
		binary.LittleEndian.PutUint32(b[at+4:], uint32(len(b)))
		b = append(b, v...)
	}
	put(28, enc(domain))
	put(36, enc(user))
	put(44, enc(host))
	if nt > 0 {
		put(12, make([]byte, 24))
	}
	put(20, bytes.Repeat([]byte{0xaa}, nt))
	put(52, nil)
	return b
}

// smbTestSPNEGOInit verpackt ein NTLMSSP NEGOTIATE wie ein Client (negTokenInit mit mechToken).
func smbTestSPNEGOInit(tok []byte) []byte {
	return sensorSMBDER(0x60, smbOIDSPNEGO, sensorSMBDER(0xa0, sensorSMBDER(0x30,
		sensorSMBDER(0xa0, sensorSMBDER(0x30, smbOIDNTLM)), sensorSMBDER(0xa2, sensorSMBDER(0x04, tok)))))
}

// smbTestSPNEGOResp verpackt ein NTLMSSP AUTHENTICATE wie ein Client (negTokenResp mit mechListMIC dahinter).
func smbTestSPNEGOResp(tok []byte) []byte {
	return sensorSMBDER(0xa1, sensorSMBDER(0x30, sensorSMBDER(0xa2, sensorSMBDER(0x04, tok)),
		sensorSMBDER(0xa3, sensorSMBDER(0x04, make([]byte, 16)))))
}

func smbTestDial(t *testing.T, port int) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", sensorAddrOf(port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func smbTestSend(c net.Conn, msg []byte) { _, _ = c.Write(sensorSMBFrame(msg)) }

// smbTestReply liest eine SMB2-Antwort des Sensors: Status, Kopf und die ganze Nachricht (ohne NetBIOS-Kopf).
func smbTestReply(t *testing.T, c net.Conn) (uint32, sensorSMB2Head, []byte) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var nb [4]byte
	if _, err := io.ReadFull(c, nb[:]); err != nil {
		t.Fatalf("keine Antwort: %v", err)
	}
	n, why := sensorSMBFrameLen(nb)
	if why != "" {
		t.Fatalf("NetBIOS-Kopf %x: %s", nb, why)
	}
	msg := make([]byte, n)
	if _, err := io.ReadFull(c, msg); err != nil {
		t.Fatalf("Antwort unvollstaendig: %v", err)
	}
	h, ok := sensorSMB2Parse(msg)
	if !ok || binary.LittleEndian.Uint32(msg[16:])&1 == 0 || binary.LittleEndian.Uint16(msg[14:]) == 0 {
		t.Fatalf("kein SMB2-Antwortkopf: %x", msg)
	}
	return binary.LittleEndian.Uint32(msg[8:]), h, msg
}

// smbTestSec liefert den Security-Buffer einer Antwort (Offset und Laenge stehen ab at im Rumpf).
func smbTestSec(t *testing.T, msg []byte, at int) []byte {
	t.Helper()
	off, n := int(binary.LittleEndian.Uint16(msg[64+at:])), int(binary.LittleEndian.Uint16(msg[64+at+2:]))
	if off+n != len(msg) || n == 0 {
		t.Fatalf("Security-Buffer %d+%d bei %d Bytes", off, n, len(msg))
	}
	return msg[off:]
}

// smbTestChallenge zerlegt eine NTLMSSP CHALLENGE: Flags, Zufallswert, Target Name und die AV-Paare.
func smbTestChallenge(t *testing.T, tok []byte) (flags uint32, challenge, name []byte, av map[uint16]string) {
	t.Helper()
	if sensorSMBNTLMType(tok) != 2 || len(tok) < 56 {
		t.Fatalf("keine CHALLENGE: %x", tok)
	}
	nl, no := int(binary.LittleEndian.Uint16(tok[12:])), int(binary.LittleEndian.Uint32(tok[16:]))
	il, ioff := int(binary.LittleEndian.Uint16(tok[40:])), int(binary.LittleEndian.Uint32(tok[44:]))
	if no != 56 || ioff != no+nl || ioff+il != len(tok) {
		t.Fatalf("CHALLENGE-Offsets: %d+%d %d+%d bei %d Bytes", no, nl, ioff, il, len(tok))
	}
	av = map[uint16]string{}
	info := tok[ioff:]
	for {
		if len(info) < 4 {
			t.Fatalf("Target Info ohne Ende: %x", tok[ioff:])
		}
		id, n := binary.LittleEndian.Uint16(info), int(binary.LittleEndian.Uint16(info[2:]))
		if id == 0 {
			if n != 0 || len(info) != 4 {
				t.Fatalf("Target Info: Rest hinter dem Ende: %x", info)
			}
			break
		}
		if 4+n > len(info) {
			t.Fatalf("Target Info abgeschnitten: %x", info)
		}
		av[id] = string(info[4 : 4+n])
		info = info[4+n:]
	}
	return binary.LittleEndian.Uint32(tok[20:]), tok[24:32], tok[no : no+nl], av
}

func TestSensorSMB(t *testing.T) {
	sensorPlainNoDelay(t)
	p := sensorFreePort(t)
	s, rec := sensorStart(t, Config{Hostname: "fileserver.example.lan", Services: []Service{{SvcSMB, p, ""}}})
	u := func(v string) string { return string(sensorSMBUTF16(v)) }

	c := smbTestDial(t, p)
	smbTestSend(c, smbTestNegotiate(0x0202, 0x0210, 0x0300, 0x0302, 0x0311))
	status, h, msg := smbTestReply(t, c)
	body := msg[64:]
	if status != 0 || h.cmd != smb2Negotiate || h.msgID != 0 || h.session != 0 || binary.LittleEndian.Uint16(body) != 65 ||
		binary.LittleEndian.Uint16(body[2:]) != 1 || binary.LittleEndian.Uint16(body[4:]) != 0x0210 ||
		binary.LittleEndian.Uint16(body[6:]) != 0 || binary.LittleEndian.Uint32(body[24:]) != 6 {
		t.Fatalf("NEGOTIATE-Antwort: %x %+v %x", status, h, body)
	}
	for _, at := range []int{28, 32, 36} {
		if v := binary.LittleEndian.Uint32(body[at:]); v != 8<<20 {
			t.Fatalf("Groesse bei %d: %d", at, v)
		}
	}
	guid := append([]byte(nil), body[8:24]...)
	if bytes.Equal(guid, make([]byte, 16)) {
		t.Fatal("Server-GUID leer")
	}
	ft := binary.LittleEndian.Uint64(body[40:])
	if d := time.Since(time.Unix(int64(ft/10000000)-11644473600, 0)); d < -time.Minute || d > time.Minute {
		t.Fatalf("Systemzeit %d: %v daneben", ft, d)
	}
	sec := smbTestSec(t, msg, 56)
	if sec[0] != 0x60 || !bytes.Contains(sec, smbOIDSPNEGO) || !bytes.Contains(sec, smbOIDNTLM) || int(sec[1]) != len(sec)-2 {
		t.Fatalf("negTokenInit: %x", sec)
	}

	// Runde 1: NTLMSSP NEGOTIATE (Flags wie Windows) -> CHALLENGE
	smbTestSend(c, smbTestSessionSetup(1, 0, smbTestSPNEGOInit(smbTestType1(0xe2088297))))
	status, h, msg = smbTestReply(t, c)
	if status != smbStatusMoreProcessing || h.cmd != smb2SessionSetup || h.msgID != 1 || h.session == 0 ||
		binary.LittleEndian.Uint16(msg[64:]) != 9 {
		t.Fatalf("SESSION_SETUP-Antwort 1: %x %+v", status, h)
	}
	sec = smbTestSec(t, msg, 4)
	if sec[0] != 0xa1 || !bytes.Contains(sec, []byte{0xa0, 0x03, 0x0a, 0x01, 0x01}) || !bytes.Contains(sec, smbOIDNTLM) {
		t.Fatalf("negTokenResp: %x", sec)
	}
	flags, ch1, name, av := smbTestChallenge(t, sensorSMBNTLMFind(sec))
	if flags != 0xe28a8215 || string(name) != u("FILESERVER") || bytes.Equal(ch1, make([]byte, 8)) {
		t.Fatalf("CHALLENGE: %x %q %x", flags, name, ch1)
	}
	if av[1] != u("FILESERVER") || av[2] != u("FILESERVER") || av[3] != u("fileserver.example.lan") || av[4] != u("example.lan") || len(av[7]) != 8 {
		t.Fatalf("Target Info: %v", av)
	}
	session := h.session

	// Runde 2: AUTHENTICATE -> LOGON_FAILURE, Ereignis ohne Antwort des Clients
	smbTestSend(c, smbTestSessionSetup(2, session, smbTestSPNEGOResp(smbTestType3("CORP", "Administrator", "WIN-BOT01", 284, 0xe2888215))))
	status, h, msg = smbTestReply(t, c)
	if status != smbStatusLogonFailure || h.msgID != 2 || h.session != session || !bytes.Equal(msg[64:], []byte{9, 0, 0, 0, 0, 0, 0, 0, 0}) {
		t.Fatalf("SESSION_SETUP-Antwort 2: %x %+v %x", status, h, msg[64:])
	}
	e := rec.wait(t, sensorKind(KindSMBBrute))
	if e.Service != SvcSMB || e.Port != p || e.Username != `CORP\Administrator` || e.Password != "" || e.Client != "WIN-BOT01" ||
		e.Detail != "ntlmv2" || len(e.Payload) != 0 {
		t.Fatalf("Ereignis: %+v", e)
	}
	if s.counters.Logins.Load() != 1 {
		t.Fatalf("Logins = %d", s.counters.Logins.Load())
	}

	// zweite Anmeldung: NTLMSSP ohne SPNEGO, OEM-Texte, NTLMv1, ohne Domain
	smbTestSend(c, smbTestSessionSetup(3, 0, smbTestType1(smbNTLMOEM|smbNTLMNTLM)))
	status, h, msg = smbTestReply(t, c)
	sec = smbTestSec(t, msg, 4)
	flags, ch2, name, _ := smbTestChallenge(t, sec)
	if status != smbStatusMoreProcessing || h.session == 0 || flags&smbNTLMOEM == 0 || flags&smbNTLMUnicode != 0 ||
		string(name) != "FILESERVER" || bytes.Equal(ch1, ch2) {
		t.Fatalf("CHALLENGE (roh, OEM): %x %x %q %x", status, flags, name, ch2)
	}
	smbTestSend(c, smbTestSessionSetup(4, h.session, smbTestType3("", "gast\xe4", "KALI", 24, smbNTLMOEM|smbNTLMNTLM)))
	if status, _, _ = smbTestReply(t, c); status != smbStatusLogonFailure {
		t.Fatalf("Status %x", status)
	}
	rec.wait(t, func(e Event) bool {
		return e.Kind == KindSMBBrute && e.Username == "gast?" && e.Client == "KALI" && e.Detail == "ntlmv1"
	})

	// dritte Anmeldung ohne Runde 1 und ohne NT-Antwort: danach trennt der Sensor
	smbTestSend(c, smbTestSessionSetup(5, 7, smbTestType3("example.lan", "bob", "", 0, smbNTLMUnicode)))
	if status, _, _ = smbTestReply(t, c); status != smbStatusLogonFailure {
		t.Fatalf("Status %x", status)
	}
	sensorPlainClosed(t, c)
	rec.wait(t, func(e Event) bool {
		return e.Kind == KindSMBBrute && e.Username == `example.lan\bob` && e.Client == "" && e.Detail == "ntlm"
	})
	if n := rec.count(sensorKind(KindProbe)); n != 0 || s.counters.Logins.Load() != 3 {
		t.Fatalf("Proben %d, Logins %d: %+v", n, s.counters.Logins.Load(), rec.all())
	}

	// nur SMB 2.0.2 angeboten: 2.0.2 mit 64 KiB, dieselbe Server-GUID; ohne Anmeldung eine Probe
	c2 := smbTestDial(t, p)
	smbTestSend(c2, smbTestNegotiate(0x0202))
	status, _, msg = smbTestReply(t, c2)
	body = msg[64:]
	if status != 0 || binary.LittleEndian.Uint16(body[4:]) != 0x0202 || binary.LittleEndian.Uint32(body[24:]) != 0 ||
		binary.LittleEndian.Uint32(body[28:]) != 64<<10 || !bytes.Equal(body[8:24], guid) {
		t.Fatalf("NEGOTIATE-Antwort 2.0.2: %x %x", status, body)
	}
	_ = c2.Close()
	e = rec.wait(t, func(e Event) bool { return e.Kind == KindProbe && e.Detail == "smb2 negotiate dialects=0202" })
	if !bytes.HasPrefix(e.Payload, []byte("\x00\x00\x00\x66\xfeSMB")) {
		t.Fatalf("Payload: %x", e.Payload)
	}

	// nur SMB 3.1.1 angeboten: kein gemeinsamer Dialekt
	c3 := smbTestDial(t, p)
	smbTestSend(c3, smbTestNegotiate(0x0311))
	if status, _, _ = smbTestReply(t, c3); status != smbStatusNotSupported {
		t.Fatalf("Status %x", status)
	}
	sensorPlainClosed(t, c3)
	rec.wait(t, func(e Event) bool { return e.Kind == KindProbe && e.Detail == "smb2 negotiate dialects=0311" })
}

// Multi-Protocol-Negotiate: SMB1-Negotiate mit SMB2-Dialekten wird mit SMB2 beantwortet.
func TestSensorSMBMulti(t *testing.T) {
	sensorPlainNoDelay(t)
	p := sensorFreePort(t)
	_, rec := sensorStart(t, Config{Services: []Service{{SvcSMB, p, ""}}})

	c := smbTestDial(t, p)
	smbTestSend(c, smbTestSMB1(smb1Negotiate, "PC NETWORK PROGRAM 1.0", "LANMAN1.0", "NT LM 0.12", "SMB 2.002", "SMB 2.???"))
	status, h, msg := smbTestReply(t, c)
	if status != 0 || h != (sensorSMB2Head{}) || binary.LittleEndian.Uint16(msg[64+4:]) != smb2DialectWild {
		t.Fatalf("Antwort auf SMB1-Negotiate: %x %+v %x", status, h, msg[64:])
	}
	smbTestSec(t, msg, 56)
	smbTestSend(c, smbTestNegotiate(0x0202, 0x0210))
	if status, _, msg = smbTestReply(t, c); status != 0 || binary.LittleEndian.Uint16(msg[64+4:]) != 0x0210 {
		t.Fatalf("NEGOTIATE-Antwort: %x %x", status, msg[64:])
	}
	// Befehle ohne Sitzung: TREE_CONNECT
	smbTestSend(c, smbTestRaw(3, 1, 0, []byte{9, 0, 0, 0, 72, 0, 0, 0}))
	if status, h, _ = smbTestReply(t, c); status != smbStatusAccessDenied || h.cmd != 3 || h.msgID != 1 {
		t.Fatalf("TREE_CONNECT ohne Sitzung: %x %+v", status, h)
	}
	smbTestSend(c, smbTestRaw(3, 2, 0x1234, []byte{9, 0, 0, 0, 72, 0, 0, 0}))
	if status, h, _ = smbTestReply(t, c); status != smbStatusSessionDeleted || h.session != 0x1234 {
		t.Fatalf("TREE_CONNECT mit fremder Sitzung: %x %+v", status, h)
	}
	_ = c.Close()
	rec.wait(t, func(e Event) bool {
		return e.Kind == KindProbe && e.Detail == "smb2 negotiate dialects=0202,0210 cmd=0x0003 cmd=0x0003"
	})

	// nur "SMB 2.002": Antwort gleich mit SMB 2.0.2
	c2 := smbTestDial(t, p)
	smbTestSend(c2, smbTestSMB1(smb1Negotiate, "NT LM 0.12", "SMB 2.002"))
	if status, _, msg = smbTestReply(t, c2); status != 0 || binary.LittleEndian.Uint16(msg[64+4:]) != 0x0202 {
		t.Fatalf("Antwort auf SMB1-Negotiate (2.002): %x %x", status, msg[64:])
	}
	_ = c2.Close()
	rec.wait(t, func(e Event) bool { return e.Kind == KindProbe && e.Detail == "smb1 negotiate NT LM 0.12,SMB 2.002" })

	// hoechstens sensorSMBMsgs Nachrichten
	c3 := smbTestDial(t, p)
	smbTestSend(c3, smbTestNegotiate(0x0210))
	smbTestReply(t, c3)
	for i := 1; i < sensorSMBMsgs; i++ {
		smbTestSend(c3, smbTestRaw(13, uint64(i), 0, []byte{4, 0, 0, 0}))
		if status, _, _ = smbTestReply(t, c3); status != smbStatusAccessDenied {
			t.Fatalf("ECHO %d: %x", i, status)
		}
	}
	sensorPlainClosed(t, c3)
	if n := rec.count(sensorKind(KindSMBBrute)); n != 0 {
		t.Fatalf("Anmeldungen: %d", n)
	}
}

// Reines SMB1 (alte Bots, Scanner): Probe ohne Antwort.
func TestSensorSMB1(t *testing.T) {
	sensorPlainNoDelay(t)
	p := sensorFreePort(t)
	_, rec := sensorStart(t, Config{Services: []Service{{SvcSMB, p, ""}}})

	c := smbTestDial(t, p)
	smbTestSend(c, smbTestSMB1(smb1Negotiate, "PC NETWORK PROGRAM 1.0", "LANMAN1.0", "NT LM 0.12"))
	if out := sensorPlainClosed(t, c); out != "" {
		t.Fatalf("Antwort auf SMB1: %x", out)
	}
	e := rec.wait(t, sensorKind(KindProbe))
	if e.Service != SvcSMB || e.Detail != "smb1 negotiate PC NETWORK PROGRAM 1.0,LANMAN1.0,NT LM 0.12" ||
		!bytes.HasPrefix(e.Payload, []byte("\x00\x00\x00\x52\xffSMB\x72")) {
		t.Fatalf("Ereignis: %+v", e)
	}

	// viele und lange Dialekte: Detail gekuerzt
	many := make([]string, 40)
	for i := range many {
		many[i] = strings.Repeat("X", 100)
	}
	c2 := smbTestDial(t, p)
	smbTestSend(c2, smbTestSMB1(smb1Negotiate, many...))
	sensorPlainClosed(t, c2)
	e = rec.wait(t, func(e Event) bool { return e.Kind == KindProbe && strings.HasPrefix(e.Detail, "smb1 negotiate XXX") })
	if len(e.Detail) > MaxText || strings.Count(e.Detail, ",") >= sensorSMBDialects {
		t.Fatalf("Detail nicht gekuerzt: %d %q", len(e.Detail), e.Detail)
	}

	// anderer SMB1-Befehl (Session Setup AndX)
	c3 := smbTestDial(t, p)
	smbTestSend(c3, smbTestSMB1(0x73))
	sensorPlainClosed(t, c3)
	rec.wait(t, func(e Event) bool { return e.Kind == KindProbe && e.Detail == "smb1 cmd=0x73" })
	if rec.count(sensorKind(KindProbe)) != 3 || rec.count(sensorKind(KindSMBBrute)) != 0 {
		t.Fatalf("Ereignisse: %+v", rec.all())
	}
}

// Anonyme Anmeldung (leerer Benutzer): Probe statt Login.
func TestSensorSMBAnonymous(t *testing.T) {
	sensorPlainNoDelay(t)
	p := sensorFreePort(t)
	s, rec := sensorStart(t, Config{Services: []Service{{SvcSMB, p, ""}}})

	c := smbTestDial(t, p)
	smbTestSend(c, smbTestNegotiate(0x0202, 0x0210))
	smbTestReply(t, c)
	smbTestSend(c, smbTestSessionSetup(1, 0, smbTestSPNEGOInit(smbTestType1(0xe2088297))))
	status, h, msg := smbTestReply(t, c)
	if status != smbStatusMoreProcessing {
		t.Fatalf("Status %x", status)
	}
	// ohne eingestellten Hostnamen: erzeugter Name in Grossbuchstaben
	_, _, name, _ := smbTestChallenge(t, sensorSMBNTLMFind(smbTestSec(t, msg, 4)))
	host := s.personas().id.host
	if host == "" || string(name) != string(sensorSMBUTF16(strings.ToUpper(host))) {
		t.Fatalf("Target Name %q, Hostname %q", name, host)
	}
	for i := 0; i < 2; i++ { // zweimal anonym: eine Probe
		smbTestSend(c, smbTestSessionSetup(uint64(2+i), h.session, smbTestSPNEGOResp(smbTestType3("", "", "SCANNER", 0, smbNTLMUnicode|smbNTLMAnonymous))))
		if status, _, _ = smbTestReply(t, c); status != smbStatusLogonFailure {
			t.Fatalf("Status %x", status)
		}
	}
	smbTestSend(c, []byte("\xfdSMB")) // Sensor trennt
	sensorPlainClosed(t, c)
	e := rec.wait(t, sensorKind(KindProbe))
	if e.Detail != "smb anonymous" || e.Client != "SCANNER" || e.Username != "" {
		t.Fatalf("Ereignis: %+v", e)
	}
	if rec.count(sensorKind(KindProbe)) != 1 || rec.count(sensorKind(KindSMBBrute)) != 0 || s.counters.Logins.Load() != 0 {
		t.Fatalf("Ereignisse: %+v", rec.all())
	}
}

func TestSensorSMBJunk(t *testing.T) {
	sensorPlainNoDelay(t)
	p := sensorFreePort(t)
	_, rec := sensorStart(t, Config{Services: []Service{{SvcSMB, p, ""}}})

	badSec := smbTestSessionSetup(1, 0, smbTestType1(0))
	binary.LittleEndian.PutUint16(badSec[64+12:], 0xfff0) // Offset des Security-Buffers hinter dem Ende
	badAuth := smbTestType3("D", "user", "H", 24, smbNTLMUnicode)
	binary.LittleEndian.PutUint32(badAuth[36+4:], 0xfffffff0) // Offset des Benutzernamens hinter dem Ende
	cases := []struct {
		name, detail string
		data         []byte
	}{
		{"leer", "", nil},
		{"http", "smb: netbios 0x47", []byte("GET / HTTP/1.0\r\n\r\n")},
		{"kurz", "smb: short frame", []byte{0, 0}},
		{"abgeschnitten", "smb: short frame", append([]byte{0, 0, 0, 100}, "\xfeSMB@\x00"...)},
		{"laenge<4", "smb: short frame", []byte{0, 0, 0, 2, 1, 2}},
		{"zu gross", "smb: frame too long", []byte{0, 1, 0, 1, 0xfe, 'S', 'M', 'B'}},
		{"session request", "smb: netbios 0x81", []byte{0x81, 0, 0, 0x44}},
		{"unbekannt", "smb: unknown protocol", sensorSMBFrame([]byte("\xfdSMB0123456789"))},
		{"smb2 kurz", "smb2: bad packet", sensorSMBFrame([]byte("\xfeSMB@\x000123456789"))},
		{"smb2 kopf", "smb2: bad packet", sensorSMBFrame(append([]byte("\xfeSMB\x10\x00"), make([]byte, 80)...))},
		{"negotiate kurz", "smb2: bad negotiate", sensorSMBFrame(smbTestRaw(smb2Negotiate, 0, 0, make([]byte, 10)))},
		{"smb1 kurz", "smb1: bad packet", sensorSMBFrame([]byte("\xffSMB\x72\x00\x00"))},
		{"smb1 worte", "smb1: bad packet", sensorSMBFrame(append(smbTestSMB1(smb1Negotiate)[:32], 0xff, 0, 0))},
		{"security-buffer", "session-setup", sensorSMBFrame(badSec)},
		{"ohne ntlmssp", "session-setup", sensorSMBFrame(smbTestSessionSetup(1, 0, []byte("\x60\x06\x06\x04\x2b\x06\x01\x05")))},
		{"authenticate", "ntlm: bad authenticate", sensorSMBFrame(smbTestSessionSetup(1, 0, badAuth))},
		{"challenge", "session-setup", sensorSMBFrame(smbTestSessionSetup(1, 0, sensorSMBNTLMChallenge(0, [8]byte{}, "X", "y", time.Now())))},
	}
	for _, tc := range cases {
		match := func(e Event) bool { return e.Kind == KindProbe && e.Detail == tc.detail }
		before := rec.count(match)
		c := smbTestDial(t, p)
		if tc.data != nil {
			_, _ = c.Write(tc.data)
		}
		_ = c.(*net.TCPConn).CloseWrite()
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.Copy(io.Discard, c) // Sensor trennt
		deadline := time.Now().Add(5 * time.Second)
		for rec.count(match) <= before {
			if time.Now().After(deadline) {
				t.Fatalf("%s: Probe %q fehlt: %+v", tc.name, tc.detail, rec.all())
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	if n := rec.count(sensorKind(KindSMBBrute)); n != 0 {
		t.Fatalf("Anmeldungen: %d", n)
	}
}

// smbTestParse schickt b durch alle Zerleger und die Antworten, die aus ihrem Ergebnis gebaut werden, und prueft
// die Grenzen der Texte.
func smbTestParse(t testing.TB, b []byte) {
	var nb [4]byte
	copy(nb[:], b)
	if n, why := sensorSMBFrameLen(nb); why == "" && (n < 4 || n > sensorSMBMax) {
		t.Fatalf("Laenge %d angenommen", n)
	}
	_, dialects, multi, _ := sensorSMB1Parse(b)
	if len(dialects) > sensorSMBDialects || multi != 0 && multi != smb2Dialect202 && multi != smb2DialectWild {
		t.Fatalf("SMB1: %d Dialekte, multi %x", len(dialects), multi)
	}
	for _, d := range dialects {
		if len(d) > sensorSMBDialect || !utf8.ValidString(d) {
			t.Fatalf("SMB1-Dialekt %q", d)
		}
	}
	ntlm := func(sec []byte) {
		tok := sensorSMBNTLMFind(sec)
		_ = sensorSMBNegResp(sensorSMBNTLMChallenge(sensorSMBNTLMFlags(tok), [8]byte{}, "HOST", "lan", time.Unix(0, 0)))
		m, ok := sensorSMBNTLMAuth(tok)
		if !ok {
			return
		}
		if len(m.domain) > sensorPlainClient || len(m.user) > sensorSMBUser || len(m.host) > sensorPlainClient ||
			len(m.username()) > MaxText || !utf8.ValidString(m.username()+m.host) || m.nt > len(tok) || m.kind() == "" {
			t.Fatalf("AUTHENTICATE: %+v", m)
		}
	}
	ntlm(b)
	if h, ok := sensorSMB2Parse(b); ok {
		d, _ := sensorSMB2Dialects(b)
		if len(sensorSMB2DialectList(d)) > 5*sensorSMBDialects {
			t.Fatalf("Dialektliste %q", sensorSMB2DialectList(d))
		}
		_ = sensorSMB2NegotiateReply(h, sensorSMB2Pick(d), [16]byte{}, time.Unix(0, 0))
		_ = sensorSMB2Error(h, smbStatusAccessDenied)
		sec, _ := sensorSMB2Security(b)
		_ = sensorSMB2SessionReply(h, sec)
		ntlm(sec)
	}
}

// smbTestSeeds sind gueltige Nachrichten (ohne NetBIOS-Kopf) fuer Robustheits- und Fuzz-Test.
func smbTestSeeds() [][]byte {
	return [][]byte{
		smbTestNegotiate(0x0202, 0x0210, 0x0300, 0x0302, 0x0311),
		smbTestSessionSetup(1, 0, smbTestSPNEGOInit(smbTestType1(0xe2088297))),
		smbTestSessionSetup(2, 9, smbTestSPNEGOResp(smbTestType3("CORP", "Administrator", "WIN-BOT01", 284, 0xe2888215))),
		smbTestSessionSetup(2, 9, smbTestType3("", "root", "kali", 24, smbNTLMOEM)),
		smbTestSMB1(smb1Negotiate, "PC NETWORK PROGRAM 1.0", "NT LM 0.12", "SMB 2.002", "SMB 2.???"),
		smbTestSMB1(0x25),
		smbTestRaw(3, 4, 5, []byte{9, 0, 0, 0, 72, 0, 0, 0}),
		smbTestType3("D", "u", "h", 24, smbNTLMUnicode)[:52],
	}
}

// Zerleger mit abgeschnittenen, verfaelschten und zufaelligen Daten: kein Panic.
func TestSensorSMBParseRobust(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for _, good := range smbTestSeeds() {
		for i := 0; i <= len(good); i++ {
			smbTestParse(t, good[:i])
		}
		for i := 0; i < 5000; i++ { // einzelne Bytes verfaelscht (Laengen, Offsets)
			b := append([]byte(nil), good...)
			for k := 1 + r.IntN(3); k > 0; k-- {
				b[r.IntN(len(b))] = byte(r.UintN(256))
			}
			smbTestParse(t, b)
		}
	}
	for i := 0; i < 20000; i++ {
		b := make([]byte, r.IntN(200))
		for j := range b {
			b[j] = byte(r.UintN(256))
		}
		if len(b) >= 12 {
			copy(b, []string{"\xfeSMB@\x00", "\xffSMB\x72", smbNTLMSig + "\x03\x00\x00\x00", ""}[i%4])
		}
		smbTestParse(t, b)
	}

	m, ok := sensorSMBNTLMAuth(sensorSMBNTLMFind(smbTestSPNEGOResp(smbTestType3("CORP", "Björn", "PC-1", 300, smbNTLMUnicode))))
	if !ok || m.domain != "CORP" || m.user != "Björn" || m.host != "PC-1" || m.nt != 300 || m.anonymous || m.username() != `CORP\Björn` {
		t.Fatalf("AUTHENTICATE: %+v %v", m, ok)
	}
	// alter Client: Kopf ohne NegotiateFlags (52 Bytes), Texte OEM
	old := smbTestType3("", "", "", 0, 0)[:52]
	binary.LittleEndian.PutUint16(old[36:], 4)
	binary.LittleEndian.PutUint32(old[36+4:], 52)
	if m, ok = sensorSMBNTLMAuth(append(old, "root"...)); !ok || m.user != "root" || m.anonymous {
		t.Fatalf("AUTHENTICATE (alt): %+v %v", m, ok)
	}
	// ueberlange Texte und Steuerzeichen
	m, ok = sensorSMBNTLMAuth(smbTestType3(strings.Repeat("D", 300), strings.Repeat("ü", 300), "a\x00b\r\n", 24, smbNTLMUnicode))
	if !ok || len(m.domain) != sensorPlainClient || len(m.user) != sensorSMBUser || m.host != "ab" || len(m.username()) > MaxText {
		t.Fatalf("AUTHENTICATE (lang): %d %d %q %v", len(m.domain), len(m.user), m.host, ok)
	}
	if _, _, multi, ok := sensorSMB1Parse(smbTestSMB1(smb1Negotiate, "SMB 2.???", "SMB 2.002")); !ok || multi != smb2DialectWild {
		t.Fatalf("multi %x %v", multi, ok)
	}
	if v := sensorSMB2Pick([]uint16{0x0311, 0x0300}); v != 0 {
		t.Fatalf("Dialekt %x", v)
	}
	if n, why := sensorSMBFrameLen([4]byte{0, 1, 0, 0}); n != sensorSMBMax || why != "" {
		t.Fatalf("64 KiB: %d %q", n, why)
	}
	// der Leser nimmt die angekuendigte Laenge nicht als Puffergroesse
	if msg, why := sensorSMBRead(bufio.NewReader(bytes.NewReader([]byte{0, 1, 0, 0, 1, 2, 3})), nil); msg != nil || why != "smb: short frame" {
		t.Fatalf("Leser: %x %q", msg, why)
	}
}

func FuzzSMBParse(f *testing.F) {
	for _, s := range smbTestSeeds() {
		f.Add(s)
		f.Add(sensorSMBFrame(s))
	}
	f.Add([]byte{0, 0, 0, 4, 0xfe, 'S', 'M', 'B', 0x81, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		smbTestParse(t, b)
		// als Datenstrom: Nachrichten wie in der Falle lesen und zerlegen
		br := bufio.NewReader(bytes.NewReader(b))
		var head []byte
		for i := 0; i < sensorSMBMsgs; i++ {
			first := &head
			if i > 0 {
				first = nil
			}
			msg, _ := sensorSMBRead(br, first)
			if msg == nil {
				break
			}
			if len(msg) > sensorSMBMax {
				t.Fatalf("Nachricht mit %d Bytes", len(msg))
			}
			smbTestParse(t, msg)
		}
		if len(head) > MaxPayload {
			t.Fatalf("Payload mit %d Bytes", len(head))
		}
	})
}
