package honeypot

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// SOCKS-Falle (H9, Port 1080): offener Proxy, wie ihn Bots laufend suchen (Spam, Klickbetrug, Angriffe ueber fremde
// Adressen). SOCKS4/4a und SOCKS5 werden gelesen, das gewuenschte Ziel steht im Detail, die Antwort ist immer eine
// Ablehnung. Zum Ziel wird nie eine Verbindung aufgebaut. SOCKS5 mit Benutzername/Passwort: Zugangsdaten erfassen und
// ablehnen.

func init() {
	RegisterTCP(&TCPProto{Service: SvcSOCKS, Budget: 1 << 10, Handle: (*Sensor).handleSOCKS})
}

const sensorSOCKSWait = 15 * time.Second // ganze Verbindung

func (s *Sensor) handleSOCKS(c *trapConn) {
	_ = c.SetDeadline(time.Now().Add(sensorSOCKSWait))
	br := bufio.NewReaderSize(c, 512)
	probe := func(detail string, raw []byte) {
		e := c.event(KindProbe)
		e.Detail, e.Payload = detail, raw[:min(len(raw), MaxPayload)]
		s.emit(e)
	}
	ver, err := br.ReadByte()
	if err != nil {
		probe("socks: no data", nil)
		return
	}
	switch ver {
	case 4:
		s.socks4(c, br)
	case 5:
		s.socks5(c, br)
	default: // kein SOCKS (oft HTTP auf dem Proxy-Port): erste Bytes notieren
		rest, _ := br.Peek(min(br.Buffered(), MaxPayload-1))
		probe("socks: other protocol", append([]byte{ver}, rest...))
	}
}

// socks4: CMD, Port, IPv4, Benutzerkennung\0 und bei SOCKS4a (IP 0.0.0.x) der Name\0. Antwort 0x5b = abgelehnt.
func (s *Sensor) socks4(c *trapConn, br *bufio.Reader) {
	h := make([]byte, 7)
	if _, err := io.ReadFull(br, h); err != nil {
		e := c.event(KindProbe)
		e.Detail = "socks4: short request"
		s.emit(e)
		return
	}
	user := sensorSOCKSString(br)
	host := netip.AddrFrom4([4]byte(h[3:7])).String()
	if h[3] == 0 && h[4] == 0 && h[5] == 0 && h[6] != 0 { // SOCKS4a
		if name := sensorSOCKSString(br); name != "" {
			host = name
		}
	}
	e := c.event(KindProxyAbuse)
	e.Detail = "socks4 " + sensorSOCKSCmd(h[0]) + " " + net.JoinHostPort(storeClip(host, 200), strconv.Itoa(int(binary.BigEndian.Uint16(h[1:3]))))
	e.Username = storeClip(user, MaxText)
	s.emit(e)
	_, _ = c.Write([]byte{0, 0x5b, 0, 0, 0, 0, 0, 0})
}

// socks5: Methoden lesen; mit Benutzername/Passwort (0x02) die Anmeldung erfassen und ablehnen, sonst ohne Anmeldung
// (0x00) die Anfrage lesen und mit 0x02 (nicht erlaubt) ablehnen.
func (s *Sensor) socks5(c *trapConn, br *bufio.Reader) {
	n, err := br.ReadByte()
	methods := make([]byte, n)
	if err == nil {
		_, err = io.ReadFull(br, methods)
	}
	if err != nil || n == 0 {
		e := c.event(KindProbe)
		e.Detail = "socks5: short greeting"
		s.emit(e)
		return
	}
	noAuth, userPass := false, false
	for _, m := range methods {
		noAuth, userPass = noAuth || m == 0, userPass || m == 2
	}
	switch {
	case userPass && !noAuth:
		if _, err := c.Write([]byte{5, 2}); err != nil {
			return
		}
		// RFC 1929: Version 1, Laenge+Name, Laenge+Passwort
		v, err := br.ReadByte()
		if err != nil || v != 1 {
			return
		}
		user, ok1 := sensorSOCKSField(br)
		pass, ok2 := sensorSOCKSField(br)
		if !ok1 || !ok2 {
			return
		}
		e := c.event(KindProxyBrute)
		e.Detail, e.Username, e.Password = "socks5 login", storeClip(user, MaxText), storeClip(pass, MaxText)
		s.login(e)
		sensorPlainPause()
		_, _ = c.Write([]byte{1, 1})
	case noAuth:
		if _, err := c.Write([]byte{5, 0}); err != nil {
			return
		}
		h := make([]byte, 4) // VER, CMD, RSV, ATYP
		if _, err := io.ReadFull(br, h); err != nil || h[0] != 5 {
			e := c.event(KindProxyAbuse)
			e.Detail = "socks5 open, no request"
			s.emit(e)
			return
		}
		host, ok := "", false
		switch h[3] {
		case 1:
			b := make([]byte, 4)
			if _, err := io.ReadFull(br, b); err == nil {
				host, ok = netip.AddrFrom4([4]byte(b)).String(), true
			}
		case 4:
			b := make([]byte, 16)
			if _, err := io.ReadFull(br, b); err == nil {
				host, ok = netip.AddrFrom16([16]byte(b)).String(), true
			}
		case 3:
			host, ok = sensorSOCKSField(br)
		}
		port := make([]byte, 2)
		if ok {
			_, err := io.ReadFull(br, port)
			ok = err == nil
		}
		e := c.event(KindProxyAbuse)
		e.Detail = "socks5 " + sensorSOCKSCmd(h[1])
		if ok {
			e.Detail += " " + net.JoinHostPort(storeClip(host, 200), strconv.Itoa(int(binary.BigEndian.Uint16(port))))
		}
		s.emit(e)
		_, _ = c.Write([]byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0}) // 0x02: connection not allowed by ruleset
	default:
		e := c.event(KindProbe)
		e.Detail = "socks5: no usable method"
		s.emit(e)
		_, _ = c.Write([]byte{5, 0xff})
	}
}

func sensorSOCKSCmd(b byte) string {
	switch b {
	case 1:
		return "connect"
	case 2:
		return "bind"
	case 3:
		return "udp"
	}
	return "cmd" + strconv.Itoa(int(b))
}

// sensorSOCKSString liest bis zum Nullbyte (hoechstens MaxText Zeichen, der Rest wird verworfen).
func sensorSOCKSString(br *bufio.Reader) string {
	var out []byte
	for i := 0; i < 512; i++ {
		b, err := br.ReadByte()
		if err != nil || b == 0 {
			break
		}
		if len(out) < MaxText {
			out = append(out, b)
		}
	}
	return string(out)
}

// sensorSOCKSField liest ein Feld mit Laengenbyte.
func sensorSOCKSField(br *bufio.Reader) (string, bool) {
	n, err := br.ReadByte()
	if err != nil {
		return "", false
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(br, b); err != nil {
		return "", false
	}
	return string(b), true
}
