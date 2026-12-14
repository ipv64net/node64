package honeypot

import (
	"bufio"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Befehle annehmen (H9 Punkt 5, docs/PLAN-HONEYPOT64-H9.md, Config.Commands, Standard aus): Die SSH- und Telnet-Fallen
// lassen einen festen Teil der Zugangsdaten scheinbar gelingen und notieren, was der Bot danach schickt – so werden
// die Befehle und die Adressen sichtbar, von denen Botnetze ihre Schadsoftware nachladen. Es bleibt bei Low
// Interaction: nichts wird ausgefuehrt, nichts geladen, keine Verbindung nach aussen, keine Weiterleitung
// (direct-tcpip, tcpip-forward und sftp werden abgelehnt und nur erfasst). Die Falle zeigt einen Prompt und sonst
// keine Ausgabe; einzige Ausnahme ist die uebliche Pruefung der Bots "/bin/busybox <WORT>", auf die wie BusyBox mit
// "<WORT>: applet not found" geantwortet wird (reiner Text aus der Eingabe).

const (
	sensorShellWait  = 30 * time.Second // Zeit nach der Anmeldung
	sensorShellLines = 8                // Zeilen je Sitzung
	sensorShellLine  = 1024             // Zeichen je Zeile (Rest verworfen)
	sensorShellChans = 4                // SSH-Kanaele je Verbindung
)

// sensorShellURL: Adressen in Befehlen (nur notiert).
var sensorShellURL = regexp.MustCompile(`(?i)\b(?:https?|ftp|tftp)://[^\s'"|;&<>\\]{4,200}`)

// sensorShellBusybox: Pruefung, ob eine BusyBox antwortet (Zufallswort in Grossbuchstaben, kein echtes Applet).
var sensorShellBusybox = regexp.MustCompile(`/bin/busybox\s+([A-Z0-9_]{2,32})\s*$`)

// shellAccept: diese Zugangsdaten "gelingen" an diesem Sensor – ein fester Teil (ein Viertel, aus dem Seed: dieselben
// Daten gelingen immer wieder, wie bei einem echten Geraet) und jeder ausgegebene Koeder-Wert (sensor_bait.go).
func (s *Sensor) shellAccept(user, pass string) bool {
	if !s.commands.Load() || user == "" || pass == "" {
		return false
	}
	if !s.noBait.Load() {
		if _, ok := s.baitSet().known[pass]; ok {
			return true
		}
	}
	h := s.personas().id.sum("shell|" + user + "|" + pass)
	return h[0]%4 == 0
}

// shellEvent meldet einen Befehl (kind = ssh:exploit bzw. telnet:exploit). how = exec, shell.
func (s *Sensor) shellEvent(c *trapConn, kind, how, user, client, cmd string) {
	e := c.event(kind)
	e.Username, e.Client = user, client
	e.Detail = how
	for i, u := range sensorShellURL.FindAllString(cmd, 2) {
		if i == 0 || len(e.Detail)+len(u)+5 < MaxText {
			e.Detail += ",url=" + u
		}
	}
	e.Detail = storeClip(e.Detail, MaxText)
	e.Payload = []byte(cmd)[:min(len(cmd), MaxPayload)]
	s.emit(e)
}

// sensorShellAnswer: Ausgabe auf eine Zeile ("" = keine).
func sensorShellAnswer(line string) string {
	if m := sensorShellBusybox.FindStringSubmatch(line); m != nil {
		return m[1] + ": applet not found\r\n"
	}
	return ""
}

// shellLines liest nach der Anmeldung Zeilen (rw = Telnet-Verbindung bzw. SSH-Kanal), meldet jede und zeigt wieder den
// Prompt. Ende nach sensorShellLines Zeilen, bei "exit"/"logout", Fehler oder Zeitlimit der Verbindung.
func (s *Sensor) shellLines(c *trapConn, rw io.ReadWriter, kind, user, client, prompt string) {
	if _, err := io.WriteString(rw, prompt); err != nil {
		return
	}
	br := bufio.NewReaderSize(rw, 512)
	for n := 0; n < sensorShellLines; n++ {
		line, err := sensorShellRead(br)
		if line = strings.TrimSpace(line); line != "" {
			s.shellEvent(c, kind, "shell", user, client, line)
		}
		if err != nil || line == "exit" || line == "logout" {
			return
		}
		if _, err := io.WriteString(rw, sensorShellAnswer(line)+prompt); err != nil {
			return
		}
	}
}

// sensorShellRead liest eine Zeile bis CR oder LF (Telnet-Optionen und Steuerzeichen werden uebergangen).
func sensorShellRead(br *bufio.Reader) (string, error) {
	var buf []byte
	for {
		b, err := br.ReadByte()
		if err != nil {
			return string(buf), err
		}
		switch {
		case b == telIAC: // Option: IAC, Befehl, ggf. ein Byte
			if cmd, err := br.ReadByte(); err == nil && cmd >= telWILL && cmd <= telDONT {
				_, _ = br.ReadByte()
			}
		case b == '\r' || b == '\n':
			if len(buf) == 0 {
				continue // Rest von CR LF bzw. leere Zeile
			}
			return string(buf), nil
		case b < 32 && b != '\t':
		default:
			if len(buf) < sensorShellLine {
				buf = append(buf, b)
			}
		}
	}
}

// sshSession bedient eine scheinbar gelungene SSH-Anmeldung: ein exec-Befehl oder eine Shell wird erfasst, dann ist
// Schluss. Weiterleitungen und andere Kanaele werden abgelehnt.
func (s *Sensor) sshSession(c *trapConn, sc *ssh.ServerConn, chans <-chan ssh.NewChannel, reqs <-chan *ssh.Request) {
	defer sc.Close()
	_ = c.SetDeadline(time.Now().Add(sensorShellWait))
	user, client := sc.User(), string(sc.ClientVersion())
	go func() {
		for r := range reqs { // tcpip-forward u. ae.: nie erlauben
			if r.Type == "tcpip-forward" {
				e := c.event(KindProxyAbuse)
				e.Username, e.Client, e.Detail = user, client, "ssh tcpip-forward"
				s.emit(e)
			}
			if r.WantReply {
				_ = r.Reply(false, nil)
			}
		}
	}()
	n := 0
	for nc := range chans {
		if n++; n > sensorShellChans {
			_ = nc.Reject(ssh.ResourceShortage, "too many channels")
			return
		}
		switch nc.ChannelType() {
		case "session":
			ch, creqs, err := nc.Accept()
			if err != nil {
				return
			}
			if s.sshChannel(c, ch, creqs, user, client) {
				return
			}
		case "direct-tcpip": // der Bot will die Falle als Proxy nutzen: Ziel notieren, ablehnen
			var d struct {
				Host     string
				Port     uint32
				Orig     string
				OrigPort uint32
			}
			e := c.event(KindProxyAbuse)
			e.Username, e.Client, e.Detail = user, client, "ssh direct-tcpip"
			if ssh.Unmarshal(nc.ExtraData(), &d) == nil {
				e.Detail += " " + net.JoinHostPort(storeClip(d.Host, 200), strconv.Itoa(int(d.Port)))
			}
			s.emit(e)
			_ = nc.Reject(ssh.Prohibited, "administratively prohibited")
		default:
			_ = nc.Reject(ssh.UnknownChannelType, "unknown channel type")
		}
	}
}

// sshChannel bedient einen session-Kanal; true = Befehl bzw. Shell erfasst (Verbindung beenden).
func (s *Sensor) sshChannel(c *trapConn, ch ssh.Channel, reqs <-chan *ssh.Request, user, client string) bool {
	defer ch.Close()
	exit := func() { _, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0})) }
	for r := range reqs {
		switch r.Type {
		case "pty-req", "env", "window-change":
			if r.WantReply {
				_ = r.Reply(true, nil)
			}
		case "exec":
			var p struct{ Command string }
			_ = ssh.Unmarshal(r.Payload, &p)
			if r.WantReply {
				_ = r.Reply(true, nil)
			}
			s.shellEvent(c, KindSSHExploit, "exec", user, client, p.Command)
			_, _ = io.WriteString(ch, sensorShellAnswer(p.Command))
			exit()
			return true
		case "shell":
			if r.WantReply {
				_ = r.Reply(true, nil)
			}
			prompt := "$ "
			if user == "root" {
				prompt = "# "
			}
			s.shellLines(c, ch, KindSSHExploit, user, client, prompt)
			exit()
			return true
		case "subsystem": // sftp u. ae.: nur notieren
			var p struct{ Name string }
			_ = ssh.Unmarshal(r.Payload, &p)
			e := c.event(KindProbe)
			e.Username, e.Client, e.Detail = user, client, "ssh subsystem "+storeClip(p.Name, 32)
			s.emit(e)
			if r.WantReply {
				_ = r.Reply(false, nil)
			}
		default:
			if r.WantReply {
				_ = r.Reply(false, nil)
			}
		}
	}
	return false
}
