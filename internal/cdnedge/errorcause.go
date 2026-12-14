package cdnedge

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strconv"
)

// Fehlerseiten mit Ursache (cdn64-edge 0.24.0): ein Schaubild zeigt den Weg der Anfrage - Besucher -> CDN64-Server ->
// Node64 -> Dienst (Modus 3 ohne Node64: Besucher -> CDN64-Server -> Ziel) - und an welcher Station es haengt; darunter
// steht, was passiert ist und was Besucher bzw. Betreiber tun koennen. Besucher und Betreiber sollen sofort sehen, ob
// es am CDN liegt (fast nie) oder am Anschluss bzw. Dienst des Betreibers.

// pageCause: Ursache einer Fehlerseite.
type pageCause int

const (
	pcNode       pageCause = iota + 1 // Node64 nicht verbunden (Modus 1/2)
	pcNodeFail                        // Node64 verbunden, die Anfrage bricht ab oder bleibt ohne Antwort (Modus 2)
	pcTarget                          // Modus 3: Ziel nimmt keine Verbindung an
	pcTargetCert                      // Modus 3: Zertifikat des Ziels ungueltig (Pruefung eingeschaltet)
	pcBadTarget                       // Modus 3: Ziel ist keine oeffentliche Adresse
	pcOrigin                          // Dienst bzw. Ziel antwortet mit 5xx
	pcACL                             // Zugriffsliste, Sperrliste, v64 Blocklist
	pcWAF                             // Muster-WAF
	pcHTTPS                           // Modus 3, Stufe 3: nur per HTTPS
	pcBlocked                         // Name angehalten (reason: paused, traffic, sonst gesperrt)
)

// pageCtx: was die Seite ausser der Ursache wissen muss.
type pageCtx struct {
	cause  pageCause
	direct bool   // Modus 3: ohne Node64, der Server spricht das Ziel direkt an
	reason string // pcBlocked: Grund aus edge/config
	server string // Name und Standort dieses Servers (pageServer)
}

// Zustand einer Station im Schaubild.
const (
	stOK   = "ok"   // erreicht und arbeitet
	stErr  = "err"  // hier liegt der Fehler
	stStop = "stop" // hier wurde die Anfrage angehalten (Liste, WAF, Sperre)
	stOff  = "off"  // gar nicht erst gefragt
)

// station: ein Punkt auf dem Weg der Anfrage.
type station struct{ state, name, sub, status string }

// causeSpec baut Schaubild und Erklaerung zu einer Ursache.
func causeSpec(de bool, code int, host string, c pageCtx) pageSpec {
	p := pageSpec{code: code, title: pageTitle(code, de), host: host, links: [][2]string{{"ipv64.net", ipv64URL}}}
	ok, off := pick(de, "In Ordnung", "Working"), pick(de, "Nicht erreicht", "Not reached")
	cdn, node, svc := station{stOK, "CDN64", c.server, ok}, station{stOK, "Node64", pick(de, "beim Betreiber", "at the operator"), pick(de, "Verbunden", "Connected")},
		station{stOff, pick(de, "Dienst", "Service"), pick(de, "des Betreibers", "of the operator"), off}
	if c.direct {
		svc.name = pick(de, "Ziel", "Target")
	}
	notCDN := pick(de, " Am CDN liegt es nicht.", " The CDN is not the cause.")
	retry := pick(de, "In ein paar Minuten noch einmal versuchen. Bleibt es dabei, sag dem Betreiber der Seite Bescheid.",
		"Try again in a few minutes. If it stays like this, let the operator of the site know.")
	unavailable := pick(de, "Der Server hinter dieser Adresse ist gerade nicht erreichbar. Bitte später noch einmal versuchen.",
		"The server behind this address is not reachable right now. Please try again later.")
	held := func(status string) { // am Server angehalten: dahinter wurde niemand gefragt
		cdn.state, cdn.status = stStop, status
		node.state, node.status = stOff, pick(de, "Nicht gefragt", "Not asked")
		svc.status = node.status
	}
	switch c.cause {
	case pcNode, pcNodeFail:
		node.state, node.status = stErr, pick(de, "Nicht verbunden", "Not connected")
		p.text = unavailable
		p.what = pick(de, "Dein Browser hat den CDN64-Server erreicht, und der arbeitet. Die Node64 des Betreibers ist aber gerade nicht mit dem CDN verbunden – die Anfrage kommt deshalb nicht bis zu seinem Dienst.",
			"Your browser reached the CDN64 server, and it is working. But the operator's Node64 is not connected to the CDN right now – so the request does not get through to the service.") + notCDN
		p.owner = pick(de, "Läuft deine Node64, und hat sie Internet? Unter PROXY64 zeigt sie, ob die Verbindung zu den CDN64-Servern steht. Nach einem Neustart oder einem Wechsel der IP-Adresse verbindet sie sich von selbst neu.",
			"Is your Node64 running, and does it have internet access? Under PROXY64 it shows whether the connection to the CDN64 servers is up. After a restart or a change of the IP address it reconnects by itself.")
		if c.cause == pcNodeFail {
			node.status = pick(de, "Antwortet nicht", "No answer")
			p.what = pick(de, "Dein Browser hat den CDN64-Server erreicht, und der arbeitet. Die Anfrage ging weiter an die Node64 des Betreibers, von dort kam aber keine Antwort oder die Verbindung brach ab.",
				"Your browser reached the CDN64 server, and it is working. The request went on to the operator's Node64, but no answer came back or the connection broke.") + notCDN
			p.owner = pick(de, "Ist dein Internetanschluss stabil, und ist die Node64 gerade stark ausgelastet oder wurde sie neu gestartet? Prüfe auch, ob der Dienst hinter dem Proxy-Host zügig antwortet.",
				"Is your internet connection stable, and is the Node64 under heavy load or was it just restarted? Also check that the service behind the proxy host answers quickly.")
		}
		p.visitor = retry
	case pcTarget, pcTargetCert, pcBadTarget:
		svc.state, svc.status = stErr, pick(de, "Nicht erreichbar", "Not reachable")
		p.text, p.visitor = unavailable, retry
		p.what = pick(de, "Dein Browser hat den CDN64-Server erreicht, und der arbeitet. Der Server des Betreibers – das Ziel dieser Adresse – nimmt aber keine Verbindung an oder antwortet nicht.",
			"Your browser reached the CDN64 server, and it is working. But the operator's server – the target of this address – does not accept the connection or does not answer.") + notCDN
		p.owner = pick(de, "Ist dein Ziel aus dem Internet erreichbar? Prüfe Adresse und Port im CDN64-Eintrag, Portfreigabe und Firewall – und ob dein DynDNS-Name auf die aktuelle Adresse zeigt.",
			"Can your target be reached from the internet? Check address and port in the CDN64 entry, port forwarding and firewall – and that your DynDNS name points to the current address.")
		switch c.cause {
		case pcTargetCert:
			svc.status = pick(de, "Zertifikat ungültig", "Invalid certificate")
			p.what = pick(de, "Dein Browser hat den CDN64-Server erreicht, und der arbeitet. Das Ziel dieser Adresse zeigt aber ein Zertifikat, das nicht gültig ist – abgelaufen, für einen anderen Namen oder selbst signiert. Der Server verbindet sich deshalb nicht.",
				"Your browser reached the CDN64 server, and it is working. But the target of this address presents a certificate that is not valid – expired, for another name or self-signed. So the server does not connect.") + notCDN
			p.owner = pick(de, "Erneuere das Zertifikat auf deinem Ziel, oder schalte im CDN64-Eintrag die Prüfung des Zertifikats aus, wenn das Ziel ein selbst signiertes verwendet.",
				"Renew the certificate on your target, or switch off the certificate check in the CDN64 entry if the target uses a self-signed one.")
		case pcBadTarget:
			svc.status = pick(de, "Keine öffentliche Adresse", "Not a public address")
			p.text = pick(de, "Das eingetragene Ziel ist keine öffentliche Adresse.", "The configured target is not a public address.")
			p.what = pick(de, "Als Ziel dieser Adresse ist keine öffentliche Adresse eingetragen, sondern zum Beispiel eine aus dem Heimnetz (192.168.x.x). Dorthin leitet das CDN nicht weiter.",
				"The target of this address is not a public address but, for example, one from a home network (192.168.x.x). The CDN does not forward there.")
			p.visitor = pick(de, "Hier kannst du nichts tun – sag dem Betreiber der Seite Bescheid.", "There is nothing you can do here – let the operator of the site know.")
			p.owner = pick(de, "Trag im CDN64-Eintrag eine öffentliche Adresse ein oder einen Namen, der darauf zeigt. Für Dienste im Heimnetz ohne öffentliche Adresse ist der Tunnel über Node64 gedacht (Modus 1 oder 2).",
				"Enter a public address in the CDN64 entry, or a name that points to one. For services in a home network without a public address, use the tunnel through Node64 (mode 1 or 2).")
		}
	case pcOrigin:
		svc.state, svc.status = stErr, pick(de, "Fehler ", "Error ")+strconv.Itoa(code)
		p.text = pick(de, "Der Server hinter dieser Adresse antwortet gerade mit einem Fehler. Bitte später noch einmal versuchen.",
			"The server behind this address is answering with an error right now. Please try again later.")
		var why string
		switch code {
		case http.StatusBadGateway:
			why = pick(de, "ist nicht erreichbar", "is not reachable")
		case http.StatusServiceUnavailable:
			why = pick(de, "ist überlastet oder wird gerade gewartet", "is overloaded or under maintenance")
		case http.StatusGatewayTimeout:
			why = pick(de, "antwortet nicht rechtzeitig", "does not answer in time")
		default:
			why = pick(de, "meldet einen internen Fehler", "reports an internal error")
		}
		if c.direct {
			p.what = fmt.Sprintf(pick(de, "Die Anfrage ist über das CDN beim Server des Betreibers angekommen. Der Dienst dort %s (Status %d).",
				"The request arrived at the operator's server through the CDN. The service there %s (status %d)."), why, code) + notCDN
			p.owner = pick(de, "Prüfe, ob der Dienst auf deinem Server läuft; sein Protokoll zeigt den Fehler.",
				"Check that the service on your server is running; its log shows the error.")
		} else {
			p.what = fmt.Sprintf(pick(de, "Die Anfrage ist über das CDN bis zur Node64 des Betreibers gekommen. Der Dienst dahinter %s (Status %d).",
				"The request got through the CDN to the operator's Node64. The service behind it %s (status %d)."), why, code) + notCDN
			p.owner = pick(de, "Prüfe, ob der Dienst läuft und ob Adresse und Port des Ziels im Proxy-Host stimmen (PROXY64 → Proxy-Hosts). Der Reiter Zugriffe zeigt die Anfrage mit ihrem Status.",
				"Check that the service is running and that address and port of the target in the proxy host are right (PROXY64 → Proxy hosts). The Requests tab shows the request with its status.")
		}
		p.visitor = retry
	case pcACL:
		held(pick(de, "Abgewiesen", "Rejected"))
		p.text = pick(de, "Zugriff von dieser Adresse nicht erlaubt.", "Access from this address is not allowed.")
		p.what = pick(de, "Der CDN64-Server hat die Anfrage nicht weitergegeben: Deine IP-Adresse ist für diese Adresse nicht zugelassen. Entweder hat der Betreiber den Zugriff eingeschränkt (Zugriffsliste oder Sperrliste), oder deine IP-Adresse ist als Quelle von Angriffen gemeldet.",
			"The CDN64 server did not pass the request on: your IP address is not admitted for this address. Either the operator restricted access (access list or block list), or your IP address has been reported as a source of attacks.")
		p.visitor = pick(de, "Bist du über VPN, Proxy oder Tor unterwegs, versuch es ohne. Sonst wende dich an den Betreiber der Seite.",
			"If you are using a VPN, a proxy or Tor, try without. Otherwise contact the operator of the site.")
		p.owner = pick(de, "Deine Listen stehen in der Node unter PROXY64 → Zugriffslisten und Sicherheit. Hast du dich selbst ausgesperrt, trag deine Adresse in die Freigabeliste ein.",
			"Your lists are in the node under PROXY64 → Access lists and Security. If you locked yourself out, add your address to the allow list.")
	case pcWAF:
		held(pick(de, "Blockiert", "Blocked"))
		p.text = pick(de, "Diese Anfrage wurde von der CDN64-WAF blockiert.", "This request was blocked by the CDN64 WAF.")
		p.what = pick(de, "Der CDN64-Server hat diese eine Anfrage nicht weitergegeben, weil sie wie ein bekannter Angriff aussieht – zum Beispiel wegen eines verdächtigen Pfads oder Parameters. Die Seite selbst ist nicht gestört.",
			"The CDN64 server did not pass this one request on because it looks like a known attack – for example because of a suspicious path or parameter. The site itself is not affected.")
		p.visitor = pick(de, "Ruf die Seite über ihre Startadresse auf. Kam die Meldung bei einer ganz normalen Eingabe, sag dem Betreiber der Seite Bescheid.",
			"Open the site from its start address. If the message came up on a perfectly normal input, let the operator of the site know.")
		p.owner = pick(de, "Trifft die WAF eine berechtigte Anfrage deiner Anwendung, kannst du sie für diesen Namen ausschalten (PROXY64 → CDN64 Statistik, Schutz auf den Servern).",
			"If the WAF hits a legitimate request of your application, you can switch it off for this name (PROXY64 → CDN64 statistics, protection on the servers).")
	case pcHTTPS:
		held(pick(de, "Nur HTTPS", "HTTPS only"))
		p.text = pick(de, "Diese Adresse ist nur über HTTPS erreichbar.", "This address is only available via HTTPS.")
		p.what = pick(de, "Du hast die Adresse unverschlüsselt aufgerufen (http://). Der Betreiber lässt nur verschlüsselte Aufrufe zu.",
			"You opened the address unencrypted (http://). The operator only allows encrypted requests.")
		p.visitor = pick(de, "Ruf die Adresse mit https:// am Anfang auf.", "Open the address with https:// at the beginning.")
		p.owner = pick(de, "Im CDN64-Eintrag kannst du statt des Abweisens auf HTTPS umleiten lassen.", "In the CDN64 entry you can redirect to HTTPS instead of refusing.")
	case pcBlocked:
		held(pick(de, "Angehalten", "On hold"))
		p.text = pick(de, "Dieser Dienst ist vorübergehend nicht verfügbar.", "This service is temporarily unavailable.")
		p.visitor = pick(de, "Versuch es später noch einmal.", "Try again later.")
		switch c.reason {
		case "paused":
			cdn.status = pick(de, "Pausiert", "Paused")
			p.what = pick(de, "Der Betreiber hat diese Adresse im CDN pausiert. Solange gibt der CDN64-Server keine Anfragen weiter.",
				"The operator paused this address in the CDN. Until then the CDN64 server does not pass requests on.")
			p.owner = pick(de, "Die Pause hebst du in der Node unter PROXY64 → Proxy-Hosts wieder auf.", "You end the pause in the node under PROXY64 → Proxy hosts.")
		case "traffic":
			p.what = pick(de, "Das Traffic-Kontingent des Betreibers im CDN ist aufgebraucht. Solange gibt der CDN64-Server keine Anfragen weiter.",
				"The operator's traffic quota in the CDN is used up. Until then the CDN64 server does not pass requests on.")
			p.owner = pick(de, "Kontingent und Verbrauch siehst du bei ipv64.net unter CDN64. Sobald wieder Kontingent frei ist, geht die Adresse von selbst wieder an.",
				"You see quota and usage at ipv64.net under CDN64. As soon as quota is available again, the address comes back by itself.")
		default:
			cdn.status = pick(de, "Gesperrt", "Suspended")
			p.what = pick(de, "Diese Adresse ist im CDN gesperrt. Der CDN64-Server gibt keine Anfragen weiter.", "This address is suspended in the CDN. The CDN64 server does not pass requests on.")
			p.owner = pick(de, "Den Grund siehst du bei ipv64.net unter CDN64. Ist er dir unklar, melde dich beim Support von ipv64.",
				"You see the reason at ipv64.net under CDN64. If it is unclear, contact ipv64 support.")
		}
	}
	p.way = []station{{stOK, pick(de, "Du", "You"), "Browser", ok}, cdn}
	if !c.direct {
		p.way = append(p.way, node)
	}
	p.way = append(p.way, svc)
	p.note = pick(de, "Diese Adresse wird über das IPv64 CDN ausgeliefert.", "This address is delivered by the IPv64 CDN.")
	return p
}

// pageServer: Name und Standort dieses Servers im Schaubild ("srv10 · Nuernberg"; kurz, damit es auch auf dem Handy
// unter die Station passt).
func (s *Server) pageServer(de bool) string {
	if s == nil || s.cfg == nil {
		return ""
	}
	name := s.cfg.Name
	switch s.cfg.Location {
	case "nbg":
		return name + " · " + pick(de, "Nürnberg", "Nuremberg")
	case "fsn":
		return name + " · Falkenstein"
	}
	return name
}

// causePage: Fehlerseite mit Schaubild als Antwort des Servers selbst.
func (s *Server) causePage(w http.ResponseWriter, r *http.Request, code int, c pageCtx) {
	isDE := prefersGerman(r.Header.Get("Accept-Language"))
	c.server = s.pageServer(isDE)
	body := renderPage(isDE, causeSpec(isDE, code, hostOnly(r.Host), c))
	setPageHeader(w.Header(), isDE, len(body))
	w.WriteHeader(code)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

// rawCause: dieselbe Seite direkt auf eine rohe HTTP-Verbindung (Modus 1, Port 80); Sprache aus den ersten Bytes der
// Anfrage, sonst Englisch. Kommt die Verbindung vom Nachbarn (Modus 2), liest dessen Proxy die Antwort: pageHeader
// sagt ihm, die Seite nicht als Fehler des Ziels zu deuten (originErrorPage).
func (s *Server) rawCause(c io.Writer, req []byte, code int, host string, pc pageCtx) {
	isDE := prefersGerman(rawHeader(req, "accept-language"))
	pc.server = s.pageServer(isDE)
	body := renderPage(isDE, causeSpec(isDE, code, host, pc))
	h := http.Header{}
	setPageHeader(h, isDE, len(body))
	h.Set(pageHeader, "off")
	if pc.cause == pcNode {
		h.Set(pageHeader, pageNode)
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", code, http.StatusText(code))
	_ = h.Write(&b)
	b.WriteString("Connection: close\r\n\r\n")
	if !bytes.HasPrefix(req, []byte("HEAD ")) {
		b.Write(body)
	}
	_, _ = c.Write(b.Bytes())
}
