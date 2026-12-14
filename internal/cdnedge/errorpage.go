package cdnedge

import (
	"bytes"
	_ "embed"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Fehlerseite der CDN64-Server im Stil von ipv64: klein, ohne externe Quellen (Logo eingebettet), hell/dunkel, Deutsch
// und Englisch nach Accept-Language. Sie erscheint fuer Fehler des Servers selbst (Node bzw. Ziel nicht erreichbar,
// gesperrt, Liste) und - nur fuer Browser (Accept: text/html) - statt einer 5xx-Antwort des Ziels bzw. der Node
// (Modus 2/3). APIs behalten die Antwort des Ziels; ein Ziel kann die Seite mit dem Antwort-Header
// "CDN64-Error-Page: off" abschalten. Modus 1 (TLS beim Kunden) sieht die Antworten nicht: dort gibt es die Seite nur
// auf Port 80, wenn die Node nicht verbunden ist. Seiten mit bekannter Ursache zeigen den Weg der Anfrage als
// Schaubild und erklaeren, woran es liegt (errorcause.go).

//go:embed errorpage_logo.svg
var errorLogo string

const ipv64URL = "https://ipv64.net"

// pageTitle: Ueberschrift je Status.
func pageTitle(code int, de bool) string {
	switch {
	case code == http.StatusForbidden:
		return pick(de, "Kein Zugriff", "Access denied")
	case code == http.StatusServiceUnavailable:
		return pick(de, "Vorübergehend nicht verfügbar", "Temporarily unavailable")
	case code >= 500:
		return pick(de, "Gerade nicht erreichbar", "Currently not reachable")
	}
	return pick(de, "Fehler", "Error")
}

func pick(de bool, a, b string) string {
	if de {
		return a
	}
	return b
}

// pageSpec ist der Inhalt einer Seite (Fehler- bzw. Infoseite).
type pageSpec struct {
	code              int // Status gross ueber der Ueberschrift (0 = keiner)
	title, text, note string
	links             [][2]string // Beschriftung, Ziel
	host              string
	// Fehlerseiten mit Ursache (errorcause.go): Weg der Anfrage als Schaubild, darunter die Erklaerung
	way                  []station
	what, visitor, owner string
}

// Zeichen im Kreis einer Station (Haken, Kreuz, Ausrufezeichen, Strich).
var wayIcon = map[string]string{stOK: "M5 12.5l4.5 4.5L19 7.5", stErr: "M6.5 6.5l11 11M17.5 6.5l-11 11", stStop: "M12 5.5v8M12 17.8v.4", stOff: "M7.5 12h9"}

// wayHTML: Schaubild und Erklaerung einer Fehlerseite ("" = Seite ohne Ursache).
func wayHTML(de bool, p pageSpec) string {
	if len(p.way) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(`<ol class="way">`)
	for _, st := range p.way {
		fmt.Fprintf(&b, `<li class="%s"><i><svg viewBox="0 0 24 24" aria-hidden="true"><path d="%s"/></svg></i><b>%s</b><small>%s</small><em>%s</em></li>`,
			st.state, wayIcon[st.state], html.EscapeString(st.name), html.EscapeString(st.sub), html.EscapeString(st.status))
	}
	b.WriteString(`</ol><section class="why">`)
	fmt.Fprintf(&b, `<h2>%s</h2><p>%s</p><h2>%s</h2>`, pick(de, "Was ist passiert?", "What happened?"), html.EscapeString(p.what), pick(de, "Was kannst du tun?", "What can you do?"))
	fmt.Fprintf(&b, `<p><b>%s</b> %s</p><p><b>%s</b> %s</p></section>`, pick(de, "Als Besucher:", "As a visitor:"), html.EscapeString(p.visitor),
		pick(de, "Als Betreiber dieser Adresse:", "As the operator of this address:"), html.EscapeString(p.owner))
	return b.String()
}

// errorPageHTML baut die Fehlerseite.
func errorPageHTML(de bool, code int, host, text string) []byte {
	return renderPage(de, pageSpec{code: code, title: pageTitle(code, de), text: text, host: host, links: [][2]string{{"ipv64.net", ipv64URL}},
		note: pick(de, "Diese Adresse wird über das IPv64 CDN ausgeliefert. Danke für deine Geduld!",
			"This address is delivered by the IPv64 CDN. Thank you for your patience!")})
}

// infoPageHTML: Seite fuer Aufrufe des Servers selbst (eigener Name, IP, unbekannter Name auf Port 80).
func infoPageHTML(de bool, host string) []byte {
	return renderPage(de, pageSpec{title: pick(de, "Server des IPv64 CDN", "IPv64 CDN server"), host: host,
		text: pick(de, "Über diesen Server liefert das IPv64 CDN Webseiten und Dienste unserer Kunden aus. Hier selbst gibt es nichts zu sehen.",
			"This server delivers websites and services of our customers through the IPv64 CDN. There is nothing to see here."),
		note:  pick(de, "Schau dir gern unsere Dienste an:", "Have a look at our services:"),
		links: [][2]string{{"ipv64.net", ipv64URL}, {"node64.de", "https://node64.de"}}})
}

// renderPage baut eine Seite (lang "de" oder "en").
func renderPage(de bool, p pageSpec) []byte {
	lang := pick(de, "de", "en")
	docTitle, codeHTML := p.title, ""
	if p.code > 0 {
		docTitle = strconv.Itoa(p.code) + " · " + p.title
		codeHTML = `<div class="code">` + strconv.Itoa(p.code) + `</div>`
	}
	var links strings.Builder
	for i, l := range p.links {
		if i > 0 {
			links.WriteByte(' ')
		}
		fmt.Fprintf(&links, `<a class="btn" href="%s">%s</a>`, html.EscapeString(l[1]), html.EscapeString(l[0]))
	}
	wide := ""
	if len(p.way) > 0 {
		wide = ` class="wide"`
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, `<!doctype html><html lang="%s"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>%s</title><style>
:root{color-scheme:light dark;--fg:#212529;--mut:#6c757d;--bg:#f4f5f7;--card:#fff;--line:#dee2e6;--brand:#f59c1a}
@media(prefers-color-scheme:dark){:root{--fg:#e9ecef;--mut:#9aa0a6;--bg:#16181b;--card:#202327;--line:#30343a}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:1rem;background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{width:100%%;max-width:34rem;background:var(--card);border:1px solid var(--line);border-top:4px solid var(--brand);border-radius:.75rem;padding:2rem 1.5rem;text-align:center}
.logo{height:44px;width:auto;margin-bottom:1.25rem}.logo .cls-1{fill:var(--brand)}.logo .cls-2{fill:currentColor}
.code{font-size:3rem;font-weight:700;line-height:1;color:var(--brand)}h1{font-size:1.35rem;margin:.5rem 0 .75rem}p{margin:0 0 1rem}
.mut{color:var(--mut);font-size:.9rem}a.btn{display:inline-block;margin:.2rem;padding:.5rem 1.2rem;border-radius:.5rem;background:var(--brand);color:#fff;text-decoration:none;font-weight:600}
footer{margin-top:1.5rem;font-size:.75rem;color:var(--mut);overflow-wrap:anywhere}
main.wide{max-width:40rem}.way{display:flex;list-style:none;margin:1.5rem 0 0;padding:0;font-size:.8rem;line-height:1.3}
.way li{flex:1;min-width:0;position:relative;padding:0 .25rem;overflow-wrap:anywhere}.way li+li::before{content:"";position:absolute;top:1.2rem;left:-50%%;width:100%%;height:2px;background:var(--line)}
.way i{position:relative;z-index:1;display:flex;align-items:center;justify-content:center;width:2.5rem;height:2.5rem;margin:0 auto .45rem;border-radius:50%%;color:#fff;box-shadow:0 0 0 4px var(--card)}
.way svg{width:1.4rem;height:1.4rem;fill:none;stroke:currentColor;stroke-width:3;stroke-linecap:round;stroke-linejoin:round}
.way b,.way small,.way em{display:block}.way b{font-size:.9rem}.way small{color:var(--mut);font-size:.75rem}.way em{font-style:normal;font-weight:600;margin-top:.2rem}
.ok i{background:#198754}.ok em{color:#198754}.err i{background:#dc3545}.err em{color:#dc3545}.stop i{background:var(--brand)}.stop em{color:var(--brand)}.off i{background:var(--line);color:var(--mut)}.off em{color:var(--mut)}
@media(max-width:30rem){main.wide{padding:1.5rem .75rem}.way{font-size:.75rem}.way li{padding:0 .1rem}}
.why{text-align:left;font-size:.9rem;margin:1.5rem 0 1rem;padding-top:.5rem;border-top:1px solid var(--line)}.why h2{font-size:1rem;margin:1rem 0 .3rem}.why p{margin:0 0 .5rem}
</style></head><body><main%s>%s%s<h1>%s</h1><p>%s</p>%s<p class="mut">%s</p>%s
<footer>%s · IPv64 CDN · %s</footer></main></body></html>`,
		lang, html.EscapeString(docTitle), wide, errorLogo, codeHTML, html.EscapeString(p.title), html.EscapeString(p.text), wayHTML(de, p), html.EscapeString(p.note), links.String(),
		html.EscapeString(p.host), time.Now().UTC().Format("2006-01-02 15:04:05 UTC"))
	return b.Bytes()
}

// infoPage: GET / auf Port 80 (unbekannter Name, eigener Name, IP) und HTTPS des eigenen Namens.
func (s *Server) infoPage(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		termPage(w, r, http.StatusNotFound, s.pageHost(r), "Diese Seite gibt es hier nicht.", "This page does not exist here.")
		return
	}
	isDE := prefersGerman(r.Header.Get("Accept-Language"))
	body := infoPageHTML(isDE, s.pageHost(r))
	setPageHeader(w.Header(), isDE, len(body))
	w.Header().Set("Cache-Control", "public, max-age=300")
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(body)
}

// pageHost: angezeigter Name (der eigene, wenn der Aufruf ohne bekannten Namen kam).
func (s *Server) pageHost(r *http.Request) string {
	if h := hostOnly(r.Host); h != "" && net.ParseIP(h) == nil && s.isPublicName(h) {
		return h
	}
	if s.cfg.PublicHost != "" {
		return s.cfg.PublicHost
	}
	return s.cfg.Name
}

// termPage: Fehlerseite als Antwort des Servers selbst.
func termPage(w http.ResponseWriter, r *http.Request, code int, host, de, en string) {
	isDE := prefersGerman(r.Header.Get("Accept-Language"))
	body := errorPageHTML(isDE, code, host, pick(isDE, de, en))
	setPageHeader(w.Header(), isDE, len(body))
	w.WriteHeader(code)
	_, _ = w.Write(body)
}

func setPageHeader(h http.Header, de bool, n int) {
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Language", pick(de, "de", "en"))
	h.Set("Content-Length", strconv.Itoa(n))
	h.Set("Vary", "Accept-Language")
	h.Set("Cache-Control", "no-store")
}

// wantsHTML: Seitenaufruf eines Browsers (GET/HEAD mit text/html im Accept) - nicht fetch/XHR oder APIs.
func wantsHTML(r *http.Request) bool {
	return r != nil && (r.Method == http.MethodGet || r.Method == http.MethodHead) && strings.Contains(r.Header.Get("Accept"), "text/html")
}

// pageHeader: Antwort-Header "CDN64-Error-Page". "off" (vom Ziel, von der Node oder vom Nachbarn): die 5xx-Antwort
// nicht ersetzen. "node": Seite des Nachbarn, dessen Node auch nicht verbunden ist (rawCause) - hier in der Sprache
// des Besuchers neu gebaut, statt sie als Fehler des Ziels zu deuten.
const (
	pageHeader = "CDN64-Error-Page"
	pageNode   = "node"
)

// originErrorPage (ModifyResponse): 5xx des Ziels bzw. der Node fuer Browser durch die Fehlerseite ersetzen (Status
// bleibt, Retry-After auch).
func (s *Server) originErrorPage(resp *http.Response) error {
	mark := strings.TrimSpace(resp.Header.Get(pageHeader))
	if resp.StatusCode < 500 || resp.StatusCode > 599 || !wantsHTML(resp.Request) || strings.EqualFold(mark, "off") {
		return nil
	}
	isDE := prefersGerman(resp.Request.Header.Get("Accept-Language"))
	pc := pageCtx{cause: pcOrigin, server: s.pageServer(isDE)}
	if tq, _ := resp.Request.Context().Value(termCtxKey{}).(*termReq); tq != nil && tq.re != nil {
		pc.direct = tq.re.Mode == 3
	}
	if mark == pageNode && !pc.direct {
		pc.cause = pcNode
	}
	body := renderPage(isDE, causeSpec(isDE, resp.StatusCode, hostOnly(resp.Request.Host), pc))
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10)) // kleine Antworten lesen, damit die Verbindung bleiben kann
	_ = resp.Body.Close()
	h := http.Header{}
	if ra := resp.Header.Get("Retry-After"); ra != "" {
		h.Set("Retry-After", ra)
	}
	setPageHeader(h, isDE, len(body))
	resp.Header, resp.Body, resp.ContentLength, resp.TransferEncoding = h, io.NopCloser(bytes.NewReader(body)), int64(len(body)), nil
	if resp.Request.Method == http.MethodHead {
		resp.Body = http.NoBody
	}
	return nil
}

// rawHeader: Wert eines Headers aus den ersten Bytes einer HTTP/1-Anfrage ("" = nicht enthalten).
func rawHeader(req []byte, name string) string {
	for _, line := range strings.Split(string(req), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(strings.TrimSpace(k), name) {
			return strings.TrimSpace(v)
		}
		if strings.TrimSpace(line) == "" { // Ende der Header
			break
		}
	}
	return ""
}
