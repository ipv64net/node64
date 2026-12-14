package cdn64

import (
	"html"
	"net/http"
	"strconv"
	"strings"

	"github.com/ipv64net/node64/internal/edge"
)

// Fehlerseite mit Ursache (PROXY64 1.59.0), passend zu den Seiten der CDN64-Server (internal/cdnedge/errorcause.go):
// erreicht PROXY64 das Ziel eines Proxy-Hosts nicht (502) oder ist es ausgelastet (503), zeigt die Seite den Weg der
// Anfrage als Schaubild - Du -> CDN64 -> Node64 -> Dienst, ohne CDN64, wenn die Anfrage nicht durch den Tunnel kam -
// und erklaert, was Besucher und Betreiber tun koennen. Wichtig fuer Modus 1: dort endet TLS hier, die CDN64-Server
// koennen keine eigene Seite zeigen. Eine eigene Fehlerseite des Hosts geht vor (hostPage); in Modus 2 ersetzt der
// CDN64-Server die Seite fuer Browser durch seine eigene. Optik wie die Anmeldeseite der Zugriffslisten.

// causeStation: ein Punkt auf dem Weg der Anfrage (state: ok, err).
type causeStation struct{ state, name, sub, status string }

var causeIcon = map[string]string{"ok": "M5 12.5l4.5 4.5L19 7.5", "err": "M6.5 6.5l11 11M17.5 6.5l-11 11"}

const causeCSS = `:root{--bg:#f3f5f8;--card:#fff;--fg:#212529;--dim:#6c757d;--line:#dee2e6;--acc:#0d6efd;--ok:#198754;--err:#dc3545}
@media(prefers-color-scheme:dark){:root{--bg:#16191d;--card:#212529;--fg:#dee2e6;--dim:#9aa4ad;--line:#3a4048;--acc:#4d8dfd;--ok:#3fb27f;--err:#ea868f}}
*{box-sizing:border-box;margin:0}body{min-height:100vh;background:var(--bg);color:var(--fg);font-family:system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;font-size:15px;line-height:1.5;display:flex;align-items:center;justify-content:center;padding:20px}
.box{width:100%;max-width:600px}.brand{display:flex;align-items:center;justify-content:center;gap:10px;margin-bottom:18px;color:var(--dim);font-size:13px;letter-spacing:.02em;overflow-wrap:anywhere}
.brand svg{width:26px;height:26px;flex:none;fill:none;stroke:var(--acc);stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:28px 24px;box-shadow:0 6px 24px rgba(0,0,0,.06);text-align:center}
.code{font-size:44px;font-weight:700;line-height:1;color:var(--acc)}h1{font-size:19px;font-weight:600;margin:8px 0 6px}.lead{color:var(--dim)}
.way{display:flex;list-style:none;margin:24px 0 0;padding:0;font-size:12.5px;line-height:1.3}.way li{flex:1;min-width:0;position:relative;padding:0 4px;overflow-wrap:anywhere}
.way li+li::before{content:"";position:absolute;top:19px;left:-50%;width:100%;height:2px;background:var(--line)}
.way i{position:relative;z-index:1;display:flex;align-items:center;justify-content:center;width:40px;height:40px;margin:0 auto 7px;border-radius:50%;color:#fff;box-shadow:0 0 0 4px var(--card)}
.way svg{width:22px;height:22px;fill:none;stroke:currentColor;stroke-width:3;stroke-linecap:round;stroke-linejoin:round}
.way b,.way small,.way em{display:block}.way b{font-size:14px}.way small{color:var(--dim);font-size:12px}.way em{font-style:normal;font-weight:600;margin-top:3px}
.ok i{background:var(--ok)}.ok em{color:var(--ok)}.err i{background:var(--err)}.err em{color:var(--err)}
.why{text-align:left;margin-top:24px;padding-top:8px;border-top:1px solid var(--line);font-size:14px}.why h2{font-size:15px;font-weight:600;margin:14px 0 4px}.why p{margin-bottom:6px}
.foot{text-align:center;color:var(--dim);font-size:12px;margin-top:16px}
@media(max-width:480px){.card{padding:24px 12px}.way{font-size:12px}.way li{padding:0 2px}}`

// causeHTML baut die Seite. viaCDN: die Anfrage kam durch den Tunnel der CDN64-Server.
func causeHTML(de bool, status int, host string, viaCDN bool) string {
	t := func(d, e string) string {
		if de {
			return d
		}
		return e
	}
	ok := t("In Ordnung", "Working")
	way := []causeStation{{"ok", t("Du", "You"), "Browser", ok}}
	arrived := t("Deine Anfrage ist bei der Node64 des Betreibers angekommen.", "Your request arrived at the operator's Node64.")
	notUs := t(" Bis dorthin hat alles funktioniert.", " Everything worked up to that point.")
	if viaCDN {
		way = append(way, causeStation{"ok", "CDN64", t("Server von ipv64", "ipv64 servers"), ok})
		arrived = t("Deine Anfrage ist über das CDN bei der Node64 des Betreibers angekommen.", "Your request arrived at the operator's Node64 through the CDN.")
		notUs = t(" Am CDN liegt es nicht.", " The CDN is not the cause.")
	}
	svc := causeStation{"err", t("Dienst", "Service"), t("des Betreibers", "of the operator"), t("Nicht erreichbar", "Not reachable")}
	title, lead := t("Gerade nicht erreichbar", "Currently not reachable"), t("Der Dienst hinter dieser Adresse ist gerade nicht erreichbar. Bitte später noch einmal versuchen.",
		"The service behind this address is not reachable right now. Please try again later.")
	what := arrived + t(" Der Dienst dahinter nimmt aber keine Verbindung an oder antwortet nicht.", " But the service behind it does not accept the connection or does not answer.") + notUs
	owner := t("Läuft der Dienst, und stimmen Adresse, Port und Protokoll (http/https) des Ziels im Proxy-Host? Unter PROXY64 → Proxy-Hosts kannst du das Ziel prüfen; der Reiter Zugriffe zeigt die Anfrage mit ihrem Status.",
		"Is the service running, and are address, port and protocol (http/https) of the target in the proxy host right? Under PROXY64 → Proxy hosts you can check the target; the Requests tab shows the request with its status.")
	if status == http.StatusServiceUnavailable {
		svc.status = t("Ausgelastet", "Busy")
		title, lead = t("Vorübergehend nicht verfügbar", "Temporarily unavailable"), t("Der Dienst hinter dieser Adresse ist gerade ausgelastet. Bitte gleich noch einmal versuchen.",
			"The service behind this address is busy right now. Please try again in a moment.")
		what = arrived + t(" Der Dienst dahinter bearbeitet gerade so viele Anfragen, wie der Betreiber zugleich zulässt – deine musste zu lange warten.",
			" The service behind it is handling as many requests as the operator allows at once – yours had to wait too long.") + notUs
		owner = t("Verträgt dein Dienst mehr, heb die Grenze „Gleichzeitig je Ziel“ an (PROXY64 → Sicherheit). Hängt der Dienst, staut es sich dort ebenfalls.",
			"If your service can take more, raise the limit “Concurrent per target” (PROXY64 → Security). If the service hangs, requests pile up there as well.")
	}
	way = append(way, causeStation{"ok", "Node64", t("beim Betreiber", "at the operator"), ok}, svc)
	var b strings.Builder
	b.WriteString(`<!doctype html><html lang="` + t("de", "en") + `"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex, nofollow">`)
	b.WriteString(`<title>` + strconv.Itoa(status) + ` · ` + title + `</title><style>` + causeCSS + `</style></head><body><div class="box">`)
	b.WriteString(`<div class="brand"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="4" width="18" height="6" rx="1.5"/><rect x="3" y="14" width="18" height="6" rx="1.5"/><path d="M7 7h.01M7 17h.01M12 10v4"/></svg><span>` +
		html.EscapeString(host) + `</span></div><div class="card"><div class="code">` + strconv.Itoa(status) + `</div><h1>` + title + `</h1><p class="lead">` + lead + `</p><ol class="way">`)
	for _, st := range way {
		b.WriteString(`<li class="` + st.state + `"><i><svg viewBox="0 0 24 24" aria-hidden="true"><path d="` + causeIcon[st.state] + `"/></svg></i><b>` + st.name + `</b><small>` + st.sub + `</small><em>` + st.status + `</em></li>`)
	}
	b.WriteString(`</ol><section class="why"><h2>` + t("Was ist passiert?", "What happened?") + `</h2><p>` + what + `</p><h2>` + t("Was kannst du tun?", "What can you do?") + `</h2><p><b>` +
		t("Als Besucher:", "As a visitor:") + `</b> ` + t("In ein paar Minuten noch einmal versuchen. Bleibt es dabei, sag dem Betreiber der Seite Bescheid.",
		"Try again in a few minutes. If it stays like this, let the operator of the site know.") + `</p><p><b>` + t("Als Betreiber dieser Adresse:", "As the operator of this address:") + `</b> ` + owner +
		`</p></section></div><div class="foot">PROXY64 · Node64</div></div></body></html>` + "\n")
	return b.String()
}

// causePage: Fehlerseite mit Schaubild fuer 502/503 von PROXY64 (Ziel nicht erreichbar bzw. ausgelastet), Sprache nach
// dem Browser.
func causePage(w http.ResponseWriter, r *http.Request, status int) {
	de := strings.HasPrefix(strings.ToLower(r.Header.Get("Accept-Language")), "de")
	hd := w.Header()
	hd.Set("Content-Type", "text/html; charset=utf-8")
	hd.Set("Cache-Control", "no-store")
	hd.Set("X-Robots-Tag", "noindex")
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(causeHTML(de, status, hostOnly(r.Host), edge.ViaTunnel(r))))
	}
}
