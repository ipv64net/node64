package honeypot

import (
	"encoding/base64"
	"net"
	"net/http"
	"regexp"
	"strings"
)

// Web-Fallen ohne Login (H9, docs/PLAN-HONEYPOT64-H9.md): offener Proxy, fremde Webshells, offener KI-Server.
// Wie ueberall: nichts ausfuehren, keine Verbindung nach aussen, nur erfassen und ablehnen.

// --- offener Proxy (Koeder "proxy", Ports 3128 und 8888; erkannt wird auf jeder Web-Falle) ---

// sensorProxyTarget liefert das Ziel einer Proxy-Anfrage als host:port ("" = keine): CONNECT oder eine Anfrage mit
// vollstaendiger Adresse. Pfad und Abfrage des Ziels werden nicht uebernommen.
func sensorProxyTarget(r *http.Request) string {
	host := ""
	switch {
	case r.Method == http.MethodConnect:
		if host = r.URL.Host; host == "" {
			host = r.RequestURI
		}
	case r.URL.IsAbs() && r.URL.Host != "":
		host = r.URL.Host
		if _, _, err := net.SplitHostPort(host); err != nil {
			port := "80"
			if strings.EqualFold(r.URL.Scheme, "https") {
				port = "443"
			}
			host = net.JoinHostPort(strings.Trim(host, "[]"), port)
		}
	}
	return storeClip(host, 200)
}

// sensorProxyAuth liest Proxy-Authorization: Basic.
func sensorProxyAuth(r *http.Request) (user, pass string, ok bool) {
	v, found := strings.CutPrefix(r.Header.Get("Proxy-Authorization"), "Basic ")
	if !found {
		return "", "", false
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v))
	if err != nil {
		return "", "", false
	}
	user, pass, ok = strings.Cut(string(b), ":")
	return user, pass, ok
}

// sensorProxyDeny: 407 wie ein Proxy mit Anmeldung (Bots schicken darauf oft Zugangsdaten).
func sensorProxyDeny(w http.ResponseWriter) {
	w.Header().Set("Proxy-Authenticate", `Basic realm="proxy"`)
	sensorHTTPWrite(w, http.StatusProxyAuthRequired, "text/html", "<html><body><h1>407 Proxy Authentication Required</h1></body></html>\n")
}

// --- fremde Webshells ---

// sensorWebshellRe: Dateinamen verbreiteter Webshells am Ende des Pfads (wie in sensorOWASP, Kategorie upload).
var sensorWebshellRe = regexp.MustCompile(`/((?:c99|r57|wso\d*|b374k|alfa(?:-?rex)?|shell|cmd|webshell|uploader|up|xleet|indoxploit|sh3ll|bypass|gecko|f0x|` +
	`marijuana|chosen|wp-?shell|ws\d*|mini)\.(?:php\d?|phtml|jsp|aspx?))$`)

// sensorWebshell liefert den Dateinamen, wenn der Pfad nach einer hinterlassenen Webshell fragt ("" = nein).
func sensorWebshell(path string) string {
	if m := sensorWebshellRe.FindStringSubmatch(strings.ToLower(path)); m != nil {
		return m[1]
	}
	return ""
}

// sensorWebshellReply: leere Erfolgsantwort – der Bot haelt die Shell fuer vorhanden und schickt seine Befehle, die
// wie jede Anfrage erfasst werden. Auf Befehle kommt immer dieselbe leere Antwort.
func sensorWebshellReply(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	sensorHTTPWrite(w, http.StatusOK, "text/html; charset=UTF-8", "")
}

// --- offener KI-Server (Koeder "ollama", Port 11434) ---

// sensorOllamaRun: Aufrufe, die ein Modell laden, veraendern oder rechnen lassen (Ollama-API und OpenAI-kompatibel).
var sensorOllamaRun = []string{"/api/generate", "/api/chat", "/api/pull", "/api/push", "/api/create", "/api/copy", "/api/delete",
	"/api/embed", "/api/embeddings", "/api/blobs/", "/v1/chat/completions", "/v1/completions", "/v1/embeddings", "/v1/responses"}

// sensorOllamaCall liefert den Endpunkt, wenn die Anfrage den KI-Server benutzen will ("" = nur lesen oder anderes).
func sensorOllamaCall(r *http.Request) string {
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return ""
	}
	p := strings.ToLower(r.URL.Path)
	for _, x := range sensorOllamaRun {
		if p == x || (strings.HasSuffix(x, "/") && strings.HasPrefix(p, x)) {
			return strings.Trim(x, "/")
		}
	}
	return ""
}

// sensorOllama antwortet wie ein offener Ollama-Server mit einem Modell: Lese-Endpunkte mit kleinen JSON-Antworten,
// jede Benutzung (run != "") mit einem Fehler im Format der API. Es wird nichts erzeugt und nichts geladen.
func sensorOllama(w http.ResponseWriter, r *http.Request, run string) {
	const ct = "application/json; charset=utf-8"
	h := w.Header()
	h.Del("Server") // Ollama nennt keinen Server
	h.Del("X-Powered-By")
	p := strings.ToLower(r.URL.Path)
	switch {
	case run == "api/pull" || run == "api/push":
		sensorHTTPWrite(w, http.StatusInternalServerError, ct, `{"error":"pull model manifest: file does not exist"}`)
	case strings.HasPrefix(run, "v1/"):
		sensorHTTPWrite(w, http.StatusInternalServerError, ct,
			`{"error":{"message":"llama runner process has terminated: signal: killed","type":"api_error","param":null,"code":null}}`)
	case run != "":
		sensorHTTPWrite(w, http.StatusInternalServerError, ct, `{"error":"llama runner process has terminated: signal: killed"}`)
	case p == "/":
		sensorHTTPWrite(w, http.StatusOK, "text/plain; charset=utf-8", "Ollama is running")
	case p == "/api/version":
		sensorHTTPWrite(w, http.StatusOK, ct, `{"version":"0.5.7"}`)
	case p == "/api/tags":
		d := sensorStableHex("ollama-llama3.2", 64)
		sensorHTTPWrite(w, http.StatusOK, ct, `{"models":[{"name":"llama3.2:latest","model":"llama3.2:latest","modified_at":"2025-02-11T09:14:36.118402031Z",`+
			`"size":2019393189,"digest":"`+d+`","details":{"parent_model":"","format":"gguf","family":"llama","families":["llama"],`+
			`"parameter_size":"3.2B","quantization_level":"Q4_K_M"}}]}`)
	case p == "/api/ps":
		sensorHTTPWrite(w, http.StatusOK, ct, `{"models":[]}`)
	case p == "/v1/models":
		sensorHTTPWrite(w, http.StatusOK, ct, `{"object":"list","data":[{"id":"llama3.2:latest","object":"model","created":1739265276,"owned_by":"library"}]}`)
	default:
		sensorHTTPWrite(w, http.StatusNotFound, "text/plain", "404 page not found")
	}
}
