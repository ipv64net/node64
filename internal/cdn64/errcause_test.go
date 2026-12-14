package cdn64

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Fehlerseite mit Ursache: Weg der Anfrage mit und ohne CDN64, Dienst als Fehlerstelle, Erklaerung fuer Besucher und
// Betreiber, beide Sprachen, nichts von aussen geladen, Name maskiert.
func TestCausePage(t *testing.T) {
	way := func(body string) string { // Zustand je Station, in Reihenfolge
		var out []string
		for _, part := range strings.Split(body, `<li class="`)[1:] {
			state, rest, _ := strings.Cut(part, `"`)
			_, name, _ := strings.Cut(rest, "<b>")
			name, _, _ = strings.Cut(name, "</b>")
			out = append(out, name+"="+state)
		}
		return strings.Join(out, " ")
	}
	body := causeHTML(true, http.StatusBadGateway, "shop.example", true)
	if got := way(body); got != "Du=ok CDN64=ok Node64=ok Dienst=err" {
		t.Fatalf("weg ueber das CDN: %q", got)
	}
	for _, want := range []string{`lang="de"`, "502", "Gerade nicht erreichbar", "Nicht erreichbar", "Am CDN liegt es nicht", "Als Besucher:", "Als Betreiber dieser Adresse:", "Proxy-Hosts", "shop.example", "PROXY64 · Node64"} {
		if !strings.Contains(body, want) {
			t.Errorf("seite ohne %q", want)
		}
	}
	body = causeHTML(true, http.StatusBadGateway, "shop.example", false)
	if got := way(body); got != "Du=ok Node64=ok Dienst=err" || strings.Contains(body, "CDN") {
		t.Fatalf("weg ohne CDN: %q", got)
	}
	body = causeHTML(false, http.StatusServiceUnavailable, "<x>", true)
	for _, want := range []string{`lang="en"`, "503", "Temporarily unavailable", "Busy", "Concurrent per target", "As a visitor:", "&lt;x&gt;"} {
		if !strings.Contains(body, want) {
			t.Errorf("503 englisch ohne %q", want)
		}
	}
	if strings.Contains(body, "<x>") || strings.Contains(body, "<script") || strings.Contains(body, "<link") || strings.Contains(body, "src=") || strings.Contains(body, "url(") {
		t.Fatal("seite maskiert den namen nicht oder laedt fremde quellen")
	}

	// hostPage: ohne eigene Seite das Schaubild (502/503), mit eigener Seite diese; andere Status bleiben neutral
	r := httptest.NewRequest(http.MethodGet, "http://shop.example/", nil)
	r.Header.Set("Accept-Language", "de-DE,de;q=0.9")
	w := httptest.NewRecorder()
	hostPage(w, r, nil, http.StatusBadGateway)
	if b := w.Body.String(); w.Code != 502 || !strings.Contains(b, `class="way"`) || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get(keepPage) != "" {
		t.Fatalf("hostPage 502: %d %v %s", w.Code, w.Header(), b)
	}
	w = httptest.NewRecorder()
	hostPage(w, r, &Advanced{ErrorHTML: "<h1>{{STATUS}}</h1>"}, http.StatusBadGateway)
	if b := w.Body.String(); b != "<h1>502</h1>" || w.Header().Get(keepPage) != "off" {
		t.Fatalf("eigene seite: %q", b)
	}
	w = httptest.NewRecorder()
	hostPage(w, r, nil, http.StatusRequestEntityTooLarge)
	if b := w.Body.String(); w.Code != 413 || strings.Contains(b, `class="way"`) {
		t.Fatalf("413 bleibt neutral: %s", b)
	}
	w = httptest.NewRecorder()
	hostPage(w, httptest.NewRequest(http.MethodHead, "http://shop.example/", nil), nil, http.StatusServiceUnavailable)
	if w.Code != 503 || w.Body.Len() != 0 {
		t.Fatalf("head: %d %q", w.Code, w.Body.String())
	}
}
