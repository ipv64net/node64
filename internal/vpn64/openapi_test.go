package vpn64

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/ipv64net/node64/internal/module"
)

// Die lokale API von VPN64 steht in der OpenAPI-Beschreibung des Kerns (Tag "VPN64", Pfade ohne /api). Der Test
// gleicht die registrierten Routen mit den beschriebenen ab: jede Route beschrieben, nichts beschrieben, was es nicht
// gibt, alle Verweise zeigen auf vorhandene Schemas.

const openAPIPath = "../web/static/openapi.json"

var (
	reAPIRoute = regexp.MustCompile(`"((?:GET|POST|PUT|DELETE|PATCH) /api/vpn64(?:/[^"]*)?)"`)
	rePathVar  = regexp.MustCompile(`\{([A-Za-z0-9_]+)\}`)
)

func TestOpenAPIVPN64(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	registered := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range reAPIRoute.FindAllStringSubmatch(string(b), -1) {
			registered[m[1]] = true
		}
	}
	if len(registered) < 26 {
		t.Fatalf("nur %d Routen in den Quelltexten gefunden - Muster passt nicht mehr?", len(registered))
	}
	pass := func(h http.Handler) http.Handler { return h }
	mux := http.NewServeMux()
	(&Module{}).apiRoutes(mux, module.Guards{Enabled: pass, Auth: pass})
	pattern := func(method, path string) string {
		_, pat := mux.Handler(httptest.NewRequest(method, rePathVar.ReplaceAllString(path, "abcdefgh12"), nil))
		return pat
	}
	for r := range registered { // Gegenprobe: jedes gefundene Muster ist genau so registriert
		method, path, _ := strings.Cut(r, " ")
		if got := pattern(method, path); got != r {
			t.Errorf("Route %q: der Mux waehlt %q", r, got)
		}
	}

	b, err := os.ReadFile(openAPIPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Tags       []map[string]any                      `json:"tags"`
		Paths      map[string]map[string]json.RawMessage `json:"paths"`
		Components struct {
			Schemas map[string]json.RawMessage `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("openapi.json ist kein gueltiges JSON: %v", err)
	}
	reRef := regexp.MustCompile(`"\$ref":\s*"#/components/schemas/([^"]+)"`)
	refs := func(where string, raw []byte) {
		for _, m := range reRef.FindAllSubmatch(raw, -1) {
			if _, ok := doc.Components.Schemas[string(m[1])]; !ok {
				t.Errorf("%s: Verweis auf unbekanntes Schema %q", where, m[1])
			}
		}
	}
	documented := map[string]bool{}
	for path, item := range doc.Paths {
		if !strings.HasPrefix(path, "/vpn64/") {
			continue
		}
		for method, raw := range item {
			route := strings.ToUpper(method) + " /api" + path
			documented[route] = true
			refs(route, raw)
			var op struct {
				Tags       []string         `json:"tags"`
				Summary    string           `json:"summary"`
				Parameters []map[string]any `json:"parameters"`
				Responses  map[string]any   `json:"responses"`
			}
			if err := json.Unmarshal(raw, &op); err != nil {
				t.Errorf("%s: %v", route, err)
				continue
			}
			if len(op.Tags) == 0 || op.Tags[0] != "VPN64" || op.Summary == "" || len(op.Responses) == 0 {
				t.Errorf("%s: Tag VPN64, summary bzw. responses fehlen", route)
			}
			for _, m := range rePathVar.FindAllStringSubmatch(path, -1) { // jeder Platzhalter im Pfad ist beschrieben
				found := false
				for _, p := range op.Parameters {
					if p["in"] == "path" && p["name"] == m[1] {
						found = true
					}
				}
				if !found {
					t.Errorf("%s: Pfad-Parameter %q nicht beschrieben", route, m[1])
				}
			}
			if !registered[route] {
				t.Errorf("%s steht in openapi.json, ist aber nicht registriert", route)
			}
		}
	}
	var missing []string
	for r := range registered {
		if !documented[r] {
			missing = append(missing, r)
		}
	}
	sort.Strings(missing)
	for _, r := range missing {
		t.Errorf("Route %s fehlt in openapi.json (Tag VPN64, Pfad ohne /api)", r)
	}
	n, hasTag := 0, false
	for name, raw := range doc.Components.Schemas {
		if strings.HasPrefix(name, "VPN64") {
			n++
			refs("Schema "+name, raw)
		}
	}
	for _, tg := range doc.Tags {
		hasTag = hasTag || tg["name"] == "VPN64"
	}
	if n == 0 || !hasTag {
		t.Error("Tag VPN64 bzw. die Schemas fehlen in openapi.json")
	}
}
