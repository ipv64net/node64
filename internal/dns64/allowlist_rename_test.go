package dns64

import (
	"context"
	"html/template"
	"strings"
	"testing"
)

// Freigabe-Listen umbenennen (Forum 4974): API mit allow (Formular: allow=1); ohne allow bleibt eine Freigabe-Liste
// unangetastet (404), die Seite zeigt "eigene" und den Stift.
func TestAllowListRename(t *testing.T) {
	m, _ := testModule(t)
	mux := listsMux(m)
	const u = "https://allow.example/ok.txt"
	if w := apiDo(mux, "POST", "/api/dns64/allowlists", `{"name":"Alt","url":"`+u+`"}`); w.Code != 201 {
		t.Fatalf("add: %d %s", w.Code, w.Body)
	}
	name := func() string {
		for _, l := range m.loadConfig(context.Background()).AllowLst {
			if l.URL == u {
				return l.Name
			}
		}
		return "?"
	}
	if w := apiDo(mux, "PUT", "/api/dns64/lists", `{"url":"`+u+`","name":"Neu"}`); w.Code != 404 || name() != "Alt" {
		t.Fatalf("rename without allow: %d %s (%q)", w.Code, w.Body, name())
	}
	if w := apiDo(mux, "PUT", "/api/dns64/lists", `{"url":"`+u+`","name":" Fehl \n alarme ","allow":true}`); w.Code != 200 || !strings.Contains(w.Body.String(), `"name":"Fehl alarme"`) || name() != "Fehl alarme" {
		t.Fatalf("rename allow list: %d %s (%q)", w.Code, w.Body, name())
	}
	if w := apiDo(mux, "PUT", "/api/dns64/lists", `{"url":"https://nicht.example/da.txt","name":"x","allow":true}`); w.Code != 404 {
		t.Fatalf("unknown allow list: %d %s", w.Code, w.Body)
	}

	// Formular (Stift auf der Seite) wie die API
	if _, now, err := m.renameList(context.Background(), u, "Per Formular", true); err != nil || now != "Per Formular" || name() != "Per Formular" {
		t.Fatalf("renameList: %q %v (%q)", now, err, name())
	}

	tpl, err := template.New("lists").ParseFS(templateFS, "templates/pages/lists.html")
	if err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	v := listsView{tview{CSRF: "c", Data: pageData{Running: true, Cfg: m.loadConfig(context.Background())}}}
	if err := tpl.ExecuteTemplate(&sb, "content", v); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sb.String(), `data-rename-list="`+u+`" data-allow="1" data-name="Per Formular"`) {
		t.Error("allow list row without rename button")
	}
}
