package filter

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// #340: ganze TLDs nur in ausdruecklicher Schreibweise, $denyallow (auch uBlock $doc,domain=~) und $important.
func TestParseTLDAndModifiers(t *testing.T) {
	tests := []struct {
		in        string
		want      string
		kind      ruleKind
		important bool
		deny      []string
	}{
		{in: "||zip^", want: "zip", kind: ruleWildcard},
		{in: "||*.zip^", want: "zip", kind: ruleWildcard},
		{in: "|*.zip^", want: "zip", kind: ruleWildcard},
		{in: "*.zip", want: "zip", kind: ruleWildcard},
		{in: "*.ZIP", want: "zip", kind: ruleWildcard},
		{in: "||xn--80asehdb^", want: "xn--80asehdb", kind: ruleWildcard},
		{in: "||*.онлайн^", want: "xn--80asehdb", kind: ruleWildcard},
		{in: "@@||zip^", want: "zip", kind: ruleAllow},
		// ein einzelnes Wort sperrt nie eine ganze TLD
		{in: "zip", kind: ruleNone},
		{in: "zip^", kind: ruleNone},
		{in: "|zip^", kind: ruleNone},
		{in: "@@|zip^", kind: ruleNone},
		{in: "0.0.0.0 zip", kind: ruleNone},
		{in: "||1234^", kind: ruleNone},
		{in: "||z^", kind: ruleNone},
		{in: "||zip-^", kind: ruleNone},
		{in: "||-zip^", kind: ruleNone},
		// $denyallow und uBlock $doc,domain=~
		{in: "||*.store^$denyallow=immich.store|Shopware.store", want: "store", kind: ruleWildcard, deny: []string{"immich.store", "shopware.store"}},
		{in: "||store^$doc,domain=~immich.store|~peugeot.store", want: "store", kind: ruleWildcard, deny: []string{"immich.store", "peugeot.store"}},
		{in: "||actor^$doc", want: "actor", kind: ruleWildcard},
		{in: "||bad.example^$all", want: "bad.example", kind: ruleWildcard},
		{in: "||store^$domain=~immich.store", kind: ruleNone},           // domain= ohne $doc: Bedingung der Seite
		{in: "||store^$doc,domain=immich.store", kind: ruleNone},        // positive Seite: Bedingung
		{in: "||store^$denyallow=immich.store|kaputt!", kind: ruleNone}, // ungueltige Ausnahme: Regel faellt weg
		{in: "||store^$denyallow=store2", kind: ruleNone},               // Ausnahme ohne Punkt
		{in: "@@||x.example^$denyallow=a.x.example", kind: ruleNone},    // $denyallow nur an Sperren
		{in: "|x.example^$denyallow=a.x.example", kind: ruleNone},
		{in: "||zip^$third-party", kind: ruleNone},
		{in: "||bad.example^$doc,to=x.example", kind: ruleNone},
		// $important
		{in: "||ads.example^$important", want: "ads.example", kind: ruleWildcard, important: true},
		{in: "@@||ok.example^$important", want: "ok.example", kind: ruleAllow, important: true},
		{in: "||*.zip^$important,denyallow=a.zip", want: "zip", kind: ruleWildcard, important: true, deny: []string{"a.zip"}},
	}
	for _, tt := range tests {
		p := parseRule(tt.in)
		if p.domain != tt.want || p.kind != tt.kind || p.important != tt.important || !slices.Equal(p.denyallow, tt.deny) {
			t.Errorf("parseRule(%q) = %+v; want %q %d important=%v deny=%v", tt.in, p, tt.want, tt.kind, tt.important, tt.deny)
		}
	}
}

func TestMatcherTLDDenyallow(t *testing.T) {
	m := newMatcher([]string{"tlds", "malware"})
	m.load(0, strings.NewReader("||*.zip^\n||*.store^$denyallow=immich.store|shopware.store\n"))
	m.load(1, strings.NewReader("||immich.store^\n"))
	tests := []struct {
		name string
		mask uint64
		want bool
		why  string
	}{
		{"nic.zip", AllLists, true, "tlds"},
		{"zip", AllLists, true, "tlds"},
		{"example.com", AllLists, false, ""},
		{"zip.example.com", AllLists, false, ""},
		{"other.store", AllLists, true, "tlds"},
		{"shopware.store", AllLists, false, ""},
		{"cdn.shopware.store", AllLists, false, ""},
		{"immich.store", 1 << 0, false, ""},           // nur die TLD-Liste: Ausnahme gilt
		{"immich.store", AllLists, true, "malware"},   // eine andere Liste sperrt den Namen weiter
		{"x.immich.store", AllLists, true, "malware"}, // samt Subdomains
		{"notimmich.store", 1 << 0, true, "tlds"},
	}
	for _, tt := range tests {
		if got, why := m.MatchMask(tt.name, tt.mask); got != tt.want || why != tt.why {
			t.Errorf("MatchMask(%s, %b) = %v %q, want %v %q", tt.name, tt.mask, got, why, tt.want, tt.why)
		}
	}
	// Suche "In welcher Liste": die TLD-Liste nimmt immich.store aus
	if mask, _ := m.Lists("immich.store"); mask != 1<<1 {
		t.Errorf("Lists(immich.store) = %b, want only malware", mask)
	}
	if mask, _ := m.Lists("x.zip"); mask != 1<<0 {
		t.Errorf("Lists(x.zip) = %b", mask)
	}

	// dieselbe Sperre in einer Liste auch ohne Ausnahme: sie gilt fuer alle Namen (wie AdGuard Home)
	for _, text := range []string{"||*.store^\n||*.store^$denyallow=immich.store\n", "||*.store^$denyallow=immich.store\n||*.store^\n"} {
		m2 := newMatcher([]string{"a"})
		m2.load(0, strings.NewReader(text))
		if ok, _ := m2.Match("immich.store"); !ok {
			t.Errorf("plain rule next to $denyallow must block: %q", text)
		}
	}
}

// $important: eine wichtige Sperre schlaegt Ausnahmen (@@) der Listen, eine wichtige Ausnahme schlaegt alles; ohne
// $important gewinnt wie bisher die Ausnahme. Geraetegruppen ohne die wichtige Liste: die Ausnahme gilt.
func TestMatcherImportant(t *testing.T) {
	m := newMatcher([]string{"a", "b", "c"})
	m.load(0, strings.NewReader("||imp.example^$important\n||norm.example^\n||both.example^$important\n|exact.example^$important\n"))
	m.load(1, strings.NewReader("@@||imp.example^\n@@||norm.example^\n@@|exact.example^\n"))
	m.load(2, strings.NewReader("@@||both.example^$important\n"))
	tests := []struct {
		name string
		mask uint64
		want bool
	}{
		{"imp.example", AllLists, true},
		{"x.imp.example", AllLists, true},
		{"imp.example", 1 << 1, false},
		{"norm.example", AllLists, false},
		{"both.example", AllLists, false},
		{"exact.example", AllLists, true},
	}
	for _, tt := range tests {
		if got, _ := m.MatchMask(tt.name, tt.mask); got != tt.want {
			t.Errorf("MatchMask(%s, %b) = %v, want %v", tt.name, tt.mask, got, tt.want)
		}
	}
	plain := newMatcher([]string{"a"})
	plain.load(0, strings.NewReader("||x.example^\n"))
	if plain.imp != nil || plain.deny != nil {
		t.Error("lists without $important/$denyallow must not allocate extra maps")
	}
	// Freigabe-Listen kennen keinen Vorrang
	rel := newMatcher([]string{"r"})
	rel.loadAs(0, strings.NewReader("@@||x.example^$important\n||y.example^$important\n"), true)
	if rel.imp != nil {
		t.Error("release lists must ignore $important")
	}
	if ok, _ := rel.Match("a.x.example"); !ok {
		t.Error("release list entry missing")
	}
}

// Eigene Regeln: ganze TLD nur mit ||zip^ / ||*.zip^ / *.zip; $denyallow mit eigenem Hinweis. Die Datei, das
// Textfeld und Cluster/Sicherung (EntryText) lesen eine TLD als ||zip^ zurueck.
func TestOwnRulesTLD(t *testing.T) {
	for in, want := range map[string]string{"||zip^": "zip", "||*.zip^": "zip", "*.zip": "zip", "|*.zip^": "zip", "@@||zip^": "zip", "||zip^$important": "zip"} {
		if r, _, err := ParseRule(in); err != nil || r.Domain != want {
			t.Errorf("ParseRule(%q) = %+v %v", in, r, err)
		}
	}
	for _, in := range []string{"zip", "zip^", "0.0.0.0 zip", "0.0.0.0 *.zip"} {
		if _, _, err := ParseRule(in); !errors.Is(err, ErrInvalidDomain) {
			t.Errorf("ParseRule(%q) err = %v, want ErrInvalidDomain", in, err)
		}
	}
	for _, in := range []string{"||*.store^$denyallow=immich.store", "||store^$doc,domain=~immich.store"} {
		if _, _, err := ParseRule(in); !errors.Is(err, ErrRuleDenyallow) {
			t.Errorf("ParseRule(%q) err = %v, want ErrRuleDenyallow", in, err)
		}
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "denylist.txt")
	deny, _ := LoadDenylist(path)
	allow, _ := LoadAllowlist(filepath.Join(dir, "allowlist.txt"))
	res, err := ReplaceRules(allow, deny, []string{"||zip^", "*.top", "@@||ok.zip^", "zip", "||*.store^$denyallow=a.store"})
	if err != nil || res.Deny != 2 || res.Allow != 1 || len(res.Invalid) != 2 || res.Denyallow != 1 {
		t.Fatalf("ReplaceRules = %+v %v", res, err)
	}
	if text := RulesText(allow, deny); text != "||top^\n||zip^\n@@||ok.zip^" {
		t.Errorf("RulesText = %q", text)
	}
	if deny.Text() != "||top^\n||zip^" {
		t.Errorf("Text = %q", deny.Text())
	}
	again, err := LoadDenylist(path)
	if err != nil || again.Len() != 2 {
		t.Fatalf("reload: %d %v", again.Len(), err)
	}
	if d, ok := again.Match("nic.zip"); !ok || d != "zip" {
		t.Errorf("reloaded Match(nic.zip) = %q %v", d, ok)
	}
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), "||zip^\t") {
		t.Errorf("file must store a TLD as ||zip^: %q", raw)
	}
	// Cluster/Sicherung: Add nimmt EntryText an, Remove beide Formen
	if d, err := deny.Add(EntryText("xyz")); err != nil || d != "xyz" {
		t.Errorf("Add(EntryText) = %q %v", d, err)
	}
	if EntryText("ads.example") != "ads.example" {
		t.Error("EntryText must keep domains")
	}
	if err := deny.Remove("zip"); err != nil {
		t.Fatal(err)
	}
	if err := deny.Remove("||top^"); err != nil {
		t.Fatal(err)
	}
	if deny.Len() != 1 {
		t.Errorf("after remove: %v", deny.domains())
	}
	if _, err := deny.Add("zip"); !errors.Is(err, ErrInvalidDomain) {
		t.Errorf("Add(zip) err = %v", err)
	}
}

// Speicher und Tempo: eine reine Domain-Liste aendert sich nicht (keine Zusatz-Maps), Abfragen ohne $denyallow und
// $important nehmen den bisherigen Weg.
func BenchmarkMatchTLDList(b *testing.B) {
	m := newMatcher([]string{"tlds", "big"})
	var sb strings.Builder
	for _, tld := range []string{"zip", "top", "xyz", "store", "click", "link", "work", "rest"} {
		sb.WriteString("||*." + tld + "^$denyallow=a." + tld + "|b." + tld + "\n")
	}
	m.load(0, strings.NewReader(sb.String()))
	m.load(1, strings.NewReader("||ads.example.com^\n"))
	b.ReportAllocs()
	for b.Loop() {
		m.Match("some.deep.subdomain.of.a.normal-site.de")
		m.Match("x.a.store")
	}
}
