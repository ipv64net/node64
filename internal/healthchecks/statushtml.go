package healthchecks

import (
	"bytes"
	"embed"
	"encoding/xml"
	"fmt"
	"html"
	"html/template"
	"io"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Statusseiten: HTML der oeffentlichen Seite (eigenstaendig, ohne die Oberflaeche der Node), Badges.
// Vorlage und Assets liegen in statuspublic/ und werden mit Nonce eingebettet (keine externen Ressourcen).

// statusRenderOpts steuert die Ausgabe der oeffentlichen Seite.
type statusRenderOpts struct {
	Base          string                               // URL-Praefix der Seite: "/status/<slug>" (Node-Port) oder "" (eigene Domain)
	Lang          string                               // de | en
	Nonce         string                               // CSP-Nonce fuer das eingebettete <style>/<script>
	NoIndex       bool                                 // <meta name="robots" content="noindex">
	NeedPassword  bool                                 // statt der Seite das Passwortformular zeigen
	PasswordWrong bool                                 // Hinweis "Passwort falsch"
	Preview       bool                                 // Vorschau in der Verwaltung (Banner "Vorschau")
	T             func(key string, args ...any) string // Uebersetzung (hc.status.pub.*, hc.reasons.*)
}

//go:embed statuspublic
var stPublicFS embed.FS

var (
	stTpl = template.Must(template.New("page.html").ParseFS(stPublicFS, "statuspublic/page.html"))
	stCSS = template.CSS(stAsset("statuspublic/style.css", true))
	stJS  = template.JS(stAsset("statuspublic/app.js", false))
	// Node64-Logo fuer "Bereitgestellt mit" (Schrift in currentColor, passt sich hell/dunkel an)
	stLogo = template.HTML(strings.TrimSpace(stAsset("statuspublic/logo.svg", true)))
	// Favicon-Rueckfall: nur die orange "64"-Marke, quadratisch
	stFavicon = []byte(strings.TrimSpace(stAsset("statuspublic/favicon.svg", true)))
)

// stAsset liest eine eingebettete Datei und entfernt Einrueckung und Kommentarzeilen (CSS: auch Zeilenumbrueche).
func stAsset(name string, css bool) string {
	b, err := stPublicFS.ReadFile(name)
	if err != nil {
		panic(err)
	}
	var out []string
	for _, l := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "//") || (css && strings.HasPrefix(l, "/*") && strings.HasSuffix(l, "*/")) {
			continue
		}
		out = append(out, l)
	}
	if css {
		return strings.Join(out, "")
	}
	return strings.Join(out, "\n")
}

// Grenzen, damit die Seite bei sehr vielen Checks schlank bleibt.
const (
	stMaxProblems  = 12  // Liste "Betroffen" unter dem Banner
	stMaxIncidents = 100 // Verlauf unten
	stOpenAllMax   = 40  // bis zu so vielen Eintraegen sind auch ungestoerte Gruppen aufgeklappt
)

// stPage sind die aufbereiteten Daten fuer page.html.
type stPage struct {
	o             statusRenderOpts
	Lang          string
	Nonce         string
	Base          string
	Title         string
	HTMLClass     string
	Scheme        string
	Layout        string
	Ordered       bool // eigene Gliederung: Reihenfolge der Seite, keine Sortierung nach Zustand (#131)
	NoIndex       bool
	Preview       bool
	NeedPassword  bool
	PasswordWrong bool
	CSS           template.CSS
	JS            template.JS
	JSL           map[string]any
	Desc          template.HTML
	Footer        template.HTML
	Overall       string
	OverallText   string
	Generated     time.Time
	Problems      []stRef
	ProblemMore   int
	Active        []stMaint
	Planned       []stMaint
	OpenNotices   []stNotice
	OldNotices    []stNotice
	Groups        []stGroup
	Incidents     []stIncid
	IncMore       int
	PoweredBy     bool
	ShowUptime    bool
	Logo          template.HTML
	OwnLogo       string // eigenes Logo (Pfad relativ zur Seite), "" = keins
}

type stRef struct {
	ID        int64
	Label     string
	State     string
	StateText string
}

type stGroup struct {
	Section     string // Ueberschrift des Abschnitts vor dieser Gruppe ("" = keine; nur wenn es beide Abschnitte gibt)
	Name        string
	Overall     string
	OverallText string
	Key         string
	Open        bool
	Heading     bool // false: einzelne Gruppe ohne Namen (keine Ueberschrift)
	Divider     bool // Trennlinie davor (eigene Gliederung)
	Counts      string
	Items       []stItem
}

type stItem struct {
	ID        int64
	Label     string
	State     string
	StateText string
	Problem   bool
	Uptime    string
	Bars      template.HTML
	BarsLabel string
	FirstDay  string
	FirstHour string // Stundenbalken (Zeitraum 24 h): erste Stunde (statusHourLabel) in der Zeitzone der Node
	NoData    string // title fuer "–" (keine Daten)

	// Ansicht "Kacheln mit Details": Werte und Verlauf (Monitor64)
	Meters   []stMeter
	Spark    template.HTML
	SparkCap string
	SparkMax string
}

// stMeter ist ein Wert in einer Kachel mit Details (Balken nur bei Prozent).
type stMeter struct {
	Label string
	Text  string
	State string       // ok | warn | crit
	Width template.CSS // Breite des Balkens ("" = kein Balken)
}

type stMaint struct {
	Title      string
	Start, End time.Time
	Items      string
}

type stNotice struct {
	P         *stPage
	Title     string
	Level     string
	LevelText string
	Done      bool
	DoneText  string
	Resolved  time.Time
	Updates   []stUpdate
}

type stUpdate struct {
	Time time.Time
	Text template.HTML
}

type stIncid struct {
	Item    string
	Start   time.Time
	Dur     string
	Running bool
	Reason  string
}

// T uebersetzt (ohne Uebersetzer kommt der Schluessel zurueck).
func (p *stPage) T(key string, args ...any) string {
	if p.o.T == nil {
		return key
	}
	return p.o.T(key, args...)
}

// ISO liefert die Zeit fuer <time datetime> (der Browser formatiert lokal).
func (p *stPage) ISO(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339)
}

// When ist die Anzeige ohne JS (Zeitzone der Node).
func (p *stPage) When(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	if p.Lang == "de" {
		return t.Format("02.01.2006 15:04")
	}
	return t.Format("2006-01-02 15:04")
}

// Clock ist die Uhrzeit ohne JS.
func (p *stPage) Clock(t time.Time) string {
	if t.IsZero() {
		return "–"
	}
	return t.Format("15:04")
}

// pct formatiert eine Verfuegbarkeit (abgerundet auf 2 Stellen, damit 99,999 nie als 100 erscheint).
func (p *stPage) pct(x float64) string {
	if x < 0 || math.IsNaN(x) {
		return "–"
	}
	var s string
	if x >= 100 {
		s = "100"
	} else {
		s = strconv.FormatFloat(math.Floor(x*100)/100, 'f', 2, 64)
	}
	if p.Lang == "de" {
		return strings.Replace(s, ".", ",", 1) + " %"
	}
	return s + "%"
}

// dur formatiert eine Dauer grob (min, h, Tage).
func (p *stPage) dur(d time.Duration) string {
	m := int(d.Round(time.Minute) / time.Minute)
	if m < 1 {
		m = 1
	}
	switch {
	case m < 60:
		return p.T("hc.status.pub.dur.m", "m", m)
	case m < 1440:
		return p.T("hc.status.pub.dur.h", "h", m/60, "m", m%60)
	}
	return p.T("hc.status.pub.dur.d", "d", m/1440, "h", (m%1440)/60)
}

// reason uebersetzt einen allgemeinen Grund ("timeout" oder "hc.reasons.timeout"); bereits uebersetzte Texte bleiben.
func (p *stPage) reason(r string) string {
	r = strings.TrimSpace(r)
	if r == "" {
		return ""
	}
	key := r
	if !strings.HasPrefix(key, "hc.reasons.") {
		key = "hc.reasons." + r
	}
	if t := p.T(key); t != key {
		return t
	}
	return r
}

var stColorRe = regexp.MustCompile(`^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$`)

// statusNode64Favicon liefert das Node64-Favicon (SVG, quadratisch) als Rueckfall fuer <Base>/favicon.
func statusNode64Favicon() []byte { return append([]byte(nil), stFavicon...) }

// renderStatusHTML schreibt die ganze Seite (v darf bei NeedPassword nil sein).
func renderStatusHTML(w io.Writer, v *StatusView, o statusRenderOpts) error {
	p := stBuildPage(v, o)
	var buf bytes.Buffer
	buf.Grow(32 << 10)
	if err := stTpl.Execute(&buf, p); err != nil {
		return err
	}
	_, err := w.Write(buf.Bytes())
	return err
}

func stBuildPage(v *StatusView, o statusRenderOpts) *stPage {
	if v == nil {
		v = &StatusView{Overall: "unknown"}
	}
	p := &stPage{o: o, Lang: o.Lang, Nonce: o.Nonce, Base: strings.TrimRight(o.Base, "/"), NoIndex: o.NoIndex,
		Preview: o.Preview, NeedPassword: o.NeedPassword, PasswordWrong: o.PasswordWrong, PoweredBy: v.PoweredBy,
		ShowUptime: v.ShowUptime, Logo: stLogo, OwnLogo: strings.TrimLeft(strings.TrimSpace(v.Logo), "/")}
	if p.Lang != "en" {
		p.Lang = "de"
	}
	p.Title = strings.TrimSpace(v.Title)
	if p.Title == "" {
		p.Title = p.T("hc.status.pub.title")
	}
	p.Layout = v.Layout
	if p.Layout != "tiles" && p.Layout != "details" && p.Layout != "compact" {
		p.Layout = "list"
	}
	p.Scheme = "light dark"
	cls := []string{"l-" + p.Layout}
	switch v.Theme {
	case "light", "dark":
		p.Scheme = v.Theme
		cls = append(cls, "t-"+v.Theme)
	}
	if !v.ShowUptime {
		cls = append(cls, "nu")
	}
	p.HTMLClass = strings.Join(cls, " ")
	css := string(stCSS)
	if stColorRe.MatchString(v.Accent) {
		css += ":root{--ac:" + v.Accent + "}"
	}
	p.CSS = template.CSS(css)
	p.JS = stJS
	if o.NeedPassword {
		return p
	}

	p.Overall = stKnownOverall(v.Overall)
	p.OverallText = p.T("hc.status.pub.overall." + p.Overall)
	p.Generated = v.Generated
	p.Desc = statusMarkdown(v.Description)
	p.Footer = statusMarkdown(v.Footer)

	total := 0
	for _, g := range v.Groups {
		total += len(g.Items)
	}
	p.Ordered = v.Ordered
	inSec := map[string]int{} // Gruppen je Abschnitt (Healthchecks, Monitor64-Systeme)
	for _, g := range v.Groups {
		inSec[g.Section]++
	}
	both := len(inSec) > 1
	seen := map[string]bool{}
	for _, g := range v.Groups {
		sg := p.group(g, total)
		if both && !seen[g.Section] {
			sg.Section = p.T("hc.status.pub.section_checks")
			if g.Section == "systems" {
				sg.Section = p.T("hc.status.pub.section_systems")
			}
		}
		seen[g.Section] = true
		// Ueberschrift immer, ausser bei einer einzigen Gruppe ohne Namen (je Abschnitt); mehrere namenlose heissen "Weitere"
		sg.Heading = strings.TrimSpace(g.Name) != "" || inSec[g.Section] > 1
		if v.Ordered { // eigene Gliederung: Ueberschrift nur, wo eine steht (Kompakt-Ansicht nennt den Rest "Weitere")
			sg.Heading, sg.Divider = strings.TrimSpace(g.Name) != "", g.Divider
		}
		if strings.TrimSpace(sg.Name) == "" && (sg.Heading || v.Ordered) {
			sg.Name = p.T("hc.status.pub.group_other")
		}
		p.Groups = append(p.Groups, sg)
	}
	for _, g := range p.Groups {
		for _, it := range g.Items {
			if !it.Problem {
				continue
			}
			if len(p.Problems) >= stMaxProblems {
				p.ProblemMore++
				continue
			}
			p.Problems = append(p.Problems, stRef{ID: it.ID, Label: it.Label, State: it.State, StateText: it.StateText})
		}
	}

	for _, m := range v.Maintenance {
		sm := stMaint{Title: m.Title, Start: m.Start, End: m.End, Items: strings.Join(m.Items, ", ")}
		if sm.Title == "" {
			sm.Title = p.T("hc.status.pub.maint.title")
		}
		if m.Active {
			p.Active = append(p.Active, sm)
		} else {
			p.Planned = append(p.Planned, sm)
		}
	}
	sort.SliceStable(p.Planned, func(i, j int) bool { return p.Planned[i].Start.Before(p.Planned[j].Start) })

	for _, n := range v.Notices {
		sn := p.notice(n)
		if sn.Done {
			p.OldNotices = append(p.OldNotices, sn)
		} else {
			p.OpenNotices = append(p.OpenNotices, sn)
		}
	}

	inc := append([]StatusViewIncid(nil), v.Incidents...)
	sort.SliceStable(inc, func(i, j int) bool { return inc[i].Start.After(inc[j].Start) })
	for _, x := range inc {
		if len(p.Incidents) >= stMaxIncidents {
			p.IncMore++
			continue
		}
		si := stIncid{Item: x.Item, Start: x.Start, Reason: p.reason(x.Reason)}
		if x.End.IsZero() {
			si.Running = true
			si.Dur = p.T("hc.status.pub.inc.running")
		} else {
			si.Dur = p.dur(x.End.Sub(x.Start))
		}
		p.Incidents = append(p.Incidents, si)
	}

	refresh := v.RefreshSec
	if o.Preview || refresh < 0 {
		refresh = 0
	} else if refresh > 0 && refresh < 10 {
		refresh = 10
	}
	p.JSL = map[string]any{
		"base": p.Base, "refresh": refresh,
		"b": map[string]string{"i": p.T("hc.status.pub.bar.up"), "s": p.T("hc.status.pub.bar.partial"),
			"b": p.T("hc.status.pub.bar.down"), "u": p.T("hc.status.pub.bar.maintenance"), "q": p.T("hc.status.pub.bar.none")},
		"h24": p.T("hc.status.pub.det.h24"), "d7": p.T("hc.status.pub.det.d7"), "d30": p.T("hc.status.pub.det.d30"),
		"lat": p.T("hc.status.pub.det.latency"), "since": p.T("hc.status.pub.det.since"), "hrs": p.T("hc.status.pub.det.hours"),
		"inc": p.T("hc.status.pub.det.incidents"), "noinc": p.T("hc.status.pub.det.noinc"), "run": p.T("hc.status.pub.inc.running"),
		"load": p.T("hc.status.pub.det.loading"), "nodet": p.T("hc.status.pub.det.unavailable"), "stale": p.T("hc.status.pub.stale"), "nodata": p.T("hc.status.pub.nodata"),
		"dm": p.T("hc.status.pub.dur.m", "m", "{m}"), "dh": p.T("hc.status.pub.dur.h", "h", "{h}", "m", "{m}"),
		"dd": p.T("hc.status.pub.dur.d", "d", "{d}", "h", "{h}"),
	}
	return p
}

func stKnownOverall(s string) string {
	switch s {
	case "up", "degraded", "down", "maintenance":
		return s
	}
	return "unknown"
}

// stItemRank: Probleme zuerst (gestoert, eingeschraenkt, Wartung), sonst eigene Reihenfolge.
func stItemRank(state string) int {
	switch state {
	case "down":
		return 0
	case "degraded":
		return 1
	case "maintenance":
		return 2
	}
	return 3
}

var stItemStates = []string{"up", "down", "degraded", "maintenance", "paused", "unknown"}

func (p *stPage) group(g StatusViewGroup, total int) stGroup {
	sg := stGroup{Name: g.Name, Overall: stKnownOverall(g.Overall)}
	sg.OverallText = p.T("hc.status.pub.overall." + sg.Overall)
	items := append([]StatusViewItem(nil), g.Items...)
	if !p.Ordered { // Probleme zuerst; mit eigener Gliederung bleibt die Reihenfolge der Seite
		sort.SliceStable(items, func(i, j int) bool { return stItemRank(items[i].State) < stItemRank(items[j].State) })
	}
	counts := map[string]int{}
	flag := false
	for _, it := range items {
		st := it.State
		if !stValidItemState(st) {
			st = "unknown"
		}
		counts[st]++
		si := stItem{ID: it.ID, Label: it.Label, State: st, StateText: p.T("hc.status.pub.state." + st),
			Problem: st == "down" || st == "degraded"}
		if st != "up" && st != "paused" && st != "unknown" {
			flag = true
		}
		// immer ein Wert (auch "–"), damit Zeilen und Kacheln gleich hoch und die Spalten buendig bleiben
		si.Uptime = p.pct(it.Uptime)
		if it.Uptime < 0 {
			si.NoData = p.T("hc.status.pub.nodata")
		}
		if p.Layout == "details" {
			p.details(&si, it)
		}
		if (p.Layout == "list" || p.Layout == "details") && len(it.Bars) > 0 {
			si.Bars, si.BarsLabel = p.bars(it.Bars)
			if stHourly(it.Bars) {
				si.FirstHour = it.Bars[0].Day
			} else {
				si.FirstDay = it.Bars[0].Day
			}
		}
		sg.Items = append(sg.Items, si)
	}
	var parts []string
	for _, st := range stItemStates {
		if counts[st] > 0 {
			parts = append(parts, p.T("hc.status.pub.count."+st, "count", counts[st]))
		}
	}
	sg.Counts = strings.Join(parts, " · ")
	sg.Key = g.Section + g.Name + "|0" // Abschnitt vorn: gleich benannte Gruppen in beiden Abschnitten
	if flag {
		sg.Key = g.Section + g.Name + "|1"
	}
	sg.Open = flag || total <= stOpenAllMax
	return sg
}

// details setzt Werte und Verlauf einer Kachel mit Details (Monitor64; Beschriftungen kommen fertig aus dem Modul).
func (p *stPage) details(si *stItem, it StatusViewItem) {
	for _, mt := range it.Meters {
		st := mt.State
		if st != "warn" && st != "crit" {
			st = "ok"
		}
		m := stMeter{Label: mt.Label, Text: p.value(mt.Value, mt.Unit), State: st}
		if mt.Unit == "%" {
			m.Width = template.CSS("width:" + strconv.FormatFloat(math.Round(min(max(mt.Value, 0), 100)*10)/10, 'f', -1, 64) + "%")
		}
		si.Meters = append(si.Meters, m)
	}
	if len(it.Spark) < 2 {
		return
	}
	unit, name := "%", "CPU" // Host: CPU-Verlauf; Dienst: Verlauf des ersten Messwerts
	if len(it.Meters) > 0 && it.Meters[0].Name != "cpu" && it.Meters[0].Name != "ram" && it.Meters[0].Name != "disk" {
		unit, name = it.Meters[0].Unit, it.Meters[0].Label
	}
	lo, hi := it.Spark[0], it.Spark[0]
	for _, v := range it.Spark {
		lo, hi = min(lo, v), max(hi, v)
	}
	rg := hi - lo
	if rg == 0 {
		rg = 1
	}
	pts := make([]string, len(it.Spark))
	for i, v := range it.Spark {
		pts[i] = strconv.FormatFloat(float64(i)/float64(len(it.Spark)-1)*100, 'f', 1, 64) + "," + strconv.FormatFloat(26-(v-lo)/rg*24, 'f', 1, 64)
	}
	line := strings.Join(pts, " ")
	// nur Zahlen aus dem Server, keine Eingaben: als HTML sicher
	si.Spark = template.HTML(`<svg class="spk" viewBox="0 0 100 28" preserveAspectRatio="none" aria-hidden="true"><polygon points="0,28 ` + line +
		` 100,28"/><polyline points="` + line + `"/></svg>`)
	si.SparkCap = p.T("hc.status.pub.spark", "name", name)
	si.SparkMax = p.T("hc.status.pub.spark_max", "value", p.value(hi, unit))
}

// value formatiert einen Messwert (Einheiten wie Monitor64).
func (p *stPage) value(v float64, unit string) string {
	num := func(x float64, dec int) string {
		s := strconv.FormatFloat(x, 'f', dec, 64)
		if p.Lang == "de" {
			s = strings.Replace(s, ".", ",", 1)
		}
		return s
	}
	bytes := func(x float64) string {
		units := []string{"B", "KB", "MB", "GB", "TB", "PB"}
		i := 0
		for math.Abs(x) >= 1024 && i < len(units)-1 {
			x /= 1024
			i++
		}
		dec := 0
		if i > 0 && math.Abs(x) < 10 {
			dec = 1
		}
		return num(x, dec) + " " + units[i]
	}
	switch unit {
	case "%":
		return num(v, 0) + " %"
	case "°C":
		return num(v, 1) + " °C"
	case "B":
		return bytes(v)
	case "B/s":
		return bytes(v) + "/s"
	case "Mbit/s":
		if v >= 1000 {
			return num(v/1000, 1) + " Gbit/s"
		}
		if v < 10 {
			return num(v, 1) + " Mbit/s"
		}
		return num(v, 0) + " Mbit/s"
	case "":
		if v == math.Trunc(v) {
			return num(v, 0)
		}
		return num(v, 1)
	}
	return num(v, 1) + " " + unit
}

func stValidItemState(s string) bool {
	for _, x := range stItemStates {
		if x == s {
			return true
		}
	}
	return false
}

// stBarTag: je Zustand ein eigenes kurzes Element (spart Bytes bei vielen Eintraegen x 90 Tagen):
// i = ok, s = teilweise, b = gestoert, u = Wartung, q = keine Daten.
func stBarTag(state string) string {
	switch state {
	case "up":
		return "i"
	case "partial":
		return "s"
	case "down":
		return "b"
	case "maintenance":
		return "u"
	}
	return "q"
}

var stBarTagState = map[string]string{"i": "up", "s": "partial", "b": "down", "u": "maintenance", "q": "none"}

// stHourly: Stundenbalken (Zeitraum 24 h, Day "2006-01-02T15" bzw. "2006-01-02T15:04") statt Tagesbalken.
func stHourly(days []StatusViewDay) bool { return len(days) > 0 && strings.Contains(days[0].Day, "T") }

// bars rendert die Tagesbalken kompakt: Tage ohne Auffaelligkeit ohne title (den setzt das JS beim Darueberfahren),
// auffaellige Tage mit Datum, Verfuegbarkeit und Ausfall-Minuten (auch ohne JS sichtbar). Stundenbalken ohne title
// tragen ihre Beschriftung in data-t (nach einer Zeitumstellung folgen die Ortsstunden nicht mehr lueckenlos).
func (p *stPage) bars(days []StatusViewDay) (template.HTML, string) {
	var b strings.Builder
	b.Grow(len(days) * 8)
	bad := 0
	hourly := stHourly(days)
	for _, d := range days {
		c := stBarTag(d.State)
		if c == "i" && d.DownMins == 0 || c == "q" {
			if hourly {
				b.WriteString("<" + c + ` data-t="` + html.EscapeString(d.Day) + `"></` + c + ">")
			} else {
				b.WriteString("<" + c + "></" + c + ">")
			}
			continue
		}
		if c == "s" || c == "b" {
			bad++
		}
		t := p.day(d.Day) + ": " + p.T("hc.status.pub.bar."+stBarTagState[c])
		if d.Uptime >= 0 {
			t += " · " + p.pct(d.Uptime)
		}
		if d.DownMins > 0 {
			t += " · " + p.T("hc.status.pub.bar.downmin", "dur", p.dur(time.Duration(d.DownMins)*time.Minute))
		}
		b.WriteString("<" + c + ` title="` + html.EscapeString(t) + `"></` + c + ">")
	}
	if hourly {
		return template.HTML(b.String()), p.T("hc.status.pub.bars.aria_h", "hours", len(days), "count", bad)
	}
	return template.HTML(b.String()), p.T("hc.status.pub.bars.aria", "days", len(days), "count", bad)
}

// day formatiert "2006-01-02" (bzw. "2006-01-02T15" oder "2006-01-02T15:04" bei Stundenbalken) fuer die Anzeige.
func (p *stPage) day(s string) string {
	h, err := time.Parse("2006-01-02T15", s)
	if err != nil {
		h, err = time.Parse("2006-01-02T15:04", s)
	}
	if err == nil {
		if p.Lang == "de" {
			return h.Format("02.01. 15:04")
		}
		return h.Format("Jan 2, 15:04")
	}
	t, err := time.Parse("2006-01-02", s)
	if err != nil {
		return s
	}
	if p.Lang == "de" {
		return t.Format("02.01.2006")
	}
	return s
}

func (p *stPage) notice(n StatusNotice) stNotice {
	lv := n.Level
	if lv != "warning" && lv != "danger" {
		lv = "info"
	}
	sn := stNotice{P: p, Title: n.Title, Level: lv, LevelText: p.T("hc.status.pub.level." + lv),
		Done: !n.ResolvedAt.IsZero(), Resolved: n.ResolvedAt, DoneText: p.T("hc.status.pub.notice.resolved")}
	ups := append([]StatusNoticeUpdate(nil), n.Updates...)
	sort.SliceStable(ups, func(i, j int) bool { return ups[i].Time.After(ups[j].Time) })
	for _, u := range ups {
		sn.Updates = append(sn.Updates, stUpdate{Time: u.Time, Text: statusMarkdown(u.Text)})
	}
	return sn
}

// Mini-Markdown (sicher): erst HTML-escapen, dann nur **fett**, *kursiv*, `code`, [Text](http(s)://...),
// Zeilenumbrueche, Absaetze und Listen ("- "). Keine rohen Tags, keine anderen Link-Schemata.
var (
	stMdCodeRe = regexp.MustCompile("`([^`\n]+)`")
	stMdLinkRe = regexp.MustCompile(`\[([^\]\n]+)\]\((https?://[^\s()<>]+)\)`)
	stMdBoldRe = regexp.MustCompile(`\*\*([^*\n]+)\*\*`)
	stMdEmRe   = regexp.MustCompile(`\*([^*\s][^*\n]*)\*`)
	stMdHoldRe = regexp.MustCompile("\x00([0-9]+)\x00")
)

func statusMarkdown(src string) template.HTML {
	src = strings.ReplaceAll(strings.ReplaceAll(src, "\r\n", "\n"), "\x00", "")
	if strings.TrimSpace(src) == "" {
		return ""
	}
	var out strings.Builder
	var para, list []string
	flush := func() {
		if len(para) > 0 {
			out.WriteString("<p>" + strings.Join(para, "<br>") + "</p>")
			para = nil
		}
		if len(list) > 0 {
			out.WriteString("<ul>")
			for _, l := range list {
				out.WriteString("<li>" + l + "</li>")
			}
			out.WriteString("</ul>")
			list = nil
		}
	}
	for _, line := range strings.Split(src, "\n") {
		t := strings.TrimSpace(line)
		switch {
		case t == "":
			flush()
		case strings.HasPrefix(t, "- ") || strings.HasPrefix(t, "* "):
			if len(para) > 0 {
				flush()
			}
			list = append(list, stMdInline(strings.TrimSpace(t[2:])))
		default:
			if len(list) > 0 {
				flush()
			}
			para = append(para, stMdInline(t))
		}
	}
	flush()
	return template.HTML(out.String())
}

func stMdInline(s string) string {
	s = html.EscapeString(s)
	var keep []string
	hold := func(x string) string {
		keep = append(keep, x)
		return "\x00" + strconv.Itoa(len(keep)-1) + "\x00"
	}
	s = stMdCodeRe.ReplaceAllStringFunc(s, func(m string) string { return hold("<code>" + m[1:len(m)-1] + "</code>") })
	s = stMdLinkRe.ReplaceAllStringFunc(s, func(m string) string {
		sm := stMdLinkRe.FindStringSubmatch(m)
		return hold(`<a href="` + sm[2] + `" rel="noopener nofollow">` + sm[1] + `</a>`)
	})
	s = stMdBoldRe.ReplaceAllString(s, "<strong>$1</strong>")
	s = stMdEmRe.ReplaceAllString(s, "<em>$1</em>")
	return stMdHoldRe.ReplaceAllStringFunc(s, func(m string) string {
		i, _ := strconv.Atoi(m[1 : len(m)-1])
		if i < len(keep) {
			return keep[i]
		}
		return ""
	})
}

// Badge-Farben: Namen wie bei shields.io und die Zustaende der Statusseite.
var stBadgeColors = map[string]string{
	"brightgreen": "#4c1", "green": "#97ca00", "yellowgreen": "#a4a61d", "yellow": "#dfb317", "orange": "#fe7d37",
	"red": "#e05d44", "blue": "#007ec6", "grey": "#9f9f9f", "gray": "#9f9f9f", "lightgrey": "#9f9f9f",
	"up": "#4c1", "degraded": "#dfb317", "partial": "#dfb317", "down": "#e05d44", "maintenance": "#007ec6",
	"paused": "#9f9f9f", "unknown": "#9f9f9f",
}

// statusBadgeSVG erzeugt ein Badge im ueblichen Stil (links label, rechts value in color).
func statusBadgeSVG(label, value, color string) []byte {
	c, ok := stBadgeColors[strings.ToLower(strings.TrimSpace(color))]
	if !ok {
		c = "#9f9f9f"
		if stColorRe.MatchString(color) {
			c = color
		}
	}
	label, value = stBadgeCut(label), stBadgeCut(value)
	lw, vw := 0, stBadgeTextWidth(value)+10
	if label != "" {
		lw = stBadgeTextWidth(label) + 10
	}
	w := lw + vw
	el, ev := stBadgeEsc(label), stBadgeEsc(value)
	title := ev
	if label != "" {
		title = el + ": " + ev
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="20" role="img" aria-label="%s"><title>%s</title>`, w, title, title)
	b.WriteString(`<linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/><stop offset="1" stop-opacity=".1"/></linearGradient>`)
	fmt.Fprintf(&b, `<clipPath id="r"><rect width="%d" height="20" rx="3" fill="#fff"/></clipPath><g clip-path="url(#r)">`, w)
	if lw > 0 {
		fmt.Fprintf(&b, `<rect width="%d" height="20" fill="#555"/>`, lw)
	}
	fmt.Fprintf(&b, `<rect x="%d" width="%d" height="20" fill="%s"/><rect width="%d" height="20" fill="url(#s)"/></g>`, lw, vw, c, w)
	b.WriteString(`<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">`)
	if lw > 0 {
		fmt.Fprintf(&b, `<text x="%.1f" y="15" fill="#010101" fill-opacity=".3">%s</text><text x="%.1f" y="14">%s</text>`, float64(lw)/2, el, float64(lw)/2, el)
	}
	vx := float64(lw) + float64(vw)/2
	fmt.Fprintf(&b, `<text x="%.1f" y="15" fill="#010101" fill-opacity=".3">%s</text><text x="%.1f" y="14">%s</text></g></svg>`, vx, ev, vx, ev)
	return b.Bytes()
}

func stBadgeCut(s string) string {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > 60 {
		s = string([]rune(s)[:59]) + "…"
	}
	return s
}

func stBadgeEsc(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// stBadgeTextWidth schaetzt die Breite in Verdana 11 px.
func stBadgeTextWidth(s string) int {
	w := 0.0
	for _, r := range s {
		switch {
		case strings.ContainsRune("iljI.,:;!|'` ", r):
			w += 3.6
		case strings.ContainsRune("frt()-/[]", r):
			w += 4.6
		case strings.ContainsRune("mwMW%@", r):
			w += 10
		case r >= 'A' && r <= 'Z':
			w += 7.6
		case r >= '0' && r <= '9':
			w += 7
		case r < 128:
			w += 6.5
		default:
			w += 7.5
		}
	}
	return int(math.Ceil(w))
}
