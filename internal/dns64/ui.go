package dns64

import (
	"context"
	"embed"
	"errors"
	"io/fs"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ipv64net/node64/internal/dns64/dnsserver"
	"github.com/ipv64net/node64/internal/dns64/filter"
	"github.com/ipv64net/node64/internal/dns64/groups"
	"github.com/ipv64net/node64/internal/dns64/localnet"
	"github.com/ipv64net/node64/internal/dns64/upstream"
	"github.com/ipv64net/node64/internal/module"
)

//go:embed templates
var templateFS embed.FS

// Templates liefert die Seiten des Moduls (module.Templater).
func (m *Module) Templates() fs.FS {
	sub, _ := fs.Sub(templateFS, "templates")
	return sub
}

func (m *Module) uiRoutes(mux *http.ServeMux, g module.Guards) {
	m.g = g
	page := func(h http.HandlerFunc) http.Handler { return g.Enabled(g.Auth(h)) }
	mux.Handle("GET /dns64", page(m.pageTab("overview", "dns64.title")))
	mux.Handle("GET /dns64/log", page(m.pageTab("log", "dns64.log.title")))
	mux.Handle("GET /dns64/top", page(m.pageTab("top", "dns64.top.title"))) // vollstaendige Top-Listen (aus der Uebersicht)
	mux.Handle("GET /dns64/lists", page(m.pageTab("lists", "dns64.lists.title")))
	mux.Handle("GET /dns64/local", page(m.pageTab("local", "dns64.local.title")))
	mux.Handle("GET /dns64/records", page(redirectTo("/dns64/local"))) // alte Adresse
	mux.Handle("GET /dns64/encrypted", page(m.pageTab("encrypted", "dns64.enc.title")))
	mux.Handle("POST /dns64/encrypted", page(m.pageEncryptedSave))
	mux.Handle("GET /dns64/ca.crt", page(m.pageCA))
	mux.Handle("POST /dns64/encrypted/newca", page(m.pageNewCA))
	mux.Handle("GET /dns64/dns64.mobileconfig", page(m.pageProfile))
	mux.Handle("GET /dns64/settings", page(m.pageTab("settings", "dns64.settings.title")))
	mux.Handle("POST /dns64/settings", page(m.pageSettingsSave))
	mux.Handle("POST /dns64/pause", page(m.pagePause))
	mux.Handle("POST /dns64/resume", page(m.pageResume))
	mux.Handle("POST /dns64/upstreams", page(m.pageUpstreamsSave))
	mux.Handle("POST /dns64/upstreams/add", page(m.pageUpstreamAdd))
	mux.Handle("POST /dns64/upstreams/remove", page(m.pageUpstreamRemove))
	mux.Handle("POST /dns64/lists", page(m.pageListsSave))
	mux.Handle("POST /dns64/lists/add", page(m.pageListAdd))
	mux.Handle("POST /dns64/lists/remove", page(m.pageListRemove))
	mux.Handle("POST /dns64/lists/rename", page(m.pageListRename))
	mux.Handle("POST /dns64/allowlist/import", page(m.pageAllowImport))
	m.listUIRoutes(mux, page)
	mux.Handle("POST /dns64/records", page(m.pageRecordAdd))
	mux.Handle("POST /dns64/records/{id}/delete", page(m.pageRecordDelete))
	mux.Handle("POST /dns64/records/{id}/toggle", page(m.pageRecordToggle))
	mux.Handle("POST /dns64/records/{id}/edit", page(m.pageRecordEdit))
	mux.Handle("POST /dns64/records/import", page(m.pageRecordImport))
	mux.Handle("GET /dns64/records/export", page(m.writeExport))
}

// tab ist ein Reiter der Modulseiten.
type tab struct {
	Key, Path, TitleKey, Icon string
	Active                    bool
}

type pageData struct {
	Tabs    []tab
	Running bool
	Err     string // DNS-Dienst laeuft nicht: Grund
	Listen  string
	Started time.Time
	Router  string
	Source  string // config | auto
	MDNS    localnet.MDNSStatus
	Domains []string // vom Router gelernte Endungen
	JS      map[string]any
	Cfg     config
	Hours   []int
	Records []Record
	IPAM    bool                     // IPAM64 laeuft: Eintraege aus IPAM64 nur dort aendern
	Fwds    []forwardView            // Seite Weiterleitungen
	Rws     []Rewrite                // Seite Weiterleitungen: Umschreiben
	Zones   []Zone                   // Seite Lokaler DNS: Zonen
	DNames  []deviceName             // Seite Lokaler DNS: Geraetenamen der Zonen
	Sel     string                   // Seite Lokaler DNS: gewaehlte Zone ("*" = alle, "-" = ohne Zone)
	SelZone *Zone                    // Seite Lokaler DNS: gewaehlte Zone
	ZCount  map[string]int           // Seite Lokaler DNS: Eintraege je Zone ("*", "-")
	Back    string                   // Seite Lokaler DNS: Ruecksprung nach dem Speichern
	Pub     pubView                  // Docker-Bridge: fehlende Veroeffentlichung, Gateway als Client (published.go)
	Groups  []groups.Group           // Seiten Gruppen und Log
	Devices []deviceView             // Seite Gruppen: Geraete der letzten 24 Stunden
	HC      bool                     // Seite Gruppen: Healthchecks laeuft (Knopf "Als Check")
	Docker  DockerDNSView            // Seite Einstellungen: Eintraege aus Docker-Labels
	Cats    []string                 // Seite Gruppen: Kategorien
	Svc     []serviceGroup           // Seite Gruppen: Dienste zum Sperren per Klick, nach Art
	Tags    []string                 // Seite Gruppen: alle Tags der Geraete (Filter)
	Deny    string                   // Seite Blocklisten: eigene Sperrliste als Text
	Rules   string                   // Seite Blocklisten: eigene Filterregeln (Sperrliste und Freigaben, rules_ui.go)
	States  map[int64]groupStateView // Seite Gruppen: Sperre, Frei, Zeitplan je Gruppe
	Week    []int                    // Seite Gruppen: Wochentage 1..7
	Types   []string
	Enc     encView
	Pause   pauseView
	Refused dnsserver.Refused // Anfragen von fremden Adressen seit dem Start
	DHCP    dhcpPage          // Seite DHCP
}

var tabs = []tab{{"overview", "/dns64", "dns64.tab.overview", "bi-speedometer2", false}, {"log", "/dns64/log", "dns64.tab.log", "bi-list-ul", false},
	{"lists", "/dns64/lists", "dns64.tab.lists", "bi-funnel", false},
	{"groups", "/dns64/groups", "dns64.tab.groups", "bi-people", false},
	{"encrypted", "/dns64/encrypted", "dns64.tab.encrypted", "bi-lock", false}, {"settings", "/dns64/settings", "dns64.tab.settings", "bi-gear", false}}

// localTabs: Reiter des Unterpunkts "Lokaler DNS" (Zonen mit Eintraegen, Weiterleitungen mit Umschreiben).
var localTabs = []tab{{"local", "/dns64/local", "dns64.tab.zones", "bi-diagram-3", false}, {"forwards", "/dns64/local/forwards", "dns64.tab.forwards", "bi-signpost-2", false}}

func (m *Module) pageTab(key, titleKey string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		d := pageData{Cfg: m.loadConfig(ctx), Hours: listHours, Types: recordTypes}
		set := tabs
		if key == "local" || key == "forwards" {
			set = localTabs
		} else if key == "dhcp" { // eigener Menuepunkt ohne Reiter
			set = nil
		}
		for _, t := range set {
			t.Active = t.Key == key || (key == "top" && t.Key == "overview")
			d.Tabs = append(d.Tabs, t)
		}
		if e := m.running(); e != nil {
			d.Running, d.Listen, d.Started, d.Router, d.Source = true, e.addr, e.started, e.local.Addr(), e.local.Source()
			d.MDNS, d.Domains = e.local.MDNS(), e.local.Domains()
		}
		d.Err = m.startError()
		d.Pause = m.pauseState()
		if key == "overview" || key == "log" || key == "settings" || key == "encrypted" {
			d.Pub = m.pubView(ctx, m.running())
		}
		if key == "encrypted" {
			d.Enc = m.encView(r, d.Cfg)
		}
		if e := m.running(); e != nil && (key == "settings" || key == "log") {
			d.Refused = e.srv.Refused()
		}
		if key == "groups" || key == "log" {
			var err error
			if d.Groups, err = m.Groups(ctx); err != nil {
				m.g.Flash(w, r, "danger", err.Error())
			}
		}
		if key == "groups" {
			d.Cats, d.States, d.Week = filter.GroupCategories, m.groupStates(), []int{1, 2, 3, 4, 5, 6, 7}
			d.HC = m.hcOn != nil && m.hcOn()
			d.Svc, d.Tags = serviceGroups(), allTags(d.Groups)
		}
		if key == "lists" {
			if dl, err := m.denylist(); err == nil {
				d.Deny = dl.Text()
			}
			d.Rules, _ = m.rulesText()
		}
		if key == "settings" {
			d.Docker = m.DockerDNS(ctx)
		}
		if e := m.running(); e != nil && key == "groups" {
			var err error
			if d.Devices, err = m.devices(ctx, e); err != nil {
				m.g.Flash(w, r, "danger", err.Error())
			}
		}
		if key == "local" {
			if err := m.localView(r, &d); err != nil {
				m.g.Flash(w, r, "danger", err.Error())
			}
		}
		if key == "dhcp" {
			if err := m.dhcpView(ctx, &d); err != nil {
				m.g.Flash(w, r, "danger", err.Error())
			}
		}
		if key == "forwards" {
			fl, err := m.Forwards(ctx)
			if err == nil {
				d.Rws, err = m.Rewrites(ctx)
			}
			if err != nil {
				m.g.Flash(w, r, "danger", err.Error())
			}
			d.Fwds = m.forwardViews(fl)
		}
		d.JS = map[string]any{"csrf": m.g.CSRF(r), "lang": m.g.Lang(r), "t": m.jsTexts(r)}
		m.g.Render(w, r, http.StatusOK, Name+"/"+key, titleKey, d)
	}
}

// jsKeys sind die Texte, die dns64.js braucht (Schluessel unter "dns64.js.").
var jsKeys = []string{"status.allowed", "status.blocked", "status.cached", "status.local", "status.error", "status.custom",
	"released", "release", "release_title", "release_confirm", "unrelease_confirm", "released_toast", "unreleased_toast", "remove",
	"block", "block_title", "block_confirm", "blocked_toast", "unblock_confirm", "unblocked_toast", "own_blocked", "no_own_blocks", "reason_own", "reason_search",
	"no_releases", "ready", "online", "disturbed", "avg", "fastest", "requests", "errors", "last_error", "router_auto", "router_config", "router_none", "mdns_on", "mdns_silent",
	"of", "failed", "just_now", "min_ago", "hours_ago", "days_ago", "per_hour", "pct_all", "pct_cache", "loaded", "no_data", "empty_chart",
	"blocked_n", "no_entries", "via", "entries", "page", "live_paused", "list_ip", "list_limit", "list_skipped", "flush_confirm", "flushed", "error", "active", "loading",
	"sec", "min", "hours", "uptime", "allowed", "blocked", "no_conn", "reason_stale", "reason_nodata", "reason_released", "mode_parallel", "mode_ordered", "mode_fastest", "in_use", "off",
	"proto.udp", "proto.tcp", "proto.doh", "proto.dot", "proto.doq", "reason_paused",
	"reason_group", "reason_cat", "reason_svc", "reason_list", "lookup_title", "lookup_free", "lookup_nogroup", "lookup_own", "lookup_allowed", "lookup_list",
	"lookup_groups_only", "lookup_excepted", "lookup_released", "lookup_group_allow", "lookup_group_block", "lookup_service", "lookup_cat", "lookup_none", "reason_off_hold", "reason_off_schedule", "reason_safesearch", "reason_canary", "reason_rebind", "reason_split", "reason_ddr", "reason_bypass_icloud", "fwd_ok", "fwd_fail", "reason_forward", "reason_rewrite", "rec_hint_A", "rec_hint_AAAA", "rec_hint_CNAME", "rec_hint_TXT", "rec_hint_MX", "rec_hint_SRV", "rec_hint_PTR", "rec_hint_CAA", "cat.social", "cat.games", "cat.streaming", "cat.gambling", "cat.adult", "top_col_domain", "top_col_client", "dhcp_iface_missing", "dhcp_outside"}

func (m *Module) jsTexts(r *http.Request) map[string]string {
	out := make(map[string]string, len(jsKeys))
	for _, k := range jsKeys {
		out[k] = m.g.T(r, "dns64.js."+k)
	}
	for _, s := range filter.Services { // Grund "cat:svc:<id>" im Log: Name des Dienstes
		out["cat."+filter.ServicePrefix+s.ID] = s.Name
	}
	return out
}

// errText uebersetzt Eingabefehler (cfgError) und gibt andere Fehler als Text zurueck.
func (m *Module) errText(r *http.Request, err error) string {
	var ce *cfgError
	if errors.As(err, &ce) {
		return m.g.T(r, "dns64.err."+strings.TrimPrefix(ce.Key, "err_"), ce.Args...)
	}
	if errors.Is(err, errNotFound) {
		return m.g.T(r, "dns64.err.not_found")
	}
	return err.Error()
}

// apply speichert die Einstellungen, startet den DNS-Dienst neu und leitet mit Meldung zurueck. action/target
// gehen ins Audit-Log.
func (m *Module) apply(w http.ResponseWriter, r *http.Request, back string, c config, action, target string) {
	ctx := r.Context()
	if err := m.saveConfig(ctx, c); err != nil {
		m.g.Flash(w, r, "danger", m.errText(r, err))
		http.Redirect(w, r, back, http.StatusSeeOther)
		return
	}
	m.log.Info("settings saved", "page", back, "by", m.g.Actor(r))
	m.audit(r, action, target, "")
	if err := m.restart(ctx); err != nil {
		m.log.Error("restart after settings failed", "err", err)
		m.g.Flash(w, r, "danger", m.g.T(r, "dns64.err.restart", "err", err.Error()))
	} else {
		m.g.Flash(w, r, "success", m.g.T(r, "common.saved"))
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

func formInt(r *http.Request, key string) int {
	n, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue(key)))
	if err != nil {
		return -1
	}
	return n
}

// formSwitch: Haken einer Tabelle nach URL statt Position - die Liste kann sich inzwischen geaendert haben (Cluster,
// zweiter Tab). Feld <p>url_<i> traegt die URL der Zeile, <p>on_<i> den Haken. Die Funktion liefert den Haken einer
// Zeile; ok=false: Zeile nicht im Formular (inzwischen hinzugekommen), ihr Stand bleibt. Ohne URL-Felder (Seite einer
// aelteren Version) gilt die Position.
func formSwitch(r *http.Request, p string) func(i int, url string) (on, ok bool) {
	_ = r.ParseForm()
	byURL := map[string]bool{}
	for i := 0; ; i++ {
		u, found := r.PostForm[p+"url_"+strconv.Itoa(i)]
		if !found || len(u) == 0 {
			break
		}
		byURL[u[0]] = r.PostForm.Get(p+"on_"+strconv.Itoa(i)) != ""
	}
	return func(i int, url string) (bool, bool) {
		if len(byURL) == 0 {
			return r.PostForm.Get(p+"on_"+strconv.Itoa(i)) != "", true
		}
		on, ok := byURL[url]
		return on, ok
	}
}

// formIndex: Zeile, die ein Knopf meint (Wert = URL; eine Zahl gilt als Position, Seite einer aelteren Version).
func formIndex[T any](r *http.Request, key string, list []T, url func(T) string) int {
	v := strings.TrimSpace(r.PostFormValue(key))
	if i := slices.IndexFunc(list, func(x T) bool { return url(x) == v }); i >= 0 {
		return i
	}
	return formInt(r, key)
}

func (m *Module) pageSettingsSave(w http.ResponseWriter, r *http.Request) {
	c := m.loadConfig(r.Context())
	c.Port, c.Bind, c.Router, c.Retention = formInt(r, "port"), r.PostFormValue("bind"), r.PostFormValue("router"), formInt(r, "retention")
	c.CacheSize, c.BlockMode, c.Anonymize = formInt(r, "cache_size"), r.PostFormValue("block_mode"), r.PostFormValue("anonymize")
	c.NotifyUp, c.NotifyLst = r.PostFormValue("notify_upstream") != "", r.PostFormValue("notify_lists") != ""
	c.AllowNets = splitLines(r.PostFormValue("allow_nets"))
	c.Canary = r.PostFormValue("firefox_canary") != ""
	c.Rebind, c.RebindAllow = r.PostFormValue("rebind") != "", splitLines(r.PostFormValue("rebind_allow"))
	c.Split = r.PostFormValue("split") != ""
	c.MDNS = r.PostFormValue("mdns") != ""
	c.Docker, c.DockerIP, c.DockerDomains = r.PostFormValue("docker") != "", r.PostFormValue("docker_ip"), r.PostFormValue("docker_domains")
	m.apply(w, r, "/dns64/settings", c, "dns64.settings", "")
}

// pageUpstreamsSave uebernimmt die Haken (on_<index> mit url_<index>) und die Betriebsart.
func (m *Module) pageUpstreamsSave(w http.ResponseWriter, r *http.Request) {
	c := m.loadConfig(r.Context())
	sw := formSwitch(r, "")
	for i := range c.Upstreams {
		if on, ok := sw(i, c.Upstreams[i].URL); ok {
			c.Upstreams[i].Enabled = on
		}
	}
	c.UpMode = r.PostFormValue("mode")
	if n := formInt(r, "count"); n > 0 {
		c.UpCount = n
	}
	m.apply(w, r, "/dns64/settings#upstreams", c, "dns64.upstreams", c.UpMode)
}

func (m *Module) pageUpstreamAdd(w http.ResponseWriter, r *http.Request) {
	c := m.loadConfig(r.Context())
	s := upstream.Server{Name: r.PostFormValue("name"), URL: r.PostFormValue("url"), IPs: splitLines(r.PostFormValue("ips"))}
	if err := c.addUpstream(s); err != nil {
		m.g.Flash(w, r, "danger", m.errText(r, err))
		http.Redirect(w, r, "/dns64/settings#upstreams", http.StatusSeeOther)
		return
	}
	m.apply(w, r, "/dns64/settings#upstreams", c, "dns64.upstream.add", s.URL)
}

// pageUpstreamRemove entfernt einen eigenen Upstream. Kennung ist die URL (eine Position verrutscht, wenn sich die
// Liste inzwischen geaendert hat, z. B. per Cluster); eine Zahl gilt als Position (Seite einer aelteren Version).
func (m *Module) pageUpstreamRemove(w http.ResponseWriter, r *http.Request) {
	c := m.loadConfig(r.Context())
	i := formIndex(r, "remove", c.Upstreams, func(u upstreamSetting) string { return u.URL })
	if i < 0 || i >= len(c.Upstreams) || !c.Upstreams[i].Custom {
		m.g.Flash(w, r, "danger", m.g.T(r, "dns64.err.up_not_found"))
		http.Redirect(w, r, "/dns64/settings#upstreams", http.StatusSeeOther)
		return
	}
	url := c.Upstreams[i].URL
	c.Upstreams = append(c.Upstreams[:i], c.Upstreams[i+1:]...)
	m.apply(w, r, "/dns64/settings#upstreams", c, "dns64.upstream.remove", url)
}

func (m *Module) pageListsSave(w http.ResponseWriter, r *http.Request) {
	c := m.loadConfig(r.Context())
	sw := formSwitch(r, "")
	for i := range c.Lists {
		if on, ok := sw(i, c.Lists[i].URL); ok {
			c.Lists[i].Enabled = on
		}
	}
	c.ListHours = formInt(r, "hours")
	m.apply(w, r, "/dns64/lists", c, "dns64.lists", "")
}

// pageListAdd traegt eine oder mehrere Blocklisten ein (Textfeld urls: eine URL je Zeile; lists_ui.go).
func (m *Module) pageListAdd(w http.ResponseWriter, r *http.Request) {
	m.pageListAddKind(w, r, false)
}

func listURL(l listSetting) string { return l.URL }

func (m *Module) pageListRemove(w http.ResponseWriter, r *http.Request) {
	c := m.loadConfig(r.Context())
	url := ""
	if i := formIndex(r, "remove", c.Lists, listURL); i >= 0 && i < len(c.Lists) && c.Lists[i].Custom {
		url = c.Lists[i].URL
		c.Lists = append(c.Lists[:i], c.Lists[i+1:]...)
	}
	m.apply(w, r, "/dns64/lists", c, "dns64.list.remove", url)
}

// errListNotFound: keine eigene Blockliste mit dieser Adresse.
var errListNotFound = errors.New("dns64: list not found")

// renameList benennt eine eigene Blockliste (#224) bzw. mit allow eine Freigabe-Liste (alle sind eigene, Forum 4974)
// um; leer = Name aus der URL. Ohne Neustart des DNS-Dienstes: die geladene Liste bekommt nur den neuen Namen.
// Formular und API.
func (m *Module) renameList(ctx context.Context, url, name string, allow bool) (old, now string, err error) {
	c := m.loadConfig(ctx)
	url = strings.TrimSpace(url)
	lists := c.Lists
	if allow {
		lists = c.AllowLst
	}
	i := slices.IndexFunc(lists, func(l listSetting) bool { return l.URL == url && (l.Custom || allow) })
	if i < 0 {
		return "", "", errListNotFound
	}
	if now = cleanListName(name); now == "" {
		now = listName(url)
	}
	old = lists[i].Name
	lists[i].Name = now
	if err := m.saveConfig(ctx, c); err != nil {
		return "", "", err
	}
	if e := m.running(); e != nil && e.lists != nil {
		if !allow {
			e.lists.Rename(url, now)
		} else if e.lists.Release != nil {
			e.lists.Release.Rename(url, now)
		}
	}
	return old, now, nil
}

func (m *Module) pageListRename(w http.ResponseWriter, r *http.Request) {
	url := strings.TrimSpace(r.PostFormValue("url"))
	old, name, err := m.renameList(r.Context(), url, r.PostFormValue("name"), r.PostFormValue("allow") == "1")
	switch {
	case errors.Is(err, errListNotFound):
		m.g.Flash(w, r, "danger", m.g.T(r, "dns64.err.list_not_found"))
	case err != nil:
		m.g.Flash(w, r, "danger", m.errText(r, err))
	default:
		m.audit(r, "dns64.list.rename", url, old+" -> "+name)
		m.g.Flash(w, r, "success", m.g.T(r, "common.saved"))
	}
	http.Redirect(w, r, "/dns64/lists", http.StatusSeeOther)
}

// cleanListName: Anzeigename einer Liste (eine Zeile, hoechstens 80 Zeichen).
func cleanListName(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 80 {
		s = string(r[:80])
	}
	return s
}

// pageAllowImport uebernimmt Freigaben aus einer Liste (eine Domain je Zeile; allowlist.txt des alten
// Containers, Pi-hole-Whitelist; Kommentare und Zeitstempel werden ignoriert).
func (m *Module) pageAllowImport(w http.ResponseWriter, r *http.Request) {
	n, bad, err := m.importAllow(strings.Split(r.PostFormValue("domains"), "\n"))
	if err == nil {
		m.audit(r, "dns64.allowlist.import", strconv.Itoa(n)+" domains", strconv.Itoa(bad)+" invalid")
	}
	if err != nil {
		m.g.Flash(w, r, "danger", err.Error())
	} else {
		m.log.Info("allowlist imported", "domains", n, "invalid", bad, "by", m.g.Actor(r))
		m.g.Flash(w, r, "success", m.g.T(r, "dns64.allow.imported", "n", n, "bad", bad))
	}
	http.Redirect(w, r, "/dns64/lists", http.StatusSeeOther)
}

func (m *Module) recordBack(w http.ResponseWriter, r *http.Request, err error, okKey string) {
	if err != nil {
		m.g.Flash(w, r, "danger", m.errText(r, err))
	} else if okKey != "" {
		m.g.Flash(w, r, "success", m.g.T(r, okKey))
	}
	http.Redirect(w, r, localBack(r), http.StatusSeeOther)
}

// localBack: Ruecksprung auf die Seite "Lokaler DNS" (Feld back, nur Pfade darunter), sonst ihr Anfang.
func localBack(r *http.Request) string {
	if b := r.PostFormValue("back"); strings.HasPrefix(b, "/dns64/local") && !strings.Contains(b, "//") {
		return b
	}
	return "/dns64/local"
}

func redirectTo(path string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, path, http.StatusMovedPermanently) }
}

func (m *Module) pageRecordAdd(w http.ResponseWriter, r *http.Request) {
	rec, err := m.AddRecord(r.Context(), recordForm(r))
	if err == nil {
		m.log.Info("record added", "name", rec.Name, "type", rec.Type, "value", rec.Value, "by", m.g.Actor(r))
		m.audit(r, "dns64.record.add", rec.Name, rec.Type+" "+rec.Value)
	}
	m.recordBack(w, r, err, "dns64.records.added")
}

func (m *Module) pageRecordDelete(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	err := m.DeleteRecord(r.Context(), id)
	if err == nil {
		m.log.Info("record deleted", "id", id, "by", m.g.Actor(r))
		m.audit(r, "dns64.record.delete", r.PathValue("id"), "")
	}
	m.recordBack(w, r, err, "dns64.records.deleted")
}

func (m *Module) pageRecordToggle(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	on := r.PostFormValue("on") == "1"
	err := m.SetRecordEnabled(r.Context(), id, on)
	if err == nil {
		m.audit(r, "dns64.record."+map[bool]string{true: "enable", false: "disable"}[on], r.PathValue("id"), "")
	}
	m.recordBack(w, r, err, "")
}
