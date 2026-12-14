package ipam64

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ipv64net/node64/internal/module"
)

// Weitere Routen der lokalen API: was die Oberflaeche neben Praefixen, Bereichen und Adressen kann - Einstellungen
// (automatischer Scan, Benachrichtigungen), ignorierte Geraete, Uebergabe an DNS64, Pruefung der dynamischen
// Praefixe, CSV-Import und der Assistent zur Uebernahme aus DNS64. Dieselben Methoden wie die Seiten (ui.go), dieselben
// Audit-Eintraege.

func (m *Module) apiMoreRoutes(mux *http.ServeMux, g module.Guards) {
	api := func(h http.HandlerFunc) http.Handler { return g.Enabled(g.Auth(h)) }
	mux.Handle("GET /api/ipam64/settings", api(m.apiSettings))
	mux.Handle("PUT /api/ipam64/settings", api(m.apiSettingsPut))
	mux.Handle("POST /api/ipam64/ignored", api(m.apiIgnore))
	mux.Handle("DELETE /api/ipam64/ignored/{mac}", api(m.apiIgnoreDelete))
	mux.Handle("POST /api/ipam64/handover", api(m.apiHandover))
	mux.Handle("POST /api/ipam64/dyncheck", api(m.apiDynCheck))
	mux.Handle("POST /api/ipam64/import", api(m.apiImport))
	mux.Handle("GET /api/ipam64/setup", api(m.apiSetup))
	mux.Handle("POST /api/ipam64/setup", api(m.apiSetupApply))
}

// apiErrText: Fehlertext einer einzelnen Zeile bzw. eines Eintrags (wie apiFail, ohne Antwort zu schreiben).
func (m *Module) apiErrText(err error) string {
	if k := m.dnsErrKey(err); k != "" {
		return "dns64: " + strings.TrimPrefix(k, "dns64.err.")
	}
	if errKey(err) == "" {
		m.log.Error("ipam64: api", "err", err)
		return "internal error"
	}
	return err.Error()
}

// settingsOut: Einstellungen des Moduls und der Stand dazu.
type settingsOut struct {
	AutoScan        int        `json:"autoscan_minutes"` // 0 = aus
	AutoScanOptions []int      `json:"autoscan_options"`
	NotifyConflicts bool       `json:"notify_conflicts"`
	NotifyDevices   bool       `json:"notify_devices"`
	Ignored         []string   `json:"ignored"` // MACs, die bei Konflikten und unbekannten Geraeten uebergangen werden
	LastScan        *time.Time `json:"last_scan,omitempty"`
	DynLast         *DynChange `json:"dyn_last,omitempty"` // letzter erkannter Wechsel eines dynamischen Praefixes
	DNS64           bool       `json:"dns64_running"`
}

func (m *Module) settingsView(r *http.Request) settingsOut {
	ctx := r.Context()
	out := settingsOut{AutoScan: m.AutoScan(ctx), AutoScanOptions: AutoScans, Ignored: m.Ignored(ctx), DynLast: m.LastDynChange(ctx), DNS64: m.DNS64Running()}
	out.NotifyConflicts, out.NotifyDevices = m.NotifyFlags(ctx)
	if out.Ignored == nil {
		out.Ignored = []string{}
	}
	if t := m.LastScan(ctx); !t.IsZero() {
		out.LastScan = &t
	}
	return out
}

func (m *Module) apiSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, m.settingsView(r))
}

// apiSettingsPut uebernimmt die angegebenen Felder (fehlende bleiben).
func (m *Module) apiSettingsPut(w http.ResponseWriter, r *http.Request) {
	var in struct {
		AutoScan        *int  `json:"autoscan_minutes"`
		NotifyConflicts *bool `json:"notify_conflicts"`
		NotifyDevices   *bool `json:"notify_devices"`
	}
	if !decode(w, r, &in) {
		return
	}
	ctx := r.Context()
	if in.AutoScan != nil {
		if err := m.SetAutoScan(ctx, *in.AutoScan); err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "autoscan_minutes must be one of 0, 15, 60", "field": "autoscan_minutes"})
			return
		}
		m.g.Audit(r, "ipam64.autoscan", Name, strconv.Itoa(*in.AutoScan))
	}
	if in.NotifyConflicts != nil || in.NotifyDevices != nil {
		conf, dev := m.NotifyFlags(ctx)
		if in.NotifyConflicts != nil {
			conf = *in.NotifyConflicts
		}
		if in.NotifyDevices != nil {
			dev = *in.NotifyDevices
		}
		if err := m.SetNotifyFlags(ctx, conf, dev); err != nil {
			m.apiFail(w, err)
			return
		}
		m.g.Audit(r, "ipam64.notify", Name, "conflicts="+boolText(conf)+" devices="+boolText(dev))
	}
	writeJSON(w, http.StatusOK, m.settingsView(r))
}

// apiIgnore nimmt ein Geraet (MAC) in die Liste der ignorierten auf.
func (m *Module) apiIgnore(w http.ResponseWriter, r *http.Request) {
	var in struct {
		MAC string `json:"mac"`
	}
	if !decode(w, r, &in) {
		return
	}
	m.ignore(w, r, in.MAC, true)
}

func (m *Module) apiIgnoreDelete(w http.ResponseWriter, r *http.Request) {
	m.ignore(w, r, r.PathValue("mac"), false)
}

func (m *Module) ignore(w http.ResponseWriter, r *http.Request, mac string, on bool) {
	if err := m.SetIgnored(r.Context(), mac, on); err != nil {
		m.apiFail(w, err)
		return
	}
	m.g.Audit(r, "ipam64.ignore", mac, boolText(on))
	list := m.Ignored(r.Context())
	if list == nil {
		list = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ignored": list})
}

// apiHandover uebergibt die festen Adressen an DNS64 (wie der Knopf der Uebersicht; braucht laufendes DNS64).
func (m *Module) apiHandover(w http.ResponseWriter, r *http.Request) {
	n, err := m.Handover(r.Context(), m.g.Actor(r))
	if err != nil {
		m.apiFail(w, err)
		return
	}
	m.g.Audit(r, "ipam64.handover", Name, strconv.FormatInt(n, 10))
	writeJSON(w, http.StatusOK, map[string]any{"released": n})
}

// apiDynCheck prueft die dynamischen Praefixe gegen die Adressen der Node und nummeriert bei einem Wechsel um.
func (m *Module) apiDynCheck(w http.ResponseWriter, r *http.Request) {
	list, err := m.CheckDynamic(r.Context())
	if err != nil {
		m.apiFail(w, err)
		return
	}
	for _, c := range list {
		m.g.Audit(r, "ipam64.prefix.renumber", c.From, c.To)
	}
	if list == nil {
		list = []DynChange{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"changes": list})
}

// importRowOut: eine Zeile der Vorschau des CSV-Imports.
type importRowOut struct {
	Line    int      `json:"line"`
	Kind    string   `json:"kind"` // address | prefix
	Key     string   `json:"key"`
	Exists  bool     `json:"exists"` // ergaenzt einen vorhandenen Eintrag
	Error   string   `json:"error,omitempty"`
	Address *Address `json:"address,omitempty"`
	Prefix  *Prefix  `json:"prefix,omitempty"`
}

type failedOut struct {
	What   string `json:"what"`
	Reason string `json:"reason"`
}

func failedList(list []SetupSkip) []failedOut {
	out := make([]failedOut, 0, len(list))
	for _, f := range list {
		out = append(out, failedOut{What: f.What, Reason: f.Reason})
	}
	return out
}

// apiImport liest eine CSV-Datei (Feld csv, Format des eigenen Exports): ohne apply nur die Vorschau mit dem Ergebnis
// je Zeile, mit apply werden die gueltigen Zeilen uebernommen.
func (m *Module) apiImport(w http.ResponseWriter, r *http.Request) {
	var in struct {
		CSV   string `json:"csv"`
		Apply bool   `json:"apply"`
	}
	// groesser als maxBody: die Datei selbst darf maxImportBytes haben, als JSON-Text etwas mehr
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2*maxImportBytes+64<<10))
	if err != nil {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "ipam64: file too large"})
		return
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": errBody.Error()})
		return
	}
	rows, err := m.ParseImport(r.Context(), []byte(in.CSV))
	if err != nil {
		if errors.Is(err, ErrImport) || errors.Is(err, ErrCSVLine) {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
			return
		}
		m.apiFail(w, err)
		return
	}
	if in.Apply {
		// tausende Zeilen brauchen laenger als das Zeitlimit des Servers fuer die Antwort
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(10 * time.Minute))
		n, failed := m.ApplyImport(r.Context(), rows, m.g.Actor(r), m.apiErrText)
		m.g.Audit(r, "ipam64.import", Name, strconv.Itoa(n))
		writeJSON(w, http.StatusOK, map[string]any{"imported": n, "failed": failedList(failed)})
		return
	}
	out := make([]importRowOut, 0, len(rows))
	valid, invalid := 0, 0
	for _, row := range rows {
		o := importRowOut{Line: row.Line, Kind: row.Kind, Key: row.Key, Exists: row.Exists}
		switch {
		case row.Err != nil:
			o.Error = m.apiErrText(row.Err)
			invalid++
		case row.Kind == "prefix":
			p := row.Prefix
			o.Prefix = &p
			valid++
		default:
			a := row.Address
			o.Address = &a
			valid++
		}
		out = append(out, o)
	}
	writeJSON(w, http.StatusOK, map[string]any{"rows": out, "valid": valid, "invalid": invalid})
}

// apiSetup liefert den Vorschlag des Assistenten: Praefixe und Adressen, die sich aus DNS64 (DHCP-Netze, feste
// Adressen, lokale Eintraege) uebernehmen lassen, und was nicht passt.
func (m *Module) apiSetup(w http.ResponseWriter, r *http.Request) {
	plan, err := m.SetupPlan(r.Context())
	if err != nil {
		m.apiFail(w, err)
		return
	}
	type prefixOut struct {
		Key    string `json:"key"`
		Source string `json:"source"` // dhcp | local
		Prefix Prefix `json:"prefix"`
	}
	type addressOut struct {
		Key     string   `json:"key"`
		Exists  bool     `json:"exists"`
		Claims  []string `json:"claims"` // was in DNS64 gekennzeichnet wird
		Address Address  `json:"address"`
	}
	type skipOut struct {
		What   string `json:"what"`
		Reason string `json:"reason"` // Kennung des Grunds
	}
	ps, as, sk := make([]prefixOut, 0, len(plan.Prefixes)), make([]addressOut, 0, len(plan.Addresses)), make([]skipOut, 0, len(plan.Skipped))
	for _, p := range plan.Prefixes {
		ps = append(ps, prefixOut{Key: p.Key, Source: p.Source, Prefix: p.Prefix})
	}
	for _, a := range plan.Addresses {
		c := a.Claims
		if c == nil {
			c = []string{}
		}
		as = append(as, addressOut{Key: a.Key, Exists: a.Exists, Claims: c, Address: a.Address})
	}
	for _, s := range plan.Skipped {
		sk = append(sk, skipOut{What: s.What, Reason: strings.TrimPrefix(s.Reason, "ipam64.setup.skip.")})
	}
	writeJSON(w, http.StatusOK, map[string]any{"dns64_running": plan.DNS64, "prefixes": ps, "addresses": as, "skipped": sk})
}

// apiSetupApply legt die ausgewaehlten Vorschlaege an (take: Schluessel aus GET /api/ipam64/setup).
func (m *Module) apiSetupApply(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Take []string `json:"take"`
	}
	if !decode(w, r, &in) {
		return
	}
	res, err := m.ApplySetup(r.Context(), in.Take, m.g.Actor(r), m.apiErrText)
	if err != nil {
		m.apiFail(w, err)
		return
	}
	m.g.Audit(r, "ipam64.setup", Name, strconv.Itoa(res.Prefixes)+" prefixes, "+strconv.Itoa(res.Addresses)+" addresses")
	writeJSON(w, http.StatusOK, map[string]any{"prefixes": res.Prefixes, "addresses": res.Addresses, "failed": failedList(res.Failed)})
}
