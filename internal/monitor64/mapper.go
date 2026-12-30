package monitor64

import (
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"

	"github.com/ipv64net/node64/internal/m64linux"
	"github.com/ipv64net/node64/internal/m64proto"
	"github.com/ipv64net/node64/internal/monitor64/model"
)

// Abbildung eines Berichts (Agent bzw. SSH ohne Agent) auf Dienste und Messgroessen (Plan "Kernmodell").
// Zaehler werden hier in Raten umgerechnet (aus dem vorigen Bericht); Ueberlauf bzw. Neustart des Hosts
// (Zaehler kleiner als vorher) ergibt fuer diese Runde keinen Wert statt eines Sprungs.
//
// Namen und Texte sind uebersetzbar (model.T); Eigennamen vom Host stehen als Parameter im Token oder laufen durch
// model.Raw, Hinweise des Agents durch hostText.

// Typen aus dem Paket model (gemeinsam mit den API-Sammlern).
type (
	Service = model.Service
	Metric  = model.Metric
	Fact    = model.Fact
)

// Arten der Messgroessen (siehe model).
const (
	RuleCPU       = model.RuleCPU
	RuleLoad      = model.RuleLoad
	RuleMem       = model.RuleMem
	RuleSwap      = model.RuleSwap
	RuleSwapIn    = model.RuleSwapIn
	RuleSwapOut   = model.RuleSwapOut
	RuleMemPSI    = model.RuleMemPSI
	RuleFS        = model.RuleFS
	RuleFSInodes  = model.RuleFSInodes
	RuleStore     = model.RuleStore
	RuleDiskTemp  = model.RuleDiskTemp
	RuleNVMeTemp  = model.RuleNVMeTemp
	RuleWear      = model.RuleWear
	RuleIfUtil    = model.RuleIfUtil
	RuleIfErrRate = model.RuleIfErrRate
	RuleTemp      = model.RuleTemp
)

// mapPower: Stromversorgung eines Raspberry Pi. Unterspannung jetzt ist kritisch, seit dem Start aufgetreten eine
// Warnung (bleibt bis zum Neustart des Pi); Drosselung jetzt ist eine Warnung, fruehere steht nur im Text. "Seit dem
// Start" und die Drosselung kennt nur vcgencmd; ohne das Programm meldet der Kernel allein "Unterspannung jetzt".
func mapPower(flags uint32) Service {
	sv := Service{Key: "power", Name: model.T("monitor64.svc.pi_power"), Kind: "power", Default: true,
		Metrics: []Metric{{Name: "undervoltage", Value: float64(flags & m64proto.PowerUnderVolt)}}}
	seen := flags >> m64proto.PowerSeenShift
	slow := m64proto.PowerFreqCapped | m64proto.PowerThrottled | m64proto.PowerSoftTemp
	var parts []string
	switch {
	case flags&m64proto.PowerUnderVolt != 0:
		sv.Facts = append(sv.Facts, Fact{Code: "device_crit", Text: model.T("monitor64.txt.pi_undervolt")})
		parts = append(parts, model.T("monitor64.txt.pi_undervolt"))
	case seen&m64proto.PowerUnderVolt != 0:
		sv.Facts = append(sv.Facts, Fact{Code: "device_warn", Text: model.T("monitor64.txt.pi_undervolt_seen")})
		parts = append(parts, model.T("monitor64.txt.pi_undervolt_seen"))
	}
	switch {
	case flags&slow != 0:
		sv.Facts = append(sv.Facts, Fact{Code: "device_warn", Text: model.T("monitor64.txt.pi_throttled")})
		parts = append(parts, model.T("monitor64.txt.pi_throttled"))
	case seen&slow != 0:
		parts = append(parts, model.T("monitor64.txt.pi_throttled_seen"))
	}
	if len(parts) == 0 {
		parts = append(parts, model.T("monitor64.txt.pi_power_ok"))
	}
	sv.Text = strings.Join(parts, " · ")
	return sv
}

// MapReport bildet einen Bericht auf Dienste ab; prev ist der vorige Bericht desselben Zugangs (nil = erster).
func MapReport(prev, cur *m64proto.Report) []Service {
	if cur == nil {
		return nil
	}
	cur.Localize(hostText) // Abschnittsfehler (zeigt der Zugang) und Hinweise (am Zugang nur die zu local: localNote)
	for i := range cur.Errors {
		cur.Errors[i].Section = model.Raw(cur.Errors[i].Section) // der Name des Abschnitts steht vor dem Fehlertext
	}
	dt := 0.0
	if prev != nil && cur.Time > prev.Time {
		dt = float64(cur.Time-prev.Time) / 1000
	}
	var out []Service
	if s, ok := mapCPU(prevCPU(prev), cur.CPU); ok {
		out = append(out, s)
	}
	if cur.Load != nil {
		s := Service{Key: "load", Name: "Load", Kind: "load", Default: true,
			Metrics: []Metric{{Name: "l1", Value: cur.Load.L1}, {Name: "l5", Value: cur.Load.L5}, {Name: "l15", Value: cur.Load.L15}}}
		if cur.CPU != nil && cur.CPU.Cores > 0 {
			s.Metrics = append(s.Metrics, Metric{Name: "per_core", Value: round2(cur.Load.L5 / float64(cur.CPU.Cores)), Rule: RuleLoad})
		}
		s.Text = fmt.Sprintf("%.2f %.2f %.2f", cur.Load.L1, cur.Load.L5, cur.Load.L15)
		out = append(out, s)
	}
	if m := cur.Mem; m != nil && m.Total > 0 {
		used := float64(m.Total-min(m.Available, m.Total)) / float64(m.Total) * 100
		out = append(out, Service{Key: "mem", Name: "RAM", Kind: "mem", Default: true,
			Metrics: []Metric{{Name: "used", Value: round2(used), Unit: "%", Rule: RuleMem, Max: float64(m.Total)}, {Name: "avail", Value: float64(m.Available), Unit: "B"}},
			Text:    model.T("monitor64.txt.free_of", "free", bytesText(m.Available), "total", bytesText(m.Total))})
		out[len(out)-1].Metrics = append(out[len(out)-1].Metrics, memPressure(m)...)
		if m.SwapTotal > 0 {
			su := float64(m.SwapTotal-min(m.SwapFree, m.SwapTotal)) / float64(m.SwapTotal) * 100
			out = append(out, Service{Key: "swap", Name: "Swap", Kind: "swap", Default: true,
				Metrics: append([]Metric{{Name: "used", Value: round2(su), Unit: "%", Rule: RuleSwap, Max: float64(m.SwapTotal),
					Soft: m.SwapIn != nil || m.SwapOut != nil || m.PressureSome != nil}}, swapActivity(prev, m, dt)...)})
		}
	}
	for _, f := range cur.FS {
		out = append(out, mapFS(f))
	}
	out = append(out, mapDisks(prev, cur, dt)...)
	out = append(out, mapNet(prev, cur, dt)...)
	for _, b := range cur.Bonds {
		out = append(out, mapBond(b))
	}
	for _, r := range cur.RAID {
		out = append(out, mapRAID(r))
	}
	for _, z := range cur.ZFS {
		out = append(out, mapZFS(z))
	}
	for i, b := range cur.Btrfs {
		if i >= maxBtrfs { // wie der Agent selbst; ein fremder Agent schickt sonst beliebig viele
			break
		}
		out = append(out, mapBtrfs(b))
	}
	for _, t := range cur.Temps {
		out = append(out, Service{Key: "temp:" + t.Name, Name: model.T("monitor64.svc.temp", "name", firstNonEmpty(t.Label, t.Name)), Kind: "temp", Default: true,
			Metrics: []Metric{{Name: "temp", Value: round2(t.C), Unit: "°C", Rule: RuleTemp}}})
	}
	if p := cur.Power; p != nil {
		out = append(out, mapPower(p.Flags))
	}
	if s := cur.Systemd; s != nil {
		sv := Service{Key: "systemd", Name: model.T("monitor64.svc.systemd"), Kind: "systemd", Default: true,
			Metrics: []Metric{{Name: "failed", Value: float64(len(s.Failed))}}}
		if len(s.Failed) > 0 {
			list := strings.Join(limitList(s.Failed, 5), ", ")
			sv.Facts = append(sv.Facts, Fact{Code: "systemd_failed", Text: model.Raw(list), Items: slices.Clone(s.Failed)})
			sv.Text = model.T("monitor64.txt.failed_list", "n", len(s.Failed), "list", list)
		} else {
			sv.Text = model.T("monitor64.txt.none_failed")
		}
		out = append(out, sv)
	}
	if u := cur.Updates; u != nil {
		sv := Service{Key: "updates", Name: "Updates", Kind: "updates", Default: true,
			Metrics: []Metric{{Name: "pending", Value: float64(u.Pending)}, {Name: "security", Value: float64(u.Security)}},
			Text:    model.T("monitor64.txt.updates", "n", u.Pending, "sec", u.Security)}
		fact := model.T("monitor64.txt.security_updates", "n", u.Security)
		if u.Manager == "pkg" {
			// FreeBSD/OPNsense: Security zaehlt die installierten Pakete mit bekannter Luecke (pkg audit), keine
			// verfuegbaren Updates - ohne Korrektur in der Paketquelle auch bei "0 verfuegbar"
			sv.Text = model.T("monitor64.txt.updates_vuln", "n", u.Pending, "sec", u.Security)
			fact = model.T("monitor64.txt.vuln_packages", "n", u.Security)
		}
		if u.Security > 0 {
			sv.Facts = append(sv.Facts, Fact{Code: "updates_security", Text: fact})
		}
		if u.Pending > 0 && u.Manager != "pkg" { // alle Updates (Regel Standard aus, #302); pkg zaehlt Luecken, keine Updates
			sv.Facts = append(sv.Facts, Fact{Code: "updates_pending", Text: model.T("monitor64.txt.updates_pending", "n", u.Pending)})
		}
		out = append(out, sv)
	}
	if r := cur.Reboot; r != nil {
		sv := Service{Key: "reboot", Name: model.T("monitor64.svc.reboot"), Kind: "reboot", Default: true, Text: model.T("monitor64.txt.no")}
		if r.Required {
			sv.Text = model.T("monitor64.txt.yes")
			why := hostText(strings.Join(limitList(rebootReasons(r.Packages), 5), ", "))
			if r.KernelNewest != "" { // neuerer Kernel installiert (#130)
				k := model.T("monitor64.txt.kernel_newer", "run", hostText(r.KernelRunning), "new", hostText(r.KernelNewest))
				sv.Text = model.Join(sv.Text, k)
				why = model.Join(why, k)
			}
			sv.Facts = append(sv.Facts, Fact{Code: "reboot_required", Text: why})
		}
		out = append(out, sv)
	}
	for i, l := range cur.Local {
		if i >= maxLocalChecks { // wie der Agent selbst (localMaxChecks); ein fremder Agent schickt sonst beliebig viele
			break
		}
		out = append(out, mapLocal(l))
	}
	out = append(out, mapWinSvc(cur.WinSvc)...) // Sammeldienst "Windows-Dienste" plus je Dienst (nicht vorgeschlagen)
	sort.SliceStable(out, func(i, j int) bool { return kindOrder(out[i].Kind) < kindOrder(out[j].Kind) })
	out = dedupeKeys(out)
	return out
}

// memPressure: Speicherdruck (Linux PSI, #327) als Messwerte des Dienstes RAM - "some" mit Schwelle, "full" nur als
// Wert. Ohne PSI (aelterer Agent, Kernel vor 4.20, kein Linux) fehlen die Werte.
func memPressure(m *m64proto.Mem) []Metric {
	var out []Metric
	if p := m.PressureSome; p != nil {
		out = append(out, Metric{Name: "pressure", Value: round2(math.Max(0, math.Min(100, *p))), Unit: "%", Rule: RuleMemPSI})
	}
	if p := m.PressureFull; p != nil {
		out = append(out, Metric{Name: "pressure_full", Value: round2(math.Max(0, math.Min(100, *p))), Unit: "%"})
	}
	return out
}

// swapActivity: ein- und ausgelagerte Seiten je Sekunde (Linux, #327) aus den Zaehlern zweier Berichte als Messwerte
// des Dienstes Swap. Erster Bericht, Zaehler-Ruecksprung (Neustart) und Berichte ohne die Zaehler ergeben keinen Wert.
func swapActivity(prev *m64proto.Report, m *m64proto.Mem, dt float64) []Metric {
	if prev == nil || prev.Mem == nil || dt <= 0 {
		return nil
	}
	var out []Metric
	rate := func(name, rule string, old, cur *uint64) {
		if old == nil || cur == nil {
			return
		}
		if d, ok := delta(*old, *cur); ok {
			out = append(out, Metric{Name: name, Value: round2(float64(d) / dt), Unit: unitPages, Rule: rule})
		}
	}
	rate("swapin", RuleSwapIn, prev.Mem.SwapIn, m.SwapIn)
	rate("swapout", RuleSwapOut, prev.Mem.SwapOut, m.SwapOut)
	return out
}

func prevCPU(p *m64proto.Report) *m64proto.CPU {
	if p == nil {
		return nil
	}
	return p.CPU
}

func mapCPU(prev, cur *m64proto.CPU) (Service, bool) {
	if cur == nil {
		return Service{}, false
	}
	s := Service{Key: "cpu", Name: "CPU", Kind: "cpu", Default: true}
	if cur.Cores > 0 {
		s.Text = model.T("monitor64.txt.cores", "n", cur.Cores)
	}
	if cur.Util != nil { // fertiger Wert (Windows, SNMP)
		s.Metrics = append(s.Metrics, Metric{Name: "util", Value: round2(*cur.Util), Unit: "%", Rule: RuleCPU})
		return s, true
	}
	if prev == nil {
		return s, true // erste Runde: noch keine Rate
	}
	tot := func(c *m64proto.CPU) uint64 {
		return c.User + c.Nice + c.System + c.Idle + c.IOWait + c.IRQ + c.SoftIRQ + c.Steal
	}
	dTot, ok := delta(tot(prev), tot(cur))
	if !ok || dTot == 0 {
		return s, true
	}
	dIdle, ok1 := delta(prev.Idle+prev.IOWait, cur.Idle+cur.IOWait)
	// Zaehler eines Containers (m64linux.containerCPU): der Leerlauf ist dort Gesamtzeit minus Verbrauch und kann bei
	// voller Last durch Rundung minimal zuruecklaufen - das ist volle Last, keine Luecke
	if back := prev.Idle + prev.IOWait - (cur.Idle + cur.IOWait); !ok1 && back <= dTot/50 {
		dIdle, ok1 = 0, true
	}
	dIO, ok2 := delta(prev.IOWait, cur.IOWait)
	dSteal, ok3 := delta(prev.Steal, cur.Steal)
	if !ok1 || !ok2 || !ok3 || dIdle > dTot {
		return s, true
	}
	s.Metrics = append(s.Metrics,
		Metric{Name: "util", Value: round2(float64(dTot-dIdle) / float64(dTot) * 100), Unit: "%", Rule: RuleCPU},
		Metric{Name: "iowait", Value: round2(float64(dIO) / float64(dTot) * 100), Unit: "%"},
		Metric{Name: "steal", Value: round2(float64(dSteal) / float64(dTot) * 100), Unit: "%"})
	return s, true
}

// macAuxMount: Hilfsvolumes und fluechtige Mounts von macOS (#114) - Systemvolumes unter /System/Volumes (VM,
// Preboot, Update, xarts, iSCPreboot, Hardware, Recovery ...), Simulator-Volumes, Time-Machine-Snapshots und
// -Sicherungen, temporaere Mounts unter /private/var/folders. Alle APFS-Volumes eines Containers melden dieselbe
// Groesse und Belegung; sie werden angeboten, aber nicht vorausgewaehlt. Das Datenvolume (/System/Volumes/Data bzw.
// /) und externe Laufwerke unter /Volumes/<Name> bleiben vorausgewaehlt.
func macAuxMount(mount string) bool {
	switch {
	case mount == "/System/Volumes/Data":
		return false
	case strings.HasPrefix(mount, "/System/Volumes/"), strings.HasPrefix(mount, "/Library/Developer/CoreSimulator/"),
		strings.HasPrefix(mount, "/private/var/folders/"),
		mount == "/private/var/vm", strings.HasPrefix(mount, "/Volumes/.timemachine/"),
		strings.Contains(mount, "com.apple.TimeMachine."):
		return true
	}
	return false
}

func mapFS(f m64proto.FS) Service {
	s := Service{Key: "fs:" + f.Mount, Name: model.T("monitor64.svc.fs", "name", f.Mount), Kind: "fs", Default: true}
	// ZFS-Datasets von Gaesten (Proxmox subvol-/vm-) nicht von selbst anbieten – die Gaeste sind eigene Dienste
	if f.Type == "zfs" && (strings.Contains(f.Mount, "/subvol-") || strings.Contains(f.Mount, "/vm-") || strings.Contains(f.Mount, "/basevol-")) {
		s.Default = false
	}
	if macAuxMount(f.Mount) {
		s.Default = false
	}
	if len(f.Mount) == 2 && f.Mount[1] == ':' { // Windows-Laufwerk
		s.Name = model.T("monitor64.svc.drive", "name", f.Mount)
	}
	if f.Total > 0 {
		used := float64(f.Used) / float64(f.Used+f.Avail) * 100 // wie df: Anteil am fuer Benutzer Nutzbaren
		if f.Used+f.Avail == 0 {
			used = 0
		}
		s.Metrics = append(s.Metrics,
			Metric{Name: "used", Value: round2(used), Unit: "%", Rule: RuleFS, Max: float64(f.Total)},
			Metric{Name: "free", Value: float64(f.Avail), Unit: "B", Max: float64(f.Total)})
		s.Text = model.T("monitor64.txt.free_of", "free", bytesText(f.Avail), "total", bytesText(f.Total))
	}
	if f.InodesTotal > 0 { // btrfs und FAT melden keine Inodes: dort gibt es die Grenze nicht
		in := round2(float64(f.InodesTotal-min(f.InodesFree, f.InodesTotal)) / float64(f.InodesTotal) * 100)
		s.Metrics = append(s.Metrics, Metric{Name: "inodes", Value: in, Unit: "%", Rule: RuleFSInodes})
		if in >= 50 { // im Text erst, wenn es auffaellt
			s.Text = model.Join(s.Text, model.T("monitor64.txt.inodes_used", "n", fmt.Sprintf("%.0f", in)))
		}
	}
	if f.ReadOnly {
		s.Text = model.Join(s.Text, model.T("monitor64.txt.readonly"))
	}
	return s
}

// mapDisks fasst I/O (diskstats) und SMART je Platte zusammen; Schluessel ist die Seriennummer (stabil bei sda/sdb-Wechsel).
func mapDisks(prev, cur *m64proto.Report, dt float64) []Service {
	type acc struct {
		s      Service
		hasIO  bool
		smart  *m64proto.SMART
		sortBy string
	}
	byKey := map[string]*acc{}
	var order []string
	get := func(serial, name, model string) *acc {
		key := "disk:" + firstNonEmpty(serial, name)
		a, ok := byKey[key]
		if !ok {
			a = &acc{s: Service{Key: key, Name: diskName(name, model), Kind: "disk", Default: true}, sortBy: name}
			byKey[key] = a
			order = append(order, key)
		}
		return a
	}
	prevIO := map[string]m64proto.DiskIO{}
	if prev != nil {
		for _, d := range prev.Disks {
			prevIO[d.Name] = d
		}
	}
	// Dieselbe Seriennummer an mehreren Platten stammt vom USB-Adapter, nicht von der Platte (gleiche Adapter melden
	// oft dieselbe): sie taugt dann nicht als Schluessel – die Platten fielen sonst zu einem Dienst zusammen. Es
	// gilt die Seriennummer aus SMART bzw. der Geraetename.
	serials := map[string]int{}
	for _, d := range cur.Disks {
		if d.Serial != "" {
			serials[d.Serial]++
		}
	}
	shared := func(serial string) bool { return serial != "" && serials[serial] > 1 }
	for _, d := range cur.Disks {
		if shared(d.Serial) {
			d.Serial = ""
		}
		a := get(d.Serial, d.Name, d.Model)
		a.hasIO = true
		if p, ok := prevIO[d.Name]; ok && dt > 0 {
			rb, ok1 := delta(p.ReadBytes, d.ReadBytes)
			wb, ok2 := delta(p.WriteBytes, d.WriteBytes)
			io, ok3 := delta(p.IOTimeMs, d.IOTimeMs)
			if ok1 && ok2 && ok3 {
				a.s.Metrics = append(a.s.Metrics,
					Metric{Name: "read", Value: math.Round(float64(rb) / dt), Unit: "B/s"},
					Metric{Name: "write", Value: math.Round(float64(wb) / dt), Unit: "B/s"},
					Metric{Name: "busy", Value: round2(math.Min(100, float64(io)/(dt*1000)*100)), Unit: "%"})
			}
		}
	}
	// Seriennummern aus diskstats (sysfs) – damit auch schlafende Platten ihren Schluessel behalten
	serialByName := map[string]string{}
	for _, d := range cur.Disks {
		if d.Serial != "" && !shared(d.Serial) {
			serialByName[d.Name] = d.Serial
		}
	}
	prevBySerial, prevByDev := map[string]m64proto.SMART{}, map[string]m64proto.SMART{}
	if prev != nil {
		for _, sm := range prev.SMART {
			if sm.Serial != "" {
				prevBySerial[sm.Serial] = sm
			} else {
				prevByDev[sm.Device] = sm
			}
		}
	}
	asleep := map[string]bool{} // schlafende Platten ohne Vorstand: SMART in dieser Runde nicht gelesen
	for i := range cur.SMART {
		sm := &cur.SMART[i]
		devName := strings.TrimPrefix(sm.Device, "/dev/")
		if shared(sm.Serial) { // vom Agent aus /sys ergaenzt (fillSmartSerials): gleiche Adapter-Seriennummer
			sm.Serial = ""
		}
		if sm.Serial == "" {
			sm.Serial = serialByName[devName]
		}
		if isStandby(sm.Error) { // Platte schlaeft: letzten Stand behalten statt "nicht lesbar"
			p, ok := prevBySerial[sm.Serial]
			if !ok && sm.Serial == "" {
				p, ok = prevByDev[sm.Device]
			}
			if ok && p.Error == "" && (sm.Serial == "" || p.Serial == sm.Serial) {
				cur.SMART[i] = p
				sm = &cur.SMART[i]
			} else {
				asleep["disk:"+firstNonEmpty(sm.Serial, devName)] = true
				continue // ohne Vorstand: nur I/O (Dienst bleibt ueber die Seriennummer aus sysfs erhalten)
			}
		}
		name := strings.TrimPrefix(sm.Device, "/dev/")
		// Platte schon aus diskstats bekannt? (gleicher Name, aber Seriennummer erst aus SMART)
		if sm.Serial != "" {
			if a, ok := byKey["disk:"+name]; ok {
				delete(byKey, "disk:"+name)
				a.s.Key = "disk:" + sm.Serial
				byKey[a.s.Key] = a
				for j, k := range order {
					if k == "disk:"+name {
						order[j] = a.s.Key
					}
				}
			}
		}
		a := get(sm.Serial, name, sm.Model)
		if sm.Model != "" && !strings.Contains(a.s.Name, "(") {
			a.s.Name = diskName(name, sm.Model)
		}
		a.smart = sm
	}
	prevSmart := map[string]m64proto.SMART{}
	if prev != nil {
		for _, sm := range prev.SMART {
			prevSmart[firstNonEmpty(sm.Serial, sm.Device)] = sm
		}
	}
	var out []Service
	for _, k := range order {
		a := byKey[k]
		if a.smart == nil && asleep[k] {
			// Bedingungen der SMART-Regeln unbekannt (nicht "erfuellt nicht"): eine bestaetigte bleibt bestehen
			a.s.Facts = append(a.s.Facts, Fact{Code: "smart_standby"})
		}
		if a.smart != nil {
			sm := a.smart
			var parts []string
			if sm.Error == "" {
				a.s.Smart = smartDetail(sm, cur.Time)
			}
			if sm.Error != "" {
				parts = append(parts, model.T("monitor64.txt.smart_unreadable"))
				a.s.Facts = append(a.s.Facts, Fact{Code: "smart_unreadable", Text: hostText(sm.Error)})
			} else if sm.Passed != nil {
				if *sm.Passed {
					parts = append(parts, "SMART ok")
				} else {
					parts = append(parts, "SMART FAILED")
					a.s.Facts = append(a.s.Facts, Fact{Code: "smart_failed", Text: model.T("monitor64.txt.smart_overall_failed")})
				}
			}
			if sm.TempC != nil {
				rule := RuleDiskTemp
				if sm.Type == "nvme" {
					rule = RuleNVMeTemp
				}
				a.s.Metrics = append(a.s.Metrics, Metric{Name: "temp", Value: round2(*sm.TempC), Unit: "°C", Rule: rule})
				parts = append(parts, fmt.Sprintf("%.0f °C", *sm.TempC))
			}
			if sm.WearPercentUsed != nil {
				a.s.Metrics = append(a.s.Metrics, Metric{Name: "wear", Value: round2(*sm.WearPercentUsed), Unit: "%", Rule: RuleWear})
				parts = append(parts, model.T("monitor64.txt.wear", "v", fmt.Sprintf("%.0f", *sm.WearPercentUsed)))
			}
			sectors := uint64(0)
			for _, v := range []*uint64{sm.Reallocated, sm.Pending, sm.Uncorrectable} {
				if v != nil {
					sectors += *v
				}
			}
			addCounter := func(name string, v *uint64) {
				if v != nil {
					a.s.Metrics = append(a.s.Metrics, Metric{Name: name, Value: float64(*v)})
				}
			}
			addCounter("realloc", sm.Reallocated)
			addCounter("pending", sm.Pending)
			addCounter("uncorr", sm.Uncorrectable)
			addCounter("crc", sm.CRCErrors)
			addCounter("media_err", sm.MediaErrors)
			if sectors > 0 {
				code := "smart_sectors"
				if p, ok := prevSmart[firstNonEmpty(sm.Serial, sm.Device)]; ok && p.Pending != nil && sm.Pending != nil && *p.Pending < *sm.Pending {
					code = "smart_sectors_rising" // nur steigende ausstehende Sektoren (Plan)
				}
				a.s.Facts = append(a.s.Facts, Fact{Code: code, Text: model.T("monitor64.txt.sectors_bad", "n", sectors)})
				parts = append(parts, model.T("monitor64.txt.sectors", "n", sectors))
			}
			if sm.MediaErrors != nil && *sm.MediaErrors > 0 {
				a.s.Facts = append(a.s.Facts, Fact{Code: "smart_sectors", Text: model.T("monitor64.txt.media_errors", "n", *sm.MediaErrors)})
			}
			if sm.CriticalWarning != nil && *sm.CriticalWarning != 0 {
				a.s.Facts = append(a.s.Facts, Fact{Code: "smart_failed", Text: model.T("monitor64.txt.nvme_warning", "v", fmt.Sprintf("0x%x", *sm.CriticalWarning))})
			}
			a.s.Text = strings.Join(parts, " · ")
		}
		out = append(out, a.s)
	}
	return out
}

func sectorsOf(sm m64proto.SMART) uint64 {
	n := uint64(0)
	for _, v := range []*uint64{sm.Reallocated, sm.Pending, sm.Uncorrectable} {
		if v != nil {
			n += *v
		}
	}
	return n
}

// mapNet: physische Ports, Bonds und Bridges (keine virtuellen Schnittstellen wie veth/tap/docker).
func mapNet(prev, cur *m64proto.Report, dt float64) []Service {
	prevIf := map[string]m64proto.NetIf{}
	if prev != nil {
		for _, n := range prev.Net {
			prevIf[n.Name] = n
		}
	}
	var out []Service
	for _, n := range cur.Net {
		if n.Kind == "virtual" || n.Name == "lo" {
			continue
		}
		s := Service{Key: "if:" + n.Name, Name: model.Raw(n.Name), Kind: "if", Default: n.Up}
		if n.SpeedMbit > 0 {
			s.Name = fmt.Sprintf("%s (%s)", model.Raw(n.Name), speedText(n.SpeedMbit))
		}
		state := "down"
		if n.Up {
			state = "up"
		}
		if p, ok := prevIf[n.Name]; ok && dt > 0 {
			rx, ok1 := delta(p.RxBytes, n.RxBytes)
			tx, ok2 := delta(p.TxBytes, n.TxBytes)
			if ok1 && ok2 {
				in, outb := float64(rx)*8/dt/1e6, float64(tx)*8/dt/1e6
				s.Metrics = append(s.Metrics, Metric{Name: "in", Value: round2(in), Unit: "Mbit/s"}, Metric{Name: "out", Value: round2(outb), Unit: "Mbit/s"})
				if n.SpeedMbit > 0 {
					s.Metrics = append(s.Metrics, Metric{Name: "util", Value: round2(math.Max(in, outb) / float64(n.SpeedMbit) * 100), Unit: "%", Rule: RuleIfUtil})
				}
				s.Text = fmt.Sprintf("↓ %s · ↑ %s", mbitText(in), mbitText(outb))
			}
			rp, ok3 := delta(p.RxPackets, n.RxPackets)
			tp, ok4 := delta(p.TxPackets, n.TxPackets)
			// Fehler ohne Verwerfungen (rx_dropped steigt auch bei harmlosen Frames, z. B. LLDP) und ohne
			// zusaetzliches CRC (rx_errors enthaelt die CRC-Fehler schon)
			re, ok5 := delta(p.RxErrors, n.RxErrors)
			te, ok6 := delta(p.TxErrors, n.TxErrors)
			if ok3 && ok4 && ok5 && ok6 {
				rate := 0.0
				if rp+tp > 0 {
					rate = float64(re+te) / float64(rp+tp) * 100
				}
				s.Metrics = append(s.Metrics, Metric{Name: "errrate", Value: round4(rate), Unit: "%", Rule: RuleIfErrRate}, Metric{Name: "errors", Value: float64(re + te)})
				if rd, okd := delta(p.RxDropped+p.TxDropped, n.RxDropped+n.TxDropped); okd {
					s.Metrics = append(s.Metrics, Metric{Name: "drops", Value: float64(rd)})
				}
				if re+te > 0 {
					s.Text = model.Join(s.Text, model.T("monitor64.txt.errors_n", "n", re+te))
				}
			}
		}
		if s.Text == "" {
			s.Text = state
		} else if !n.Up {
			s.Text = "down · " + s.Text
		}
		out = append(out, s)
	}
	return out
}

func mapBond(b m64proto.Bond) Service {
	s := Service{Key: "bond:" + b.Name, Name: model.Raw(b.Name), Kind: "bond", Default: true}
	up := 0
	var down []string
	for _, m := range b.Members {
		if strings.EqualFold(m.MII, "up") {
			up++
		} else {
			down = append(down, m.Name)
		}
	}
	lacp := strings.Contains(strings.ToLower(b.Mode), "802.3ad")
	if lacp {
		s.Name = model.Raw(b.Name) + " (LACP)"
	}
	s.Metrics = []Metric{{Name: "members_up", Value: float64(up)}, {Name: "members", Value: float64(len(b.Members))}}
	s.Text = model.T("monitor64.txt.active_of", "n", up, "total", len(b.Members))
	if len(down) > 0 {
		list := hostText(strings.Join(down, ", ")) // Namen vom Host; ohne Namen "Mitglied n" (Prometheus)
		s.Facts = append(s.Facts, Fact{Code: "bond_member_down", Text: list + " down"})
		s.Text += " – " + list + " down"
	}
	if lacp && b.AggregateID > 0 {
		var other []string
		for _, m := range b.Members {
			if strings.EqualFold(m.MII, "up") && m.AggregateID > 0 && m.AggregateID != b.AggregateID {
				other = append(other, m.Name)
			}
		}
		if len(other) > 0 {
			s.Facts = append(s.Facts, Fact{Code: "lacp_mismatch", Text: model.T("monitor64.txt.lacp_other_agg", "list", model.Sub(hostText(strings.Join(other, ", "))))})
			s.Text += " – " + model.T("monitor64.txt.lacp_mismatch", "list", model.Sub(hostText(strings.Join(other, ", "))))
		}
	}
	return s
}

func mapRAID(r m64proto.RAID) Service {
	s := Service{Key: "raid:" + r.Name, Name: "RAID " + model.Raw(r.Name), Kind: "raid", Default: true,
		Metrics: []Metric{{Name: "active", Value: float64(r.Active)}, {Name: "devices", Value: float64(r.Devices)}}}
	s.Text = model.Join(model.Raw(r.Level), model.Raw(r.State), model.T("monitor64.txt.active_of", "n", r.Active, "total", r.Devices))
	if r.SyncPercent != nil {
		s.Text += fmt.Sprintf(" · Sync %.1f %%", *r.SyncPercent)
	}
	st := strings.ToLower(r.State)
	if strings.Contains(st, "degraded") || strings.Contains(st, "fail") || r.Failed > 0 || (r.Devices > 0 && r.Active < r.Devices && r.SyncPercent == nil) {
		s.Facts = append(s.Facts, Fact{Code: "raid_degraded", Text: s.Text})
	}
	return s
}

func mapZFS(z m64proto.ZPool) Service {
	s := Service{Key: "zfs:" + z.Name, Name: "ZFS " + model.Raw(z.Name), Kind: "zfs", Default: true}
	if z.Size > 0 {
		s.Metrics = append(s.Metrics,
			Metric{Name: "used", Value: round2(float64(z.Alloc) / float64(z.Size) * 100), Unit: "%", Rule: RuleStore, Max: float64(z.Size)},
			Metric{Name: "free", Value: float64(z.Free), Unit: "B", Max: float64(z.Size)})
	}
	s.Text = model.Raw(z.Health)
	if z.Size > 0 { // ohne Groesse (z. B. node_exporter) kein "0 B frei"
		s.Text = model.Join(model.Raw(z.Health), model.T("monitor64.txt.free", "v", bytesText(z.Free)))
	}
	if z.FragPct > 0 {
		s.Metrics = append(s.Metrics, Metric{Name: "frag", Value: round2(z.FragPct), Unit: "%"})
		s.Text = model.Join(s.Text, model.T("monitor64.txt.zfs_frag", "n", fmt.Sprintf("%.0f", z.FragPct)))
	}
	if !strings.EqualFold(z.Health, "ONLINE") {
		s.Facts = append(s.Facts, Fact{Code: "zfs_degraded", Text: strings.TrimSpace(model.Raw(z.Health) + " " + hostText(z.Errors))})
	} else if e := zfsErrors(z.Errors); e != "" {
		s.Facts = append(s.Facts, Fact{Code: "zfs_degraded", Text: hostText(e)}) // ONLINE, aber Daten-/Pruefsummenfehler
	}
	return s
}

// maxBtrfs: hoechstens so viele btrfs-Dateisysteme je Bericht (wie im Agent).
const maxBtrfs = 32

// mapBtrfs: ein Dienst je btrfs-Dateisystem (nicht je Subvolume). Ein fehlendes Geraet zaehlt wie ein degradiertes
// RAID; Fehlerzaehler der Geraete (bleiben bis "btrfs device stats -z") sind eine Warnung. Die Belegung der
// Mount-Punkte steht bei den Dateisystemen.
func mapBtrfs(b m64proto.Btrfs) Service {
	id := firstNonEmpty(b.Label, b.UUID)
	if b.Label == "" && len(id) > 8 {
		id = id[:8]
	}
	s := Service{Key: "btrfs:" + id, Name: "Btrfs " + model.Raw(id), Kind: "btrfs", Default: true,
		Metrics: []Metric{{Name: "errors", Value: float64(b.Errors)}, {Name: "devices", Value: float64(b.Devices)}, {Name: "missing", Value: float64(b.Missing)}}}
	var parts []string
	if b.Profile != "" {
		parts = append(parts, model.Raw(b.Profile))
	}
	parts = append(parts, model.T("monitor64.txt.btrfs_devices", "n", b.Devices))
	if b.MetaTotal > 0 {
		meta := round2(float64(min(b.MetaUsed, b.MetaTotal)) / float64(b.MetaTotal) * 100)
		s.Metrics = append(s.Metrics, Metric{Name: "metadata", Value: meta, Unit: "%"})
		parts = append(parts, model.T("monitor64.txt.btrfs_meta", "n", fmt.Sprintf("%.0f", meta)))
	}
	if b.Missing > 0 {
		t := model.T("monitor64.txt.btrfs_missing", "n", b.Missing)
		s.Facts = append(s.Facts, Fact{Code: "raid_degraded", Text: t})
		parts = append(parts, t)
	}
	if b.Errors > 0 {
		t := model.T("monitor64.txt.btrfs_errors", "n", b.Errors)
		s.Facts = append(s.Facts, Fact{Code: "device_warn", Text: t})
		parts = append(parts, t)
	}
	s.Text = strings.Join(parts, " · ")
	return s
}

// zfsErrors: Fehlertext ohne den Hinweis "No known data errors" ("" = keine Fehler). Geraetefehler stehen dahinter
// ("No known data errors; Geraetefehler READ 0 WRITE 0 CKSUM 12") und zaehlen auch bei ONLINE.
func zfsErrors(raw string) string {
	var out []string
	for _, p := range strings.Split(raw, ";") {
		if p = strings.TrimSpace(p); p != "" && !strings.EqualFold(p, "no known data errors") {
			out = append(out, p)
		}
	}
	return strings.Join(out, "; ")
}

func mapLocal(l m64proto.LocalCheck) Service {
	l.Text = model.Raw(l.Text)             // Name und Text kommen vom Skript auf dem Host
	if r := []rune(l.Name); len(r) > 200 { // Name ist Teil des Schluessels: begrenzen
		l.Name = string(r[:200])
	}
	if len(l.Metrics) > 50 {
		l.Metrics = l.Metrics[:50]
	}
	s := Service{Key: "local:" + l.Name, Name: model.Raw(l.Name), Kind: "local", Default: true, Text: l.Text}
	for _, m := range l.Metrics {
		s.Metrics = append(s.Metrics, Metric{Name: m.Name, Value: m.Value})
	}
	state := l.State
	if state == -1 { // "P": aus den Metriken
		state = 0
		for _, m := range l.Metrics {
			if m.Crit != nil && m.Value >= *m.Crit {
				state = max(state, 2)
			} else if m.Warn != nil && m.Value >= *m.Warn {
				state = max(state, 1)
			}
		}
	}
	switch state {
	case 1:
		s.Facts = append(s.Facts, Fact{Code: "local_warn", Text: l.Text})
	case 2:
		s.Facts = append(s.Facts, Fact{Code: "local_crit", Text: l.Text})
	case 3:
		s.Facts = append(s.Facts, Fact{Code: "local_unknown", Text: l.Text})
	}
	return s
}

// delta: Zaehler-Differenz; false bei Ueberlauf/Neustart (neuer Wert kleiner).
func delta(old, cur uint64) (uint64, bool) {
	if cur < old {
		return 0, false
	}
	return cur - old, true
}

func kindOrder(k string) int {
	order := []string{"uptime", "cpu", "load", "mem", "swap", "temp", "systemd", "updates", "reboot", "ups", "printer", "supply", "tray", "fs",
		"store", "zfs", "btrfs", "raid", "disk", "if", "bond", "poe", "wlan", "fan", "psu", "hw", "winsvc", "local", "oid", "traps"}
	for i, o := range order {
		if o == k {
			return i
		}
	}
	return len(order)
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }
func round4(v float64) float64 { return math.Round(v*10000) / 10000 }

func firstNonEmpty(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}

func limitList(l []string, n int) []string {
	if len(l) <= n {
		return l
	}
	return append(append([]string{}, l[:n]...), fmt.Sprintf("+%d", len(l)-n))
}

// bytesText formatiert Bytes (1000er-Einheiten wie bei Plattengroessen).
func bytesText(b uint64) string {
	f := float64(b)
	for _, u := range []string{"B", "KB", "MB", "GB", "TB", "PB"} {
		if f < 1000 || u == "PB" {
			if u == "B" {
				return fmt.Sprintf("%d B", b)
			}
			return strings.Replace(fmt.Sprintf("%.1f %s", f, u), ".", ",", 1)
		}
		f /= 1000
	}
	return ""
}

func speedText(mbit int) string {
	if mbit >= 1000 && mbit%1000 == 0 {
		return fmt.Sprintf("%d Gbit/s", mbit/1000)
	}
	if mbit >= 1000 {
		return strings.Replace(fmt.Sprintf("%.1f Gbit/s", float64(mbit)/1000), ".", ",", 1)
	}
	return fmt.Sprintf("%d Mbit/s", mbit)
}

func mbitText(v float64) string {
	if v >= 1000 {
		return strings.Replace(fmt.Sprintf("%.1f Gbit/s", v/1000), ".", ",", 1)
	}
	if v >= 10 {
		return fmt.Sprintf("%.0f Mbit/s", v)
	}
	return strings.Replace(fmt.Sprintf("%.1f Mbit/s", v), ".", ",", 1)
}

// diskName: "sda (Modell)".
func diskName(name, model_ string) string {
	if model_ == "" {
		return model.Raw(name)
	}
	return model.Raw(name) + " (" + model.Raw(model_) + ")"
}

// noteKeys: Hinweis-Codes der Agents und der SSH-Abfrage (m64proto.Hint) mit ihrem Text; Werte heissen a und b.
var noteKeys = map[string]string{
	"reading": "monitor64.note.reading", "timeout": "monitor64.note.timeout", "not_found": "monitor64.note.not_found",
	"format": "monitor64.note.format", "no_systemd": "monitor64.note.no_systemd", "no_pkg_manager": "monitor64.note.no_pkg_manager",
	"upgrade_locked": "monitor64.note.upgrade_locked",
	"sec_unknown":    "monitor64.note.sec_unknown", "not_parsable": "monitor64.note.not_parsable", "no_output": "monitor64.note.no_output",
	"incomplete": "monitor64.note.incomplete", "no_smart_disks": "monitor64.note.no_smart_disks", "no_json": "monitor64.note.no_json",
	"smart_unavail": "monitor64.note.smart_unavail", "smart_disabled": "monitor64.note.smart_disabled",
	"dev_unreadable": "monitor64.note.dev_unreadable", "unreadable": "monitor64.note.unreadable",
	"unknown_error": "monitor64.note.unknown_error", "no_count": "monitor64.note.no_count", "missing": "monitor64.note.missing",
	"hung": "monitor64.note.hung", "exit_code": "monitor64.note.exit_code", "no_output_of": "monitor64.note.no_output_of",
	"sudo_denied": "monitor64.note.sudo_denied", "too_large": "monitor64.note.too_large", "dev_errors": "monitor64.note.dev_errors",
	"slow_failed": "monitor64.note.slow_failed", "member": "monitor64.note.member", "pkg_missing": "monitor64.note.pkg_missing",
	"no_repo": "monitor64.note.no_repo", "no_vuln_db": "monitor64.note.no_vuln_db", "running": "monitor64.note.running",
	"no_disks": "monitor64.note.no_disks", "counters_unreadable": "monitor64.note.counters_unreadable", "larger_than": "monitor64.note.larger_than",
	"pacman_local": "monitor64.note.pacman_local", "reboot_cbs": "monitor64.note.reboot_cbs", "reboot_rename": "monitor64.note.reboot_rename",
	"reboot_pfro_old": "monitor64.note.reboot_pfro_old",
}

// hostText macht aus einem Text des Hosts (Abschnittsfehler, Hinweis, SMART-Fehler) einen Text fuer die Anzeige:
// bekannte Hinweis-Codes werden uebersetzbar, alles andere ist freier Text vom Host (model.Raw). Texte aelterer
// Agents (deutsch, ohne Code) bleiben damit unveraendert.
// rebootReasons uebersetzt die Gruende aelterer Windows-Agents (bis 0.1.9: rohe Registry-Namen) in Hinweis-Codes.
func rebootReasons(l []string) []string {
	out := make([]string, len(l))
	for i, p := range l {
		switch p {
		case "Component Based Servicing":
			p = m64proto.HintRebootCBS
		case "PendingFileRenameOperations":
			p = m64proto.HintRebootPFROOld
		}
		out[i] = p
	}
	return out
}

func hostText(s string) string {
	token := false // direkt davor steht ein Token: Abstand halten, sonst wuerde der folgende Text dazugelesen
	return m64proto.ReplaceHints(s, func(code string, args []string) (string, bool) {
		key, ok := noteKeys[code]
		if !ok {
			return "", false
		}
		var kv []any
		for i, a := range args {
			if i < 2 {
				kv = append(kv, string(rune('a'+i)), a)
			}
		}
		pre := ""
		if token {
			pre = " "
		}
		token = true
		return pre + model.T(key, kv...), true
	}, func(t string) string {
		if t == "" {
			return ""
		}
		t = model.Raw(t)
		if c := t[0]; token && (c == '.' || c == '-' || c == '_' || c == '~' || c == '%' || c == '+' || c == '=' || c == '&' || c == '?' ||
			c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			t = " " + t
		}
		token = false
		return t
	})
}

// isStandby: SMART meldet eine schlafende Platte (auch EPC-Zustaende wie STANDBY_Y).
func isStandby(e string) bool {
	return e == m64linux.SmartErrStandby || strings.Contains(strings.ToLower(e), "standby")
}

// dedupeKeys: doppelte Dienst-Schluessel (z. B. Multipath ohne Seriennummer) bekommen einen Zusatz, damit das
// Erkennen nicht an UNIQUE(host_uid, key) scheitert.
func dedupeKeys(in []Service) []Service {
	seen := map[string]int{}
	for i := range in {
		k := in[i].Key
		if n := seen[k]; n > 0 {
			in[i].Key = fmt.Sprintf("%s#%d", k, n+1)
		}
		seen[k]++
	}
	return in
}
