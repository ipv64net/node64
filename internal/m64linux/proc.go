package m64linux

import (
	"errors"
	"strconv"
	"strings"

	"github.com/ipv64net/node64/internal/m64proto"
)

var errFormat = errors.New(m64proto.HintFormat)

// ParseStat liest /proc/stat: Summenzeile "cpu" und Zahl der Kerne ("cpu0", "cpu1", ...).
func ParseStat(b []byte) (*m64proto.CPU, error) {
	var c *m64proto.CPU
	cores := 0
	for _, ln := range lines(b) {
		f := strings.Fields(ln)
		if len(f) < 5 || !strings.HasPrefix(f[0], "cpu") {
			continue
		}
		if f[0] != "cpu" {
			if _, err := strconv.Atoi(f[0][3:]); err == nil {
				cores++
			}
			continue
		}
		v := make([]uint64, 8)
		for i := 0; i < 8 && i+1 < len(f); i++ {
			v[i] = u64(f[i+1])
		}
		c = &m64proto.CPU{User: v[0], Nice: v[1], System: v[2], Idle: v[3], IOWait: v[4], IRQ: v[5], SoftIRQ: v[6], Steal: v[7]}
	}
	if c == nil {
		return nil, errFormat
	}
	if cores == 0 {
		cores = 1
	}
	c.Cores = cores
	return c, nil
}

// ParseMeminfo liest /proc/meminfo (kB -> Bytes). Fehlt MemAvailable (Kernel < 3.14), wird es geschaetzt.
func ParseMeminfo(b []byte) (*m64proto.Mem, error) {
	vals := map[string]uint64{}
	for _, ln := range lines(b) {
		k, rest, ok := strings.Cut(ln, ":")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) == 0 {
			continue
		}
		v := u64(f[0])
		if len(f) > 1 && strings.EqualFold(f[1], "kB") {
			v *= 1024
		}
		vals[k] = v
	}
	total, ok := vals["MemTotal"]
	if !ok || total == 0 {
		return nil, errFormat
	}
	avail, ok := vals["MemAvailable"]
	if !ok {
		avail = vals["MemFree"] + vals["Buffers"] + vals["Cached"]
		if avail > total {
			avail = total
		}
	}
	return &m64proto.Mem{Total: total, Available: avail, SwapTotal: vals["SwapTotal"], SwapFree: vals["SwapFree"]}, nil
}

// ParseVmstat liest die Zaehler pswpin und pswpout aus /proc/vmstat bzw. memory.stat einer cgroup (ein- bzw.
// ausgelagerte Seiten seit dem Start, #327); nil = Zeile fehlt oder ist keine Zahl.
func ParseVmstat(b []byte) (in, out *uint64) {
	for _, ln := range lines(b) {
		f := strings.Fields(ln)
		if len(f) != 2 || (f[0] != "pswpin" && f[0] != "pswpout") {
			continue
		}
		v, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil {
			continue
		}
		if f[0] == "pswpin" {
			in = ptrU64(v)
		} else {
			out = ptrU64(v)
		}
	}
	return in, out
}

// ParsePressure liest avg60 der Zeilen "some" und "full" aus /proc/pressure/memory bzw. memory.pressure einer cgroup
// (PSI, Prozent von 0 bis 100); nil = Zeile fehlt oder ist nicht lesbar.
func ParsePressure(b []byte) (some, full *float64) {
	for _, ln := range lines(b) {
		f := strings.Fields(ln)
		if len(f) < 2 || (f[0] != "some" && f[0] != "full") {
			continue
		}
		for _, kv := range f[1:] {
			s, ok := strings.CutPrefix(kv, "avg60=")
			if !ok {
				continue
			}
			if v, err := strconv.ParseFloat(s, 64); err == nil && v >= 0 && v <= 100 {
				if f[0] == "some" {
					some = ptrF64(v)
				} else {
					full = ptrF64(v)
				}
			}
			break
		}
	}
	return some, full
}

// containerMarks: Teile des cgroup-Pfads von PID 1, an denen ein Container zu erkennen ist ("/lxc/101",
// "/system.slice/docker-<id>.scope", "/kubepods/...", "/machine.slice/libpod-<id>.scope").
var containerMarks = []string{"docker", "lxc", "kubepods", "libpod", "containerd", "crio"}

// inContainer: laeuft dieses System in einem Container (LXC, Docker, Podman, Kubernetes)? cgroup.events gibt es nur
// unterhalb der Wurzel der cgroups (v2) - ist die Datei in /sys/fs/cgroup sichtbar, ist das die cgroup eines
// Containers. Sonst (cgroup v1, Container mit den cgroups des Hosts) verraet es der cgroup-Pfad von PID 1; auf einem
// Host steht dort "/" oder "/init.scope".
func inContainer(src source) bool {
	if _, err := src.ReadFile("/sys/fs/cgroup/cgroup.events"); err == nil {
		return true
	}
	b, err := src.ReadFile("/proc/1/cgroup")
	if err != nil {
		return false
	}
	for _, ln := range lines(b) {
		f := strings.SplitN(ln, ":", 3) // Hierarchie:Controller:Pfad
		if len(f) != 3 {
			continue
		}
		for _, mk := range containerMarks {
			if strings.Contains(f[2], mk) {
				return true
			}
		}
	}
	return false
}

// readMemActivity ergaenzt Swap-Aktivitaet und Speicherdruck (#327). Fehlt eine Datei (alter Kernel, PSI
// abgeschaltet), fehlen die Werte - ohne Fehler und ohne Hinweis. memory.pressure der cgroup (v2) gilt in einem
// Container fuer den Container; auf dem Host ist es die Wurzel und zeigt dasselbe wie /proc/pressure/memory.
// /proc/vmstat zeigt in einem Container die Zaehler des ganzen Hosts (lxcfs bildet die Datei nicht ab) - jeder
// Container meldete sonst das Einlagern des Hosts als sein eigenes. Dort zaehlen deshalb nur die Zaehler der cgroup
// (memory.stat, soweit der Kernel sie fuehrt); sonst gibt es im Container keine Swap-Aktivitaet.
func readMemActivity(src source, m *m64proto.Mem) {
	counters := "/proc/vmstat"
	if inContainer(src) {
		counters = "/sys/fs/cgroup/memory.stat"
	}
	if b, err := src.ReadFile(counters); err == nil {
		m.SwapIn, m.SwapOut = ParseVmstat(b)
	}
	for _, p := range []string{"/sys/fs/cgroup/memory.pressure", "/proc/pressure/memory"} {
		b, err := src.ReadFile(p)
		if err != nil {
			continue
		}
		if m.PressureSome, m.PressureFull = ParsePressure(b); m.PressureSome != nil {
			break
		}
	}
}

// ParseLoadavg liest /proc/loadavg.
func ParseLoadavg(b []byte) (*m64proto.Load, error) {
	f := strings.Fields(string(b))
	if len(f) < 3 {
		return nil, errFormat
	}
	var v [3]float64
	for i := range v {
		x, err := strconv.ParseFloat(f[i], 64)
		if err != nil {
			return nil, errFormat
		}
		v[i] = x
	}
	return &m64proto.Load{L1: v[0], L5: v[1], L15: v[2]}, nil
}

// ParseUptime liest /proc/uptime (Sekunden seit dem Start).
func ParseUptime(b []byte) (float64, error) {
	f := strings.Fields(string(b))
	if len(f) < 1 {
		return 0, errFormat
	}
	v, err := strconv.ParseFloat(f[0], 64)
	if err != nil || v < 0 {
		return 0, errFormat
	}
	return v, nil
}

// readProcBasics fuellt Uptime, CPU, Mem und Load aus der Quelle.
func readProcBasics(src source, r *m64proto.Report, want func(string) bool) {
	if b, err := src.ReadFile("/proc/uptime"); err == nil {
		if up, err := ParseUptime(b); err == nil {
			r.Uptime = up
		}
	}
	type item struct {
		sec, file string
		set       func([]byte) error
	}
	items := []item{
		{m64proto.SecCPU, "/proc/stat", func(b []byte) (err error) { r.CPU, err = ParseStat(b); return }},
		{m64proto.SecMem, "/proc/meminfo", func(b []byte) (err error) { r.Mem, err = ParseMeminfo(b); return }},
		{m64proto.SecLoad, "/proc/loadavg", func(b []byte) (err error) { r.Load, err = ParseLoadavg(b); return }},
	}
	for _, it := range items {
		if !want(it.sec) {
			continue
		}
		b, err := src.ReadFile(it.file)
		if err == nil {
			err = it.set(b)
			if err != nil {
				err = errors.New(it.file + ": " + err.Error())
			}
		}
		addErr(r, it.sec, err)
	}
	if r.Mem != nil && want(m64proto.SecMem) {
		readMemActivity(src, r.Mem)
	}
	if r.CPU != nil && want(m64proto.SecCPU) && inContainer(src) {
		containerCPU(src, r.CPU, r.Uptime)
	}
}

// containerCPU ersetzt in einem Container (cgroup v2) die Zaehler aus /proc/stat durch die CPU-Zeit des Containers
// (Forum 5454). /proc/stat zeigt dort die Last des ganzen Hosts: lxcfs blendet nur Kerne aus, die Zeiten kann es unter
// cgroup v2 nicht je Container liefern, und ohne lxcfs (Docker) ist es die Datei des Hosts. cpu.stat der cgroup fuehrt
// die verbrauchte Zeit des Containers. Die Node rechnet mit Differenzen der Zaehler (monitor64.mapCPU): Gesamtzeit ist
// deshalb Kerne x Laufzeit, Leerlauf der Rest; I/O-Wartezeit und Steal gibt es je Container nicht. Einheit wie in
// /proc/stat (1/100 s). Kerne: so viele, wie der Container nutzen darf (containerCores). Fehlt cpu.stat (cgroup v1,
// dort bildet lxcfs die Zeiten je Container ab) oder die Laufzeit, bleibt es bei /proc/stat.
func containerCPU(src source, c *m64proto.CPU, uptime float64) {
	b, err := src.ReadFile("/sys/fs/cgroup/cpu.stat")
	if err != nil || uptime <= 0 {
		return
	}
	var usage, user, system uint64
	found := false
	for _, ln := range lines(b) {
		f := strings.Fields(ln)
		if len(f) != 2 {
			continue
		}
		switch f[0] {
		case "usage_usec":
			usage, found = u64(f[1]), true
		case "user_usec":
			user = u64(f[1])
		case "system_usec":
			system = u64(f[1])
		}
	}
	if !found {
		return
	}
	if user+system != usage { // aeltere Kernel fuehren nur usage_usec
		user, system = usage, 0
	}
	cores := containerCores(src, c.Cores)
	total := uint64(float64(cores) * uptime * 100)
	used := usage / 10000
	idle := uint64(0)
	if total > used {
		idle = total - used
	}
	*c = m64proto.CPU{Cores: cores, User: user / 10000, System: used - user/10000, Idle: idle}
}

// containerCores: Kerne, die der Container nutzen darf - hoechstens die aus /proc/stat (visible), weniger, wenn die
// cgroup ihn auf einzelne Kerne (cpuset.cpus.effective, Proxmox "Kerne") oder auf Rechenzeit (cpu.max, Docker --cpus,
// aufgerundet) begrenzt. Eine Grenze an der uebergeordneten cgroup (Proxmox "CPU-Limit") sieht der Container nicht.
func containerCores(src source, visible int) int {
	n := visible
	if b, err := src.ReadFile("/sys/fs/cgroup/cpuset.cpus.effective"); err == nil {
		if k := cpuListLen(strings.TrimSpace(string(b))); k > 0 && k < n {
			n = k
		}
	}
	if b, err := src.ReadFile("/sys/fs/cgroup/cpu.max"); err == nil {
		if f := strings.Fields(string(b)); len(f) == 2 && f[0] != "max" {
			if quota, period := u64(f[0]), u64(f[1]); quota > 0 && period > 0 {
				if k := int((quota + period - 1) / period); k < n {
					n = k
				}
			}
		}
	}
	if n < 1 {
		n = 1
	}
	return n
}

// cpuListLen zaehlt die Kerne einer Liste wie "0-3,8,10-11" (0 = leer oder unlesbar).
func cpuListLen(s string) int {
	n := 0
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		lo, hi, isRange := strings.Cut(part, "-")
		a, err := strconv.Atoi(lo)
		if err != nil || a < 0 {
			return 0
		}
		b := a
		if isRange {
			if b, err = strconv.Atoi(hi); err != nil || b < a {
				return 0
			}
		}
		n += b - a + 1
	}
	return n
}
