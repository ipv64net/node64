package m64linux

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/m64proto"
)

// Swap-Aktivitaet und Speicherdruck (#327): Parser fuer /proc/vmstat und die PSI-Datei, beide Wege (Skript, Agent).

// Auszug aus /proc/vmstat (Debian 12, Kernel 6.1): die Datei hat rund 170 Zeilen, daneben aehnliche Namen.
const vmstatSample = `nr_free_pages 1503420
nr_zone_inactive_anon 61526
nr_zone_active_anon 2217
nr_swapcached 312
pgpgin 5731918
pgpgout 28653498
pswpin 1241
pswpout 73260
pgalloc_dma 0
pgalloc_normal 46930311
pgfault 51722984
pgmajfault 20934
thp_swpout 0
thp_swpout_fallback 0
swap_ra 733
swap_ra_hit 412
zswpin 17
zswpout 99
`

// /proc/pressure/memory (Kernel ab 4.20) bzw. memory.pressure einer cgroup v2.
const pressureSample = `some avg10=0.00 avg60=12.34 avg300=3.07 total=48213377
full avg10=0.00 avg60=1.50 avg300=0.41 total=9120045
`

func TestParseVmstat(t *testing.T) {
	in, out := ParseVmstat([]byte(vmstatSample))
	if in == nil || out == nil || *in != 1241 || *out != 73260 {
		t.Fatalf("pswpin/pswpout: %v %v", in, out)
	}
	// Zaehler 0 ist ein Wert (nie ausgelagert), kein "fehlt"
	if in, out = ParseVmstat([]byte("pswpin 0\npswpout 0\n")); in == nil || out == nil || *in != 0 || *out != 0 {
		t.Fatalf("0: %v %v", in, out)
	}
	// Kernel ohne die Zaehler, leere und kaputte Datei: Werte fehlen, kein Fehler
	for _, s := range []string{"", "nr_free_pages 1\nzswpin 5\nswap_ra 3\n", "pswpin\npswpout x\n", "pswpin -1\npswpout 1.5\n", "pswpin 1 2\n",
		"\x00\xff Muell", "pswpin 99999999999999999999999\n"} {
		if in, out := ParseVmstat([]byte(s)); in != nil || out != nil {
			t.Errorf("%q: %v %v, erwartet nil", s, in, out)
		}
	}
	// nur einer der beiden
	if in, out = ParseVmstat([]byte("pswpout 7\r\n")); in != nil || out == nil || *out != 7 {
		t.Fatalf("nur pswpout: %v %v", in, out)
	}
}

func TestParsePressure(t *testing.T) {
	some, full := ParsePressure([]byte(pressureSample))
	if some == nil || full == nil || *some != 12.34 || *full != 1.5 {
		t.Fatalf("some/full: %v %v", some, full)
	}
	if some, full = ParsePressure([]byte("some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n")); some == nil || full == nil || *some != 0 || *full != 0 {
		t.Fatalf("0: %v %v", some, full)
	}
	// nur "some" (wie cpu.pressure aelterer Kernel)
	if some, full = ParsePressure([]byte("some avg10=1.00 avg60=2.00 avg300=3.00 total=4\n")); some == nil || *some != 2 || full != nil {
		t.Fatalf("nur some: %v %v", some, full)
	}
	// PSI abgeschaltet (leer), kaputt, ausserhalb 0-100, keine Zahl: Werte fehlen
	for _, s := range []string{"", "some\nfull\n", "some avg10=0.00 avg300=0.00 total=0\n", "some avg10=0.00 avg60=abc\nfull avg60=\n",
		"some avg60=NaN\nfull avg60=Inf\n", "some avg60=250.00\nfull avg60=-1\n", "irgendwas avg60=5.00\n", "\x00\xff"} {
		if some, full := ParsePressure([]byte(s)); some != nil || full != nil {
			t.Errorf("%q: %v %v, erwartet nil", s, some, full)
		}
	}
}

// Skript-Weg: die Abschnitte file:/proc/vmstat und file:/proc/pressure/memory fuellen Mem; fehlen sie (alter Kernel,
// PSI abgeschaltet, aeltere Skript-Ausgabe), fehlen die Werte ohne Fehler und ohne Hinweis.
func TestScriptMemActivity(t *testing.T) {
	base := "\n<<<m64:start>>>\n1\n\n<<<m64:file:/proc/meminfo>>>\nMemTotal: 1000 kB\nMemAvailable: 400 kB\nSwapTotal: 100 kB\nSwapFree: 60 kB\n" +
		"\n<<<m64:file:/proc/stat>>>\ncpu 1 2 3 4 5 6 7 8\ncpu0 1 2 3 4 5 6 7 8\n\n<<<m64:file:/proc/loadavg>>>\n0.00 0.00 0.00 1/1 1\n" +
		"\n<<<m64:df>>>\nFilesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 100 50 50 50% /\n"
	parse := func(extra string) *m64proto.Report {
		t.Helper()
		r, err := ParseScriptOutput([]byte(base+extra+"\n<<<m64:end>>>\n"), time.Unix(1700000000, 0))
		if err != nil || r.Mem == nil {
			t.Fatalf("%v %+v", err, r)
		}
		return r
	}
	quiet := func(label string, r *m64proto.Report) { // weder Fehler noch Hinweis zum Abschnitt mem
		t.Helper()
		for _, e := range r.Errors {
			if e.Section == m64proto.SecMem {
				t.Fatalf("%s: Fehler %+v", label, r.Errors)
			}
		}
		for _, n := range r.Notes {
			if n.Section == m64proto.SecMem {
				t.Fatalf("%s: Hinweis %+v", label, r.Notes)
			}
		}
	}
	r := parse("")
	if m := r.Mem; m.SwapIn != nil || m.SwapOut != nil || m.PressureSome != nil || m.PressureFull != nil {
		t.Fatalf("ohne die Abschnitte: %+v", m)
	}
	quiet("ohne die Abschnitte", r)
	r = parse("\n<<<m64:file:/proc/vmstat>>>\npswpin 1241\npswpout 73260\n\n<<<m64:file:/proc/pressure/memory>>>\n" + pressureSample)
	if m := r.Mem; m.SwapIn == nil || *m.SwapIn != 1241 || m.SwapOut == nil || *m.SwapOut != 73260 || m.PressureSome == nil ||
		*m.PressureSome != 12.34 || m.PressureFull == nil || *m.PressureFull != 1.5 || m.SwapTotal != 100*1024 {
		t.Fatalf("mit den Abschnitten: %+v", m)
	}
	// im Container gilt die Datei der cgroup (Druck des Containers), nicht die des Hosts
	r = parse("\n<<<m64:file:/sys/fs/cgroup/memory.pressure>>>\nsome avg10=0.00 avg60=40.00 avg300=0.00 total=1\nfull avg10=0.00 avg60=20.00 avg300=0.00 total=1\n" +
		"\n<<<m64:file:/proc/pressure/memory>>>\n" + pressureSample)
	if m := r.Mem; m.PressureSome == nil || *m.PressureSome != 40 || m.PressureFull == nil || *m.PressureFull != 20 {
		t.Fatalf("cgroup: %+v", m)
	}
	// Datei der cgroup leer bzw. unlesbar: /proc/pressure/memory
	r = parse("\n<<<m64:file:/sys/fs/cgroup/memory.pressure>>>\n\n<<<m64:file:/proc/pressure/memory>>>\n" + pressureSample)
	if m := r.Mem; m.PressureSome == nil || *m.PressureSome != 12.34 {
		t.Fatalf("cgroup leer: %+v", m)
	}
	// kaputte Inhalte: Werte fehlen, der Rest des Berichts bleibt
	r = parse("\n<<<m64:file:/proc/vmstat>>>\npswpin viel\n\n<<<m64:file:/proc/pressure/memory>>>\nkaputt\n")
	if m := r.Mem; m.SwapIn != nil || m.SwapOut != nil || m.PressureSome != nil || m.PressureFull != nil || m.Total != 1000*1024 {
		t.Fatalf("kaputt: %+v", m)
	}
	quiet("kaputt", r)
	// das Skript liefert aus /proc/vmstat und memory.stat der cgroup nur die beiden Zaehler, dazu die Dateien, an denen
	// die Node einen Container erkennt, und beide PSI-Dateien
	for _, want := range []string{"m64_swapcnt /proc/vmstat /sys/fs/cgroup/memory.stat", "pswpin | pswpout)", `<"$m64_p"`,
		"m64_cat /sys/fs/cgroup/cgroup.events /proc/1/cgroup /sys/fs/cgroup/memory.pressure /proc/pressure/memory"} {
		if !strings.Contains(Script, want) {
			t.Errorf("Skript ohne %q", want)
		}
	}
	if strings.Contains(Script, "m64_cat /proc/vmstat") || strings.Contains(Script, "/proc/stat /proc/vmstat") {
		t.Error("/proc/vmstat wird ganz ausgegeben")
	}
}

// Agent-Weg: Collect liest dieselben Dateien; ohne sie fehlen die Felder im JSON (ein aelterer Agent sieht gleich aus).
func TestCollectMemActivity(t *testing.T) {
	root := t.TempDir()
	write := func(p, s string) {
		t.Helper()
		f := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("/proc/meminfo", "MemTotal: 1000 kB\nMemAvailable: 400 kB\nSwapTotal: 100 kB\nSwapFree: 60 kB\n")
	collect := func(secs ...string) *m64proto.Report {
		return Collect(context.Background(), Options{Root: root, Sections: secs, Cache: NewCache()})
	}
	r := collect(m64proto.SecMem)
	if r.Mem == nil || r.Mem.SwapIn != nil || r.Mem.PressureSome != nil || len(r.Errors) != 0 || len(r.Notes) != 0 {
		t.Fatalf("ohne die Dateien: %+v %+v %+v", r.Mem, r.Errors, r.Notes)
	}
	b, _ := json.Marshal(r)
	if s := string(b); strings.Contains(s, "swap_in") || strings.Contains(s, "swap_out") || strings.Contains(s, "psi_") {
		t.Fatalf("leere Felder im JSON: %s", s)
	}
	write("/proc/vmstat", vmstatSample)
	write("/proc/pressure/memory", pressureSample)
	r = collect(m64proto.SecMem)
	if m := r.Mem; m == nil || m.SwapIn == nil || *m.SwapIn != 1241 || m.SwapOut == nil || *m.SwapOut != 73260 ||
		m.PressureSome == nil || *m.PressureSome != 12.34 || m.PressureFull == nil || *m.PressureFull != 1.5 || len(r.Errors) != 0 {
		t.Fatalf("mit den Dateien: %+v %+v", r.Mem, r.Errors)
	}
	b, _ = json.Marshal(r)
	if s := string(b); !strings.Contains(s, `"swap_in":1241`) || !strings.Contains(s, `"swap_out":73260`) || !strings.Contains(s, `"psi_some":12.34`) || !strings.Contains(s, `"psi_full":1.5`) {
		t.Fatalf("JSON: %s", s)
	}
	// cgroup v2 (Agent im Container): die Datei des Containers geht vor
	write("/sys/fs/cgroup/memory.pressure", "some avg10=0.00 avg60=55.00 avg300=0.00 total=1\nfull avg10=0.00 avg60=5.00 avg300=0.00 total=1\n")
	if m := collect(m64proto.SecMem).Mem; m == nil || m.PressureSome == nil || *m.PressureSome != 55 || *m.PressureFull != 5 {
		t.Fatalf("cgroup: %+v", m)
	}
	// Abschnitt mem nicht gefragt: die Dateien werden nicht gelesen
	if r = collect(m64proto.SecLoad); r.Mem != nil {
		t.Fatalf("mem ohne Anfrage: %+v", r.Mem)
	}
}

// In einem Container zeigt /proc/vmstat die Zaehler des ganzen Hosts (nachgemessen: ein frisch gestarteter Container
// mit 64 MB meldet dieselben pswpin/pswpout wie sein Host). Dort zaehlen nur die Zaehler der cgroup; fuehrt der
// Kernel sie nicht, fehlt die Swap-Aktivitaet, statt die des Hosts dem Container zuzuschreiben.
func TestMemActivityInContainer(t *testing.T) {
	mk := func(files map[string]string) *m64proto.Report {
		t.Helper()
		root := t.TempDir()
		files["/proc/meminfo"] = "MemTotal: 1000 kB\nMemAvailable: 400 kB\nSwapTotal: 100 kB\nSwapFree: 60 kB\n"
		for p, s := range files {
			f := filepath.Join(root, filepath.FromSlash(p))
			if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(f, []byte(s), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		r := Collect(context.Background(), Options{Root: root, Sections: []string{m64proto.SecMem}, Cache: NewCache()})
		if r.Mem == nil || len(r.Errors) != 0 || len(r.Notes) != 0 {
			t.Fatalf("%+v %+v %+v", r.Mem, r.Errors, r.Notes)
		}
		return r
	}
	hostVmstat := "nr_free_pages 1\npswpin 249065\npswpout 459957\n"
	cases := []struct {
		name    string
		files   map[string]string
		in, out int64 // -1 = kein Wert
	}{
		{"Host (cgroup v2, PID 1 in init.scope)", map[string]string{"/proc/vmstat": hostVmstat, "/proc/1/cgroup": "0::/init.scope\n"}, 249065, 459957},
		{"Host ohne lesbares /proc/1/cgroup", map[string]string{"/proc/vmstat": hostVmstat}, 249065, 459957},
		{"Container cgroup v2 ohne eigene Zaehler", map[string]string{"/proc/vmstat": hostVmstat, "/sys/fs/cgroup/cgroup.events": "populated 1\nfrozen 0\n",
			"/proc/1/cgroup": "0::/\n", "/sys/fs/cgroup/memory.stat": "anon 1\nworkingset_refault_anon 0\n"}, -1, -1},
		{"Container cgroup v2 mit eigenen Zaehlern", map[string]string{"/proc/vmstat": hostVmstat, "/sys/fs/cgroup/cgroup.events": "populated 1\nfrozen 0\n",
			"/sys/fs/cgroup/memory.stat": "anon 1\npswpin 7\npswpout 9\n"}, 7, 9},
		{"Docker mit den cgroups des Hosts", map[string]string{"/proc/vmstat": hostVmstat,
			"/proc/1/cgroup": "0::/system.slice/docker-165bb16b95328f5271479a455faa6a587e6c5902037219d953207f7a7c9f9fb1.scope\n"}, -1, -1},
		{"LXC mit cgroup v1", map[string]string{"/proc/vmstat": hostVmstat, "/proc/1/cgroup": "12:memory:/lxc/101\n1:name=systemd:/lxc/101/init.scope\n"}, -1, -1},
	}
	for _, c := range cases {
		m := mk(c.files).Mem
		got := func(p *uint64) int64 {
			if p == nil {
				return -1
			}
			return int64(*p)
		}
		if got(m.SwapIn) != c.in || got(m.SwapOut) != c.out {
			t.Errorf("%s: swap_in %d swap_out %d, erwartet %d %d", c.name, got(m.SwapIn), got(m.SwapOut), c.in, c.out)
		}
	}
	// SSH-Skript: dieselbe Entscheidung aus den Abschnitten der Ausgabe
	base := "\n<<<m64:start>>>\n1\n\n<<<m64:file:/proc/meminfo>>>\nMemTotal: 1000 kB\nMemAvailable: 400 kB\nSwapTotal: 100 kB\nSwapFree: 60 kB\n" +
		"\n<<<m64:file:/proc/stat>>>\ncpu 1 2 3 4 5 6 7 8\ncpu0 1 2 3 4 5 6 7 8\n\n<<<m64:file:/proc/loadavg>>>\n0.00 0.00 0.00 1/1 1\n" +
		"\n<<<m64:df>>>\nFilesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 100 50 50 50% /\n" +
		"\n<<<m64:file:/proc/vmstat>>>\npswpin 249065\npswpout 459957\n"
	parse := func(extra string) *m64proto.Mem {
		t.Helper()
		r, err := ParseScriptOutput([]byte(base+extra+"\n<<<m64:end>>>\n"), time.Unix(1700000000, 0))
		if err != nil || r.Mem == nil {
			t.Fatalf("%v %+v", err, r)
		}
		return r.Mem
	}
	if m := parse("\n<<<m64:file:/proc/1/cgroup>>>\n0::/init.scope\n"); m.SwapIn == nil || *m.SwapIn != 249065 {
		t.Fatalf("Skript, Host: %+v", m)
	}
	if m := parse("\n<<<m64:file:/sys/fs/cgroup/memory.stat>>>\n\n<<<m64:file:/sys/fs/cgroup/cgroup.events>>>\npopulated 1\nfrozen 0\n\n<<<m64:file:/proc/1/cgroup>>>\n0::/\n"); m.SwapIn != nil || m.SwapOut != nil {
		t.Fatalf("Skript, Container ohne eigene Zaehler: Zaehler des Hosts uebernommen (%d)", *m.SwapIn)
	}
	if m := parse("\n<<<m64:file:/sys/fs/cgroup/memory.stat>>>\npswpin 7\npswpout 9\n\n<<<m64:file:/sys/fs/cgroup/cgroup.events>>>\npopulated 1\nfrozen 0\n"); m.SwapIn == nil || *m.SwapIn != 7 || *m.SwapOut != 9 {
		t.Fatalf("Skript, Container mit eigenen Zaehlern: %+v", m)
	}
}
