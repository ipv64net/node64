package m64linux

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/m64proto"
)

// Forum 5454: der Agent in einem LXC meldete die CPU-Last und die Kernzahl des Proxmox-Hosts. In einem Container
// (cgroup v2) zaehlen die CPU-Zeit der cgroup und die Kerne, die der Container nutzen darf.
func TestContainerCPU(t *testing.T) {
	// /proc/stat des Hosts: 8 Kerne, hohe Last
	hostStat := "cpu 800000 0 200000 100000 5000 0 0 700\n"
	for i := 0; i < 8; i++ {
		hostStat += "cpu" + string(rune('0'+i)) + " 100000 0 25000 12500 625 0 0 87\n"
	}
	ev := "populated 1\nfrozen 0\n"
	mk := func(files map[string]string) *m64proto.CPU {
		t.Helper()
		root := t.TempDir()
		for p, c := range files {
			f := filepath.Join(root, filepath.FromSlash(p))
			if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(f, []byte(c), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		r := Collect(context.Background(), Options{Root: root, Sections: []string{m64proto.SecCPU}, Cache: NewCache()})
		if r.CPU == nil || len(r.Errors) != 0 {
			t.Fatalf("%+v %+v", r.CPU, r.Errors)
		}
		return r.CPU
	}
	host := m64proto.CPU{Cores: 8, User: 800000, System: 200000, Idle: 100000, IOWait: 5000, Steal: 700}
	cases := []struct {
		name  string
		files map[string]string
		want  m64proto.CPU
	}{
		{"Host", map[string]string{"/proc/stat": hostStat, "/proc/uptime": "1000.00 0\n", "/proc/1/cgroup": "0::/init.scope\n",
			"/sys/fs/cgroup/cpu.stat": "usage_usec 5000000\nuser_usec 4000000\nsystem_usec 1000000\n"}, host},
		// Proxmox-LXC mit 2 Kernen: 30 s verbraucht in 1000 s Laufzeit
		{"LXC mit zwei Kernen", map[string]string{"/proc/stat": hostStat, "/proc/uptime": "1000.00 0\n", "/sys/fs/cgroup/cgroup.events": ev,
			"/sys/fs/cgroup/cpu.stat":              "usage_usec 30000000\nuser_usec 20000000\nsystem_usec 10000000\nnr_periods 0\n",
			"/sys/fs/cgroup/cpuset.cpus.effective": "2-3\n", "/sys/fs/cgroup/cpu.max": "max 100000\n"},
			m64proto.CPU{Cores: 2, User: 2000, System: 1000, Idle: 197000}},
		{"LXC ohne Kern-Grenze", map[string]string{"/proc/stat": hostStat, "/proc/uptime": "1000.00 0\n", "/sys/fs/cgroup/cgroup.events": ev,
			"/sys/fs/cgroup/cpu.stat": "usage_usec 30000000\nuser_usec 20000000\nsystem_usec 10000000\n", "/sys/fs/cgroup/cpuset.cpus.effective": "0-7\n"},
			m64proto.CPU{Cores: 8, User: 2000, System: 1000, Idle: 797000}},
		{"Docker mit --cpus=1.5", map[string]string{"/proc/stat": hostStat, "/proc/uptime": "1000.00 0\n", "/sys/fs/cgroup/cgroup.events": ev,
			"/sys/fs/cgroup/cpu.stat": "usage_usec 30000000\nuser_usec 20000000\nsystem_usec 10000000\n", "/sys/fs/cgroup/cpu.max": "150000 100000\n"},
			m64proto.CPU{Cores: 2, User: 2000, System: 1000, Idle: 197000}},
		{"Liste einzelner Kerne", map[string]string{"/proc/stat": hostStat, "/proc/uptime": "1000.00 0\n", "/sys/fs/cgroup/cgroup.events": ev,
			"/sys/fs/cgroup/cpu.stat": "usage_usec 30000000\n", "/sys/fs/cgroup/cpuset.cpus.effective": "0,2,5-6\n"},
			m64proto.CPU{Cores: 4, User: 3000, Idle: 397000}},
		{"mehr verbraucht als Laufzeit", map[string]string{"/proc/stat": hostStat, "/proc/uptime": "10.00 0\n", "/sys/fs/cgroup/cgroup.events": ev,
			"/sys/fs/cgroup/cpu.stat": "usage_usec 30000000\nuser_usec 30000000\nsystem_usec 0\n", "/sys/fs/cgroup/cpuset.cpus.effective": "1\n"},
			m64proto.CPU{Cores: 1, User: 3000}},
		// cgroup v1: lxcfs bildet /proc/stat je Container ab, cpu.stat gibt es nicht
		{"LXC mit cgroup v1", map[string]string{"/proc/stat": hostStat, "/proc/uptime": "1000.00 0\n", "/proc/1/cgroup": "12:cpu:/lxc/101\n"}, host},
		{"Container ohne cpu.stat", map[string]string{"/proc/stat": hostStat, "/proc/uptime": "1000.00 0\n", "/sys/fs/cgroup/cgroup.events": ev,
			"/sys/fs/cgroup/cpuset.cpus.effective": "0-1\n"}, host},
		{"Container ohne Laufzeit", map[string]string{"/proc/stat": hostStat, "/sys/fs/cgroup/cgroup.events": ev,
			"/sys/fs/cgroup/cpu.stat": "usage_usec 30000000\n"}, host},
	}
	for _, c := range cases {
		if got := *mk(c.files); got != c.want {
			t.Errorf("%s: %+v, erwartet %+v", c.name, got, c.want)
		}
	}

	// SSH-Skript: dieselben Dateien als Abschnitte der Ausgabe, und das Skript liefert sie
	out := "\n<<<m64:start>>>\n1\n\n<<<m64:file:/proc/uptime>>>\n1000.00 0\n\n<<<m64:file:/proc/stat>>>\n" + hostStat +
		"\n<<<m64:file:/proc/meminfo>>>\nMemTotal: 1000 kB\nMemAvailable: 400 kB\n\n<<<m64:file:/proc/loadavg>>>\n0.00 0.00 0.00 1/1 1\n" +
		"\n<<<m64:df>>>\nFilesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 100 50 50 50% /\n" +
		"\n<<<m64:file:/sys/fs/cgroup/cgroup.events>>>\n" + ev +
		"\n<<<m64:file:/sys/fs/cgroup/cpu.stat>>>\nusage_usec 30000000\nuser_usec 20000000\nsystem_usec 10000000\n" +
		"\n<<<m64:file:/sys/fs/cgroup/cpuset.cpus.effective>>>\n2-3\n\n<<<m64:end>>>\n"
	r, err := ParseScriptOutput([]byte(out), time.Unix(1700000000, 0))
	if err != nil || r.CPU == nil {
		t.Fatalf("%v %+v", err, r)
	}
	if want := (m64proto.CPU{Cores: 2, User: 2000, System: 1000, Idle: 197000}); *r.CPU != want {
		t.Errorf("Skript: %+v, erwartet %+v", *r.CPU, want)
	}
	if !strings.Contains(Script, "m64_cat /sys/fs/cgroup/cpu.stat /sys/fs/cgroup/cpuset.cpus.effective /sys/fs/cgroup/cpu.max") {
		t.Error("das Skript liest die CPU-Dateien der cgroup nicht")
	}
}

func TestCPUListLen(t *testing.T) {
	for in, want := range map[string]int{"": 0, "0": 1, "0-3": 4, "0-3,8,10-11": 7, " 2 , 4 ": 2, "3-1": 0, "a": 0, "0-": 0, "-1": 0} {
		if got := cpuListLen(in); got != want {
			t.Errorf("%q: %d, erwartet %d", in, got, want)
		}
	}
}
