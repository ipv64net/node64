package m64agent

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/m64proto"
)

func f(v float64) *float64 { return &v }

func TestParseLocal(t *testing.T) {
	out := strings.Join([]string{
		`<<<local:sep(0)>>>`,
		`0 myservice count=40;30;50 Everything fine`,
		`2 "My Service" - Something is broken`,
		`P temp temp=72.5;70;80;0;100 Temperature`,
		`P "Disk free" free=5;10:;5:|used=95 Low space`,
		`P nothresholds val=3`,
		`1 nometrics - `,
		`3 "unknown svc" - state unknown here`,
		`7 bad - wrong state`,
		`0 "unterminated - text`,
		`0 onlyname`,
		`0 badmetric x=abc oops`,
		`0 unit time=12ms;100ms;200ms Response`,
		``,
	}, "\n")
	checks, bad := ParseLocal([]byte(out), "test.sh")
	if bad != 4 {
		t.Errorf("bad = %d, want 4", bad)
	}
	type exp struct {
		state int
		text  string
		nm    int
	}
	want := map[string]exp{
		"myservice":    {0, "Everything fine", 1},
		"My Service":   {2, "Something is broken", 0},
		"temp":         {1, "Temperature", 1}, // 72.5 ab warn 70, unter crit 80
		"Disk free":    {1, "Low space", 2},   // 5 unter Warn-Untergrenze 10, nicht unter crit 5
		"nothresholds": {0, "", 1},
		"nometrics":    {1, "", 0},
		"unknown svc":  {3, "state unknown here", 0},
		"unit":         {0, "Response", 1},
	}
	if len(checks) != len(want) {
		t.Fatalf("got %d checks, want %d: %+v", len(checks), len(want), checks)
	}
	for _, c := range checks {
		w, ok := want[c.Name]
		if !ok {
			t.Errorf("unexpected check %q", c.Name)
			continue
		}
		if c.State != w.state || c.Text != w.text || len(c.Metrics) != w.nm || c.Script != "test.sh" {
			t.Errorf("%s: got state=%d text=%q metrics=%d script=%q, want %+v", c.Name, c.State, c.Text, len(c.Metrics), c.Script, w)
		}
	}
	m := checks[0].Metrics[0]
	if m.Name != "count" || m.Value != 40 || *m.Warn != 30 || *m.Crit != 50 || m.Min != nil {
		t.Errorf("metric = %+v", m)
	}
	m = checks[2].Metrics[0]
	if *m.Min != 0 || *m.Max != 100 {
		t.Errorf("min/max = %+v", m)
	}
	if u := checks[len(checks)-1].Metrics[0]; u.Value != 12 || *u.Warn != 100 {
		t.Errorf("unit metric = %+v", u)
	}
}

func TestEvalPRanges(t *testing.T) {
	cases := []struct {
		line  string
		state int
	}{
		{"P a v=4;10:;5:", 2},      // unter der kritischen Untergrenze
		{"P a v=7;10:;5:", 1},      // unter der Warn-Untergrenze
		{"P a v=12;10:;5:", 0},     //
		{"P a v=50;10:40;5:60", 1}, // ueber Warn-Obergrenze
		{"P a v=60;10:40;5:60", 2}, // ab crit
		{"P a v=1|w=31;30;50", 1},  // zweite Metrik entscheidet
	}
	for _, c := range cases {
		got, bad := ParseLocal([]byte(c.line), "")
		if bad != 0 || len(got) != 1 || got[0].State != c.state {
			t.Errorf("%q: got %+v (bad %d), want state %d", c.line, got, bad, c.state)
		}
	}
}

func TestParseLocalLimits(t *testing.T) {
	long := "0 " + strings.Repeat("n", 500) + " - " + strings.Repeat("t", 5000) + "\x07"
	got, _ := ParseLocal([]byte(long), "")
	if len(got) != 1 || len(got[0].Name) != localMaxNameLen || len(got[0].Text) != localMaxTextLen {
		t.Fatalf("limits not applied: name %d text %d", len(got[0].Name), len(got[0].Text))
	}
	var b strings.Builder
	for range localMaxLines + 10 {
		b.WriteString("0 x - y\n")
	}
	got, bad := ParseLocal([]byte(b.String()), "")
	if len(got) != localMaxLines || bad != 1 {
		t.Fatalf("lines: got %d bad %d", len(got), bad)
	}
}

// TestLocalRunner braucht root (Eigentuemer-Pruefung) und Unix.
func TestLocalRunner(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() != 0 {
		t.Skip("needs root on unix")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string, mode os.FileMode) {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	write("ok.sh", "#!/bin/sh\necho '0 svc_ok - fine'\necho \"P temp t=$((70+5));70;80\"\necho \"0 home - $HOME\"\n", 0o755)
	write("groupwrite.sh", "#!/bin/sh\necho '0 never - x'\n", 0o775)
	write("noexec.sh", "#!/bin/sh\necho '0 never2 - x'\n", 0o644)
	write("big.sh", "#!/bin/sh\ni=0; while [ $i -lt 20000 ]; do echo \"0 big$i - xxxxxxxxxx\"; i=$((i+1)); done\n", 0o755)
	write("300/cached.sh", "#!/bin/sh\necho \"0 cached - $$\"\n", 0o755)
	write(".hidden.sh", "#!/bin/sh\necho '0 hidden - x'\n", 0o755)

	r := newLocalRunner(dir)
	defer r.close()
	rep := &m64proto.Report{}
	r.run(context.Background(), rep)
	names := map[string]m64proto.LocalCheck{}
	for _, c := range rep.Local {
		names[c.Name] = c
	}
	if names["svc_ok"].Script != "ok.sh" || names["temp"].State != 1 {
		t.Errorf("ok.sh: %+v %+v", names["svc_ok"], names["temp"])
	}
	if names["home"].Text != localHome {
		t.Errorf("HOME = %q, want %q", names["home"].Text, localHome)
	}
	if _, ok := names["never"]; ok {
		t.Error("group-writable script ran")
	}
	if _, ok := names["never2"]; ok {
		t.Error("non-executable script ran")
	}
	if _, ok := names["hidden"]; ok {
		t.Error("hidden script ran")
	}
	cached := names["cached"].Text
	if cached == "" {
		t.Error("cached script did not run")
	}
	notes := ""
	for _, n := range rep.Notes {
		notes += n.Note + "\n"
	}
	for _, w := range []string{"groupwrite.sh ignored: writable by group or others", "noexec.sh ignored: not executable", "big.sh: output larger than"} {
		if !strings.Contains(notes, w) {
			t.Errorf("note %q missing in:\n%s", w, notes)
		}
	}
	// Ausgabe begrenzt: big.sh hoechstens 64 KB
	bigs := 0
	for _, c := range rep.Local {
		if strings.HasPrefix(c.Name, "big") {
			bigs++
		}
	}
	if bigs == 0 || bigs*len("0 big1234 - xxxxxxxxxx\n") > m64proto.LocalMaxBytes+1000 {
		t.Errorf("big.sh produced %d checks", bigs)
	}

	// zweite Runde: Skript im Intervall-Ordner liefert den gepufferten Stand
	rep2 := &m64proto.Report{}
	r.run(context.Background(), rep2)
	for _, c := range rep2.Local {
		if c.Name == "cached" && c.Text != cached {
			t.Errorf("cached script ran again: %q vs %q", c.Text, cached)
		}
	}

	// Ordner fuer andere schreibbar: alles ignoriert
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	rep3 := &m64proto.Report{}
	r.run(context.Background(), rep3)
	if len(rep3.Local) != 0 || len(rep3.Notes) != 1 || !strings.Contains(rep3.Notes[0].Note, "local.d ignored") {
		t.Errorf("writable dir: %+v %+v", rep3.Local, rep3.Notes)
	}
}

func TestLocalRunnerTimeout(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() != 0 {
		t.Skip("needs root on unix")
	}
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o755)
	p := filepath.Join(dir, "slow.sh")
	if err := os.WriteFile(p, []byte("#!/bin/sh\necho '0 early - x'\nsleep 60 &\nsleep 60\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	r := newLocalRunner(dir)
	ctx, cancel := context.WithTimeout(context.Background(), 1500*1e6)
	defer cancel()
	checks, notes, _ := r.runOne(ctx, localScript{path: p, name: "slow.sh"})
	if len(checks) != 1 || len(notes) == 0 {
		t.Fatalf("checks %+v notes %v", checks, notes)
	}
}

// F1-K3: Skripte laufen im Hintergrund; collect wartet nur kurz und liefert langsame Skripte aus dem letzten Lauf.
func TestLocalRunnerAsync(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() != 0 {
		t.Skip("needs root on unix")
	}
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o755)
	for name, body := range map[string]string{
		"fast.sh": "#!/bin/sh\necho '0 fast - quick'\n",
		"slow.sh": "#!/bin/sh\nsleep 2\necho \"0 slow - $$\"\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	r := newLocalRunner(dir)
	defer r.close()
	round := func() map[string]string {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		start := time.Now()
		rep := &m64proto.Report{}
		r.run(ctx, rep)
		if d := time.Since(start); d > 1500*time.Millisecond {
			t.Fatalf("round took %v", d)
		}
		out := map[string]string{}
		for _, c := range rep.Local {
			out[c.Name] = c.Text
		}
		for _, n := range rep.Notes {
			out["note"] += n.Note + "\n"
		}
		return out
	}
	r1 := round()
	if r1["fast"] != "quick" || r1["slow"] != "" || !strings.Contains(r1["note"], "slow.sh: running for the first time") {
		t.Fatalf("round 1: %v", r1)
	}
	time.Sleep(2500 * time.Millisecond)
	r2 := round() // Ergebnis des ersten Laufs, zweiter Lauf startet
	if r2["slow"] == "" || r2["fast"] != "quick" {
		t.Fatalf("round 2: %v", r2)
	}
	r3 := round() // zweiter Lauf noch nicht fertig: kein weiterer Start, gleicher Stand
	if r3["slow"] != r2["slow"] {
		t.Fatalf("round 3: %q vs %q", r3["slow"], r2["slow"])
	}
}

// F1-K3: Server.Collect antwortet innerhalb von CollectTimeout, auch wenn ein Skript haengt; Close beendet es.
func TestCollectWithHangingScript(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() != 0 {
		t.Skip("needs root on unix")
	}
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o755)
	if err := os.WriteFile(filepath.Join(dir, "hang.sh"), []byte("#!/bin/sh\nsleep 60\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	hk, _ := testSigner(t)
	s, err := New(Config{HostKey: hk, KeysFile: "x", LocalDir: dir, CollectTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	rep, err := s.Collect(context.Background(), []string{m64proto.SecLocal})
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Fatalf("collect took %v", d)
	}
	if len(rep.Notes) == 0 || !strings.Contains(rep.Notes[0].Note, "hang.sh: running") || !m64proto.IsLocalFirstRun(rep.Notes[0]) {
		t.Fatalf("notes %+v", rep.Notes)
	}
	start = time.Now()
	_ = s.Close()
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("close took %v", d)
	}
}

// F1-K2: Symlinks und Elternordner werden geprueft; ausgefuehrt wird die geoeffnete Datei, nicht erneut der Pfad.
func TestLocalSecurity(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("needs root on linux")
	}
	base := t.TempDir()
	_ = os.Chmod(base, 0o755)
	mk := func(dir string, mode os.FileMode, uid int) string {
		p := filepath.Join(base, dir)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(p, uid, uid); err != nil {
			t.Fatal(err)
		}
		return p
	}
	script := func(p, body string) {
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	local := mk("local.d", 0o755, 0)
	evil := mk("evil", 0o777, 0)    // fuer alle schreibbar (ohne Sticky-Bit)
	user := mk("user", 0o755, 1000) // gehoert nicht root
	inner := mk("user/inner", 0o755, 0)
	good := mk("good", 0o755, 0)
	script(filepath.Join(evil, "x.sh"), "echo '0 evil - x'")
	script(filepath.Join(user, "y.sh"), "echo '0 user - y'")
	script(filepath.Join(inner, "w.sh"), "echo '0 inner - w'")
	script(filepath.Join(good, "z.sh"), "echo '0 good - z'")
	script(filepath.Join(local, "fdpath.sh"), "echo \"0 path - $0\"")
	for link, target := range map[string]string{
		"link1.sh": filepath.Join(evil, "x.sh"),
		"link2.sh": filepath.Join(user, "y.sh"),
		"link3.sh": filepath.Join(inner, "w.sh"),
		"link4.sh": filepath.Join(good, "z.sh"),
	} {
		if err := os.Symlink(target, filepath.Join(local, link)); err != nil {
			t.Fatal(err)
		}
	}
	r := newLocalRunner(local)
	defer r.close()
	rep := &m64proto.Report{}
	r.run(context.Background(), rep)
	got := map[string]string{}
	for _, c := range rep.Local {
		got[c.Name] = c.Text
	}
	notes := ""
	for _, n := range rep.Notes {
		notes += n.Note + "\n"
	}
	for _, bad := range []string{"evil", "user", "inner"} {
		if _, ok := got[bad]; ok {
			t.Errorf("%s ran (unsafe path)", bad)
		}
	}
	for _, w := range []string{"link1.sh ignored: " + evil + " writable by group or others",
		"link2.sh ignored: " + user + " not owned by root", "link3.sh ignored: " + user + " not owned by root"} {
		if !strings.Contains(notes, w) {
			t.Errorf("note %q missing in:\n%s", w, notes)
		}
	}
	if got["good"] != "z" {
		t.Errorf("safe symlink did not run: %v\n%s", got, notes)
	}
	if got["path"] != "/proc/self/fd/3" {
		t.Errorf("script not run from the opened descriptor: $0 = %q", got["path"])
	}

	// local.d selbst als Symlink in einen unsicheren Ordner
	ld := mk("user/ld", 0o755, 0)
	script(filepath.Join(ld, "a.sh"), "echo '0 a - a'")
	if err := os.Symlink(ld, filepath.Join(base, "ld-link")); err != nil {
		t.Fatal(err)
	}
	r2 := newLocalRunner(filepath.Join(base, "ld-link"))
	defer r2.close()
	rep2 := &m64proto.Report{}
	r2.run(context.Background(), rep2)
	if len(rep2.Local) != 0 || len(rep2.Notes) != 1 || !strings.Contains(rep2.Notes[0].Note, "local.d ignored: "+user+" not owned by root") {
		t.Errorf("unsafe local.d: %+v %+v", rep2.Local, rep2.Notes)
	}

	// Datei nach der Pruefung ausgetauscht: es laeuft die gepruefte
	p := filepath.Join(good, "z.sh")
	f, err := openScript(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	script(filepath.Join(good, "z.new"), "echo swapped")
	if err := os.Rename(filepath.Join(good, "z.new"), p); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := scriptCmd(ctx, f, p).Output()
	if err != nil || strings.TrimSpace(string(out)) != "0 good - z" {
		t.Fatalf("ran %q (err %v), want the checked file", out, err)
	}
}

// S1-K7: der Interpreter aus der "#!"-Zeile wird geprueft wie das Skript (z. B. venv eines Dienstbenutzers);
// "/usr/bin/env name" nur, wenn der Name im PATH auf einen sicheren Pfad fuehrt.
func TestLocalInterpreter(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("needs root on linux")
	}
	shReal, err := filepath.EvalSymlinks("/bin/sh")
	if err != nil {
		t.Skip("no /bin/sh")
	}
	shBin, err := os.ReadFile(shReal)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat("/usr/bin/env"); err != nil {
		t.Skip("no /usr/bin/env")
	}
	base := t.TempDir()
	_ = os.Chmod(base, 0o755)
	mkdir := func(name string, uid int) string {
		d := filepath.Join(base, name)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(d, uid, uid); err != nil {
			t.Fatal(err)
		}
		return d
	}
	write := func(p string, data []byte, mode os.FileMode, uid int) {
		if err := os.WriteFile(p, data, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(p, uid, uid); err != nil {
			t.Fatal(err)
		}
	}
	local := mkdir("local.d", 0)
	venv := mkdir("venv", 1000) // gehoert dem Dienstbenutzer
	tools := mkdir("tools", 0)
	write(filepath.Join(venv, "sh"), shBin, 0o755, 1000)
	write(filepath.Join(tools, "sh"), shBin, 0o755, 0)
	write(filepath.Join(tools, "gw-sh"), shBin, 0o775, 0) // fuer die Gruppe schreibbar
	if err := os.Symlink(filepath.Join(venv, "sh"), filepath.Join(tools, "link-sh")); err != nil {
		t.Fatal(err)
	}
	// verschachtelt: root-eigener Wrapper, dessen Interpreter dem Dienstbenutzer gehoert
	write(filepath.Join(tools, "wrap"), []byte("#!"+filepath.Join(venv, "sh")+"\n"), 0o755, 0)
	write(filepath.Join(tools, "wrap-ok"), []byte("#!/bin/sh\nexec /bin/sh \"$@\"\n"), 0o755, 0)

	scripts := map[string]string{
		"venv.sh":     "#!" + filepath.Join(venv, "sh"),
		"link.sh":     "#!" + filepath.Join(tools, "link-sh"),
		"gw.sh":       "#!" + filepath.Join(tools, "gw-sh"),
		"nested.sh":   "#!" + filepath.Join(tools, "wrap"),
		"relative.sh": "#!sh",
		"envopt.sh":   "#!/usr/bin/env -S sh -e",
		"envvenv.sh":  "#!/usr/bin/env " + filepath.Join(venv, "sh"),
		"envnone.sh":  "#!/usr/bin/env no-such-interpreter-m64",
		"argvenv.sh":  "#! " + filepath.Join(tools, "sh") + " " + filepath.Join(venv, "sh"),
		"tools.sh":    "#! " + filepath.Join(tools, "sh"),
		"env.sh":      "#!/usr/bin/env sh",
		"wrapok.sh":   "#!" + filepath.Join(tools, "wrap-ok"),
		"plain.sh":    "#!/bin/sh",
	}
	for name, first := range scripts {
		body := first + "\necho '0 " + strings.TrimSuffix(name, ".sh") + " - ran'\n"
		write(filepath.Join(local, name), []byte(body), 0o755, 0)
	}
	r := newLocalRunner(local)
	defer r.close()
	rep := &m64proto.Report{}
	r.run(context.Background(), rep)
	ran := map[string]bool{}
	for _, c := range rep.Local {
		ran[c.Name] = true
	}
	notes := ""
	for _, n := range rep.Notes {
		notes += n.Note + "\n"
	}
	for _, ok := range []string{"tools", "env", "wrapok", "plain"} {
		if !ran[ok] {
			t.Errorf("%s did not run:\n%s", ok, notes)
		}
	}
	for name, want := range map[string]string{
		"venv":     "venv.sh ignored: interpreter " + filepath.Join(venv, "sh") + ": " + venv + " not owned by root",
		"link":     "link.sh ignored: interpreter " + filepath.Join(tools, "link-sh") + ": " + venv + " not owned by root",
		"gw":       "gw.sh ignored: interpreter " + filepath.Join(tools, "gw-sh") + ": writable by group or others",
		"nested":   "nested.sh ignored: interpreter " + filepath.Join(tools, "wrap") + ": interpreter " + filepath.Join(venv, "sh"),
		"relative": "relative.sh ignored: interpreter sh: path must be absolute",
		"envopt":   "envopt.sh ignored: interpreter /usr/bin/env -S sh -e: options or several arguments not supported - use the full interpreter path",
		"envvenv":  "envvenv.sh ignored: interpreter /usr/bin/env " + filepath.Join(venv, "sh") + ": " + venv + " not owned by root",
		"envnone":  "envnone.sh ignored: interpreter /usr/bin/env no-such-interpreter-m64: not found in PATH",
		"argvenv":  "argvenv.sh ignored: interpreter argument " + filepath.Join(venv, "sh") + ": " + venv + " not owned by root",
	} {
		if ran[name] {
			t.Errorf("%s ran with an unsafe interpreter", name)
		}
		if !strings.Contains(notes, want) {
			t.Errorf("note %q missing in:\n%s", want, notes)
		}
	}
}

// #328: Der Hinweis auf den noch laufenden ersten Lauf ist der Text, den die Node als harmlos erkennt
// (m64proto.IsLocalFirstRun, Agents bis 0.1.12 schicken ihn genauso) - und keine Warnung im Protokoll.
func TestLocalFirstRunNote(t *testing.T) {
	r := newLocalRunner(t.TempDir())
	defer r.close()
	logged := 0
	r.log = func(string, ...any) { logged++ }
	sc := localScript{path: "x", name: "300/slow.sh"}
	r.state[sc.name] = &localState{path: sc.path, running: true}
	rep := &m64proto.Report{}
	r.finish(context.Background(), &localRound{scripts: []localScript{sc}}, rep)
	if len(rep.Notes) != 1 || !m64proto.IsLocalFirstRun(rep.Notes[0]) ||
		rep.Notes[0].Note != "300/slow.sh: running for the first time - result follows with the next query" {
		t.Fatalf("notes %+v", rep.Notes)
	}
	if logged != 0 {
		t.Fatalf("first run logged %d warnings", logged)
	}
	// fertig, aber beim Start abgelehnt: Hinweis im Bericht und eine Warnung; Zeitlimit und unlesbare Zeilen nur im Bericht
	r.state[sc.name] = &localState{path: sc.path, have: true, reject: true, notes: []string{sc.name + " ignored: not executable"}}
	ok := localScript{path: "y", name: "ok.sh"}
	r.state[ok.name] = &localState{path: ok.path, have: true, notes: []string{"ok.sh: 2 unreadable lines", "ok.sh: time limit of 30 s exceeded - script stopped"}}
	rep = &m64proto.Report{}
	r.finish(context.Background(), &localRound{scripts: []localScript{sc, ok}}, rep)
	if len(rep.Notes) != 3 || logged != 1 {
		t.Fatalf("notes %+v, %d warnings", rep.Notes, logged)
	}
	for _, n := range rep.Notes {
		if n.Section != m64proto.SecLocal || m64proto.IsLocalFirstRun(n) {
			t.Errorf("note %+v", n)
		}
	}
}

// #328: Ablehnungen stehen als Warnung im Protokoll - einmal, solange die Meldung unveraendert ansteht; erneut, wenn
// sich der Grund aendert oder sie zwischendurch weg war. Gemerkt wird nur eine begrenzte Zahl.
func TestLogRejects(t *testing.T) {
	r := newLocalRunner(t.TempDir())
	defer r.close()
	var got []string
	r.log = func(msg string, args ...any) {
		if !strings.HasPrefix(msg, "monitor64-agent: ") || len(args) != 2 || args[0] != "reason" {
			t.Errorf("log %q %v", msg, args)
			return
		}
		got = append(got, fmt.Sprint(args[1]))
	}
	const owner, writable, dir = "a.ps1 ignored: owned by X", "a.ps1 ignored: writable by Y", "local.d ignored: owned by X"
	step := func(what string, msgs []string, want ...string) {
		t.Helper()
		got = nil
		r.logRejects(msgs)
		if strings.Join(got, "|") != strings.Join(want, "|") {
			t.Fatalf("%s: logged %q, want %q", what, got, want)
		}
	}
	step("first", []string{owner}, owner)
	step("unchanged", []string{owner})
	step("unchanged again", []string{owner})
	step("reason changed", []string{writable}, writable)
	step("second message", []string{writable, dir}, dir)
	step("gone", nil)
	step("back", []string{writable}, writable)
	step("twice in one round", []string{dir, dir}, dir)

	// Obergrenze: der Rest wird weder gemerkt noch je Runde neu protokolliert
	many := make([]string, localMaxWarned+50)
	for i := range many {
		many[i] = fmt.Sprintf("s%04d.txt ignored: unsupported file type", i)
	}
	got = nil
	r.logRejects(many)
	if len(got) != localMaxWarned+1 || !strings.Contains(got[localMaxWarned], "rest not logged") || len(r.warned) != localMaxWarned+1 {
		t.Fatalf("limit: %d logged, %d remembered", len(got), len(r.warned))
	}
	step("limit unchanged", many)
	r.log = nil // ohne Protokoll: kein Absturz
	r.logRejects([]string{owner})
}

// #328: ueber den Server: ein abgelehntes local.d bzw. Skript steht im Bericht an die Node und genau einmal im
// Protokoll des Agents (Config.Logger), solange es ansteht. Je nach Plattform und Rechten wird der Ordner abgelehnt
// (gehoert nicht root bzw. SYSTEM/Administratoren) oder die Datei darin (nicht ausfuehrbar bzw. Endung).
func TestLocalRejectLoggedOnce(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "local.d")
	mk := func() {
		t.Helper()
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "readme.txt"), []byte("0 x - y\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mk()
	var buf bytes.Buffer
	hk, _ := testSigner(t)
	s, err := New(Config{HostKey: hk, KeysFile: "x", LocalDir: dir, Logger: slog.New(slog.NewTextHandler(&buf, nil))})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	collect := func() (notes, warned int) {
		t.Helper()
		buf.Reset()
		rep, err := s.Collect(context.Background(), []string{m64proto.SecLocal})
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Local) != 0 {
			t.Fatalf("rejected script ran: %+v", rep.Local)
		}
		for _, n := range rep.Notes {
			if n.Section != m64proto.SecLocal || !strings.Contains(n.Note, "ignored: ") {
				t.Fatalf("note %+v", n)
			}
		}
		if w := strings.Count(buf.String(), "level=WARN"); w != strings.Count(buf.String(), "local.d: not run") {
			t.Fatalf("log:\n%s", buf.String())
		}
		return len(rep.Notes), strings.Count(buf.String(), "local.d: not run")
	}
	if n, w := collect(); n == 0 || w != n {
		t.Fatalf("first query: %d notes, %d warnings\n%s", n, w, buf.String())
	}
	for range 3 {
		if n, w := collect(); n == 0 || w != 0 {
			t.Fatalf("unchanged: %d notes, %d warnings\n%s", n, w, buf.String())
		}
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if n, w := collect(); n != 0 || w != 0 {
		t.Fatalf("no local.d: %d notes, %d warnings", n, w)
	}
	mk()
	if n, w := collect(); n == 0 || w != n {
		t.Fatalf("back: %d notes, %d warnings\n%s", n, w, buf.String())
	}
}
