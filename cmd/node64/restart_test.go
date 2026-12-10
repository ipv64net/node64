package main

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeRestart: Attrappen fuer exec, Exit und Log des Neustarts in-place.
type fakeRestart struct {
	mu      sync.Mutex
	reexecs int
	exits   []int
	logs    []string
	called  chan struct{} // je reexec-Aufruf
}

func newFakeRestart(reexecErr error) (*fakeRestart, *restarter) {
	f := &fakeRestart{called: make(chan struct{}, 8)}
	r := &restarter{
		reexec: func() error {
			f.mu.Lock()
			f.reexecs++
			f.mu.Unlock()
			f.called <- struct{}{}
			return reexecErr
		},
		exit: func(code int) { f.mu.Lock(); f.exits = append(f.exits, code); f.mu.Unlock() },
		logf: func(format string, a ...any) {
			f.mu.Lock()
			f.logs = append(f.logs, fmt.Sprintf(format, a...))
			f.mu.Unlock()
		},
	}
	return f, r
}

func (f *fakeRestart) state() (reexecs int, exits []int, logs string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reexecs, append([]int(nil), f.exits...), strings.Join(f.logs, "\n")
}

func (f *fakeRestart) wait(t *testing.T) {
	t.Helper()
	select {
	case <-f.called:
	case <-time.After(5 * time.Second):
		t.Fatal("reexec was not called")
	}
}

// Das Beenden haengt: die Frist startet neu, genau einmal, und sagt es im Log.
func TestRestartDeadlineFires(t *testing.T) {
	f, r := newFakeRestart(nil)
	r.deadline(20 * time.Millisecond)
	r.deadline(20 * time.Millisecond) // zweiter Ausloeser (z. B. Update und Ports): trotzdem nur ein Neustart
	f.wait(t)
	time.Sleep(100 * time.Millisecond)
	r.now() // der normale Weg kommt doch noch an: kein zweiter Versuch
	reexecs, exits, logs := f.state()
	if reexecs != 1 {
		t.Fatalf("reexec called %d times, want 1", reexecs)
	}
	if len(exits) != 0 {
		t.Fatalf("exit called: %v", exits)
	}
	if !strings.Contains(logs, "did not finish within 20ms") {
		t.Fatalf("log without the deadline: %q", logs)
	}
}

// Die Frist laeuft ab und der Neustart scheitert: Exit 1 (Docker bzw. systemd starten neu).
func TestRestartDeadlineReexecFails(t *testing.T) {
	f, r := newFakeRestart(errors.New("exec format error"))
	r.deadline(10 * time.Millisecond)
	f.wait(t)
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, exits, _ := f.state(); len(exits) > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	reexecs, exits, logs := f.state()
	if reexecs != 1 || len(exits) != 1 || exits[0] != 1 {
		t.Fatalf("reexecs=%d exits=%v, want 1 and [1]", reexecs, exits)
	}
	if !strings.Contains(logs, "exec format error") {
		t.Fatalf("log without the error: %q", logs)
	}
}

// Der normale Weg ist schneller als die Frist: sie startet nicht noch einmal neu und meldet nichts.
func TestRestartNormalPathFirst(t *testing.T) {
	f, r := newFakeRestart(nil)
	r.deadline(30 * time.Millisecond)
	r.now()
	time.Sleep(150 * time.Millisecond)
	reexecs, exits, logs := f.state()
	if reexecs != 1 || len(exits) != 0 {
		t.Fatalf("reexecs=%d exits=%v, want 1 and none", reexecs, exits)
	}
	if logs != "" {
		t.Fatalf("unexpected log: %q", logs)
	}
}

// Normaler Weg, der Neustart scheitert: Exit 1 statt regulaerem Ende (Units mit Restart=on-failure).
func TestRestartNowReexecFails(t *testing.T) {
	f, r := newFakeRestart(errors.New("no such file"))
	r.now()
	r.now()
	reexecs, exits, logs := f.state()
	if reexecs != 1 || len(exits) != 1 || exits[0] != 1 {
		t.Fatalf("reexecs=%d exits=%v, want 1 and [1]", reexecs, exits)
	}
	if !strings.Contains(logs, "restart after update: no such file") || strings.Contains(logs, "did not finish") {
		t.Fatalf("log: %q", logs)
	}
}
