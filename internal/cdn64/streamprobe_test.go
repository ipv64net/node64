package cdn64

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// Schalter "Ziel auf Erreichbarkeit pruefen" bei Streams (wie Advanced.NoProbe bei Proxy-Hosts): aus = keine
// Verbindung zum Ziel und keine Anzeige; das Feld bleibt nach dem Speichern erhalten.
func TestStreamNoProbe(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.enable(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var hits atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			c.Close()
		}
	}()
	s := &Stream{Enabled: true, ListenPort: freePort(t), TCP: true, TargetHost: "127.0.0.1", TargetPort: ln.Addr().(*net.TCPAddr).Port, NoProbe: true}
	if err := e.m.saveStream(ctx, s); err != nil {
		t.Fatal(err)
	}
	if got, err := e.m.stream(ctx, s.ID); err != nil || !got.NoProbe {
		t.Fatalf("no_probe not stored: %+v %v", got, err)
	}
	e.m.sreach.set(s.ID, Reach{State: ReachDown}) // alter Stand von vor dem Abschalten
	e.m.checkAll(ctx)
	if n := hits.Load(); n != 0 {
		t.Fatalf("target probed %d times although the check is off", n)
	}
	if r := e.m.sreach.get(s.ID); r.State != ReachUnknown {
		t.Fatalf("old state kept: %+v", r)
	}

	s.NoProbe = false
	if err := e.m.saveStream(ctx, s); err != nil {
		t.Fatal(err)
	}
	e.m.checkAll(ctx)
	if r := e.m.sreach.get(s.ID); r.State != ReachUp && r.State != ReachSlow {
		t.Fatalf("probe on: %+v", r)
	}
	for i := 0; hits.Load() == 0 && i < 100; i++ { // Accept laeuft nebenher
		time.Sleep(10 * time.Millisecond)
	}
	if hits.Load() == 0 {
		t.Fatal("target not probed with the check on")
	}
}
