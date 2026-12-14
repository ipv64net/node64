package vpn64

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// TestLogErr: ein abgebrochener Seitenaufruf (der Browser wechselt die Seite, waehrend sie nachlaedt) ist kein Fehler
// der Node und steht nicht im Log; echte Fehler stehen weiter drin.
func TestLogErr(t *testing.T) {
	m, _ := testModule(t)
	var buf bytes.Buffer
	m.log = slog.New(slog.NewTextHandler(&buf, nil))
	m.logErr("jobs not readable", context.Canceled)
	m.logErr("servers not readable", fmt.Errorf("query: %w", context.Canceled))
	m.logErr("routing table", nil)
	if buf.Len() != 0 {
		t.Fatalf("abgebrochene Anfrage im Log: %s", buf.String())
	}
	m.logErr("jobs not readable", errors.New("disk I/O error"))
	m.logErr("api", context.DeadlineExceeded)
	if out := buf.String(); strings.Count(out, "level=ERROR") != 2 || !strings.Contains(out, "disk I/O error") || !strings.Contains(out, "deadline exceeded") {
		t.Fatalf("echte Fehler fehlen im Log: %s", out)
	}
	// eine abgebrochene Anfrage an die Seiten selbst hinterlaesst nichts im Log
	buf.Reset()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m.Sync(ctx)
	if strings.Contains(buf.String(), "level=ERROR") {
		t.Fatalf("Abgleich mit abgebrochener Anfrage: %s", buf.String())
	}
}
