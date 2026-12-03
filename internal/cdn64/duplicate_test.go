package cdn64

import (
	"testing"
	"time"
)

// Forum 4974: Duplizieren uebernimmt alle Einstellungen, aber keine Namen, kein festes Zertifikat und keine
// Docker-Verwaltung; die Vorlage bleibt unveraendert.
func TestHostDuplicate(t *testing.T) {
	h := newHost()
	h.ID, h.Names, h.TargetHost, h.TargetPort, h.CertID = 7, []string{"nas1.example.de"}, "192.168.1.10", 5000, 12
	h.Locations = []Location{{Path: "/api", TargetHost: "192.168.1.11", TargetPort: 8080}}
	h.Advanced.Gzip, h.DockerContainer, h.CreatedAt = true, "nas", time.Now()
	c := h.duplicate()
	if c.ID != 0 || c.Names != nil || c.CertID != 0 || c.DockerContainer != "" || !c.CreatedAt.IsZero() {
		t.Fatalf("copy keeps identity: %+v", c)
	}
	if c.TargetHost != "192.168.1.10" || c.TargetPort != 5000 || !c.Advanced.Gzip || len(c.Locations) != 1 || c.Locations[0].Path != "/api" {
		t.Fatalf("copy lost settings: %+v", c)
	}
	c.Locations[0].Path = "/x"
	if h.Locations[0].Path != "/api" || h.ID != 7 || h.Names[0] != "nas1.example.de" {
		t.Fatal("source changed")
	}
	h.CertID = CertNone
	if h.duplicate().CertID != CertNone {
		t.Fatal("http only must stay")
	}
}
