package dns64

import (
	"slices"
	"testing"
)

// Forum 5391: Der Zustand einer aus dem Cluster entfernten Haupt-Node bleibt gespeichert. Gibt es ein Mitglied als
// Haupt-Node, zaehlt nur dieses (keine Kennung im Status); ohne Mitglied gilt der alte Zustand weiter, damit die
// Reserve wie bei einer ausgefallenen Haupt-Node uebernimmt.
func TestDHCPPrimaryIgnoresRemovedNode(t *testing.T) {
	prim := clDHCPNode{Role: dhcpPrimary, Mode: dhcpOn, Nets: []clDHCPNodeNet{{Subnet: "192.168.1.0/24", Server: "192.168.1.2"}}}
	c := dhcpCluster{online: map[string]bool{"new": true}, names: map[string]string{"new": "node64-1", "self": "node64-2"},
		nodes: map[string]clDHCPNode{"new": prim, "r3gYFWUH": prim}, role: dhcpReserve}
	alive, names := c.primaryAlive("192.168.1.0/24", nil)
	if !alive || !slices.Equal(names, []string{"node64-1"}) {
		t.Fatalf("member primary: alive=%v names=%v", alive, names)
	}
	c.online["new"] = false
	if alive, names = c.primaryAlive("192.168.1.0/24", nil); alive || !slices.Equal(names, []string{"node64-1"}) {
		t.Fatalf("member primary offline: alive=%v names=%v", alive, names)
	}
	// nur noch der Zustand der entfernten Node: Reserve uebernimmt weiter (nicht "keine Haupt-Node = still")
	delete(c.nodes, "new")
	if alive, names = c.primaryAlive("192.168.1.0/24", nil); alive || !slices.Equal(names, []string{"r3gYFWUH"}) {
		t.Fatalf("only removed primary: alive=%v names=%v", alive, names)
	}
}
