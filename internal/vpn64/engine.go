package vpn64

import (
	"errors"
	"time"
)

// Engine setzt VPN-Server und Regeln im Kernel um (engine_linux.go: Netlink, wgctrl, nftables; anderswo gibt es
// keine). Apply gleicht ab statt neu anzulegen: vorhandene Schnittstellen und Verbindungen bleiben, nur Abweichungen
// werden geaendert - so merkt bei einem Neustart von Node64 kein Geraet etwas.
type Engine interface {
	// Apply bringt den Kernel auf den gewuenschten Stand: Schnittstellen der Server anlegen bzw. angleichen, fremd
	// gewordene n64vpn-Schnittstellen entfernen, Regeln ersetzen. Fehler je Server stehen im Ergebnis.
	// ups sind die Verbindungen, die diese Node selbst aufbaut - die Cloud-Verbindung (n64cr0) und Verbindungen zu
	// anderen Standorten (n64s2s<n>): je eine Schnittstelle als WireGuard-Client samt Routen.
	Apply(states []ServerState, ups []Uplink, rules []Rule) ApplyResult
	// Stats liefert je Schnittstelle den Zustand der Geraete (nach oeffentlichem Schluessel).
	Stats() (map[string]map[string]PeerStat, error)
	// Remove entfernt alles, was VPN64 im Kernel angelegt hat (Modul ausgeschaltet).
	Remove() error
}

// ApplyResult ist das Ergebnis eines Abgleichs.
type ApplyResult struct {
	Servers  map[string]error // je UID eines Servers: nil = laeuft
	Rules    error            // Regeln (nftables)
	Uplink   error            // Cloud-Verbindung: nil = steht bzw. gibt es nicht
	UplinkUp bool             // Cloud-Verbindung steht im Kernel
	Links    map[string]error // Verbindungen zu anderen Standorten, je Schnittstelle: nil = steht
	Docker   string           // "set" = Freigabe in Dockers Kette DOCKER-USER gesetzt, "" = nicht noetig, sonst Fehlertext
}

// PeerStat ist der Zustand eines Geraets im Kernel.
type PeerStat struct {
	Endpoint      string // Gegenstelle (IP:Port), leer = noch nie verbunden
	LastHandshake time.Time
	Rx, Tx        int64
}

// Connected: letzter Handshake juenger als connectedFor (WireGuard erneuert ihn bei Verkehr etwa alle 2 Minuten).
func (p PeerStat) Connected(now time.Time) bool {
	return !p.LastHandshake.IsZero() && now.Sub(p.LastHandshake) < connectedFor
}

const connectedFor = 3 * time.Minute

// ErrUnsupported: lokale VPN-Server gibt es nur unter Linux.
var ErrUnsupported = errors.New("vpn64: local vpn servers need linux (wireguard in the kernel)")

// ErrNoWireGuard: der Kernel kennt WireGuard nicht (Modul fehlt bzw. laesst sich nicht laden).
var ErrNoWireGuard = errors.New("vpn64: the kernel has no wireguard support")

// ErrNoPermission: NET_ADMIN fehlt.
var ErrNoPermission = errors.New("vpn64: missing permission NET_ADMIN")
