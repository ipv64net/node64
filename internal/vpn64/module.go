// Package vpn64 ist das optionale Node64-Modul VPN64 (Plan docs/PLAN-NODE64-VPN64.md): lokal verwaltete VPN-Server
// auf Basis von WireGuard im Kernel, spaeter die Verwaltung des Cloud Router 64 und Verbindungen zwischen Standorten.
//
// Aufbau: calc.go und rules.go sind die reine Rechenlogik (Adressen, AllowedIPs, Pruefungen, Konfiguration der
// Geraete, Regeln), store.go die Datenhaltung mit verschluesselten Schluesseln, engine*.go setzt Server und Regeln
// im Kernel um (Netlink, wgctrl, nftables), service.go verbindet alles, prereq*.go prueft, was die Umgebung kann.
//
// Standard aus: ausgeschaltet gibt es keinen Menuepunkt, keine Schnittstellen und keine Regeln.
package vpn64

import (
	"context"
	_ "embed"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/ipv64net/node64/internal/module"
	"github.com/ipv64net/node64/internal/ports"
	"github.com/ipv64net/node64/internal/secrets"
	"github.com/ipv64net/node64/internal/store"
)

// changelog wird unter Einstellungen > Module angezeigt (Version siehe Info).
//
//go:embed CHANGELOG.md
var changelog string

//go:embed CHANGELOG.en.md
var changelogEN string

// Name ist der technische Schluessel des Moduls.
const Name = "vpn64"

const version = "0.3.0"

// Module ist VPN64.
type Module struct {
	core *store.Store
	log  *slog.Logger
	st   *Store
	g    module.Guards
	eng  Engine

	write sync.Mutex // Aenderungen nacheinander (pruefen, speichern, abgleichen)

	mu      sync.Mutex
	running bool
	cancel  context.CancelFunc
	done    chan struct{}
	last    ApplyResult // Ergebnis des letzten Abgleichs
	lastAt  time.Time

	ports      *ports.Registry
	dnsRunning func() bool
	hints      func(context.Context) []string // Vorschlaege fuer die Adresse von aussen

	// austauschbar fuer Tests
	prereq   func() Prereq   // Umgebung pruefen
	hostNets func() HostNets // Netze der Node lesen
	probe    func(port int) error
	now      func() time.Time
}

// New legt das Modul an (laeuft erst nach Start). box verschluesselt die Schluessel in der Datenbank.
func New(core *store.Store, log *slog.Logger, box *secrets.Box) *Module {
	l := log.With("module", Name)
	return &Module{core: core, log: l, st: newStore(core, box), eng: newEngine(l), prereq: checkPrereq, hostNets: detectHostNets,
		probe: func(port int) error { return ports.Probe(ports.UDP, "", port) }, now: time.Now}
}

// SetPorts verbindet das Port-Verzeichnis des Kerns (Pruefung neuer Ports; Anmeldung mit portReg.Provide(Name, m.Claims)).
func (m *Module) SetPorts(r *ports.Registry) { m.ports = r }

// SetDNSRunning meldet, ob DNS64 laeuft (dann bekommen Geraete die Node als DNS).
func (m *Module) SetDNSRunning(f func() bool) { m.dnsRunning = f }

// Store liefert die Datenhaltung (VPN-Server und Geraete).
func (m *Module) Store() *Store { return m.st }

func (m *Module) Info() module.Info {
	return module.Info{Name: Name, TitleKey: "nav.vpn64", Icon: "bi-shield-shaded", Image: "vpn64.svg", Path: "/vpn64", Available: true, Order: 47,
		Version: version, Changelog: changelog, ChangelogEN: changelogEN}
}

func (m *Module) Migrations() []store.Migration { return Migrations() }

func (m *Module) Routes(mux *http.ServeMux, g module.Guards) {
	m.g = g
	m.uiRoutes(mux, g)
	m.apiRoutes(mux, g)
}

// Start gleicht den Kernel sofort und danach regelmaessig mit der Datenbank ab. Vorhandene Schnittstellen von VPN64
// (nach einem Neustart von Node64) werden uebernommen, nicht neu angelegt.
func (m *Module) Start(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.running {
		return nil
	}
	life, cancel := context.WithCancel(context.Background())
	m.running, m.cancel, m.done = true, cancel, make(chan struct{})
	go m.loop(life, m.done)
	return nil
}

// Stop beendet den Abgleich. Wurde das Modul ausgeschaltet, verschwinden Schnittstellen und Regeln aus dem Kernel.
// Bei einem Neustart von Node64 bleiben sie stehen: der Kernel haelt die Tunnel auch ohne den Prozess, und beim
// naechsten Start uebernimmt VPN64 sie wieder - so merkt kein Geraet etwas.
func (m *Module) Stop(ctx context.Context) error {
	m.mu.Lock()
	if !m.running {
		m.mu.Unlock()
		return nil
	}
	cancel, done := m.cancel, m.done
	m.running, m.cancel, m.done = false, nil, nil
	m.mu.Unlock()
	cancel()
	select {
	case <-done:
	case <-time.After(stopWait):
	}
	if enabled, err := m.core.ModuleEnabled(ctx, Name); err == nil && !enabled {
		m.mu.Lock()
		m.last = ApplyResult{}
		m.mu.Unlock()
		if err := m.eng.Remove(); err != nil {
			m.log.Warn("kernel not cleaned up completely", "err", err)
			return nil
		}
		m.log.Info("interfaces and rules removed")
	}
	return nil
}
