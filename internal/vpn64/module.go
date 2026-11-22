// Package vpn64 ist das optionale Node64-Modul VPN64 (Plan docs/PLAN-NODE64-VPN64.md): lokal verwaltete VPN-Server
// auf Basis von WireGuard im Kernel, spaeter die Verwaltung des Cloud Router 64 und Verbindungen zwischen Standorten.
//
// Aufbau: calc.go ist die reine Rechenlogik (Adressen, AllowedIPs, Pruefungen, Konfiguration der Geraete), store.go
// die Datenhaltung mit verschluesselten Schluesseln, prereq*.go prueft, was die Umgebung kann. Die Schnittstellen
// im Kernel (Netlink, nftables) kommen mit der naechsten Stufe.
//
// Standard aus: ausgeschaltet gibt es keinen Menuepunkt, keine Schnittstellen und keine Regeln.
package vpn64

import (
	"context"
	_ "embed"
	"log/slog"
	"net/http"
	"sync"

	"github.com/ipv64net/node64/internal/module"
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

const version = "0.1.0"

// Module ist VPN64.
type Module struct {
	core *store.Store
	log  *slog.Logger
	st   *Store
	g    module.Guards

	mu      sync.Mutex
	running bool

	prereq func() Prereq // Umgebung pruefen (Tests: fest)
}

// New legt das Modul an (laeuft erst nach Start). box verschluesselt die Schluessel in der Datenbank.
func New(core *store.Store, log *slog.Logger, box *secrets.Box) *Module {
	return &Module{core: core, log: log.With("module", Name), st: newStore(core, box), prereq: checkPrereq}
}

// Store liefert die Datenhaltung (VPN-Server und Geraete).
func (m *Module) Store() *Store { return m.st }

func (m *Module) Info() module.Info {
	return module.Info{Name: Name, TitleKey: "nav.vpn64", Icon: "bi-shield-shaded", Path: "/vpn64", Available: true, Order: 47,
		Version: version, Changelog: changelog, ChangelogEN: changelogEN}
}

func (m *Module) Migrations() []store.Migration { return Migrations() }

func (m *Module) Routes(mux *http.ServeMux, g module.Guards) {
	m.g = g
	m.uiRoutes(mux, g)
}

// Start: noch ohne Hintergrundarbeit (die Schnittstellen im Kernel folgen).
func (m *Module) Start(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.running = true
	return nil
}

// Stop beendet das Modul.
func (m *Module) Stop(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.running = false
	return nil
}
