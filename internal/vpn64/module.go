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
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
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

const version = "0.25.0"

// Module ist VPN64.
type Module struct {
	core *store.Store
	log  *slog.Logger
	st   *Store
	g    module.Guards
	eng  Engine

	write      sync.Mutex        // Aenderungen nacheinander (pruefen, speichern, abgleichen)
	smu        sync.Mutex        // Abgleiche mit dem Kernel nacheinander (Sync)
	autoMu     sync.Mutex        // AllowedIPs der Peers folgen dem Routing (follow.go)
	followSeen map[string]string // je Peer das zuletzt geprueft passende Soll

	mu        sync.Mutex
	running   bool
	cancel    context.CancelFunc
	done      chan struct{}
	last      ApplyResult // Ergebnis des letzten Abgleichs
	lastAt    time.Time
	probes    []Probe               // Proben der Routenpruefung, deren Regeln im Kernel stehen (routecheck.go)
	probeGW   netip.Addr            // ... und der Router, fuer den sie gelten
	checked   *RouteCheck           // letzte Pruefung der Routen im Router
	peerAddrs map[string]netip.Addr // zuletzt bekannte Adresse der Gegenstelle je direkt verbundenem Standort (direct.go)

	navMu sync.Mutex // Zustandspunkt im Menue (card.go): kurz gemerkt
	navAt time.Time
	navOn bool

	ports      *ports.Registry
	dnsRunning func() bool
	hints      func(context.Context) []string // Vorschlaege fuer die Adresse von aussen

	// Cloud Router 64 (cloud.go, cloudjobs.go)
	key         CloudKey
	cmu         sync.Mutex // schuetzt cstate und cdirty
	cfetch      sync.Mutex // nur eine Abfrage bei ipv64 zur Zeit
	cstate      *CloudState
	cdirty      bool
	cpeek       atomic.Bool // eine Abfrage im Hintergrund laeuft schon
	jobMu       sync.Mutex  // ein Auftrag zur Zeit; auch fuer Abbrechen und Fortsetzen
	jobWake     chan struct{}
	jobsDone    chan struct{}
	poll        time.Duration // Abstand der Abfragen, solange ein Schritt wartet
	stepTimeout time.Duration // Wartegrenze je Schritt

	driftMu   sync.Mutex    // Auftraege aus dem Abgleich nacheinander anlegen (enqueueDrift)
	driftWake chan struct{} // ein Auftrag ist fertig: gleich nachziehen (loop)

	// seit wann ein Peer auf eine Uebertragung wartet, zu der es keinen Auftrag gibt (pending.go)
	pendMu    sync.Mutex
	pendSince map[string]time.Time

	// dauerhafte Summen des Verkehrs (traffic.go)
	tmu       sync.Mutex
	traffic   map[string]*trafRow // nil = noch nicht gelesen
	trafGone  []string            // aufgegangene Eintraege, in der Datenbank noch zu loeschen
	trafSaved time.Time

	// Standorte direkt (direct.go, directsync.go)
	linkWake  chan struct{}
	lmu       sync.Mutex // schuetzt listeners
	listeners map[string]*http.Server
	s2sClient *http.Client

	// austauschbar fuer Tests
	listen    func(network, addr string) (net.Listener, error)       // nil = der Abgleich lauscht nicht
	s2sDo     func(context.Context, Link, syncReq) (syncResp, error) // Anfrage an die Gegenstelle
	after     func(time.Duration, func())                            // spaeter ausfuehren
	pause     func(time.Duration)                                    // warten
	prereq    func() Prereq                                          // Umgebung pruefen
	homeHop   func(netip.Prefix) (netip.Addr, bool)                  // Weg zu einem eingetragenen Heimnetz
	hostNets  func() HostNets                                        // Netze der Node lesen
	probe     func(port int) error
	routeDial func(ctx context.Context, mark uint32, dst netip.AddrPort) error // Probe der Routenpruefung
	now       func() time.Time
}

// New legt das Modul an (laeuft erst nach Start). box verschluesselt die Schluessel in der Datenbank.
func New(core *store.Store, log *slog.Logger, box *secrets.Box) *Module {
	l := log.With("module", Name)
	m := &Module{core: core, log: l, st: newStore(core, box), eng: newEngine(l), prereq: checkPrereq, hostNets: detectHostNets, homeHop: kernelHop,
		probe: func(port int) error { return ports.Probe(ports.UDP, "", port) }, now: time.Now,
		jobWake: make(chan struct{}, 1), driftWake: make(chan struct{}, 1), poll: defaultPoll, stepTimeout: defaultStepTimeout,
		linkWake: make(chan struct{}, 1), listen: net.Listen, pause: time.Sleep, after: func(d time.Duration, f func()) { time.AfterFunc(d, f) },
		// der Abgleich geht immer direkt durch den Tunnel, nie ueber einen Proxy aus der Umgebung
		s2sClient: &http.Client{Timeout: syncTimeout, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}}
	m.s2sDo, m.routeDial = m.s2sCall, routeDial
	return m
}

// SetPorts verbindet das Port-Verzeichnis des Kerns (Pruefung neuer Ports; Anmeldung mit portReg.Provide(Name, m.Claims)).
func (m *Module) SetPorts(r *ports.Registry) { m.ports = r }

// SetDNSRunning meldet, ob DNS64 laeuft (dann bekommen Geraete die Node als DNS).
func (m *Module) SetDNSRunning(f func() bool) { m.dnsRunning = f }

// Store liefert die Datenhaltung (VPN-Server und Geraete).
func (m *Module) Store() *Store { return m.st }

// logErr schreibt einen Fehler ins Log - ausser der Aufrufer hat die Anfrage abgebrochen (Seite gewechselt, waehrend
// sie nachlaedt): das ist kein Fehler der Node und stand sonst als level=ERROR im Log.
func (m *Module) logErr(msg string, err error) {
	if err == nil || errors.Is(err, context.Canceled) {
		return
	}
	m.log.Error(msg, "err", err)
}

func (m *Module) Info() module.Info {
	return module.Info{Name: Name, TitleKey: "nav.vpn64", Icon: "bi-shield-shaded", Image: "vpn64.svg", Path: "/vpn64", Available: true, Order: 47,
		Version: version, Changelog: changelog, ChangelogEN: changelogEN}
}

func (m *Module) Migrations() []store.Migration { return Migrations() }

func (m *Module) Routes(mux *http.ServeMux, g module.Guards) {
	m.g = g
	m.uiRoutes(mux, g)
	m.cloudRoutes(mux, g)
	m.hybridRoutes(mux, g)
	m.routesRoutes(mux, g)
	m.routingRoutes(mux, g)
	m.clientRoutes(mux, g)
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
	m.running, m.cancel, m.done, m.jobsDone = true, cancel, make(chan struct{}), make(chan struct{})
	go m.loop(life, m.done)
	go m.jobLoop(life, m.jobsDone) // Auftraege am Cloud Router; offene laufen nach einem Neustart hier weiter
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
	cancel, done, jobs := m.cancel, m.done, m.jobsDone
	m.running, m.cancel, m.done, m.jobsDone = false, nil, nil, nil
	m.mu.Unlock()
	cancel()
	m.s2sListen(nil)
	wait := time.After(stopWait)
	for _, ch := range []chan struct{}{done, jobs} {
		select {
		case <-ch:
		case <-wait:
		}
	}
	_, _ = m.stats(ctx) // Summen des Verkehrs sichern, bevor Schnittstellen verschwinden
	m.saveTraffic(context.WithoutCancel(ctx), true)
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
