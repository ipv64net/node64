package vpn64

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/ipv64net/node64/internal/ports"
)

// Dienst von VPN64: verbindet Datenhaltung, Rechenlogik und Kernel. Jede Aenderung laeuft hier durch - pruefen,
// speichern, abgleichen (sync) - und dazu regelmaessig, damit abgelaufene Geraete verschwinden und der Kernel nach
// fremden Eingriffen wieder stimmt.

// Einstellungen des Moduls.
const (
	setHome     = "vpn64.home_nets" // Heimnetze fuer die Geraete (homenets.go)
	setEndpoint = "vpn64.endpoint"  // Name bzw. Adresse der Node von aussen (ohne Port)
	setULA      = "vpn64.ula"       // IPv6-Praefix (/48) fuer die VPN-Netze dieser Node, einmal erzeugt

	syncEvery = time.Minute
	stopWait  = 10 * time.Second

	// driftBurst: so oft zieht Node64 zwischen zwei Takten sofort nach (Route, eigener Peer, andere Peers); kommt der
	// CloudRouter danach nicht zur Ruhe, geht es im Minutentakt weiter.
	driftBurst = 5
)

// ErrHomeNets: ungueltige Liste von Heimnetzen.
var ErrHomeNets = errors.New("vpn64: home networks must be a list of networks in CIDR notation")

// ErrPortBusy: der Port ist auf der Node schon belegt.
var ErrPortBusy = errors.New("vpn64: port is already in use on this node")

// maxHomeNets: so viele Netze passen in eine Liste.
const maxHomeNets = 16

// netSep trennt die Netze einer Liste.
func netSep(r rune) bool {
	return r == ',' || r == ' ' || r == ';' || r == '\n' || r == '\r' || r == '\t'
}

// ParseNets liest eine Liste von Netzen (Komma, Leerzeichen oder Zeilen).
func ParseNets(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.FieldsFunc(s, netSep) {
		p, err := netip.ParsePrefix(f)
		if err != nil || p.Bits() == 0 {
			return nil, ErrHomeNets
		}
		out = append(out, p.Masked())
	}
	if len(out) > maxHomeNets {
		return nil, ErrHomeNets
	}
	return compact(out), nil
}

// Endpoint: Name bzw. Adresse, unter der Geraete die Node erreichen (ohne Port); leer = noch nicht eingestellt.
func (m *Module) Endpoint(ctx context.Context) string { return m.core.SettingOr(ctx, setEndpoint, "") }

// SetEndpoint speichert den Namen der Node fuer die Geraete.
func (m *Module) SetEndpoint(ctx context.Context, host string) error {
	host = strings.TrimSpace(host)
	if host == "" {
		return m.core.DeleteSetting(ctx, setEndpoint)
	}
	if !ValidEndpoint(host) {
		return ErrEndpoint
	}
	return m.core.SetSetting(ctx, setEndpoint, host)
}

// ula liefert das IPv6-Praefix der VPN-Netze dieser Node und erzeugt es beim ersten Mal.
func (m *Module) ula(ctx context.Context) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(m.core.SettingOr(ctx, setULA, "")); err == nil && p.Bits() == 48 {
		return p, nil
	}
	p, err := NewULA()
	if err != nil {
		return p, err
	}
	return p, m.core.SetSetting(ctx, setULA, p.String())
}

// known: alle Netze, mit denen sich ein VPN-Netz nicht ueberschneiden darf - die der Node und die der anderen Server.
func (m *Module) known(ctx context.Context, except string) ([]NetUse, []Server, error) {
	servers, err := m.st.Servers(ctx)
	if err != nil {
		return nil, nil, err
	}
	out := append([]NetUse{}, m.Nets(ctx).Local...)
	out = append(out, m.siteUses(ctx)...) // Netze des Gateways und der anderen Standorte
	for _, s := range servers {
		if s.UID == except {
			continue
		}
		out = append(out, NetUse{s.Net4, "server:" + s.Name}, NetUse{s.Net6, "server:" + s.Name})
	}
	return out, servers, nil
}

// Suggest schlaegt Werte fuer einen neuen VPN-Server vor: naechstes freies Netz (ab 10.8.0.0/24), naechster Port.
func (m *Module) Suggest(ctx context.Context) (Server, error) {
	known, servers, err := m.known(ctx, "")
	if err != nil {
		return Server{}, err
	}
	ula, err := m.ula(ctx)
	if err != nil {
		return Server{}, err
	}
	taken := make([]netip.Prefix, 0, len(known))
	for _, k := range known {
		taken = append(taken, k.Prefix)
	}
	var portsUsed []int
	for _, s := range servers {
		portsUsed = append(portsUsed, s.Port)
	}
	s := Server{Port: SuggestPort(portsUsed), MTU: DefaultMTU, NAT: true, Local: true, Enabled: true, Access: AccessHome}
	s.Net4, s.Net6, err = SuggestNets(ula, taken)
	return s, err
}

// SaveServer prueft und speichert einen VPN-Server (UID leer = neu) und gleicht den Kernel ab.
func (m *Module) SaveServer(ctx context.Context, s Server) (Server, error) {
	m.write.Lock()
	defer m.write.Unlock()
	s.Net4, s.Net6 = s.Net4.Masked(), s.Net6.Masked()
	if err := ValidateServer(s); err != nil {
		return s, err
	}
	known, servers, err := m.known(ctx, s.UID)
	if err != nil {
		return s, err
	}
	if err := CheckOverlap(s, known); err != nil {
		return s, err
	}
	oldPort := 0
	for _, o := range servers {
		if o.UID == s.UID {
			oldPort = o.Port
		}
	}
	if s.Port != oldPort { // neuer Port: frei von anderen Teilen der Node und von fremden Programmen
		if m.ports != nil {
			claim := ports.Claim{Owner: Name, Purpose: "VPN64", Proto: ports.UDP, Port: s.Port}
			if err := m.ports.Check(ctx, Name, []ports.Claim{claim}); err != nil {
				return s, fmt.Errorf("%w: %v", ErrPortBusy, err)
			}
		}
		if err := m.probe(s.Port); err != nil {
			return s, fmt.Errorf("%w: %v", ErrPortBusy, err)
		}
	}
	out, err := m.st.SaveServer(ctx, s)
	if err != nil {
		return out, err
	}
	m.Sync(ctx)
	return out, nil
}

// DeleteServer entfernt einen VPN-Server mit seinen Geraeten.
func (m *Module) DeleteServer(ctx context.Context, uid string) error {
	m.write.Lock()
	defer m.write.Unlock()
	devices, err := m.st.Devices(ctx, uid)
	if err != nil {
		return err
	}
	var steps []Step // Cloud-Profile der Geraete gehen mit
	for _, d := range devices {
		if m.cloudBusy(ctx, d.UID) {
			return ErrWayBusy
		}
		if d.CloudPeer != "" {
			steps = append(steps, step("peer.delete", "peer", d.CloudPeer))
		}
	}
	s, _ := m.st.Server(ctx, uid)
	if err := m.st.DeleteServer(ctx, uid); err != nil {
		return err
	}
	m.Sync(ctx)
	if len(steps) > 0 {
		_, err = m.enqueue(ctx, actorOf(ctx), "device_cloud_remove", s.Name, steps...)
	}
	return err
}

// RotateServerKey gibt dem Server ein neues Schluesselpaar.
func (m *Module) RotateServerKey(ctx context.Context, uid string) (Server, error) {
	m.write.Lock()
	defer m.write.Unlock()
	s, err := m.st.RotateServerKey(ctx, uid)
	if err == nil {
		m.Sync(ctx)
	}
	return s, err
}

// AddDevice legt ein Geraet an.
func (m *Module) AddDevice(ctx context.Context, d Device) (Device, error) {
	m.write.Lock()
	defer m.write.Unlock()
	if d.Way == "" {
		d.Way = WayDirect
	}
	if d.Access == "" {
		if s, err := m.st.Server(ctx, d.Server); err == nil {
			d.Access = s.Access
		}
	}
	if _, err := m.checkWay(ctx, d); err != nil {
		return d, err
	}
	if d.ViaCloud() { // der Peer am Cloud Router muss noch in die Kontoklasse passen
		cs, err := m.linked(ctx, true)
		if err != nil {
			return d, err
		}
		if cs.Account.Peers.Full() {
			return d, &LimitError{"peers", cs.Account.Peers.Limit}
		}
	}
	out, err := m.st.AddDevice(ctx, d)
	if err != nil {
		return out, err
	}
	m.Sync(ctx)
	return out, m.deviceWayChanged(ctx, actorOf(ctx), Device{}, out)
}

// UpdateDevice aendert ein Geraet.
func (m *Module) UpdateDevice(ctx context.Context, d Device) (Device, error) {
	m.write.Lock()
	defer m.write.Unlock()
	old, err := m.st.Device(ctx, d.UID)
	if err != nil {
		return d, err
	}
	if d.Way == "" {
		d.Way = old.Way
	}
	if old.IsSite() { // ein Standort ist kein Geraet: kein Weg ueber den Cloud Router, keine Auswahl
		d.Way, d.Access = WayDirect, old.Access
		if old.Pending {
			d.Expires = old.Expires // die Einladung laeuft ab, bis sie eingeloest ist
		}
	}
	if d.Way != old.Way || d.Access != old.Access {
		if m.cloudBusy(ctx, d.UID) {
			return old, ErrWayBusy
		}
		if _, err := m.checkWay(ctx, d); err != nil {
			return old, err
		}
	}
	out, err := m.st.UpdateDevice(ctx, d)
	if err != nil {
		return out, err
	}
	m.Sync(ctx)
	return out, m.deviceWayChanged(ctx, actorOf(ctx), old, out)
}

// RotateDeviceKeys gibt dem Geraet neue Schluessel.
func (m *Module) RotateDeviceKeys(ctx context.Context, uid string) (Device, error) {
	m.write.Lock()
	defer m.write.Unlock()
	if d, err := m.st.Device(ctx, uid); err == nil && d.IsSite() && d.SyncHash != "" {
		return d, ErrSiteKey // eine Node64 als Gegenstelle hat ihren Schluessel selbst erzeugt
	}
	out, err := m.st.RotateDeviceKeys(ctx, uid)
	if err == nil {
		m.Sync(ctx)
	}
	return out, err
}

// DeleteDevice entfernt ein Geraet.
func (m *Module) DeleteDevice(ctx context.Context, uid string) error {
	m.write.Lock()
	defer m.write.Unlock()
	d, err := m.st.Device(ctx, uid)
	if err != nil {
		return err
	}
	if m.cloudBusy(ctx, uid) {
		return ErrWayBusy
	}
	if err := m.st.DeleteDevice(ctx, uid); err != nil {
		return err
	}
	m.Sync(ctx)
	if d.CloudPeer != "" { // sein Peer am Cloud Router geht mit
		_, err = m.enqueue(ctx, actorOf(ctx), "device_cloud_remove", d.Name, step("peer.delete", "peer", d.CloudPeer))
	}
	return err
}

type actorKey struct{}

// WithActor merkt im Kontext, wer eine Aenderung ausloest (fuer Auftraege, die daraus entstehen).
func WithActor(ctx context.Context, actor string) context.Context {
	return context.WithValue(ctx, actorKey{}, actor)
}

func actorOf(ctx context.Context) string {
	a, _ := ctx.Value(actorKey{}).(string)
	return a
}

// autoDNS: DNS-Adressen fuer Geraete ohne eigene Angabe am Server. Laeuft DNS64, die Adressen der Node im VPN (dann
// gilt der Filter auch unterwegs); sonst keine - das Geraet behaelt seinen DNS.
func (m *Module) autoDNS(s Server) []netip.Addr {
	if m.dnsRunning == nil || !m.dnsRunning() {
		return nil
	}
	return []netip.Addr{s.Addr4().Addr(), s.Addr6().Addr()}
}

// DeviceConfig liefert die Konfiguration eines Geraets (fuer QR-Code, Text und Datei). Enthaelt Schluessel.
func (m *Module) DeviceConfig(ctx context.Context, uid string) (string, Device, error) {
	d, err := m.st.Device(ctx, uid)
	if err != nil {
		return "", d, err
	}
	if !d.Direct() { // nur ueber den Cloud Router: es gibt kein direktes Profil
		return "", d, ErrWay
	}
	s, err := m.st.Server(ctx, d.Server)
	if err != nil {
		return "", d, err
	}
	in := ConfigInput{Endpoint: m.Endpoint(ctx), Home: m.Nets(ctx).Home, DNS: m.autoDNS(s), Sites: m.sitesFor(ctx, d)}
	if d.IsSite() { // Router an einem anderen Standort: er schickt in den Tunnel, was diese Node meldet
		if servers, err := m.st.Servers(ctx); err == nil {
			in.Offer = offerNets(m.Nets(ctx), servers)
		}
	}
	conf, err := RenderConfig(s, d, in)
	return conf, d, err
}

// Sync bringt den Kernel auf den Stand der Datenbank. Fehler landen im Zustand (Status), nicht beim Aufrufer: eine
// gespeicherte Aenderung bleibt gespeichert, auch wenn der Kernel sie gerade nicht umsetzen kann.
func (m *Module) Sync(ctx context.Context) {
	m.mu.Lock()
	running := m.running
	m.mu.Unlock()
	if !running {
		return
	}
	// Abgleiche nacheinander: sonst kann einer, der den Stand frueher gelesen hat, sein veraltetes Ergebnis nach einem
	// neueren in den Kernel schreiben (Schleife und Aenderung im selben Augenblick).
	m.smu.Lock()
	defer m.smu.Unlock()
	servers, err := m.st.Servers(ctx)
	if err != nil {
		m.logErr("servers not readable", err)
		return
	}
	devices, err := m.st.Devices(ctx, "")
	if err != nil {
		m.logErr("devices not readable", err)
		return
	}
	links, err := m.st.Links(ctx)
	if err != nil {
		m.log.Error("site links not readable", "err", err)
		return
	}
	rated := m.rateDirect(ctx, servers, devices, links) // Netze direkt verbundener Standorte: nie blind uebernehmen
	for i := range devices {
		if devices[i].IsSite() || len(devices[i].Nets) > 0 {
			devices[i].Accepted = acceptedNets(rated[devices[i].UID])
		}
	}
	states := States(servers, devices, m.now())
	var up *Uplink
	var upRules *UplinkRules
	var upErr error
	if row, ok, err := m.st.Uplink(ctx); err != nil {
		upErr = err
	} else if ok {
		up, upRules, upErr = row.Kernel()
		if upRules != nil {
			now := m.now()
			upRules.Devices = cloudDevs(servers, devices, func(d Device) bool { return d.Active(now) })
			upRules.Hidden = m.hiddenNets(ctx, row, servers)
			upRules.Extra = m.siteSel(ctx).Announce
			for _, st := range states { // auch zu den Netzen hinter Geraeten darf Verkehr aus der Cloud-Verbindung
				for _, d := range st.Devices {
					upRules.Extra = append(upRules.Extra, d.Accepted...)
				}
			}
			upRules.Portmap = m.UplinkPortmap(ctx)
			upRules.Gateways = append(upRules.Gateways, m.otherGatewayAddrs(ctx)...)
		}
	}
	nets := m.Nets(ctx)
	var ups []Uplink
	if up != nil {
		nets.Sites = append(nets.Sites, up.Allowed...)
		ups = append(ups, *up)
	}
	var linkRules []*UplinkRules
	for i := range links {
		links[i].Accepted = acceptedNets(rated[links[i].UID])
	}
	for _, l := range links {
		if !l.Enabled {
			continue
		}
		lu, lr := l.Kernel()
		lr.Transit = transitTo(l, links)
		if l.Hide { // eigene Netze gehen mit der Tunnel-Adresse der Node hinaus: die Gegenstelle braucht keine Route zurueck
			lr.Hidden = ownNets(nets, servers)
		}
		ups, linkRules = append(ups, lu), append(linkRules, lr)
		nets.Sites = append(nets.Sites, lu.Allowed...)
	}
	for _, st := range states {
		for _, d := range st.Devices {
			nets.Sites = append(nets.Sites, d.Accepted...)
		}
	}
	var own []netip.Addr // eigene Adressen in den Tunneln: nie Absender einer Probe
	for _, st := range states {
		own = append(own, st.Server.Addr4().Addr())
	}
	for _, u := range ups {
		for _, a := range u.Addrs {
			own = append(own, a.Addr())
		}
	}
	probes := buildProbes(homeRoutes(nets.Sites, servers), own) // Routenpruefung: je Route im Router eine Probe
	m.trackTraffic(ctx, servers, devices, links, up)            // vor dem Abgleich: er kann Peers samt ihren Zaehlern entfernen
	res := m.eng.Apply(states, ups, append(probeRules(probes, nets.Gateway), BuildRules(states, nets, upRules, linkRules...)...))
	_, _ = m.stats(ctx) // neu angelegte Peers beginnen bei 0
	m.saveTraffic(ctx, false)
	m.s2sListen(s2sAddrs(states, res))
	if upErr != nil {
		res.Uplink, res.UplinkUp = upErr, false
	}
	m.mu.Lock()
	prev := m.last
	m.last, m.lastAt = res, m.now()
	if m.probes, m.probeGW = nil, nets.Gateway; res.Rules == nil {
		m.probes = probes
	}
	m.mu.Unlock()
	for _, st := range states {
		e, was := res.Servers[st.Server.UID], prev.Servers[st.Server.UID]
		switch {
		case e != nil && (was == nil || was.Error() != e.Error()):
			m.log.Error("vpn server not running", "name", st.Server.Name, "interface", st.Server.IfName(), "err", e)
		case e == nil && was != nil:
			m.log.Info("vpn server running again", "name", st.Server.Name, "interface", st.Server.IfName())
		}
	}
	switch {
	case res.Uplink != nil && (prev.Uplink == nil || prev.Uplink.Error() != res.Uplink.Error()):
		m.log.Error("cloud connection not running", "interface", UplinkIface, "err", res.Uplink)
	case res.UplinkUp && !prev.UplinkUp:
		m.log.Info("cloud connection running", "interface", UplinkIface)
	}
	for name, e := range res.Links {
		if was := prev.Links[name]; e != nil && (was == nil || was.Error() != e.Error()) {
			m.log.Error("site link not running", "interface", name, "err", e)
		}
	}
	if res.Rules != nil && (prev.Rules == nil || prev.Rules.Error() != res.Rules.Error()) {
		m.log.Error("rules not applied", "err", res.Rules)
	}
}

func (m *Module) loop(ctx context.Context, done chan struct{}) {
	defer close(done)
	m.Sync(ctx)
	t := time.NewTicker(syncEvery)
	defer t.Stop()
	burst := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.driftWake: // ein Auftrag ist fertig: was daraus folgt, gleich nachziehen statt erst beim naechsten Takt
			if burst < driftBurst {
				burst++
				m.uplinkDrift(ctx)
			}
		case <-t.C:
			burst = 0
			m.Sync(ctx)
			m.uplinkDrift(ctx) // neues Heimnetz, neues IPv6-Praefix, neuer VPN-Server: am Cloud Router nachziehen
			m.pendTidy(ctx)
			m.linkSyncAll(ctx) // ... und mit direkt verbundenen Standorten abgleichen
		case <-m.linkWake: // eine Einladung wurde eingefuegt: gleich abgleichen, bis die Gegenstelle antwortet
			for i := 0; i < 6 && !m.linkSyncAll(ctx); i++ {
				select {
				case <-ctx.Done():
					return
				case <-time.After(3 * time.Second):
				}
			}
		}
	}
}

// DeviceStatus ist ein Geraet mit seinem Zustand im Kernel.
type DeviceStatus struct {
	Device    Device
	Addr4     netip.Addr
	Addr6     netip.Addr
	Stat      PeerStat
	Total     Traffic // dauerhafte Summe (direkter Weg)
	Connected bool    // direkt oder ueber den Cloud Router
	Direct    bool    // direkt verbunden (Kernel)
	Expired   bool
	Cloud     *CloudPeerState // Cloud-Profil (nil = keines)
}

// ServerStatus ist ein VPN-Server mit Zustand und Geraeten.
type ServerStatus struct {
	Server    Server
	IfName    string
	Running   bool    // Schnittstelle steht
	Error     string  // warum nicht
	Connected int     // verbundene Geraete
	Total     Traffic // dauerhafte Summe aller Geraete, auch geloeschter
	Devices   []DeviceStatus
}

// Status liefert alle VPN-Server mit ihren Geraeten und dem Zustand aus dem Kernel (ohne Schluessel).
func (m *Module) Status(ctx context.Context) ([]ServerStatus, error) {
	servers, err := m.st.Servers(ctx)
	if err != nil {
		return nil, err
	}
	devices, err := m.st.Devices(ctx, "")
	if err != nil {
		return nil, err
	}
	stats, serr := m.stats(ctx)
	var cs *CloudState // nur lesen, wenn ein Geraet ueber den Cloud Router geht
	for _, d := range devices {
		if d.ViaCloud() || d.CloudPeer != "" {
			cs = m.CloudPeek(ctx)
			break
		}
	}
	m.mu.Lock()
	last, running := m.last, m.running
	m.mu.Unlock()
	now := m.now()
	out := make([]ServerStatus, 0, len(servers))
	for _, s := range servers {
		st := ServerStatus{Server: s, IfName: s.IfName()}
		st.Server.PrivateKey = ""
		if e, ok := last.Servers[s.UID]; ok && e != nil {
			st.Error = e.Error()
		} else if ok && running && s.Enabled {
			st.Running = true
		}
		if st.Running && serr != nil {
			st.Error = serr.Error()
		}
		peers := stats[s.IfName()]
		st.Total = m.trafficOf(trafGone+"/"+s.UID, PeerStat{})
		for _, d := range devices {
			if d.Server != s.UID {
				continue
			}
			a4, a6 := s.DeviceAddrs(d)
			ds := DeviceStatus{Device: d, Addr4: a4.Addr(), Addr6: a6.Addr(), Stat: peers[d.PublicKey], Expired: d.Expired(now)}
			ds.Device.PrivateKey, ds.Device.PSK = "", ""
			ds.Total = m.trafficOf(trafDev(d.UID), ds.Stat)
			st.Total.add(ds.Total)
			ds.Direct = st.Running && d.Active(now) && d.Direct() && ds.Stat.Connected(now)
			ds.Cloud = deviceCloudState(d, cs)
			ds.Connected = ds.Direct || (ds.Cloud != nil && ds.Cloud.Connected && d.Active(now))
			if ds.Connected {
				st.Connected++
			}
			st.Devices = append(st.Devices, ds)
		}
		sort.SliceStable(st.Devices, func(i, j int) bool { return st.Devices[i].Device.Host < st.Devices[j].Device.Host })
		out = append(out, st)
	}
	return out, nil
}

// Claims meldet die UDP-Ports der VPN-Server an die Port-Uebersicht.
func (m *Module) Claims(ctx context.Context) []ports.Claim {
	servers, err := m.st.Servers(ctx)
	if err != nil {
		return nil
	}
	m.mu.Lock()
	last, running := m.last, m.running
	m.mu.Unlock()
	var out []ports.Claim
	for _, s := range servers {
		c := ports.Claim{Owner: Name, Purpose: "VPN64 " + s.Name, Proto: ports.UDP, Port: s.Port}
		if e, ok := last.Servers[s.UID]; ok && e != nil {
			c.Error = e.Error()
		} else {
			c.Active = ok && running && s.Enabled
		}
		out = append(out, c)
	}
	return out
}
