package vpn64

import (
	"context"
	"errors"
	"net/netip"
	"strings"

	"github.com/ipv64net/node64/internal/ipv64api"
)

// Geraete mit zwei Wegen (Hybrid): Ein Geraet kommt direkt nach Hause (Peer am lokalen VPN-Server), ueber den Cloud
// Router (eigener Peer am VPN Gateway der Cloud-Verbindung) oder beides - dann hat es zwei Profile, zwischen denen man
// am Geraet umschaltet. Den Peer am Gateway legt Node64 an, stellt ihn ein und haelt ihn aktuell; Schluessel erzeugt
// der Cloud Router, die Konfiguration holt Node64 bei Bedarf ab und speichert sie nicht.

// Wege eines Geraets.
const (
	WayDirect = "direct"
	WayCloud  = "cloud"
	WayBoth   = "both"
)

// Ways: alle Wege in der Reihenfolge der Auswahl.
var Ways = []string{WayDirect, WayBoth, WayCloud}

// Fehler rund um den Weg ueber den Cloud Router.
var (
	ErrWay         = errors.New("vpn64: unknown way")
	ErrWayNoUplink = errors.New("vpn64: the cloud way needs a cloud connection")
	ErrWayAccess   = errors.New("vpn64: internet-only devices cannot use the cloud way")
	ErrWayBusy     = errors.New("vpn64: the cloud profile of this device is being set up")
)

// Direct: das Geraet ist Peer am lokalen VPN-Server.
func (d Device) Direct() bool { return d.Way != WayCloud }

// ViaCloud: das Geraet hat (oder bekommt) einen Peer am Cloud Router.
func (d Device) ViaCloud() bool { return d.Way == WayCloud || d.Way == WayBoth }

func validWay(w string) bool { return w == WayDirect || w == WayCloud || w == WayBoth }

// CloudDev ist ein Geraet aus Sicht der Regeln fuer die Cloud-Verbindung: seine Adressen am Gateway und was es darf.
type CloudDev struct {
	Addr4, Addr6 netip.Addr
	Net4, Net6   netip.Prefix // VPN-Netz seines Servers
	Access       string
	Active       bool
}

// CloudAllowed: AllowedIPs fuer das Cloud-Profil eines Geraets - was es ueber den Cloud Router in den Tunnel schickt.
// Internet ueber Zuhause gibt es auf diesem Weg nicht (der Cloud Router ist kein Ausgang ins Internet): "alles" heisst
// hier wie "Heimnetz", "VPN-Netz und Internet" wie "nur das VPN-Netz". Das wechselnde IPv6-Praefix steht nie in einer Geraete-Konfiguration.
func CloudAllowed(s Server, d Device, gateway []netip.Prefix, home []netip.Prefix, sites ...netip.Prefix) []netip.Prefix {
	out := append([]netip.Prefix{}, gateway...)
	out = append(out, s.Net4, s.Net6)
	if reachesHome(d.Access) {
		out = append(out, home...)
	}
	if d.Access == AccessSites || d.Access == AccessAll { // die anderen Standorte liegen fuer dieses Profil gleich hinter dem Gateway
		out = append(out, sites...)
	}
	var list []netip.Prefix
	seen := map[netip.Prefix]bool{}
	for _, p := range out {
		if p.IsValid() && !seen[p.Masked()] {
			seen[p.Masked()] = true
			list = append(list, p.Masked())
		}
	}
	sortPrefixes(list)
	return list
}

// cloudDevRules: Regeln fuer Geraete, die ueber den Cloud Router kommen. Sie stehen vor den allgemeinen Regeln der
// Cloud-Verbindung, weil die Adressen der Geraete im Netz des Gateways liegen: ein Geraet darf nur, was seine Auswahl
// erlaubt; ein ausgeschaltetes oder abgelaufenes kommt gar nicht durch.
func cloudDevRules(devs []CloudDev, home4, home6 []netip.Prefix) []Rule {
	var rules []Rule
	const ifn = UplinkIface
	for _, d := range devs {
		for _, fam := range []struct {
			addr netip.Addr
			vpn  netip.Prefix
			home []netip.Prefix
		}{{d.Addr4, d.Net4, home4}, {d.Addr6, d.Net6, home6}} {
			if !fam.addr.IsValid() {
				continue
			}
			src := netip.PrefixFrom(fam.addr, fam.addr.BitLen())
			if d.Active {
				targets := []netip.Prefix{fam.vpn}
				if reachesHome(d.Access) {
					targets = append(targets, fam.home...)
				}
				for _, t := range targets {
					if t.IsValid() {
						rules = append(rules, Rule{Chain: ChainForward, In: ifn, Src: src, Dst: t, Verdict: VerdictAccept})
					}
				}
				rules = append(rules, Rule{Chain: ChainInput, In: ifn, Src: src, Verdict: VerdictAccept})
			} else {
				rules = append(rules, Rule{Chain: ChainInput, In: ifn, Src: src, Verdict: VerdictDrop})
			}
			rules = append(rules, Rule{Chain: ChainForward, In: ifn, Src: src, Verdict: VerdictDrop})
		}
	}
	return rules
}

// cloudDevs sammelt die Geraete mit einem Peer am Cloud Router fuer die Regeln.
func cloudDevs(servers []Server, devices []Device, active func(Device) bool) []CloudDev {
	byUID := map[string]Server{}
	for _, s := range servers {
		byUID[s.UID] = s
	}
	var out []CloudDev
	for _, d := range devices {
		if d.CloudPeer == "" {
			continue
		}
		s := byUID[d.Server]
		cd := CloudDev{Net4: s.Net4, Net6: s.Net6, Access: d.Access, Active: active(d) && d.ViaCloud() && d.Access != AccessInet}
		cd.Addr4, _ = netip.ParseAddr(d.Cloud4)
		cd.Addr6, _ = netip.ParseAddr(d.Cloud6)
		out = append(out, cd)
	}
	return out
}

// ---------------------------------------------------------------- Dienst

// cloudName: so heisst der Peer eines Geraets am Cloud Router.
func cloudName(d Device) string {
	n := strings.TrimSpace(d.Name)
	if len(n) > 100 {
		n = n[:100]
	}
	return n
}

// cloudDNS: die eine DNS-Adresse im Cloud-Profil - die Adresse der Node im VPN-Netz des Geraets, wenn die Node DNS
// beantwortet (DNS64 laeuft) bzw. die erste am Server eingetragene; sonst keine (das Geraet behaelt seinen DNS).
func (m *Module) cloudDNS(s Server) string {
	if dns, err := ParseDNS(s.DNS); err == nil && len(dns) > 0 {
		return dns[0].String()
	}
	if a := m.autoDNS(s); len(a) > 0 {
		return a[0].String()
	}
	return ""
}

// gatewayNets liest die Netze des Gateways der Cloud-Verbindung aus der gespeicherten Verbindung.
func gatewayNets(row UplinkRow) []netip.Prefix {
	var out []netip.Prefix
	for _, g := range []string{row.GW4, row.GW6} {
		if p, err := netip.ParsePrefix(g); err == nil {
			out = append(out, p.Masked())
		}
	}
	return out
}

// checkWay prueft, ob ein Geraet diesen Weg nehmen kann.
func (m *Module) checkWay(ctx context.Context, d Device) (UplinkRow, error) {
	if !validWay(d.Way) {
		return UplinkRow{}, ErrWay
	}
	if !d.ViaCloud() {
		return UplinkRow{}, nil
	}
	if d.Access == AccessInet {
		return UplinkRow{}, ErrWayAccess
	}
	row, ok, err := m.st.Uplink(ctx)
	if err != nil {
		return row, err
	}
	if !ok {
		return row, ErrWayNoUplink
	}
	return row, nil
}

// cloudBusy: fuer dieses Geraet laeuft noch ein Auftrag am Cloud Router.
func (m *Module) cloudBusy(ctx context.Context, uid string) bool {
	jobs, err := m.st.Jobs(ctx, jobsKeep)
	if err != nil {
		return false
	}
	for _, j := range jobs {
		if !j.Active() {
			continue
		}
		for _, s := range j.Steps {
			if s.Op == "device.cloud" && s.Args["device"] == uid {
				return true
			}
		}
	}
	return false
}

// cloudAllowedFor: die AllowedIPs des Cloud-Profils als Liste fuer die API.
func (m *Module) cloudAllowedFor(ctx context.Context, row UplinkRow, s Server, d Device) string {
	return joinPrefixes(CloudAllowed(s, d, gatewayNets(row), m.Nets(ctx).Home, m.sitesFor(ctx, d)...))
}

// cloudAttach reiht den Auftrag ein, der einem Geraet seinen Peer am Cloud Router gibt: anlegen, einstellen
// (Keepalive, DNS), AllowedIPs setzen, Kennung und Adressen am Geraet merken.
func (m *Module) cloudAttach(ctx context.Context, actor string, row UplinkRow, s Server, d Device) error {
	cs, err := m.linked(ctx, true)
	if err != nil {
		return err
	}
	if cs.Account.Peers.Full() {
		return &LimitError{"peers", cs.Account.Peers.Limit}
	}
	patch := []string{"peer", "$peer", "keepalive", keepaliveText(uplinkKeepalive), "dns", m.cloudDNS(s)}
	if !d.Enabled {
		patch = append(patch, "disabled", "1")
	}
	_, err = m.enqueue(ctx, actor, "device_cloud_add", d.Name, step("peer.create", "gateway", row.Gateway, "name", cloudName(d)), step("peer.patch", patch...),
		step("peer.allowed", "peer", "$peer", "networks", m.cloudAllowedFor(ctx, row, s, d)), step("device.cloud", "device", d.UID, "peer", "$peer"))
	return err
}

// cloudDetach reiht den Auftrag ein, der den Peer eines Geraets am Cloud Router entfernt.
func (m *Module) cloudDetach(ctx context.Context, actor string, d Device) error {
	if d.CloudPeer == "" {
		return nil
	}
	_, err := m.enqueue(ctx, actor, "device_cloud_remove", d.Name, step("device.cloud", "device", d.UID, "peer", ""), step("peer.delete", "peer", d.CloudPeer))
	return err
}

// cloudFollow zieht den Peer am Cloud Router nach, wenn sich am Geraet etwas geaendert hat (Name, an/aus, Zugriff).
func (m *Module) cloudFollow(ctx context.Context, actor string, row UplinkRow, s Server, old, d Device) error {
	var steps []Step
	kv := []string{"peer", d.CloudPeer}
	if cloudName(old) != cloudName(d) {
		kv = append(kv, "name", cloudName(d))
	}
	if old.Enabled != d.Enabled {
		kv = append(kv, "disabled", onOff(!d.Enabled))
	}
	if len(kv) > 2 {
		steps = append(steps, step("peer.patch", kv...))
	}
	if old.Access != d.Access {
		steps = append(steps, step("peer.allowed", "peer", d.CloudPeer, "networks", m.cloudAllowedFor(ctx, row, s, d)))
	}
	if len(steps) == 0 {
		return nil
	}
	_, err := m.enqueue(ctx, actor, "device_cloud_save", d.Name, steps...)
	return err
}

// deviceWayChanged: nach dem Speichern eines Geraets den Weg ueber den Cloud Router herstellen, nachziehen oder entfernen.
func (m *Module) deviceWayChanged(ctx context.Context, actor string, old, d Device) error {
	switch {
	case d.ViaCloud() && d.CloudPeer == "":
		row, err := m.checkWay(ctx, d)
		if err != nil {
			return err
		}
		s, err := m.st.Server(ctx, d.Server)
		if err != nil {
			return err
		}
		return m.cloudAttach(ctx, actor, row, s, d)
	case !d.ViaCloud() && d.CloudPeer != "":
		return m.cloudDetach(ctx, actor, d)
	case d.ViaCloud():
		row, ok, err := m.st.Uplink(ctx)
		if err != nil || !ok {
			return err
		}
		s, err := m.st.Server(ctx, d.Server)
		if err != nil {
			return err
		}
		return m.cloudFollow(ctx, actor, row, s, old, d)
	}
	return nil
}

// DeviceCloudConfig holt das Cloud-Profil eines Geraets beim Cloud Router (mit privatem Schluessel; nicht gespeichert).
func (m *Module) DeviceCloudConfig(ctx context.Context, uid string) (string, Device, error) {
	d, err := m.st.Device(ctx, uid)
	if err != nil {
		return "", d, err
	}
	if d.CloudPeer == "" {
		if d.ViaCloud() {
			return "", d, ErrWayBusy
		}
		return "", d, ErrNotFound
	}
	conf, err := m.CloudPeerConfig(ctx, d.CloudPeer)
	if err != nil && ipv64api.CRBusy(err) {
		err = ErrWayBusy
	}
	return conf, d, err
}

// CloudPeerState ist der Zustand des Cloud-Profils eines Geraets, wie ihn der Cloud Router zuletzt gemeldet hat.
type CloudPeerState struct {
	Peer      string
	Addr4     string
	Addr6     string
	Pending   bool // der Peer wird noch eingerichtet
	Lost      bool // den Peer gibt es am Cloud Router nicht mehr
	Disabled  bool
	Connected bool
	Last      string // Angabe des Cloud Routers ("22s")
	Endpoint  string
	Rx, Tx    int64
}

// deviceCloudState liest den Zustand des Cloud-Profils aus dem zuletzt gelesenen Stand (nil = kein Cloud-Weg).
func deviceCloudState(d Device, cs *CloudState) *CloudPeerState {
	if !d.ViaCloud() && d.CloudPeer == "" {
		return nil
	}
	st := &CloudPeerState{Peer: d.CloudPeer, Addr4: d.Cloud4, Addr6: d.Cloud6, Pending: d.CloudPeer == ""}
	if st.Pending || cs == nil || cs.Err != "" {
		return st
	}
	_, g, p := cs.Peer(d.CloudPeer)
	if p == nil {
		st.Lost = true
		return st
	}
	pv := toPeerView(*p, g.State == ipv64api.CRReady && !g.Disabled)
	st.Pending, st.Disabled, st.Connected, st.Last, st.Endpoint, st.Rx, st.Tx = p.State != ipv64api.CRReady, p.Disabled, pv.Connected, pv.Last, pv.Endpoint, pv.Rx, pv.Tx
	return st
}

// deviceCloudStep fuehrt den Schritt device.cloud aus: Kennung und Adressen des Peers am Geraet merken (peer leer =
// vergessen) und die Regeln neu setzen.
func (m *Module) deviceCloudStep(ctx context.Context, c *ipv64api.Client, key string, a map[string]string) error {
	var c4, c6 string
	if a["peer"] != "" {
		p, err := c.Peer(ctx, key, a["peer"])
		if err != nil {
			return err
		}
		c4, c6 = bare(p.IPv4), bare(p.IPv6)
	}
	if err := m.st.SetDeviceCloud(ctx, a["device"], a["peer"], c4, c6, a["way"]); err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	m.Sync(ctx)
	return nil
}
