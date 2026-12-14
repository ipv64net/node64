//go:build linux

package vpn64

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Namen im Kernel.
const (
	nftTable = "node64_vpn64" // Tabelle der Familie inet
	ruleTag  = "node64-vpn64" // Kennzeichen eigener Regeln in fremden Ketten (DOCKER-USER)
	dockerCh = "DOCKER-USER"  // Kette von Docker fuer eigene Regeln der Nutzer
	linkType = "wireguard"
)

// kernelEngine: WireGuard im Kernel ueber Netlink (Schnittstellen, Adressen), wgctrl (Schluessel, Peers) und nftables
// (Regeln). Braucht NET_ADMIN; ohne Shell, ohne wg, ip und iptables.
type kernelEngine struct {
	log *slog.Logger

	mu       sync.Mutex
	ruleHash [32]byte // zuletzt gesetzte Regeln (nur bei Aenderung neu setzen, damit Zaehler stehen bleiben)
}

func newEngine(log *slog.Logger) Engine { return &kernelEngine{log: log} }

// mapErr uebersetzt die beiden Fehler, zu denen die Oberflaeche eine Abhilfe kennt.
func mapErr(err error) error {
	switch {
	case errors.Is(err, syscall.EPERM), errors.Is(err, syscall.EACCES):
		return fmt.Errorf("%w (%v)", ErrNoPermission, err)
	case errors.Is(err, syscall.EOPNOTSUPP), errors.Is(err, syscall.ENOTSUP), errors.Is(err, syscall.EPROTONOSUPPORT):
		return fmt.Errorf("%w (%v)", ErrNoWireGuard, err)
	}
	return err
}

func (e *kernelEngine) Apply(states []ServerState, ups []Uplink, rules []Rule) ApplyResult {
	e.mu.Lock()
	defer e.mu.Unlock()
	res := ApplyResult{Servers: map[string]error{}, Links: map[string]error{}}
	want := map[string]bool{}
	var up0 []string
	wc, werr := wgctrl.New()
	if werr == nil {
		defer wc.Close()
	}
	for _, st := range states {
		name := st.Server.IfName()
		want[name] = true
		if werr != nil {
			res.Servers[st.Server.UID] = mapErr(werr)
			continue
		}
		err := e.applyServer(wc, st)
		res.Servers[st.Server.UID] = err
		if err == nil {
			up0 = append(up0, name)
		}
	}
	var upIfaces []string
	upIfaces = append(upIfaces, up0...)
	for i := range ups { // Cloud-Verbindung und Verbindungen zu anderen Standorten
		name := ups[i].IfName()
		want[name] = true
		err := werr
		if err == nil {
			err = e.applyUplink(wc, &ups[i])
		}
		if err != nil {
			err = mapErr(err)
		} else {
			upIfaces = append(upIfaces, name)
		}
		if name == UplinkIface {
			res.Uplink, res.UplinkUp = err, err == nil
		} else {
			res.Links[name] = err
		}
	}
	// Schnittstellen von VPN64, die es nicht mehr geben soll (Server geloescht oder gestoppt, Cloud-Verbindung getrennt)
	if links, err := netlink.LinkList(); err == nil {
		for _, l := range links {
			if n := l.Attrs().Name; IsOurIface(n) && !want[n] {
				if err := netlink.LinkDel(l); err != nil {
					e.log.Warn("stale interface not removed", "name", n, "err", err)
				} else {
					e.log.Info("interface removed", "name", n)
				}
			}
		}
	}
	res.Rules = e.applyRules(rules)
	res.Docker = e.applyDocker(upIfaces)
	return res
}

func (e *kernelEngine) applyServer(wc *wgctrl.Client, st ServerState) error {
	s, name := st.Server, st.Server.IfName()
	link, err := e.ensureLink(name, s.MTU)
	if err != nil {
		return err
	}
	if err := e.applyDevice(wc, st); err != nil {
		return mapErr(err)
	}
	if err := e.applyAddrs(link, s); err != nil {
		return mapErr(err)
	}
	// Netze hinter Standorten an diesem Server: je Netz eine Route ueber die Schnittstelle
	var siteNets []netip.Prefix
	for _, d := range st.Devices {
		siteNets = append(siteNets, d.Accepted...)
	}
	defer func() {
		if err := e.applyRoutes(link, siteNets, []netip.Prefix{s.Addr4(), s.Addr6()}); err != nil {
			e.log.Warn("site routes not set", "interface", name, "err", err)
		}
	}()
	if link.Attrs().Flags&net.FlagUp == 0 {
		if err := netlink.LinkSetUp(link); err != nil {
			return mapErr(err)
		}
	}
	return nil
}

// ensureLink legt eine WireGuard-Schnittstelle an bzw. uebernimmt eine vorhandene und stellt die MTU ein.
func (e *kernelEngine) ensureLink(name string, mtu int) (netlink.Link, error) {
	link, err := netlink.LinkByName(name)
	if err != nil {
		var nf netlink.LinkNotFoundError
		if !errors.As(err, &nf) {
			return nil, mapErr(err)
		}
		la := netlink.NewLinkAttrs()
		la.Name, la.MTU = name, mtu
		if err := netlink.LinkAdd(&netlink.Wireguard{LinkAttrs: la}); err != nil {
			return nil, mapErr(err)
		}
		if link, err = netlink.LinkByName(name); err != nil {
			return nil, err
		}
		e.log.Info("interface created", "name", name)
	} else if link.Type() != linkType {
		return nil, fmt.Errorf("interface %s exists and is not wireguard", name)
	}
	if link.Attrs().MTU != mtu {
		if err := netlink.LinkSetMTU(link, mtu); err != nil {
			return nil, mapErr(err)
		}
	}
	return link, nil
}

// routeProto kennzeichnet Routen, die VPN64 angelegt hat - fuer die Cloud-Verbindung und fuer Netze anderer Standorte
// (nur die raeumt es wieder weg).
const routeProto = 164

// applyUplink bringt die Cloud-Verbindung auf den Stand der Konfiguration vom Cloud Router: Schnittstelle n64cr0 als
// WireGuard-Client mit genau einer Gegenstelle (dem VPN Gateway), Adressen und je Netz aus den AllowedIPs eine Route
// ueber die Schnittstelle. Unveraendertes bleibt unberuehrt, damit die Verbindung nicht abreisst.
func (e *kernelEngine) applyUplink(wc *wgctrl.Client, up *Uplink) error {
	name := up.IfName()
	link, err := e.ensureLink(name, up.MTU)
	if err != nil {
		return err
	}
	dev, err := wc.Device(name)
	if err != nil {
		return err
	}
	key, err1 := wgtypes.ParseKey(up.PrivateKey)
	pub, err2 := wgtypes.ParseKey(up.PeerKey)
	if err1 != nil || err2 != nil {
		return ErrKey
	}
	var cfg wgtypes.Config
	changed := false
	if dev.PrivateKey != key {
		cfg.PrivateKey, changed = &key, true
	}
	var cur *wgtypes.Peer
	for i := range dev.Peers {
		if dev.Peers[i].PublicKey == pub {
			cur = &dev.Peers[i]
			continue
		}
		cfg.Peers = append(cfg.Peers, wgtypes.PeerConfig{PublicKey: dev.Peers[i].PublicKey, Remove: true})
		changed = true
	}
	ka := time.Duration(up.Keepalive) * time.Second
	pc := wgtypes.PeerConfig{PublicKey: pub, ReplaceAllowedIPs: true, AllowedIPs: ipNets(up.Allowed), PersistentKeepaliveInterval: &ka}
	need := cur == nil || cur.PersistentKeepaliveInterval != ka || !sameNets(cur.AllowedIPs, pc.AllowedIPs)
	if up.PSK != "" {
		psk, err := wgtypes.ParseKey(up.PSK)
		if err != nil {
			return ErrKey
		}
		pc.PresharedKey = &psk
		need = need || cur.PresharedKey != psk
	} else if cur != nil && cur.PresharedKey != (wgtypes.Key{}) { // der Preshared Key wurde entfernt: auch im Kernel loeschen
		var none wgtypes.Key
		pc.PresharedKey, need = &none, true
	}
	// Gegenstelle: beim ersten Mal aufloesen - und erneut, wenn laenger kein Handshake kam (der Server kann umgezogen sein)
	if cur == nil || cur.Endpoint == nil || time.Since(cur.LastHandshakeTime) > connectedFor {
		addr, err := net.ResolveUDPAddr("udp", up.Endpoint)
		switch {
		case err == nil && (cur == nil || cur.Endpoint == nil || !cur.Endpoint.IP.Equal(addr.IP) || cur.Endpoint.Port != addr.Port):
			pc.Endpoint, need = addr, true
		case err != nil && (cur == nil || cur.Endpoint == nil):
			return fmt.Errorf("endpoint %s not resolvable: %w", up.Endpoint, err)
		}
	}
	if need {
		cfg.Peers = append(cfg.Peers, pc)
		changed = true
	}
	if changed {
		if err := wc.ConfigureDevice(name, cfg); err != nil {
			return err
		}
	}
	if err := e.setAddrs(link, up.Addrs); err != nil {
		return err
	}
	if link.Attrs().Flags&net.FlagUp == 0 {
		if err := netlink.LinkSetUp(link); err != nil {
			return err
		}
	}
	return e.applyRoutes(link, up.Allowed, up.Addrs)
}

// applyRoutes legt je Netz der AllowedIPs eine Route ueber die Cloud-Verbindung an und entfernt eigene Routen, die es
// nicht mehr geben soll. Netze, die schon an der Schnittstelle anliegen (Adresse mit Netzlaenge), brauchen keine.
func (e *kernelEngine) applyRoutes(link netlink.Link, allowed, addrs []netip.Prefix) error {
	want := map[string]netip.Prefix{}
	for _, p := range allowed {
		if !p.IsValid() {
			continue
		}
		if p.Bits() == 0 {
			continue // nie die Standardroute der Node in den Tunnel legen
		}
		onLink := false
		for _, a := range addrs {
			onLink = onLink || a.Masked() == p
		}
		if !onLink {
			want[p.String()] = p
		}
	}
	have, err := netlink.RouteList(link, netlink.FAMILY_ALL)
	if err != nil {
		return err
	}
	for i := range have {
		if int(have[i].Protocol) != routeProto {
			continue
		}
		if p, ok := prefixOf(have[i].Dst); ok {
			if _, keep := want[p.String()]; keep {
				delete(want, p.String())
				continue
			}
		}
		if err := netlink.RouteDel(&have[i]); err != nil {
			e.log.Warn("stale route not removed", "dst", have[i].Dst, "err", err)
		}
	}
	for _, p := range want {
		err := netlink.RouteReplace(&netlink.Route{LinkIndex: link.Attrs().Index, Dst: ipNet(p), Scope: netlink.SCOPE_LINK, Protocol: routeProto})
		if err != nil && p.Addr().Is6() { // IPv6 in diesem Netz-Namensraum aus: nur IPv4
			e.log.Warn("ipv6 route not set", "dst", p.String(), "err", err)
			continue
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// applyDevice gleicht Schluessel, Port und Geraete an. Unveraenderte Geraete bleiben unberuehrt, damit ihre Verbindung
// nicht abreisst.
func (e *kernelEngine) applyDevice(wc *wgctrl.Client, st ServerState) error {
	s, name := st.Server, st.Server.IfName()
	dev, err := wc.Device(name)
	if err != nil {
		return err
	}
	key, err := wgtypes.ParseKey(s.PrivateKey)
	if err != nil {
		return ErrKey
	}
	var cfg wgtypes.Config
	changed := false
	if dev.PrivateKey != key {
		cfg.PrivateKey, changed = &key, true
	}
	if dev.ListenPort != s.Port {
		port := s.Port
		cfg.ListenPort, changed = &port, true
	}
	have := map[wgtypes.Key]wgtypes.Peer{}
	for _, p := range dev.Peers {
		have[p.PublicKey] = p
	}
	wantKeys := map[wgtypes.Key]bool{}
	for _, d := range st.Devices {
		pub, err1 := wgtypes.ParseKey(d.PublicKey)
		psk, err2 := wgtypes.ParseKey(d.PSK)
		if err1 != nil || err2 != nil {
			return ErrKey
		}
		wantKeys[pub] = true
		allowed := ipNets(ServerAllowed(s, d))
		if cur, ok := have[pub]; ok && cur.PresharedKey == psk && sameNets(cur.AllowedIPs, allowed) {
			continue
		}
		cfg.Peers = append(cfg.Peers, wgtypes.PeerConfig{PublicKey: pub, PresharedKey: &psk, ReplaceAllowedIPs: true, AllowedIPs: allowed})
		changed = true
	}
	for k := range have {
		if !wantKeys[k] {
			cfg.Peers = append(cfg.Peers, wgtypes.PeerConfig{PublicKey: k, Remove: true})
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return wc.ConfigureDevice(name, cfg)
}

// applyAddrs setzt die Adressen der Node im VPN-Netz und entfernt andere (link-local bleibt). Ist IPv6 in diesem
// Netz-Namensraum abgeschaltet, laeuft der Server nur mit IPv4 weiter.
func (e *kernelEngine) applyAddrs(link netlink.Link, s Server) error {
	return e.setAddrs(link, []netip.Prefix{s.Addr4(), s.Addr6()})
}

// setAddrs setzt genau diese Adressen an einer Schnittstelle (link-local bleibt).
func (e *kernelEngine) setAddrs(link netlink.Link, list []netip.Prefix) error {
	want := map[string]netip.Prefix{}
	for _, p := range list {
		if p.IsValid() {
			want[p.String()] = p
		}
	}
	addrs, err := netlink.AddrList(link, netlink.FAMILY_ALL)
	if err != nil {
		return err
	}
	for _, a := range addrs {
		p, ok := prefixOf(a.IPNet)
		if !ok || p.Addr().IsLinkLocalUnicast() {
			continue
		}
		if _, keep := want[p.String()]; keep {
			delete(want, p.String())
			continue
		}
		if err := netlink.AddrDel(link, &a); err != nil {
			return err
		}
	}
	for _, p := range want {
		err := netlink.AddrAdd(link, &netlink.Addr{IPNet: ipNet(p)})
		if err != nil && p.Addr().Is6() && (errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM)) {
			e.log.Warn("ipv6 is disabled in this network namespace, vpn server runs with ipv4 only", "name", link.Attrs().Name)
			continue
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func ipNet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

func ipNets(ps []netip.Prefix) []net.IPNet {
	out := make([]net.IPNet, len(ps))
	for i, p := range ps {
		out[i] = *ipNet(p)
	}
	return out
}

func prefixOf(n *net.IPNet) (netip.Prefix, bool) {
	if n == nil {
		return netip.Prefix{}, false
	}
	a, ok := netip.AddrFromSlice(n.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	ones, _ := n.Mask.Size()
	return netip.PrefixFrom(a.Unmap(), ones), true
}

func sameNets(a, b []net.IPNet) bool {
	if len(a) != len(b) {
		return false
	}
	key := func(l []net.IPNet) string {
		s := make([]string, len(l))
		for i := range l {
			s[i] = l[i].String()
		}
		sort.Strings(s)
		return strings.Join(s, ",")
	}
	return key(a) == key(b)
}

// ---------------------------------------------------------------- Regeln (nftables)

func ifname(n string) []byte {
	b := make([]byte, 16)
	copy(b, n)
	return b
}

// ruleExprs uebersetzt eine Regel in Ausdruecke von nftables (Tabelle der Familie inet).
func ruleExprs(r Rule) ([]expr.Any, error) {
	var ex []expr.Any
	if r.Established {
		ex = append(ex,
			&expr.Ct{Register: 1, Key: expr.CtKeySTATE},
			&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: binaryutil.NativeEndian.PutUint32(expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED), Xor: []byte{0, 0, 0, 0}},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte{0, 0, 0, 0}})
	}
	if r.Mark != 0 {
		ex = append(ex, &expr.Meta{Key: expr.MetaKeyMARK, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(r.Mark)})
	}
	if r.In != "" {
		ex = append(ex, &expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifname(r.In)})
	}
	if r.Out != "" {
		op := expr.CmpOpEq
		if r.OutNot {
			op = expr.CmpOpNeq
		}
		ex = append(ex, &expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1}, &expr.Cmp{Op: op, Register: 1, Data: ifname(r.Out)})
	}
	if r.Src.IsValid() || r.Dst.IsValid() {
		v4 := r.Src.IsValid() && r.Src.Addr().Is4() || !r.Src.IsValid() && r.Dst.Addr().Is4()
		if r.Src.IsValid() && r.Dst.IsValid() && r.Src.Addr().Is4() != r.Dst.Addr().Is4() {
			return nil, fmt.Errorf("vpn64: rule mixes ipv4 and ipv6: %s -> %s", r.Src, r.Dst)
		}
		proto, srcOff, dstOff, l := byte(unix.NFPROTO_IPV6), uint32(8), uint32(24), uint32(16)
		if v4 {
			proto, srcOff, dstOff, l = unix.NFPROTO_IPV4, 12, 16, 4
		}
		ex = append(ex, &expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}})
		for _, m := range []struct {
			p   netip.Prefix
			off uint32
		}{{r.Src, srcOff}, {r.Dst, dstOff}} {
			if !m.p.IsValid() {
				continue
			}
			ex = append(ex,
				&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: m.off, Len: l},
				&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: l, Mask: net.CIDRMask(m.p.Bits(), int(l)*8), Xor: make([]byte, l)},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: m.p.Masked().Addr().AsSlice()})
		}
	}
	if r.Proto != "" {
		p := byte(unix.IPPROTO_UDP)
		if r.Proto == "tcp" {
			p = unix.IPPROTO_TCP
		}
		ex = append(ex, &expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{p}})
		if r.DPort > 0 {
			port := make([]byte, 2)
			binary.BigEndian.PutUint16(port, uint16(r.DPort))
			ex = append(ex, &expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: port})
		}
	}
	ex = append(ex, &expr.Counter{})
	switch r.Verdict {
	case VerdictAccept:
		ex = append(ex, &expr.Verdict{Kind: expr.VerdictAccept})
	case VerdictDrop:
		ex = append(ex, &expr.Verdict{Kind: expr.VerdictDrop})
	case VerdictMasquerade:
		ex = append(ex, &expr.Masq{})
	case VerdictSNAT: // nur IPv4 und nur mit einem Ziel (das legt die Familie fest)
		if !r.To.Is4() || !r.Dst.IsValid() || !r.Dst.Addr().Is4() {
			return nil, fmt.Errorf("vpn64: snat needs an ipv4 address and an ipv4 destination: %s", r.To)
		}
		ex = append(ex, &expr.Immediate{Register: 1, Data: r.To.AsSlice()}, &expr.NAT{Type: expr.NATTypeSourceNAT, Family: unix.NFPROTO_IPV4, RegAddrMin: 1, RegAddrMax: 1})
	default:
		return nil, fmt.Errorf("vpn64: unknown verdict %q", r.Verdict)
	}
	return ex, nil
}

func hashRules(rules []Rule) [32]byte {
	h := sha256.New()
	for _, r := range rules {
		fmt.Fprintf(h, "%s|%s|%s|%v|%s|%s|%s|%d|%v|%d|%s|%s\n", r.Chain, r.In, r.Out, r.OutNot, r.Src, r.Dst, r.Proto, r.DPort, r.Established, r.Mark, r.To, r.Verdict)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// applyRules ersetzt die Regeln der eigenen Tabelle in einer Transaktion (kein Augenblick ohne Regeln). Unveraendert
// und noch vorhanden: nichts tun.
func (e *kernelEngine) applyRules(rules []Rule) error {
	c, err := nftables.New()
	if err != nil {
		return mapErr(err)
	}
	h := hashRules(rules)
	if h == e.ruleHash && tableExists(c) {
		return nil
	}
	t := c.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: nftTable})
	c.FlushTable(t)
	accept := nftables.ChainPolicyAccept
	chains := map[string]*nftables.Chain{
		ChainForward:     c.AddChain(&nftables.Chain{Name: ChainForward, Table: t, Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookForward, Priority: nftables.ChainPriorityFilter, Policy: &accept}),
		ChainInput:       c.AddChain(&nftables.Chain{Name: ChainInput, Table: t, Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookInput, Priority: nftables.ChainPriorityFilter, Policy: &accept}),
		ChainPostrouting: c.AddChain(&nftables.Chain{Name: ChainPostrouting, Table: t, Type: nftables.ChainTypeNAT, Hooknum: nftables.ChainHookPostrouting, Priority: nftables.ChainPriorityNATSource, Policy: &accept}),
	}
	for _, r := range rules {
		ch, ok := chains[r.Chain]
		if !ok {
			return fmt.Errorf("vpn64: unknown chain %q", r.Chain)
		}
		ex, err := ruleExprs(r)
		if err != nil {
			return err
		}
		c.AddRule(&nftables.Rule{Table: t, Chain: ch, Exprs: ex})
	}
	if err := c.Flush(); err != nil {
		e.ruleHash = [32]byte{}
		return mapErr(err)
	}
	e.ruleHash = h
	return nil
}

func tableExists(c *nftables.Conn) bool {
	tables, err := c.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		return false
	}
	for _, t := range tables {
		if t.Name == nftTable {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- Docker

// applyDocker: Docker setzt die Weiterleitung des Hosts auf "verwerfen" (FORWARD DROP). Eine eigene Tabelle hebt das
// nicht auf, deshalb traegt VPN64 im Host-Netz eine Freigabe fuer seine Schnittstellen in Dockers Kette DOCKER-USER
// ein (IPv4 und IPv6, soweit vorhanden). Gibt es die Kette nicht (Bridge-Netz, kein Docker): nichts zu tun.
func (e *kernelEngine) applyDocker(ifaces []string) string {
	c, err := nftables.New()
	if err != nil {
		return err.Error()
	}
	chains, err := c.ListChains()
	if err != nil {
		return err.Error()
	}
	want := map[string]bool{}
	for _, n := range ifaces {
		want["i:"+n], want["o:"+n] = true, true
	}
	found, changed := false, false
	for _, ch := range chains {
		if ch.Name != dockerCh || ch.Table == nil || ch.Table.Name != "filter" || (ch.Table.Family != nftables.TableFamilyIPv4 && ch.Table.Family != nftables.TableFamilyIPv6) {
			continue
		}
		found = true
		rules, err := c.GetRules(ch.Table, ch)
		if err != nil {
			return err.Error()
		}
		have := map[string]*nftables.Rule{}
		for _, r := range rules {
			if string(r.UserData) == ruleTag {
				have[dockerKey(r)] = r
			}
		}
		for k, r := range have {
			if !want[k] {
				if err := c.DelRule(r); err != nil {
					return err.Error()
				}
				changed = true
			}
		}
		for k := range want {
			if _, ok := have[k]; ok {
				continue
			}
			key := expr.MetaKeyIIFNAME
			if strings.HasPrefix(k, "o:") {
				key = expr.MetaKeyOIFNAME
			}
			c.InsertRule(&nftables.Rule{Table: ch.Table, Chain: ch, UserData: []byte(ruleTag), Exprs: []expr.Any{
				&expr.Meta{Key: key, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifname(k[2:])}, &expr.Counter{}, &expr.Verdict{Kind: expr.VerdictAccept}}})
			changed = true
		}
	}
	if !found {
		return ""
	}
	if changed {
		if err := c.Flush(); err != nil {
			return err.Error()
		}
	}
	return "set"
}

// dockerKey liest aus einer eigenen Regel in DOCKER-USER Richtung und Schnittstelle ("i:n64vpn0").
func dockerKey(r *nftables.Rule) string {
	dir := ""
	for _, x := range r.Exprs {
		switch v := x.(type) {
		case *expr.Meta:
			if v.Key == expr.MetaKeyIIFNAME {
				dir = "i:"
			} else if v.Key == expr.MetaKeyOIFNAME {
				dir = "o:"
			}
		case *expr.Cmp:
			if dir != "" {
				return dir + strings.TrimRight(string(v.Data), "\x00")
			}
		}
	}
	return ""
}

// ---------------------------------------------------------------- Zustand und Aufraeumen

func (e *kernelEngine) Stats() (map[string]map[string]PeerStat, error) {
	wc, err := wgctrl.New()
	if err != nil {
		return nil, mapErr(err)
	}
	defer wc.Close()
	devs, err := wc.Devices()
	if err != nil {
		return nil, mapErr(err)
	}
	out := map[string]map[string]PeerStat{}
	for _, d := range devs {
		if !IsOurIface(d.Name) {
			continue
		}
		m := map[string]PeerStat{}
		for _, p := range d.Peers {
			st := PeerStat{LastHandshake: p.LastHandshakeTime, Rx: p.ReceiveBytes, Tx: p.TransmitBytes}
			if p.Endpoint != nil {
				st.Endpoint = p.Endpoint.String()
			}
			m[p.PublicKey.String()] = st
		}
		out[d.Name] = m
	}
	return out, nil
}

func (e *kernelEngine) Remove() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	var first error
	keep := func(err error) {
		if err != nil && first == nil {
			first = err
		}
	}
	if links, err := netlink.LinkList(); err == nil {
		for _, l := range links {
			if IsOurIface(l.Attrs().Name) {
				keep(netlink.LinkDel(l))
			}
		}
	} else {
		keep(err)
	}
	if c, err := nftables.New(); err == nil {
		if tableExists(c) {
			c.DelTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: nftTable})
			keep(c.Flush())
		}
	} else {
		keep(err)
	}
	e.ruleHash = [32]byte{}
	if r := e.applyDocker(nil); r != "" && r != "set" {
		keep(errors.New(r))
	}
	return first
}

// ---------------------------------------------------------------- Netze der Node

// detectHostNets liest die Netze an den Schnittstellen der Node. Heimnetz ist, was an der Schnittstelle mit der
// Standardroute liegt: das IPv4-Netz und feste IPv6-Netze (ULA); oeffentliche IPv6-Netze stehen getrennt, weil sie
// wechseln koennen. Im Bridge-Netz ist das nur das Netz von Docker - dort muss das Heimnetz eingestellt werden.
func detectHostNets() HostNets {
	hn := HostNets{Detected: true}
	def := -1
	if routes, err := netlink.RouteList(nil, netlink.FAMILY_V4); err == nil {
		for _, r := range routes {
			isDefault := r.Dst == nil
			if !isDefault {
				ones, _ := r.Dst.Mask.Size()
				isDefault = r.Dst.IP.IsUnspecified() && ones == 0
			}
			if !isDefault {
				continue
			}
			def = r.LinkIndex
			if a, ok := netip.AddrFromSlice(r.Gw); ok {
				hn.Gateway = a.Unmap()
			}
			break
		}
	}
	links, err := netlink.LinkList()
	if err != nil {
		return hn
	}
	for _, l := range links {
		name := l.Attrs().Name
		if name == "lo" || IsOurIface(name) {
			continue
		}
		addrs, err := netlink.AddrList(l, netlink.FAMILY_ALL)
		if err != nil {
			continue
		}
		for _, a := range addrs {
			p, ok := prefixOf(a.IPNet)
			if !ok || p.Addr().IsLinkLocalUnicast() || p.Addr().IsLoopback() {
				continue
			}
			if l.Attrs().Index == def && p.Addr().Is4() && !hn.Addr4.IsValid() {
				hn.Addr4 = p.Addr()
			}
			p = p.Masked()
			hn.Local = append(hn.Local, NetUse{Prefix: p, What: "iface:" + name})
			if l.Attrs().Index != def {
				continue
			}
			switch {
			case p.Addr().Is4(), p.Addr().IsPrivate():
				hn.Home = append(hn.Home, p)
			default:
				hn.Global6 = append(hn.Global6, p)
			}
		}
	}
	hn.Home, hn.Global6 = compact(hn.Home), compact(hn.Global6)
	return hn
}
