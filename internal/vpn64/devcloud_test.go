package vpn64

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/ipv64api"
)

func TestCloudAllowed(t *testing.T) {
	s := newServer("Familie", 51820, "10.8.0.0/24", "fd64:a1b2:c3d4::/64")
	gw := pfxs("10.7.0.0/24", "fd64::/64")
	home := pfxs("192.168.178.0/24", "fd00:0:0:178::/64")
	for access, want := range map[string]string{
		AccessHome: "10.7.0.0/24, 10.8.0.0/24, 192.168.178.0/24, fd00:0:0:178::/64, fd64::/64, fd64:a1b2:c3d4::/64",
		AccessAll:  "10.7.0.0/24, 10.8.0.0/24, 192.168.178.0/24, fd00:0:0:178::/64, fd64::/64, fd64:a1b2:c3d4::/64", // kein Internet ueber den CloudRouter
		AccessVPN:  "10.7.0.0/24, 10.8.0.0/24, fd64::/64, fd64:a1b2:c3d4::/64",
		// kein Internet ueber den CloudRouter, und das Heimnetz bleibt zu
		AccessVPNInet: "10.7.0.0/24, 10.8.0.0/24, fd64::/64, fd64:a1b2:c3d4::/64",
	} {
		if got := joinPrefixes(CloudAllowed(s, Device{Access: access}, gw, home)); got != want {
			t.Errorf("%s: %s", access, got)
		}
	}
}

// TestCloudDevRules: ein Geraet ueber den CloudRouter darf nur, was seine Auswahl erlaubt - und seine Regeln stehen vor
// der allgemeinen Freigabe fuer das Netz des Gateways.
func TestCloudDevRules(t *testing.T) {
	srv := newServer("Familie", 51820, "10.8.0.0/24", "fd64:a1b2:c3d4::/64")
	states := []ServerState{{Server: srv}}
	a := netip.MustParseAddr
	up := &UplinkRules{Senders: pfxs("10.7.0.0/24", "fd64::/64"), Devices: []CloudDev{
		{Addr4: a("10.7.0.10"), Addr6: a("fd64::10"), Net4: srv.Net4, Net6: srv.Net6, Access: AccessHome, Active: true},
		{Addr4: a("10.7.0.11"), Net4: srv.Net4, Net6: srv.Net6, Access: AccessVPN, Active: true},
		{Addr4: a("10.7.0.12"), Net4: srv.Net4, Net6: srv.Net6, Access: AccessHome, Active: false}}}
	var got []string
	first := map[string]int{}
	for _, r := range BuildRules(states, testNets(), up) {
		if r.In != UplinkIface || r.Established {
			continue
		}
		s := r.Chain + " " + r.Verdict + " from " + r.Src.String()
		if r.Dst.IsValid() {
			s += " to " + r.Dst.String()
		}
		if _, ok := first[s]; !ok {
			first[s] = len(got)
		}
		got = append(got, s)
	}
	all := strings.Join(got, "\n")
	for _, want := range []string{
		"forward accept from 10.7.0.10/32 to 10.8.0.0/24", "forward accept from 10.7.0.10/32 to 192.168.178.0/24", "input accept from 10.7.0.10/32", "forward drop from 10.7.0.10/32",
		"forward accept from fd64::10/128 to fd64:a1b2:c3d4::/64", "forward accept from fd64::10/128 to fd00:0:0:178::/64", "forward drop from fd64::10/128",
		"forward accept from 10.7.0.11/32 to 10.8.0.0/24", "forward drop from 10.7.0.11/32", "input accept from 10.7.0.11/32",
		"input drop from 10.7.0.12/32", "forward drop from 10.7.0.12/32"} {
		if !strings.Contains(all, want) {
			t.Fatalf("fehlt: %s\n%s", want, all)
		}
	}
	for _, not := range []string{"forward accept from 10.7.0.11/32 to 192.168.178.0/24", "forward accept from 10.7.0.12/32", "input accept from 10.7.0.12/32"} {
		if strings.Contains(all, not) {
			t.Fatalf("zu viel: %s", not)
		}
	}
	if first["forward drop from 10.7.0.11/32"] > first["forward accept from 10.7.0.0/24 to 192.168.178.0/24"] {
		t.Fatal("Regeln der Geraete stehen hinter der allgemeinen Freigabe")
	}
}

// sortedNets: Netze in der Reihenfolge, in der sie verglichen werden (das IPv6-Netz eines Servers ist zufaellig).
func sortedNets(list ...string) string {
	ps := pfxs(list...)
	sortPrefixes(ps)
	return joinPrefixes(ps)
}

func allowedOf(p *ipv64api.CRPeer) string {
	var nets []netip.Prefix
	for _, n := range p.AllowedIPs {
		nets = append(nets, netip.MustParsePrefix(n.Network))
	}
	sortPrefixes(nets)
	return joinPrefixes(nets)
}

// TestDeviceWays: ein Geraet bekommt den Weg ueber den CloudRouter, wird nachgezogen und wieder geloest.
func TestDeviceWays(t *testing.T) {
	c := cloudModule(t)
	ctx := WithActor(context.Background(), "admin")
	m := c.m
	eng := m.eng.(*fakeEngine)
	srv, _ := m.Suggest(ctx)
	srv.Name = "Familie"
	srv, err := m.SaveServer(ctx, srv)
	if err != nil {
		t.Fatal(err)
	}
	// ohne Cloud-Verbindung kein Weg ueber den CloudRouter
	if _, err := m.AddDevice(ctx, Device{Server: srv.UID, Name: "Handy", Enabled: true, Way: WayBoth}); !errors.Is(err, ErrWayNoUplink) {
		t.Fatalf("ohne Cloud-Verbindung: %v", err)
	}
	if _, err := m.AddDevice(ctx, Device{Server: srv.UID, Name: "Handy", Enabled: true, Way: "tunnel"}); !errors.Is(err, ErrWay) {
		t.Fatalf("unbekannter Weg: %v", err)
	}
	if devs, _ := m.st.Devices(ctx, ""); len(devs) != 0 {
		t.Fatalf("trotz Fehler angelegt: %+v", devs)
	}
	j, _ := m.UplinkConnect(ctx, "admin", UplinkInput{NewRouter: "Zuhause"})
	c.run(3 * time.Second)
	gid := c.job(j.ID, JobDone).Vars["gateway"]
	if _, err := m.AddDevice(ctx, Device{Server: srv.UID, Name: "Gast", Enabled: true, Way: WayBoth, Access: AccessInet}); !errors.Is(err, ErrWayAccess) {
		t.Fatalf("Gast ueber den CloudRouter: %v", err)
	}

	// Geraet mit beiden Wegen: sofort lokal, der Peer am CloudRouter folgt als Auftrag
	d, err := m.AddDevice(ctx, Device{Server: srv.UID, Name: "Handy", Enabled: true, Way: WayBoth})
	if err != nil || d.Way != WayBoth || d.CloudPeer != "" {
		t.Fatalf("anlegen: %+v %v", d, err)
	}
	st, _ := m.Status(ctx)
	if cl := st[0].Devices[0].Cloud; cl == nil || !cl.Pending || cl.Connected {
		t.Fatalf("Zustand vor dem Auftrag: %+v", cl)
	}
	if _, _, err := m.DeviceCloudConfig(ctx, d.UID); !errors.Is(err, ErrWayBusy) {
		t.Fatalf("Profil vor dem Auftrag: %v", err)
	}
	d.Way = WayDirect
	if _, err := m.UpdateDevice(ctx, d); !errors.Is(err, ErrWayBusy) {
		t.Fatalf("Weg aendern waehrend des Auftrags: %v", err)
	}
	if err := m.DeleteDevice(ctx, d.UID); !errors.Is(err, ErrWayBusy) {
		t.Fatalf("loeschen waehrend des Auftrags: %v", err)
	}
	jobs, _ := m.Jobs(ctx)
	if jobs[0].Kind != "device_cloud_add" || jobs[0].Total() != 4 || jobs[0].Actor != "admin" {
		t.Fatalf("Auftrag: %+v", jobs[0])
	}
	c.run(3 * time.Second)
	c.job(jobs[0].ID, JobDone)
	d, _ = m.st.Device(ctx, d.UID)
	if d.CloudPeer == "" || d.Cloud4 != "10.7.0.3" || d.Cloud6 != "fd64::3" || d.Way != WayBoth {
		t.Fatalf("Geraet nach dem Auftrag: %+v", d)
	}
	_, _, p, err := m.CloudPeer(ctx, d.CloudPeer)
	if err != nil || p.Name != "Handy" || p.Keepalive != "00:00:25" || p.SiteToSite || p.Disabled || p.DNSServer != "" ||
		allowedOf(p) != sortedNets("10.7.0.0/24", "10.8.0.0/24", "192.168.178.0/24", "fd64::/64", srv.Net6.String()) {
		t.Fatalf("Peer am CloudRouter: %+v %s %v", p, allowedOf(p), err)
	}
	if _, g := m.Cloud(ctx, true).Gateway(gid); len(g.Peers) != 2 {
		t.Fatalf("Peers am Gateway: %d", len(g.Peers))
	}
	rules := func() string {
		eng.mu.Lock()
		defer eng.mu.Unlock()
		var out []string
		for _, r := range eng.rules {
			if r.In == UplinkIface && r.Src.IsValid() && r.Src.Bits() == r.Src.Addr().BitLen() {
				s := r.Chain + " " + r.Verdict + " " + r.Src.Addr().String()
				if r.Dst.IsValid() {
					s += " " + r.Dst.String()
				}
				out = append(out, s)
			}
		}
		return strings.Join(out, "\n")
	}
	if r := rules(); !strings.Contains(r, "forward accept 10.7.0.3 192.168.178.0/24") || !strings.Contains(r, "forward accept 10.7.0.3 10.8.0.0/24") || !strings.Contains(r, "input accept 10.7.0.3") {
		t.Fatalf("Regeln fuer das Geraet:\n%s", r)
	}
	if states, _, _, _ := eng.snapshot(); len(states[0].Devices) != 1 {
		t.Fatal("mit beiden Wegen muss das Geraet auch lokaler Peer sein")
	}
	conf, _, err := m.DeviceCloudConfig(ctx, d.UID)
	if err != nil || !strings.Contains(conf, "Address = 10.7.0.3/32, fd64::3/128") || !strings.Contains(conf, "PersistentKeepalive = 25") || !strings.Contains(conf, "192.168.178.0/24") {
		t.Fatalf("Cloud-Profil: %q %v", conf, err)
	}
	if direct, _, err := m.DeviceConfig(ctx, d.UID); err == nil || !errors.Is(err, ErrNoEndpoint) && direct == "" {
		t.Logf("direktes Profil: %v", err) // ohne Adresse von aussen gibt es noch keines - der Weg selbst ist da
	}
	// verbunden ueber den CloudRouter
	c.srv.Connect(d.CloudPeer, "203.0.113.9:4711", 1024, 2048)
	m.Cloud(ctx, true)
	st, _ = m.Status(ctx)
	if ds := st[0].Devices[0]; !ds.Connected || ds.Direct || ds.Cloud == nil || !ds.Cloud.Connected || ds.Cloud.Pending || ds.Cloud.Rx != 1024 || st[0].Connected != 1 {
		t.Fatalf("Zustand verbunden: %+v %+v", ds, ds.Cloud)
	}

	// Zugriff aendern: AllowedIPs am CloudRouter und Regeln ziehen nach; Gaeste gehen nicht ueber den CloudRouter
	d.Access = AccessVPN
	if d, err = m.UpdateDevice(ctx, d); err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	if _, _, p, _ = m.CloudPeer(ctx, d.CloudPeer); allowedOf(p) != sortedNets("10.7.0.0/24", "10.8.0.0/24", "fd64::/64", srv.Net6.String()) {
		t.Fatalf("AllowedIPs nach der Aenderung: %s", allowedOf(p))
	}
	if r := rules(); strings.Contains(r, "forward accept 10.7.0.3 192.168.178.0/24") || !strings.Contains(r, "forward accept 10.7.0.3 10.8.0.0/24") {
		t.Fatalf("Regeln nach der Aenderung:\n%s", r)
	}
	d.Access = AccessInet
	if _, err := m.UpdateDevice(ctx, d); !errors.Is(err, ErrWayAccess) {
		t.Fatalf("Gast: %v", err)
	}
	// ausschalten und umbenennen: der Peer wird gestoppt und heisst wie das Geraet; die Node laesst ihn nicht mehr durch
	d.Access, d.Enabled, d.Name = AccessVPN, false, "Handy Dennis"
	if d, err = m.UpdateDevice(ctx, d); err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	if _, _, p, _ = m.CloudPeer(ctx, d.CloudPeer); !p.Disabled || p.Name != "Handy Dennis" {
		t.Fatalf("Peer nach dem Ausschalten: %+v", p)
	}
	if r := rules(); strings.Contains(r, "accept 10.7.0.3") || !strings.Contains(r, "input drop 10.7.0.3") || !strings.Contains(r, "forward drop 10.7.0.3") {
		t.Fatalf("Regeln nach dem Ausschalten:\n%s", r)
	}
	d.Enabled = true
	if d, err = m.UpdateDevice(ctx, d); err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)

	// nur noch ueber den CloudRouter: kein lokaler Peer, kein direktes Profil; zurueck auf direkt: der Peer am CloudRouter geht
	d.Way = WayCloud
	if d, err = m.UpdateDevice(ctx, d); err != nil {
		t.Fatal(err)
	}
	if states, _, _, _ := eng.snapshot(); len(states[0].Devices) != 0 {
		t.Fatal("nur Cloud: trotzdem lokaler Peer")
	}
	if _, _, err := m.DeviceConfig(ctx, d.UID); !errors.Is(err, ErrWay) {
		t.Fatalf("direktes Profil ohne direkten Weg: %v", err)
	}
	if _, busy, _ := m.st.NextJob(ctx); busy {
		t.Fatal("Auftrag ohne Aenderung am CloudRouter")
	}
	peer := d.CloudPeer
	d.Way = WayDirect
	if d, err = m.UpdateDevice(ctx, d); err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	c.tick(10 * time.Second)
	if d, _ = m.st.Device(ctx, d.UID); d.CloudPeer != "" || d.Cloud4 != "" || d.Way != WayDirect {
		t.Fatalf("zurueck auf direkt: %+v", d)
	}
	if _, _, x := m.Cloud(ctx, true).Peer(peer); x != nil {
		t.Fatal("Peer am CloudRouter noch da")
	}
	if states, _, _, _ := eng.snapshot(); len(states[0].Devices) != 1 {
		t.Fatal("direkt: kein lokaler Peer")
	}
	if st, _ = m.Status(ctx); st[0].Devices[0].Cloud != nil {
		t.Fatal("Cloud-Zustand ohne Cloud-Weg")
	}

	// Grenze der Kontoklasse: gar nicht erst anlegen
	c.srv.Peers = 1
	var le *LimitError
	if _, err := m.AddDevice(ctx, Device{Server: srv.UID, Name: "zu viel", Enabled: true, Way: WayCloud}); !errors.As(err, &le) {
		t.Fatalf("Grenze: %v", err)
	}
	if devs, _ := m.st.Devices(ctx, ""); len(devs) != 1 {
		t.Fatalf("trotz Grenze angelegt: %d", len(devs))
	}
	c.srv.Peers = 64

	// Geraet loeschen nimmt seinen Peer mit; Trennen der Cloud-Verbindung nimmt alle Cloud-Profile mit
	d2, err := m.AddDevice(ctx, Device{Server: srv.UID, Name: "Laptop", Enabled: true, Way: WayCloud})
	if err != nil {
		t.Fatal(err)
	}
	d3, err := m.AddDevice(ctx, Device{Server: srv.UID, Name: "Tablet", Enabled: true, Way: WayBoth})
	if err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	d2, _ = m.st.Device(ctx, d2.UID)
	d3, _ = m.st.Device(ctx, d3.UID)
	if d2.CloudPeer == "" || d3.CloudPeer == "" {
		t.Fatalf("Cloud-Profile nicht angelegt: %+v %+v", d2, d3)
	}
	if err := m.DeleteDevice(ctx, d2.UID); err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	c.tick(10 * time.Second)
	if _, _, x := m.Cloud(ctx, true).Peer(d2.CloudPeer); x != nil {
		t.Fatal("Peer des geloeschten Geraets noch da")
	}
	j, err = m.UplinkDisconnect(ctx, "admin")
	if err != nil || j.Total() != 5 {
		t.Fatalf("trennen: %+v %v", j, err)
	}
	c.run(3 * time.Second)
	c.job(j.ID, JobDone)
	c.tick(10 * time.Second)
	if d3, _ = m.st.Device(ctx, d3.UID); d3.Way != WayDirect || d3.CloudPeer != "" {
		t.Fatalf("Geraet nach dem Trennen: %+v", d3)
	}
	if _, g := m.Cloud(ctx, true).Gateway(gid); g == nil || len(g.Peers) != 0 {
		t.Fatalf("Peers nach dem Trennen: %+v", g)
	}

	// VPN-Server loeschen nimmt die Cloud-Profile seiner Geraete mit
	j, _ = m.UplinkConnect(ctx, "admin", UplinkInput{Gateway: gid})
	c.run(3 * time.Second)
	c.job(j.ID, JobDone)
	d3.Way = WayBoth
	if _, err := m.UpdateDevice(ctx, d3); err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	if err := m.DeleteServer(ctx, srv.UID); err != nil {
		t.Fatal(err)
	}
	c.run(3 * time.Second)
	c.tick(10 * time.Second)
	if _, g := m.Cloud(ctx, true).Gateway(gid); len(g.Peers) != 1 {
		t.Fatalf("Peers nach dem Loeschen des Servers: %d (nur die Node selbst erwartet)", len(g.Peers))
	}
}
