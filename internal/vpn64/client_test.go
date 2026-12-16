package vpn64

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/metrics"
	"github.com/ipv64net/node64/internal/module"
)

// twoNodes: Node A (Heimnetz 192.168.178.0/24, VPN-Server 10.8.0.0/24, erreichbar unter a.example.org) mit einem
// Geraet fuer Node B, und Node B (Heimnetz 192.168.50.0/24). Liefert die Konfiguration des Geraets.
func twoNodes(t *testing.T) (a, b *Module, engB *fakeEngine, dev Device, conf string) {
	t.Helper()
	ctx := context.Background()
	a, _ = testModule(t)
	if err := a.SetEndpoint(ctx, "a.example.org"); err != nil {
		t.Fatal(err)
	}
	sug, _ := a.Suggest(ctx)
	sug.Name = "Familie"
	srv, err := a.SaveServer(ctx, sug)
	if err != nil {
		t.Fatal(err)
	}
	if dev, err = a.AddDevice(ctx, Device{Server: srv.UID, Name: "Node64 Buero", Enabled: true, Access: AccessHome}); err != nil {
		t.Fatal(err)
	}
	if conf, _, err = a.DeviceConfig(ctx, dev.UID); err != nil {
		t.Fatal(err)
	}
	b, engB = testModule(t)
	b.hostNets = func() HostNets {
		return HostNets{Detected: true, Home: pfxs("192.168.50.0/24"), Local: []NetUse{{pfx("192.168.50.0/24"), "iface:eth0"}}, Addr4: netip.MustParseAddr("192.168.50.2"),
			Gateway: netip.MustParseAddr("192.168.50.1")}
	}
	return
}

// escKey: ein Schluessel, wie er auf einer Seite steht (html/template schreibt + als &#43;).
func escKey(s string) string { return strings.ReplaceAll(s, "+", "&#43;") }

func findRule(rules []Rule, f func(Rule) bool) bool {
	for _, r := range rules {
		if f(r) {
			return true
		}
	}
	return false
}

// TestClientConnection: Node B fuegt die Konfiguration eines Geraets von Node A ein und verbindet sich als Client -
// eigene Schnittstelle, Netze der Gegenstelle aus den AllowedIPs (nie blind), Regeln, Routing-Tabelle, Schalter.
func TestClientConnection(t *testing.T) {
	ctx := context.Background()
	a, b, eng, dev, conf := twoNodes(t)
	l, err := b.ClientAdd(ctx, "", conf)
	if err != nil {
		t.Fatal(err)
	}
	if l.Name != "a.example.org" || !l.IsClient() || !l.Enabled || !l.NAT || !l.Hide || l.Endpoint != "a.example.org:51820" || len(l.Addrs) != 2 || l.Addrs[0] != pfx("10.8.0.2/32") ||
		l.IfName() != "n64s2s0" || joinPrefixes(l.Nets[:2]) != "10.8.0.0/24, 192.168.178.0/24" {
		t.Fatalf("Verbindung: %+v", l)
	}
	// Kernel: eigene Schnittstelle mit den Netzen der Gegenstelle; Regeln: von dort ins Heimnetz (mit NAT), eigene Netze
	// mit der Tunnel-Adresse hinaus
	eng.mu.Lock()
	links, rules := eng.links, eng.rules
	eng.mu.Unlock()
	if len(links) != 1 || links[0].IfName() != "n64s2s0" || links[0].Endpoint != "a.example.org:51820" || links[0].Keepalive != Keepalive ||
		!strings.HasPrefix(joinPrefixes(links[0].Allowed), "10.8.0.0/24, 192.168.178.0/24") {
		t.Fatalf("Kernel: %+v", links)
	}
	for name, f := range map[string]func(Rule) bool{
		"von der Gegenstelle ins Heimnetz": func(r Rule) bool {
			return r.Chain == ChainForward && r.In == "n64s2s0" && r.Src == pfx("192.168.178.0/24") && r.Dst == pfx("192.168.50.0/24") && r.Verdict == VerdictAccept
		},
		"alles andere aus dem Tunnel verworfen": func(r Rule) bool {
			return r.Chain == ChainForward && r.In == "n64s2s0" && !r.Src.IsValid() && r.Verdict == VerdictDrop
		},
		"NAT ins Heimnetz": func(r Rule) bool {
			return r.Chain == ChainPostrouting && r.Src == pfx("192.168.178.0/24") && r.Out == "n64s2s0" && r.OutNot && r.Verdict == VerdictMasquerade
		},
		"eigene Netze hinter der Tunnel-Adresse": func(r Rule) bool {
			return r.Chain == ChainPostrouting && r.Src == pfx("192.168.50.0/24") && r.Out == "n64s2s0" && !r.OutNot && r.Verdict == VerdictMasquerade
		},
	} {
		if !findRule(rules, f) {
			t.Errorf("Regel fehlt: %s", name)
		}
	}
	// Routing-Tabelle und Routen fuer den Router zu Hause
	rows, _ := b.RoutingTable(ctx)
	n := 0
	for _, r := range rows {
		if r.Kind == RouteClient {
			if n++; r.Via != "a.example.org" || r.UID != l.UID || r.State != "on" {
				t.Fatalf("Zeile der Routing-Tabelle: %+v", r)
			}
		}
	}
	if n < 2 {
		t.Fatalf("Routing-Tabelle ohne die Netze der Client-Verbindung: %+v", rows)
	}
	home, _ := b.RouterRoutes(ctx)
	if got := len(home); got < 2 || home[0].Net != pfx("10.8.0.0/24") {
		t.Fatalf("Routen fuer den Router zu Hause: %+v", home)
	}
	// Zustand: verbunden, Verkehr
	eng.mu.Lock()
	eng.stats = map[string]map[string]PeerStat{"n64s2s0": {l.PeerKey: {Endpoint: "203.0.113.7:51820", LastHandshake: time.Now(), Rx: 2048, Tx: 4096}}}
	eng.mu.Unlock()
	list, _ := b.Clients(ctx)
	if len(list) != 1 || !list[0].Client || !list[0].Connected || list[0].Rx != 2048 || list[0].Tx != 4096 || list[0].Self != "10.8.0.2" || list[0].Pending || !list[0].Hide {
		t.Fatalf("Zustand: %+v", list)
	}
	// kein Abgleich durch den Tunnel (keine Einladung): bleibt ohne Fehler
	if !b.linkSyncAll(ctx) {
		t.Fatal("Abgleich fuer eine Client-Verbindung versucht")
	}
	if cur, _ := b.st.Link(ctx, l.UID); cur.Error != "" || !cur.Synced.IsZero() {
		t.Fatalf("nach dem Abgleich: %+v", cur)
	}

	// dieselbe Konfiguration noch einmal, die eigene, eine kaputte
	if _, err := b.ClientAdd(ctx, "zwei", conf); !errors.Is(err, ErrClientDup) {
		t.Fatalf("doppelt: %v", err)
	}
	if _, err := a.ClientAdd(ctx, "", conf); !errors.Is(err, ErrClientOwn) {
		t.Fatalf("eigene Konfiguration: %v", err)
	}
	for _, bad := range []string{"", "kein wireguard", "[Interface]\nPrivateKey = x\n", strings.Replace(conf, "[Peer]", "[Peer]\n[Peer]", 1)} {
		if _, err := b.ClientAdd(ctx, "", bad); !errors.Is(err, ErrConfig) {
			t.Fatalf("kaputte Konfiguration %q: %v", bad, err)
		}
	}

	// aendern: Name, Gegenstelle, Netze; NAT in den Tunnel aus
	name, ep, nets, off := "Zuhause", "neu.example.org:51821", "192.168.178.0/24, 198.51.100.0/24, 192.168.50.0/24", false
	if l, err = b.ClientSave(ctx, l.UID, ClientEdit{Name: &name, Endpoint: &ep, Nets: &nets, Hide: &off}); err != nil || l.Name != "Zuhause" || l.Hide {
		t.Fatalf("aendern: %+v %v", l, err)
	}
	list, _ = b.Clients(ctx)
	states := map[string]string{}
	for _, n := range list[0].Nets {
		states[n.Prefix.String()] = n.State + ":" + n.Why
	}
	if states["192.168.178.0/24"] != "on:" || states["198.51.100.0/24"] != "confirm:public" || states["192.168.50.0/24"] != "rejected:own" {
		t.Fatalf("Netze nie blind: %v", states)
	}
	eng.mu.Lock()
	links, rules = eng.links, eng.rules
	eng.mu.Unlock()
	if joinPrefixes(links[0].Allowed) != "192.168.178.0/24" || links[0].Endpoint != "neu.example.org:51821" {
		t.Fatalf("Kernel nach dem Aendern: %+v", links[0])
	}
	if findRule(rules, func(r Rule) bool { return r.Chain == ChainPostrouting && r.Out == "n64s2s0" && !r.OutNot }) {
		t.Fatal("NAT in den Tunnel trotz Schalter aus")
	}
	if err := b.ConfirmNet(ctx, "198.51.100.0/24", true); err != nil {
		t.Fatal(err)
	}
	b.Sync(ctx)
	eng.mu.Lock()
	links = eng.links
	eng.mu.Unlock()
	if joinPrefixes(links[0].Allowed) != "192.168.178.0/24, 198.51.100.0/24" {
		t.Fatalf("bestaetigtes Netz: %v", links[0].Allowed)
	}
	for _, bad := range []ClientEdit{{Name: sp("")}, {Endpoint: sp("ohne-port")}, {Nets: sp("kein netz")}, {Nets: sp("0.0.0.0/0")}} {
		if _, err := b.ClientSave(ctx, l.UID, bad); err == nil {
			t.Fatalf("ungueltige Aenderung angenommen: %+v", bad)
		}
	}
	// aus: nicht mehr im Kernel; entfernen
	if _, err := b.ClientSave(ctx, l.UID, ClientEdit{Enabled: &off}); err != nil {
		t.Fatal(err)
	}
	eng.mu.Lock()
	links = eng.links
	eng.mu.Unlock()
	if len(links) != 0 {
		t.Fatal("ausgeschaltete Verbindung noch im Kernel")
	}
	if err := b.DeleteLink(ctx, l.UID); err != nil {
		t.Fatal(err)
	}
	if list, _ = b.Clients(ctx); len(list) != 0 {
		t.Fatal("Verbindung nicht entfernt")
	}

	// "alles in den Tunnel": die Standardroute uebernimmt die Node nie
	all, _ := a.AddDevice(ctx, Device{Server: dev.Server, Name: "Alles", Enabled: true, Access: AccessAll})
	confAll, _, _ := a.DeviceConfig(ctx, all.UID)
	la, err := b.ClientAdd(ctx, "Alles", confAll)
	if err != nil {
		t.Fatal(err)
	}
	list, _ = b.Clients(ctx)
	if len(list[0].Nets) != 2 || list[0].Nets[0].State != "rejected" || list[0].Nets[0].Why != "default" {
		t.Fatalf("Standardroute: %+v", list[0].Nets)
	}
	eng.mu.Lock()
	links = eng.links
	eng.mu.Unlock()
	if len(links) != 1 || len(links[0].Allowed) != 0 {
		t.Fatalf("Kernel mit Standardroute: %+v", links)
	}
	_ = b.DeleteLink(ctx, la.UID)

	// dieselben Netze auf beiden Seiten: die eigene Adresse im Tunnel laege in einem Netz dieser Node
	sugB, _ := b.Suggest(ctx)
	sugB.Name = "Auch 10.8.0.0"
	if _, err := b.SaveServer(ctx, sugB); err != nil || sugB.Net4 != pfx("10.8.0.0/24") {
		t.Fatalf("VPN-Server auf B: %v %v", sugB.Net4, err)
	}
	var oe *OverlapError
	if _, err := b.ClientAdd(ctx, "", conf); !errors.As(err, &oe) || oe.Net != pfx("10.8.0.2/32") {
		t.Fatalf("gleiches VPN-Netz auf beiden Seiten: %v", err)
	}
}

// TestClientPages: der Reiter VPN-Client ueber den echten Webserver - einfuegen, Zustand, Routing, Uebersicht,
// bearbeiten, aus und an, entfernen; dazu ein Geraet mit eigenem oeffentlichen Schluessel im Formular.
func TestClientPages(t *testing.T) {
	ctx := context.Background()
	a, b, eng, _, conf := twoNodes(t)
	b.running = false
	w := newWeb(t, b)
	w.page("/vpn64/client", `id="vpn64-tabs"`, `href="/vpn64/client"`, "VPN-Client", "Noch keine Client-Verbindung", "Zwei Node64 verbinden", `id="vpn64-client-config"`, `data-vpn64-conf-file`)
	if loc := w.post("/vpn64/client", url.Values{"name": {""}, "config": {"kaputt"}}); loc != "/vpn64/client" {
		t.Fatalf("kaputte Konfiguration: %s", loc)
	}
	w.page("/vpn64/client", "alert-danger", "Die Konfiguration ist nicht lesbar")
	loc := w.post("/vpn64/client", url.Values{"name": {"Zuhause"}, "config": {conf}})
	links, _ := b.st.Links(ctx)
	if len(links) != 1 || loc != "/vpn64/client#cl-"+links[0].UID {
		t.Fatalf("anlegen: %s %+v", loc, links)
	}
	uid := links[0].UID
	eng.mu.Lock()
	eng.stats = map[string]map[string]PeerStat{"n64s2s0": {links[0].PeerKey: {Endpoint: "203.0.113.7:51820", LastHandshake: time.Now(), Rx: 2048, Tx: 4096}}}
	eng.mu.Unlock()
	body := w.page("/vpn64/client", "Verbindung „Zuhause“ angelegt", `id="cl-`+uid+`"`, "a.example.org:51820", "10.8.0.2", "n64s2s0", `data-cl-net="192.168.178.0/24" data-cl-state="on"`,
		"wird geroutet", "2,0 KB", "4,0 KB", `name="hide" value="1" checked`, `name="nat" value="1" checked`, "verbunden")
	for _, secret := range []string{links[0].PrivateKey, links[0].PSK} {
		if secret == "" || strings.Contains(body, secret) {
			t.Fatal("Schluessel auf der Seite")
		}
	}
	w.page("/vpn64/routing", `data-route-kind="client"`, "VPN-Client › Zuhause", "192.168.178.0/24")
	w.page("/vpn64", `id="vpn64-s-`+uid+`"`, `id="vpn64-l-`+uid+`"`, `href="/vpn64/client#cl-`+uid+`"`, "verbunden mit Zuhause", `class="vpn-tr`)

	// bearbeiten, aus und an, entfernen
	// Einstellungen: Name, Gegenstelle, eigene Adresse, Keepalive, MTU, Schalter
	w.post("/vpn64/client/"+uid, url.Values{"name": {"Elternhaus"}, "endpoint": {"a.example.org:51820"}, "address": {"10.8.0.9, fd00:aa::9"}, "keepalive": {"40"}, "mtu": {"1380"}, "nat": {"1"}})
	body = w.page("/vpn64/client", "Verbindung „Elternhaus“ gespeichert", `name="address" value="10.8.0.9, fd00:aa::9"`, `name="keepalive" value="40"`, `name="mtu" value="1380"`, "alle 40 s", "MTU 1380")
	if strings.Contains(body, `name="hide" value="1" checked`) {
		t.Fatal("Schalter NAT in den Tunnel nicht gespeichert")
	}
	eng.mu.Lock()
	kl := eng.links[0]
	eng.mu.Unlock()
	if kl.Keepalive != 40 || kl.MTU != 1380 || joinPrefixes(kl.Addrs) != "10.8.0.9/32, fd00:aa::9/128" {
		t.Fatalf("Kernel nach dem Speichern: %+v", kl)
	}
	for _, bad := range []url.Values{{"name": {""}, "endpoint": {"a.example.org:51820"}, "address": {"10.8.0.9"}}, {"name": {"x"}, "endpoint": {"a.example.org:51820"}, "address": {"192.168.50.7"}},
		{"name": {"x"}, "endpoint": {"a.example.org:51820"}, "address": {"10.8.0.9"}, "keepalive": {"99999"}}, {"name": {"x"}, "endpoint": {"a.example.org:51820"}, "address": {"10.8.0.9"}, "mtu": {"900"}}} {
		w.post("/vpn64/client/"+uid, bad)
		w.page("/vpn64/client", "alert-danger")
	}
	// Netze einzeln: hinzufuegen, bestaetigen, entfernen
	w.post("/vpn64/client/"+uid+"/nets", url.Values{"network": {"198.51.100.0/24"}})
	w.page("/vpn64/client", "Netz 198.51.100.0/24 hinzugefügt", `data-cl-net="198.51.100.0/24" data-cl-state="confirm"`, "Trotzdem routen", `action="/vpn64/client/`+uid+`/nets/delete"`)
	w.post("/vpn64/client/"+uid+"/confirm", url.Values{"network": {"198.51.100.0/24"}, "on": {"1"}})
	w.page("/vpn64/client", `data-cl-net="198.51.100.0/24" data-cl-state="on"`)
	w.post("/vpn64/client/"+uid+"/nets", url.Values{"network": {"kein netz"}})
	w.page("/vpn64/client", "alert-danger")
	w.post("/vpn64/client/"+uid+"/nets/delete", url.Values{"network": {"198.51.100.0/24"}})
	if body = w.page("/vpn64/client", "Netz 198.51.100.0/24 entfernt"); strings.Contains(body, `data-cl-net="198.51.100.0/24"`) {
		t.Fatal("entferntes Netz steht noch da")
	}
	// Schluessel: nie auf der Seite; aendern, neues Paar, Preshared Key entfernen
	before, _ := b.st.Link(ctx, uid)
	pubBefore, _ := PublicKey(before.PrivateKey)
	body = w.page("/vpn64/client", escKey(pubBefore), `name="peer_key" value="`+escKey(before.PeerKey)+`"`, "PrivateKey = ********", "PresharedKey = ********", "PersistentKeepalive = 40", "MTU = 1380", "Preshared Key entfernen")
	if strings.Contains(body, before.PrivateKey) || strings.Contains(body, before.PSK) {
		t.Fatal("Schluessel auf der Seite")
	}
	newPriv, _ := NewPrivateKey()
	newPeerPriv, _ := NewPrivateKey()
	newPeer, _ := PublicKey(newPeerPriv)
	newPSK, _ := NewPSK()
	w.post("/vpn64/client/"+uid+"/keys", url.Values{"private_key": {newPriv}, "peer_key": {newPeer}, "psk": {newPSK}})
	after, _ := b.st.Link(ctx, uid)
	if after.PrivateKey != newPriv || after.PeerKey != newPeer || after.PSK != newPSK {
		t.Fatal("Schluessel nicht uebernommen")
	}
	w.page("/vpn64/client", "Schlüssel der Verbindung „Elternhaus“ gespeichert")
	w.post("/vpn64/client/"+uid+"/keys", url.Values{"private_key": {""}, "peer_key": {newPeer}, "psk": {""}}) // leer = bleibt
	if cur, _ := b.st.Link(ctx, uid); cur.PrivateKey != newPriv || cur.PSK != newPSK {
		t.Fatal("leere Felder haben Schluessel veraendert")
	}
	w.post("/vpn64/client/"+uid+"/keys", url.Values{"peer_key": {newPeer}, "psk_remove": {"1"}, "new_key": {"1"}})
	cur, _ := b.st.Link(ctx, uid)
	if cur.PSK != "" || cur.PrivateKey == newPriv || !ValidKey(cur.PrivateKey) {
		t.Fatalf("neues Schluesselpaar bzw. Preshared Key entfernen: %+v", cur.PSK != "")
	}
	pubNow, _ := PublicKey(cur.PrivateKey)
	if body = w.page("/vpn64/client", "Neues Schlüsselpaar", escKey(pubNow)); strings.Contains(body, "PresharedKey = ********") {
		t.Fatal("Preshared Key noch im Text der Konfiguration")
	}
	w.post("/vpn64/client/"+uid+"/keys", url.Values{"peer_key": {"kaputt"}})
	w.page("/vpn64/client", "alert-danger")
	// Konfiguration als Text: Platzhalter behaelt den Schluessel, alles andere gilt
	text := "[Interface]\nPrivateKey = ********\nAddress = 10.8.0.11/32\nMTU = 1400\n\n[Peer]\nPublicKey = " + newPeer + "\nPresharedKey = " + newPSK + "\nEndpoint = b.example.org:51999\nAllowedIPs = 192.168.178.0/24, 10.20.0.0/16\n"
	w.post("/vpn64/client/"+uid+"/config", url.Values{"config": {text}})
	got, _ := b.st.Link(ctx, uid)
	if got.PrivateKey != cur.PrivateKey || got.PSK != newPSK || got.Endpoint != "b.example.org:51999" || got.MTU != 1400 || got.Keepalive != 0 || joinPrefixes(got.Addrs) != "10.8.0.11/32" ||
		joinPrefixes(got.Nets) != "192.168.178.0/24, 10.20.0.0/16" {
		t.Fatalf("Konfiguration als Text: %+v", got)
	}
	w.page("/vpn64/client", "Verbindung „Elternhaus“ gespeichert", `data-cl-net="10.20.0.0/16" data-cl-state="on"`, "Keepalive", "b.example.org:51999")
	w.post("/vpn64/client/"+uid+"/config", url.Values{"config": {"[Interface]\nkaputt"}})
	w.page("/vpn64/client", "alert-danger", "Die Konfiguration ist nicht lesbar")
	w.post("/vpn64/client/"+uid+"/toggle", url.Values{})
	w.page("/vpn64/client", "Verbindung „Elternhaus“ ausgeschaltet", "ausgeschaltet", "Einschalten")
	w.post("/vpn64/client/"+uid+"/toggle", url.Values{"on": {"1"}})
	w.post("/vpn64/client/"+uid+"/delete", url.Values{})
	w.page("/vpn64/client", "Verbindung „Elternhaus“ entfernt", "Noch keine Client-Verbindung")
	if links, _ = b.st.Links(ctx); len(links) != 0 {
		t.Fatal("nicht entfernt")
	}

	// von Hand anlegen: ohne privaten Schluessel erzeugt die Node ein Paar und zeigt den oeffentlichen Schluessel
	w.page("/vpn64/client", `id="vpn64-client-manual"`, `name="mode" value="manual"`, "Von Hand eintragen")
	peerPriv, _ := NewPrivateKey()
	peerPub, _ := PublicKey(peerPriv)
	loc = w.post("/vpn64/client", url.Values{"mode": {"manual"}, "name": {"Von Hand"}, "endpoint": {"c.example.org:51820"}, "address": {"10.9.0.5"}, "peer_key": {peerPub},
		"nets": {"192.168.90.0/24"}, "keepalive": {"0"}, "mtu": {"1400"}})
	links, _ = b.st.Links(ctx)
	if len(links) != 1 || loc != "/vpn64/client#cl-"+links[0].UID || links[0].Name != "Von Hand" || !ValidKey(links[0].PrivateKey) || links[0].PeerKey != peerPub || links[0].PSK != "" ||
		links[0].Keepalive != 0 || links[0].MTU != 1400 || joinPrefixes(links[0].Addrs) != "10.9.0.5/32" || joinPrefixes(links[0].Nets) != "192.168.90.0/24" || !links[0].IsClient() {
		t.Fatalf("von Hand: %s %+v", loc, links)
	}
	manPub, _ := PublicKey(links[0].PrivateKey)
	w.page("/vpn64/client", escKey(manPub), "c.example.org:51820", `data-cl-net="192.168.90.0/24" data-cl-state="on"`)
	for _, bad := range []url.Values{{"mode": {"manual"}, "endpoint": {"c.example.org:51820"}, "address": {"10.9.0.6"}, "peer_key": {"kaputt"}},
		{"mode": {"manual"}, "endpoint": {"ohne-port"}, "address": {"10.9.0.6"}, "peer_key": {peerPub}}, {"mode": {"manual"}, "endpoint": {"c.example.org:51820"}, "address": {"keine adresse"}, "peer_key": {peerPub}}} {
		w.post("/vpn64/client", bad)
		w.page("/vpn64/client", "alert-danger")
	}
	if links, _ = b.st.Links(ctx); len(links) != 1 {
		t.Fatalf("ungueltige Angaben angelegt: %d", len(links))
	}

	// Geraet mit eigenem oeffentlichen Schluessel ueber das Formular (auf Node A)
	a.running = false
	wa := newWeb(t, a)
	servers, _ := a.st.Servers(ctx)
	priv, _ := NewPrivateKey()
	pub, _ := PublicKey(priv)
	wa.page("/vpn64/servers", `name="public_key"`, "eigenes Schlüsselpaar")
	wa.post("/vpn64/servers/"+servers[0].UID+"/devices", url.Values{"name": {"Fritzbox"}, "access": {"home"}, "public_key": {"kein schluessel"}})
	wa.page("/vpn64/servers", "alert-danger")
	loc = wa.post("/vpn64/servers/"+servers[0].UID+"/devices", url.Values{"name": {"Fritzbox"}, "access": {"home"}, "public_key": {pub}})
	devs, _ := a.st.Devices(ctx, "")
	var fb Device
	for _, d := range devs {
		if d.Name == "Fritzbox" {
			fb = d
		}
	}
	if fb.UID == "" || fb.PublicKey != pub || fb.PrivateKey != "" || loc != "/vpn64/devices/"+fb.UID {
		t.Fatalf("Geraet mit eigenem Schluessel: %s %+v", loc, fb)
	}
}

// TestClientAPIMetricsExport: Client-Verbindungen ueber die lokale API, in den Kennzahlen und im Export/Import der
// Node (nur mit Export-Passwort - ohne den privaten Schluessel ist die Verbindung nichts wert).
func TestClientAPIMetricsExport(t *testing.T) {
	ctx := context.Background()
	_, b, eng, _, conf := twoNodes(t)
	b.running = false
	w := newWeb(t, b)
	body, _ := json.Marshal(map[string]string{"name": "Zuhause", "config": conf})
	code, resp := w.json("POST", "/api/vpn64/clients", string(body))
	links, _ := b.st.Links(ctx)
	if code != 201 || len(links) != 1 || !strings.Contains(resp, `"uid":"`+links[0].UID+`"`) || !strings.Contains(resp, `"interface":"n64s2s0"`) || !strings.Contains(resp, `"address":"10.8.0.2"`) ||
		!strings.Contains(resp, `"hide_own_networks":true`) || !strings.Contains(resp, `{"network":"192.168.178.0/24","state":"on"}`) || strings.Contains(resp, links[0].PrivateKey) || strings.Contains(resp, links[0].PSK) {
		t.Fatalf("anlegen: %d %s", code, resp)
	}
	uid := links[0].UID
	for body, want := range map[string]int{`{"config":"kaputt"}`: 400, string(body): 409, `{"unbekannt":1}`: 400} {
		if code, resp := w.json("POST", "/api/vpn64/clients", body); code != want {
			t.Fatalf("POST %s: %d %s", body[:20], code, resp)
		}
	}
	eng.mu.Lock()
	eng.stats = map[string]map[string]PeerStat{"n64s2s0": {links[0].PeerKey: {Endpoint: "203.0.113.7:51820", LastHandshake: time.Now(), Rx: 2048, Tx: 4096}}}
	eng.mu.Unlock()
	if code, resp = w.json("GET", "/api/vpn64/clients", ""); code != 200 || !strings.Contains(resp, `"connected":true`) || !strings.Contains(resp, `"rx_bytes":2048`) {
		t.Fatalf("Liste: %d %s", code, resp)
	}
	if code, resp = w.json("PUT", "/api/vpn64/clients/"+uid, `{"name":"Eltern","networks":"192.168.178.0/24, 198.51.100.0/24","hide_own_networks":false}`); code != 200 ||
		!strings.Contains(resp, `"name":"Eltern"`) || !strings.Contains(resp, `"hide_own_networks":false`) || !strings.Contains(resp, `{"network":"198.51.100.0/24","reason":"public","state":"confirm"}`) {
		t.Fatalf("aendern: %d %s", code, resp)
	}
	if code, resp = w.json("PUT", "/api/vpn64/clients/"+uid, `{"confirm":"198.51.100.0/24"}`); code != 200 || !strings.Contains(resp, `{"network":"198.51.100.0/24","state":"on"}`) {
		t.Fatalf("bestaetigen: %d %s", code, resp)
	}
	for path, want := range map[string]int{"/api/vpn64/clients/" + uid: 400, "/api/vpn64/clients/gibtsnicht": 404} {
		if code, resp = w.json("PUT", path, `{"endpoint":"ohne-port"}`); code != want {
			t.Fatalf("PUT %s: %d %s", path, code, resp)
		}
	}
	if _, resp = w.json("GET", "/api/vpn64/routing", ""); !strings.Contains(resp, `"kind":"client"`) || !strings.Contains(resp, `"via":"Eltern"`) {
		t.Fatalf("Routing-Tabelle: %s", resp)
	}
	// Kennzahlen
	mw := metrics.New()
	b.Metrics(ctx, mw)
	var buf bytes.Buffer
	mw.WriteTo(&buf)
	for _, want := range []string{"node64_vpn64_clients 1", `node64_vpn64_client_connected{client="Eltern",interface="n64s2s0"} 1`,
		`node64_vpn64_client_receive_bytes_total{client="Eltern",interface="n64s2s0"} 2048`, `node64_vpn64_client_networks{client="Eltern",interface="n64s2s0"} 2`,
		`node64_vpn64_routes{kind="client",state="on"} 2`} {
		if !strings.Contains(buf.String(), want) {
			t.Fatalf("Kennzahlen ohne %s:\n%s", want, buf.String())
		}
	}

	// Export: ohne Passwort keine Client-Verbindungen, mit Passwort samt verschluesselten Schluesseln
	if _, err := b.ClientSave(ctx, uid, ClientEdit{Transit: bp(true)}); err != nil {
		t.Fatal(err)
	}
	full, _ := b.st.Link(ctx, uid)
	plain, _ := b.Export(ctx)
	rawPlain, _ := json.Marshal(plain)
	sealedCtx := module.WithSecretSealer(ctx, testSealer{})
	withPw, _ := b.Export(sealedCtx)
	rawPw, _ := json.Marshal(withPw)
	if strings.Contains(string(rawPlain), `"clients"`) || !strings.Contains(string(rawPw), `"clients":[{`) || !strings.Contains(string(rawPw), `"private_key":"sealed:`) ||
		strings.Contains(string(rawPw), full.PrivateKey) || strings.Contains(string(rawPw), full.PSK) {
		t.Fatalf("Export: ohne Passwort %s", rawPlain)
	}
	// auf eine neue Node: dieselbe Verbindung, zweimal eingelesen bleibt es eine
	c, engC := testModule(t)
	c.hostNets = b.hostNets
	for i := 0; i < 2; i++ {
		if n, err := c.Import(sealedCtx, rawPw); err != nil || n != 1 {
			t.Fatalf("Import %d: %d %v", i, n, err)
		}
	}
	got, _ := c.st.Links(ctx)
	if len(got) != 1 || got[0].PrivateKey != full.PrivateKey || got[0].PSK != full.PSK || got[0].PeerKey != full.PeerKey || got[0].Name != "Eltern" || got[0].Hide || !got[0].NAT ||
		got[0].Endpoint != full.Endpoint || joinPrefixes(got[0].Addrs) != joinPrefixes(full.Addrs) || joinPrefixes(got[0].Nets) != joinPrefixes(full.Nets) || !got[0].IsClient() || !got[0].Transit {
		t.Fatalf("nach dem Import: %+v", got)
	}
	engC.mu.Lock()
	kernel := len(engC.links)
	engC.mu.Unlock()
	if kernel != 1 {
		t.Fatalf("Kernel nach dem Import: %d Verbindungen", kernel)
	}
	if n, err := c.Import(module.WithSecretSealer(ctx, wrongSealer{}), rawPw); !errors.Is(err, errImportPassword) || n != 0 {
		t.Fatalf("falsches Passwort: %d %v", n, err)
	}

	// ueber die API bearbeiten: Adresse, Keepalive, MTU, Netze einzeln, Schluessel, als Text - nie ein gespeicherter Schluessel in der Antwort
	if !strings.Contains(string(rawPw), `"keepalive":25`) {
		t.Fatalf("Export ohne Keepalive: %s", rawPw)
	}
	code, resp = w.json("PUT", "/api/vpn64/clients/"+uid, `{"address":"10.8.0.7","keepalive":0,"mtu":1300,"add_network":"10.30.0.0/16"}`)
	if code != 200 || !strings.Contains(resp, `"addresses":"10.8.0.7"`) || !strings.Contains(resp, `"keepalive":0`) || !strings.Contains(resp, `"mtu":1300`) || !strings.Contains(resp, `{"network":"10.30.0.0/16","state":"on"}`) ||
		!strings.Contains(resp, `"has_preshared_key":true`) {
		t.Fatalf("Adresse, Keepalive, MTU, Netz: %d %s", code, resp)
	}
	if code, resp = w.json("PUT", "/api/vpn64/clients/"+uid, `{"remove_network":"10.30.0.0/16"}`); code != 200 || strings.Contains(resp, "10.30.0.0/16") {
		t.Fatalf("Netz entfernen: %d %s", code, resp)
	}
	for body, want := range map[string]int{`{"remove_network":"10.30.0.0/16"}`: 404, `{"add_network":"kein netz"}`: 400, `{"keepalive":4000}`: 400, `{"mtu":100}`: 400, `{"address":"192.168.50.9"}`: 409,
		`{"peer_public_key":"kaputt"}`: 400, `{"private_key":"kaputt"}`: 400} {
		if code, resp = w.json("PUT", "/api/vpn64/clients/"+uid, body); code != want {
			t.Fatalf("PUT %s: %d statt %d %s", body, code, want, resp)
		}
	}
	keyPriv, _ := NewPrivateKey()
	keyPub, _ := PublicKey(keyPriv)
	code, resp = w.json("PUT", "/api/vpn64/clients/"+uid, `{"private_key":"`+keyPriv+`","preshared_key":""}`)
	if code != 200 || !strings.Contains(resp, `"public_key":"`+keyPub+`"`) || !strings.Contains(resp, `"has_preshared_key":false`) || strings.Contains(resp, keyPriv) {
		t.Fatalf("Schluessel aendern: %d %s", code, resp)
	}
	if code, resp = w.json("PUT", "/api/vpn64/clients/"+uid, `{"new_key":true}`); code != 200 || strings.Contains(resp, `"public_key":"`+keyPub+`"`) {
		t.Fatalf("neues Schluesselpaar: %d %s", code, resp)
	}
	now, _ := b.st.Link(ctx, uid)
	code, resp = w.json("GET", "/api/vpn64/clients/"+uid+"/config", "")
	if code != 200 || !strings.Contains(resp, `PrivateKey = ********`) || strings.Contains(resp, now.PrivateKey) || strings.Contains(resp, "PresharedKey") || !strings.Contains(resp, "MTU = 1300") ||
		strings.Contains(resp, "PersistentKeepalive") {
		t.Fatalf("Konfiguration als Text: %d %s", code, resp)
	}
	conf2, _ := json.Marshal(map[string]string{"config": "[Interface]\nPrivateKey = ********\nAddress = 10.8.0.8\n\n[Peer]\nPublicKey = " + now.PeerKey + "\nEndpoint = a.example.org:51820\nAllowedIPs = 192.168.178.0/24\nPersistentKeepalive = 15\n"})
	if code, resp = w.json("PUT", "/api/vpn64/clients/"+uid, string(conf2)); code != 200 || !strings.Contains(resp, `"keepalive":15`) || !strings.Contains(resp, `"addresses":"10.8.0.8"`) {
		t.Fatalf("Konfiguration als Text uebernehmen: %d %s", code, resp)
	}
	if cur, _ := b.st.Link(ctx, uid); cur.PrivateKey != now.PrivateKey || cur.MTU != 1300 {
		t.Fatalf("Platzhalter hat den Schluessel nicht behalten bzw. die MTU veraendert: %+v", cur.MTU)
	}
	// von Hand ueber die API: die Node erzeugt das Schluesselpaar und nennt den oeffentlichen Schluessel
	pp, _ := NewPrivateKey()
	ppub, _ := PublicKey(pp)
	man, _ := json.Marshal(map[string]any{"name": "Hand", "endpoint": "c.example.org:51820", "address": "10.9.0.5, fd00:9::5", "peer_public_key": ppub, "networks": "192.168.90.0/24", "keepalive": 30})
	code, resp = w.json("POST", "/api/vpn64/clients", string(man))
	if code != 201 || !strings.Contains(resp, `"name":"Hand"`) || !strings.Contains(resp, `"keepalive":30`) || !strings.Contains(resp, `"addresses":"10.9.0.5, fd00:9::5"`) || !strings.Contains(resp, `"public_key":"`) ||
		!strings.Contains(resp, `"interface":"n64s2s1"`) {
		t.Fatalf("von Hand: %d %s", code, resp)
	}
	if code, resp = w.json("POST", "/api/vpn64/clients", `{"name":"x","endpoint":"c.example.org:51820","address":"10.9.0.6","peer_public_key":"kaputt"}`); code != 400 || !strings.Contains(resp, "invalid_key") {
		t.Fatalf("von Hand, kaputter Schluessel: %d %s", code, resp)
	}

	if code, _ = w.json("DELETE", "/api/vpn64/clients/"+uid, ""); code != 204 {
		t.Fatalf("entfernen: %d", code)
	}
	if code, _ = w.json("DELETE", "/api/vpn64/clients/"+uid, ""); code != 404 {
		t.Fatalf("zweimal entfernen: %d", code)
	}
}
