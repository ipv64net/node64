package vpn64

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/module"
)

// testSealer steht fuer das Export-Passwort.
type testSealer struct{}

func (testSealer) Encrypt(p string) string {
	return "sealed:" + base64.StdEncoding.EncodeToString([]byte(p))
}
func (testSealer) Decrypt(v string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(v, "sealed:"))
	if err != nil || !strings.HasPrefix(v, "sealed:") {
		return "", errors.New("falsches Passwort")
	}
	return string(b), nil
}

// wrongSealer steht fuer ein falsches Passwort.
type wrongSealer struct{}

func (wrongSealer) Encrypt(p string) string        { return p }
func (wrongSealer) Decrypt(string) (string, error) { return "", errors.New("falsches Passwort") }

// TestExportImport: das lokale VPN64 im Export der Node - mit Passwort samt Schluesseln (die Geraete laufen weiter),
// ohne Passwort ohne Schluessel; nichts vom CloudRouter; gleiche Kennung ersetzt, Konflikte werden ausgelassen.
func TestExportImport(t *testing.T) {
	ctx := context.Background()
	sealed := module.WithSecretSealer(ctx, testSealer{})
	a, _ := testModule(t)
	if err := a.SetEndpoint(ctx, "zuhause.home64.de"); err != nil {
		t.Fatal(err)
	}
	if err := a.SetHomeNets(ctx, "192.168.178.0/24, 192.168.20.0/24"); err != nil {
		t.Fatal(err)
	}
	sug, _ := a.Suggest(ctx)
	sug.Name = "Familie"
	srv, err := a.SaveServer(ctx, sug)
	if err != nil {
		t.Fatal(err)
	}
	sug2, _ := a.Suggest(ctx)
	sug2.Name, sug2.NAT = "Gaeste", false
	srv2, err := a.SaveServer(ctx, sug2)
	if err != nil {
		t.Fatal(err)
	}
	handy, err := a.AddDevice(ctx, Device{Server: srv.UID, Name: "Handy", Enabled: true, Access: AccessAll, Expires: time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	ownPriv, _ := NewPrivateKey()
	ownPub, _ := PublicKey(ownPriv)
	router, err := a.AddDevice(ctx, Device{Server: srv.UID, Name: "Router Werkstatt", Enabled: true, Access: AccessHome, PublicKey: ownPub})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.AddDeviceRoute(ctx, router.UID, "192.168.100.0/24"); err != nil {
		t.Fatal(err)
	}
	gast, err := a.AddDevice(ctx, Device{Server: srv2.UID, Name: "Gast", Enabled: false, Access: AccessInet})
	if err != nil {
		t.Fatal(err)
	}
	// das Handy hat ausserdem ein Cloud-Profil: gehoert nicht in den Export
	if err := a.st.SetDeviceCloud(ctx, handy.UID, "pE5uI1oP7aS3dF9gH2jK6lZ8xC4vB0nM", "10.7.0.3", "fd64::3", WayBoth); err != nil {
		t.Fatal(err)
	}
	fullSrv, _ := a.st.Server(ctx, srv.UID)
	fullHandy, _ := a.st.Device(ctx, handy.UID)
	confA, _, err := a.DeviceConfig(ctx, handy.UID)
	if err != nil {
		t.Fatal(err)
	}

	export := func(c context.Context) (string, json.RawMessage) {
		t.Helper()
		data, err := a.Export(c)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(data)
		return string(raw), raw
	}
	plain, rawPlain := export(ctx)
	withPw, rawPw := export(sealed)
	for _, secret := range []string{fullSrv.PrivateKey, fullHandy.PrivateKey, fullHandy.PSK, "pE5uI1oP7aS3dF9gH2jK6lZ8xC4vB0nM", "10.7.0.3", `"way"`, "cloud"} {
		if secret == "" || strings.Contains(plain, secret) || strings.Contains(withPw, secret) {
			t.Fatalf("Export enthaelt %q", secret)
		}
	}
	if strings.Contains(plain, `"private_key"`) || strings.Contains(plain, `"psk"`) || !strings.Contains(withPw, `"private_key":"sealed:`) || !strings.Contains(withPw, `"psk":"sealed:`) {
		t.Fatalf("Schluessel im Export: ohne Passwort %s", plain)
	}
	for _, want := range []string{`"endpoint":"zuhause.home64.de"`, `"home_nets":"192.168.178.0/24, 192.168.20.0/24"`, `"name":"Familie"`, `"name":"Gaeste"`, `"nat":false`,
		`"nets":["192.168.100.0/24"]`, `"own_key":true`, `"expires":"2027-03-01T12:00:00Z"`, `"access":"inet"`} {
		if !strings.Contains(plain, want) {
			t.Fatalf("Export ohne %s: %s", want, plain)
		}
	}

	// --- mit Passwort auf eine neue Node: alles gleich, die Geraete laufen ohne neuen QR-Code weiter
	b, engB := testModule(t)
	n, err := b.Import(sealed, rawPw)
	if err != nil || n != 5 {
		t.Fatalf("Import mit Passwort: %d %v", n, err)
	}
	if b.Endpoint(ctx) != "zuhause.home64.de" || len(b.Nets(ctx).Home) != 2 {
		t.Fatalf("Einstellungen: %q %v", b.Endpoint(ctx), b.Nets(ctx).Home)
	}
	bs, err := b.st.Server(ctx, srv.UID)
	if err != nil || bs.PrivateKey != fullSrv.PrivateKey || bs.PublicKey != fullSrv.PublicKey || bs.Port != fullSrv.Port || bs.Net4 != fullSrv.Net4 || bs.Net6 != fullSrv.Net6 || bs.Name != "Familie" {
		t.Fatalf("VPN-Server: %+v %v", bs, err)
	}
	bh, err := b.st.Device(ctx, handy.UID)
	if err != nil || bh.PrivateKey != fullHandy.PrivateKey || bh.PSK != fullHandy.PSK || bh.PublicKey != fullHandy.PublicKey || bh.Host != fullHandy.Host || bh.Access != AccessAll ||
		!bh.Expires.Equal(fullHandy.Expires) || bh.Way != WayDirect || bh.CloudPeer != "" || bh.Cloud4 != "" {
		t.Fatalf("Handy: %+v %v", bh, err)
	}
	br, _ := b.st.Device(ctx, router.UID)
	if br.PrivateKey != "" || br.PublicKey != ownPub || joinPrefixes(br.Nets) != "192.168.100.0/24" || br.Host != router.Host {
		t.Fatalf("Router: %+v", br)
	}
	if bg, _ := b.st.Device(ctx, gast.UID); bg.Enabled || bg.Access != AccessInet || bg.Server != srv2.UID {
		t.Fatalf("Gast: %+v", bg)
	}
	if confB, _, err := b.DeviceConfig(ctx, handy.UID); err != nil || confB != confA {
		t.Fatalf("Konfiguration des Handys weicht ab: %v\n%s\n---\n%s", err, confA, confB)
	}
	if st, _ := b.Status(ctx); len(st) != 2 || len(st[0].Devices) != 2 || !st[0].Running {
		t.Fatalf("Zustand nach dem Import: %+v", st)
	}
	engB.mu.Lock()
	applied := len(engB.states)
	engB.mu.Unlock()
	if applied != 2 {
		t.Fatalf("Kernel nach dem Import: %d VPN-Server", applied)
	}
	// zweimal dasselbe: nichts doppelt
	if n, err = b.Import(sealed, rawPw); err != nil || n != 5 {
		t.Fatalf("zweiter Import: %d %v", n, err)
	}
	if all, _ := b.st.Devices(ctx, ""); len(all) != 3 {
		t.Fatalf("Geraete nach zweitem Import: %d", len(all))
	}

	// --- ohne Passwort auf eine neue Node: neue Schluessel, ausser der Schluessel liegt ohnehin auf dem Geraet
	c, _ := testModule(t)
	if n, err = c.Import(ctx, rawPlain); err != nil || n != 5 {
		t.Fatalf("Import ohne Passwort: %d %v", n, err)
	}
	cs, _ := c.st.Server(ctx, srv.UID)
	ch, _ := c.st.Device(ctx, handy.UID)
	cr, _ := c.st.Device(ctx, router.UID)
	if cs.PublicKey == fullSrv.PublicKey || !ValidKey(cs.PrivateKey) || ch.PublicKey == fullHandy.PublicKey || !ValidKey(ch.PrivateKey) || ch.PSK == fullHandy.PSK ||
		cr.PublicKey != ownPub || cr.PrivateKey != "" || ch.Host != fullHandy.Host {
		t.Fatalf("ohne Passwort: Server %+v Handy %+v Router %+v", cs, ch, cr)
	}
	// falsches Passwort: nichts uebernehmen
	w, _ := testModule(t)
	if n, err = w.Import(module.WithSecretSealer(ctx, wrongSealer{}), rawPw); !errors.Is(err, errImportPassword) || n != 0 {
		t.Fatalf("falsches Passwort: %d %v", n, err)
	}
	if list, _ := w.st.Servers(ctx); len(list) != 0 {
		t.Fatal("trotz falschem Passwort uebernommen")
	}
	// ein Export mit Passwort ohne das Passwort: wie ohne Schluessel
	d, _ := testModule(t)
	if n, err = d.Import(ctx, rawPw); err != nil || n != 5 {
		t.Fatalf("Import ohne das Passwort: %d %v", n, err)
	}
	if ds, _ := d.st.Server(ctx, srv.UID); ds.PublicKey == fullSrv.PublicKey || strings.HasPrefix(ds.PrivateKey, "sealed:") {
		t.Fatalf("verschluesselter Wert uebernommen: %+v", ds)
	}

	// --- zurueck auf dieselbe Node, ohne Passwort: Schluessel, Weg und Cloud-Profil bleiben; Aenderungen kommen an
	changed := strings.Replace(plain, `"name":"Handy"`, `"name":"Handy neu"`, 1)
	if n, err = a.Import(ctx, json.RawMessage(changed)); err != nil || n != 5 {
		t.Fatalf("Import auf dieselbe Node: %d %v", n, err)
	}
	ah, _ := a.st.Device(ctx, handy.UID)
	as, _ := a.st.Server(ctx, srv.UID)
	if ah.Name != "Handy neu" || ah.PrivateKey != fullHandy.PrivateKey || ah.PSK != fullHandy.PSK || ah.Way != WayBoth || ah.CloudPeer == "" || as.PrivateKey != fullSrv.PrivateKey {
		t.Fatalf("dieselbe Node: %+v", ah)
	}

	// --- Konflikte: ein fremder VPN-Server auf demselben Port bzw. im selben Netz - ausgelassen, der Rest kommt an
	e, _ := testModule(t)
	other, _ := e.Suggest(ctx)
	other.Name = "Schon da" // gleicher Port 51820, gleiches Netz 10.8.0.0/24
	if _, err := e.SaveServer(ctx, other); err != nil {
		t.Fatal(err)
	}
	n, err = e.Import(sealed, rawPw)
	if err == nil || n != 2 || !strings.Contains(err.Error(), "VPN server Familie") || strings.Contains(err.Error(), "Gaeste") {
		t.Fatalf("Konflikt: %d %v", n, err)
	}
	if es, _ := e.st.Servers(ctx); len(es) != 2 {
		t.Fatalf("VPN-Server nach dem Konflikt: %d", len(es))
	}
	if _, err := e.Import(ctx, json.RawMessage(`{kaputt`)); err == nil {
		t.Fatal("kaputte Datei angenommen")
	}
	if n, err := e.Import(ctx, json.RawMessage(`{"version":1,"servers":[{"uid":"x","name":"","port":0,"net4":"1.2.3.0/24","net6":"fd00::/64"}]}`)); err == nil || n != 0 {
		t.Fatalf("ungueltiger VPN-Server: %d %v", n, err)
	}
}

// TestExportImportViaNode: derselbe Weg ueber den Export und Import der Node (POST /api/export, /api/import) mit dem
// echten Export-Passwort - von einer Node auf eine andere, die Konfiguration des Geraets bleibt dieselbe.
func TestExportImportViaNode(t *testing.T) {
	ctx := context.Background()
	a, _ := testModule(t)
	a.running = false
	wa := newWeb(t, a)
	if code, body := wa.json("PUT", "/api/vpn64/settings", `{"endpoint":"zuhause.home64.de"}`); code != 200 {
		t.Fatalf("Einstellungen: %d %s", code, body)
	}
	if code, body := wa.json("POST", "/api/vpn64/servers", `{"name":"Familie"}`); code != 201 {
		t.Fatalf("VPN-Server: %d %s", code, body)
	}
	servers, _ := a.st.Servers(ctx)
	if code, body := wa.json("POST", "/api/vpn64/servers/"+servers[0].UID+"/devices", `{"name":"Handy","access":"all"}`); code != 201 {
		t.Fatalf("Geraet: %d %s", code, body)
	}
	devs, _ := a.st.Devices(ctx, "")
	_, confA := wa.json("GET", "/api/vpn64/devices/"+devs[0].UID+"/config", "", "Accept", "text/plain")

	code, plain := wa.json("POST", "/api/export", `{}`)
	if code != 200 || !strings.Contains(plain, `"vpn64"`) || !strings.Contains(plain, `"name":"Familie"`) || strings.Contains(plain, `"psk"`) || strings.Contains(plain, devs[0].PSK) {
		t.Fatalf("Export ohne Passwort: %d %s", code, plain)
	}
	code, sealed := wa.json("POST", "/api/export", `{"secrets":"password","password":"sehr geheim 123"}`)
	if code != 200 || !strings.Contains(sealed, `"psk":"`) || strings.Contains(sealed, devs[0].PSK) || strings.Contains(sealed, devs[0].PrivateKey) || strings.Contains(sealed, servers[0].PrivateKey) {
		t.Fatalf("Export mit Passwort: %d", code)
	}

	b, _ := testModule(t)
	b.running = false
	wb := newWeb(t, b)
	// falsches Passwort: VPN64 uebernimmt nichts (und erzeugt nicht still neue Schluessel)
	if code, body := wb.json("POST", "/api/import", sealed, "X-Config-Password", "falsch falsch"); code != 200 || !strings.Contains(body, "wrong export password") {
		t.Fatalf("falsches Passwort: %d %s", code, body)
	}
	if list, _ := b.st.Servers(ctx); len(list) != 0 {
		t.Fatalf("trotz falschem Passwort uebernommen: %d VPN-Server", len(list))
	}
	code, body := wb.json("POST", "/api/import", sealed, "X-Config-Password", "sehr geheim 123")
	if code != 200 || strings.Contains(body, "vpn64:") {
		t.Fatalf("Import: %d %s", code, body)
	}
	bd, err := b.st.Device(ctx, devs[0].UID)
	if err != nil || bd.PSK != devs[0].PSK || bd.PrivateKey != devs[0].PrivateKey {
		t.Fatalf("Geraet nach dem Import: %+v %v", bd, err)
	}
	if _, confB := wb.json("GET", "/api/vpn64/devices/"+devs[0].UID+"/config", "", "Accept", "text/plain"); confB != confA || !strings.Contains(confB, "Endpoint = zuhause.home64.de:51820") {
		t.Fatalf("Konfiguration weicht ab:\n%s\n---\n%s", confA, confB)
	}
}
