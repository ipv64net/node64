package vpn64

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/secrets"
	"github.com/ipv64net/node64/internal/store"
)

func testStore(t *testing.T) (*Store, *store.Store) {
	t.Helper()
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	core, err := store.Open(context.Background(), filepath.Join(dir, "node64.db"), filepath.Join(dir, "backups"), log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { core.Close() })
	cm, _ := store.CoreMigrations()
	if err := core.Migrate(context.Background(), "core", cm); err != nil {
		t.Fatal(err)
	}
	if err := core.Migrate(context.Background(), Name, Migrations()); err != nil {
		t.Fatal(err)
	}
	box, err := secrets.New([]byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	return newStore(core, box), core
}

func newServer(name string, port int, net4, net6 string) Server {
	return Server{Name: name, Port: port, Net4: pfx(net4), Net6: pfx(net6), MTU: DefaultMTU, NAT: true, Local: true, Enabled: true, Access: AccessHome}
}

func TestStoreServers(t *testing.T) {
	st, core := testStore(t)
	ctx := context.Background()
	a, err := st.SaveServer(ctx, newServer("Familie", 51820, "10.8.0.0/24", "fd64:a1b2:c3d4::/64"))
	if err != nil {
		t.Fatal(err)
	}
	if a.UID == "" || a.Iface != 0 || !ValidKey(a.PrivateKey) || !ValidKey(a.PublicKey) || a.Created.IsZero() {
		t.Fatalf("angelegt: %+v", a)
	}
	// der private Schluessel liegt verschluesselt in der Datenbank
	var raw string
	if err := core.Reader().QueryRow(`SELECT private_key FROM vpn64_servers WHERE uid = ?`, a.UID).Scan(&raw); err != nil || raw == a.PrivateKey || raw == "" {
		t.Fatalf("Schluessel im Klartext gespeichert: %v", err)
	}
	b, err := st.SaveServer(ctx, newServer("Gäste", 51821, "10.9.0.0/24", "fd64:a1b2:c3d4:1::/64"))
	if err != nil || b.Iface != 1 || b.PublicKey == a.PublicKey {
		t.Fatalf("zweiter Server: %+v %v", b, err)
	}
	if _, err := st.SaveServer(ctx, newServer("Doppelt", 51820, "10.10.0.0/24", "fd64:a1b2:c3d4:2::/64")); !errors.Is(err, ErrPortUsed) {
		t.Fatalf("gleicher Port: %v", err)
	}
	if _, err := st.SaveServer(ctx, newServer("", 51822, "10.10.0.0/24", "fd64:a1b2:c3d4:2::/64")); !errors.Is(err, ErrName) {
		t.Fatalf("ohne Namen: %v", err)
	}
	// aendern: Netz und Port frei waehlbar, Schluessel und Schnittstelle bleiben
	ch := a
	ch.Name, ch.Net4, ch.Port, ch.MTU, ch.Enabled, ch.PrivateKey, ch.Iface = "Familie 2", pfx("10.20.0.0/22"), 51900, 1380, false, "", 9
	got, err := st.SaveServer(ctx, ch)
	if err != nil || got.Iface != 0 || got.PrivateKey != a.PrivateKey || got.PublicKey != a.PublicKey {
		t.Fatalf("geaendert: %+v %v", got, err)
	}
	read, err := st.Server(ctx, a.UID)
	if err != nil || read.Name != "Familie 2" || read.Net4.String() != "10.20.0.0/22" || read.Port != 51900 || read.MTU != 1380 || read.Enabled || read.PrivateKey != a.PrivateKey {
		t.Fatalf("gelesen: %+v %v", read, err)
	}
	if _, err := st.SaveServer(ctx, Server{UID: "gibtsnicht", Name: "x", Port: 1, Net4: pfx("10.30.0.0/24"), Net6: pfx("fd00::/64"), MTU: 1420, Access: AccessHome}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unbekannte UID: %v", err)
	}
	rot, err := st.RotateServerKey(ctx, a.UID)
	if err != nil || rot.PublicKey == a.PublicKey || !ValidKey(rot.PrivateKey) {
		t.Fatalf("neuer Schluessel: %v", err)
	}
	list, _ := st.Servers(ctx)
	if len(list) != 2 || list[0].UID != a.UID || list[1].UID != b.UID {
		t.Fatalf("Liste: %d", len(list))
	}
	// geloeschte Schnittstellen-Nummer wird wieder vergeben
	if err := st.DeleteServer(ctx, a.UID); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteServer(ctx, a.UID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("zweimal loeschen: %v", err)
	}
	c, _ := st.SaveServer(ctx, newServer("Neu", 51820, "10.8.0.0/24", "fd64:a1b2:c3d4::/64"))
	if c.Iface != 0 {
		t.Fatalf("Schnittstelle: %d", c.Iface)
	}
}

func TestStoreDevices(t *testing.T) {
	st, core := testStore(t)
	ctx := context.Background()
	srv, _ := st.SaveServer(ctx, newServer("Familie", 51820, "10.8.0.0/24", "fd64:a1b2:c3d4::/64"))
	d1, err := st.AddDevice(ctx, Device{Server: srv.UID, Name: " Handy ", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if d1.Host != 2 || d1.Name != "Handy" || d1.Access != AccessHome || !ValidKey(d1.PrivateKey) || !ValidKey(d1.PSK) || d1.PublicKey == srv.PublicKey {
		t.Fatalf("erstes Geraet: %+v", d1)
	}
	var rawKey, rawPSK string
	if err := core.Reader().QueryRow(`SELECT private_key, psk FROM vpn64_devices WHERE uid = ?`, d1.UID).Scan(&rawKey, &rawPSK); err != nil || rawKey == d1.PrivateKey || rawPSK == d1.PSK {
		t.Fatalf("Schluessel im Klartext gespeichert: %v", err)
	}
	d2, _ := st.AddDevice(ctx, Device{Server: srv.UID, Name: "Laptop", Access: AccessAll, Enabled: true})
	if d2.Host != 3 || d2.Access != AccessAll || d2.PSK == d1.PSK || d2.PublicKey == d1.PublicKey {
		t.Fatalf("zweites Geraet: %+v", d2)
	}
	// Schluessel bleibt auf dem Geraet: nur der oeffentliche wird gespeichert
	own, _ := NewPrivateKey()
	ownPub, _ := PublicKey(own)
	d3, err := st.AddDevice(ctx, Device{Server: srv.UID, Name: "Router", PublicKey: ownPub, PrivateKey: own, Enabled: true})
	if err != nil || d3.PrivateKey != "" || d3.PublicKey != ownPub || d3.Host != 4 {
		t.Fatalf("eigener Schluessel: %+v %v", d3, err)
	}
	if _, err := st.AddDevice(ctx, Device{Server: srv.UID, Name: "Doppelt", PublicKey: ownPub, Enabled: true}); !errors.Is(err, ErrDupKey) {
		t.Fatalf("gleicher Schluessel: %v", err)
	}
	if _, err := st.AddDevice(ctx, Device{Server: srv.UID, Name: "Server-Schluessel", PublicKey: srv.PublicKey, Enabled: true}); !errors.Is(err, ErrDupKey) {
		t.Fatalf("Schluessel des Servers: %v", err)
	}
	if _, err := st.AddDevice(ctx, Device{Server: "gibtsnicht", Name: "x"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unbekannter Server: %v", err)
	}
	if _, err := st.AddDevice(ctx, Device{Server: srv.UID, Name: ""}); !errors.Is(err, ErrName) {
		t.Fatalf("ohne Namen: %v", err)
	}
	// loeschen gibt die Adresse wieder frei
	if err := st.DeleteDevice(ctx, d1.UID); err != nil {
		t.Fatal(err)
	}
	d4, _ := st.AddDevice(ctx, Device{Server: srv.UID, Name: "Tablet", Enabled: true})
	if d4.Host != 2 {
		t.Fatalf("freie Adresse: %d", d4.Host)
	}
	// aendern laesst Adresse und Schluessel stehen
	exp := time.Date(2026, 12, 24, 18, 0, 0, 0, time.UTC)
	up, err := st.UpdateDevice(ctx, Device{UID: d2.UID, Name: "Laptop Büro", Access: AccessInet, Enabled: false, Expires: exp, Host: 99, PublicKey: "x"})
	if err != nil || up.Host != 3 || up.PublicKey != d2.PublicKey || up.Access != AccessInet || up.Enabled || !up.Expires.Equal(exp) {
		t.Fatalf("geaendert: %+v %v", up, err)
	}
	if _, err := st.UpdateDevice(ctx, Device{UID: d2.UID, Name: "x", Access: "falsch"}); !errors.Is(err, ErrAccess) {
		t.Fatalf("falscher Zugriff: %v", err)
	}
	rot, err := st.RotateDeviceKeys(ctx, d2.UID)
	if err != nil || rot.PublicKey == d2.PublicKey || rot.PSK == d2.PSK || rot.Host != 3 {
		t.Fatalf("neue Schluessel: %v", err)
	}
	list, _ := st.Devices(ctx, srv.UID)
	if len(list) != 3 || list[0].Host != 2 || list[1].Host != 3 || list[2].Host != 4 || list[1].PSK != rot.PSK {
		t.Fatalf("Liste: %+v", list)
	}
	// ein kleineres Netz muss die vorhandenen Geraete fassen
	small := srv
	small.Net4 = pfx("10.8.0.0/30")
	if _, err := st.SaveServer(ctx, small); !errors.Is(err, ErrNetSmall) {
		t.Fatalf("zu kleines Netz: %v", err)
	}
	// volles Netz
	tiny, _ := st.SaveServer(ctx, newServer("Klein", 51821, "10.9.0.0/30", "fd64:a1b2:c3d4:1::/64"))
	if _, err := st.AddDevice(ctx, Device{Server: tiny.UID, Name: "eins", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddDevice(ctx, Device{Server: tiny.UID, Name: "zwei", Enabled: true}); !errors.Is(err, ErrNetFull) {
		t.Fatalf("volles Netz: %v", err)
	}
	// Server loeschen nimmt seine Geraete mit
	if err := st.DeleteServer(ctx, srv.UID); err != nil {
		t.Fatal(err)
	}
	if rest, _ := st.Devices(ctx, ""); len(rest) != 1 || rest[0].Server != tiny.UID {
		t.Fatalf("uebrig: %+v", rest)
	}
	if _, err := st.Device(ctx, d2.UID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("geloeschtes Geraet: %v", err)
	}
}
