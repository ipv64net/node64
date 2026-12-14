package vpn64

import (
	"context"
	"crypto/rand"
	"database/sql"
	"embed"
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/ipv64net/node64/internal/secrets"
	"github.com/ipv64net/node64/internal/store"
)

//go:embed migrations
var migrationFS embed.FS

// Migrations liefert die eingebetteten Migrationen des Moduls (Scope Name).
func Migrations() []store.Migration {
	ms, err := store.ReadMigrations(migrationFS, "migrations")
	if err != nil {
		panic(err)
	}
	return ms
}

// Fehler der Datenhaltung.
var (
	ErrNotFound = errors.New("vpn64: not found")
	ErrPortUsed = errors.New("vpn64: port already used by another vpn server")
	ErrDupKey   = errors.New("vpn64: public key already used by another device")
	ErrNetSmall = errors.New("vpn64: network too small for the existing devices")
)

// Store haelt VPN-Server und Geraete. Schluessel werden beim Schreiben verschluesselt und beim Lesen entschluesselt.
type Store struct {
	core *store.Store
	box  *secrets.Box
	now  func() time.Time
}

func newStore(core *store.Store, box *secrets.Box) *Store {
	return &Store{core: core, box: box, now: time.Now}
}

func newUID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func toUnix(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

func fromUnix(v int64) time.Time {
	if v == 0 {
		return time.Time{}
	}
	return time.Unix(v, 0).UTC()
}

// seal und open: Geheimnisse ueber die Box (ohne Box, nur in Tests, im Klartext).
func (s *Store) seal(v string) string {
	if s.box == nil || v == "" {
		return v
	}
	return s.box.Encrypt(v)
}

func (s *Store) open(v string) (string, error) {
	if s.box == nil || v == "" {
		return v, nil
	}
	return s.box.Decrypt(v)
}

const serverCols = `uid, name, iface, port, net4, net6, mtu, nat, local, enabled, endpoint, dns, access, private_key, public_key, created, updated`

func (s *Store) scanServer(sc interface{ Scan(...any) error }) (Server, error) {
	var x Server
	var net4, net6, priv string
	var nat, local, enabled int
	var created, updated int64
	if err := sc.Scan(&x.UID, &x.Name, &x.Iface, &x.Port, &net4, &net6, &x.MTU, &nat, &local, &enabled, &x.Endpoint, &x.DNS, &x.Access, &priv, &x.PublicKey, &created, &updated); err != nil {
		return x, err
	}
	x.Net4, _ = netip.ParsePrefix(net4)
	x.Net6, _ = netip.ParsePrefix(net6)
	x.NAT, x.Local, x.Enabled = nat == 1, local == 1, enabled == 1
	x.Created, x.Updated = fromUnix(created), fromUnix(updated)
	var err error
	x.PrivateKey, err = s.open(priv)
	return x, err
}

// Servers liefert alle VPN-Server in der Reihenfolge ihrer Schnittstellen.
func (s *Store) Servers(ctx context.Context) ([]Server, error) {
	rows, err := s.core.Reader().QueryContext(ctx, `SELECT `+serverCols+` FROM vpn64_servers ORDER BY iface`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Server
	for rows.Next() {
		x, err := s.scanServer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// Server liefert einen VPN-Server (ErrNotFound, wenn es ihn nicht gibt).
func (s *Store) Server(ctx context.Context, uid string) (Server, error) {
	x, err := s.scanServer(s.core.Reader().QueryRowContext(ctx, `SELECT `+serverCols+` FROM vpn64_servers WHERE uid = ?`, uid))
	if errors.Is(err, sql.ErrNoRows) {
		return x, ErrNotFound
	}
	return x, err
}

// SaveServer legt einen VPN-Server an (UID leer: mit neuem Schluesselpaar und der naechsten freien Schnittstelle)
// oder aendert ihn (Schluessel und Schnittstelle bleiben). Geprueft werden die Angaben und der Port; ob sich die
// Netze mit anderen ueberschneiden, prueft der Aufrufer (CheckOverlap), weil nur er alle Netze der Node kennt.
func (s *Store) SaveServer(ctx context.Context, x Server) (Server, error) {
	x.Name, x.Endpoint, x.DNS = strings.TrimSpace(x.Name), strings.TrimSpace(x.Endpoint), strings.TrimSpace(x.DNS)
	if err := ValidateServer(x); err != nil {
		return x, err
	}
	all, err := s.Servers(ctx)
	if err != nil {
		return x, err
	}
	var ifaces []int
	var old *Server
	for i, o := range all {
		if o.UID == x.UID && x.UID != "" {
			old = &all[i]
			continue
		}
		if o.Port == x.Port {
			return x, ErrPortUsed
		}
		ifaces = append(ifaces, o.Iface)
	}
	now := s.now().UTC().Truncate(time.Second)
	if x.UID == "" {
		priv, err := NewPrivateKey()
		if err != nil {
			return x, err
		}
		pub, err := PublicKey(priv)
		if err != nil {
			return x, err
		}
		x.UID, x.Iface, x.PrivateKey, x.PublicKey, x.Created, x.Updated = newUID(), NextIface(ifaces), priv, pub, now, now
		_, err = s.core.Writer().ExecContext(ctx, `INSERT INTO vpn64_servers (`+serverCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			x.UID, x.Name, x.Iface, x.Port, x.Net4.String(), x.Net6.String(), x.MTU, b2i(x.NAT), b2i(x.Local), b2i(x.Enabled), x.Endpoint, x.DNS, x.Access,
			s.seal(x.PrivateKey), x.PublicKey, toUnix(x.Created), toUnix(x.Updated))
		return x, err
	}
	if old == nil {
		return x, ErrNotFound
	}
	devs, err := s.Devices(ctx, x.UID)
	if err != nil {
		return x, err
	}
	for _, d := range devs { // ein kleineres Netz muss alle vorhandenen Geraete noch fassen
		if d.Host > x.MaxHost() {
			return x, ErrNetSmall
		}
	}
	x.Iface, x.PrivateKey, x.PublicKey, x.Created, x.Updated = old.Iface, old.PrivateKey, old.PublicKey, old.Created, now
	_, err = s.core.Writer().ExecContext(ctx, `UPDATE vpn64_servers SET name = ?, port = ?, net4 = ?, net6 = ?, mtu = ?, nat = ?, local = ?, enabled = ?, endpoint = ?,
		dns = ?, access = ?, updated = ? WHERE uid = ?`,
		x.Name, x.Port, x.Net4.String(), x.Net6.String(), x.MTU, b2i(x.NAT), b2i(x.Local), b2i(x.Enabled), x.Endpoint, x.DNS, x.Access, toUnix(x.Updated), x.UID)
	return x, err
}

// RotateServerKey gibt dem VPN-Server ein neues Schluesselpaar (alle Geraete brauchen danach eine neue Konfiguration).
func (s *Store) RotateServerKey(ctx context.Context, uid string) (Server, error) {
	x, err := s.Server(ctx, uid)
	if err != nil {
		return x, err
	}
	if x.PrivateKey, err = NewPrivateKey(); err != nil {
		return x, err
	}
	if x.PublicKey, err = PublicKey(x.PrivateKey); err != nil {
		return x, err
	}
	x.Updated = s.now().UTC().Truncate(time.Second)
	_, err = s.core.Writer().ExecContext(ctx, `UPDATE vpn64_servers SET private_key = ?, public_key = ?, updated = ? WHERE uid = ?`, s.seal(x.PrivateKey), x.PublicKey, toUnix(x.Updated), uid)
	return x, err
}

// DeleteServer entfernt einen VPN-Server mit allen seinen Geraeten.
func (s *Store) DeleteServer(ctx context.Context, uid string) error {
	tx, err := s.core.Writer().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // nach Commit ohne Wirkung
	if _, err := tx.ExecContext(ctx, `DELETE FROM vpn64_devices WHERE server = ?`, uid); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM vpn64_servers WHERE uid = ?`, uid)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}

const deviceCols = `uid, server, name, host, access, private_key, public_key, psk, enabled, expires, created, updated, way, cloud_peer, cloud4, cloud6,
	kind, nets, sync_hash, pending, synced`

func (s *Store) scanDevice(sc interface{ Scan(...any) error }) (Device, error) {
	var d Device
	var priv, psk, nets string
	var enabled, pending int
	var expires, created, updated, synced int64
	if err := sc.Scan(&d.UID, &d.Server, &d.Name, &d.Host, &d.Access, &priv, &d.PublicKey, &psk, &enabled, &expires, &created, &updated, &d.Way, &d.CloudPeer, &d.Cloud4, &d.Cloud6,
		&d.Kind, &nets, &d.SyncHash, &pending, &synced); err != nil {
		return d, err
	}
	d.Enabled, d.Expires, d.Created, d.Updated = enabled == 1, fromUnix(expires), fromUnix(created), fromUnix(updated)
	d.Nets, d.Pending, d.Synced = prefixList(nets), pending == 1, fromUnix(synced)
	var err error
	if d.PrivateKey, err = s.open(priv); err != nil {
		return d, err
	}
	d.PSK, err = s.open(psk)
	return d, err
}

// Devices liefert die Geraete eines VPN-Servers (server leer: alle), nach Adresse sortiert.
func (s *Store) Devices(ctx context.Context, server string) ([]Device, error) {
	q, args := `SELECT `+deviceCols+` FROM vpn64_devices`, []any{}
	if server != "" {
		q, args = q+` WHERE server = ?`, append(args, server)
	}
	rows, err := s.core.Reader().QueryContext(ctx, q+` ORDER BY server, host`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		d, err := s.scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// Device liefert ein Geraet (ErrNotFound, wenn es das nicht gibt).
func (s *Store) Device(ctx context.Context, uid string) (Device, error) {
	d, err := s.scanDevice(s.core.Reader().QueryRowContext(ctx, `SELECT `+deviceCols+` FROM vpn64_devices WHERE uid = ?`, uid))
	if errors.Is(err, sql.ErrNoRows) {
		return d, ErrNotFound
	}
	return d, err
}

// AddDevice legt ein Geraet an: naechste freie Adresse, eigener Preshared Key und - wenn kein oeffentlicher Schluessel
// mitgegeben ist - ein eigenes Schluesselpaar. Mit oeffentlichem Schluessel bleibt der private auf dem Geraet.
func (s *Store) AddDevice(ctx context.Context, d Device) (Device, error) {
	srv, err := s.Server(ctx, d.Server)
	if err != nil {
		return d, err
	}
	list, err := s.Devices(ctx, d.Server)
	if err != nil {
		return d, err
	}
	used := make([]int, 0, len(list))
	for _, o := range list {
		used = append(used, o.Host)
	}
	if d.Host, err = NextHost(srv, used); err != nil {
		return d, err
	}
	d.Name = strings.TrimSpace(d.Name)
	if d.Way == "" {
		d.Way = WayDirect
	}
	if d.Kind == "" {
		d.Kind = KindDevice
	}
	d.CloudPeer, d.Cloud4, d.Cloud6 = "", "", ""
	if d.Access == "" {
		d.Access = srv.Access
	}
	if d.PublicKey == "" {
		if d.PrivateKey, err = NewPrivateKey(); err != nil {
			return d, err
		}
		if d.PublicKey, err = PublicKey(d.PrivateKey); err != nil {
			return d, err
		}
	} else {
		d.PrivateKey = ""
	}
	if d.PSK, err = NewPSK(); err != nil {
		return d, err
	}
	now := s.now().UTC().Truncate(time.Second)
	d.UID, d.Created, d.Updated = newUID(), now, now
	if err := ValidateDevice(srv, d); err != nil {
		return d, err
	}
	if err := s.keyFree(ctx, d.PublicKey, ""); err != nil {
		return d, err
	}
	_, err = s.core.Writer().ExecContext(ctx, `INSERT INTO vpn64_devices (`+deviceCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		d.UID, d.Server, d.Name, d.Host, d.Access, s.seal(d.PrivateKey), d.PublicKey, s.seal(d.PSK), b2i(d.Enabled), toUnix(d.Expires), toUnix(d.Created), toUnix(d.Updated),
		d.Way, "", "", "", d.Kind, joinPrefixes(d.Nets), d.SyncHash, b2i(d.Pending), 0)
	return d, err
}

// keyFree: der oeffentliche Schluessel gehoert keinem anderen Geraet und keinem VPN-Server.
func (s *Store) keyFree(ctx context.Context, pub, self string) error {
	var n int
	if err := s.core.Reader().QueryRowContext(ctx, `SELECT (SELECT count(*) FROM vpn64_devices WHERE public_key = ? AND uid != ?) + (SELECT count(*) FROM vpn64_servers WHERE public_key = ?)`,
		pub, self, pub).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return ErrDupKey
	}
	return nil
}

// UpdateDevice aendert Name, Zugriff, Weg, an/aus und Ablauf eines Geraets (Adresse und Schluessel bleiben).
func (s *Store) UpdateDevice(ctx context.Context, d Device) (Device, error) {
	old, err := s.Device(ctx, d.UID)
	if err != nil {
		return d, err
	}
	srv, err := s.Server(ctx, old.Server)
	if err != nil {
		return d, err
	}
	old.Name, old.Access, old.Enabled, old.Expires = strings.TrimSpace(d.Name), d.Access, d.Enabled, d.Expires
	if d.Way != "" {
		old.Way = d.Way
	}
	old.Updated = s.now().UTC().Truncate(time.Second)
	if err := ValidateDevice(srv, old); err != nil {
		return old, err
	}
	_, err = s.core.Writer().ExecContext(ctx, `UPDATE vpn64_devices SET name = ?, access = ?, way = ?, enabled = ?, expires = ?, updated = ? WHERE uid = ?`,
		old.Name, old.Access, old.Way, b2i(old.Enabled), toUnix(old.Expires), toUnix(old.Updated), old.UID)
	return old, err
}

// SetDeviceCloud merkt am Geraet seinen Peer am Cloud Router samt Adressen (peer leer = keiner mehr). way setzt
// dabei den Weg neu (leer = bleibt) - z. B. zurueck auf "direct", wenn die Cloud-Verbindung getrennt wird.
func (s *Store) SetDeviceCloud(ctx context.Context, uid, peer, addr4, addr6, way string) error {
	q, args := `UPDATE vpn64_devices SET cloud_peer = ?, cloud4 = ?, cloud6 = ?`, []any{peer, addr4, addr6}
	if way != "" {
		q, args = q+`, way = ?`, append(args, way)
	}
	res, err := s.core.Writer().ExecContext(ctx, q+` WHERE uid = ?`, append(args, uid)...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// RotateDeviceKeys gibt dem Geraet ein neues Schluesselpaar und einen neuen Preshared Key (neuer QR-Code noetig).
func (s *Store) RotateDeviceKeys(ctx context.Context, uid string) (Device, error) {
	d, err := s.Device(ctx, uid)
	if err != nil {
		return d, err
	}
	if d.PrivateKey, err = NewPrivateKey(); err != nil {
		return d, err
	}
	if d.PublicKey, err = PublicKey(d.PrivateKey); err != nil {
		return d, err
	}
	if d.PSK, err = NewPSK(); err != nil {
		return d, err
	}
	d.Updated = s.now().UTC().Truncate(time.Second)
	_, err = s.core.Writer().ExecContext(ctx, `UPDATE vpn64_devices SET private_key = ?, public_key = ?, psk = ?, updated = ? WHERE uid = ?`,
		s.seal(d.PrivateKey), d.PublicKey, s.seal(d.PSK), toUnix(d.Updated), uid)
	return d, err
}

// DeleteDevice entfernt ein Geraet.
func (s *Store) DeleteDevice(ctx context.Context, uid string) error {
	res, err := s.core.Writer().ExecContext(ctx, `DELETE FROM vpn64_devices WHERE uid = ?`, uid)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
