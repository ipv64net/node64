//go:build linux

package vpn64

import (
	"context"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

// routeDial versucht eine TCP-Verbindung zu dst; mark != 0 setzt die Marke am Socket (braucht NET_ADMIN), an der die
// Regel der Probe das Paket erkennt. nil bzw. "abgelehnt" heisst: die Gegenstelle hat geantwortet.
func routeDial(ctx context.Context, mark uint32, dst netip.AddrPort) error {
	d := net.Dialer{}
	if mark != 0 {
		d.Control = func(_, _ string, rc syscall.RawConn) error {
			var serr error
			if err := rc.Control(func(fd uintptr) { serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark)) }); err != nil {
				return err
			}
			return serr
		}
	}
	c, err := d.DialContext(ctx, "tcp4", dst.String())
	if c != nil {
		_ = c.Close()
	}
	return err
}
