//go:build !linux

package vpn64

import (
	"context"
	"net/netip"
)

// routeDial: die Pruefung der Routen gibt es nur unter Linux.
func routeDial(context.Context, uint32, netip.AddrPort) error { return ErrUnsupported }
