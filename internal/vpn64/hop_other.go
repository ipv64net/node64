//go:build !linux

package vpn64

import "net/netip"

func kernelHop(netip.Prefix) (netip.Addr, bool) { return netip.Addr{}, false }
