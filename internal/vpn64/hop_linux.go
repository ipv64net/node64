package vpn64

import (
	"net/netip"

	"github.com/vishvananda/netlink"
)

// kernelHop fragt den Kernel, ueber welche Adresse die Node ein Netz erreicht (ungueltig = es liegt an). ok = false: der
// Kernel kennt keinen Weg.
func kernelHop(p netip.Prefix) (hop netip.Addr, ok bool) {
	routes, err := netlink.RouteGet(p.Masked().Addr().Next().AsSlice())
	if err != nil || len(routes) == 0 {
		return hop, false
	}
	if a, has := netip.AddrFromSlice(routes[0].Gw); has {
		hop = a.Unmap()
	}
	return hop, true
}
