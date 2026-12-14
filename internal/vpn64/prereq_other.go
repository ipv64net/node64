//go:build !linux

package vpn64

// checkPrereq: lokale VPN-Server gibt es nur unter Linux (WireGuard im Kernel).
func checkPrereq() Prereq { return Prereq{} }
