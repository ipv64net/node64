//go:build linux

package vpn64

import (
	"os"
	"strings"

	"github.com/ipv64net/node64/internal/dns64/localnet"
)

func readTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// checkPrereq liest, was die Umgebung kann (nur lesen).
func checkPrereq() Prereq {
	status, _ := os.ReadFile("/proc/self/status")
	_, err := os.Stat("/sys/module/wireguard")
	return buildPrereq(hasCap(string(status), capNetAdmin), readTrim("/proc/sys/kernel/osrelease"), err == nil,
		readTrim("/proc/sys/net/ipv4/ip_forward") == "1", readTrim("/proc/sys/net/ipv6/conf/all/forwarding") == "1", localnet.Bridge(),
		readTrim("/proc/sys/net/ipv6/conf/all/disable_ipv6") == "1")
}
