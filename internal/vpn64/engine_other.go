//go:build !linux

package vpn64

import "log/slog"

// noEngine: ausserhalb von Linux gibt es keine lokalen VPN-Server.
type noEngine struct{}

func newEngine(*slog.Logger) Engine { return noEngine{} }

func (noEngine) Apply(states []ServerState, up *Uplink, rules []Rule) ApplyResult {
	res := ApplyResult{Servers: map[string]error{}}
	if up != nil {
		res.Uplink = ErrUnsupported
	}
	for _, st := range states {
		res.Servers[st.Server.UID] = ErrUnsupported
	}
	return res
}

func (noEngine) Stats() (map[string]map[string]PeerStat, error) { return nil, ErrUnsupported }

func (noEngine) Remove() error { return nil }

// detectHostNets: ohne Linux unbekannt.
func detectHostNets() HostNets { return HostNets{} }
