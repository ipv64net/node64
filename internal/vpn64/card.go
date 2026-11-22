package vpn64

import (
	"context"

	"github.com/ipv64net/node64/internal/module"
)

// Card liefert die Dashboard-Karte (module.CardProvider): VPN-Server, Geraete, davon verbunden.
func (m *Module) Card(ctx context.Context) (*module.Card, error) {
	status, err := m.Status(ctx)
	if err != nil {
		return nil, err
	}
	c := &module.Card{TitleKey: "nav.vpn64", Icon: "bi-shield-shaded", Image: "vpn64.svg", Path: "/vpn64"}
	running, devices, connected := 0, 0, 0
	for _, s := range status {
		devices, connected = devices+len(s.Devices), connected+s.Connected
		if s.Running {
			running++
		}
		if s.Server.Enabled && !s.Running && c.Err == "" {
			c.Err = s.Server.Name
			if s.Error != "" {
				c.Err += ": " + s.Error
			}
		}
	}
	c.Stats = []module.CardStat{
		{LabelKey: "vpn64.card.servers", Value: int64(running)},
		{LabelKey: "vpn64.card.devices", Value: int64(devices)},
		{LabelKey: "vpn64.card.connected", Value: int64(connected)},
	}
	if connected > 0 {
		c.Stats[2].Class = "text-success"
	}
	return c, nil
}
