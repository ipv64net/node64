package vpn64

import (
	"context"
	"time"

	"github.com/ipv64net/node64/internal/module"
)

// navEvery: so lange gilt der Zustandspunkt im Menue, bevor die Zaehler im Kernel wieder gelesen werden.
const navEvery = 5 * time.Second

// NavState: gruener Punkt neben "VPN64" im Menue (module.NavStateProvider), sobald an dieser Node etwas verbunden ist -
// ein Geraet mit direktem Weg, eine Client-Verbindung oder die Cloud-Verbindung; sonst keiner. Geraete, die nur am
// CloudRouter haengen, zaehlen nicht.
func (m *Module) NavState() string {
	m.navMu.Lock()
	defer m.navMu.Unlock()
	if now := m.now(); m.navAt.IsZero() || now.Before(m.navAt) || now.Sub(m.navAt) >= navEvery {
		m.navAt, m.navOn = now, m.anyConnected(context.Background(), now)
	}
	if m.navOn {
		return module.NavOn
	}
	return ""
}

func (m *Module) anyConnected(ctx context.Context, now time.Time) bool {
	stats, err := m.stats(ctx)
	if err != nil {
		return false
	}
	for _, peers := range stats {
		for _, p := range peers {
			if p.Connected(now) {
				return true
			}
		}
	}
	return false
}

// Card liefert die Dashboard-Karte (module.CardProvider): VPN-Server, Geraete, davon verbunden, VPN-Client,
// Cloud-Verbindung, CloudRouter mit ihrem Verkehr und die Gesamtsumme des Verkehrs dieser Node.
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
	if clients, err := m.Clients(ctx); err != nil {
		return nil, err
	} else if len(clients) > 0 {
		st := module.CardStat{LabelKey: "vpn64.card.clients", Max: int64(len(clients))}
		for _, cl := range clients {
			if cl.Connected {
				st.Value++
				st.Class = "text-success"
			}
		}
		c.Stats = append(c.Stats, st)
	}
	cloud, err := m.cloudStats(ctx)
	if err != nil {
		return nil, err
	}
	total := m.TrafficTotal(ctx)
	c.Stats = append(append(c.Stats, cloud...),
		module.CardStat{LabelKey: "vpn64.stats.total_rx", Value: total.Rx, Bytes: true},
		module.CardStat{LabelKey: "vpn64.stats.total_tx", Value: total.Tx, Bytes: true})
	return c, nil
}

// cloudStats: die Zeilen zum CloudRouter64 - ob diese Node verbunden ist, wie viele CloudRouter das Konto hat und deren
// Verkehr mit der Grenze der Account-Klasse (wie im Reiter CloudRouter64). Wartet nie auf ipv64; ohne ipv64-Key und ohne
// Cloud-Verbindung leer.
func (m *Module) cloudStats(ctx context.Context) ([]module.CardStat, error) {
	up, has, err := m.Uplink(ctx)
	if err != nil {
		return nil, err
	}
	if key, _ := m.cloudKey(ctx); key == "" && !has {
		return nil, nil
	}
	st := module.CardStat{LabelKey: "vpn64.card.uplink", TextKey: "vpn64.card.uplink_off", Title: up.Error}
	switch {
	case up.Connected:
		st.TextKey, st.Class = "vpn64.card.uplink_on", "text-success"
	case has:
		st.Class = "text-danger"
	}
	out := []module.CardStat{st}
	cs := m.CloudPeek(ctx)
	if cs == nil || (cs.Err != "" && len(cs.Routers) == 0) { // noch nicht gelesen bzw. nicht lesbar: keine falsche 0
		return append(out, module.CardStat{LabelKey: "vpn64.card.routers", Text: "–"}), nil
	}
	out = append(out, module.CardStat{LabelKey: "vpn64.card.routers", Value: int64(len(cs.Routers))})
	a := cs.Account
	if len(cs.Routers) == 0 && a.TrafficUsedGB == 0 {
		return out, nil
	}
	const gb = 1 << 30
	tr := module.CardStat{LabelKey: "vpn64.card.traffic", Value: int64(a.TrafficUsedGB * gb), Bytes: true}
	if a.TrafficLimitGB > 0 {
		pct := a.TrafficUsedGB * 100 / a.TrafficLimitGB
		tr.Max, tr.Bar, tr.BarPct, tr.BarClass = int64(a.TrafficLimitGB*gb), true, module.BarWidth(pct, a.TrafficUsedGB > 0), module.BarClassOf(pct, false)
		if a.Throttled {
			tr.BarClass = "bg-danger"
		}
	}
	return append(out, tr), nil
}
