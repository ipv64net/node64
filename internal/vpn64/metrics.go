package vpn64

import (
	"context"

	"github.com/ipv64net/node64/internal/ipv64api"
	"github.com/ipv64net/node64/internal/metrics"
)

// Metrics: Kennzahlen fuer GET /api/metrics (Prometheus) - VPN-Server und Geraete aus dem Kernel, die Cloud-Verbindung,
// Routen und Auftraege. Vom CloudRouter kommt nur, was Node64 zuletzt ohnehin gelesen hat: Eine Abfrage von Prometheus
// loest nie einen Aufruf bei ipv64 aus. Die Zaehler je Geraet und Verbindung stammen aus WireGuard und beginnen neu,
// wenn der Peer neu entsteht; node64_vpn64_traffic_* ist die dauerhafte Gesamtsumme (traffic.go).
func (m *Module) Metrics(ctx context.Context, w *metrics.Writer) {
	status, err := m.Status(ctx)
	if err != nil {
		return
	}
	w.Gauge("node64_vpn64_ready", "Voraussetzungen fuer lokale VPN-Server erfuellt (Recht NET_ADMIN, WireGuard, Weiterleitung).", metrics.Bool(m.prereq().Ready()))
	m.mu.Lock()
	rulesErr := m.last.Rules
	m.mu.Unlock()
	w.Gauge("node64_vpn64_rules_ok", "Regeln (nftables) gesetzt (1) oder Fehler beim letzten Abgleich (0).", metrics.Bool(rulesErr == nil))
	total := m.TrafficTotal(ctx)
	w.Counter("node64_vpn64_traffic_receive_bytes_total", "Gesamtsumme der empfangenen Bytes ueber alle Tunnel dieser Node (dauerhaft).", float64(total.Rx))
	w.Counter("node64_vpn64_traffic_transmit_bytes_total", "Gesamtsumme der gesendeten Bytes ueber alle Tunnel dieser Node (dauerhaft).", float64(total.Tx))
	w.Gauge("node64_vpn64_servers", "Zahl der VPN-Server.", float64(len(status)))
	for _, st := range status {
		s := st.Server
		l := []string{"server", s.Name, "interface", st.IfName}
		w.Gauge("node64_vpn64_server_enabled", "VPN-Server eingeschaltet.", metrics.Bool(s.Enabled), l...)
		w.Gauge("node64_vpn64_server_up", "Schnittstelle des VPN-Servers steht.", metrics.Bool(st.Running && st.Error == ""), l...)
		w.Gauge("node64_vpn64_server_port", "UDP-Port des VPN-Servers.", float64(s.Port), l...)
		w.Gauge("node64_vpn64_server_devices", "Geraete am VPN-Server.", float64(len(st.Devices)), l...)
		direct := 0
		for _, d := range st.Devices {
			dl := []string{"server", s.Name, "device", d.Device.Name}
			if d.Direct {
				direct++
			}
			w.Gauge("node64_vpn64_device_enabled", "Geraet eingeschaltet und nicht abgelaufen.", metrics.Bool(d.Device.Enabled && !d.Expired), dl...)
			w.Gauge("node64_vpn64_device_connected", "Geraet verbunden - direkt am VPN-Server oder ueber den CloudRouter.", metrics.Bool(d.Connected), dl...)
			w.Gauge("node64_vpn64_device_direct", "Geraet direkt am VPN-Server verbunden.", metrics.Bool(d.Direct), dl...)
			w.Counter("node64_vpn64_device_receive_bytes_total", "Vom Geraet empfangene Bytes (direkter Weg).", float64(d.Stat.Rx), dl...)
			w.Counter("node64_vpn64_device_transmit_bytes_total", "Zum Geraet gesendete Bytes (direkter Weg).", float64(d.Stat.Tx), dl...)
			if !d.Stat.LastHandshake.IsZero() {
				w.Gauge("node64_vpn64_device_last_handshake_seconds", "Letzter Handshake des Geraets am VPN-Server (Unix-Zeit).", float64(d.Stat.LastHandshake.Unix()), dl...)
			}
			if c := d.Cloud; c != nil {
				w.Gauge("node64_vpn64_device_cloud_connected", "Cloud-Profil des Geraets ueber den CloudRouter verbunden.", metrics.Bool(c.Connected), dl...)
			}
		}
		w.Gauge("node64_vpn64_server_connected", "Direkt verbundene Geraete am VPN-Server.", float64(direct), l...)
	}

	// Client-Verbindungen dieser Node zu anderen WireGuard-Servern (Reiter VPN-Client)
	if clients, err := m.Clients(ctx); err == nil {
		w.Gauge("node64_vpn64_clients", "Zahl der Client-Verbindungen.", float64(len(clients)))
		for _, c := range clients {
			cl := []string{"client", c.Name, "interface", c.IfName}
			w.Gauge("node64_vpn64_client_enabled", "Client-Verbindung eingeschaltet.", metrics.Bool(c.Enabled), cl...)
			w.Gauge("node64_vpn64_client_connected", "Client-Verbindung verbunden (Handshake aktuell).", metrics.Bool(c.Connected), cl...)
			w.Counter("node64_vpn64_client_receive_bytes_total", "Ueber die Client-Verbindung empfangene Bytes.", float64(c.Rx), cl...)
			w.Counter("node64_vpn64_client_transmit_bytes_total", "Ueber die Client-Verbindung gesendete Bytes.", float64(c.Tx), cl...)
			if !c.Last.IsZero() {
				w.Gauge("node64_vpn64_client_last_handshake_seconds", "Letzter Handshake der Client-Verbindung (Unix-Zeit).", float64(c.Last.Unix()), cl...)
			}
			routed := 0
			for _, n := range c.Nets {
				if n.State == "on" {
					routed++
				}
			}
			w.Gauge("node64_vpn64_client_networks", "Netze, die die Node in die Client-Verbindung schickt.", float64(routed), cl...)
		}
	}

	// Cloud-Verbindung dieser Node zum CloudRouter64
	up, ok, err := m.Uplink(ctx)
	w.Gauge("node64_vpn64_uplink_configured", "Cloud-Verbindung zum CloudRouter64 eingerichtet.", metrics.Bool(err == nil && ok))
	if err == nil && ok {
		w.Gauge("node64_vpn64_uplink_up", "Schnittstelle der Cloud-Verbindung steht.", metrics.Bool(up.Running && up.Error == ""))
		w.Gauge("node64_vpn64_uplink_connected", "Cloud-Verbindung verbunden (Handshake aktuell).", metrics.Bool(up.Connected))
		w.Gauge("node64_vpn64_uplink_lost", "CloudRouter, Gateway oder Peer der Cloud-Verbindung gibt es bei ipv64 nicht mehr.", metrics.Bool(up.Lost))
		w.Counter("node64_vpn64_uplink_receive_bytes_total", "Ueber die Cloud-Verbindung empfangene Bytes.", float64(up.Stat.Rx))
		w.Counter("node64_vpn64_uplink_transmit_bytes_total", "Ueber die Cloud-Verbindung gesendete Bytes.", float64(up.Stat.Tx))
		if !up.Stat.LastHandshake.IsZero() {
			w.Gauge("node64_vpn64_uplink_last_handshake_seconds", "Letzter Handshake der Cloud-Verbindung (Unix-Zeit).", float64(up.Stat.LastHandshake.Unix()))
		}
		w.Gauge("node64_vpn64_uplink_announced_networks", "Netze, die diese Node am CloudRouter meldet.", float64(len(up.Routes)))
		w.Gauge("node64_vpn64_uplink_missing_networks", "Netze, die gemeldet sein sollen, am CloudRouter aber (noch) fehlen.", float64(len(up.Missing)))
		w.Gauge("node64_vpn64_uplink_accepted_networks", "Netze, die diese Node in die Cloud-Verbindung schickt (AllowedIPs).", float64(len(up.Conf.Allowed)))
	}

	// Routing-Tabelle dieser Node (Reiter Routing), je Art und Zustand
	if rows, err := m.RoutingTable(ctx); err == nil {
		type key struct{ kind, state string }
		counts := map[key]int{}
		var order []key
		for _, r := range rows {
			k := key{r.Kind, r.State}
			if counts[k] == 0 {
				order = append(order, k)
			}
			counts[k]++
		}
		for _, k := range order {
			w.Gauge("node64_vpn64_routes", "Routen der Routing-Tabelle je Art und Zustand.", float64(counts[k]), "kind", k.kind, "state", k.state)
		}
	}

	// Auftraege am CloudRouter
	if jobs, err := m.Jobs(ctx); err == nil {
		n := map[string]int{}
		for _, j := range jobs {
			n[j.State]++
		}
		for _, s := range []string{JobQueued, JobRunning, JobFailed} {
			w.Gauge("node64_vpn64_jobs", "Auftraege am CloudRouter je Zustand (wartend, laufend, gescheitert).", float64(n[s]), "state", s)
		}
	}

	// CloudRouter64: nur der zuletzt gelesene Stand
	cs := m.cloudCached()
	w.Gauge("node64_vpn64_cloud_linked", "ipv64-Key hinterlegt und CloudRouter64 zuletzt ohne Fehler gelesen.", metrics.Bool(cs != nil && cs.Linked && cs.Err == ""))
	if cs == nil || !cs.Linked {
		return
	}
	if !cs.At.IsZero() {
		w.Gauge("node64_vpn64_cloud_read_seconds", "Stand des CloudRouter64 zuletzt gelesen (Unix-Zeit).", float64(cs.At.Unix()))
	}
	w.Gauge("node64_vpn64_cloud_routers", "CloudRouter im Konto.", float64(len(cs.Routers)))
	for _, r := range cs.Routers {
		w.Gauge("node64_vpn64_cloud_router_traffic_limited", "Traffic-Kontingent des CloudRouters aufgebraucht (gedrosselt).", metrics.Bool(r.Throttled), "router", r.Name)
		for _, g := range r.Gateways {
			gl := []string{"router", r.Name, "gateway", g.Name}
			gwUp := g.State == ipv64api.CRReady && !g.Disabled
			w.Gauge("node64_vpn64_cloud_gateway_ready", "VPN Gateway bereit (nicht gestoppt, keine Aenderung unterwegs).", metrics.Bool(gwUp), gl...)
			w.Gauge("node64_vpn64_cloud_gateway_peers", "Peers am VPN Gateway.", float64(len(g.Peers)), gl...)
			w.Counter("node64_vpn64_cloud_gateway_in_bytes_total", "Verkehr des VPN Gateways laut CloudRouter, eingehend.", g.Traffic.In, gl...)
			w.Counter("node64_vpn64_cloud_gateway_out_bytes_total", "Verkehr des VPN Gateways laut CloudRouter, ausgehend.", g.Traffic.Out, gl...)
			for _, p := range g.Peers {
				pl := []string{"router", r.Name, "gateway", g.Name, "peer", p.Name}
				w.Gauge("node64_vpn64_cloud_peer_connected", "Peer am VPN Gateway verbunden (Handshake laut CloudRouter aktuell).", metrics.Bool(toPeerView(p, gwUp).Connected), pl...)
				w.Counter("node64_vpn64_cloud_peer_in_bytes_total", "Verkehr des Peers laut CloudRouter, eingehend (vom Peer).", p.Traffic.In, pl...)
				w.Counter("node64_vpn64_cloud_peer_out_bytes_total", "Verkehr des Peers laut CloudRouter, ausgehend (zum Peer).", p.Traffic.Out, pl...)
			}
		}
	}
	a := cs.Account
	w.Gauge("node64_vpn64_cloud_traffic_used_gb", "Verbrauchter Traffic des Kontos am CloudRouter64 in GB.", a.TrafficUsedGB)
	if a.TrafficLimitGB > 0 {
		w.Gauge("node64_vpn64_cloud_traffic_limit_gb", "Traffic-Kontingent des Kontos in GB.", float64(a.TrafficLimitGB))
	}
}
