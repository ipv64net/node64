package mcp

import (
	"net/url"
	"strings"
)

// VPN64: VPN-Server und Geraete, Routing, CloudRouter64 (nur lesen). Private Schluessel und Preshared Keys liefert die
// API in diesen Antworten nie; die Konfiguration eines Geraets (GET /api/vpn64/devices/{uid}/config) ruft kein
// Werkzeug auf. Oeffentliche Schluessel bleiben weg - die KI braucht sie nicht. Namen von Peers und Gateways stammen
// aus dem ipv64-Account und werden gesaeubert.
//
// Kennungen des CloudRouters (CloudRouter, Gateway, Peer: 32 Zeichen, sehen aus wie Tokens) wuerde der zentrale Filter
// schwaerzen. Die Werkzeuge geben deshalb Namen aus statt Kennungen; wer fuer eine Aenderung eine Kennung braucht,
// liest sie mit dem API-Key der Node ueber GET /api/vpn64/cloud.

func vpn64Tools() []Tool {
	return []Tool{
		{Name: "vpn64_overview", Area: AreaVPN64, Title: "VPN64 overview",
			Desc:   "VPN64 (WireGuard): prerequisites, public endpoint, home networks, the VPN servers with their devices (address, access, enabled, connected directly or via the CloudRouter, last handshake, traffic in bytes since the server started, *_total_bytes = lasting totals that survive reconnects and restarts; traffic = total over all tunnels of this node) the client connections of this node to other WireGuard servers such as a second Node64 (tab VPN client: endpoint, state, traffic, the networks behind the other side and what the node does with them) and the cloud connection of this node to the CloudRouter64 of ipv64.net (state, announced and accepted networks, traffic). Never returns keys or device configurations. Cloud routers, gateways and peers are given by name; their ids are in GET /api/vpn64/cloud of the REST API.",
			Schema: schema(nil, pStr("server", "Only this VPN server (name or uid).", 64), pBool("connected_only", "Only devices that are connected right now.")),
			Run:    vpn64Overview},
		{Name: "vpn64_routing", Area: AreaVPN64, Title: "VPN64 routing",
			Desc:   "Routing table of this node for VPN64: where it sends which network (home network, VPN networks, networks behind a device, networks behind a client connection, the networks of all gateways and networks behind peers of the CloudRouter, routes set by hand) with state and reason, forwarding between client connections, what this node does with the routes of the CloudRouter, and the routes the home router needs with the result of the last check.",
			Schema: noArgs, Run: vpn64Routing},
		{Name: "vpn64_cloud", Area: AreaVPN64, Title: "CloudRouter64",
			Desc:   "CloudRouter64 of the ipv64.net account as Node64 last read it: account limits and traffic, cloud routers with their VPN gateways, peers (address, connected, last handshake, traffic, whether their AllowedIPs follow the routing), routes and public IPs, and the jobs Node64 runs on the CloudRouter (queued, running, failed). No keys, no peer configurations. Objects are given by name; a change through the REST API needs their ids from GET /api/vpn64/cloud.",
			Schema: schema(nil, pBool("fresh", "Read the state from ipv64.net now instead of using the last one (up to 15 s old).")),
			Run:    vpn64Cloud},
	}
}

func vpn64Device(d obj) obj {
	o := pick(d, "uid", "address4", "address6", "access", "enabled", "expired", "expires", "connected", "direct_connected", "way", "endpoint", "last_handshake",
		"rx_bytes", "tx_bytes", "rx_total_bytes", "tx_total_bytes", "has_private_key")
	o["name"] = clean(str(d, "name"), 64)
	if c := asObj(d["cloud"]); len(c) > 0 {
		o["cloud"] = pick(c, "address4", "address6", "pending", "lost", "connected", "last_handshake_age", "rx_bytes", "tx_bytes")
	}
	return o
}

// vpn64Names liefert die Namen zu den Kennungen des CloudRouters aus dem zuletzt gelesenen Stand (leer, wenn es keinen
// gibt): CloudRouter, Gateways und Peers in einer Tabelle - die Kennungen sind eindeutig.
func vpn64Names(c *call) map[string]string {
	names := map[string]string{}
	co, err := c.getObj("/api/vpn64/cloud", nil)
	if err != nil {
		return names
	}
	for _, re := range asArr(co["routers"]) {
		r := asObj(re)
		names[str(r, "id")] = clean(str(r, "name"), 64)
		for _, ge := range asArr(r["gateways"]) {
			g := asObj(ge)
			names[str(g, "id")] = clean(str(g, "name"), 64)
			for _, pe := range asArr(g["peers"]) {
				p := asObj(pe)
				names[str(p, "id")] = clean(str(p, "name"), 64)
			}
		}
	}
	return names
}

func vpn64Uplink(u obj, names map[string]string) obj {
	if !boolean(u, "configured") {
		return obj{"configured": false}
	}
	o := pick(u, "configured", "connected", "running", "lost", "interface", "nat", "portmap", "mtu", "addresses", "endpoint", "allowed_ips",
		"announced", "missing", "current_endpoint", "last_handshake", "rx_bytes", "tx_bytes", "rx_total_bytes", "tx_total_bytes", "config_at", "error")
	for _, k := range []string{"not_announced", "rejected"} {
		if l := pickList(u[k], 50, "network", "reason"); len(l) > 0 {
			o[k] = l
		}
	}
	for k, id := range map[string]string{"cloud_router": str(u, "router"), "vpn_gateway": str(u, "gateway"), "peer_of_this_node": str(u, "peer")} {
		if n := names[id]; n != "" {
			o[k] = n
		}
	}
	return o
}

func vpn64Overview(c *call, a map[string]any) (map[string]any, error) {
	st, err := c.getObj("/api/vpn64/status", nil)
	if err != nil {
		return nil, err
	}
	want, onlyOn := strings.ToLower(argStr(a, "server")), argBool(a, "connected_only")
	out := pick(st, "ready", "supported", "endpoint", "home_nets", "home_nets_detected", "home_nets_manual", "docker_forward", "rules_error")
	if t := asObj(st["traffic"]); len(t) > 0 {
		out["traffic"] = pick(t, "rx_total_bytes", "tx_total_bytes", "since")
	}
	out["checks"] = pickList(st["checks"], 20, "key", "state", "value")
	servers := []any{}
	devices, connected := 0, 0
	for _, e := range asArr(st["servers"]) {
		s := asObj(e)
		if want != "" && strings.ToLower(str(s, "name")) != want && strings.ToLower(str(s, "uid")) != want {
			continue
		}
		so := pick(s, "uid", "interface", "port", "net4", "net6", "address4", "address6", "mtu", "nat", "enabled", "endpoint", "dns", "access", "running", "error", "connected", "rx_total_bytes", "tx_total_bytes")
		so["name"] = clean(str(s, "name"), 64)
		list := []any{}
		for _, de := range asArr(s["devices"]) {
			d := asObj(de)
			devices++
			if boolean(d, "connected") {
				connected++
			} else if onlyOn {
				continue
			}
			list = append(list, vpn64Device(d))
		}
		so["devices"] = list
		servers = append(servers, so)
	}
	out["servers"], out["devices_total"], out["devices_connected"] = servers, devices, connected
	if co, err := c.getObj("/api/vpn64/clients", nil); err == nil { // Reiter VPN-Client
		clients := []any{}
		for _, e := range asArr(co["clients"]) {
			x := asObj(e)
			o := pick(x, "uid", "interface", "endpoint", "address", "enabled", "nat", "hide_own_networks", "transit", "keepalive", "mtu", "has_preshared_key", "connected", "last_handshake", "rx_bytes", "tx_bytes", "rx_total_bytes", "tx_total_bytes", "error")
			o["name"] = clean(str(x, "name"), 64)
			o["networks"] = pickList(x["networks"], 50, "network", "state", "reason")
			clients = append(clients, o)
		}
		out["client_connections"] = clients
	}
	if u, err := c.getObj("/api/vpn64/uplink", nil); err == nil {
		var names map[string]string
		if boolean(u, "configured") {
			names = vpn64Names(c)
		}
		out["cloud_connection"] = vpn64Uplink(u, names)
	}
	return out, nil
}

func vpn64Routing(c *call, _ map[string]any) (map[string]any, error) {
	ro, err := c.getObj("/api/vpn64/routing", nil)
	if err != nil {
		return nil, err
	}
	out := obj{"routes": pickList(ro["routes"], 500, "network", "kind", "state", "via", "next_hop", "direct", "via_detail", "reason", "device", "manual", "routed")}
	if list := asArr(ro["transit"]); len(list) > 0 { // Weiterleitung zwischen Client-Verbindungen
		pairs := []any{}
		for _, e := range list {
			p := asObj(e)
			o := pick(p, "state", "reason")
			for _, k := range []string{"a", "b"} {
				x := asObj(p[k])
				o[k] = obj{"name": clean(str(x, "name"), 64), "networks": x["networks"]}
			}
			pairs = append(pairs, o)
		}
		out["forwarding_between_clients"] = pairs
	}
	if ho, err := c.getObj("/api/vpn64/routes", nil); err == nil { // was der Router zu Hause braucht
		home := pick(ho, "checked", "router", "port")
		home["routes"] = pickList(ho["routes"], 100, "network", "gateway", "server", "state", "reason")
		out["home_router"] = home
	}
	if no, err := c.getObj("/api/vpn64/uplink/networks", nil); err == nil { // 404 ohne Cloud-Verbindung: faellt weg
		names := vpn64Names(c)
		nets := []any{}
		for _, e := range asArr(no["networks"]) {
			n := asObj(e)
			o := pick(n, "network", "local", "announced", "manual", "routed", "reason")
			if p := names[str(n, "peer")]; p != "" {
				o["peer"] = p // Name des Peers, zu dem die Route am CloudRouter zeigt
			}
			nets = append(nets, o)
		}
		out["cloud_networks"] = obj{"known": boolean(no, "known"), "networks": nets}
	}
	return out, nil
}

func vpn64Cloud(c *call, a map[string]any) (map[string]any, error) {
	var q url.Values
	if argBool(a, "fresh") {
		q = url.Values{"fresh": {"1"}}
	}
	co, err := c.getObj("/api/vpn64/cloud", q)
	if err != nil {
		return nil, err
	}
	out := pick(co, "linked", "read_at", "error")
	if acc := asObj(co["account"]); len(acc) > 0 {
		ao := pick(acc, "plan", "bandwidth_mbit")
		for _, k := range []string{"cloud_routers", "vpn_gateways", "vpn_peers"} {
			ao[k] = pick(asObj(acc[k]), "used", "limit")
		}
		ao["traffic_gb"] = pick(asObj(acc["traffic_gb"]), "used", "limit", "throttled")
		out["account"] = ao
	}
	follow := asObj(co["peer_follow"])
	routers := []any{}
	for _, re := range asArr(co["routers"]) {
		r := asObj(re)
		ro := obj{"name": clean(str(r, "name"), 64), "traffic_limited": boolean(r, "traffic_limited")}
		peerName := map[string]string{}
		gateways := []any{}
		for _, ge := range asArr(r["gateways"]) {
			g := asObj(ge)
			gout := obj{"name": clean(str(g, "name"), 64), "state": str(g, "state"), "disabled": boolean(g, "disabled"),
				"traffic_limited": boolean(g, "traffic_limited"), "listen_port": i64(g, "listen_port"), "ipv4": str(g, "ipv4"), "ipv6": str(g, "ipv6"),
				"traffic_bytes": pick(asObj(g["traffic_bytes"]), "in", "out"), "port_forwards": len(asArr(g["port_forwards"]))}
			if s := asObj(g["server"]); len(s) > 0 {
				gout["server"] = pick(s, "name", "hostname", "location")
			}
			peers := []any{}
			for _, pe := range asArr(g["peers"]) {
				p := asObj(pe)
				peerName[str(p, "id")] = clean(str(p, "name"), 64)
				po := obj{"name": clean(str(p, "name"), 64), "state": str(p, "state"), "disabled": boolean(p, "disabled"),
					"site_to_site": boolean(p, "site_to_site"), "ipv4": str(p, "ipv4"), "ipv6": str(p, "ipv6"), "current_endpoint": clean(str(p, "current_endpoint"), 80),
					"last_handshake": clean(str(p, "last_handshake"), 32), "traffic_bytes": pick(asObj(p["traffic_bytes"]), "in", "out")}
				if f := str(follow, str(p, "id")); f != "" {
					po["allowed_ips_follow"] = f
				}
				peers = append(peers, po)
			}
			gout["peers"] = peers
			gateways = append(gateways, gout)
		}
		ro["gateways"] = gateways
		routes := []any{}
		for _, e := range asArr(r["routes"]) {
			rt := asObj(e)
			o := pick(rt, "id", "destination", "gateway", "distance", "system", "disabled", "state")
			if n := peerName[str(rt, "peer")]; n != "" {
				o["peer"] = n // Name des Peers, zu dem die Route zeigt
			}
			routes = append(routes, o)
		}
		ro["routes"] = routes
		ro["public_ips"] = pickList(r["public_ips"], 100, "id", "ip", "type", "disabled", "state")
		routers = append(routers, ro)
	}
	out["routers"] = routers
	out["jobs"] = pickList(co["jobs"], 100, "id", "kind", "subject", "state", "step", "steps", "error", "code", "updated")
	return out, nil
}
