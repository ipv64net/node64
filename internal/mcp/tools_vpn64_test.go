package mcp

import (
	"strings"
	"testing"
)

// Testdaten fuer die Werkzeuge von VPN64 im Format der echten API.
var vpn64Fixtures = map[string]string{
	// VPN64 (Kennungen des CloudRouters haben 32 Zeichen und sehen aus wie Tokens: kein Werkzeug gibt sie aus)
	"/api/vpn64/status": `{"ready":true,"supported":true,"checks":[{"key":"net_admin","state":"ok"},{"key":"kernel","state":"ok","value":"6.1.0-53-amd64"},{"key":"forward6","state":"warn"}],
		"endpoint":"zuhause.home64.de","home_nets":["192.168.178.0/24"],"home_nets_detected":true,"docker_forward":"set","traffic":{"rx_total_bytes":7000,"tx_total_bytes":9000,"since":"2026-12-16T10:00:00Z"},"servers":[{"uid":"3218cd6c11eb2c1d","name":"Familie",
		"interface":"n64vpn0","port":51820,"net4":"10.8.0.0/24","net6":"fded:c953:434f::/64","address4":"10.8.0.1","address6":"fded:c953:434f::1","mtu":1420,"nat":true,"local":true,
		"enabled":true,"endpoint":"","dns":"","access":"home","public_key":"SrvPubKeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA0=","running":true,"connected":1,"devices":[
		{"uid":"c00bbd09ba03ac16","server":"3218cd6c11eb2c1d","name":"Laptop\u001b[31m Dennis","address4":"10.8.0.2","address6":"fded:c953:434f::2","access":"all",
		"public_key":"DevPubKeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA0=","has_private_key":true,"enabled":true,"expired":false,"connected":true,"endpoint":"203.0.113.5:4711",
		"last_handshake":"2026-12-14T08:00:00Z","rx_bytes":2048,"tx_bytes":4096,"way":"both","direct_connected":true,
		"cloud":{"peer":"pE5uI1oP7aS3dF9gH2jK6lZ8xC4vB0nM","address4":"10.7.0.3","address6":"fd64::3","pending":false,"lost":false,"connected":false,"last_handshake_age":"3h","rx_bytes":10,"tx_bytes":20}},
		{"uid":"0ba8d7887c131360","server":"3218cd6c11eb2c1d","name":"Fernseher","address4":"10.8.0.3","address6":"fded:c953:434f::3","access":"home","public_key":"x","has_private_key":false,
		"enabled":true,"expired":false,"connected":false,"rx_bytes":0,"tx_bytes":0,"way":"direct","direct_connected":false}]}]}`,
	"/api/vpn64/clients": `{"clients":[{"uid":"aa11bb22cc33dd44","name":"B\u00fcro\u001b[0m","interface":"n64s2s0","endpoint":"buero.home64.de:51820","address":"10.9.0.5",
		"peer_public_key":"ClientPeerKeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA0=","enabled":true,"nat":true,"hide_own_networks":true,"connected":true,"last_handshake":"2026-12-14T08:00:05Z",
		"rx_bytes":7000,"tx_bytes":9000,"networks":[{"network":"192.168.60.0/24","state":"on"},{"network":"0.0.0.0/0","state":"rejected","reason":"default"}]}]}`,
	"/api/vpn64/uplink": `{"configured":true,"interface":"n64cr0","router":"rQ7xK2mZ9pLcV4nB8sT1wY6hJ3dF5gAa","gateway":"gH4tR8kL2mN6pQ9sV1xZ3bC5dF7jW0yE","peer":"pM0nB4vC8xZ6lK2jH9gF3dS7aP1oI5uE","nat":true,"portmap":false,"mtu":1420,
		"running":true,"connected":true,"lost":false,"addresses":["10.7.0.2/24","fd64::2/64"],"endpoint":"vpn-test1.ipv64.net:51820","allowed_ips":["10.7.0.0/24","192.168.50.0/24"],
		"announced":["192.168.178.0/24","10.8.0.0/24"],"missing":[],"not_announced":[{"network":"172.17.0.0/16","reason":"docker"}],"rejected":[],"current_endpoint":"198.51.100.7:51820",
		"last_handshake":"2026-12-14T08:00:10Z","rx_bytes":1000,"tx_bytes":3000,"config_at":"2026-12-14T07:00:00Z"}`,
	"/api/vpn64/cloud": `{"linked":true,"read_at":"2026-12-14T08:00:00Z","account":{"plan":"Home","cloud_routers":{"used":1,"limit":2},"vpn_gateways":{"used":1,"limit":2},
		"vpn_peers":{"used":2,"limit":10},"traffic_gb":{"used":12.4,"limit":100,"throttled":false},"bandwidth_mbit":100},
		"jobs":[{"id":7,"kind":"peer_add","subject":"Kamera","state":"failed","step":2,"steps":3,"error":"timeout","code":"wait","updated":"2026-12-14T07:59:00Z"}],
		"peer_follow":{"pE5uI1oP7aS3dF9gH2jK6lZ8xC4vB0nM":"auto"},
		"routers":[{"id":"rQ7xK2mZ9pLcV4nB8sT1wY6hJ3dF5gAa","name":"Zuhause","traffic_limited":false,"gateways":[{"id":"gH4tR8kL2mN6pQ9sV1xZ3bC5dF7jW0yE","name":"VPN Gateway","state":"ready","disabled":false,
		"traffic_limited":false,"server":{"name":"vpn-test1","hostname":"vpn-test1.ipv64.net","location":"Frankfurt"},"listen_port":51820,"ipv4":"10.7.0.1/24","ipv6":"fd64::1/64",
		"public_key":"GwPubKeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA0=","traffic_bytes":{"in":5000,"out":7000},"created_at":"2026-11-22 12:00:00","port_forwards":[{"id":1,"name":"web"}],
		"peers":[{"id":"pM0nB4vC8xZ6lK2jH9gF3dS7aP1oI5uE","name":"Node64 pi","state":"ready","disabled":false,"site_to_site":true,"ipv4":"10.7.0.2/32","ipv6":"fd64::2/128","public_key":"k","has_preshared_key":true,
		"current_endpoint":"198.51.100.7:23541","last_handshake":"12s","traffic_bytes":{"in":3000,"out":1000}},
		{"id":"pE5uI1oP7aS3dF9gH2jK6lZ8xC4vB0nM","name":"Router B\u00fcro","state":"ready","disabled":false,"site_to_site":true,"ipv4":"10.7.0.3/32","ipv6":"fd64::3/128","public_key":"k2","has_preshared_key":true,
		"current_endpoint":"203.0.113.77:51820","last_handshake":"3h","traffic_bytes":{"in":10,"out":20}}]}],
		"routes":[{"id":11,"destination":"192.168.178.0/24","gateway":"10.7.0.2","distance":1,"peer":"pM0nB4vC8xZ6lK2jH9gF3dS7aP1oI5uE","system":false,"disabled":false,"state":"ready"},
		{"id":12,"destination":"192.168.50.0/24","gateway":"10.7.0.3","distance":1,"peer":"pE5uI1oP7aS3dF9gH2jK6lZ8xC4vB0nM","system":false,"disabled":false,"state":"ready"}],
		"public_ips":[{"id":3,"ip":"2001:db8:64::7","type":"ipv6","disabled":false,"state":"ready"}]}]}`,
	"/api/vpn64/routing": `{"routes":[{"network":"192.168.178.0/24","kind":"home","state":"on"},{"network":"10.8.0.0/24","kind":"vpn","state":"on","via":"Familie"},
		{"network":"192.168.100.0/24","kind":"device","state":"on","via":"Laptop Dennis","via_detail":"Familie","device":"c00bbd09ba03ac16","manual":true},
		{"network":"192.168.50.0/24","kind":"peer","state":"on","via":"Router B\u00fcro","peer":"pE5uI1oP7aS3dF9gH2jK6lZ8xC4vB0nM"},{"network":"203.0.113.0/24","kind":"cloud","state":"rejected","reason":"public","manual":true,"routed":false}]}`,
	"/api/vpn64/routes": `{"routes":[{"network":"192.168.50.0/24","gateway":"192.168.178.20","state":"missing"},{"network":"10.7.0.0/24","gateway":"192.168.178.20","state":"ok"}],
		"checked":"2026-12-14T07:30:00Z","router":"192.168.178.1","port":53}`,
	"/api/vpn64/uplink/networks": `{"known":true,"networks":[{"network":"192.168.50.0/24","peer":"pE5uI1oP7aS3dF9gH2jK6lZ8xC4vB0nM","local":"on"},{"network":"192.168.178.0/24","peer":"pM0nB4vC8xZ6lK2jH9gF3dS7aP1oI5uE","local":"self"}]}`,
}

func init() {
	for k, v := range vpn64Fixtures {
		fixtures[k] = v
	}
	// GET-Routen von VPN64, die kein Werkzeug liest (TestAllGETRoutesCovered)
	notCovered["/api/vpn64/devices/{uid}/config"] = "Konfiguration eines Geraets mit privatem Schluessel – nie ueber MCP"
	notCovered["/api/vpn64/servers"] = "steht in vpn64_overview (aus /api/vpn64/status)"
	notCovered["/api/vpn64/clients/{uid}/config"] = "Client-Verbindung als Text zum Bearbeiten – der Inhalt steht in vpn64_overview"
}

// TestVPN64Tools: VPN-Server, Routing und CloudRouter64 - Namen statt der Kennungen des CloudRouters (die sehen aus wie
// Tokens), nie ein Schluessel, gesaeuberte Namen.
func TestVPN64Tools(t *testing.T) {
	f := newFake()
	get := func(name string, args map[string]any) string {
		t.Helper()
		out, err := runDirect(t, f, name, args)
		if err != nil {
			t.Fatalf("%s %v: %v", name, args, err)
		}
		return asJSON(out)
	}
	ov := get("vpn64_overview", nil)
	for _, want := range []string{`"name":"Familie"`, `"net4":"10.8.0.0/24"`, `"name":"Laptop[31m Dennis"`, `"access":"all"`, `"rx_bytes":2048`, `"tx_bytes":4096`, `"direct_connected":true`,
		`"devices_total":2`, `"devices_connected":1`, `"last_handshake_age":"3h"`, `"cloud_router":"Zuhause"`, `"vpn_gateway":"VPN Gateway"`, `"peer_of_this_node":"Node64 pi"`,
		`"announced":["192.168.178.0/24","10.8.0.0/24"]`, `"reason":"docker"`, `"key":"forward6"`, `"portmap":false`,
		`"client_connections":[{`, `"name":"Büro[0m"`, `"endpoint":"buero.home64.de:51820"`, `"hide_own_networks":true`, `"network":"192.168.60.0/24"`, `"reason":"default"`, `"rx_bytes":7000`} {
		if !strings.Contains(ov, want) {
			t.Fatalf("vpn64_overview without %s: %s", want, ov)
		}
	}
	if on := get("vpn64_overview", map[string]any{"server": "familie", "connected_only": true}); strings.Contains(on, "Fernseher") || !strings.Contains(on, `"devices_total":2`) {
		t.Fatalf("connected_only: %s", on)
	}
	if none := get("vpn64_overview", map[string]any{"server": "gibt es nicht"}); strings.Contains(none, "Familie") {
		t.Fatalf("server filter: %s", none)
	}
	rt := get("vpn64_routing", nil)
	for _, want := range []string{`"kind":"device"`, `"via":"Laptop Dennis"`, `"device":"c00bbd09ba03ac16"`, `"state":"rejected"`, `"reason":"public"`, `"router":"192.168.178.1"`,
		`"state":"missing"`, `"local":"self"`, `"peer":"Router Büro"`, `"peer":"Node64 pi"`} {
		if !strings.Contains(rt, want) {
			t.Fatalf("vpn64_routing without %s: %s", want, rt)
		}
	}
	cl := get("vpn64_cloud", map[string]any{"fresh": true})
	for _, want := range []string{`"plan":"Home"`, `"vpn_peers":{"limit":10,"used":2}`, `"name":"Zuhause"`, `"name":"VPN Gateway"`, `"location":"Frankfurt"`, `"port_forwards":1`,
		`"name":"Router Büro"`, `"allowed_ips_follow":"auto"`, `"last_handshake":"3h"`, `"destination":"192.168.50.0/24"`, `"peer":"Router Büro"`, `"ip":"2001:db8:64::7"`,
		`"kind":"peer_add"`, `"state":"failed"`} {
		if !strings.Contains(cl, want) {
			t.Fatalf("vpn64_cloud without %s: %s", want, cl)
		}
	}
	for name, out := range map[string]string{"vpn64_overview": ov, "vpn64_routing": rt, "vpn64_cloud": cl} {
		for _, bad := range []string{"rQ7xK2mZ9pLcV4nB8sT1wY6hJ3dF5gAa", "gH4tR8kL2mN6pQ9sV1xZ3bC5dF7jW0yE", "pE5uI1oP7aS3dF9gH2jK6lZ8xC4vB0nM", "pM0nB4vC8xZ6lK2jH9gF3dS7aP1oI5uE", "public_key", "PubKey", "has_preshared_key", "\u001b"} {
			if strings.Contains(out, bad) {
				t.Errorf("%s contains %q: %s", name, bad, out)
			}
		}
	}
	// die API-Beschreibung kennt das Modul
	ar, err := runDirect(t, f, "api_reference", map[string]any{"tag": "vpn64", "method": "POST"})
	if err != nil {
		t.Fatal(err)
	}
	if ops := asJSON(ar["operations"]); ar["tag"] != "VPN64" || !strings.Contains(ops, `"method":"POST","path":"/api/vpn64/routing"`) || !strings.Contains(ops, `"path":"/api/vpn64/cloud/peers/{id}/follow"`) {
		t.Fatalf("api_reference vpn64: %s", ops)
	}
}
