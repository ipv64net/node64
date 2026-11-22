# VPN64 – Changelog

## 0.4.0 – unreleased

- New tab *Cloud Router 64*: manage the ipv64.net cloud router completely in Node64 – cloud routers, VPN gateways (name, networks, stop and start, keys, OSPF), peers (create, configure, AllowedIPs, stop and start, keys), routes, port forwarding and public IPs. Needs only the ipv64 API key, no local VPN server and no `NET_ADMIN`.
- Jobs: the cloud router does not apply changes immediately. Node64 runs every change as a job with steps, waits between the steps, shows the progress and continues at the same point after a restart. If a step takes too long, the job stops: continue or cancel (removes what it has already created).
- Peer page: QR code and configuration (fetched fresh from ipv64, not stored in Node64, administrators only, every retrieval in the audit log), settings and a routing help – what the cloud router sends to this peer and what the peer sends into the tunnel.
- Routes with checks: Node64 sets the tunnel address of the peer as gateway; no duplicate destination, no overlap with the network of a gateway. New peers get the network of the gateway and all announced networks suggested as AllowedIPs.
- Limits of the account class: usage and limits (cloud routers, gateways, peers, traffic, bandwidth) are shown at the top; once a limit is reached Node64 no longer offers creating.
- Overview: card with the VPN gateways on the cloud router. Local API `GET /api/vpn64/cloud` (state and jobs, read-only).

## 0.3.0 – unreleased

- User interface: overview with connected cards (devices – VPN servers – home network and internet) and pulsing dots for the state, which updates by itself.
- Wizard for the first VPN server: a name and the address of the node from the internet are enough (the node's DynDNS names are suggested); Node64 picks network, port and keys.
- Page *VPN servers*: devices per server with addresses, access, last connection and traffic; start and stop servers, advanced settings (network, port, MTU, DNS, NAT), further servers with the next free network.
- Device page: QR code for the WireGuard app, configuration as file or text, access, expiry date, renew keys. Only administrators see QR code and configuration; every retrieval is recorded in the audit log.
- Settings: address of the node from the internet, home networks (to be entered on the bridge network), requirements.
- Hint per VPN server which UDP port to forward where on the router. Dashboard card, logo.

## 0.2.0 – unreleased

- VPN servers run: Node64 creates one WireGuard interface in the kernel per server (`n64vpn0`, `n64vpn1` …) with its own network (suggested `10.8.0.0/24` plus its own IPv6 network, freely selectable per server), its own UDP port and any number of devices.
- Access per device: home network, everything (home network and internet), internet only (guests – home network, other VPN networks and the node itself are blocked) or the VPN network only. The rules live in a separate nftables table; on the host network Node64 additionally allows forwarding in Docker's `DOCKER-USER` chain.
- Device configuration with private key, pre-shared key, MTU 1420 and keepalive 25 s can be retrieved again at any time; keys are stored encrypted in the node and can be renewed. Retrieval is recorded in the audit log.
- Changes apply immediately and without interruption: adding, disabling or changing a device does not disconnect the others. Restarting Node64 keeps the tunnels up; only disabling the module removes interfaces and rules.
- Checks on creation: networks must not overlap with the home network, other VPN servers or networks on the node; the UDP port must be free (also listed in the port overview).
- State per device (connected, last handshake, endpoint, traffic) and an interface for scripts under `/api/vpn64/…`. If IPv6 is disabled in the container, VPN servers run with IPv4 only – the requirements say so. The user interface follows.

## 0.1.0 – unreleased

- First stage: module (off by default), check of the requirements (NET_ADMIN capability, WireGuard in the kernel, forwarding for IPv4 and IPv6, bridge or host network) and the storage for VPN servers and devices. Creating VPN servers and devices follows.
