# VPN64 – Changelog

## 0.25.0 – unreleased

- *May reach*: new choice *VPN network and internet (no home network)* – the device reaches this node, the other devices of the VPN server and the internet via home; home network and networks on the CloudRouter stay blocked (#342). This lets you share single services through PROXY64 without opening the home network. There is no internet via the CloudRouter64, there the choice works like *VPN network only*.
- *Internet only (guests)* now also blocks home networks with public addresses that were entered by hand.
- Local API: `vpn_inet` for `access`.

## 0.24.0 – 2026-12-16

- Dashboard: the VPN64 card also shows whether this Node64 is connected to the CloudRouter64, the number of CloudRouters, their traffic (with the limit of the account class), connected VPN client connections and the total traffic across all tunnels of this Node64.
- Menu: a green dot pulses next to *VPN64* as soon as something is connected to this Node64 – a device, a VPN client connection or the cloud connection. If nothing is connected, there is no dot.

## 0.23.2 – 2026-12-16

- Routing: the routing table of this Node64 has its own column *Gateway* with the next hop – the address the node sends the packet to. For everything behind the cloud connection this is the node's own VPN gateway, also for the networks of other gateways and peers; networks attached to the node show *direct*.
- Local API and AI interface: `next_hop` and `direct` on `/api/vpn64/routing`.

## 0.23.0 – 2026-12-16

- CloudRouter64: if the CloudRouter has several VPN gateways, Node64 now adds the networks of all gateways to the routing by itself (IPv4 and IPv6) – so far only the network of the gateway the node is connected to. When a gateway is added, removed or changes its network, the node follows. Peers on the other gateways therefore reach the announced home network, too.
- CloudRouter64: peers that follow the routing, cloud profiles with *Home network and networks on the CloudRouter* and the default for new peers also contain the networks of all gateways. Devices need their configuration again afterwards. Lists set by hand stay as they are.
- Routing: one row per gateway with its name, each can be switched off. Public networks only apply after confirmation, an overlap is shown with its reason. If you had entered such a network by hand, you now only see this row.
- Traffic from the internet via a port forwarding stays blocked even if it arrives with the address of another gateway.
- Fixed: with many requests in a short time ipv64.net rejected them (“HTTP 429”), and a new peer or route was then not created. For CloudRouter requests Node64 now keeps below the limit itself (at most 35 in 10 seconds) and waits briefly after a rejection instead of showing an error. With many CloudRouters reading the state therefore takes longer.
- Fixed: when disconnecting the cloud connection, a job *Update cloud connection* could be left behind as failed (“Peer not found”) if the sync was just running.
- Local API: `gateway` on `/api/vpn64/routing` and `/api/vpn64/uplink/networks`.

## 0.22.0 – 2026-12-16

- VPN client: the node can relay between the networks of two remote sides. Each connection has the switch *Forward traffic to other remote sides* (off by default); it applies when both connections have it, and only between the networks entered and routed there (#337).
- VPN client: the connection shows which networks the other side needs in its AllowedIPs for this. On the tab *Routing* the forwarding has its own row.
- Local API and AI interface: `transit` on `/api/vpn64/clients` and `/api/vpn64/routing`.

## 0.21.0 – 2026-12-16

- Traffic: Node64 now counts traffic permanently – per device, per client connection and for the cloud connection. So far it went back to 0 as soon as the peer was created anew in the kernel (device off and on, VPN server stopped, cloud connection disconnected, host restarted). Counting starts with this version.
- Overview: two new cards *Received in total* and *Sent in total* over all tunnels of this Node64, with the date counting started. Deleted devices and connections stay in the total. Traffic passing from one tunnel into another counts in both.
- Local API and AI interface: `rx_total_bytes`, `tx_total_bytes` and `traffic`; Prometheus: `node64_vpn64_traffic_receive_bytes_total` and `node64_vpn64_traffic_transmit_bytes_total`.

## 0.20.0 – 2026-12-16

- Routing: home networks are now part of the routing table. *Add route* also offers *Home network – behind this Node64*, e.g. for another VLAN. The detected home network stays alongside it; *Detect home network again* brings it back if it was removed. So far the list in the settings replaced the detected network. Existing lists keep working unchanged.
- Settings: the field for the home networks is gone; *Reachability* and *Requirements* are next to each other.
- CloudRouter64: while a change is still being applied there, the affected peers and devices show a spinner instead of QR code and configuration until these are correct – also between two jobs. If it makes no progress, the configuration appears with a note. The overview shows the running change at the VPN gateway.
- CloudRouter64: after a changed route Node64 updates its own peer and the AllowedIPs of the other peers immediately instead of waiting for the next minute.
- Local API: `home` on `/api/vpn64/routing`, `home_nets_manual` in `/api/vpn64/status`, `pending` on the configuration of a device. The API now reports an existing route with 409 `route_exists` instead of 500, and an own network with 409 `own_network`.

## 0.19.1 – 2026-12-14

- Fixed: the overview did not show the diagram when there was only the cloud connection to the CloudRouter64 – without a local VPN server and without a client connection only the list of gateways was shown. Now this Node64, the VPN gateway and the peers on the CloudRouter appear with lines and traffic.

## 0.19.0 – 2026-12-14

- VPN client: a connection can now be edited completely afterwards – own address in the tunnel, keepalive (0 = off) and MTU under *Edit*; under *Keys* the own private key, the public key of the other side and the preshared key (also remove it) as well as *Create new key pair*. The own public key is shown on the connection.
- VPN client: networks behind the other side are a list – add them one by one, with a remove button per network (instead of one comma-separated field).
- VPN client: *As text* – view and edit the connection as a WireGuard configuration. Node64 does not show keys there: where `********` is written, the stored key stays.
- VPN client: *Enter by hand* – add a connection without a ready-made configuration (other side, own address, public key of the other side); without a private key Node64 creates a key pair.
- From a pasted configuration Node64 now also takes over `PersistentKeepalive` and `MTU` (so far fixed 25 s and 1420).
- Local API: the new fields and functions on `/api/vpn64/clients` (`address`, `keepalive`, `mtu`, keys, `add_network`, `remove_network`, `config`, adding by hand) and `GET /api/vpn64/clients/{uid}/config`.
- Fixed: a removed preshared key stayed in the kernel.

## 0.18.0 – 2026-12-14

- New tab *VPN client*: this Node64 connects as a client to another WireGuard server – a second Node64, a FRITZ!Box or a server. Paste the configuration (or choose a file), done: its own interface, state, traffic and the networks behind the other side. This connects two or more Node64 directly (site-to-site): add a device on the reachable node and paste its configuration on the other one.
- Node64 never takes over networks of the other side blindly: no default route (*everything into the tunnel* does not apply to the node itself), nothing that belongs to this node, public networks only after confirmation. They are shown on the tab *Routing*, on the cards of the overview and in *Routes on the home router*.
- Switches per connection: *NAT into the home network* and *Own networks behind the tunnel address* (NAT into the tunnel, on by default – the other side then needs no route back).
- Add device: optionally the public key of the device (*The device has its own key pair*), so far only through the API.
- Client connections in the local API (`/api/vpn64/clients`), in the AI interface (`vpn64_overview`), in Prometheus (`node64_vpn64_client_*`) and – with an export password – in the node's export.

## 0.17.0 – 2026-12-14

- Export and import of the node (*Settings → Data & backup*): the local VPN servers and their devices are now included – with the public endpoint, configured home networks and the networks behind a device. With an export password the keys are included in encrypted form: after the import the devices keep working without a new QR code. Without a password the keys are missing; on a new node new ones are created and the devices need a new QR code. Everything tied to the CloudRouter64 (cloud connection, cloud profiles, local routes) is not part of the export – the node is reconnected afterwards with one button.
- When the node is reset, the CloudRouter64 at ipv64 stays as it is (including the node's peer).

## 0.16.0 – 2026-12-14

- AI interface (MCP): new area *VPN64* with three read-only tools – `vpn64_overview` (VPN servers, devices, cloud connection), `vpn64_routing` (routing table, routes for the home router) and `vpn64_cloud` (CloudRouter64 with gateways, peers, routes, jobs). Keys and device configurations are never available there. Existing MCP keys do not get the area automatically.
- Prometheus at `/api/metrics`: `node64_vpn64_*` – VPN servers and devices (connected, traffic, last handshake), cloud connection, routes, jobs and the last state read from the CloudRouter64. A scrape never triggers a request to ipv64.
- Local API: all routes under `/api/vpn64/…` are now part of the API description (page *API*, tag VPN64). New: `portmap` on `PUT /api/vpn64/uplink` (let port mappings through), `POST /api/vpn64/cloud/jobs/{id}/{retry|cancel|dismiss}` (jobs) and `POST /api/vpn64/cloud/peers/{id}/follow` (let the AllowedIPs follow the routing); `GET /api/vpn64/cloud` lists under `peer_follow` which peers follow the routing.

## 0.15.0 – 2026-12-14

- Overview: the cards show the traffic transferred at the bottom right as soon as something has flowed – on a device and a peer from its point of view (to it, from it), on the VPN server and the cloud connection from the node's point of view (received, sent), on the VPN gateway as reported by the CloudRouter. The counters of a VPN server start again when it starts.

## 0.14.0 – 2026-12-14

- Spinner while the CloudRouter is working: on the CloudRouter, gateway, peer and route a spinning *applying* is shown until the change has arrived – even while the job is still waiting. The list of jobs is now also on the *Routing* tab; the pages refresh themselves every two seconds meanwhile.
- AllowedIPs follow the routing: on the CloudRouter of the cloud connection Node64 updates the AllowedIPs of the peers when a route is added or removed – always for the cloud profiles of its own devices, and for other peers as long as their list comes from Node64 (created with the suggested list). Lists set by hand and peers from the portal stay untouched; *Follow the routing* on the peer page switches over. The device has to import its configuration again afterwards.
- Networks behind a device on a VPN server (route to a device) are now announced on the CloudRouter automatically, and traffic from the cloud connection to them is let through. Until now they could not be reached from the peers on the CloudRouter.
- Fixed: the configuration of a device with *Home network and networks on the CloudRouter* contained its own network behind it – it would have sent its own network into the tunnel.
- Cloud profiles of devices now also contain the networks behind other devices.

## 0.13.0 – 2026-12-14

- Connect this Node64 as a client on the CloudRouter with one click: *This is this Node64* in the row of an existing peer takes over that peer, *Connect Node64* on a VPN gateway creates one of its own. On the tabs *Overview* and *VPN servers* the button *Connect to CloudRouter64* leads there; once connected it shows the state.
- In the row of its own peer: *Cloud connection* (state, networks, switches) and *Disconnect*.
- New switch *Let port forwarding through* on the cloud connection: traffic the CloudRouter sends from the internet via a port forwarding then reaches the tunnel address of the node, the home network and the VPN networks. Off by default – as before, such traffic is dropped otherwise.

## 0.12.0 – 2026-12-14

- New tab *Routing*: everything about routing of this Node64 in one place. At the top the routing table of the node (where it sends which network), below it the routes of each CloudRouter (where it sends which network), below that the routes the home router needs, including *Check routes*.
- Route to a device on a VPN server: *Add route* sends a network (e.g. `192.168.100.0/24`) through the tunnel to a connected device – Node64 sets AllowedIPs and the route on the VPN server. The device's choice *May reach* applies to traffic from that network.
- The same form sets routes via a peer on the CloudRouter (creates the route there) and routes into the cloud connection only.
- Overview: the cards show where which network flows – on a device and on a peer the networks behind it, on the cloud connection the announced networks.
- The *CloudRouter64* tab no longer shows the routes itself but points to the *Routing* tab; the card *Routes in the home router* moved there from the settings.
- Local API `/api/vpn64/routing` (read the table, set and remove manual routes).

## 0.11.0 – 2026-12-14

- Announce networks freely on the CloudRouter: *Add route* with this Node64 as the peer creates a route via its tunnel address – for any network the node can reach, also outside the home network. Node64 keeps the route announced and lets traffic from the cloud connection through to it. In the list it is marked “manual” and can be withdrawn there.
- Routes the node announces by itself (home network, VPN networks) no longer have buttons in the list: switching off or deleting them would have been undone by the next sync.

## 0.10.0 – 2026-12-14

- Local routes can be set freely: *Add local route* at the routes of the CloudRouter enters a network for which Node64 sends traffic into the cloud connection – even without a route on the CloudRouter (e.g. the network of a second gateway or public addresses). If the CloudRouter has no way there, the route says so. Both directions can thus be set: CloudRouter → peer and Node64 → CloudRouter.

## 0.9.0 – 2026-12-14

- Spelling: CloudRouter64 and CloudRouter as one word.
- Tab *CloudRouter64*: the cloud connection of this Node64 is no longer a card of its own but a button at the top right – *Connect Node64* or *Cloud connection* with its state; a click opens state, networks, NAT and disconnect. Next to it *New CloudRouter*.
- Local routes: for the routes of the CloudRouter, the new column *This Node64* shows whether Node64 itself sends traffic for a network behind a peer into the cloud connection. Private networks are routed automatically, each route can be switched off and on, public networks need confirmation. A route thus works in both directions.
- *Advanced* on the VPN gateway is tidied up: OSPF and port forwarding are no longer part of Node64; both stay in the ipv64.net portal.
- The *Sites* tab and connecting two Node64 directly by invitation are no longer part of the interface for now. The list *Routes in the home router* including *Check routes* now lives under *Settings*.
- The device choice is now called *Home network and networks on the CloudRouter*.
- Overview: calmer hover effect of the cards (border instead of underlined text).
- Local API: `/api/vpn64/uplink/networks` (local routes), `/api/vpn64/routes` and `/api/vpn64/routes/check`; the endpoints under `/api/vpn64/sites` are gone.

## 0.8.0 – 2026-12-14

- Check the routes in the router: on the *Sites* tab, *Check routes* shows for each network whether the home router has the route to this node – “route in place” or “no answer”. The check only asks the router, changes nothing and sends nothing into a tunnel. IPv6 and Node64 in Docker's bridge network cannot be checked.
- The list *Routes in the home router* now also names the VPN networks of VPN servers without *NAT into the home network*; the VPN server links to it.
- Overview: sites this node connects to by itself appear as cards in the overview (site with its networks, connection, line to the home network) – even without a VPN server of its own.
- Directly connected sites in the same routed network (no NAT in between): an announced network that contains the address of the other side itself is no longer accepted – with the route to it the connection broke. The *Sites* tab names the reason.
- Local API `GET /api/vpn64/sites/routes` and `POST /api/vpn64/sites/routes/check`.

## 0.7.0 – 2026-12-14

- Connect sites directly, without the CloudRouter: create an invitation on the Node64 that is reachable from the internet and paste it into the other one – done. The other side needs no port forwarding and no VPN server; traffic goes directly between the sites.
- The invitation is valid for 24 hours, can be used once and is shown only when it is created. After connecting, the other side replaces the key from the invitation with its own.
- Both Node64 sync their networks through the tunnel every minute (new VPN server, different IPv6 prefix, another home network). Networks of the other side are never accepted blindly: private ones without overlap automatically, public addresses after confirmation, a default route or own networks never.
- Routers without Node64 (FRITZ!Box, OPNsense, UniFi …) as a site: enter the networks behind them, Node64 shows the WireGuard configuration for the router.
- The same home network at both sites, or a VPN network that overlaps the tunnel, is detected when the invitation is pasted, with a hint what to change.
- Tab *Sites* with the section *Connected directly* (state, networks, NAT, disconnect); sites are listed among the devices of the VPN server. Local API `/api/vpn64/sites/direct`.

## 0.6.0 – 2026-12-14

- New tab *Sites*: when several Node64 are connected to the same CloudRouter, their networks reach each other – without port forwarding, even behind DS-Lite or CGNAT. Each node announces its networks and accepts those of the others; new sites and networks are picked up within a minute.
- Per site you choose whether its networks are accepted. Node64 accepts public addresses only after confirmation, and never a default route or a network of its own.
- New choice *Home network and all sites* for devices: additionally reaches the networks of the other sites and of the gateway.
- Same home network at two sites: Node64 detects it before connecting and does not set it up. Same VPN network: it stays unannounced, the devices there reach the other sites with the address of their node. New VPN servers get a network suggested that no other site uses.
- List *Routes in the router at home* so that devices in the home network reach the other sites too. The overview shows other sites with their networks. Local API `/api/vpn64/sites`.

## 0.5.0 – 2026-12-14

- Hybrid – cloud connection: Node64 connects as a peer to a VPN gateway of the CloudRouter64 (new CloudRouter or existing gateway). The tunnel is established from inside and needs no port forwarding – even behind DS-Lite or CGNAT.
- Node64 announces home networks, the changing IPv6 prefix and the VPN networks as routes on the CloudRouter and updates them when something changes (new prefix, new or stopped VPN server).
- Devices with two ways: per device direct, via the CloudRouter or both – then there are two profiles (“Home” and “Home via cloud”) with a QR code each. Node64 creates the cloud profile on the CloudRouter and keeps it up to date (name, on/off, access).
- Protection: from the cloud connection only traffic from accepted networks gets through, and only to home networks and VPN networks. For own devices their access choice applies on this way too. Traffic from the internet via a port forward is dropped. Node64 accepts networks of other sites only if they are private and do not overlap with anything of its own.
- Overview with four columns: connected directly – this Node64 (VPN servers and cloud connection) – CloudRouter64 – via the CloudRouter. The tab *CloudRouter64* marks what Node64 created itself.
- Disconnect cleans up: announced routes, the peer of the node and the cloud profiles of the devices disappear from the CloudRouter; the CloudRouter itself stays. Local API `/api/vpn64/uplink`, devices with `way`.

## 0.4.0 – 2026-12-14

- New tab *CloudRouter64*: manage the ipv64.net CloudRouter completely in Node64 – CloudRouters, VPN gateways (name, networks, stop and start, keys, OSPF), peers (create, configure, AllowedIPs, stop and start, keys), routes, port forwarding and public IPs. Needs only the ipv64 API key, no local VPN server and no `NET_ADMIN`.
- Jobs: the CloudRouter does not apply changes immediately. Node64 runs every change as a job with steps, waits between the steps, shows the progress and continues at the same point after a restart. If a step takes too long, the job stops: continue or cancel (removes what it has already created).
- Peer page: QR code and configuration (fetched fresh from ipv64, not stored in Node64, administrators only, every retrieval in the audit log), settings and a routing help – what the CloudRouter sends to this peer and what the peer sends into the tunnel.
- Routes with checks: Node64 sets the tunnel address of the peer as gateway; no duplicate destination, no overlap with the network of a gateway. New peers get the network of the gateway and all announced networks suggested as AllowedIPs.
- Limits of the account class: usage and limits (CloudRouters, gateways, peers, traffic, bandwidth) are shown at the top; once a limit is reached Node64 no longer offers creating.
- Overview: card with the VPN gateways on the CloudRouter. Local API `GET /api/vpn64/cloud` (state and jobs, read-only).

## 0.3.0 – 2026-12-14

- User interface: overview with connected cards (devices – VPN servers – home network and internet) and pulsing dots for the state, which updates by itself.
- Wizard for the first VPN server: a name and the address of the node from the internet are enough (the node's DynDNS names are suggested); Node64 picks network, port and keys.
- Page *VPN servers*: devices per server with addresses, access, last connection and traffic; start and stop servers, advanced settings (network, port, MTU, DNS, NAT), further servers with the next free network.
- Device page: QR code for the WireGuard app, configuration as file or text, access, expiry date, renew keys. Only administrators see QR code and configuration; every retrieval is recorded in the audit log.
- Settings: address of the node from the internet, home networks (to be entered on the bridge network), requirements.
- Hint per VPN server which UDP port to forward where on the router. Dashboard card, logo.

## 0.2.0 – 2026-12-14

- VPN servers run: Node64 creates one WireGuard interface in the kernel per server (`n64vpn0`, `n64vpn1` …) with its own network (suggested `10.8.0.0/24` plus its own IPv6 network, freely selectable per server), its own UDP port and any number of devices.
- Access per device: home network, everything (home network and internet), internet only (guests – home network, other VPN networks and the node itself are blocked) or the VPN network only. The rules live in a separate nftables table; on the host network Node64 additionally allows forwarding in Docker's `DOCKER-USER` chain.
- Device configuration with private key, pre-shared key, MTU 1420 and keepalive 25 s can be retrieved again at any time; keys are stored encrypted in the node and can be renewed. Retrieval is recorded in the audit log.
- Changes apply immediately and without interruption: adding, disabling or changing a device does not disconnect the others. Restarting Node64 keeps the tunnels up; only disabling the module removes interfaces and rules.
- Checks on creation: networks must not overlap with the home network, other VPN servers or networks on the node; the UDP port must be free (also listed in the port overview).
- State per device (connected, last handshake, endpoint, traffic) and an interface for scripts under `/api/vpn64/…`. If IPv6 is disabled in the container, VPN servers run with IPv4 only – the requirements say so. The user interface follows.

## 0.1.0 – 2026-12-14

- First stage: module (off by default), check of the requirements (NET_ADMIN capability, WireGuard in the kernel, forwarding for IPv4 and IPv6, bridge or host network) and the storage for VPN servers and devices. Creating VPN servers and devices follows.
