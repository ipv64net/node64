# Changelog – Node64

Short summary of what changes per version. Details per module are in the node under Settings → Modules.

## Unreleased

## 1.7.31 – 2026-12-30

- Security: `github.com/coder/websocket` 1.8.15 → 1.8.17 – fixes GHSA-33vc-2298-wqj8 (a crafted peer could make a WebSocket handshake allocate a very large amount of memory). Affects the connection to the ipv64.net measuring locations, querying TrueNAS in Monitor64 and the hubs.
- Monitor64: Linux in a container (Proxmox LXC, Docker) showed the CPU load and core count of the whole host. The container's CPU time and the cores it may use now count – with the agent from 0.1.14 and over SSH.
- Healthchecks on ipv64.net: a deselected measuring location still counted for up to 15 minutes, so a push check stayed “Partially down”. Deselected locations no longer count at once.

## 1.7.30 – 2026-12-17

- VPN64: new choice for *May reach*: *VPN network and internet (no home network)* – this node, other VPN devices and the internet via home, the home network stays blocked (#342).
- VPN64: *Internet only (guests)* now also blocks home networks with public addresses that were entered by hand.
- IPAM64: host names keep their upper and lower case, as the DHCP server shows them.

## 1.7.29 – 2026-12-16

- VPN64: the dashboard card now also shows the cloud connection, number and traffic of the CloudRouter64 and the total traffic. In the menu a green dot pulses next to VPN64 while something is connected.
- VPN64: fixed – with many CloudRouter requests in a short time ipv64.net rejected some of them (HTTP 429); Node64 now keeps its distance to the limit itself.
- VPN64: if the CloudRouter64 has several VPN gateways, the networks of all gateways are part of the routing by themselves – one row per gateway with its name, each can be switched off. A new column *Gateway* shows the next hop for every network.
- VPN64: the node can forward traffic between two VPN client connections – one switch per connection, off by default (#337).
- VPN64: total traffic that does not start over at 0 after a reconnect – two cards in the overview and the totals per device and connection.
- PROXY64: access lists are now available for streams too (TCP and UDP, also via CDN64) – the IP rules apply, including DNS names and `self`.
- PROXY64: for https targets with a certificate from your own CA, that CA's certificate can be stored on the proxy host, plus the name in the certificate if the target is entered as an IP.
- PROXY64: "Headers to the target" support the placeholders `{tls_version}`, `{tls_cipher}` and `{http_version}` (#336).
- VPN64: home networks are now entered directly in the routing table (*Add route* → *Home network*), in addition to the detected network; the field in the settings is gone.
- VPN64: while a change is still being applied on the CloudRouter64, affected peers and devices show a spinner instead of an outdated configuration. After a new route the peers are up to date faster.
- Monitor64: fixed – for Proxmox VE, PBS and Mail Gateway the CPU load in the graph kept dropping to 0 % for a moment (#338).
- DynDNS: the hint for DS-Lite and CGNAT now points to CDN64 instead of the previous Portmapper.
- DNS64: block whole TLDs (`||zip^`, `*.zip`) in custom rules and blocklists; blocklists understand `$denyallow` (exceptions for that block only, also uBlock `$doc,domain=~…`) and `$important` as in AdGuard Home – so e.g. HaGeZi's TLD lists work (#340).
- DNS64: allow lists can be renamed (pencil as for custom blocklists).

## 1.7.28 – 2026-12-15

- Node64: if the host's DNS server does not answer – for example because DNS64 of the same node is still starting – the node still reaches ipv64.net: DynDNS, blocklists, update check and ipv64 API then ask Cloudflare or Quad9 directly. This applies to names of ipv64.net only and not to health checks (DynDNS 1.7.3, PROXY64 1.59.1, #334).
- Monitor64: after a restart of the node the hosts show their last state with values right away ("state from before the restart") instead of staying empty until the first check.

## 1.7.27 – 2026-12-14

- VPN64: fixed – the overview now shows the diagram also when the node is only connected to the CloudRouter64 through the cloud connection (without a local VPN server).
- VPN64: client connections (tab *VPN client*) can be edited completely afterwards – keys, own tunnel address, keepalive, MTU, networks one by one with a remove button, the whole connection as text – and can also be added by hand without a ready-made configuration.

## 1.7.26 – 2026-12-14

- VPN64: new tab *VPN client* – Node64 connects as a client to another WireGuard server (second Node64, FRITZ!Box, server): paste the configuration, done. This connects two or more Node64 directly (site-to-site). When adding a device its own public key can now be entered as well.

## 1.7.25 – 2026-12-14

- VPN64 (new module, off by default): your own VPN servers based on WireGuard – create a server, add a device, scan the QR code. Several servers with their own network (IPv4 and IPv6) and port, access per device (home network, everything via home, internet only for guests, VPN network only), expiry date, overview with connected cards and live state. Needs Linux with WireGuard in the kernel and the `NET_ADMIN` capability.
- VPN64: tab *CloudRouter64* – manage the ipv64.net CloudRouter in Node64 (VPN gateways, peers with QR code, routes, public IPs). Changes run as jobs with progress; the limits of the account class are shown and respected.
- VPN64: VPN servers and devices are part of the node's export and import (with an export password including the keys; the CloudRouter64 is left out).
- VPN64: part of the AI interface (MCP, new area *VPN64* with three read-only tools), of Prometheus (`node64_vpn64_*`) and fully described in the API description; the local API can now also let port mappings through, retry or cancel jobs and let peers follow the routing.
- VPN64: the overview shows the traffic transferred on the cards (devices, VPN servers, cloud connection, peers on the CloudRouter).
- VPN64: while the CloudRouter is applying a change, a spinner is shown at the affected place; the pages refresh themselves. The AllowedIPs of the peers on the CloudRouter follow the routing, and networks behind a device on the VPN server are announced on the CloudRouter automatically.
- VPN64: this Node64 can be connected as a client on the CloudRouter with one button – on the gateway or directly on an existing peer (“This is this Node64”). With *Let port forwarding through*, a port forwarding of the CloudRouter reaches the node.
- VPN64: hybrid – Node64 connects to the CloudRouter64 from inside (no port forwarding, works behind DS-Lite and CGNAT) and announces home network and VPN networks. Devices can get two ways home: direct and via the CloudRouter, with a QR code each.
- VPN64: tab *Routing* – the routing table of this Node64, the routes of the CloudRouter and the routes for the home router in one place. A network can be sent manually to a device on a VPN server; the overview shows where which network flows.
- VPN64: routes in both directions – Node64 itself sends traffic for networks behind a peer of the CloudRouter into the cloud connection (local routes, each can be switched off, further ones can be added). Conversely, Node64 also announces freely specified networks on the CloudRouter via its peer. Devices with the choice *Home network and networks on the CloudRouter* reach them as well.
- VPN64: check the routes in the router – Node64 lists the routes the home router needs and checks at the push of a button whether they are in place.

## 1.7.24 – 2026-12-14

- PROXY64: when the target of a proxy host is not reachable (502) or busy (503), the error page now shows the path of the request as a diagram (you → CDN64 → Node64 → service) with a short explanation for visitors and operators – in CDN64 mode 1 as well. A proxy host's own error page still takes precedence.
- CDN64: the error pages of the CDN64 servers now show the path of the request as a diagram (you → CDN64 server → Node64 → service) and mark where it is stuck – with a short explanation of what happened and what visitors and operators can do (cdn64-edge 0.24.0). Requests rejected by an access or block list now get 403 instead of 503 in mode 1 on port 80. From cdn64-edge 0.24.2 the page tells apart whether the Node64 is not connected at all or connected and not answering.
- Security: Go 1.27.4 → 1.27.5 and updated packages (`golang.org/x/net` 0.63.0 → 0.64.0, `x/crypto` 0.60.0 → 0.61.0, `x/sys` 0.50.0 → 0.51.0, `x/text` 0.44.0 → 0.45.0) – fixes six vulnerabilities in the Go standard library (GO-2026-7037, -7038, -7039, -7049, -7051, -7052; among them high CPU and memory load from crafted requests to the reverse proxy and HTTP server). Affects Node64, the Monitor64 agent (from 0.1.13), Sonar64, the CDN64 servers (from cdn64-edge 0.24.1) and the hubs.
- Monitor64: on Linux, Monitor64 now measures whether swap is really being used – “Swap in” and “Swap out” (pages/s) at the Swap service and the “Memory pressure” (PSI, share of time processes wait for memory) at the RAM service, via the agent (from 0.1.13) and the SSH access. Default: swap-in warns from 50 and reports critical from 500 pages/s after 10 minutes, memory pressure from 10 % and 30 % after 5 minutes (#327).
- Monitor64: changed default – if a host reports swap activity or memory pressure, a full swap alone is only a warning from 80 %. For all other sources (Windows, FreeBSD, SNMP, older agents) it stays at warning from 50 % and critical from 80 %; thresholds you set yourself stay. In containers swap activity is only available if the kernel counts it per container (#327).
- Certificates: new key type ECDSA P-384 for self-signed and Let's Encrypt certificates, when creating and by switching; ECDSA P-256 stays the default. In a cluster P-384 can only be chosen once every node that syncs certificates runs at least 1.7.24 – older ones would otherwise renew such a certificate with P-256 unnoticed (#326).
- Monitor64: if the agent rejects an own script in `local.d` (e.g. because of its owner or file extension), the reason is now shown at the access, in “Test connection” and in `agent.log` – so far the note was lost. New agent 0.1.13 (#328).
- PROXY64: blocklists that could not be loaded at start are retried after 30 seconds and then at growing intervals instead of only after 30 minutes; the card shows “not loaded yet” until then (#330).

## 1.7.23 – 2026-12-10

- DynDNS: “Add target” – on accounts with a very large number of domains the selection from the account ended with “Too many requests (429)”; it now arrives with a single request.

## 1.7.22 – 2026-12-10

- Self-update: if shutting down before the restart hangs, Node64 restarts after 90 seconds anyway; if the restart fails, the service exits with an error so that systemd or Docker start it again – also on older package installations (forum 5422).
- Monitor64: SNMP – if a device does not answer the Printer or UPS MIB at all (e.g. QNAP NAS), the values of the device profile are no longer missing because of “context deadline exceeded” (#320).
- DNS64: “IPv6: DNS via router advertisement” announces the address from the network of the interface if it has several global addresses (#321).
- Healthchecks: spacing of the “Selected” bar to the table and to the quota card (#323).
- Honeypot64: decoys with an emulated API – open Docker API, kubelet and Elasticsearch show a made-up inventory; what a bot wants to start, run or delete is confirmed and only recorded (image, command, ransom note). New traps SMB, LDAP and MongoDB in the “full” profile.
- Honeypot64: more bait files (`docker-compose.yml`, `.git-credentials`, `.kube/config`, `backup.zip` …), a bait SSH key and an address known only to those who read a bait file; device roles as templates (NAS, router, web server …); more than 200 known vulnerabilities; fingerprint for HTTP without TLS as well.

## 1.7.21 – 2026-12-08

- CDN64: the CDN64 servers can reject visitors that are on the v64 Blocklist of the Honeypot64 community right at the server – before they reach the tunnel or the target (cdn64-edge 0.23.0). ipv64 switches this centrally for all names: off, count only or block – it starts in count-only mode. The allow list from PROXY64 takes precedence.
- CDN64: a CDN64 server now stops cleanly within 20 seconds on an update (cdn64-edge 0.23.1); the restart per server is about 10 seconds shorter.
- Monitor64: a removed or failed disk that is no longer listed now reports critical ("Disk no longer present") instead of just "Unknown"; other vanished services warn instead of showing "Unknown".

## 1.7.20 – 2026-12-08

- PROXY64, Honeypot64: the v64 Blocklist is only offered if the ipv64 account gets it (a plan from Home / Supporter or a Honeypot64 sensor that reported within the last 7 days); without entitlement it no longer appears, the note “Not available” is gone. Fixed: “Not available (HTTP 404)” despite an entitled account after the list token had been regenerated in the account (forum 5406).
- DNS64: block rules of a device group also apply to own records, local zones, local names and reverse lookups (PTR, SOA) – an isolated network can no longer look up the device names of another one (forum 4974).
- AI interface (MCP): the Honeypot64 kind `token:used` arrived as `token:***` – kinds now stay unchanged, plus the name of the bait credentials that were used. New to read: targeted vulnerabilities (`by_cve`), bait files, “accept commands” and service profiles of Honeypot64, access to the v64 Blocklist in PROXY64 (never the list token), held values in Monitor64, more fields for DNS64, DynDNS and streams.
- API: description (`/api/docs`) completed with missing fields, among them the new Honeypot64 settings, `split` for DNS64, Docker details of proxy hosts, CDN64 connections, certificates in the cluster and Monitor64 values; `node.base_url` is validated like in the web interface.
- API: what only the web interface could do so far is now available via the API – web ports and “redirect HTTP to HTTPS” (`GET`/`PUT /api/web`), for IPAM64 settings, ignored devices, handover to DNS64, check of dynamic prefixes, CSV import and the assistant, for DNS64 renaming a custom blocklist and a new home network CA.

## 1.7.19 – 2026-12-07

- Monitor64: Proxmox Backup Server – "Last backup too old" no longer stays although the backup has run: the backup groups of large or busy datastores get more time to answer, and an outdated state no longer raises an alert.
- Honeypot64: new traps without a login – open proxies (SOCKS 1080, HTTP 3128/8888), foreign web shells (empty success reply, commands are only recorded) and an open AI server (Ollama API on 11434); switchable in the catalog, part of the "full" profile.
- Honeypot64: bait files – on `/.env`, `/.git/config`, `/backup.sql` and similar paths the web traps serve a made-up file with bait credentials; if a value is later used at a trap, the event `token:used` appears (on by default, can be switched off).
- Honeypot64: "SSH and Telnet: accept commands" (off by default) – a share of logins appears to work, the bots' commands and the addresses of their malware are recorded; nothing is executed or downloaded.
- Honeypot64: known vulnerabilities by name – attempts on more than 120 frequently attacked vulnerabilities (PHP2Shell, React2Shell, Log4Shell and others) carry the CVE number in the event and show up in the overview under "Targeted vulnerabilities"; the list is built into the program.

## 1.7.18 – 2026-12-07

- PROXY64, Honeypot64 (firewall helper): the v64 Blocklist is now only available for ipv64 accounts with a plan from Home / Supporter or with a Honeypot64 sensor that reported within the last 7 days. Node64 still fetches it on its own; without entitlement the list is not available and blocks nothing (previously: daily version).

## 1.7.17 – 2026-12-07

- Health checks on ipv64.net: push checks – a heartbeat was occasionally accepted (`OK`) but not counted, the check reported “push missing” (#309). Online checks: if the measuring point's DNS resolver does not answer, there is a second attempt via public resolvers instead of “DNS lookup failed: i/o timeout” (#315). Both are active on the measuring points since 2026-12-07.
- DNS64: DoH upstreams are back right after a short forced reconnect instead of “failed” for about 15 minutes (#310); `resolver.arpa` is no longer forwarded to the upstream, devices no longer bypass DNS64 (forum 5314); DHCP status in a cluster without the ID of a removed node (forum 5391).
- DynDNS: with DS-Lite and CGNAT no more alert when the IPv4 changes (forum 4974).
- Dependencies updated (crypto, DNS and compression libraries); the check for known vulnerabilities has no findings.

## 1.7.16 – 2026-12-03

- Health checks on ipv64.net: a check occasionally stayed “down” although all current measuring points reported OK (re-evaluation on a state change failed, or the failed measuring point no longer measures). This is now checked every minute and re-evaluated (active since 2026-12-03).
- PROXY64: certificates “Alias via ipv64” mixing ipv64 names and an own domain work (#307); proxy hosts can be duplicated (forum 4974).
- DNS64: CDN64 names straight to the node in the home network can now be turned off and are recognisable in the query log (forum 5361); no more upstream alerts after a short forced reconnect, simultaneous failures in one alert (#289).
- Monitor64: SNMP gaps of single values (QNAP) no longer lead to “Unknown” (#306); rule for all pending updates, off by default (#302); own values on the overview tile, e.g. toner (forum 5349).

## 1.7.15 – 2026-11-30

- Status pages: new view “Tiles with details” with CPU, RAM, disk and 24-hour history of Monitor64 systems or the measured values of single services, also in status.json (#218).
- PROXY64: the reachability check of the target can be turned off for streams, as for proxy hosts.
- Monitor64: Proxmox guests with a reused VMID show the new name, also after a node switch in the cluster (#303); copied fingerprints (e.g. “SHA256 Fingerprint=…”) are accepted as pin, save errors show in the dialog (#301).
- DNS64: searching the query log for an IP address shows only that client (not also 10.0.2.178 for 10.0.2.17).
- Monitor64: use your own SSH key instead of the one generated by Node64 (Settings › Agent, forum 5321).

## 1.7.14 – 2026-11-28

- PROXY64: URLs with a semicolon in the query (e.g. Znuny/OTRS) reach the target in full again (forum 5298); likewise via CDN64 (mode 3 and TLS at the CDN server; CDN64 servers with cdn64-edge 0.22.8).
- IPAM64: sorting the address list by name etc. sorts the whole list, by IP numerically correct (#295).
- Healthchecks: the hourly aggregation no longer reads the whole retention every hour – no more minutes of disk load (#294).
- DNS64: encryption with a wildcard certificate uses the configured name for devices and profile; a newly uploaded certificate applies right away; profile with the node’s addresses; note on Apple’s 825-day limit (#287). Group rules stay collapsed or as last left (#291).
- Web UI: `/favicon.ico` is reachable without sign-in, e.g. for the icon in Bitwarden (#297).

## 1.7.13 – 2026-11-25

- PROXY64: the PROXY64 page and Settings › Ports load instantly again instead of waiting up to 3 s every minute (#276).
- Monitor64: “OK until the state changes” on systemd or Windows services reports again when another service fails (#283).
- Healthchecks: notifications via ipv64.net name the measuring node instead of “ipv64.net Healthchecks” (#278); API docs on the push deadline (#280).
- Monitor64: when a host is unreachable, its last values stay visible ("last value, … ago") – CPU, RAM and the like can still be clicked, charts and history stay available.

## 1.7.12 – 2026-11-23

- Monitor64: no “unknown” alert followed by an all-clear after a host is switched on (start-up period, #275, #274); missing data is called “no data”; no alert after deleting a host (#263); UniFi acknowledgements survive a switch briefly reported offline (#272); SNMP devices without GETBULK (e.g. Brother, HP) are fully queried again (#269).
- Healthchecks: “Check now” in a cluster without an ipv64 account (#271); sort order kept on refresh (#261); no reminders for paused checks; node names instead of IDs for “partially down” (#273).

## 1.7.11 – 2026-11-22

- PROXY64: Let’s Encrypt HTTP-01 validations no longer fail on blocklists, the honeypot block or country blocking – also behind proxy hosts with “Force HTTPS” (e.g. Mailcow).
- PROXY64: no false “port 80/443 not published” warning in a Docker bridge network without hairpin NAT (#243).
- Monitor64: Proxmox VE/PBS with “Query SMART values” off no longer wake sleeping hard disks (#215); OPNsense/FreeBSD calls `pkg audit` findings “packages with a known vulnerability” instead of “security updates”.
- Configuration export: entering a password selects “secrets encrypted with a password” – before, “without secrets” stayed selected.
- DNS64: the texts state clearly that global releases apply to all device groups too (blocklists only, not a group’s blocks, categories and services).
- Interface: web port and HTTPS port can be changed under *Settings › General › Reachability of this node* (takes precedence over `NODE64_HTTP_PORT`/`NODE64_HTTPS_PORT`); Node64 then restarts and the page moves to the new port automatically. The same port in both fields is allowed (the web port speaks HTTP and HTTPS), plus a “Redirect HTTP to HTTPS” switch for page requests – **on by default**: the interface then runs over HTTPS with a self-signed (or chosen) certificate; API, health check, cluster, DoH, status pages and agent downloads are not redirected. The card now separates “Directly on its own ports” and “Through the shared entry (PROXY64)”.
- PROXY64: through the CDN64 tunnel an unpublished host can no longer be reached via the Host header (even with a wildcard certificate); limits, the country block for “TLS passthrough” and DoH honour explicit releases for the Docker gateway; the tunnel reliably switches back to QUIC after a UDP outage.
- Users in a cluster: a user's own actions (2FA login, preferences, LDAP sync) no longer undo a lock, demotion, password reset or deletion made on another node; renamed groups no longer merge wrongly; the LDAP setup and the 2FA requirement no longer overwrite each other.
- Sign-in: expired AD accounts and accounts locked in LDAP lose their group role for passkeys and API keys too; SSO groups of linked local accounts expire after 7 days; LDAP sync with a custom user filter and many users; “Test connection” keeps the inputs.
- Environment: opening a node again no longer fails with “form expired”; revoking an access ends its sessions; no credentials from environment sessions; invalid tickets no longer flood the audit log.
- IPAM64: pool exclusions of fixed addresses survive in a cluster; saving, setup and CSV import no longer delete reservations or names or create wrong exclusions; fewer false alarms for conflicts and new devices.
- Monitor64: “OK until the value gets worse” also ends close to 100 %; “May be switched off” reports login and key errors; acknowledgements in a cluster and confirmed SMART rules are kept; “Service vanished” can be confirmed; agent 0.1.12.
- DNS64: lists are removed by address instead of position; rebinding protection and device-group releases independent of the shared cache.
- Healthchecks: “read only” no longer sees the request body; the certificate expiry date no longer disappears after a few failed measurements.
- Debian package: the service starts again after restore and reset; an update no longer enables a disabled service.
- UI: browser notifications recognise incidents of all modules; messages after linking SSO and when switching modules; the design switch stays on “My account”.
- Prometheus: Node64 now also exposes the values of its own process (CPU time, memory, threads, open files) and the disk space of the data directory – a dashboard for Node64 itself no longer needs cAdvisor for that.

## 1.7.10 – 2026-11-19

- Healthchecks: pulsing state dot next to "Healthchecks" in the navigation (green, yellow-orange, red) like for Monitor64.
- Account classes and dashboard: new row "CDN subdomains" (Free 2, Home/Supporter 5, unlimited from Business); the dashboard shows the usage.
- PROXY64: when a limit is reached, the right limit is named (CDN domains, subdomains, port mappings or tunnels) instead of always "CDN domains used up"; card and wizard show the subdomains.
- Prometheus: new values for the cluster (suspended members with reason, open user and ACME conflicts), the group sync with AD/LDAP (succeeded, last success) and open problems in Monitor64.
- Monitor64: switch "May be switched off" on the host – for devices that only run now and then, "unreachable" is not reported (#229).
- Monitor64: "Never report" and "Fine" show the new state right after saving instead of after the next poll (#225).
- DNS64: custom blocklists can be renamed (#224); IPv6 addresses without a name get the name of the IPv4 address of the same device (#223).
- DNS64: messages after saving appear right above the section the page jumps to – a failed deletion of an upstream used to look like "nothing happens" (#231).
- Healthchecks: website addresses without `http://`/`https://` are treated as `https://` (with certificate check); with a certificate warning, a redirect to unencrypted HTTP counts as down (#234).
- PROXY64: after an internet outage the CDN64 tunnel no longer stays stuck on the TCP fallback, switches back to QUIC by itself and closes broken connections (e.g. WebSockets) towards the service right away.
- Dashboard: the whole header of a card leads to its page, not only the arrow (#228).
- Navigation: the version number at the bottom left links to the changes on GitHub (#147).
- Monitor64: multiple selection of services on the host page – stop reporting, report again or ignore together, adopt ignored ones together (#182).
- Healthchecks, Monitor64, IPAM64: entering tags suggests the ones already in use (#193).
- IPAM64: addresses without a name get the host name from the router (via DNS64), e.g. with DHCP on the FRITZ!Box.
- Dashboard: incidents of paused checks are shown grey as "Paused" under "Last incidents" instead of red.
- AI interface (MCP): IPAM64 in the description and in `api_reference`, plus user management; more fields for Monitor64, DNS64 (list hints, records from IPAM64) and PROXY64 streams (CDN64).
- Local API: description (`openapi.json`) completed for Monitor64, DNS64, IPAM64, CDN64, AD/LDAP, environment and cluster; `GET /api/group` also returns role, disabled and source for user conflicts.

## 1.7.9 – 2026-11-18

- Monitor64: switch "Query SMART values" on Proxmox VE, PBS, TrueNAS and agent accesses – when off, sleeping hard disks stay in standby (Proxmox VE woke them about every 30 minutes, #215).
- Monitor64: reminders go to the currently configured channels instead of those of the first message (after switching from SMS to the app the reminder still came by SMS).
- Monitor64: small pulsing state dot next to "Monitor64" in the navigation (green, yellow-orange, red).
- Monitor64: values can be confirmed as "fine" (e.g. SSD wear 100 %) – until the value gets worse or for good; previously only for state rules.
- Monitor64: the overview shows the hosts right below the counters ("Problems" and "Recent" cards removed, new "Problems" counter card); the tile sparkline is labelled CPU · 24 h.
- Monitor64: clicking a service opens a dialog with a large history chart and all values as a table (including SMART); settings and thresholds via the gear in the row, also as a dialog.
- Monitor64: "Mark as resolved" only appears on problems where it has an effect – for a value that is still not fine the next poll reopened the problem right away (acknowledgement gone); acknowledge it there, it is resolved automatically.
- DNS64: the limit for blocklist rules follows the memory instead of a fixed 4 million – 4 to 32 million, e.g. about 16 million with 8 GB.
- Healthchecks: status pages load instantly – after the cache expires the page is rebuilt in the background instead of making the visitor wait 1–2 s.
- Notifications: SMTP senders with a display name ("Monitoring <monitoring@example.com>") work – sending used to fail with "501 Invalid domain name"; the name now shows as sender (#209).
- Notifications: Matrix rooms from room version 12 (room ID without ":server") can be entered (#212).

## 1.7.8 – 2026-11-17

- Monitor64: SNMP values (e.g. disks of a QNAP NAS) no longer jump to "Unknown" for a few minutes now and then when the device briefly returns an incomplete table – the last state applies for up to 10 minutes (#204).
- Monitor64: Linux agent 0.1.11 also starts on Raspberry Pi OS 32-bit with a 64-bit kernel (e.g. Raspberry Pi 3B+, previously "status=31/SYS"); for existing installations run the install command again (forum 5205).
- PROXY64: the CDN64 quota now counts domains and subdomains separately (Free 1 domain and 2 subdomains, Home/Supporter 5 and 5, Business and Company 10 and 25 domains with unlimited subdomains); the tile shows both.
- DNS64: the device table under device groups sorts the “Group” column by the selected group (#207).
- PROXY64: country block "allow only these countries" – networks on the allow list now also apply when Docker hides the origin (forum 5189, #187).
- Healthchecks: overview, detail page and `/api/metrics` open instantly again on large databases instead of after about 13 s (#197).
- Healthchecks: HTTPS and certificate checks trust the own CAs of the certificate management (#190).
- Healthchecks: a newly joined cluster node also gets the existing checks (#194).
- Healthchecks: the status page editor scrolls along at the edge when moving entries with the mouse (#196).
- Notifications: SMTP signs in with LOGIN on servers that only offer `AUTH LOGIN` (e.g. hosted Exchange) instead of failing with "5.7.4 Unrecognized authentication type" (#205).
- Settings: the "Add passkey" button appears again under "My account" (#206).
- Environment: help icon linking to the documentation on the Environment, access and add node pages (forum 5193).

## 1.7.7 – 2026-11-17

- PROXY64: live views hung since 1.7.6 (e.g. Dockhand live status and logs, server-sent events and streams over HTTP/2) – fixed (forum 5202; CDN64 modes 2 and 3 with cdn64-edge 0.22.7).
- CDN64 servers (cdn64-edge 0.22.6, already rolled out): UDP port mapper (e.g. WireGuard) – downloads often did not get going at all or only at a few Mbit/s in all modes; the reflection protection no longer chokes the start.
- Monitor64: Windows agent 0.1.10 – "Reboot required" is no longer permanently "yes" just because Windows wants to delete leftover files on the next start (PendingFileRenameOperations); the reason is readable.
- Monitor64: intended state – when e.g. "Port without link" reports on an unused port, the service dialog lets you confirm that this is fine: until the state changes or permanently. Works for all state rules.
- Monitor64: the UniFi access now also monitors UniFi Drive, e.g. a UNAS Pro with an API key – pools, disks (state, temperature, sectors), CPU, RAM, network ports and system. Monitor64 detects whether Network, Drive or both run.

## 1.7.6 – 2026-11-16

- PROXY64: uploads via CDN64 dropped to almost zero after a short time in speed tests (e.g. OpenSpeedTest behind nginx, in Chrome and Firefox, over HTTP/2 and HTTP/3) – fixed. HTTP/3 via CDN64 is also steadier in both directions.

## 1.7.5 – 2026-11-16

- Settings: new page "My account" for every user with language, time zone, password, appearance, two-factor sign-in, passkeys and SSO links (before under "General"; also reachable via the user name at the top right). The update settings are in one row again.
- DNS64: easier DHCP network setup – interface from a list, the network is filled in, address range and router move along with the network.
- Installation without Docker: Debian package (`.deb`) for amd64, arm64 and armhf – system service `node64` under its own user, data in `/var/lib/node64`, settings in `/etc/default/node64`; download at the GitHub release (`releases/latest/download/node64_amd64.deb`) and at ipv64.net/node64/deb/.

## 1.7.4 – 2026-11-16

- Monitor64: on RHEL, Oracle Linux and other systems with dnf, "Reboot required" is no longer permanently "yes" and the updates no longer fail with "Read-only file system" (agent 0.1.9, also via SSH, #169).
- Health checks: whois check for .ch and .li domains works (block format of the SWITCH registry, RDAP server without IANA entry, #170).
- DNS64: rewrites with an IP address as target return the address instead of NXDOMAIN (IPv4 for A, IPv6 for AAAA, #174).
- IPAM64: own logo in the overview, on the dashboard and under Settings → Modules.
- PROXY64 1.56.6 (security): requests via the Docker gateway (bridge network) no longer count as home network – access lists with private networks, "own network only" and the home network exemption of the limits do not apply to them; a hint recommends `network_mode: host`.

## 1.7.3 – 2026-11-15

- DNS64: DNS rebinding protection (on by default; if your own domain points to devices in your home network publicly, add it as an exception in the settings); new home network CAs only cover local and own names, an existing CA can be replaced by a restricted one with a button.
- DNS64 (security): in the Docker bridge network, queries through the Docker gateway are refused (unknown origin); hint on the pages, network_mode: host recommended, the gateway can be added as a client network if needed.
- Honeypot64 (security): in a Docker bridge network the gateway address no longer counts as local – the info page and `/metrics` need the token from there, syslog accepts it only if listed on its own.
- PROXY64 1.56.4 (security): connections passed through via CDN64 over HTTP/3 only apply to their own name (as over TCP); connections without SNI meet the TLS rules of the proxy host.
- PROXY64 1.56.5: HTTP/3 via CDN64 (mode 1) no longer drops after about 10 seconds with some clients; streams via CDN64 no longer forward UDP to known amplifier services (e.g. DNS, NTP).
- CDN64 servers (with their update): the port mapper in mode 3 no longer forwards UDP to known amplifier services (e.g. DNS, NTP, memcached); stricter limits for UDP answers, passed-through HTTP/3 and logins on the tunnel port; the cache keeps HTTP and HTTPS apart.
- Honeypot64 (security): forged senders no longer lead to blocks; syslog accepts only private networks by default (no longer 100.64.0.0/10); the firewall helper never blocks its own IPv6 /64 and keeps existing connections.
- Security: "Read only" no longer sees the code for linking to ipv64.net (page and API); the self-update accepts only manifests of the "Stable" channel in that channel.
- Monitor64 agent 0.1.8 (security): a key restricted to addresses (`from=`) keeps its restriction on a key change – if you use `from=` with cluster keys, add the addresses of the other nodes. The installation checks the agent file before starting it: the command in the assistant names the checksum of the checksum file; without it, `install.sh` checks its new signature (OpenSSL 3.0 or newer). Silent connections from foreign networks no longer block the first sign-in of a node.
- Health checks: the message "private or reserved address" no longer names the resolved IP; stricter checks of node data on the ipv64 servers (with their update).
- DNS64 (security): names from Docker labels only with a local suffix, in local zones or under allowed suffixes (new setting "More suffixes" – add your own domain there); CSV export of own records protected against formulas; unencrypted upstreams only accept matching answers; blocklists together at most 4 million rules.

## 1.7.2 – 2026-11-15

- Environment (security): a session opened via Environment can no longer create or change credentials (API and MCP keys, passkeys, 2FA, SSO link, password) – they used to apply without the limits of the session; if duties are open on the target node (new password, 2FA), you land on its sign-in page. If the target node does not know the address of the opening node (e.g. access through another name, added nodes), the sign-in must be confirmed there once. The "Environment → Sign-in" switch also applies on the target node. Revoked access keys no longer count as a failed attempt on every page view and no longer slow down other keys; the status of added nodes is kept briefly instead of being fetched on every view.
- Health checks: same channel on several linked nodes – the alert can no longer be lost entirely, a reachable node is preferred, the digest after quiet hours comes only once (forum 5172). Recovery during maintenance, "unchecked" sent afterwards and reminder only after the outage alert (with the update of the ipv64 servers).
- IPAM64 import and custom DNS64 filter rules: files and rules above 1 MB no longer fail at the general size limit (before 403 or "invalid JSON").
- PROXY64: access log file with shortened addresses from the start; PROXY headers from cluster nodes behind a NAT no longer supply a private source address ("home network only" access lists), short DNS errors no longer empty the list of node addresses (#138).
- User management: roles from AD/LDAP groups are rechecked in the directory every hour and on passkey sign-ins (deleted, disabled, no group = role gone). A refused LDAP or SSO sign-in removes the groups, and without a fresh check they count for at most 24 hours (LDAP) or 7 days (SSO). Changing server, service account or TLS requires the bind password again. An unreachable directory shows its own notice instead of counting as a failed attempt. Failed sign-ins answer equally late.
- IPAM64 (new, module, off by default): IP address management for IPv4 and IPv6 – prefixes with hierarchy, status, VLAN and tags, fixed addresses and ranges, merged with DHCP and local DNS of DNS64, Monitor64, Healthchecks, PROXY64 and the neighbour table; grid and list on one page (block overview for large networks and IPv6), free blocks, "next free address", limited network scan, cluster sync, API `/api/ipam64`. Fixed addresses can get a local DNS record (A/AAAA, PTR) and a DHCP reservation in DNS64 right away; addresses inside the DHCP range are excluded there automatically. A setup assistant takes over existing data from DNS64; dynamic IPv6 prefixes from the provider are moved along with their AAAA records when they change. "Scan & conflicts" shows duplicate addresses, foreign devices, leases versus fixed addresses and unknown devices (with vendor) and reports new conflicts via notifications. Plus CSV import with preview, Prometheus (`node64_ipam64_*`) and MCP area IPAM64 (read only). Based on a community draft (UlrichSchwarz).
- IPAM64: fixes from the code review – among others child prefixes in DHCP networks (pool, zone, free addresses), check before writing to DNS64, "hand over to DNS64" in the whole cluster, sync without back and forth, finding for double assignment in the cluster, IPv6 prefix change only via the own interface and all or nothing, no false alarms on device swaps.
- DNS64: fixed addresses, exclusions in the DHCP range and A/AAAA records from IPAM64 are labelled and, while IPAM64 runs, only changeable there; new exclusions in the DHCP range (addresses the DHCP server never assigns).
- DNS64: Mullvad is no longer an upstream preset (Mullvad shut down its public DNS; if switched on it stays as an own upstream, #162); blocklists with IP addresses instead of domains get a hint instead of "0" entries (#164).
- DNS64: a router service on the same host (radvd, odhcpd) is detected before the first own RA – after a restart devices no longer lose their IPv6 default route; RS from "::" are answered. Also: the IPv4 lease counts for device names next to IPv6 neighbours, hosts lines with a tab in the own lists are kept, custom rules read hosts lines like the blocklists, IP addresses no longer count as domains in blocklists, Docker networks attached later no longer count as "from outside", the reserve node no longer stalls during DHCP failover.
- Monitor64: code review findings – secret required again when switching to SNMP and for a new host address (it went to the new target before), protection against replayed SNMPv3 traps without expiry again; "accept fingerprint" works again, SMART dialog in a cluster, acknowledgements in a cluster, missing value of a running service "unknown" instead of green, UniFi detection, SNMP profiles, mailcow, FRITZ!OS version after an update, host names per RFC 1123; updates after `pkg upgrade` or via SSH current after about a minute (agent 0.1.7, #159).
- Monitor64: Proxmox cluster – migrated VMs and containers no longer count as vanished; they move with settings and history to the host of the new node, or keep being monitored if that node is not set up. For HA resources the target state comes from the HA configuration (#165).
- DynDNS: IPv6 "prefix only" and "prefix + interface ID" can take the prefix from a specific interface instead of the IPv6 seen from outside, e.g. with two uplinks (#154).
- User management: "Read only" no longer changes the node's time zone along with their own (only administrators set it), and for sync conflicts with ipv64.net sees only name, type, time and reason, no longer both versions (they contain check parameters and channel settings; API: `local`/`server` are `null`).
- User management: two simultaneous changes (also via the cluster) can no longer both disable, demote or delete the last active local administrator.
- Cluster: a code from the authenticator app is now valid only once in the whole cluster with user sync. Choosing the own user version whose 2FA secret cannot be decrypted on the node is refused instead of breaking 2FA on all nodes.

## 1.7.0 – 2026-11-14

- User management (new, Settings → User management): several local users with the roles "Administrator" and "Read only", groups with a role, disabling, setting a password or letting it be set on first sign-in, 2FA reset, ending sessions; switch "2FA required for everyone". The last local administrator always stays. The former "Sign-in" page (SSO, forward auth) is now a tab there; your own passkeys and SSO links are under Settings → General.
- User management: sign-in via AD/LDAP (Active Directory, OpenLDAP and others) with connection test – users are created on first sign-in when they are in a mapped group. SSO can optionally create users from the group claim (off by default).
- User management: "Read only" sees all pages but only changes their own account; backups, exports, private keys, passwords and tokens go to administrators only. API keys have the role of their user. API: `/api/users`, `/api/groups`, `/api/auth/2fa-required`, `/api/auth/ldap`, `/api/auth/oidc-groups`.
- User management: "Reset 2FA" also removes the user's passkeys. Forward-auth sign-ins are exempt from the 2FA requirement and "set password on first sign-in" (2FA at the service in front); the UI now says so.
- PROXY64: "Read only" no longer sees the values of custom request headers (e.g. `Authorization`) – only the names, value `***`.
- Cluster: user sync now carries role, disabled state and groups; new areas user groups and AD/LDAP (including required 2FA). The 2FA secret is now stored encrypted. `node64 reset-password` makes the user an active local administrator again.
- Environment (new, under System next to Cluster): this node and the members of the cluster with status and version in one place. "Open" signs you in on the other node with your user (same ID via user sync, one-time ticket, your role never grows), otherwise you land on its sign-in page. New cluster area "Environment → Sign-in" (on by default). A ticket only works when sent from the opening node and never replaces an existing sign-in of another user.
- Environment: add nodes outside the cluster ("Add node", address and optional access key). Without a key the list shows status and version; with the access key of the other node "Open" signs you in there (only you as the user who entered the key; role never grows). Create and revoke accesses on the other node under "Access for other nodes"; the key is shown only once. The connection is bound to TLS like in the cluster, a man in the middle gets neither key nor sign-in. New cluster area "Environment → Added nodes" (on by default), API `/api/environment`.
- Monitor64: Redfish with HPE iLO 4 also via a DNS name (#141).
- Monitor64: FRITZ!Box access without fingerprint – no longer fails after a FRITZ!OS update (new certificate) (forum 5134).
- Monitor64: macOS helper volumes, Time Machine and temporary mounts no longer preselected in the Prometheus access; long mount paths wrap (#114).
- Monitor64: a host address like "10.0.0.2.16" (typo) is rejected instead of being accepted as a host name (forum 5175).
- Cluster: joining a copied node (cloned VM, copied data folder) names the cause instead of "HTTP 400 cannot pair with itself" (forum 5174).
- PROXY64: with HTTP/3, e.g. the OPNsense web GUI no longer returns `400 Bad Request` (GET reached the target with a body of unknown length, #157).
- Monitor64: Linux agent 0.1.6 – updates current about a minute after `apt upgrade` & co. instead of up to an hour later (#159); "Reboot required" correct again despite the service hardening, hint about pacman-contrib on Arch (#158).
- Settings: "Changelog" link to the GitHub release next to an offered Node64 update.
- Healthchecks: same channel of its own (e.g. ntfy) on several linked nodes – problems and recoveries from ipv64.net now arrive once instead of once per node (forum 5172; with the update of the ipv64 servers).
- MCP: all modules readable (configuration of node, health checks, Monitor64, DNS64, PROXY64, DynDNS, certificates, Honeypot64, notifications, new Sonar64) – still read-only and without secrets; changes go through the REST API, the new tool `api_reference` shows the AI the right endpoints (#152, #153).

## 1.6.0 – 2026-11-14

- Monitor64: Redfish with HPE iLO 4 (308 redirect) and addresses with a path (#141); separate mounts with source "none" (virtiofs) kept apart (#140); short SNMP gaps (QNAP) bridged instead of "unknown" (#136); firmware updates of FRITZ!Box, MikroTik and UniFi warn right away (forum 5134).
- Monitor64: problems of hosts in a maintenance window collapsed at the end of the problem list (#142); "Reboot required" also when a newer kernel is installed (#130); smartctl_exporter and node_exporter on macOS (RAM/swap) in the Prometheus access (#135, #114).
- Monitor64 agent 0.1.5: mounts with source "none" separately (#140), kernel comparison for "Reboot required" (#130).
- Healthchecks: "Measuring nodes" shows the nodes' current names when creating a check and in the details instead of old ones (#134).
- Healthchecks: Status pages – order entries freely (arrows or drag and drop), plus headings and dividers as entries of their own; existing pages stay as they are (#131, #102).
- Honeypot64: New top list of requested domains/subdomains (Host/SNI) at the web trap and PROXY64 decoy, top 20 in the period (#113).
- Certificates: RSA 4096 keys as well; the key type (ECDSA P-256, RSA 2048/4096) can be changed for existing certificates and applies from the next renewal (#62).
- Certificates: New DNS provider "netcup CloudDNS (REST API)" for domains on the new netcup name servers (netcup.firstns.cc …), API key only (#108).
- DNS64: Custom filter rules in AdGuard/Adblock style (`||example.com^`, `@@||example.com^`, domains, hosts lines) directly in the UI; per-device rules via device groups (#70).
- DNS64: Blocked queries show the blocklist or rule in the query log (also live); new "Check domain" lookup: which list contains a domain (#122).
- DNS64: The description of own PTR or A records is shown as client name in the query log and top clients (#119).
- DNS64: No more false "ports not published" notice when port 53 is bound to a single host IP (#137).
- DNS64: Custom classic upstreams (e.g. a local Unbound) appear in the upstream overview again.
- PROXY64: The country block decides by the location of the address (DB-IP) instead of the country the network is registered in – AWS/Azure Frankfurt and company networks registered in the US now count as DE (#139). New: `GET /api/cdn64/geo/lookup` shows which country applies.
- PROXY64: Connections with a PROXY header from an untrusted source show up in the container log and the access log; new switch "Also accept PROXY protocol from the nodes of the own cluster" follows address changes (#138).
- PROXY64: No more "421 Misdirected Request" with HTTP/2 and a wildcard certificate (Safari) when the certificate covers the host (#132).
- PROXY64: Access log also as a file `/data/cdn64/access.log` (nginx combined with host, e.g. for CrowdSec), with size limit (#74).
- PROXY64: Switch "Nextcloud: redirect /.well-known/caldav and carddav" under Advanced (#101).
- PROXY64: Locations collapsed with "+ Add location" (#78); the country block input suggests countries after every comma and shows country names (#54).

## 1.5.9 – 2026-11-13

- Interface: new design as default – sidebar with groups (overview, modules, system), orange accent, Inter and JetBrains Mono fonts, light and dark on equal footing (community draft). The previous look stays available under Settings → Appearance → Design → "Classic".
- Healthchecks: the image of the empty check list no longer overflows the screen on phones.
- Monitor64: new access UniFi (API of the Network Application, API key or read-only admin) – devices, ports with PoE, internet connection, clients, alarms, updates.
- Monitor64: new access MikroTik (RouterOS 7 and later, REST API, read-only) – system, sensors, interfaces, Wi-Fi clients, BGP/OSPF, update status.
- Monitor64: disks show all SMART values as a dialog at the push of a button (attribute table or NVMe/SAS values, model, serial number, firmware) – complete with agent 0.1.4, via SSH and via Proxmox VE/PBS.

## 1.5.8 – 2026-11-13

- PROXY64: requests aborted by the visitor count as 499 instead of 5xx errors (#120); the asset cache only stores responses to requests with cookies if the target explicitly marks them as public.
- Honeypot64: the configured web trap start page also applies to requests without a matching proxy host.
- DNS64: MAC addresses without a MAC group (#79); sorting by time in query log, devices and blocklists (#80, #123); the "ports not published" notice mentions the host firewall.
- Healthchecks: module alerts also reach portal channels such as Discord, webhook or the IPv64 App (#95, #127); status pages without incidents that lay entirely within maintenance (#75); Monitor64 host tags in the status page filter (#102); maintenance windows also apply to alerts sent by the ipv64 servers in hybrid mode (#129).
- Interface: with colour scheme "System" pages no longer flash light while loading (#124); module logos on the dashboard lead to the module (#110); placeholders in input fields are lighter and italic.
- Login: initial setup, two-factor codes and recovery codes are safe against concurrent requests; a one-time code is accepted only once, and the failed-attempt limit applies reliably to the second factor as well.
- Image: Go 1.27.4 (security fix in net/http), go-jose 4.1.6.
- Startup: with `user: "0:0"` access to the Docker socket is kept after switching to user 65532 (#121).
- Monitor64: bugs fixed – "Save override" under thresholds (#107), warning that stayed with "GB free" (#109), empty SNMP table reported as a failed partial query (#98), second disk on an identical USB adapter was missing (#84), category "Proxmox" for Unraid VMs (#87); a changed certificate (e.g. FRITZ!Box) can be accepted again during the test (#121).
- Monitor64: the Proxmox token hint explains privilege separation – with it (default in the web UI) the token itself also needs the PVEAuditor role.
- Monitor64: "Edit" as a button of its own on the host page (#126); maximum backup age for Proxmox Backup Server is configurable; "Test connection" shows the connected address and the host key type; in the Docker bridge network the SSH wizard no longer puts the container's address into `from=`.
- Monitor64 agent 0.1.3: file systems no longer all "read-only" (#97), start on UGREEN NAS/UGOS (#96), automatic update under SELinux (#100).

## 1.5.7 – 2026-11-12

- Startup: host folder as `/data` without permission trouble (Synology, UGREEN …) – with `user: "0:0"` Node64 hands the folder to user 65532 and then keeps running without root (other user via `NODE64_UID`/`NODE64_GID`); if `/data` is not writable, the message names the owner and the fix.

## 1.5.6 – 2026-11-11

- Monitor64: new access FRITZ!Box (TR-064) – internet connection, DSL values, throughput, FRITZ!OS update.

## 1.5.5 – 2026-11-11

- Monitor64: Raspberry Pi – the power supply is now read via `vcgencmd` or the kernel's alarm; the previous query wrote a warning to the kernel log on the Pi and found nothing on Raspberry Pi OS 13 (agent 0.1.2).

## 1.5.4 – 2026-11-11

- Monitor64: new access Proxmox Mail Gateway – services, mail queue (with threshold), mail flow, quarantine, ClamAV signatures, cluster and updates; login with a user of the role "Auditor".
- Monitor64: new access mailcow – containers, mail storage, mail queue and quarantine via the mailcow API (read-only key).
- Monitor64: inodes are monitored together with the file system (own threshold, warning from 80 %, critical from 90 %).
- Monitor64: Btrfs – missing devices and device errors per file system; ZFS – pool fragmentation.
- Monitor64: Raspberry Pi – own tile, service "Power supply" (under-voltage, throttling); the agent (0.1.1) now also runs on Pi Zero and Pi 1.
- Monitor64 agent 0.1.1: failed attempts before login also count per IPv6 /48 (an attacker with many /64 no longer holds all slots); agents update automatically.

## 1.5.3 – 2026-11-11

- Monitor64: hanging accesses report "unreachable" instead of silently staying OK; explicitly chosen default channels get all messages; reminder for unreachable hosts; no "unknown" for push hosts after a restart; pausing visible right away; Prometheus label `service` with names; more robust cluster sync (acknowledgements, history, responsibility, keys).
- Monitor64: security – a new access target requires the secret again; push tokens no longer in clear text in exports; limits for agent reports; SNMP traps per sender; PVE/PBS with IPv6 zone; Podman CPU on 2 cores; several UI fixes (wizard, problems, dialogs); faster (ETag, indexes).
- Monitor64: card on the dashboard; problems appear under "Recent incidents" together with the health checks.
- Monitor64: host page and list view readable on tablets and smartphones (services table fits the screen).
- Monitor64: IPv6 throughout – host address also as `[2001:db8::1]:2222`, IPv6 without brackets for the Prometheus exporter and Docker (`tcp://`, `ssh://`), link-local addresses with a zone (`fe80::1%eth0`) also for Proxmox VE, PBS, TrueNAS, Unraid and server BMC.
- PROXY64: with the reachability check switched off, the host no longer stays red ("unreachable") in the overview; health checks on the target still work.
- PROXY64: security – location access lists can no longer be bypassed via `/%5Cadmin` (IIS/Windows targets); host headers no longer override anything on the node's own pages (no-store, X-Frame-Options, login); a gRPC header no longer bypasses the limit to the target.
- PROXY64: `;jsessionid=` addresses (Tomcat/Jetty) work again; upgrades other than WebSocket (kubectl, Docker API) with the automatic protocol; 1xx no longer logged as status; Traefik headers follow label changes.
- DNS64: security – DHCP no longer assigns zone device names (spoofed MAC), DECLINE only for the own address, RA list limited; DHCP only hands out the node as DNS when DNS64 runs and applies changed settings right away; new interfaces and addresses without restart; cluster without double leases when the connection is broken; no own RAs next to radvd/odhcpd.
- Health checks: status page editor – after sorting the list, "remove" deleted the wrong entry.
- Health checks: in a cluster with older nodes, the update no longer deletes Docker/Proxmox checks on the older nodes.
- Notifications: Monitor64 entries in the log lead to the host (so far nowhere).
- SSO login: changed own CAs apply immediately to the provider's keys (JWKS) too; no more open connections per login.

## 1.5.2 – 2026-11-11

- Monitor64: PBS commands in the wizard also grant `Audit` to the user.
- Monitor64: own logo.
- Monitor64: "all"/"none" buttons for new services; monitor containers with Podman too (Docker-compatible API via `podman.socket`).
- Monitor64: SNMP ports of MikroTik switches and routers (RouterOS, e.g. CRS305) now show up.
- PROXY64: reachability check per host can be switched off (targets without a web interface); country blocking with the shortcut `EU` and suggestions after the first country (#54).
- Status pages: health checks and Monitor64 systems as separate sections ("Services", "Systems"), in the editor too.
- Health checks: failed beats are also striped – distinguishable from OK with red-green colour blindness too.
- Certificates: Let's Encrypt certificates optionally with an RSA key (RSA 2048) – e.g. for older devices like Synology DSM 6 that cannot import ECDSA (#62).
- SSO login: the node also trusts its own CAs for the SSO provider – e.g. authentik with a certificate from the own CA (so far "The SSO provider is not reachable …").
- Honeypot64: live map with a "new attacks only" switch (#51).
- AI interface (MCP): Monitor64 as its own area with four read-only tools – overview, host with services and values, problems, maintenance.
- AI interface (MCP): more read-only tools for DNS64 DHCP (leases, fixed addresses, foreign DHCP servers), status pages (state per entry) and the cluster.
- API: Monitor64 in the API docs (OpenAPI, page API) – all endpoints under `/api/monitor64/…` with requests and responses.
- Dashboard shows a notice when a new version is available.

## 1.5.1 – 2026-11-10

- PROXY64: a location's access lists and blocks can no longer be bypassed with spelling variants of the path (`/SECURE`, `/secure.`, `/secure%20` …) – important for targets like IIS or Windows.
- Monitor64: in the overview's list view, hosts stay together by group; clicking a column sorts within each group, and the order survives the automatic refresh.

## 1.5.0 – 2026-11-10

- **Monitor64 (new module, off by default):** monitor systems with thresholds and history – Linux, Windows and FreeBSD via the Monitor64 agent (also behind NAT in push mode, with an icon in the Windows taskbar and automatic updates), Linux without an agent via SSH, Proxmox VE, Proxmox Backup Server, Docker, TrueNAS, Unraid, server BMCs (Redfish), UPS (NUT), Prometheus exporters and SNMP devices including traps. Services are discovered and never adopted automatically; thresholds in three levels, problems with a timeline and acknowledgement, maintenance windows, notifications via the node's channels, entries on the status pages, Prometheus export. In a cluster one node monitors each host and a backup node takes over on failure. Switch it on under Settings → Modules.
- Healthchecks: **Attention:** Proxmox VE and Docker have moved to the module Monitor64. The update deletes the previous Proxmox/Docker checks and systems with their data (also at ipv64 and in the cluster) and does not migrate them – please set them up again in Monitor64.
- Healthchecks: a permanently failing online check no longer uses up the daily quota every 20 seconds – once the outage is confirmed, the normal interval applies again.
- DNS64: blocklists over 64 MB are shortened visibly (hint on the list) instead of being cut off silently.
- DNS64: Apple device profiles (`.mobileconfig`) install on macOS and iOS (#60).
- Certificates: own certificates as PKCS#12 (`.p12`/`.pfx`) upload reliably – previously about one file in fifty failed with “data truncated”.
- Certificates: for ipv64 domains (and other providers) the node checks the TXT record at the right nameservers again, even if the container has a search domain with a wildcard CNAME (e.g. your own domain at Cloudflare) – so far issuing failed with “not visible on … ns.cloudflare.com”. Same fix for DynDNS and the DNS healthcheck.
- PROXY64: security headers from “Advanced” and HSTS apply to every response of the host, including block, error and sign-in pages; headers middlewares from Traefik labels are taken over.
- DNS64: DHCP server as its own menu item (opt-in, off by default, no port until turned on) – networks per interface/VLAN, fixed addresses, dry run, detection of other DHCP servers, ARP check, PXE/netboot; host network or macvlan only (#59).
- DNS64 DHCP: metrics in Prometheus (usage per network, requests, results, other DHCP servers).
- DNS64: IPv6 DNS via router advertisement (opt-in, on the DHCP page) – the node announces itself as DNS server, also for Android; addresses still come from the router. Plus a view of the routers in the network with a hint if the router names a different DNS server (#59).
- DNS64 DHCP: devices get names like `laptop.home.lan`, fixed addresses straight into a device group, networks behind a DHCP relay, cluster sync (networks, fixed addresses, leases) and a standby node that only steps in when the primary node is really gone (#59).
- PROXY64: redirect on denied access per location – visitors turned away by the access list are sent to a configurable address with 302 instead of the error page (e.g. Vaultwarden `/admin` only from the LAN); logins stay unchanged (#55).
- DNS64: block and allow lists understand AdGuard rules with a single bar – `@@|name^` exempts exactly this name, `|name^` blocks exactly it (previously ignored silently).
- Certificates: wildcards like `*.lab.domain.tld` at Cloudflare and other DNS providers now also work when a wildcard CNAME points all subdomains home (e.g. to a DynDNS domain).
- PROXY64: HTTP/2 to the target – automatic for https targets, h2c for gRPC (e.g. NetBird), HTTP/1.1 only as a way out (#53). **Note:** https targets that offer HTTP/2 now get HTTP/2; if NTLM/Exchange has problems, set the host to "HTTP/1.1 only" under Advanced.
- PROXY64: PROXY protocol to the target (v1/v2) for "TLS passthrough" and TCP streams, also via CDN64 – the target sees the real visitor address, e.g. mailcow (Postfix/Dovecot) or another reverse proxy (#52).
- PROXY64: redirects with a path at the target and the return address of the access list sign-in no longer lead to foreign sites (found by CodeQL/gosec, #27).

## 1.4.0 – 2026-11-08

- DNS64: add several blocklists at once and edit your own blocklist as a text field (#19); allow lists from the web that win over every blocklist.
- DNS64: block services with a click – about 40 services such as TikTok, YouTube, Discord or ChatGPT, per group and in schedules (#19).
- DNS64: label and tags per device in groups, with filter and search (#24).
- DNS64: own records from Docker labels (`node64.dns.name`), following address changes and disappearing with the container (#18).
- DNS64: your own blocklist and the import of allowed domains understand hosts lines; at most 64 enabled blocklists, beyond that you get a message.
- DNS64: the query log shows the answer of custom records or NODATA (#50); client names come from the group, then your own PTR/A records, then the router (#49).
- PROXY64: path at the target (#43), locations can block or answer with fixed content, "allow only the locations" (#11), "Advanced" per location.
- PROXY64: custom error page per host, optionally also for 5xx of the target (#38); access lists with `allow self` and DNS names (#32); maintenance and error pages reach visitors in CDN64 mode 2; tables readable in dark mode.
- Health checks: take over a device from DNS64 as a check (#20); status pages with 24 h, 7, 30, 60 or 90 days.
- Certificates: 8 more DNS providers, e.g. LuaDNS, hosting.de, Netlify – now 35 (#39).
- Honeypot64: web profile FortiGate (SSL VPN), default on port 10443 (#36).
- Security: updated dependencies and Go 1.27.3 (vulnerabilities in klauspost/compress, crypto/x509 and go-pkcs12 fixed); security checks in the build with govulncheck, gosec, CodeQL and Trivy (#27).

## 1.3.0 – 2026-11-08

- PROXY64: block common exploits no longer blocks sign-ins – OAuth/OIDC (Home Assistant, Keycloak, Authelia, Nextcloud) and WebDAV pass, real attacks are still blocked; addresses on the allow list are exempt.
- PROXY64: behind another proxy (e.g. Traefik, HAProxy) the real visitor address arrives via PROXY protocol v1/v2 – only from listed addresses.
- Sign-in: SSO accepts ID tokens with every signing algorithm the provider lists – RSA, EC, EdDSA and HS256 with the client secret (e.g. Authentik without a signing key) (#46).
- Certificates: wildcards like `*.sub.domain.tld` with Cloudflare and other DNS providers work even with your own internal zone for the subdomain (split DNS) – the provider's zone is determined via public resolvers (#45).
- Healthchecks: if the target network rejects a connection (e.g. no IPv6 port forwarding on the router), the message now says so instead of just "permission denied". The tooltip of a red pill no longer flickers.

## 1.2.0 – 2026-11-08

- PROXY64: the CDN64 self-test shows the round trip time and packet loss of your line per server and warns from 0.5 % that the line slows down downloads via CDN64; the node reports the values to the CDN64 servers.
- DNS64: no more false warning about unpublished ports (`-p`) with Docker macvlan or ipvlan, e.g. Unraid `br0`/`bond0` (#23, thanks to @sangandi).
- DNS64: in "in order" mode a failed upstream is skipped instead of being asked again on every query and is resumed in the background; REFUSED leads to the next upstream (#37).
- PROXY64: in maintenance mode the access list now applies before the maintenance page – custom HTML can no longer be fetched without signing in (#33).
- Sign-in: linking an SSO account (e.g. Authentik, Pocket ID) works again in Chrome and Safari – the browser blocked the redirect to the provider (Content Security Policy `form-action`, #40, #41).
- MCP and API keys: reloading the page after creating a key no longer creates another one (#44).
- Notifications: when you add an e-mail or SMS channel via ipv64, the confirmation code now arrives by itself; "Send code again" requests a new one if needed. The code only applies to exactly this channel and this address or number.
- Certificates: DNS-01 with other DNS providers waits as long as the provider needs (at least 10 minutes, e.g. 15 for netcup and IONOS, 20 for Gandi); domain plus wildcard no longer fail at the fixed 20-minute limit. If `_acme-challenge` points via CNAME to another zone, Node64 checks the target. While waiting, the log shows the state every minute, and a time limit names the step.

## 1.1.0 – 2026-11-07

- DNS64: mDNS bridge – names like printer.local and device names from your own network come via mDNS, also for devices in the VPN and other networks (switch in the settings, off by default). With the switch on, DNS64 also detects the router's own suffix.
- PROXY64: the button for CDN64 servers and connections now opens its dialog under Status pages and Redirects too.
- Local API: everything the interface can do now works via the API too – e.g. CDN64 protection, CDN64 servers and connections, local DNS and Docker sync (PROXY64), "All as check", Docker connection test and SSH keys (Healthchecks), dynamic zones with TSIG (DNS64), preferred node (DynDNS), early warning and decoy certificate (Honeypot64), DNS check (certificates), update settings, MCP, users, e-mail/SMS via ipv64 and linking by code. Sign-in methods (password, 2FA, passkeys, SSO, forward auth) deliberately stay in the interface.
- PROXY64: changing the allow list via the API no longer switches off the blocklists; missing fields stay unchanged.
- PROXY64: faster uploads over HTTP/3 in CDN64 mode 1 – visitor packets travel through the tunnel as QUIC datagrams, one lost packet no longer holds up the others (with CDN64 servers from cdn64-edge 0.21.0).

## 1.0.1 – 2026-11-05

- Certificates: new DNS provider do.de (API token), now 27 providers.
- Cluster: the "What is synced" switches now apply to the whole cluster – switching on or off on one node is adopted by all others automatically, a new node adopts the switches of the node it joins through (the other members keep theirs).
- Cluster: changes (e.g. notification channels) reach the other nodes faster; a nudge during a running sync was lost until the next round.
- Updates: after an update the page and the API no longer show the version just installed as "new". "Install now" downloads in the background (no abort after 60 s behind a reverse proxy), an error shows up in the settings and the log afterwards. New channel option "Automatic" (follows the running version). The "release candidate" channel that was saved unintentionally in the alpha days no longer applies on stable versions.
- Healthchecks: errors with your own SMTP server name the server and the step ("timeout" instead of "context deadline exceeded") and give a hint for a blocked port, port 465 without TLS or TLS against a server without TLS.

## 1.0.0 – 2026-11-04

- First stable version: Node64 is public. No more alpha/beta from now on; new versions come as release candidates and then as stable versions.
- Updates: the channel “Preview (alpha/beta)” is now called “Release candidate”. The image tag `latest` only points to stable versions; release candidates get `rc`.

## 0.12.0-alpha.39.1 – 2026-11-03

- Healthchecks: the Proxmox Backup Server instructions give the Audit role to the user and the token (one alone is not enough).

## 0.12.0-alpha.39 – 2026-11-03

- Healthchecks: if ipv64 is briefly unreachable, online checks keep their last state with a note (!) instead of “Not monitored”.
- PROXY64: CDN64 servers and connections can be chosen per proxy host instead of per tunnel (Business and Company, button in the CDN64 column).

## 0.12.0-alpha.38.1 – 2026-11-03

- Healthchecks: e-mail, SMS and app channels of the ipv64 account can be chosen in a check's alerting even without health check sync.

## 0.12.0-alpha.38 – 2026-11-03

- Healthchecks: Proxmox nodes in maintenance ("offline is fine") no longer make the system "partly impaired"; the confirmation can be undone with a button.
- Interface: links with a trailing slash (e.g. from a notification) open the page instead of "not found".
- DNS64: top lists of the overview as a full list with pages, search and sorting ("All" button in the cards).
- Interface: tables can be sorted by clicking a column header (an arrow shows the direction).
- Cluster: an entry that a node cannot read no longer stops syncing the other entries.
- Healthchecks: paused online checks, such as a fresh copy, show as "Paused" instead of "Waiting".
- v64 Blocklist: an address is only listed once three independent accounts have reported it, for every type of attack
  (previously two with login attempts were enough while few accounts were reporting); from 151 reporting accounts 2 %
  without a jump.
- v64 Blocklist: a sensor that reported both anonymously and with a key no longer counts twice; research scanners no
  longer show as listed in the IP lookup.

## 0.12.0-alpha.37 – 2026-11-02

- Interface: Healthchecks, Honeypot64 and PROXY64 show their own logos (menu, dashboard, page headers), light and
  dark.
- PROXY64: Business and Company choose per tunnel in the CDN64 column how many CDN64 servers it uses and how many
  connections per server; changes keep the remaining connections running.
- PROXY64: a failover of the CDN64 servers is visible: dashboard, CDN64 column (“srv08 → srv09”) and log.
- PROXY64: load balancing of the CDN64 servers without interruption; the log names the move.
- PROXY64: buttons in the CDN64 column show a spinner while saving; the column itself shows a spinner until all
  connections to the CDN64 servers are up.
- PROXY64: When the list of CDN64 servers changes, tunnels to the remaining servers keep running without
  interruption.
- Interface: hint texts much shorter (details are in the docs); the API page shows a short sentence instead of the long
  description, endpoint details as a tooltip.
- Honeypot64: Reporting to ipv64 now also works without an API key – anonymously, without an account; without a key
  only when switched on explicitly.

## 0.12.0-alpha.36 – 2026-10-30

- Honeypot64: New traps for ADB, Modbus, Siemens S7 and BACnet (read only, reply never larger than the request).
- Notifications: SecNtfy is now called “IPv64 App”; you only enter the device token, the server is fixed.
- Healthchecks: Own channels for a single VM, container or node are saved again, even if the field still said
  “inherit”.
- Honeypot64: Traps can “look vulnerable” and then show older, known vulnerable versions (e.g. Apache 2.4.49, OpenSSH
  8.2p1); attracts more targeted attacks.
- Healthchecks: In Proxmox VE a node can also be marked as “offline is fine” (maintenance); once online again, it is
  monitored normally again.
- Healthchecks: For Proxmox VE and Docker, one button adds all guests or containers of a system as checks at once.
- PROXY64: With log level debug, the request log contains everything without throttling – also hosts without request
  log, unknown names, TLS errors and stream connections.
- Honeypot64: Connections from the own public IP are no longer reported, so trying things out yourself no longer ends
  up in the rankings or the JA4 list.

## 0.12.0-alpha.35 – 2026-10-30

- Healthchecks: Proxmox and Docker checks can be assigned to a different subgroup by hand when editing, e.g. when two
  Proxmox clusters have the same name.

## 0.12.0-alpha.34 – 2026-10-30

- IPv6: thorough check that IPv4 and IPv6 are treated alike. Blocks and limits count IPv6 per /64 (honeypot blocks
  in PROXY64, password lockout of status pages, honeypot sensors SIP/SNMP); IPv4-mapped networks (`::ffff:…/N`) in
  block, allow and access lists now match; X-Forwarded-For with `[IPv6]:port` is recognised.
- PROXY64: with a full address table the DoS protection counts coarser instead of without a limit; home network
  devices with a global IPv6 address count as home network; Docker containers in IPv6-only networks are reachable.
- Health checks: IPv6 addresses without brackets for Proxmox VE/PBS, Docker and HTTP checks are recognised
  correctly; names like `fcbayern.com` no longer count as private targets, `::ffff:10.0.0.1` and similar do.
- DNS64: upstreams with a link-local address (`fe80::1%eth0`), device setup via an IPv6 address, PTR for the own
  IPv6 network and AAAA records improved; notice when a fixed bind address covers only IPv4 or IPv6.
- DynDNS: a fixed IPv6 address written differently (e.g. upper case) no longer causes needless updates.
- Honeypot64: the own location is determined via IPv6 when there is no IPv4.
- v64 Blocklist: IPv6 is scored and listed per /64; changing the address inside the own network no longer escapes the list.

## 0.12.0-alpha.33 – 2026-10-30

- PROXY64: New "Security" tab for blocklists, DoS protection and Honeypot64. "Access lists" now has an allow list and
  your own block list for all names; honeypot blocks can be lifted or allowed permanently there. The block list also
  applies on the CDN64 servers.
- Health checks: Proxmox VE and Docker show a small badge in the overview when a newer version exists (just a hint,
  no notification).
- Health checks: monitor Proxmox Backup Server – the host system like a Proxmox node, plus datastores (usage,
  estimated full), backups and failed tasks for information.
- Health checks: Proxmox Backup Server – alarm when a datastore fills up ("used from", default 90 %) or is expected
  to be full soon ("full in less than … days", default off).
- Health checks: Proxmox VE shows all storage (local per node, shared once) with usage and reports full storage
  ("Storage used from", default 90 %).

## 0.12.0-alpha.32 – 2026-10-29

- Cluster: when pairing, an outdated API key no longer wins over a newer one in the cluster, and removing the key
  also reaches members that were unreachable while a new node was paired. Rejected entries are retried with a growing
  interval (up to 6 h) and are no longer lost when fetching is interrupted.
- PROXY64: bandwidth per proxy host, "TLS pass-through" and stream – limit download and upload in Mbit/s (unlimited by default), above
  it traffic is slowed down instead of cut off.
- PROXY64: streams in one table – names for streams only with their CDN64 state and their ports together.
- Certificates: domain plus wildcard via DuckDNS, Hurricane Electric or RFC2136 work again (these providers hold only
  one TXT value and are checked one after another again). The DNS-01 check also requires several stable rounds via
  public resolvers, and a value that becomes stable shortly before the deadline still counts.
- Health checks/cluster: nodes without their own link check the account limits for online and hybrid checks and
  forward pushes directly to ipv64; the forwarding node is determined the same way everywhere.
- API log: check tokens in the path are shortened.
- Health checks: after changing quiet hours, limits or the name on a linked node, its state stood still until
  reconnecting; one-time full sync after the update.

## 0.12.0-alpha.31 – 2026-10-29

- Database: the last three backups before migrations are kept instead of five (saves several hundred MB per node).
- PROXY64: names for streams only – a stream (TCP/UDP) goes to the internet via CDN64 without a proxy host or target;
  neither HTTP nor HTTPS answers under the name.
- Security: databases (node, DNS64 query log, PROXY64 statistics) and their backups are readable only by the node
  user (before 0644, readable by every user on the host); existing files are fixed at startup.
- Certificates: domain plus wildcard (`example.ipv64.de` + `*.example.ipv64.de`) via DNS-01 failed at Let's Encrypt
  ("Incorrect TXT record"); both challenge values are now set at the same time, and Node64 waits until all
  nameservers return the value several times in a row (the ipv64 nameservers briefly alternate old and new).
- Healthchecks: a change from the portal made at the same time as a change on the node was lost on the node; it now
  arrives (also needs the new hubs).
- Healthchecks/cluster: changes of a node without link made outside the cluster reach the portal right after
  rejoining (before only after a restart).
- Settings → Logging: "Log API requests" (opt-in: off, API key only or all). Every request to /api/ then shows up
  as a log line with method, path, status, duration, IP, user and API key name – no contents, secrets masked. Also
  via `PUT /api/logging` (`api_log`).
- Healthchecks/cluster: nodes without their own ipv64 link can create and edit online and hybrid checks when a
  linked node in the cluster is reachable.
- Cluster: when a node with an API key joins a cluster in which the key was removed earlier, the others take its
  key – before, the joining node lost it. A node without a key that moves to another cluster no longer removes the
  key there.
- Cluster: a rejected entry (e.g. status page with the same slug, user to choose) is retried every 5 minutes and
  arrives once the conflict is resolved on one side – before, only after it changed again on the other node.
- Healthchecks: Proxmox VE and Docker – "Stopped is correct" on a stopped or exited guest shown as a problem: one
  click and the state is fine (no all-clear message). A backup that briefly starts a stopped guest no longer makes it
  "should run" (previously a false "stopped" alert after the backup).

## 0.12.0-alpha.30 – 2026-10-28

- Healthchecks: Proxmox VE and Docker checks show a real latency (ping to node, guest or container, otherwise the API
  response time) instead of 0 ms.
- Certificates/cluster: identical entries (certificate with key, ACME CA with EAB, DNS account, CA) are merged once
  when joining, merely similar ones stay separate; different ACME accounts are no longer overwritten but offered for
  choice on the cluster page.
- Cluster: new areas "Status pages" and "Channels" (notifications, mainly for nodes without ipv64.net), off by
  default; items set up exactly the same on two nodes beforehand are merged instead of appearing twice.
- Cluster: new module “Node” (off by default) – enter the ipv64 API key only once (same account or the node has none
  yet, never another one; takeover in the audit log) and sync general settings (time zone, self-update, MCP on/off).
- Cluster: nodes without an ipv64 account can join a cluster with an account; a node getting the cluster's account
  (e.g. via the API key) or losing it no longer suspends anything. Two different accounts in one cluster are still
  never possible.
- Cluster: new area "Users & login" (users with password, 2FA and SSO links, SSO setup), off by default; passkeys,
  sessions and forward auth stay per node, users with the same name but different content are offered for choice on
  the cluster page, the last user of a node is never deleted. Other users of the node can be deleted under Login.
- DynDNS/cluster: new area "DynDNS" (off by default) syncs names and settings; only one node updates at a time, if it
  fails another one takes over automatically (preferred node selectable on the DynDNS page).

## 0.12.0-alpha.29 – 2026-10-28

- Internal improvements.

## 0.12.0-alpha.28 – 2026-10-28

- Internal improvements.

## 0.12.0-alpha.27 – 2026-10-28

- Security: fixed the findings of a large code review – among others PROXY64 location access lists, hosts via CDN64 only
  under the published name, crashes from crafted packets (Honeypot64 on arm/v7, DNS64), sign-in (memory, redirect,
  X-Forwarded-For, CSRF), backups without program files.
- Healthchecks: incidents, maintenance windows, dependent checks and flapping alert reliably; status pages honour
  "show uptime/history" in JSON too.
- Sync and cluster: large data is split, sync no longer stalls.
- Self-update and certificates: safe rollback, minimum version against the image, public certificates before own CA.
- PROXY64: Docker/Traefik labels with protection that cannot be mapped give a switched-off host instead of an
  unprotected one; fixes to forward auth and API keys.
- DynDNS: confirmation when several names from the account are added at once.
- Healthchecks: checks measured only by this node are alerted by the node itself even when linked (ipv64 mail/SMS/app
  via the API, own channels directly); other portal channels are still sent by ipv64.

## 0.12.0-alpha.26 – 2026-10-28

- PROXY64: CDN64 statistics explain when there are no protection figures in the period yet.
- PROXY64: TLS per BSI TR-02102-2 selectable per proxy host.
- PROXY64: access lists with authentik, Authelia, oauth2-proxy or an own auth service (forward auth), API keys for apps
  and scripts, user name passed to the target on request. Traefik middlewares with forwardAuth are taken over.
- PROXY64: proxy hosts from Docker labels (`node64.proxy.host`/`port`, optionally Traefik labels too), new Docker tab,
  off by default.
- PROXY64: new defaults for overload protection (fewer connections per IP and in total), hint on the right value per
  device size.
- Sign-in: SSO with authentik works, the issuer URL may end with "/" (#6).
- Honeypot64: the overview numbers stay complete even when the limit of stored events is reached; a hint shows this (#7).

## 0.12.0-alpha.25 – 2026-10-27

- PROXY64: the proxy host list fits on narrower screens.
