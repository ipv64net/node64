# Changes – Honeypot64

## 0.28.0 – 2026-12-10

### New
- Decoys with an emulated API, switchable in the service catalogue and part of the “full” profile:
  - **Open Docker API** (2375): version and inventory requests get fixed, made-up answers. If a bot pulls an image, creates or starts a container or runs something in it, this is confirmed and only recorded – image, command and the conspicuous switches are in the event (`docker=create,image=…,privileged,bind=…,cmd=…`). There is no container and no connection to the node's own Docker integration.
  - **Kubelet with anonymous access** (10250): `/pods` and `/healthz` answer like a misconfigured node; commands in pods (`/run`, `/exec`) are only recorded (`kubelet=run,pod=…,cmd=…`).
  - **Elasticsearch with indices** (9200): the node shows three made-up indices. Deleting them and leaving a note is confirmed and recorded (`es=delete,index=…`, the note as the start of the payload); nothing is stored.
- New traps in the “full” profile (instead of the plain TCP ports 445 and 27017):
  - **SMB** (445): negotiation and NTLM sign-in. User, domain and computer name are recorded (new kind `smb:bruteforce`); the response to the challenge is not stored, every sign-in is rejected. No shares, no file system.
  - **LDAP** (389, TCP only): sign-in with credentials (new kind `ldap:bruteforce`) and search requests.
  - **MongoDB** (27017): looks like a database without access control. Delete commands and the note left by ransom bots are confirmed and recorded (`db:exploit`), nothing is stored.
- More bait files: `docker-compose.yml`, `.git-credentials`, `.npmrc`, `.docker/config.json`, `config/database.yml`, `.kube/config`, `terraform.tfstate`, `backup.sql.gz`, `backup.zip`, `www.tar.gz`. Plus a bait SSH key (`id_rsa`, `id_ed25519`) – if someone offers it to the SSH trap, `token:used` with `token=sshkey` is created – and an address (`ADMIN_URL` in `.env`) that exists only in the bait files: whoever requests it has read a bait file (`token=adminurl`).
- Device roles as templates in the service catalogue (NAS, virtualisation host, web and developer server, router, smart home, office): a coherent selection for one device instead of every service on one address.
- Fingerprint for HTTP without TLS as well (`h1:…`, from the order of the header lines) and a hash of the data sent in the event (`sha=…`). The report to ipv64 carries one tool fingerprint per source.

### Changed
- List of known vulnerabilities extended from 126 to more than 200 (among them Netgear, Four-Faith, GeoVision, Edimax, FortiOS, SonicWall, Ivanti, Citrix, OFBiz, CyberPanel, CrushFTP, Telerik, Jenkins, GitLab, XWiki, several WordPress plugins, Ray, Ollama).
- The decoy sign-in pages look like ordinary sign-in pages (still without logos and without rebuilt vendor pages).

### Note
- SMB, MongoDB and the Docker API look like open services from outside. Such connections show up in search engines for open services, and the provider may send a notice. The traps are therefore only in the “full” profile and in the matching roles.

## 0.27.1 – 2026-12-08

### Changed
- Sensor without web interface, firewall helper: the info page lists the v64 Blocklist only if the ipv64 account gets it (a plan from Home / Supporter or a sensor that reported within the last 7 days); the note “not available” is gone. If ipv64 does not know the list token (e.g. regenerated in the account), the page still says so.

## 0.27.0 – 2026-12-07

### New
- Known vulnerabilities by name: if a request to a web trap looks like an attempt on a known, frequently attacked vulnerability, the event carries its number (`cve=CVE-…`) and counts as `http:exploit`. The list (more than 120 vulnerabilities, among them PHP2Shell, React2Shell, Log4Shell, SharePoint, Exchange, Fortinet, Ivanti, many routers and cameras) is built into the program and does not come from a server; new entries arrive with an update. Still nothing is executed.
- Overview: under "What was attacked" the line "Targeted vulnerabilities" (most frequent first); API: `by_cve` in `GET /api/honeypot/stats`.

### Fixed
- When a research scanner (e.g. Censys, LeakIX) fetches a bait file, the event stays `scanner:research` instead of `http:exploit`.

## 0.26.0 – 2026-12-07

### New
- "SSH and Telnet: accept commands" (settings, off by default; without UI `NODE64_HONEYPOT_COMMANDS=1`): a fixed share of credentials appears to work at the SSH and Telnet traps, plus every value from a bait file. The trap records the bot's commands (new kinds `ssh:exploit`, `telnet:exploit`; addresses from `wget`/`curl`/`tftp` as `url=…`) and disconnects after a few lines. Nothing is executed or downloaded; SSH forwarding and SFTP are refused and only recorded (forwarding as `proxy:abuse`). Note: the server then looks like a compromised device and attracts more traffic.

## 0.25.0 – 2026-12-07

### New
- Bait files: on paths such as `/.env`, `/.git/config`, `/wp-config.php.bak`, `/backup.sql`, `/config.json` and `/.vscode/sftp.json` the web traps serve a small made-up file with bait credentials instead of 403 or 404 (`bait=<file>`). The values exist only on this sensor and change daily. If someone uses a value at a trap of the sensor within the following 30 days (password or bearer token), the additional event `token:used` appears. On by default; switch off under Settings "Serve bait files" or with `NODE64_HONEYPOT_BAIT=0`.

### Changed
- The PROXY64 decoy answers under the real names and therefore stays neutral: no bait files and no success reply on web shell paths (404 again as before 0.24.0); recording is unchanged.

## 0.24.0 – 2026-12-07

### New
- Traps without a login, each switchable in the service catalog and part of the "full" profile:
  - **Open proxies:** SOCKS trap (1080, SOCKS4/4a/5) and the decoy "Open HTTP proxy" (3128, 8888). Every request is refused, the requested target is in the event (new kind `proxy:abuse`, credentials as `proxy:bruteforce`). No connection to the target is ever made.
  - **Foreign web shells:** on paths of common web shells (`/shell.php`, `/wso.php`, `/alfa.php` …) the web traps answer with an empty success page instead of 404 – bots then send their commands, which are recorded (`webshell=<file>`) and never executed.
  - **Open AI server:** decoy "Open AI server (Ollama API)" on 11434. Attempts to load a model or run it are `http:exploit` with `ai=<endpoint>`; the paths of Ollama, the OpenAI-compatible API and Jupyter count as exploit paths on all web traps.

## 0.23.3 – 2026-12-07

### Changed
- Firewall helper (sensor mode): the v64 Blocklist is only available with the list token of an entitled ipv64 account (active Honeypot64 sensor or a plan from Home / Supporter). With `NODE64_IPV64_KEY` Node64 still fetches the token on its own. Without a token or without entitlement the list is no longer loaded (previously the daily version) and blocks nothing; the info page shows the reason.

## 0.23.2 – 2026-11-15

### Security
- Docker bridge network: the gateway address (e.g. 172.17.0.1) no longer counts as local – depending on the setup Docker also uses it for access from the internet. The info page and `/metrics` then need the token; the syslog receiver accepts it only if it is listed on its own under "Allowed senders".

## 0.23.1 – 2026-11-15

### Security
- Forged senders no longer lead to blocks: events whose source can be forged without a handshake (UDP traps, dropped packets from firewall logs, IPsec) and syslog messages no longer block immediately in PROXY64; they are still reported.
- Syslog receiver: default senders are now only private networks and localhost, no longer 100.64.0.0/10 (Tailscale, CGNAT) – add it under "Allowed senders" if needed.
- Firewall helper: the host's own IPv6 /64 is never blocked (so far only its own address); existing connections of the host keep working, new connections are blocked.

## 0.23.0 – 2026-11-14

### New
- Top list "Requested domains (Host, SNI)": which domains or subdomains are requested at the web trap and the PROXY64 decoy, top 20 in the selected period (without port, plain IP addresses do not count); API: `top_hosts` in `/api/honeypot/stats` (#113).

## 0.22.1 – 2026-11-13

### Fixed
- The configured "web trap start page" now also applies to the PROXY64 decoy (requests without a matching host); so far it always showed the Matrix page.

## 0.22.0 – 2026-11-11

- Live map: replays of older attacks can be hidden (button next to "Live", remembered by the browser) – the map then shows new attacks only (#51).

## 0.21.0 – 2026-11-08

### New
- Web profile FortiGate (SSL VPN): paths, headers and answers like FortiOS, records logins to the SSL VPN and the management. It is now the default on port 10443 – existing sensors answer there as a FortiGate instead of nginx (#36).

## 0.20.0 – 2026-11-06

### New
- Local API for the early warning: list, add and remove your own networks, fetch hits right away (`/api/honeypot/watch`, `…/watch/check`, `…/watch/{id}`).
- Local API: `POST /api/honeypot/cert` creates a certificate for decoy names like the page does, selects it and creates the DNS records at ipv64 if wanted.

## 0.19.0 – 2026-11-02

### New
- Own logo (light and dark) in the menu, dashboard and page header; shorter hint texts.
- Reporting to ipv64 also without an API key: anonymous, without an account, only with the sensor ID (no node ID).
  Without a key the node only reports once “Report to ipv64” is ticked there explicitly; with a key nothing changes.
  At ipv64 all anonymous reports count together as one account with half trust (they confirm, but never list on
  their own). Without UI: `NODE64_HONEYPOT_REPORT=anon` without `NODE64_IPV64_KEY` reports anonymously
  (`1` stays off without a key so existing sensors don't start reporting unasked).

## 0.18.0 – 2026-10-30

### New
- New traps (service catalog, group router/IoT, in profile “full”): ADB 5555 (open Android boxes, targeted by
  botnets), Modbus/TCP 502, Siemens S7 102 and BACnet/IP 47808/udp. The industrial traps only read and record the
  request (reading = `ics:scan`, writing or controlling = `ics:exploit`); replies are never larger than the request,
  BACnet does not reply at all. ADB accepts the connection, records requested commands as `iot:exploit` and closes
  right away – nothing is executed or downloaded.

## 0.17.0 – 2026-10-30

### New
- “Look vulnerable” per trap (service catalog, column “Vulnerable”; headless `NODE64_HONEYPOT_VULNERABLE`): http,
  https, ssh and mysql then show older, known vulnerable versions – e.g. Apache 2.4.49/2.4.50, nginx 1.18/1.14 with
  PHP 7.4, OpenSSH 8.2p1/7.9p1, Webmin 1.890–1.920, Grafana 8.0–8.3, MySQL 5.7 or MariaDB 10.3. Off by default.
  Attracts more targeted scanners and exploit attempts; capturing stays the same, nobody gets in.

## 0.16.3 – 2026-10-30

### Fixed
- Connections from the own public IPv4 or the own IPv6 /64 are no longer reported to ipv64, just like LAN
  connections: neither as a source nor with their samples. Trying things out yourself (e.g. with the browser) no
  longer counts as a contribution to the rankings and the JA4 list.

## 0.16.2 – 2026-10-30

### Fixed
- SIP and SNMP: the per-source limit now really applies per /64 for IPv6; rotating addresses from one network no longer
  fill the table and blind the sensors for everyone else.
- Live map: without a public IPv4 (IPv6-only connection) the location is detected from the public IPv6.

## 0.16.1 – 2026-10-28

### Fixed
- Sensor: fixed a crash from crafted lengths in MikroTik API and SNMP on 32-bit systems (arm/v7); parser errors no longer
  stop the service.
- Log rules: firewall rules apply only to the device's syslog lines; attacker text (user agent, user name, disconnect
  text, HELO) no longer selects the IP in sshd and Postfix rules.
- SNMP and SIP (UDP, spoofable source) no longer trigger an instant PROXY64 block; per-source limit per /64 for IPv6.
- Report to ipv64: no events are lost when the stored state was lost.
- The live map shows late events; the log sensor skips FIFOs and other special files.

## 0.16.0 – 2026-10-28

### Fixed
- Overview: the numbers (events, source IPs, login attempts for 24 hours and 7 days) and the chart dropped after cleanup
  once the limit of stored events was reached (issue #7). They now come from counters per minute and per source IP that
  are only deleted after the retention period, so they stay complete. Existing events are taken over on update.

### Changed
- Hint on the overview when the limit is reached: rankings, map and event list then only go back to the oldest stored
  event.
- The limit is enforced every 10 minutes instead of hourly, so the database does not grow beyond it.

## 0.15.2 – 2026-10-27

### Changed
- Live map in full screen: the side panel sits bottom left over the Pacific instead of top right (it covered China and
  Japan), the logo top left. Applies in the container and on ipv64.net.

## 0.15.1 – 2026-10-27

### Changed
- Live map: the "Arcs now" figure in the bar below the map is gone (container and ipv64.net).

## 0.15.0 – 2026-10-27

### New
- Local block list: new option "Block detected attackers in PROXY64", in simple and expert mode, on by default. IPs the
  honeypot detects as attackers (login attempts, exploits, port scans, scanners) are blocked by PROXY64 right away for
  all hosts and streams. This works without reporting to ipv64, so the honeypot protects your own proxy directly.
  Private addresses and exceptions are never blocked; duration (default 24 hours) and the list with "Unblock" are under
  PROXY64 → Access lists. If PROXY64 is not running, the setting says so.

## 0.14.6 – 2026-10-27

### Fixed
- Report to ipv64: with the template "PROXY64 only" (`proxy`, the default), ipv64.net rejected the report
  ("sensor.profile must be one of …", 422). The portal now accepts `proxy` (portal file `api_v2_honeypot.php`).
- Log sensor: every file or pattern now has a "Remove" button (bin) that removes the row and saves right away. Before,
  the only way was to clear the row.
- The last report error is shown on the overview and settings pages only as long as no report was accepted after it.

## 0.14.5 – 2026-10-27

### New
- Firewall helper (mode without web interface): without `NODE64_IPV64_LIST_TOKEN`, Node64 fetches the list token at
  start with `NODE64_IPV64_KEY`. Entitled accounts (contributors and all plans except Standard) automatically get the
  live version of the v64 Blocklist, others the daily list.

## 0.14.4 – 2026-10-27

### Changed
- Firewall helper (mode without web interface): the v64 Blocklist is a single list now; former sub-lists in
  `NODE64_FIREWALL_LISTS` (e.g. `v64_ssh`) count as `v64`.

## 0.14.3 – 2026-10-27

### Fixed
- Live map: the fixed arc of a selected country of origin was only a hairline; now at full width.
- Label boxes no longer catch clicks – clicking a country (event filter) works again.
- "Pause" also stops arcs that were just scheduled; after a quick resume the highlight of your own country stays
  correct. When the location changes, the old country no longer stays highlighted.
- The label of your own country stays while arcs are still arriving (it flickered before).
- Older attacks are replayed only in a tick without new attacks (as described), never twice.
- Small country as location (e.g. Singapore): the target point lights up while arcs arrive.
- Tuvalu was placed outside the right edge of the map.
- Settings: the country list is sorted by language (Austria/Österreich at O, not after Cyprus), and the page no longer
  waits up to 6 seconds while the node looks up its public IPv4.
- Mode without web interface: notice "IP country data: DB-IP.com" at the map and country list of the info page.

## 0.14.2 – 2026-10-26

### Improved
- Live map: labels smaller and in a dark grey, semi-transparent box; text always 10 px, however large the map is
  (it was very large in full screen).

## 0.14.1 – 2026-10-26

### Improved
- Live map labels: flag and country code at the source and target of each arc (hidden where they would overlap),
  faint country names of the active countries, your own country lights up while arcs arrive.
- Compact numbers below the map, also outside full screen: attacks of the last hour, countries of origin, top 3
  origins with flag, top kind and arcs now.

## 0.14.0 – 2026-10-26

### New
- Live map in full screen (button next to "Live", Esc exits): map across the whole screen, side panel with the arcs
  currently shown and the top countries of origin of the last hour. Clicking a country keeps its arc and shows the
  kinds of attacks from there. Node64 logo in the corner of the map.
- Several arcs at once (up to three new ones per tick, at most twelve on the map), only from real attacks; replays
  stay fainter and are marked as replays.
- Location of the sensor can be set ("Location of the sensor": automatic or pick a country; without web interface
  `NODE64_HONEYPOT_COUNTRY`), e.g. for a hosting provider's server abroad. Target of the arcs here and – with the
  report to ipv64 – on the live map of ipv64.net. Display only, not used for rating.
- Small countries without an area on the map (Singapore, Hong Kong, Malta, Liechtenstein, Monaco and others) get a
  fixed point: arcs from and to them are drawn now.
- Country data by location: ipv64.net now delivers countries from DB-IP (location of the address instead of the
  holder's head office, gaps from the RIR data). Notice "IP country data: DB-IP.com" at the map.

## 0.13.0 – 2026-10-26

### New
- Simple mode and expert mode (switch at the top of the settings). Simple mode is the default: pick a template
  (recommended: "Only via PROXY64"), with the list of ports to forward to the node in the router (e.g. 22/tcp,
  161/udp), the start page of the web trap, notification and reporting to ipv64. All previous settings (single
  services and ports, profiles, certificate, limits, log sensor, syslog, sign-in watch) are in expert mode.
- Phone: "Recent events" shows one card per event instead of a wide table.
- Early warning with details: every hit says why the address was noticed – per origin (honeypot, log, syslog), service,
  port, kind and rule with a count, plus sensors, accounts, events and lists (last 14 days, never sensors or content).
  In the list of recent hits and in the notification (needs the current ipv64.net; older hits have no details).
- Start page of the web trap selectable: gateway terminal in Matrix style (default) or a plain sign-in form. Also
  applies to bots PROXY64 hands to the honeypot.

- Live map: on the country map of the overview, arcs fly from the source of an attack to your sensor (colour per kind,
  pulsing target, details on hover), with the latest attacks listed below. New attacks first; when nothing new comes
  in, older ones from the last hour are replayed fainter (map only). "Live" button to pause, no animation with
  "reduce motion". The target is the country of the node's public IPv4. API `GET /api/honeypot/live`.

### Changed
- "Report to ipv64" is on by default for new setups (takes effect once the central API key is set; reporting starts
  with the first run, nothing from before). Without a key, saving leaves the switch unchanged.


## 0.12.0 – 2026-10-26

### Changed
- New start page of the web trap (`/`, also for bots PROXY64 hands to the decoy): a fictional gateway terminal
  ("NODE-07 // Gateway") instead of the plain form. The form really submits (POST username/password), credentials are
  captured as before; after an attempt it shows "ACCESS DENIED". No third-party brands, no external resources. The
  other decoys (WordPress, phpMyAdmin, admin) stay plain.

## 0.11.0 – 2026-10-25

### Added
- “Only via PROXY64” preset next to minimal, standard and full: the honeypot opens no ports of its own and only gets
  what PROXY64 passes on – requests that match no host and those recognised as malicious (blocklists, reported
  attackers, exploit patterns, AI bots). Which kinds is set in PROXY64 under Access lists → Honeypot64.

### Changed
- “Only via PROXY64” is the new default. Anyone who already saved a preset or a custom selection keeps it.

## 0.10.0 – 2026-10-22

### Added
- HTTPS traps with a web server profile and the new mail traps with TLS (SMTPS 465, IMAPS 993, POP3S 995) can
  optionally present a valid certificate from the certificate manager. It can be created directly for plausible decoy
  names (DNS-01 via ipv64, optionally with A/AAAA or CNAME records). Profiles that are self-signed in the original
  (Proxmox, Webmin, NAS …) stay self-signed. The requested name (SNI) is recorded with every event.
- Watch for the Node64 login (rule `node64/login@1`): from 5 failed logins in 10 minutes per public IP (configurable)
  one event without credentials, with a notification, an instant block via PROXY64 (with its opt-in) and reporting to
  ipv64. Counted: password, TOTP, passkey, SSO, API and MCP keys. New row in the overview.
- Headless mode: `NODE64_HONEYPOT_PERSONAS`, `NODE64_HONEYPOT_HOSTNAME`, `NODE64_NAME`.

## 0.9.0 – 2026-10-22

### Added
- Service profiles per port: SSH as OpenSSH Debian 12, Ubuntu 24.04 or Dropbear (matching banner, algorithms and
  RSA/ECDSA/Ed25519 host keys), Telnet as BusyBox or Linux login, MySQL 8.0 (caching_sha2_password) or MariaDB
  10.11/11.4, web as nginx, Apache, Proxmox VE, Webmin, Home Assistant, Grafana, NAS or Elasticsearch (headers, status
  codes, unauthenticated API responses, certificate like the original, no logos).
- Defaults per port (8006 Proxmox, 10000 Webmin, 8123 Home Assistant, 3000 Grafana, 5000/5001 NAS, 9200 Elasticsearch,
  otherwise nginx), selectable in the trap service table, configurable trap hostname.
- Hostname, versions and certificate data vary per sensor and stay stable (derived from the sensor ID), so sensors
  don't share one fingerprint. Device logins with their own profile only answer on that profile's port.

## 0.8.1 – 2026-10-21

### Fixed
- Port overview (Settings › Ports): trap services and the syslog receiver report why a port is not open; a syslog port taken by another part in the meantime is shown as configured with the error instead of not at all.

## 0.8.0 – 2026-10-20

### New
- Country map on the overview: world map with countries coloured in five levels by events in the selected period (logarithmic, light/dark), tooltip with flag, name, events and source IPs, legend. Clicking a country filters the event list by that country (no JavaScript needed). Map data Natural Earth 1:110m (public domain) embedded, nothing is loaded from the network. The same map (7 days) on the info page of the headless mode.
- Filter by country: `GET /api/honeypot/events?country=DE`, in the web interface `/honeypot?country=DE`.
- Dashboard card with more information: events 24 h with trend versus the previous 24 h, top 3 countries as flags, most attacked service, reporting to ipv64 (off/ok/error with time), failed trap services with a hint, requests via PROXY64.

## 0.7.0 – 2026-10-20

### New
- Flags on Windows too: small flag font (Twemoji, CC-BY 4.0) in the web interface that only applies to country flags.
- Attacker origin: flag (emoji), country code and name as tooltip next to every IP in the event list and top sources, in the new-attacker notification and on the info page of the headless mode. New ranking “Origin by country” with coloured bars (events and source IPs per country). Country data from ipv64.net (`country_ranges.txt.gz`, daily, only downloaded when changed, cached in `/data/geoip/`), only while Honeypot64 runs; without data everything keeps working without countries.
- “What was attacked” in colour: bars per service, port and kind, split into login/brute force, exploit, scan, probe and log/syslog; decoys and detected devices as their own small ranking.
- API: `country` on events and top sources, `by_country`, `country_unknown` and `by_decoy` in the statistics. Prometheus `node64_honeypot_events_by_country_total{country}`.

## 0.6.0 – 2026-10-20

### New
- Service selection as a catalog: all trap services with switch, editable port, decoy choice and state ("free", "used by …", "open"); presets Minimal/Standard/Full, "Enable all free", "All off", extra entries for services on several ports; the text list stays under "Advanced". API `GET /api/honeypot/catalog`. Duplicate ports are checked per protocol (161/udp and 161/tcp do not conflict).
- Working together with PROXY64 (opt-in in PROXY64): decoy for requests without a matching host, analysis of accesses with rules `proxy64/*@1`, instant blocking of conspicuous IPs in PROXY64. Line on the overview and Prometheus `node64_honeypot_proxy_*`.

## 0.5.0 – 2026-10-20

Phase H6.

### New
- Login traps for databases and remote access: PostgreSQL (5432, cleartext password), MySQL (3306, switch to cleartext password, otherwise user only), MSSQL (1433), Redis (6379, plus commands that would change the configuration reported as attacks), RDP (3389, user name from the connection request), VNC (5900, login attempt).
- MikroTik API (8728, with TLS 8729), SNMP (UDP 161, community strings, never replies) and SIP (UDP 5060, scanners and digest logins, short replies never larger than the request).
- Fingerprints of attack tools: JA4 (HTTPS and TLS on TCP ports) and HASSH (SSH) in the event list, top list and report to ipv64.
- Profiles use the new traps instead of plain TCP ports; UDP services are registered as UDP in the port management.

## 0.4.0 – 2026-10-20

### New
- Login traps for FTP (21), SMTP (25/587, AUTH PLAIN/LOGIN, no relay, relay attempts are reported), POP3 (110), IMAP (143) and MQTT (1883): record user name and password and reject every login. Also selectable as own services (`ftp 21`, `smtp 587`, …) and in the mode without web interface via `NODE64_HONEYPOT_SERVICES`.
- Profiles: `standard` with FTP, SMTP, IMAP, MQTT and further ports (3306, 6379, 8006, 8123, 8291), `full` with many more ports of common web interfaces and services.
- Web decoys recognise the login calls of common devices and interfaces (routers such as FRITZ!Box, Speedport and OpenWrt, firewalls and SSL VPN, NAS, UniFi, Home Assistant, Proxmox, Grafana, Jenkins, Webmin, Portainer) and answer with a plain rejection in the matching format; user name and password are recorded, the device is in the detail (`device=…`).
- Credentials of all login traps go into the report to ipv64 (before only SSH, Telnet, HTTP/HTTPS).

## 0.3.0 – 2026-10-20

Log sensor, syslog receiver and early warning for your own networks (phase H5).

### New
- Early warning (tab "Early warning"): manage your own networks (stored at ipv64), your DynDNS IPs are watched automatically; hits are fetched every 30 minutes and sent as one bundled notification. Networks without proof only report IPs that are listed on the v64 Blocklist, DynDNS IPs report every sighting. Needs the central API key, not the report setting.
- Log sensor: reads logs of real services (sshd, nginx/Apache/Caddy, Postfix/Dovecot, Proxmox, Nextcloud, Vaultwarden, Gitea/Forgejo, Home Assistant) and detects attacks with bundled, versioned rules above a threshold. Files with format under Settings › "Log sensor and syslog", suggestions for common paths at the push of a button; paths below `/host/log`, `/var/log` and `/data/logs` are allowed (mount `-v /var/log:/host/log:ro`, for `auth.log` also `--group-add 4`).
- Syslog receiver on UDP and TCP (one port, e.g. 514) for routers and firewalls (MikroTik, OPNsense/pfSense, FortiGate, Sophos, UniFi); allowed senders only (default private networks and localhost). The port is checked against the port management like the traps (UDP and TCP).
- From real logs only IP, kind, service, port, count and rule are stored and reported – no user names, passwords, paths, user agents or content. Samples in the report to ipv64 come from the honeypot only; sources carry `source` (`honeypot`, `log`, `syslog`) and the rule.
- State per file (e.g. "no read permission – container needs --group-add 4") and of the syslog receiver in the settings, on the overview and in `GET /api/honeypot/status` (`logs`).
- Event list with sensor (honeypot, log, syslog) and rule, filter by sensor (also `GET /api/honeypot/events?source=`); statistics with a top list of sensors (`by_source`).
- Prometheus: `node64_honeypot_events_total{kind,source}` with the real source, `node64_honeypot_log_lines_total`, `node64_honeypot_log_file_ok{path}`, `node64_honeypot_syslog_messages_total`, `node64_honeypot_syslog_denied_total`.
- Mode without web interface: `NODE64_HONEYPOT_LOGS`, `NODE64_HONEYPOT_SYSLOG_PORT`, `NODE64_HONEYPOT_SYSLOG_ALLOW`; state on the info page. No profile switches the log sensor on by itself.
- Export/import of the settings including log sensor and syslog; if the syslog port is taken on the target node, syslog stays off.

## 0.2.1 – 2026-10-20

### Fixed
- When first switched on, the module briefly opened the ports of the default profile before an own selection applied.
  Now everything stays closed until the settings have been saved once.

## 0.2.0 – 2026-10-20

Reporting to ipv64 (phase H2).

### New
- Switch "Report to ipv64" (off by default, needs the central ipv64 API key): every 10 minutes, source IPs with kind, service, port and count as well as samples (credentials from the honeypot, paths, user agents, start of payloads with SHA-256) are sent to ipv64 in format `schema: 1`. The data feeds into the v64 blocklist as soon as the evaluation at ipv64 is running.
- Never reported: your own IP and sources from private or reserved networks (RFC 1918, CGNAT, loopback, link-local, ULA, documentation ranges); they stay visible locally.
- The period since the last successful report is sent (at most 7 days, in pieces of at most one hour, six hours when catching up more than a day, gzip, at most one report per 2 minutes); after an outage it catches up, on errors with backoff (Retry-After is respected). Without events a short sign of life is sent so ipv64 can count active sensors. Switching it on starts a new period.
- Fixed sensor ID per installation (UUID); version, profile and mode are sent along.
- State (last report, last error, next attempt, reported source IPs today/since start, sources last rejected by ipv64 with reason) on the overview, in the settings and in `GET /api/honeypot/status` (`report`).
- Prometheus: `node64_honeypot_report_last_success_timestamp`, `node64_honeypot_report_errors_total`, `node64_honeypot_report_sources_total`.
- Mode without web interface: reporting is on when `NODE64_IPV64_KEY` is set (switch off with `NODE64_HONEYPOT_REPORT=0`); state on the info page and in `/metrics`.

## 0.1.0 – 2026-10-20

First version (phase H1): lightweight low-interaction honeypot as a module with web interface.

### New
- Trap services SSH, Telnet, HTTP/HTTPS (neutral login decoys) and any TCP port: logins are accepted and always rejected, nothing is executed, no outgoing connections.
- Profiles `minimal`, `standard` and `full` or a custom selection (service, port, decoy); port scan detection and limits per source IP.
- Port check via the node's port management: ports that PROXY64, DNS64, streams or the web interface have open are a field error for a custom selection; a profile leaves them out and says so.
- Honeypot64 page: state of the services, numbers for 24 hours and 7 days (events, source IPs, logins), timeline, top lists (source IPs, kinds, ports, services, user names, passwords, credentials, paths, user agents) and the latest events with payload as text and hex.
- Storage in the node's database: retention (default 7 days) and limit adjustable, delete data.
- Notification about new attackers (off by default): at most one bundled message per hour with the count and the first IPs.
- API `/api/honeypot/status`, `/stats`, `/events`, `/config` (GET/PUT), `DELETE /api/honeypot/events`; changes go to the audit log.
- Prometheus: `node64_honeypot_connections_total{service,port}`, `node64_honeypot_logins_total{service}`, `node64_honeypot_events_total{kind,source}`, `node64_honeypot_unique_sources`, `node64_honeypot_listen_errors{port}`, `node64_honeypot_buffer_events`, `node64_honeypot_dropped_total`.
- Export/import of the settings; dashboard card.
- When the module is off, no port is open and nothing runs.
