package vpn64

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/ipv64net/node64/internal/ipv64api"
	"github.com/ipv64net/node64/internal/module"
)

// Lokale JSON-API des Moduls (Doku: internal/web/static/openapi.json, Tag "VPN64"). Ist das Modul aus: 404. Rolle "Nur lesen": aendernde Anfragen beantwortet der Kern mit
// 403. Eingaben werden streng gelesen (unbekannte Felder = Fehler, hoechstens 64 KiB). Schluessel gibt die API nie
// aus - ausser in der Konfiguration eines Geraets, und die nur an Administratoren, mit Eintrag im Audit-Log.

const maxBody = 64 << 10

func (m *Module) apiRoutes(mux *http.ServeMux, g module.Guards) {
	api := func(h http.HandlerFunc) http.Handler { return g.Enabled(g.Auth(h)) }
	admin := func(h http.HandlerFunc) http.Handler { return g.Enabled(g.AdminAuth(h)) }
	mux.Handle("GET /api/vpn64/status", api(m.apiStatus))
	mux.Handle("PUT /api/vpn64/settings", api(m.apiSettings))
	mux.Handle("GET /api/vpn64/servers", api(m.apiServers))
	mux.Handle("POST /api/vpn64/servers", api(m.apiServerSave))
	mux.Handle("PUT /api/vpn64/servers/{uid}", api(m.apiServerSave))
	mux.Handle("DELETE /api/vpn64/servers/{uid}", api(m.apiServerDelete))
	mux.Handle("POST /api/vpn64/servers/{uid}/rotate-key", api(m.apiServerRotate))
	mux.Handle("POST /api/vpn64/servers/{uid}/devices", api(m.apiDeviceAdd))
	mux.Handle("PUT /api/vpn64/devices/{uid}", api(m.apiDeviceSave))
	mux.Handle("DELETE /api/vpn64/devices/{uid}", api(m.apiDeviceDelete))
	mux.Handle("POST /api/vpn64/devices/{uid}/rotate-keys", api(m.apiDeviceRotate))
	mux.Handle("GET /api/vpn64/devices/{uid}/config", admin(m.apiDeviceConfig))
	mux.Handle("GET /api/vpn64/clients", api(m.apiClients))
	mux.Handle("POST /api/vpn64/clients", api(m.apiClientAdd))
	mux.Handle("PUT /api/vpn64/clients/{uid}", api(m.apiClientSave))
	mux.Handle("GET /api/vpn64/clients/{uid}/config", api(m.apiClientConfig))
	mux.Handle("DELETE /api/vpn64/clients/{uid}", api(m.apiClientDelete))
	mux.Handle("GET /api/vpn64/cloud", api(m.apiCloud))
	mux.Handle("POST /api/vpn64/cloud/jobs/{id}/{action}", api(m.apiCloudJob))
	mux.Handle("POST /api/vpn64/cloud/peers/{id}/follow", api(m.apiCloudPeerFollow))
	mux.Handle("GET /api/vpn64/uplink", api(m.apiUplink))
	mux.Handle("POST /api/vpn64/uplink", api(m.apiUplinkConnect))
	mux.Handle("PUT /api/vpn64/uplink", api(m.apiUplinkSave))
	mux.Handle("DELETE /api/vpn64/uplink", api(m.apiUplinkDisconnect))
	mux.Handle("GET /api/vpn64/uplink/networks", api(m.apiLocalRoutes))
	mux.Handle("PUT /api/vpn64/uplink/networks", api(m.apiLocalRouteSave))
	mux.Handle("GET /api/vpn64/routing", api(m.apiRouting))
	mux.Handle("POST /api/vpn64/routing", api(m.apiRoutingAdd))
	mux.Handle("DELETE /api/vpn64/routing", api(m.apiRoutingDelete))
	mux.Handle("GET /api/vpn64/routes", api(m.apiHomeRoutes))
	mux.Handle("POST /api/vpn64/routes/check", api(m.apiHomeRoutesCheck))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// errCode: Fehler, die der Aufrufer beheben kann, mit Status und Kurzcode; "" = interner Fehler.
func errCode(err error) (int, string) {
	var oe *OverlapError
	switch {
	case errors.Is(err, ErrNotFound):
		return http.StatusNotFound, "not_found"
	case errors.As(err, &oe):
		return http.StatusConflict, "network_overlap"
	case errors.Is(err, ErrPortUsed), errors.Is(err, ErrPortBusy):
		return http.StatusConflict, "port_in_use"
	case errors.Is(err, ErrDupKey):
		return http.StatusConflict, "key_in_use"
	case errors.Is(err, ErrNetFull):
		return http.StatusConflict, "network_full"
	case errors.Is(err, ErrNetSmall):
		return http.StatusConflict, "network_too_small"
	case errors.Is(err, ErrNoEndpoint):
		return http.StatusConflict, "no_endpoint"
	case errors.Is(err, ErrSiteKey):
		return http.StatusConflict, "site_key"
	case errors.Is(err, ErrInviteOwn):
		return http.StatusConflict, "invite_own"
	case errors.Is(err, ErrInviteUsed):
		return http.StatusConflict, "invite_used"
	case errors.Is(err, ErrInviteExpired):
		return http.StatusGone, "invite_expired"
	case errors.Is(err, errBody):
		return http.StatusBadRequest, "invalid_body"
	case errors.Is(err, ErrConfig):
		return http.StatusBadRequest, "invalid_config"
	case errors.Is(err, ErrClientOwn):
		return http.StatusConflict, "client_own"
	case errors.Is(err, ErrClientDup):
		return http.StatusConflict, "client_dup"
	case errors.Is(err, ErrClientMax):
		return http.StatusConflict, "client_max"
	}
	for code, e := range map[string]error{"invalid_name": ErrName, "invalid_port": ErrPort, "invalid_net4": ErrNet4, "invalid_net6": ErrNet6, "invalid_mtu": ErrMTU,
		"invalid_endpoint": ErrEndpoint, "invalid_access": ErrAccess, "invalid_dns": ErrDNS, "invalid_key": ErrKey, "invalid_host": ErrHost, "invalid_home_nets": ErrHomeNets, "invalid_invite": ErrInvite, "invalid_site_nets": ErrSiteNets, "invalid_keepalive": ErrKeepalive, "invalid_network": ErrRouteDest} {
		if errors.Is(err, e) {
			return http.StatusBadRequest, code
		}
	}
	return 0, ""
}

func (m *Module) apiFail(w http.ResponseWriter, err error) {
	status, code := errCode(err)
	if code == "" {
		m.logErr("api", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error", "code": "internal"})
		return
	}
	out := map[string]string{"error": err.Error(), "code": code}
	var oe *OverlapError
	if errors.As(err, &oe) {
		out["network"], out["overlaps"], out["with"] = oe.Net.String(), oe.With.Prefix.String(), oe.With.What
	}
	writeJSON(w, status, out)
}

var errBody = errors.New("vpn64: invalid request body")

// decode liest den Rumpf streng (unbekannte Felder = Fehler).
func (m *Module) decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		m.apiFail(w, errBody)
		return false
	}
	return true
}

func (m *Module) audit(r *http.Request, action, target, details string) {
	if m.g.Audit != nil {
		m.g.Audit(r, action, target, details)
	}
}

type deviceOut struct {
	UID           string    `json:"uid"`
	Server        string    `json:"server"`
	Name          string    `json:"name"`
	Address4      string    `json:"address4"`
	Address6      string    `json:"address6"`
	Access        string    `json:"access"`
	PublicKey     string    `json:"public_key"`
	HasPrivateKey bool      `json:"has_private_key"` // false = Schluessel bleibt auf dem Geraet, kein QR-Code
	Enabled       bool      `json:"enabled"`
	Expires       string    `json:"expires,omitempty"`
	Expired       bool      `json:"expired"`
	Connected     bool      `json:"connected"`
	Endpoint      string    `json:"endpoint,omitempty"`
	LastHandshake string    `json:"last_handshake,omitempty"`
	Rx            int64     `json:"rx_bytes"` // seit der Peer im Kernel steht
	Tx            int64     `json:"tx_bytes"`
	RxTotal       int64     `json:"rx_total_bytes"` // dauerhafte Summe
	TxTotal       int64     `json:"tx_total_bytes"`
	Way           string    `json:"way"`              // direct | cloud | both
	Direct        bool      `json:"direct_connected"` // gerade direkt verbunden
	Cloud         *cloudOut `json:"cloud,omitempty"`  // Cloud-Profil (Peer am Cloud Router)
}

// cloudOut ist der Zustand des Cloud-Profils eines Geraets.
type cloudOut struct {
	Peer      string `json:"peer"`
	Address4  string `json:"address4"`
	Address6  string `json:"address6"`
	Pending   bool   `json:"pending"`
	Lost      bool   `json:"lost"`
	Connected bool   `json:"connected"`
	Last      string `json:"last_handshake_age,omitempty"`
	Rx        int64  `json:"rx_bytes"`
	Tx        int64  `json:"tx_bytes"`
}

type serverOut struct {
	UID       string      `json:"uid"`
	Name      string      `json:"name"`
	Interface string      `json:"interface"`
	Port      int         `json:"port"`
	Net4      string      `json:"net4"`
	Net6      string      `json:"net6"`
	Address4  string      `json:"address4"`
	Address6  string      `json:"address6"`
	MTU       int         `json:"mtu"`
	NAT       bool        `json:"nat"`
	Local     bool        `json:"local"`
	Enabled   bool        `json:"enabled"`
	Endpoint  string      `json:"endpoint"`
	DNS       string      `json:"dns"`
	Access    string      `json:"access"`
	PublicKey string      `json:"public_key"`
	Running   bool        `json:"running"`
	Error     string      `json:"error,omitempty"`
	Connected int         `json:"connected"`
	RxTotal   int64       `json:"rx_total_bytes"` // dauerhafte Summe der Geraete, auch geloeschter
	TxTotal   int64       `json:"tx_total_bytes"`
	Devices   []deviceOut `json:"devices"`
}

func rfc(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func toDeviceOut(d DeviceStatus, hasKey bool) deviceOut {
	out := deviceOut{UID: d.Device.UID, Server: d.Device.Server, Name: d.Device.Name, Address4: d.Addr4.String(), Address6: d.Addr6.String(), Access: d.Device.Access,
		PublicKey: d.Device.PublicKey, HasPrivateKey: hasKey, Enabled: d.Device.Enabled, Expires: rfc(d.Device.Expires), Expired: d.Expired, Connected: d.Connected,
		Endpoint: d.Stat.Endpoint, LastHandshake: rfc(d.Stat.LastHandshake), Rx: d.Stat.Rx, Tx: d.Stat.Tx, RxTotal: d.Total.Rx, TxTotal: d.Total.Tx, Way: d.Device.Way, Direct: d.Direct}
	if c := d.Cloud; c != nil {
		out.Cloud = &cloudOut{Peer: c.Peer, Address4: c.Addr4, Address6: c.Addr6, Pending: c.Pending, Lost: c.Lost, Connected: c.Connected, Last: c.Last, Rx: c.Rx, Tx: c.Tx}
	}
	return out
}

// serversOut liest den Zustand und formt ihn fuer die API (ohne Schluessel).
func (m *Module) serversOut(r *http.Request) ([]serverOut, error) {
	status, err := m.Status(r.Context())
	if err != nil {
		return nil, err
	}
	withKey := map[string]bool{}
	if all, err := m.st.Devices(r.Context(), ""); err == nil {
		for _, d := range all {
			withKey[d.UID] = d.PrivateKey != ""
		}
	}
	out := make([]serverOut, 0, len(status))
	for _, st := range status {
		s := st.Server
		o := serverOut{UID: s.UID, Name: s.Name, Interface: st.IfName, Port: s.Port, Net4: s.Net4.String(), Net6: s.Net6.String(), Address4: s.Addr4().Addr().String(),
			Address6: s.Addr6().Addr().String(), MTU: s.MTU, NAT: s.NAT, Local: s.Local, Enabled: s.Enabled, Endpoint: s.Endpoint, DNS: s.DNS, Access: s.Access,
			PublicKey: s.PublicKey, Running: st.Running, Error: st.Error, Connected: st.Connected, RxTotal: st.Total.Rx, TxTotal: st.Total.Tx, Devices: []deviceOut{}}
		for _, d := range st.Devices {
			o.Devices = append(o.Devices, toDeviceOut(d, withKey[d.Device.UID]))
		}
		out = append(out, o)
	}
	return out, nil
}

func (m *Module) apiStatus(w http.ResponseWriter, r *http.Request) {
	servers, err := m.serversOut(r)
	if err != nil {
		m.apiFail(w, err)
		return
	}
	p := m.prereq()
	type check struct {
		Key   string `json:"key"`
		State string `json:"state"`
		Value string `json:"value,omitempty"`
	}
	checks := make([]check, 0, len(p.Checks))
	for _, c := range p.Checks {
		checks = append(checks, check{c.Key, c.State, c.Value})
	}
	total := m.TrafficTotal(r.Context())
	nets := m.Nets(r.Context())
	home := make([]string, 0, len(nets.Home))
	for _, n := range nets.Home {
		home = append(home, n.String())
	}
	m.mu.Lock()
	docker, rulesErr := m.last.Docker, m.last.Rules
	m.mu.Unlock()
	out := map[string]any{"ready": p.Ready(), "supported": p.Supported, "checks": checks, "endpoint": m.Endpoint(r.Context()), "home_nets": home,
		"home_nets_detected": nets.Detected, "home_nets_manual": prefixStrings(nets.HomeOwn), "docker_forward": docker, "servers": servers,
		"traffic": map[string]any{"rx_total_bytes": total.Rx, "tx_total_bytes": total.Tx, "since": rfc(total.Since)}}
	if rulesErr != nil {
		out["rules_error"] = rulesErr.Error()
	}
	writeJSON(w, http.StatusOK, out)
}

func (m *Module) apiServers(w http.ResponseWriter, r *http.Request) {
	servers, err := m.serversOut(r)
	if err != nil {
		m.apiFail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, servers)
}

func (m *Module) serverOutByUID(r *http.Request, uid string) (serverOut, bool) {
	servers, err := m.serversOut(r)
	if err != nil {
		return serverOut{}, false
	}
	for _, s := range servers {
		if s.UID == uid {
			return s, true
		}
	}
	return serverOut{}, false
}

// serverIn: alle Felder optional. Beim Anlegen fuellt Suggest die Luecken (naechstes freies Netz, naechster Port);
// beim Aendern bleibt, was fehlt.
type serverIn struct {
	Name     *string `json:"name"`
	Port     *int    `json:"port"`
	Net4     *string `json:"net4"`
	Net6     *string `json:"net6"`
	MTU      *int    `json:"mtu"`
	NAT      *bool   `json:"nat"`
	Local    *bool   `json:"local"`
	Enabled  *bool   `json:"enabled"`
	Endpoint *string `json:"endpoint"`
	DNS      *string `json:"dns"`
	Access   *string `json:"access"`
}

func (in serverIn) apply(s *Server) error {
	if in.Name != nil {
		s.Name = *in.Name
	}
	if in.Port != nil {
		s.Port = *in.Port
	}
	if in.Net4 != nil {
		p, err := netip.ParsePrefix(strings.TrimSpace(*in.Net4))
		if err != nil {
			return ErrNet4
		}
		s.Net4 = p
	}
	if in.Net6 != nil {
		p, err := netip.ParsePrefix(strings.TrimSpace(*in.Net6))
		if err != nil {
			return ErrNet6
		}
		s.Net6 = p
	}
	if in.MTU != nil {
		s.MTU = *in.MTU
	}
	if in.NAT != nil {
		s.NAT = *in.NAT
	}
	if in.Local != nil {
		s.Local = *in.Local
	}
	if in.Enabled != nil {
		s.Enabled = *in.Enabled
	}
	if in.Endpoint != nil {
		s.Endpoint = *in.Endpoint
	}
	if in.DNS != nil {
		s.DNS = *in.DNS
	}
	if in.Access != nil {
		s.Access = *in.Access
	}
	return nil
}

func (m *Module) apiServerSave(w http.ResponseWriter, r *http.Request) {
	var in serverIn
	if !m.decode(w, r, &in) {
		return
	}
	uid := r.PathValue("uid")
	var s Server
	var err error
	if uid == "" {
		s, err = m.Suggest(r.Context())
	} else {
		s, err = m.st.Server(r.Context(), uid)
	}
	if err != nil {
		m.apiFail(w, err)
		return
	}
	if err := in.apply(&s); err != nil {
		m.apiFail(w, err)
		return
	}
	saved, err := m.SaveServer(r.Context(), s)
	if err != nil {
		m.apiFail(w, err)
		return
	}
	m.audit(r, "vpn64.server_save", saved.Name, saved.Net4.String()+" "+saved.Net6.String()+" udp/"+strconv.Itoa(saved.Port))
	out, _ := m.serverOutByUID(r, saved.UID)
	status := http.StatusOK
	if uid == "" {
		status = http.StatusCreated
	}
	writeJSON(w, status, out)
}

func (m *Module) apiServerDelete(w http.ResponseWriter, r *http.Request) {
	s, err := m.st.Server(r.Context(), r.PathValue("uid"))
	if err == nil {
		err = m.DeleteServer(r.Context(), s.UID)
	}
	if err != nil {
		m.apiFail(w, err)
		return
	}
	m.audit(r, "vpn64.server_delete", s.Name, "")
	w.WriteHeader(http.StatusNoContent)
}

func (m *Module) apiServerRotate(w http.ResponseWriter, r *http.Request) {
	s, err := m.RotateServerKey(r.Context(), r.PathValue("uid"))
	if err != nil {
		m.apiFail(w, err)
		return
	}
	m.audit(r, "vpn64.server_rotate", s.Name, "")
	out, _ := m.serverOutByUID(r, s.UID)
	writeJSON(w, http.StatusOK, out)
}

type deviceIn struct {
	Name      *string `json:"name"`
	Access    *string `json:"access"`
	Enabled   *bool   `json:"enabled"`
	Expires   *string `json:"expires"`    // RFC 3339, leer = laeuft nicht ab
	PublicKey *string `json:"public_key"` // nur beim Anlegen: Schluessel bleibt auf dem Geraet
	Way       *string `json:"way"`        // direct | cloud | both (cloud und both brauchen die Cloud-Verbindung)
}

func (in deviceIn) apply(d *Device) error {
	if in.Name != nil {
		d.Name = *in.Name
	}
	if in.Access != nil {
		d.Access = *in.Access
	}
	if in.Enabled != nil {
		d.Enabled = *in.Enabled
	}
	if in.Way != nil {
		d.Way = *in.Way
	}
	if in.Expires != nil {
		d.Expires = time.Time{}
		if v := strings.TrimSpace(*in.Expires); v != "" {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				return errBody
			}
			d.Expires = t.UTC()
		}
	}
	return nil
}

func (m *Module) deviceOutByUID(r *http.Request, uid string) (deviceOut, bool) {
	servers, err := m.serversOut(r)
	if err != nil {
		return deviceOut{}, false
	}
	for _, s := range servers {
		for _, d := range s.Devices {
			if d.UID == uid {
				return d, true
			}
		}
	}
	return deviceOut{}, false
}

func (m *Module) apiDeviceAdd(w http.ResponseWriter, r *http.Request) {
	var in deviceIn
	if !m.decode(w, r, &in) {
		return
	}
	d := Device{Server: r.PathValue("uid"), Enabled: true}
	if err := in.apply(&d); err != nil {
		m.apiFail(w, err)
		return
	}
	if in.PublicKey != nil {
		d.PublicKey = strings.TrimSpace(*in.PublicKey)
		if d.PublicKey != "" && !ValidKey(d.PublicKey) {
			m.apiFail(w, ErrKey)
			return
		}
	}
	saved, err := m.AddDevice(WithActor(r.Context(), m.actor(r)), d)
	if err != nil && saved.UID == "" {
		m.wayFail(w, err)
		return
	}
	m.audit(r, "vpn64.device_add", saved.Name, saved.Access)
	out, _ := m.deviceOutByUID(r, saved.UID)
	writeJSON(w, http.StatusCreated, out)
}

func (m *Module) apiDeviceSave(w http.ResponseWriter, r *http.Request) {
	var in deviceIn
	if !m.decode(w, r, &in) {
		return
	}
	if in.PublicKey != nil {
		m.apiFail(w, errBody)
		return
	}
	d, err := m.st.Device(r.Context(), r.PathValue("uid"))
	if err != nil {
		m.apiFail(w, err)
		return
	}
	if err := in.apply(&d); err != nil {
		m.apiFail(w, err)
		return
	}
	saved, err := m.UpdateDevice(WithActor(r.Context(), m.actor(r)), d)
	if err != nil {
		m.wayFail(w, err)
		return
	}
	m.audit(r, "vpn64.device_save", saved.Name, saved.Access)
	out, _ := m.deviceOutByUID(r, saved.UID)
	writeJSON(w, http.StatusOK, out)
}

func (m *Module) apiDeviceDelete(w http.ResponseWriter, r *http.Request) {
	d, err := m.st.Device(r.Context(), r.PathValue("uid"))
	if err == nil {
		err = m.DeleteDevice(WithActor(r.Context(), m.actor(r)), d.UID)
	}
	if err != nil {
		m.wayFail(w, err)
		return
	}
	m.audit(r, "vpn64.device_delete", d.Name, "")
	w.WriteHeader(http.StatusNoContent)
}

func (m *Module) apiDeviceRotate(w http.ResponseWriter, r *http.Request) {
	d, err := m.RotateDeviceKeys(r.Context(), r.PathValue("uid"))
	if err != nil {
		m.apiFail(w, err)
		return
	}
	m.audit(r, "vpn64.device_rotate", d.Name, "")
	out, _ := m.deviceOutByUID(r, d.UID)
	writeJSON(w, http.StatusOK, out)
}

// apiDeviceConfig liefert die Konfiguration eines Geraets - ein vollstaendiger Zugang. Nur fuer Administratoren, jeder
// Abruf steht im Audit-Log. Mit "Accept: text/plain" als Datei, sonst als JSON.
func (m *Module) apiDeviceConfig(w http.ResponseWriter, r *http.Request) {
	conf, d, err := m.DeviceConfig(r.Context(), r.PathValue("uid"))
	cloud := r.URL.Query().Get("way") == "cloud" // das Profil ueber den Cloud Router (frisch von ipv64 geholt)
	if cloud {
		conf, d, err = m.DeviceCloudConfig(r.Context(), r.PathValue("uid"))
	}
	if err != nil {
		m.wayFail(w, err)
		return
	}
	m.audit(r, "vpn64.device_config", d.Name, map[bool]string{true: "cloud"}[cloud])
	w.Header().Set("Cache-Control", "no-store")
	if strings.Contains(r.Header.Get("Accept"), "text/plain") {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(conf))
		return
	}
	out := map[string]any{"uid": d.UID, "name": d.Name, "has_private_key": d.PrivateKey != "", "config": conf}
	if m.devicePending(r.Context(), d, cloud) { // am CloudRouter laeuft noch etwas: die Konfiguration aendert sich gleich
		out["pending"] = true
	}
	writeJSON(w, http.StatusOK, out)
}

type settingsIn struct {
	Endpoint *string `json:"endpoint"`
	HomeNets *string `json:"home_nets"` // Liste mit Komma oder Leerzeichen; leer = ermitteln, "auto" darin = die ermittelten dazu
}

func (m *Module) apiSettings(w http.ResponseWriter, r *http.Request) {
	var in settingsIn
	if !m.decode(w, r, &in) {
		return
	}
	if in.Endpoint != nil {
		if err := m.SetEndpoint(r.Context(), *in.Endpoint); err != nil {
			m.apiFail(w, err)
			return
		}
	}
	if in.HomeNets != nil {
		if err := m.SetHomeNets(r.Context(), *in.HomeNets); err != nil {
			m.apiFail(w, err)
			return
		}
	}
	m.audit(r, "vpn64.settings", "", "")
	m.apiStatus(w, r)
}

// apiCloud liefert den Stand des Cloud Routers 64, wie Node64 ihn zuletzt bei ipv64 gelesen hat, und die Auftraege.
// Nur lesen: Aenderungen am Cloud Router gehen ueber die Oberflaeche oder direkt ueber die API von ipv64.
func (m *Module) apiCloud(w http.ResponseWriter, r *http.Request) {
	s := m.Cloud(r.Context(), r.URL.Query().Get("fresh") == "1")
	type jobOut struct {
		ID      int64  `json:"id"`
		Kind    string `json:"kind"`
		Subject string `json:"subject"`
		State   string `json:"state"`
		Step    int    `json:"step"`
		Steps   int    `json:"steps"`
		Error   string `json:"error,omitempty"`
		Code    string `json:"code,omitempty"`
		Updated string `json:"updated"`
	}
	jobs := []jobOut{}
	if list, err := m.Jobs(r.Context()); err == nil {
		for _, j := range list {
			jobs = append(jobs, jobOut{j.ID, j.Kind, j.Subject, j.State, j.Pos(), j.Total(), j.Error, j.Code, rfc(j.Updated)})
		}
	}
	count := func(c ipv64api.CRCount) map[string]int { return map[string]int{"used": c.Used, "limit": c.Limit} }
	routers := s.Routers
	if routers == nil {
		routers = []CloudRouter{}
	}
	out := map[string]any{"linked": s.Linked, "read_at": rfc(s.At), "jobs": jobs, "routers": routers,
		"account": map[string]any{"plan": s.Account.Plan, "cloud_routers": count(s.Account.Routers), "vpn_gateways": count(s.Account.Gateways), "vpn_peers": count(s.Account.Peers),
			"traffic_gb": map[string]any{"used": s.Account.TrafficUsedGB, "limit": s.Account.TrafficLimitGB, "throttled": s.Account.Throttled}, "bandwidth_mbit": s.BandwidthMbit}}
	follow := map[string]string{} // Peers am CloudRouter der Cloud-Verbindung: auto = AllowedIPs folgen dem Routing, manual = von Hand
	for _, cr := range routers {
		for _, g := range cr.Gateways {
			for _, p := range g.Peers {
				if f := m.PeerFollow(r.Context(), cr.ID, p.ID); f != "" {
					follow[p.ID] = f
				}
			}
		}
	}
	out["peer_follow"] = follow
	if s.Err != "" {
		out["error"] = s.Err
	}
	writeJSON(w, http.StatusOK, out)
}

// apiCloudJob setzt einen stehenden Auftrag fort (retry), bricht ihn ab (cancel) oder nimmt einen beendeten aus der
// Liste (dismiss).
func (m *Module) apiCloudJob(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	action := r.PathValue("action")
	var err error
	switch action {
	case "retry":
		err = m.RetryJob(r.Context(), id)
	case "cancel":
		err = m.CancelJob(r.Context(), id)
	case "dismiss":
		err = m.DismissJob(r.Context(), id)
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown action", "code": "invalid_action"})
		return
	}
	switch {
	case errors.Is(err, ErrJobState):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error(), "code": "job_state"})
		return
	case err != nil:
		m.apiFail(w, err)
		return
	}
	if action != "dismiss" {
		m.audit(r, "vpn64.cloud_change", strconv.FormatInt(id, 10), "job_"+action)
	}
	m.apiCloud(w, r)
}

// apiCloudPeerFollow stellt einen Peer am CloudRouter der Cloud-Verbindung auf "AllowedIPs folgen dem Routing" um.
// Stimmt die Liste schon: 200 mit {"follow": "auto"}; sonst 202 mit dem Auftrag, der sie setzt.
func (m *Module) apiCloudPeerFollow(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	j, err := m.CloudFollowPeer(r.Context(), m.actor(r), id)
	if err != nil {
		m.cloudFail(w, err)
		return
	}
	m.audit(r, "vpn64.cloud_change", id, "peer_follow")
	if j.ID == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"peer": id, "follow": "auto"})
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"job": j.ID, "kind": j.Kind, "steps": j.Total()})
}

// nodeName ist der Name dieser Node (Einstellungen > Allgemein), fuer den Peer am Cloud Router.
func (m *Module) nodeName(ctx context.Context) string { return m.core.SettingOr(ctx, "node.name", "") }

func prefixStrings(ps []netip.Prefix) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.String())
	}
	return out
}

func skippedOut(list []SkippedNet) []map[string]string {
	out := make([]map[string]string, 0, len(list))
	for _, s := range list {
		out = append(out, map[string]string{"network": s.Prefix.String(), "reason": s.Why})
	}
	return out
}

// uplinkOut formt die Cloud-Verbindung fuer die API (ohne Schluessel).
func (m *Module) uplinkOut(ctx context.Context) (map[string]any, error) {
	st, ok, err := m.Uplink(ctx)
	if err != nil {
		return nil, err
	}
	if !ok {
		return map[string]any{"connected": false, "configured": false}, nil
	}
	out := map[string]any{"configured": true, "interface": UplinkIface, "router": st.Router, "gateway": st.Gateway, "peer": st.Peer, "nat": st.NAT, "portmap": m.UplinkPortmap(ctx), "mtu": st.MTU,
		"running": st.Running, "connected": st.Connected, "lost": st.Lost, "addresses": prefixStrings(st.Conf.Addrs), "endpoint": st.Conf.Endpoint,
		"allowed_ips": prefixStrings(st.Conf.Allowed), "announced": prefixStrings(st.Routes), "missing": prefixStrings(st.Missing), "not_announced": skippedOut(st.Unsent),
		"rejected": skippedOut(st.Rejected), "current_endpoint": st.Stat.Endpoint, "last_handshake": rfc(st.Stat.LastHandshake), "rx_bytes": st.Stat.Rx, "tx_bytes": st.Stat.Tx, "rx_total_bytes": st.Total.Rx, "tx_total_bytes": st.Total.Tx,
		"config_at": rfc(st.ConfigAt)}
	if st.Error != "" {
		out["error"] = st.Error
	}
	return out, nil
}

func (m *Module) apiUplink(w http.ResponseWriter, r *http.Request) {
	out, err := m.uplinkOut(r.Context())
	if err != nil {
		m.apiFail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// cloudFail beantwortet Fehler der Cloud-Verwaltung (Grenze der Kontoklasse, kein Key, unbekanntes Gateway ...).
func (m *Module) cloudFail(w http.ResponseWriter, err error) {
	var le *LimitError
	var ce *ClashError
	switch {
	case errors.As(err, &le):
		writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error(), "code": "limit_reached", "limit": le.What})
	case errors.As(err, &ce):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error(), "code": "home_network_clash", "network": ce.Net.String()})
	case errors.Is(err, ErrNoKey):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error(), "code": "no_api_key"})
	case errors.Is(err, ErrUplinkExists):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error(), "code": "uplink_exists"})
	case errors.Is(err, ErrNoUplink), errors.Is(err, ErrCloudUnknown):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error(), "code": "not_found"})
	case errors.Is(err, ErrRouteDup):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error(), "code": "route_exists"})
	case errors.Is(err, ErrLocalOwn):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error(), "code": "own_network"})
	case errors.Is(err, ErrHomeKnown):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error(), "code": "home_net_known"})
	case errors.Is(err, ErrHomeLast):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error(), "code": "home_net_last"})
	default:
		var ae *ipv64api.APIError
		if errors.As(err, &ae) {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error(), "code": "ipv64_" + ae.Code})
			return
		}
		m.apiFail(w, err)
	}
}

// apiUplinkConnect verbindet die Node mit dem Cloud Router: {"new_router": "Name"} oder {"gateway": "Kennung"}.
// Antwort 202 mit dem Auftrag; der Fortschritt steht unter GET /api/vpn64/cloud (jobs).
func (m *Module) apiUplinkConnect(w http.ResponseWriter, r *http.Request) {
	var in struct {
		NewRouter string `json:"new_router"`
		Gateway   string `json:"gateway"`
		Peer      string `json:"peer"`
	}
	if !m.decode(w, r, &in) {
		return
	}
	j, err := m.UplinkConnect(r.Context(), m.actor(r), UplinkInput{NewRouter: in.NewRouter, Gateway: in.Gateway, Peer: in.Peer, NodeName: m.nodeName(r.Context())})
	if err != nil {
		m.cloudFail(w, err)
		return
	}
	m.audit(r, "vpn64.uplink_connect", j.Subject, "")
	writeJSON(w, http.StatusAccepted, map[string]any{"job": j.ID, "kind": j.Kind, "steps": j.Total()})
}

func (m *Module) apiUplinkSave(w http.ResponseWriter, r *http.Request) {
	var in struct {
		NAT     *bool `json:"nat"`
		Portmap *bool `json:"portmap"` // Verkehr ueber ein Portmapping des CloudRouters durchlassen
	}
	if !m.decode(w, r, &in) {
		return
	}
	if in.NAT != nil {
		if err := m.UplinkSetNAT(r.Context(), *in.NAT); err != nil {
			m.cloudFail(w, err)
			return
		}
		m.audit(r, "vpn64.uplink_save", UplinkName, "nat="+onOff(*in.NAT))
	}
	if in.Portmap != nil {
		if err := m.UplinkSetPortmap(r.Context(), *in.Portmap); err != nil {
			m.cloudFail(w, err)
			return
		}
		m.audit(r, "vpn64.uplink_save", UplinkName, "portmap="+onOff(*in.Portmap))
	}
	m.apiUplink(w, r)
}

func (m *Module) apiUplinkDisconnect(w http.ResponseWriter, r *http.Request) {
	j, err := m.UplinkDisconnect(r.Context(), m.actor(r))
	if err != nil {
		m.cloudFail(w, err)
		return
	}
	m.audit(r, "vpn64.uplink_disconnect", UplinkName, "")
	writeJSON(w, http.StatusAccepted, map[string]any{"job": j.ID, "kind": j.Kind, "steps": j.Total()})
}

// apiRouting liefert die Routing-Tabelle dieser Node: je Zeile network, kind (home, vpn, device, gateway, peer, cloud),
// via, via_address (Adresse im Tunnel), state und - wenn von Hand gesetzt - manual.
func (m *Module) apiRouting(w http.ResponseWriter, r *http.Request) {
	rows, err := m.RoutingTable(r.Context())
	if err != nil {
		m.apiFail(w, err)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		e := map[string]any{"network": row.Net.String(), "kind": row.Kind, "state": row.State}
		for k, v := range map[string]string{"via": row.Via, "via_detail": row.ViaSub, "reason": row.Why, "peer": row.Peer} {
			if v != "" {
				e[k] = v
			}
		}
		if row.Addr.IsValid() {
			e["via_address"] = row.Addr.String()
		}
		if row.Kind == RoutePeer && row.Addr.IsValid() {
			e["via_detail"] = row.Addr.String()
		}
		if row.Kind == RouteDevice {
			e["device"] = row.UID
			if row.Addr.IsValid() {
				e["via_detail"] = row.Addr.String() + " · " + row.ViaSub
			}
		}
		if row.Kind == RouteGateway {
			e["gateway"] = row.UID
		}
		if row.Manual {
			e["manual"] = true
		}
		if row.Kind == RouteCloud {
			e["routed"] = row.Routed
		}
		out = append(out, e)
	}
	res := map[string]any{"routes": out}
	pairs, err := m.Transit(r.Context())
	if err != nil {
		m.apiFail(w, err)
		return
	}
	if len(pairs) > 0 { // Weiterleitung zwischen Client-Verbindungen
		end := func(e TransitEnd) map[string]any {
			return map[string]any{"client": e.UID, "name": e.Name, "networks": prefixStrings(e.Nets)}
		}
		list := make([]map[string]any, 0, len(pairs))
		for _, p := range pairs {
			e := map[string]any{"a": end(p.A), "b": end(p.B), "state": p.State}
			if p.Why != "" {
				e["reason"] = p.Why
			}
			list = append(list, e)
		}
		res["transit"] = list
	}
	writeJSON(w, http.StatusOK, res)
}

// routingIn: eine Route von Hand - ein Heimnetz ("home": true), zu einem Geraet an einem VPN-Server ("device"), ueber einen Peer am CloudRouter
// ("peer": legt die Route am CloudRouter an) oder, ohne beides, in die Cloud-Verbindung.
type routingIn struct {
	Network string `json:"network"`
	Device  string `json:"device"`
	Peer    string `json:"peer"`
	Home    bool   `json:"home"`
}

func (m *Module) apiRoutingAdd(w http.ResponseWriter, r *http.Request) {
	var in routingIn
	if !m.decode(w, r, &in) {
		return
	}
	ctx := r.Context()
	switch {
	case in.Home:
		p, err := m.AddHomeNet(ctx, in.Network)
		if err != nil {
			m.cloudFail(w, err)
			return
		}
		m.audit(r, "vpn64.settings", p.String(), "home_net_add")
	case in.Device != "":
		d, p, err := m.AddDeviceRoute(ctx, in.Device, in.Network)
		if err != nil {
			m.cloudFail(w, err)
			return
		}
		m.audit(r, "vpn64.device_save", d.Name, "route_add="+p.String())
	case in.Peer != "":
		up, ok, err := m.st.Uplink(ctx)
		if err != nil || !ok {
			m.cloudFail(w, ErrNoUplink)
			return
		}
		j, err := m.CloudAddRoute(ctx, m.actor(r), up.Router, RouteInput{Destination: in.Network, Peer: in.Peer, Distance: 1})
		if err != nil {
			m.cloudFail(w, err)
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"job": j.ID, "kind": j.Kind, "steps": j.Total()})
		return
	default:
		p, err := m.AddLocalRoute(ctx, in.Network)
		if err != nil {
			m.cloudFail(w, err)
			return
		}
		m.audit(r, "vpn64.cloud_change", p.String(), "local_route_add")
	}
	m.apiRouting(w, r)
}

func (m *Module) apiRoutingDelete(w http.ResponseWriter, r *http.Request) {
	var in routingIn
	if !m.decode(w, r, &in) {
		return
	}
	var err error
	if in.Home {
		if err = m.RemoveHomeNet(r.Context(), in.Network); err == nil {
			m.audit(r, "vpn64.settings", in.Network, "home_net_delete")
		}
	} else if in.Device != "" {
		var d Device
		if d, err = m.RemoveDeviceRoute(r.Context(), in.Device, in.Network); err == nil {
			m.audit(r, "vpn64.device_save", d.Name, "route_delete="+in.Network)
		}
	} else if err = m.RemoveLocalRoute(r.Context(), in.Network); err == nil {
		m.audit(r, "vpn64.cloud_change", in.Network, "local_route_delete")
	}
	if err != nil {
		m.cloudFail(w, err)
		return
	}
	m.apiRouting(w, r)
}

// apiLocalRoutes liefert die Routen des CloudRouters, an dem diese Node haengt, mit dem, was diese Node damit macht:
// "local" ist self (meldet sie selbst), always (Netz des Gateways), on, off, paused, confirm oder rejected (mit reason).
func (m *Module) apiLocalRoutes(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	row, ok, err := m.st.Uplink(ctx)
	if err != nil {
		m.apiFail(w, err)
		return
	} else if !ok {
		m.cloudFail(w, ErrNoUplink)
		return
	}
	_, local := m.LocalRoutes(ctx)
	out := []map[string]any{}
	if cs := m.CloudPeek(ctx); cs != nil {
		if cr := cs.Router(row.Router); cr != nil {
			for _, rt := range cr.Routes {
				l, ok := local[rt.ID]
				if !ok {
					continue
				}
				e := map[string]any{"network": l.Net.String(), "peer": rt.Peer, "local": l.State}
				if l.Manual {
					e["announced"] = "manual"
				}
				if l.Why != "" {
					e["reason"] = l.Why
				}
				out = append(out, e)
			}
		}
	}
	for _, g := range m.GatewayNets(ctx) { // Netze der anderen Gateways
		e := map[string]any{"network": g.Net.String(), "gateway": g.Gateway, "local": g.State}
		if g.Why != "" {
			e["reason"] = g.Why
		}
		out = append(out, e)
	}
	for _, mr := range m.ManualRoutes(ctx) {
		e := map[string]any{"network": mr.Net.String(), "manual": true, "local": mr.State, "routed": mr.Routed}
		if mr.Why != "" {
			e["reason"] = mr.Why
		}
		out = append(out, e)
	}
	writeJSON(w, http.StatusOK, map[string]any{"known": local != nil, "networks": out})
}

// apiLocalRouteSave schaltet die lokale Route zu einem Netz an oder aus ({"network": "...", "enabled": false}),
// bestaetigt ein Netz mit oeffentlichen Adressen ({"network": "...", "confirmed": true}) setzt oder entfernt eine
// lokale Route von Hand ({"network": "...", "manual": true}) bzw. meldet ein Netz am CloudRouter ueber den Peer dieser Node
// ({"network": "...", "announce": true}).
func (m *Module) apiLocalRouteSave(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Network   string `json:"network"`
		Enabled   *bool  `json:"enabled"`
		Confirmed *bool  `json:"confirmed"`
		Manual    *bool  `json:"manual"`
		Announce  *bool  `json:"announce"`
	}
	if !m.decode(w, r, &in) {
		return
	}
	if in.Confirmed != nil {
		if err := m.ConfirmNet(r.Context(), in.Network, *in.Confirmed); err != nil {
			m.cloudFail(w, err)
			return
		}
		m.audit(r, "vpn64.cloud_change", in.Network, "local_route_confirm="+onOff(*in.Confirmed))
	}
	if in.Announce != nil {
		var err error
		if *in.Announce {
			_, err = m.AddAnnounce(r.Context(), in.Network)
		} else {
			err = m.RemoveAnnounce(r.Context(), in.Network)
		}
		if err != nil {
			m.cloudFail(w, err)
			return
		}
		m.audit(r, "vpn64.cloud_change", in.Network, "announce="+onOff(*in.Announce))
	}
	if in.Manual != nil {
		var err error
		if *in.Manual {
			_, err = m.AddLocalRoute(r.Context(), in.Network)
		} else {
			err = m.RemoveLocalRoute(r.Context(), in.Network)
		}
		if err != nil {
			m.cloudFail(w, err)
			return
		}
		m.audit(r, "vpn64.cloud_change", in.Network, "local_route_manual="+onOff(*in.Manual))
	}
	if in.Enabled != nil {
		if err := m.SetLocalRoute(r.Context(), in.Network, *in.Enabled); err != nil {
			m.cloudFail(w, err)
			return
		}
		m.audit(r, "vpn64.cloud_change", in.Network, "local_route="+onOff(*in.Enabled))
	}
	m.apiLocalRoutes(w, r)
}

// apiHomeRoutes liefert die Routen, die der Router im Heimnetz braucht (Netze anderer Standorte, VPN-Netze ohne NAT),
// mit dem Ergebnis der letzten Pruefung.
func (m *Module) apiHomeRoutes(w http.ResponseWriter, r *http.Request) {
	routes, chk := m.RouterRoutes(r.Context())
	node := m.Nets(r.Context()).Addr4
	out := make([]map[string]any, 0, len(routes))
	for _, rt := range routes {
		e := map[string]any{"network": rt.Net.String()}
		if rt.Net.Addr().Is4() && node.IsValid() {
			e["gateway"] = node.String()
		}
		if rt.Server != "" {
			e["server"] = rt.Server
		}
		if rt.State != "" {
			e["state"] = rt.State
		}
		if rt.Why != "" {
			e["reason"] = rt.Why
		}
		out = append(out, e)
	}
	res := map[string]any{"routes": out}
	if chk != nil {
		res["checked"] = chk.At.UTC().Format(time.RFC3339)
		if chk.Gateway.IsValid() {
			res["router"] = chk.Gateway.String()
		}
		if chk.Port > 0 {
			res["port"] = chk.Port
		}
	}
	writeJSON(w, http.StatusOK, res)
}

// apiHomeRoutesCheck prueft, ob die Routen im Router sitzen, und liefert die Liste mit dem Ergebnis.
func (m *Module) apiHomeRoutesCheck(w http.ResponseWriter, r *http.Request) {
	m.CheckRoutes(r.Context())
	m.apiHomeRoutes(w, r)
}

// wayFail beantwortet Fehler rund um den Weg eines Geraets ueber den Cloud Router; alles andere wie apiFail.
func (m *Module) wayFail(w http.ResponseWriter, err error) {
	for code, e := range map[string]error{"invalid_way": ErrWay, "no_cloud_connection": ErrWayNoUplink, "cloud_way_not_for_guests": ErrWayAccess, "cloud_profile_pending": ErrWayBusy} {
		if errors.Is(err, e) {
			status := http.StatusConflict
			if e == ErrWay {
				status = http.StatusBadRequest
			}
			writeJSON(w, status, map[string]string{"error": err.Error(), "code": code})
			return
		}
	}
	var le *LimitError
	var ae *ipv64api.APIError
	if errors.As(err, &le) || errors.As(err, &ae) || errors.Is(err, ErrNoKey) {
		m.cloudFail(w, err)
		return
	}
	m.apiFail(w, err)
}

// ---------------------------------------------------------------- VPN-Client

// clientOut ist eine Client-Verbindung fuer die API (ohne Schluessel).
func clientOut(s DirectSite) map[string]any {
	nets := make([]map[string]string, 0, len(s.Nets))
	for _, n := range s.Nets {
		e := map[string]string{"network": n.Prefix.String(), "state": n.State}
		if n.Why != "" {
			e["reason"] = n.Why
		}
		nets = append(nets, e)
	}
	out := map[string]any{"uid": s.UID, "name": s.Name, "interface": s.IfName, "endpoint": s.Endpoint, "address": s.Self, "addresses": s.SelfAddrs, "public_key": s.PublicKey,
		"peer_public_key": s.PeerKey, "has_preshared_key": s.HasPSK, "keepalive": s.Keepalive, "mtu": s.MTU, "enabled": s.Enabled,
		"nat": s.NAT, "hide_own_networks": s.Hide, "transit": s.Transit, "connected": s.Connected, "last_handshake": rfc(s.Last), "rx_bytes": s.Rx, "tx_bytes": s.Tx, "rx_total_bytes": s.Total.Rx, "tx_total_bytes": s.Total.Tx, "networks": nets}
	if s.Error != "" {
		out["error"] = s.Error
	}
	return out
}

func (m *Module) clientByUID(ctx context.Context, uid string) (map[string]any, error) {
	list, err := m.Clients(ctx)
	if err != nil {
		return nil, err
	}
	for _, s := range list {
		if s.UID == uid {
			return clientOut(s), nil
		}
	}
	return nil, ErrNotFound
}

// apiClients liefert die Client-Verbindungen dieser Node (Reiter VPN-Client) mit Zustand und den Netzen dahinter.
func (m *Module) apiClients(w http.ResponseWriter, r *http.Request) {
	list, err := m.Clients(r.Context())
	if err != nil {
		m.apiFail(w, err)
		return
	}
	out := make([]map[string]any, 0, len(list))
	for _, s := range list {
		out = append(out, clientOut(s))
	}
	writeJSON(w, http.StatusOK, map[string]any{"clients": out})
}

// apiClientAdd legt eine Client-Verbindung an - aus einer WireGuard-Konfiguration ({"name": "...", "config": "[Interface]..."})
// oder von Hand aus einzelnen Angaben (ohne "config": endpoint, address, peer_public_key; private_key leer = erzeugen).
func (m *Module) apiClientAdd(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name       string `json:"name"`
		Config     string `json:"config"`
		Endpoint   string `json:"endpoint"`
		Address    string `json:"address"`
		PeerKey    string `json:"peer_public_key"`
		PrivateKey string `json:"private_key"`
		PSK        string `json:"preshared_key"`
		Networks   string `json:"networks"`
		Keepalive  *int   `json:"keepalive"`
		MTU        *int   `json:"mtu"`
	}
	if !m.decode(w, r, &in) {
		return
	}
	var l Link
	var err error
	if in.Config != "" {
		l, err = m.ClientAdd(r.Context(), in.Name, in.Config)
	} else {
		l, err = m.ClientAddManual(r.Context(), ClientNew{Name: in.Name, Endpoint: in.Endpoint, Address: in.Address, PeerKey: in.PeerKey, PrivateKey: in.PrivateKey, PSK: in.PSK,
			Nets: in.Networks, Keepalive: in.Keepalive, MTU: in.MTU})
	}
	if err != nil {
		m.apiFail(w, err)
		return
	}
	m.audit(r, "vpn64.client_add", l.Name, l.Endpoint)
	out, err := m.clientByUID(r.Context(), l.UID)
	if err != nil {
		m.apiFail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

// apiClientSave aendert eine Client-Verbindung; was fehlt, bleibt. "confirm" nimmt ein Netz mit oeffentlichen Adressen
// an ({"confirm": "198.51.100.0/24"}), "unconfirm" nimmt das zurueck.
func (m *Module) apiClientSave(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name      *string `json:"name"`
		Endpoint  *string `json:"endpoint"`
		Networks  *string `json:"networks"`
		Enabled   *bool   `json:"enabled"`
		NAT       *bool   `json:"nat"`
		Hide      *bool   `json:"hide_own_networks"`
		Transit   *bool   `json:"transit"` // zu anderen Client-Verbindungen mit diesem Schalter weiterleiten
		Confirm   string  `json:"confirm"`
		Unconfirm string  `json:"unconfirm"`

		Address    *string `json:"address"`
		Keepalive  *int    `json:"keepalive"`
		MTU        *int    `json:"mtu"`
		PrivateKey *string `json:"private_key"`
		PeerKey    *string `json:"peer_public_key"`
		PSK        *string `json:"preshared_key"` // leer = entfernen
		NewKey     bool    `json:"new_key"`
		AddNet     string  `json:"add_network"`
		RemoveNet  string  `json:"remove_network"`
		Config     string  `json:"config"` // die ganze Verbindung als Text (GET .../config); ******** = Schluessel bleibt
	}
	if !m.decode(w, r, &in) {
		return
	}
	uid := r.PathValue("uid")
	var l Link
	var err error
	if in.Config != "" {
		if l, err = m.ClientSetConfig(r.Context(), uid, in.Config); err != nil {
			m.apiFail(w, err)
			return
		}
	}
	l, err = m.ClientSave(r.Context(), uid, ClientEdit{Name: in.Name, Endpoint: in.Endpoint, Nets: in.Networks, Enabled: in.Enabled, NAT: in.NAT, Hide: in.Hide, Transit: in.Transit,
		Address: in.Address, Keepalive: in.Keepalive, MTU: in.MTU, PrivateKey: in.PrivateKey, PeerKey: in.PeerKey, PSK: in.PSK, NewKey: in.NewKey})
	if err == nil && in.AddNet != "" {
		l, _, err = m.ClientAddNet(r.Context(), uid, in.AddNet)
	}
	if err == nil && in.RemoveNet != "" {
		l, err = m.ClientRemoveNet(r.Context(), uid, in.RemoveNet)
	}
	if err != nil {
		m.apiFail(w, err)
		return
	}
	for net, on := range map[string]bool{in.Confirm: true, in.Unconfirm: false} {
		if net == "" {
			continue
		}
		if err := m.ConfirmNet(r.Context(), net, on); err != nil {
			m.cloudFail(w, err)
			return
		}
	}
	m.audit(r, "vpn64.client_save", l.Name, "")
	out, err := m.clientByUID(r.Context(), uid)
	if err != nil {
		m.apiFail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// apiClientConfig liefert eine Client-Verbindung als WireGuard-Konfiguration zum Bearbeiten. Schluessel sind verdeckt
// (********); der Text laesst sich mit PUT {"config": "..."} zurueckgeben.
func (m *Module) apiClientConfig(w http.ResponseWriter, r *http.Request) {
	uid := r.PathValue("uid")
	l, err := m.st.Link(r.Context(), uid)
	if err != nil {
		m.apiFail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"uid": l.UID, "name": l.Name, "config": renderClientConf(l, true)})
}

func (m *Module) apiClientDelete(w http.ResponseWriter, r *http.Request) {
	uid := r.PathValue("uid")
	l, err := m.st.Link(r.Context(), uid)
	if err == nil {
		err = m.DeleteLink(r.Context(), uid)
	}
	if err != nil {
		m.apiFail(w, err)
		return
	}
	m.audit(r, "vpn64.client_delete", l.Name, l.Endpoint)
	w.WriteHeader(http.StatusNoContent)
}
