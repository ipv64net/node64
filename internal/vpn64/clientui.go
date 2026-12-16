package vpn64

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/ipv64net/node64/internal/module"
)

// Reiter "VPN-Client": Verbindungen, die diese Node als WireGuard-Client zu anderen WireGuard-Servern aufbaut
// (client.go) - Konfiguration einfuegen, Zustand, Netze dahinter, Schalter.

const clientPath = "/vpn64/client"

func (m *Module) clientRoutes(mux *http.ServeMux, g module.Guards) {
	page := func(h http.HandlerFunc) http.Handler { return g.Enabled(g.Auth(h)) }
	mux.Handle("GET /vpn64/client", page(m.pageClient))
	mux.Handle("POST /vpn64/client", page(m.postClientAdd))
	mux.Handle("POST /vpn64/client/{uid}", page(m.postClientSave))
	mux.Handle("POST /vpn64/client/{uid}/toggle", page(m.postClientToggle))
	mux.Handle("POST /vpn64/client/{uid}/keys", page(m.postClientKeys))
	mux.Handle("POST /vpn64/client/{uid}/config", page(m.postClientConfig))
	mux.Handle("POST /vpn64/client/{uid}/nets", page(m.postClientNetAdd))
	mux.Handle("POST /vpn64/client/{uid}/nets/delete", page(m.postClientNetDelete))
	mux.Handle("POST /vpn64/client/{uid}/confirm", page(m.postClientConfirm))
	mux.Handle("POST /vpn64/client/{uid}/delete", page(m.postClientDelete))
}

type clientData struct {
	Tab       string
	CrumbText string
	ReadOnly  bool
	Ready     bool
	Clients   []directView
	Own       []string // eigene Netze dieser Node (Heimnetze, VPN-Netze): was die Gegenstelle fuer den Rueckweg kennen muss
	Shape     string
}

// Crumb liefert die letzte Stufe der Brotkrumen.
func (d clientData) Crumb() string { return d.CrumbText }

func (m *Module) pageClient(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d := clientData{Tab: "client", CrumbText: m.g.T(r, "vpn64.tabs.client"), ReadOnly: m.readOnly(r), Ready: m.prereq().Ready()}
	list, err := m.Clients(ctx)
	if err != nil {
		m.logErr("client connections not readable", err)
	}
	pairs, err := m.Transit(ctx)
	if err != nil {
		m.logErr("transit not readable", err)
	}
	var ids []string
	for _, s := range list {
		v := toDirectView(s)
		for _, p := range pairs { // womit weitergeleitet wird, und welche Netze die Gegenstelle dafuer kennen muss
			a, b := p.A, p.B
			if b.UID == s.UID {
				a, b = b, a
			}
			if a.UID == s.UID && p.State == LocalOn {
				v.TransitWith = append(v.TransitWith, b.Name)
				v.TransitNeed = append(v.TransitNeed, prefixStrings(b.Nets)...)
			}
		}
		if !d.ReadOnly {
			v.Config, _ = m.ClientConfig(ctx, s.UID) // Schluessel verdeckt
		}
		d.Clients = append(d.Clients, v)
		ids = append(ids, s.UID)
	}
	d.Shape = strings.Join(ids, ",")
	if servers, err := m.st.Servers(ctx); err == nil {
		d.Own = prefixStrings(ownNets(m.Nets(ctx), servers))
	}
	m.g.Render(w, r, http.StatusOK, "vpn64/client", "vpn64.title", d)
}

// formIntOpt liest eine Zahl aus einem Formularfeld; leer = nil (Vorgabe bzw. bleibt).
func formIntOpt(r *http.Request, name string) (*int, error) {
	v := strings.TrimSpace(r.PostFormValue(name))
	if v == "" {
		return nil, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return nil, errBody
	}
	return &n, nil
}

func (m *Module) postClientAdd(w http.ResponseWriter, r *http.Request) {
	var l Link
	var err error
	if r.PostFormValue("mode") == "manual" { // von Hand: einzelne Angaben statt einer fertigen Konfiguration
		in := ClientNew{Name: r.PostFormValue("name"), Endpoint: r.PostFormValue("endpoint"), Address: r.PostFormValue("address"), PeerKey: r.PostFormValue("peer_key"),
			PrivateKey: r.PostFormValue("private_key"), PSK: r.PostFormValue("psk"), Nets: r.PostFormValue("nets")}
		if in.Keepalive, err = formIntOpt(r, "keepalive"); err == nil {
			in.MTU, err = formIntOpt(r, "mtu")
		}
		if err == nil {
			l, err = m.ClientAddManual(r.Context(), in)
		}
	} else {
		l, err = m.ClientAdd(r.Context(), r.PostFormValue("name"), r.PostFormValue("config"))
	}
	if err != nil {
		text := m.errText(r, err)
		var oe *OverlapError
		if errors.As(err, &oe) {
			text += " " + m.g.T(r, "vpn64.client.err_overlap_hint")
		}
		m.g.Flash(w, r, "danger", text)
		http.Redirect(w, r, clientPath, http.StatusSeeOther)
		return
	}
	m.audit(r, "vpn64.client_add", l.Name, l.Endpoint)
	m.ok(w, r, "client_added", clientPath+"#cl-"+l.UID, "name", l.Name)
}

func (m *Module) postClientSave(w http.ResponseWriter, r *http.Request) {
	uid := r.PathValue("uid")
	name, endpoint, address := r.PostFormValue("name"), r.PostFormValue("endpoint"), r.PostFormValue("address")
	nat, hide, transit := r.PostFormValue("nat") != "", r.PostFormValue("hide") != "", r.PostFormValue("transit") != ""
	in := ClientEdit{Name: &name, Endpoint: &endpoint, Address: &address, NAT: &nat, Hide: &hide, Transit: &transit}
	var err error
	if in.Keepalive, err = formIntOpt(r, "keepalive"); err == nil {
		in.MTU, err = formIntOpt(r, "mtu")
	}
	var l Link
	if err == nil {
		l, err = m.ClientSave(r.Context(), uid, in)
	}
	if err != nil {
		m.clientFail(w, r, err, uid)
		return
	}
	m.audit(r, "vpn64.client_save", l.Name, "nat="+onOff(nat)+" hide="+onOff(hide)+" transit="+onOff(transit))
	m.ok(w, r, "client_saved", clientPath+"#cl-"+uid, "name", l.Name)
}

func (m *Module) postClientToggle(w http.ResponseWriter, r *http.Request) {
	uid := r.PathValue("uid")
	on := r.PostFormValue("on") != ""
	l, err := m.ClientSave(r.Context(), uid, ClientEdit{Enabled: &on})
	if err != nil {
		m.fail(w, r, err, clientPath)
		return
	}
	m.audit(r, "vpn64.client_save", l.Name, "enabled="+onOff(on))
	key := "client_off"
	if on {
		key = "client_on"
	}
	m.ok(w, r, key, clientPath+"#cl-"+uid, "name", l.Name)
}

// postClientConfirm nimmt ein Netz mit oeffentlichen Adressen hinter einer Client-Verbindung an (bzw. wieder zurueck).
func (m *Module) postClientConfirm(w http.ResponseWriter, r *http.Request) {
	uid, network := r.PathValue("uid"), r.PostFormValue("network")
	if _, err := m.st.Link(r.Context(), uid); err != nil {
		m.fail(w, r, err, clientPath)
		return
	}
	on := r.PostFormValue("on") != ""
	if err := m.ConfirmNet(r.Context(), network, on); err != nil {
		m.g.Flash(w, r, "danger", m.cloudErrText(r, err))
		http.Redirect(w, r, clientPath+"#cl-"+uid, http.StatusSeeOther)
		return
	}
	m.audit(r, "vpn64.client_save", network, "confirmed="+onOff(on))
	m.ok(w, r, "client_net", clientPath+"#cl-"+uid, "net", network)
}

func (m *Module) postClientDelete(w http.ResponseWriter, r *http.Request) {
	uid := r.PathValue("uid")
	l, err := m.st.Link(r.Context(), uid)
	if err == nil {
		err = m.DeleteLink(r.Context(), uid)
	}
	if err != nil {
		m.fail(w, r, err, clientPath)
		return
	}
	m.audit(r, "vpn64.client_delete", l.Name, l.Endpoint)
	m.ok(w, r, "client_deleted", clientPath, "name", l.Name)
}

// clientFail zeigt einen Fehler an einer Client-Verbindung; liegt die eigene Adresse in einem Netz dieser Node, mit
// dem Hinweis dazu.
func (m *Module) clientFail(w http.ResponseWriter, r *http.Request, err error, uid string) {
	text := m.errText(r, err)
	var oe *OverlapError
	if errors.As(err, &oe) {
		text += " " + m.g.T(r, "vpn64.client.err_overlap_hint")
	}
	m.g.Flash(w, r, "danger", text)
	http.Redirect(w, r, clientPath+"#cl-"+uid, http.StatusSeeOther)
}

// postClientKeys aendert die Schluessel einer Client-Verbindung: eigener privater Schluessel (leer = bleibt, oder ein
// neues Paar erzeugen), oeffentlicher Schluessel der Gegenstelle, Preshared Key (leer = bleibt, oder entfernen).
func (m *Module) postClientKeys(w http.ResponseWriter, r *http.Request) {
	uid := r.PathValue("uid")
	in := ClientEdit{NewKey: r.PostFormValue("new_key") != ""}
	if v := strings.TrimSpace(r.PostFormValue("private_key")); v != "" && !in.NewKey {
		in.PrivateKey = &v
	}
	if v := strings.TrimSpace(r.PostFormValue("peer_key")); v != "" {
		in.PeerKey = &v
	}
	if r.PostFormValue("psk_remove") != "" {
		none := ""
		in.PSK = &none
	} else if v := strings.TrimSpace(r.PostFormValue("psk")); v != "" {
		in.PSK = &v
	}
	l, err := m.ClientSave(r.Context(), uid, in)
	if err != nil {
		m.clientFail(w, r, err, uid)
		return
	}
	m.audit(r, "vpn64.client_save", l.Name, "keys")
	key := "client_keys"
	if in.NewKey {
		key = "client_newkey"
	}
	m.ok(w, r, key, clientPath+"#cl-"+uid, "name", l.Name)
}

// postClientConfig uebernimmt die als Text bearbeitete Konfiguration einer Client-Verbindung.
func (m *Module) postClientConfig(w http.ResponseWriter, r *http.Request) {
	uid := r.PathValue("uid")
	l, err := m.ClientSetConfig(r.Context(), uid, r.PostFormValue("config"))
	if err != nil {
		m.clientFail(w, r, err, uid)
		return
	}
	m.audit(r, "vpn64.client_save", l.Name, "config")
	m.ok(w, r, "client_saved", clientPath+"#cl-"+uid, "name", l.Name)
}

func (m *Module) postClientNetAdd(w http.ResponseWriter, r *http.Request) {
	uid := r.PathValue("uid")
	l, p, err := m.ClientAddNet(r.Context(), uid, r.PostFormValue("network"))
	if err != nil {
		m.g.Flash(w, r, "danger", m.cloudErrText(r, err))
		http.Redirect(w, r, clientPath+"#cl-"+uid, http.StatusSeeOther)
		return
	}
	m.audit(r, "vpn64.client_save", l.Name, "net_add="+p.String())
	m.ok(w, r, "client_net_added", clientPath+"#cl-"+uid, "net", p.String())
}

func (m *Module) postClientNetDelete(w http.ResponseWriter, r *http.Request) {
	uid, network := r.PathValue("uid"), r.PostFormValue("network")
	l, err := m.ClientRemoveNet(r.Context(), uid, network)
	if err != nil {
		m.g.Flash(w, r, "danger", m.cloudErrText(r, err))
		http.Redirect(w, r, clientPath+"#cl-"+uid, http.StatusSeeOther)
		return
	}
	m.audit(r, "vpn64.client_save", l.Name, "net_delete="+network)
	m.ok(w, r, "client_net_removed", clientPath+"#cl-"+uid, "net", network)
}
