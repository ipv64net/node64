package vpn64

import (
	"errors"
	"net/http"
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
	var ids []string
	for _, s := range list {
		d.Clients = append(d.Clients, toDirectView(s))
		ids = append(ids, s.UID)
	}
	d.Shape = strings.Join(ids, ",")
	if servers, err := m.st.Servers(ctx); err == nil {
		d.Own = prefixStrings(ownNets(m.Nets(ctx), servers))
	}
	m.g.Render(w, r, http.StatusOK, "vpn64/client", "vpn64.title", d)
}

func (m *Module) postClientAdd(w http.ResponseWriter, r *http.Request) {
	l, err := m.ClientAdd(r.Context(), r.PostFormValue("name"), r.PostFormValue("config"))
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
	name, endpoint, nets := r.PostFormValue("name"), r.PostFormValue("endpoint"), r.PostFormValue("nets")
	nat, hide := r.PostFormValue("nat") != "", r.PostFormValue("hide") != ""
	l, err := m.ClientSave(r.Context(), uid, ClientEdit{Name: &name, Endpoint: &endpoint, Nets: &nets, NAT: &nat, Hide: &hide})
	if err != nil {
		m.fail(w, r, err, clientPath+"#cl-"+uid)
		return
	}
	m.audit(r, "vpn64.client_save", l.Name, "nat="+onOff(nat)+" hide="+onOff(hide))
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
