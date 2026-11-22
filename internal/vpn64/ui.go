package vpn64

import (
	"embed"
	"io/fs"
	"net/http"

	"github.com/ipv64net/node64/internal/module"
)

//go:embed templates
var templateFS embed.FS

// Templates liefert die Seiten des Moduls (module.Templater).
func (m *Module) Templates() fs.FS {
	sub, _ := fs.Sub(templateFS, "templates")
	return sub
}

func (m *Module) uiRoutes(mux *http.ServeMux, g module.Guards) {
	page := func(h http.HandlerFunc) http.Handler { return g.Enabled(g.Auth(h)) }
	mux.Handle("GET /vpn64", page(m.pageOverview))
}

// serverView ist ein VPN-Server mit seinen Geraeten fuer die Seite (ohne Schluessel).
type serverView struct {
	Server  Server
	IfName  string
	Addr4   string
	Addr6   string
	Devices []deviceView
}

type deviceView struct {
	Device Device
	Addr4  string
	Addr6  string
}

type overviewData struct {
	Prereq  Prereq
	Ready   bool
	Servers []serverView
}

func (m *Module) pageOverview(w http.ResponseWriter, r *http.Request) {
	d := overviewData{Prereq: m.prereq()}
	d.Ready = d.Prereq.Ready()
	servers, err := m.st.Servers(r.Context())
	if err != nil {
		m.log.Error("servers not readable", "err", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	for _, s := range servers {
		sv := serverView{Server: s, IfName: s.IfName(), Addr4: s.Addr4().String(), Addr6: s.Addr6().String()}
		s.PrivateKey = "" // nie in die Seite
		sv.Server = s
		devs, err := m.st.Devices(r.Context(), s.UID)
		if err != nil {
			m.log.Error("devices not readable", "err", err)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		for _, dv := range devs {
			a4, a6 := s.DeviceAddrs(dv)
			dv.PrivateKey, dv.PSK = "", ""
			sv.Devices = append(sv.Devices, deviceView{Device: dv, Addr4: a4.Addr().String(), Addr6: a6.Addr().String()})
		}
		d.Servers = append(d.Servers, sv)
	}
	m.g.Render(w, r, http.StatusOK, "vpn64/overview", "vpn64.title", d)
}
