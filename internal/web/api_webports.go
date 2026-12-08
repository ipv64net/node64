package web

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/ipv64net/node64/internal/config"
	"github.com/ipv64net/node64/internal/ports"
)

// Ports der Oberflaeche und der Schalter "HTTP auf HTTPS umleiten" ueber die API (Karte Erreichbarkeit der
// Einstellungen, webports.go). Aendern sich die Ports, startet Node64 nach der Antwort neu.

// webView: Stand fuer GET /api/web.
type webView struct {
	HTTPPort      int    `json:"http_port"`      // Web-Port (laeuft gerade; 0 = aus)
	HTTPSPort     int    `json:"https_port"`     // eigener HTTPS-Port (0 = aus; der Web-Port spricht HTTPS ohnehin mit)
	EnvHTTPPort   int    `json:"env_http_port"`  // aus der Umgebung (NODE64_HTTP_PORT); gilt ohne Einstellung
	EnvHTTPSPort  int    `json:"env_https_port"` // aus der Umgebung (NODE64_HTTPS_PORT)
	HTTPSRedirect bool   `json:"https_redirect"` // Seitenaufrufe per HTTP auf HTTPS umleiten
	Bind          string `json:"bind"`           // Adresse, an der die Oberflaeche lauscht ("" = alle)
	Bridge        bool   `json:"bridge"`         // Docker-Bridge-Netz: neue Ports brauchen eine Freigabe (-p)
	// Eingestellte Ports, die sich beim Start nicht oeffnen liessen (dann laufen die Ports der Umgebung)
	IgnoredHTTP  int  `json:"ignored_http_port,omitempty"`
	IgnoredHTTPS int  `json:"ignored_https_port,omitempty"`
	Restart      bool `json:"restart,omitempty"` // Antwort auf PUT: Node64 startet mit den neuen Ports neu
}

func (s *Server) webData(r *http.Request) webView {
	v := webView{HTTPPort: s.Cfg.HTTPPort, HTTPSPort: s.Cfg.HTTPSPort, HTTPSRedirect: s.httpsRedirect.Load(), Bind: s.Cfg.BindAddr, Bridge: bridgeNet()}
	v.EnvHTTPPort, v.EnvHTTPSPort = s.envPorts()
	if h, hs, set := WebPorts(r.Context(), s.Store, v.EnvHTTPPort, v.EnvHTTPSPort); set && (h != s.Cfg.HTTPPort || hs != s.Cfg.HTTPSPort) {
		v.IgnoredHTTP, v.IgnoredHTTPS = h, hs
	}
	return v
}

func (s *Server) apiWebGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.webData(r))
}

// apiWebPut uebernimmt die angegebenen Felder (fehlende bleiben): http_port, https_port (0 = aus), https_redirect.
// Aendern sich die wirksamen Ports: 202 mit restart=true und den neuen Ports, danach Neustart.
func (s *Server) apiWebPut(w http.ResponseWriter, r *http.Request) {
	in := struct {
		HTTPPort      *int  `json:"http_port"`
		HTTPSPort     *int  `json:"https_port"`
		HTTPSRedirect *bool `json:"https_redirect"`
	}{}
	if !decodeJSON(w, r, &in) {
		return
	}
	changed, h, hs := false, 0, 0
	if in.HTTPPort != nil || in.HTTPSPort != nil {
		envHTTP, envHTTPS := s.envPorts()
		h, hs, _ = WebPorts(r.Context(), s.Store, envHTTP, envHTTPS) // fehlendes Feld: wie eingestellt
		if in.HTTPPort != nil {
			h = *in.HTTPPort
		}
		if in.HTTPSPort != nil {
			hs = *in.HTTPSPort
		}
		var err error
		if changed, h, hs, err = s.applyWebPorts(r.Context(), h, hs); err != nil {
			var ce *ports.ConflictError
			switch {
			case errors.As(err, &ce):
				writeErr(w, http.StatusConflict, fmt.Sprintf("port %d is used by %s (%s)", ce.Want.Port, ce.With.Owner, ce.With.Purpose))
			case errors.Is(err, config.ErrPortRange), errors.Is(err, config.ErrPortsOff), errors.Is(err, config.ErrPortsSame):
				writeErr(w, http.StatusUnprocessableEntity, err.Error())
			default: // Port auf dem Host belegt
				writeErr(w, http.StatusConflict, "port not available: "+err.Error())
			}
			return
		}
	}
	if in.HTTPSRedirect != nil {
		if err := s.setHTTPSRedirect(r, *in.HTTPSRedirect); err != nil {
			writeErr(w, http.StatusInternalServerError, "could not save")
			return
		}
	}
	v := s.webData(r)
	if !changed {
		writeJSON(w, http.StatusOK, v)
		return
	}
	s.audit(r, "settings.web_ports", "", fmt.Sprintf("http=%d https=%d (before http=%d https=%d)", h, hs, s.Cfg.HTTPPort, s.Cfg.HTTPSPort))
	v.HTTPPort, v.HTTPSPort, v.IgnoredHTTP, v.IgnoredHTTPS, v.Restart = h, hs, 0, 0, true
	writeJSON(w, http.StatusAccepted, v)
	s.restartInPlace("web ports changed, restarting")
}
