package vpn64

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Abgleich zwischen zwei direkt verbundenen Node64 - ein kleiner Dienst, den es nur im Tunnel gibt: Die erreichbare
// Seite lauscht auf der Adresse ihres VPN-Servers (z. B. 10.8.0.1:51819), sonst nirgends. Wer anfragt, muss von der
// Tunnel-Adresse des Standorts kommen (das stellt WireGuard sicher) und das Geheimnis aus der Einladung kennen.

const (
	syncPath    = "/vpn64/s2s/v1/sync"
	syncTimeout = 8 * time.Second
	syncMaxBody = 16 << 10
)

// s2sHandler beantwortet den Abgleich.
func (m *Module) s2sHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+syncPath, func(w http.ResponseWriter, r *http.Request) {
		fail := func(status int, code string) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]string{"code": code})
		}
		ap, err := netip.ParseAddrPort(r.RemoteAddr)
		secret, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if err != nil || !ok || secret == "" {
			fail(http.StatusUnauthorized, "unauthorized")
			return
		}
		var req syncReq
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, syncMaxBody)).Decode(&req); err != nil {
			fail(http.StatusBadRequest, "invalid_body")
			return
		}
		resp, err := m.siteSync(r.Context(), ap.Addr().Unmap(), secret, req)
		switch {
		case errors.Is(err, ErrSyncAuth):
			fail(http.StatusUnauthorized, "unauthorized")
		case errors.Is(err, ErrSiteNets), errors.Is(err, ErrKey):
			fail(http.StatusBadRequest, "invalid_body")
		case err != nil:
			m.log.Error("site sync", "err", err)
			fail(http.StatusInternalServerError, "internal")
		default:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
		}
	})
	return mux
}

// s2sListen sorgt dafuer, dass der Abgleich genau auf den Tunnel-Adressen der VPN-Server lauscht, an denen ein
// Standort mit Node64 haengt (addrs), und sonst nirgends. Klappt das Lauschen noch nicht (Schnittstelle steht noch
// nicht), versucht es der naechste Abgleich wieder.
func (m *Module) s2sListen(addrs []string) {
	if m.listen == nil {
		return
	}
	m.lmu.Lock()
	defer m.lmu.Unlock()
	want := map[string]bool{}
	for _, a := range addrs {
		want[a] = true
	}
	for a, srv := range m.listeners {
		if !want[a] {
			_ = srv.Close()
			delete(m.listeners, a)
			m.log.Info("site sync stopped", "addr", a)
		}
	}
	for a := range want {
		if _, ok := m.listeners[a]; ok {
			continue
		}
		ln, err := m.listen("tcp", a)
		if err != nil {
			m.log.Debug("site sync not listening yet", "addr", a, "err", err)
			continue
		}
		srv := &http.Server{Handler: m.s2sHandler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second}
		if m.listeners == nil {
			m.listeners = map[string]*http.Server{}
		}
		m.listeners[a] = srv
		go func(a string) {
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				m.log.Warn("site sync ended", "addr", a, "err", err)
			}
			m.lmu.Lock()
			if m.listeners[a] == srv {
				delete(m.listeners, a)
			}
			m.lmu.Unlock()
		}(a)
		m.log.Info("site sync listening", "addr", a)
	}
}

// s2sAddrs: auf welchen Tunnel-Adressen der Abgleich lauschen soll - je laufendem VPN-Server mit mindestens einem
// aktiven Standort, dessen Gegenstelle eine Node64 ist.
func s2sAddrs(states []ServerState, res ApplyResult) []string {
	var out []string
	for _, st := range states {
		if e, ok := res.Servers[st.Server.UID]; !ok || e != nil || !st.Server.Addr4().IsValid() {
			continue
		}
		for _, d := range st.Devices {
			if d.IsSite() && d.SyncHash != "" {
				out = append(out, net.JoinHostPort(st.Server.Addr4().Addr().String(), strconv.Itoa(SyncPort)))
				break
			}
		}
	}
	return out
}

// s2sCall fragt bei der Gegenstelle an - durch den Tunnel, an ihre Tunnel-Adresse.
func (m *Module) s2sCall(ctx context.Context, l Link, req syncReq) (syncResp, error) {
	var resp syncResp
	if len(l.PeerAddrs) == 0 {
		return resp, errors.New("vpn64: site has no tunnel address")
	}
	body, _ := json.Marshal(req)
	ctx, cancel := context.WithTimeout(ctx, syncTimeout)
	defer cancel()
	url := "http://" + net.JoinHostPort(l.PeerAddrs[0].Addr().String(), strconv.Itoa(l.SyncPort)) + syncPath
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return resp, err
	}
	hr.Header.Set("Content-Type", "application/json")
	hr.Header.Set("Authorization", "Bearer "+l.Secret)
	res, err := m.s2sClient.Do(hr)
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return resp, errors.New("no answer from the other site (timeout)")
		}
		return resp, errors.New("the other site is not reachable through the tunnel")
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(res.Body, syncMaxBody))
	if res.StatusCode != http.StatusOK {
		return resp, fmt.Errorf("the other site refused the sync (%d)", res.StatusCode)
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		return resp, errors.New("the other site sent an invalid answer")
	}
	return resp, nil
}
