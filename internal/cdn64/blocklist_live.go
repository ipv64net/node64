package cdn64

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/ipv64net/node64/internal/ipv64api"
)

// v64 Blocklist (Honeypot64): Listen der Kategorie honeypot aus index.json. Seit 2026-12 gibt ipv64 die Liste nur
// noch berechtigten Accounts (Klasse ab Home / Supporter oder ein Honeypot64-Sensor, der in den letzten 7 Tagen
// gemeldet hat): PROXY64 laedt sie mit dem Listen-Token aus dem ipv64-Account unter blocklists/live/<token>/<datei>
// (nach jeder Bewertung, alle 30 Minuten). Ohne Token oder ohne Berechtigung (401/403/404; aeltere Antwort von ipv64:
// oeffentlicher Stand mit Kopfzeile X-IPv64-List: daily) wird die Liste nicht verwendet - der frei abrufbare alte
// Stand bekommt keine neuen Angreifer mehr und wird nicht mehr geladen.
// Das Token steht verschluesselt in den Einstellungen, wird nie ausgegeben, geloggt oder exportiert.
// Ohne Token von Hand holt PROXY64 es selbst ueber den zentralen API-Key (GET /honeypot/list-token, legt es bei ipv64
// an, wenn es fehlt).

const (
	setBlockToken     = "cdn64.blocklist_token"      // Listen-Token von Hand (secrets.Box; ohne Schluessel, nur in Tests, Klartext)
	setBlockTokenAuto = "cdn64.blocklist_token_auto" // Listen-Token ueber den API-Key geholt (wie oben verschluesselt)
	blCatHoneypot     = "honeypot"
	blListHeader      = "X-IPv64-List" // "daily": Token ohne Berechtigung (aeltere Antwort von ipv64: oeffentlicher Stand)
)

// blTokenRe: Format der Listen-Token (hp_list_tokens.token, 32 Zeichen, docs/PLAN-NODE64-HONEYPOT64.md).
var blTokenRe = regexp.MustCompile(`^[A-Za-z0-9]{32}$`)

// blHTTPError: Antwort von ipv64 ausser 200/304.
type blHTTPError int

func (e blHTTPError) Error() string { return fmt.Sprintf("HTTP %d", int(e)) }

// blTokenValid: leer (loeschen) oder im Format der Listen-Token.
func blTokenValid(tok string) bool {
	tok = strings.TrimSpace(tok)
	return tok == "" || blTokenRe.MatchString(tok)
}

// blMask entfernt das Token aus einer Fehlermeldung (die URL des Live-Abrufs steht in Fehlern des HTTP-Clients).
func blMask(err error, tok string) error {
	if err == nil || tok == "" || !strings.Contains(err.Error(), tok) {
		return err
	}
	return errors.New(strings.ReplaceAll(err.Error(), tok, "***"))
}

// blToken liefert das Listen-Token: von Hand hinterlegt, sonst das ueber den API-Key geholte (leer = keins).
func (m *Module) blToken(ctx context.Context) string {
	if tok := m.blTokenOf(ctx, setBlockToken); tok != "" {
		return tok
	}
	return m.blTokenOf(ctx, setBlockTokenAuto)
}

// blTokenOf liest ein gespeichertes Token (leer = keins oder nicht lesbar).
func (m *Module) blTokenOf(ctx context.Context, key string) string {
	v := m.core.SettingOr(ctx, key, "")
	if v == "" {
		return ""
	}
	tok, err := m.online.box.Decrypt(v)
	if err != nil || !blTokenRe.MatchString(tok) {
		return ""
	}
	return tok
}

// listTokenAPI: ipv64 liefert das Listen-Token zum zentralen API-Key (IPv64Online).
type listTokenAPI interface {
	ListToken(ctx context.Context) (*ipv64api.ListToken, error)
}

// blAutoToken holt das Listen-Token ueber den zentralen API-Key, wenn eine Honeypot-Liste eingeschaltet ist, keins
// von Hand hinterlegt ist und noch keins geholt wurde. Ob der Account die Liste bekommt, entscheidet ipv64 bei jedem
// Abruf nach Klasse bzw. Beitrag; das Token selbst bleibt gleich.
func (m *Module) blAutoToken(ctx context.Context) {
	if m.blToken(ctx) != "" || !m.blHoneypotOn(ctx) || m.online.api == nil || !m.online.api.Ready(ctx) {
		return
	}
	api, ok := m.online.api.(listTokenAPI)
	if !ok {
		return
	}
	lt, err := api.ListToken(ctx)
	if err != nil {
		m.log.Warn("cdn64 blocklist list token not fetched", "err", err)
		return
	}
	if !blTokenRe.MatchString(lt.Token) {
		return
	}
	if err := m.core.SetSetting(ctx, setBlockTokenAuto, m.online.box.Encrypt(lt.Token)); err != nil {
		m.log.Warn("cdn64 blocklist list token not saved", "err", err)
	}
}

// blHoneypotOn: mindestens eine eingeschaltete Liste der Kategorie honeypot (v64 Blocklist).
func (m *Module) blHoneypotOn(ctx context.Context) bool {
	for _, id := range m.blEnabled(ctx) {
		m.bl.mu.Lock()
		info, ok := m.bl.byID(id)
		m.bl.mu.Unlock()
		if ok && info.Category == blCatHoneypot {
			return true
		}
	}
	return false
}

// blSetToken speichert das Listen-Token (leer = loeschen) und laedt die Listen neu.
func (m *Module) blSetToken(ctx context.Context, tok string) error {
	tok = strings.TrimSpace(tok)
	if !blTokenValid(tok) {
		return ferr("token", "cdn64.bl.err_token")
	}
	if err := m.core.SetSetting(ctx, setBlockToken, m.online.box.Encrypt(tok)); err != nil {
		return err
	}
	m.blKick(ctx)
	return nil
}

// blFetchHoneypot laedt eine Liste der Kategorie honeypot mit dem Listen-Token. Ohne Token oder ohne Berechtigung
// wird sie nicht verwendet (blNoAccess); gedrosselt (429) oder bei einem anderen Fehler bleibt der geladene Stand.
func (m *Module) blFetchHoneypot(ctx context.Context, id, file string) error {
	tok := m.blToken(ctx)
	if tok == "" {
		m.blNoAccess(id, true, "")
		return nil
	}
	list, same, err := m.blFetchFrom(ctx, id, "live/"+tok+"/"+file)
	var he blHTTPError
	if errors.As(err, &he) && he == http.StatusTooManyRequests {
		m.bl.mu.Lock()
		have := len(m.bl.nets[id]) > 0
		if have {
			m.bl.stateOf(id).Error = "" // gedrosselt (Token gilt fuer alle Nodes des Accounts): Stand bleibt, naechster Lauf holt neu
		}
		m.bl.mu.Unlock()
		if have {
			m.log.Info("cdn64 blocklist live throttled, keeping current list", "list", id)
			return nil
		}
	}
	if errors.As(err, &he) && (he == 401 || he == 403 || he == 404) {
		if he == 404 && m.blTokenOf(ctx, setBlockToken) == "" {
			// geholtes Token bei ipv64 unbekannt (z. B. neu erzeugt): verwerfen, beim naechsten Lauf neu holen
			_ = m.core.SetSetting(ctx, setBlockTokenAuto, "")
		}
		m.log.Warn("cdn64 blocklist not available for this account, list not used", "list", id, "err", he.Error())
		m.blNoAccess(id, false, he.Error())
		return nil
	}
	if err != nil {
		return blMask(err, tok)
	}
	switch {
	case strings.EqualFold(list, "daily"):
		// aeltere Antwort von ipv64: Token ohne Berechtigung bekam den oeffentlichen Stand - nicht verwenden
		m.log.Warn("cdn64 blocklist not available for this account, list not used", "list", id, "err", "daily list")
		m.blNoAccess(id, false, "")
	case !same || list != "": // 304 ohne Kopfzeile: Stand wie zuvor
		m.blEdition(id, "live", false, "")
	}
	return nil
}

// blNoAccess: der Account bekommt die Liste nicht (noToken: kein Listen-Token, sonst keine Berechtigung). Der geladene
// Stand und der Zwischenspeicher werden verworfen, die Liste sperrt nichts mehr.
func (m *Module) blNoAccess(id string, noToken bool, liveErr string) {
	m.bl.mu.Lock()
	delete(m.bl.nets, id)
	delete(m.bl.etag, id)
	delete(m.bl.src, id)
	st := m.bl.stateOf(id)
	st.Entries, st.Edition, st.Error = 0, "", ""
	st.LiveDenied, st.NoToken, st.LiveError = true, noToken, liveErr
	st.Updated = time.Now()
	m.bl.mu.Unlock()
	if dir := m.blCacheDir(); dir != "" {
		_ = os.Remove(filepath.Join(dir, id+".txt"))
	}
}

// blEdition vermerkt die geladene Fassung (leer = unveraendert).
func (m *Module) blEdition(id, edition string, denied bool, liveErr string) {
	m.bl.mu.Lock()
	defer m.bl.mu.Unlock()
	st := m.bl.stateOf(id)
	if edition != "" {
		st.Edition = edition
	}
	st.LiveDenied, st.NoToken, st.LiveError = denied, false, liveErr
}
