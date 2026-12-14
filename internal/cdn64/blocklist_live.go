package cdn64

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ipv64net/node64/internal/ipv64api"
)

// v64 Blocklist (Honeypot64): Listen der Kategorie honeypot aus index.json. Seit 2026-12 gibt ipv64 die Liste nur
// noch berechtigten Accounts (Klasse ab Home / Supporter oder ein Honeypot64-Sensor, der in den letzten 7 Tagen
// gemeldet hat): PROXY64 laedt sie mit dem Listen-Token aus dem ipv64-Account unter blocklists/live/<token>/<datei>
// (nach jeder Bewertung, alle 30 Minuten). Der frei abrufbare alte Stand bekommt keine neuen Angreifer mehr und wird
// nicht geladen.
// Angeboten wird die Liste nur, wenn der Account sie bekommt (blOffered): ipv64 sagt das zum zentralen API-Key (GET
// /honeypot/list-token, Feld live; dabei kommt auch das Listen-Token des Accounts), oder es ist ein Listen-Token von
// Hand hinterlegt, das ipv64 annimmt. Sonst erscheint sie weder auf der Seite noch in der API - kein Hinweis "nicht
// verfuegbar". Eine eingeschaltete Liste bleibt dabei vorgemerkt und laedt wieder, sobald der Account berechtigt ist.
// Das Token steht verschluesselt in den Einstellungen, wird nie ausgegeben, geloggt oder exportiert.

const (
	setBlockToken     = "cdn64.blocklist_token"      // Listen-Token von Hand (secrets.Box; ohne Schluessel, nur in Tests, Klartext)
	setBlockTokenAuto = "cdn64.blocklist_token_auto" // Listen-Token ueber den API-Key geholt (wie oben verschluesselt)
	blCatHoneypot     = "honeypot"
	blListHeader      = "X-IPv64-List" // "daily": Token ohne Berechtigung (aeltere Antwort von ipv64: oeffentlicher Stand)
	blEntitleEvery    = 6 * time.Hour  // Berechtigung nachfragen, solange keine v64-Liste eingeschaltet ist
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

// blEntitle fragt ipv64 ueber den zentralen API-Key, ob der Account die v64 Blocklist bekommt, und merkt sich das
// Listen-Token des Accounts (fehlt es bei ipv64, wird es dort angelegt; ein vorhandenes bleibt gleich). Mit einer
// eingeschalteten v64-Liste bei jedem Lauf, sonst alle 6 Stunden; force: sofort (Einstellungen geaendert, "jetzt
// aktualisieren", Token bei ipv64 unbekannt). Ohne API-Key ist die Berechtigung unbekannt, ohne Antwort bleibt der
// letzte Stand.
func (m *Module) blEntitle(ctx context.Context, force bool) {
	api, ok := m.online.api.(listTokenAPI)
	if !ok || !m.online.api.Ready(ctx) {
		m.bl.mu.Lock()
		m.bl.v64Known, m.bl.v64Live = false, false
		m.bl.mu.Unlock()
		return
	}
	on := m.blHoneypotOn(ctx)
	m.bl.mu.Lock()
	due := force || on || !m.bl.v64Known || time.Since(m.bl.v64At) >= blEntitleEvery
	m.bl.mu.Unlock()
	if !due {
		return
	}
	lt, err := api.ListToken(ctx)
	if err != nil {
		m.log.Warn("cdn64 blocklist list token not fetched", "err", err)
		return
	}
	m.bl.mu.Lock()
	m.bl.v64Known, m.bl.v64Live, m.bl.v64At = true, lt.Live, time.Now()
	m.bl.mu.Unlock()
	if !blTokenRe.MatchString(lt.Token) || m.blTokenOf(ctx, setBlockTokenAuto) == lt.Token {
		return
	}
	if err := m.core.SetSetting(ctx, setBlockTokenAuto, m.online.box.Encrypt(lt.Token)); err != nil {
		m.log.Warn("cdn64 blocklist list token not saved", "err", err)
	}
}

// offered: wird die v64 Blocklist angeboten (b.mu gehalten)? manual: Listen-Token von Hand hinterlegt; on: die
// eingeschalteten Listen. Ein geladener Stand zaehlt immer (sonst sperrte eine Liste, die niemand sieht), ein Token
// von Hand, solange ipv64 es nicht abgelehnt hat, sonst die Auskunft von ipv64 zum zentralen API-Key.
func (b *blocklists) offered(manual bool, on map[string]bool) bool {
	for _, info := range b.list() {
		if info.Category == blCatHoneypot && on[info.ID] && len(b.nets[info.ID]) > 0 {
			return true
		}
	}
	if manual && b.tokenBad == "" {
		return true
	}
	return b.v64Known && b.v64Live
}

// blOffered: wird die v64 Blocklist angeboten (siehe offered)?
func (m *Module) blOffered(ctx context.Context) bool {
	manual := m.blTokenOf(ctx, setBlockToken) != ""
	on := map[string]bool{}
	for _, id := range m.blEnabled(ctx) {
		on[id] = true
	}
	m.bl.mu.Lock()
	defer m.bl.mu.Unlock()
	return m.bl.offered(manual, on)
}

// blKeepHidden ergaenzt eine Auswahl um eingeschaltete v64-Listen, die dem Absender nicht angeboten wurden und darum
// nicht in seiner Auswahl stehen koennen: Sie bleiben vorgemerkt. shown: die v64 Blocklist stand zur Auswahl (Formular:
// Stand beim Aufbau der Seite, nicht beim Speichern - dazwischen kann die Berechtigung wechseln).
func (m *Module) blKeepHidden(ctx context.Context, lists []string, shown bool) []string {
	if shown {
		return lists
	}
	for _, id := range m.blEnabled(ctx) {
		m.bl.mu.Lock()
		info, ok := m.bl.byID(id)
		m.bl.mu.Unlock()
		if ok && info.Category == blCatHoneypot && !slices.Contains(lists, id) {
			lists = append(lists, id)
		}
	}
	return lists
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
	m.bl.mu.Lock()
	m.bl.tokenBad = "" // neues Token: noch nicht geprueft
	m.bl.mu.Unlock()
	m.blKick(ctx)
	return nil
}

// blFetchHoneypot laedt eine Liste der Kategorie honeypot: zuerst mit dem Listen-Token von Hand, sonst (oder wenn
// ipv64 es ablehnt) mit dem des verbundenen Accounts. Ein geholtes Token, das ipv64 nicht kennt (404, z. B. im Account
// neu erzeugt), wird verworfen, sofort neu geholt und noch einmal versucht. Bekommt der Account die Liste nicht, wird
// sie nicht verwendet (blNoAccess) und nicht mehr angeboten.
func (m *Module) blFetchHoneypot(ctx context.Context, id, file string) error {
	last := 0
	if tok := m.blTokenOf(ctx, setBlockToken); tok != "" {
		denied, err := m.blTry(ctx, id, file, tok)
		m.bl.mu.Lock()
		m.bl.tokenBad = ""
		if denied != 0 {
			m.bl.tokenBad = blHTTPError(denied).Error()
		}
		m.bl.mu.Unlock()
		if denied == 0 {
			return err
		}
		last = denied
		m.log.Warn("cdn64 blocklist list token not accepted by ipv64", "list", id, "err", blHTTPError(denied).Error())
	}
	m.bl.mu.Lock()
	no := m.bl.v64Known && !m.bl.v64Live // laut ipv64 nicht berechtigt: kein Abruf
	m.bl.mu.Unlock()
	tok := m.blTokenOf(ctx, setBlockTokenAuto)
	for try := 0; !no && tok != "" && try < 2; try++ {
		denied, err := m.blTry(ctx, id, file, tok)
		if denied == 0 {
			return err
		}
		last = denied
		m.log.Warn("cdn64 blocklist not available for this account, list not used", "list", id, "err", blHTTPError(denied).Error())
		if denied != http.StatusNotFound {
			if denied == http.StatusForbidden { // ipv64: nicht (mehr) berechtigt
				m.bl.mu.Lock()
				m.bl.v64Live = false
				m.bl.mu.Unlock()
			}
			break
		}
		_ = m.core.SetSetting(ctx, setBlockTokenAuto, "") // bei ipv64 unbekannt: verwerfen und neu holen
		tok = ""
		if try == 0 {
			m.blEntitle(ctx, true)
			tok = m.blTokenOf(ctx, setBlockTokenAuto)
		}
	}
	m.blNoAccess(id, last)
	return nil
}

// blTry laedt die Liste id mit dem Listen-Token tok. denied: ipv64 nimmt das Token nicht an (401/403/404; die aeltere
// Antwort mit dem oeffentlichen Stand zaehlt als 403). Gedrosselt (429) bleibt der geladene Stand.
func (m *Module) blTry(ctx context.Context, id, file, tok string) (denied int, err error) {
	list, same, err := m.blFetchFrom(ctx, id, "live/"+tok+"/"+file)
	var he blHTTPError
	if errors.As(err, &he) {
		switch he {
		case http.StatusTooManyRequests:
			m.bl.mu.Lock()
			have := len(m.bl.nets[id]) > 0
			if have {
				m.bl.stateOf(id).Error = "" // gedrosselt (Token gilt fuer alle Nodes des Accounts): Stand bleibt, naechster Lauf holt neu
			}
			m.bl.mu.Unlock()
			if have {
				m.log.Info("cdn64 blocklist live throttled, keeping current list", "list", id)
				return 0, nil
			}
		case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound:
			return int(he), nil
		}
	}
	if err != nil {
		return 0, blMask(err, tok)
	}
	if strings.EqualFold(list, "daily") { // aeltere Antwort von ipv64: Token ohne Berechtigung bekam den oeffentlichen Stand
		return http.StatusForbidden, nil
	}
	if !same || list != "" { // 304 ohne Kopfzeile: Stand wie zuvor
		m.blEdition(id, "live")
	}
	return 0, nil
}

// blNoAccess: der Account bekommt die Liste nicht (code: Antwort von ipv64, 0 = kein Listen-Token bzw. laut ipv64
// nicht berechtigt). Der geladene Stand und der Zwischenspeicher werden verworfen, die Liste sperrt nichts mehr.
func (m *Module) blNoAccess(id string, code int) {
	m.bl.mu.Lock()
	delete(m.bl.nets, id)
	delete(m.bl.etag, id)
	delete(m.bl.src, id)
	st := m.bl.stateOf(id)
	st.Entries, st.Edition, st.Error = 0, "", ""
	st.LiveDenied, st.LiveError = true, ""
	if code != 0 {
		st.LiveError = blHTTPError(code).Error()
	}
	st.Updated = time.Now()
	m.bl.mu.Unlock()
	if dir := m.blCacheDir(); dir != "" {
		_ = os.Remove(filepath.Join(dir, id+".txt"))
	}
}

// blEdition vermerkt die geladene Fassung.
func (m *Module) blEdition(id, edition string) {
	m.bl.mu.Lock()
	defer m.bl.mu.Unlock()
	st := m.bl.stateOf(id)
	st.Edition, st.LiveDenied, st.LiveError = edition, false, ""
}
