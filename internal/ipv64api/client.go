// Package ipv64api ist die Anbindung an die ipv64 API v2 mit dem zentralen API-Key des Containers.
// Der Key wird einmal in den Einstellungen eingetragen (verschluesselt gespeichert); alle Module
// bedienen sich daran (z. B. DynDNS: Domains, Records, Tokens, Update-Limit).
package ipv64api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/ipv64net/node64/internal/ownnet"
)

// DefaultBase ist die Adresse der API v2.
const DefaultBase = "https://ipv64.net/api/v2"

// KeyRe ist das Format eines API-Keys (wie api_v2.php: 16 bis 64 Buchstaben und Ziffern).
var KeyRe = regexp.MustCompile(`^[A-Za-z0-9]{16,64}$`)

// ErrUnauthorized: API-Key ungueltig, abgelaufen oder widerrufen.
var ErrUnauthorized = errors.New("API key rejected by ipv64")

// APIError ist eine Fehlerantwort der API (RFC 9457: code, detail).
type APIError struct {
	Status     int
	Code       string // z. B. limit_reached, domain_not_in_account
	Limit      string // bei limit_reached: welche Grenze (CDN64: domains, subdomains, mappings, tunnels; leer = keine Angabe)
	Detail     string
	RetryAfter time.Duration // aus retry_after der Antwort bzw. Retry-After (bei 409 gateway_busy, 429, 503), 0 = keine Angabe
}

// Is: ein APIError mit 401 gilt als ErrUnauthorized.
func (e *APIError) Is(target error) bool {
	return target == ErrUnauthorized && e.Status == http.StatusUnauthorized
}

func (e *APIError) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("ipv64: %s (%d)", e.Detail, e.Status)
	}
	return fmt.Sprintf("ipv64: HTTP %d", e.Status)
}

// ErrorCode liefert den Fehlercode der API ("" = kein API-Fehler).
func ErrorCode(err error) string {
	var e *APIError
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// ErrorLimit liefert bei limit_reached die betroffene Grenze ("" = keine Angabe bzw. kein API-Fehler).
func ErrorLimit(err error) string {
	var e *APIError
	if errors.As(err, &e) {
		return e.Limit
	}
	return ""
}

// Client spricht die API v2 an.
type Client struct {
	base string
	http *http.Client
	ua   string
	node func() string // Kennung der Node fuer X-Node64-Node (nil oder leer = ohne Kopfzeile)
	pace *pacer        // Tempo der Anfragen zum Cloud Router (nur ipv64.net, pace.go)
}

// NewClient erzeugt einen Client (base leer = DefaultBase).
func NewClient(base, userAgent string) *Client {
	if base == "" {
		base = DefaultBase
	}
	c := &Client{base: strings.TrimRight(base, "/"), http: ownnet.Client(15 * time.Second), ua: userAgent}
	if c.base == strings.TrimRight(DefaultBase, "/") {
		c.pace = newPacer()
	}
	return c
}

// SetNodeID setzt die Quelle der Node-Kennung, die jede Anfrage als X-Node64-Node mitschickt (vor der ersten
// Anfrage aufrufen). ipv64 ordnet die Anfragen damit einer Node der Node-Uebersicht zu.
func (c *Client) SetNodeID(f func() string) { c.node = f }

// setNode setzt X-Node64-Node, wenn eine Kennung bekannt ist.
func (c *Client) setNode(req *http.Request) {
	if c.node == nil {
		return
	}
	if id := c.node(); id != "" {
		req.Header.Set(HeaderNode, id)
	}
}

// Usage ist ein Verbrauch mit Grenze (Limit nil = unbegrenzt).
type Usage struct {
	Used  int  `json:"used"`
	Limit *int `json:"limit"`
}

// Me ist das Konto hinter dem Key (GET /me).
type Me struct {
	ID       int     `json:"id"`
	Email    string  `json:"email"`
	Username *string `json:"username"`
	Plan     struct {
		Name string `json:"name"`
	} `json:"plan"`
	Usage struct {
		DynDNSUpdates Usage `json:"dyndns_updates_24h"`
	} `json:"usage"`
	Auth struct {
		Type    string `json:"type"` // api_key, account_key
		KeyID   *int   `json:"key_id"`
		KeyName string `json:"key_name"`
	} `json:"auth"`
}

// APIKey ist ein API-Key des Accounts (GET /api-keys, ohne den Key selbst).
type APIKey struct {
	ID        int        `json:"id"`
	Name      string     `json:"name"`
	ExpiresAt *time.Time `json:"expires_at"` // nil = laeuft nicht ab
	Expired   bool       `json:"expired"`
}

// Account ist der Name, unter dem der Key angemeldet ist.
func (me *Me) Account() string {
	if me.Username != nil && *me.Username != "" {
		return *me.Username
	}
	return me.Email
}

// Domain ist eine Domain im Account (GET /domains).
type Domain struct {
	ID          int     `json:"id"`
	Name        string  `json:"name"`
	Kind        string  `json:"kind"` // dyndns, own
	Zone        string  `json:"zone"`
	Ignore      string  `json:"ignore"`
	IPv6Prefix  *string `json:"ipv6_prefix"`
	Active      bool    `json:"active"`
	UpdateToken string  `json:"update_token"`
	// Records nur bei DomainsRecords (include=records); nil = vom Portal nicht mitgeliefert.
	Records []Record `json:"records"`
}

// Record ist ein DNS-Record einer Domain (GET /domains/{domain}/records).
type Record struct {
	ID      int    `json:"id"`
	Domain  string `json:"domain"`
	Prefix  string `json:"prefix"`
	FQDN    string `json:"fqdn"`
	Type    string `json:"type"`
	Content string `json:"content"`
	State   string `json:"state"`
	Token   string `json:"token"`
}

func (c *Client) get(ctx context.Context, key, path string, out any) error {
	return c.do(ctx, http.MethodGet, key, path, nil, out)
}

// do schickt eine Anfrage und haelt dabei das Tempo ein. Eine Ablehnung mit 429 ist vor der Verarbeitung gefallen:
// Dieselbe Anfrage darf nach einer Pause noch einmal hinaus, auch eine aendernde.
func (c *Client) do(ctx context.Context, method, key, path string, in any, out any) error {
	if c.pace == nil || !paced(path) {
		return c.once(ctx, method, key, path, in, out)
	}
	for try := 1; ; try++ {
		if err := c.pace.wait(ctx); err != nil {
			return err
		}
		err := c.once(ctx, method, key, path, in, out)
		if !RateLimited(err) {
			return err
		}
		var e *APIError
		errors.As(err, &e)
		if e.RetryAfter > paceLong { // so lange haelt der Client niemanden an: der Aufrufer versucht es spaeter
			return err
		}
		c.pace.blocked(e.RetryAfter)
		if try >= paceTries {
			return err
		}
	}
}

// once schickt eine Anfrage (in nil = ohne Body) und liest data aus der Antwort (2xx).
func (c *Client) once(ctx context.Context, method, key, path string, in any, out any) error {
	var rd io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if key != "" { // oeffentliche Endpunkte (z. B. /plans) ohne Key
		req.Header.Set("Authorization", "Bearer "+key)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.ua)
	c.setNode(req)
	resp, err := c.http.Do(req)
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return errors.New("ipv64: timeout")
		}
		return fmt.Errorf("ipv64 not reachable: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return ErrUnauthorized
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		e := &APIError{Status: resp.StatusCode, RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())}
		var p struct {
			Detail string  `json:"detail"`
			Code   string  `json:"code"`
			Limit  string  `json:"limit"`
			Retry  float64 `json:"retry_after"` // Sekunden (z. B. bei 409 gateway_busy und 429)
		}
		if json.Unmarshal(body, &p) == nil {
			e.Detail, e.Code, e.Limit = p.Detail, p.Code, p.Limit
			if p.Retry > 0 { // die Angabe in der Antwort geht vor dem Kopf Retry-After
				e.RetryAfter = time.Duration(p.Retry * float64(time.Second))
			}
		}
		return e
	}
	if out == nil {
		return nil // ohne Antwortdaten (z. B. 204 No Content)
	}
	env := struct {
		Data json.RawMessage `json:"data"`
	}{}
	if err := json.Unmarshal(body, &env); err != nil || len(env.Data) == 0 {
		return errors.New("ipv64: unexpected answer")
	}
	return json.Unmarshal(env.Data, out)
}

// LinkNode loest einen Verknuepfungs-Code der Healthchecks im Account des Keys ein (POST /hc2/nodes/link);
// die Node holt sich danach ihren eigenen Node-Token beim hub.
func (c *Client) LinkNode(ctx context.Context, key, code, location, remoteMgmt string) error {
	return c.do(ctx, http.MethodPost, key, "/hc2/nodes/link", map[string]string{"code": code, "location": location, "remote_mgmt": remoteMgmt}, nil)
}

// Me liefert das Konto hinter dem Key.
func (c *Client) Me(ctx context.Context, key string) (*Me, error) {
	var me Me
	if err := c.get(ctx, key, "/me", &me); err != nil {
		return nil, err
	}
	return &me, nil
}

// APIKeys liefert die API-Keys des Accounts (Name, Ablauf; ohne Token).
func (c *Client) APIKeys(ctx context.Context, key string) ([]APIKey, error) {
	var out []APIKey
	return out, c.get(ctx, key, "/api-keys", &out)
}

// Domains liefert alle Domains des Accounts.
func (c *Client) Domains(ctx context.Context, key string) ([]Domain, error) {
	var out []Domain
	return out, c.get(ctx, key, "/domains", &out)
}

// DomainsRecords liefert alle Domains samt Records in einer Anfrage (GET /domains?include=records) statt einer
// Anfrage je Domain. ok = false: das Portal kennt include=records nicht, die Records fehlen dann.
func (c *Client) DomainsRecords(ctx context.Context, key string) (out []Domain, ok bool, err error) {
	if err = c.get(ctx, key, "/domains?include=records", &out); err != nil {
		return nil, false, err
	}
	for i := range out {
		if out[i].Records == nil {
			return out, false, nil
		}
	}
	return out, true, nil
}

// Records liefert die Records einer Domain.
func (c *Client) Records(ctx context.Context, key, domain string) ([]Record, error) {
	var out []Record
	return out, c.get(ctx, key, "/domains/"+url.PathEscape(domain)+"/records", &out)
}
