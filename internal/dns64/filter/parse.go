package filter

import (
	"strings"

	"golang.org/x/net/idna"
)

type ruleKind uint8

const (
	ruleNone       ruleKind = iota
	ruleExact               // blocks exactly this name (hosts / plain domain lists)
	ruleWildcard            // blocks this name and all subdomains (||example.com^)
	ruleAllow               // exception for this name and all subdomains (@@||example.com^)
	ruleAllowExact          // exception for exactly this name (@@|example.com^)
)

// hostsIgnore are entries every hosts file contains that must never be blocked.
var hostsIgnore = map[string]bool{
	"localhost":             true,
	"localhost.localdomain": true,
	"local":                 true,
	"broadcasthost":         true,
	"ip6-localhost":         true,
	"ip6-loopback":          true,
	"ip6-localnet":          true,
	"ip6-mcastprefix":       true,
	"ip6-allnodes":          true,
	"ip6-allrouters":        true,
	"ip6-allhosts":          true,
	"0.0.0.0":               true,
}

// parsed ist eine Zeile einer Liste: Name, Art und DNS-taugliche Zusaetze.
type parsed struct {
	domain    string
	kind      ruleKind
	important bool     // $important: Vorrang wie bei AdGuard Home (matcher.go)
	denyallow []string // $denyallow (bzw. uBlock $doc,domain=~...): Ausnahmen nur dieser Sperre (nur ruleWildcard)
}

// parseLine wie parseRule, nur Name und Art.
func parseLine(line string) (string, ruleKind) {
	p := parseRule(line)
	return p.domain, p.kind
}

// parseRule understands the three formats used by common DNS blocklists:
// hosts files ("0.0.0.0 ads.example.com"), plain domain lists and the
// DNS-relevant subset of Adblock syntax ("||ads.example.com^", "|exact.example.com^",
// exceptions "@@||..." and "@@|..."). Browser-only rules (paths, cosmetic filters,
// other modifiers) are ignored. Eine ganze TLD ("||zip^", "||*.zip^", "*.zip") nur in dieser ausdruecklichen
// Schreibweise - ein einzelnes Wort in einer Domain- oder hosts-Liste sperrt nie eine ganze TLD (#340).
func parseRule(line string) parsed {
	line = strings.TrimSpace(line)
	if line == "" {
		return parsed{}
	}
	switch line[0] {
	case '#', '!', '[':
		return parsed{}
	}

	// Adblock/AdGuard: "||" = Name samt Subdomains, ein "|" = Anfang der Adresse, also genau dieser Name; ohne
	// Strich ("example.com^") meint AdGuard einen Teilstring - am naechsten kommt Name samt Subdomains (enger als
	// der Teilstring, sperrt bzw. erlaubt also nie mehr als gemeint). "||" muss vor "|" geprueft werden.
	if rest, ok := strings.CutPrefix(line, "@@"); ok {
		kind, tld := ruleAllow, false
		switch {
		case strings.HasPrefix(rest, "||"):
			rest, tld = rest[2:], true
		case strings.HasPrefix(rest, "|"):
			if rest = rest[1:]; !strings.HasPrefix(rest, "*.") { // "|*.example.com^" = Subdomains, nicht genau
				kind = ruleAllowExact
			}
		}
		if p, ok := adblockDomain(rest, tld); ok && p.denyallow == nil { // $denyallow nur an Sperren
			p.kind = kind
			return p
		}
		return parsed{}
	}
	kind, tld := ruleWildcard, false
	switch {
	case strings.HasPrefix(line, "||"):
		line, tld = line[2:], true
	case strings.HasPrefix(line, "|"):
		if line = line[1:]; !strings.HasPrefix(line, "*.") {
			kind = ruleExact
		}
	case strings.IndexByte(line, '^') < 0:
		kind = ruleNone // kein Adblock-Stil
	}
	if kind != ruleNone {
		if p, ok := adblockDomain(line, tld); ok && (kind == ruleWildcard || p.denyallow == nil) {
			p.kind = kind
			return p
		}
		return parsed{}
	}

	// Inline comments need whitespace before '#'; "example.com##.ad" is a
	// cosmetic browser rule and must not turn into a block of example.com.
	if i := strings.IndexByte(line, '#'); i >= 0 {
		if i > 0 && (line[i-1] == ' ' || line[i-1] == '\t') {
			line = strings.TrimSpace(line[:i])
		} else {
			return parsed{}
		}
	}
	fields := strings.Fields(line)
	switch len(fields) {
	case 1:
		if rest, wild := strings.CutPrefix(fields[0], "*."); wild { // "*.example.com" = Domain samt Subdomains ("*.zip": TLD)
			if d, ok := normalizeName(rest, true); ok {
				return parsed{domain: d, kind: ruleWildcard}
			}
			return parsed{}
		}
		if d, ok := normalizeDomain(fields[0]); ok {
			return parsed{domain: d, kind: ruleExact}
		}
	case 2:
		// hosts format; lists with several names per line are rare enough to skip
		if isSinkIP(fields[0]) && !hostsIgnore[strings.ToLower(fields[1])] {
			if d, ok := normalizeDomain(fields[1]); ok {
				return parsed{domain: d, kind: ruleExact}
			}
		}
	}
	return parsed{}
}

// adblockDomain extracts the domain from the part after "||" (or "|", "@@"). Only rules that
// target a whole domain are accepted: "example.com^", optionally followed by
// "|" and DNS-taugliche Zusaetze (adblockMods). tld: auch eine ganze TLD (nach "||"; mit "*." immer).
func adblockDomain(s string, tld bool) (parsed, bool) {
	end := strings.IndexByte(s, '^')
	if end < 0 {
		return parsed{}, false
	}
	var p parsed
	if rest := strings.TrimPrefix(s[end+1:], "|"); rest != "" {
		mods, ok := strings.CutPrefix(rest, "$")
		if !ok || !adblockMods(mods, &p) {
			return parsed{}, false
		}
	}
	name, wild := strings.CutPrefix(s[:end], "*.")
	d, ok := normalizeName(name, tld || wild)
	p.domain = d
	return p, ok
}

// adblockMods liest die Zusaetze nach "$". Verstanden werden important, denyallow=a.tld|b.tld und aus uBlock-Listen
// doc/document/all (ganze Seite = bei DNS der Name selbst) mit domain=~a.tld|~b.tld (bei $doc gilt domain= fuer die
// Seite selbst, also dasselbe wie denyallow). Jeder andere Zusatz (Pfade, third-party, client, dnstype ...) oder eine
// ungueltige Ausnahme verwirft die Regel: sie sperrt dann nie mehr als gemeint.
func adblockMods(s string, p *parsed) bool {
	doc := false
	var notDomain []string
	for _, mod := range strings.Split(s, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(mod), "=")
		switch k {
		case "important":
			p.important = true
		case "doc", "document", "all":
			doc = true
		case "denyallow", "domain":
			for _, e := range strings.Split(v, "|") {
				if k == "domain" { // uBlock: nur Ausnahmen (~), eine positive Seite waere eine Bedingung
					var ok bool
					if e, ok = strings.CutPrefix(e, "~"); !ok {
						return false
					}
				}
				d, ok := normalizeDomain(e)
				if !ok {
					return false
				}
				if k == "domain" {
					notDomain = append(notDomain, d)
				} else {
					p.denyallow = append(p.denyallow, d)
				}
			}
		default:
			return false
		}
	}
	if notDomain != nil {
		if !doc {
			return false
		}
		p.denyallow = append(p.denyallow, notDomain...)
	}
	return true
}

func isSinkIP(s string) bool {
	switch s {
	case "0.0.0.0", "127.0.0.1", "::", "::1", "0:0:0:0:0:0:0:0":
		return true
	}
	return false
}

// ToASCII wandelt internationalisierte Namen (IDN, z. B. "bücher.example") in Punycode ("xn--bcher-kva.example")
// um, wie sie im DNS stehen; reine ASCII-Namen und ein fuehrendes "*." bleiben, wie sie sind. Ungueltige Namen
// kommen unveraendert zurueck (die Pruefung danach lehnt sie ab).
func ToASCII(s string) string {
	ascii := true
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		return s
	}
	wild, rest := "", s
	if strings.HasPrefix(s, "*.") {
		wild, rest = "*.", s[2:]
	}
	if a, err := idna.Lookup.ToASCII(strings.TrimSuffix(rest, ".")); err == nil {
		return wild + a
	}
	return s
}

// normalizeDomain lowercases and validates a hostname. It needs at least one
// dot so a stray word in a list cannot block a whole TLD by accident. A purely numeric last label is an IPv4
// address ("1.2.3.4"), not a name: no TLD consists of digits only.
func normalizeDomain(s string) (string, bool) { return normalizeName(s, false) }

// normalizeName wie normalizeDomain; tld = auch ein Name ohne Punkt (ganze TLD wie "zip" oder "xn--...", 2 bis 63
// Zeichen) - nur fuer die ausdrueckliche Schreibweise ("||zip^", "*.zip").
func normalizeName(s string, tld bool) (string, bool) {
	s = strings.TrimSuffix(strings.ToLower(ToASCII(s)), ".")
	if strings.Contains(s, ".") {
		if len(s) < 3 || len(s) > 253 {
			return "", false
		}
	} else if !tld || len(s) < 2 || len(s) > 63 || s[len(s)-1] == '-' {
		return "", false
	}
	if s[0] == '.' || s[0] == '-' || strings.Contains(s, "..") {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' {
			continue
		}
		return "", false
	}
	if tld := s[strings.LastIndexByte(s, '.')+1:]; strings.Trim(tld, "0123456789") == "" {
		return "", false
	}
	return s, true
}
