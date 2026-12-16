package cdn64

import (
	"crypto/tls"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/ipv64net/node64/internal/edge"
)

// Platzhalter in "Kopfzeilen an das Ziel" (#336), eine feste Liste:
//
//	{tls_version}   TLS-Version des Besuchers, z. B. TLSv1.3 (Schreibweise wie nginx/OpenSSL)
//	{tls_cipher}    Verfahren, IANA-Name, z. B. TLS_AES_128_GCM_SHA256
//	{http_version}  1.0, 1.1, 2 oder 3
//
// Was die Node nicht weiss, bleibt leer: ohne TLS (Port 80) die TLS-Werte; alles, wenn der Besucher nicht selbst mit
// der Node spricht - CDN64 Modus 2 (TLS endet beim CDN64-Server) oder ein vertrauenswuerdiger Proxy davor. Sind alle
// Platzhalter einer Kopfzeile leer, entfaellt sie. Eine gleichnamige Kopfzeile des Besuchers kommt nie durch.

var (
	headerVarRe = regexp.MustCompile(`\{(tls_version|tls_cipher|http_version)\}`)
	// was wie ein Platzhalter dieser Art aussieht, aber keiner ist (Tippfehler): beim Speichern abgewiesen. Andere
	// geschweifte Klammern (JSON u. a.) bleiben woertlich.
	headerVarBad = regexp.MustCompile(`(?i)\{(tls|ssl|http)[a-z0-9_]*\}`)
)

// badHeaderVar: erster unbekannter Platzhalter im Wert ("" = keiner).
func badHeaderVar(v string) string {
	for _, x := range headerVarBad.FindAllString(v, -1) {
		if !headerVarRe.MatchString(x) {
			return x
		}
	}
	return ""
}

// headerVar: Wert eines Platzhalters fuer die Anfrage des Besuchers.
func headerVar(name string, r *http.Request) string {
	switch name {
	case "{http_version}":
		switch {
		case r.ProtoMajor == 1:
			return "1." + strconv.Itoa(r.ProtoMinor)
		case r.ProtoMajor > 1:
			return strconv.Itoa(r.ProtoMajor)
		}
	case "{tls_version}":
		if r.TLS != nil && r.TLS.Version >= tls.VersionTLS10 && r.TLS.Version <= tls.VersionTLS13 {
			return "TLSv1." + strconv.Itoa(int(r.TLS.Version-tls.VersionTLS10))
		}
	case "{tls_cipher}":
		if r.TLS != nil && r.TLS.CipherSuite != 0 {
			return tls.CipherSuiteName(r.TLS.CipherSuite)
		}
	}
	return ""
}

// setVarHeaders setzt die Kopfzeilen mit Platzhaltern in out. in ist die Anfrage des Besuchers.
func setVarHeaders(out http.Header, in *http.Request, adv *Advanced, list []Header) {
	known := !edge.Terminated(in) && !adv.isTrusted(peerIP(in))
	for _, x := range list { // zuerst alles vom Besucher weg, auch mit _ statt - (fuer PHP und CGI derselbe Name)
		for k := range out {
			if sameHeader(k, x.Name) {
				delete(out, k)
			}
		}
	}
	for _, x := range list {
		any := false
		v := headerVarRe.ReplaceAllStringFunc(x.Value, func(n string) string {
			s := ""
			if known {
				s = headerVar(n, in)
			}
			any = any || s != ""
			return s
		})
		if any {
			out.Set(x.Name, v)
		}
	}
}

func sameHeader(a, b string) bool {
	return strings.EqualFold(strings.ReplaceAll(a, "_", "-"), strings.ReplaceAll(b, "_", "-"))
}

// splitVarHeaders trennt feste Kopfzeilen von denen mit Platzhaltern (einmal je Proxy).
func splitVarHeaders(list []Header) (fixed, vars []Header) {
	for _, x := range list {
		if fixedHeaders[strings.ToLower(x.Name)] { // auch aeltere gespeicherte Einstellungen
			continue
		}
		if headerVarRe.MatchString(x.Value) {
			vars = append(vars, x)
		} else {
			fixed = append(fixed, x)
		}
	}
	return fixed, vars
}
