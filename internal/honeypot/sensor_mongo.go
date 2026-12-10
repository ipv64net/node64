package honeypot

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"io"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// MongoDB-Falle (H10, Port 27017, Wire-Protokoll mit OP_MSG und OP_QUERY/OP_REPLY): wie eine Instanz OHNE
// Zugriffsschutz, wie sie Loesegeld-Bots suchen. Abfragen (hello, buildInfo, listDatabases, listCollections, find
// ...) bekommen feste, erfundene Metadaten (Version, Hostname und eine Anwendungs-Datenbank je Sensor stabil), aber
// nie Daten. Schreibende und zerstoerende Befehle (insert, update, delete, drop, dropDatabase, createUser ...)
// werden wie bei Erfolg bestaetigt und als db:exploit gemeldet (Detail "mongodb <befehl> db=<db> coll=<sammlung>",
// Payload = Anfang des ersten eingefuegten bzw. geaenderten Dokuments als lesbarer Text, z. B. die Loesegeld-Notiz).
// saslStart/authenticate mit Benutzer sind db:bruteforce und werden mit AuthenticationFailed abgelehnt. Lesende
// Befehle werden nur notiert und am Ende als EIN generic:probe gemeldet (Detail "mongodb <befehl>,<befehl>,...",
// erste Bytes als Payload) – wie bei sensorPlain nur, wenn kein anderes Ereignis entstanden ist. OP_COMPRESSED und
// andere opCodes: generic:probe "mongodb op=<n>" und getrennt.
//
// Gespeichert oder ausgefuehrt wird nichts, es gibt keine ausgehenden Verbindungen. Grenzen: Nachrichten bis
// sensorMongoMax (groessere werden nicht eingelesen), sensorMongoMsgs Nachrichten und sensorMongoTotal je
// Verbindung; BSON hoechstens bsonMaxDepth tief, jede Laenge wird vor dem Zugriff geprueft.

func init() {
	RegisterTCP(&TCPProto{Service: SvcMongo, Budget: 256 << 10, Handle: (*Sensor).handleMongo})
}

const (
	sensorMongoWait   = 15 * time.Second // je Nachricht
	sensorMongoTotal  = 30 * time.Second // je Verbindung
	sensorMongoMsgs   = 32               // Nachrichten je Verbindung
	sensorMongoMax    = 64 << 10         // Bytes je Nachricht mit Kopf
	sensorMongoEvents = 8                // db:exploit je Verbindung (weitere werden nur gezaehlt)
	sensorMongoNotes  = 16               // notierte Befehle (Probe)
	sensorMongoName   = 64               // Zeichen von Datenbank, Sammlung und Befehl in Detail und Antwort
	sensorMongoDocs   = 1000             // gezaehlte Dokumente je Befehl (Antwort n)
	sensorMongoSASL   = 1024             // Bytes der SASL-Nachricht, die gelesen werden

	mongoOpReply = 1
	mongoOpQuery = 2004
	mongoOpMsg   = 2013

	bsonMaxDepth = 8   // Verschachtelung
	bsonMaxKey   = 128 // Bytes je Schluessel

	bsonDouble    = 0x01
	bsonString    = 0x02
	bsonDocument  = 0x03
	bsonArray     = 0x04
	bsonBinary    = 0x05
	bsonUndefined = 0x06
	bsonOID       = 0x07
	bsonBool      = 0x08
	bsonDate      = 0x09
	bsonNull      = 0x0a
	bsonRegex     = 0x0b
	bsonCode      = 0x0d
	bsonInt32     = 0x10
	bsonTimestamp = 0x11
	bsonInt64     = 0x12
	bsonDecimal   = 0x13
	bsonMaxKeyVal = 0x7f
	bsonMinKeyVal = 0xff
)

var (
	sensorMongoStart = time.Now() // "Start des Servers" (uptime, Startwarnung)
	sensorMongoConn  atomic.Int32 // connectionId
	sensorMongoReq   atomic.Int32 // requestID der Antworten
)

// sensorMongoWrites sind schreibende und zerstoerende Befehle: bestaetigt und als db:exploit gemeldet.
var sensorMongoWrites = map[string]bool{
	"insert": true, "update": true, "delete": true, "findAndModify": true, "findandmodify": true, "drop": true,
	"dropDatabase": true, "create": true, "createIndexes": true, "renameCollection": true, "createUser": true,
	"updateUser": true, "dropUser": true, "grantRolesToUser": true, "eval": true, "$eval": true, "copydb": true,
	"mapReduce": true, "mapreduce": true, "fsync": true, "shutdown": true,
}

// sensorMongoColls sind die Sammlungen der erfundenen Anwendungs-Datenbank.
var sensorMongoColls = []string{"users", "sessions", "settings"}

// --- BSON lesen ---

// bsonElem ist ein Element eines Dokuments: Typ, Schluessel und die rohen Bytes des Werts (string/code: der Text
// ohne Laenge und NUL, document/array: das ganze Unterdokument, binary: die Daten ohne Untertyp).
type bsonElem struct {
	typ byte
	key []byte
	val []byte
}

// bsonDoc ist ein Dokument in rohen Bytes. Mit bsonValid geprueft; die Zugriffe pruefen trotzdem jede Laenge selbst
// und liefern bei kaputten Daten nichts.
type bsonDoc []byte

// bsonBody prueft den Rahmen eines Dokuments (Laengenfeld, NUL am Ende) und liefert die Elementliste ohne das NUL.
func bsonBody(d []byte) ([]byte, bool) {
	if len(d) < 5 || len(d) > sensorMongoMax {
		return nil, false
	}
	if uint64(binary.LittleEndian.Uint32(d)) != uint64(len(d)) || d[len(d)-1] != 0 {
		return nil, false
	}
	return d[4 : len(d)-1], true
}

// bsonCut trennt das erste Dokument von b ab (nur das Laengenfeld wird geprueft).
func bsonCut(b []byte) (doc, rest []byte, ok bool) {
	if len(b) < 5 {
		return nil, nil, false
	}
	n := binary.LittleEndian.Uint32(b)
	if n < 5 || uint64(n) > uint64(len(b)) {
		return nil, nil, false
	}
	return b[:n], b[n:], true
}

// bsonNext liest das naechste Element einer Elementliste. Unbekannte Typen und jede Laenge, die nicht passt, sind
// ein Fehler.
func bsonNext(b []byte) (e bsonElem, rest []byte, ok bool) {
	if len(b) < 2 {
		return e, nil, false
	}
	e.typ = b[0]
	i := bytes.IndexByte(b[1:], 0)
	if i < 0 || i > bsonMaxKey {
		return e, nil, false
	}
	e.key, b = b[1:1+i], b[2+i:]
	n := 0
	switch e.typ {
	case bsonDouble, bsonDate, bsonInt64, bsonTimestamp:
		n = 8
	case bsonString, bsonCode: // Laenge mit NUL, Text, NUL
		if len(b) < 5 {
			return e, nil, false
		}
		l := binary.LittleEndian.Uint32(b)
		if l < 1 || uint64(l) > uint64(len(b)-4) {
			return e, nil, false
		}
		end := 4 + int(l)
		if b[end-1] != 0 {
			return e, nil, false
		}
		e.val = b[4 : end-1]
		return e, b[end:], true
	case bsonDocument, bsonArray:
		if e.val, rest, ok = bsonCut(b); !ok {
			return e, nil, false
		}
		return e, rest, true
	case bsonBinary: // Laenge, Untertyp, Daten
		if len(b) < 5 {
			return e, nil, false
		}
		l := binary.LittleEndian.Uint32(b)
		if uint64(l) > uint64(len(b)-5) {
			return e, nil, false
		}
		end := 5 + int(l)
		e.val = b[5:end]
		return e, b[end:], true
	case bsonRegex: // Muster und Optionen, je mit NUL
		j := bytes.IndexByte(b, 0)
		if j < 0 {
			return e, nil, false
		}
		k := bytes.IndexByte(b[j+1:], 0)
		if k < 0 {
			return e, nil, false
		}
		e.val = b[:j]
		return e, b[j+k+2:], true
	case bsonOID:
		n = 12
	case bsonDecimal:
		n = 16
	case bsonBool:
		n = 1
	case bsonInt32:
		n = 4
	case bsonNull, bsonUndefined, bsonMinKeyVal, bsonMaxKeyVal:
	default:
		return e, nil, false
	}
	if len(b) < n {
		return e, nil, false
	}
	e.val = b[:n]
	return e, b[n:], true
}

// bsonValid prueft ein Dokument vollstaendig (jedes Element, Unterdokumente bis bsonMaxDepth); depth ist die Tiefe
// von d, aussen 1.
func bsonValid(d []byte, depth int) bool {
	b, ok := bsonBody(d)
	if !ok || depth > bsonMaxDepth {
		return false
	}
	for len(b) > 0 {
		e, rest, ok := bsonNext(b)
		if !ok {
			return false
		}
		if (e.typ == bsonDocument || e.typ == bsonArray) && !bsonValid(e.val, depth+1) {
			return false
		}
		b = rest
	}
	return true
}

// each ruft f je Element auf, bis f false liefert.
func (d bsonDoc) each(f func(e bsonElem) bool) {
	b, ok := bsonBody(d)
	for ok && len(b) > 0 {
		var e bsonElem
		if e, b, ok = bsonNext(b); !ok || !f(e) {
			return
		}
	}
}

// first liefert das erste Element (bei einem Befehl: der Name und z. B. die Sammlung).
func (d bsonDoc) first() (e bsonElem, ok bool) {
	d.each(func(x bsonElem) bool {
		e, ok = x, true
		return false
	})
	return e, ok
}

// get sucht ein Element der obersten Ebene.
func (d bsonDoc) get(key string) (e bsonElem, ok bool) {
	d.each(func(x bsonElem) bool {
		if string(x.key) == key {
			e, ok = x, true
		}
		return !ok
	})
	return e, ok
}

// count zaehlt die Elemente (hoechstens sensorMongoDocs).
func (d bsonDoc) count() int {
	n := 0
	d.each(func(bsonElem) bool {
		n++
		return n < sensorMongoDocs
	})
	return n
}

// path liefert den Text unter verschachtelten Schluesseln (z. B. client, driver, name), gekuerzt auf n Bytes.
func (d bsonDoc) path(n int, keys ...string) string {
	for i, k := range keys {
		e, ok := d.get(k)
		if !ok {
			return ""
		}
		if i == len(keys)-1 {
			return e.str(n)
		}
		d = e.doc()
	}
	return ""
}

// str liefert einen Text-Wert ohne Steuerzeichen, gekuerzt auf n Bytes ("" bei anderem Typ).
func (e bsonElem) str(n int) string {
	if e.typ != bsonString && e.typ != bsonCode {
		return ""
	}
	return sensorPlainClip(string(e.val[:min(len(e.val), n+utf8.UTFMax)]), n)
}

// doc liefert ein Unterdokument bzw. Array (nil bei anderem Typ).
func (e bsonElem) doc() bsonDoc {
	if e.typ != bsonDocument && e.typ != bsonArray {
		return nil
	}
	return bsonDoc(e.val)
}

// truthy: Schalter gesetzt (true oder Zahl ungleich 0).
func (e bsonElem) truthy() bool {
	switch {
	case e.typ == bsonBool && len(e.val) == 1:
		return e.val[0] != 0
	case e.typ == bsonInt32 && len(e.val) == 4:
		return binary.LittleEndian.Uint32(e.val) != 0
	case e.typ == bsonInt64 && len(e.val) == 8:
		return binary.LittleEndian.Uint64(e.val) != 0
	case e.typ == bsonDouble && len(e.val) == 8:
		return math.Float64frombits(binary.LittleEndian.Uint64(e.val)) != 0
	}
	return false
}

// bsonText gibt ein Dokument als kompakten, lesbaren Text aus (JSON-artig, hoechstens max Bytes): so bleibt z. B.
// eine Loesegeld-Notiz im Payload lesbar. Binaerdaten erscheinen nur mit ihrer Laenge, kaputte Stellen als "?".
func bsonText(d []byte, max int) string {
	return storeClip(string(bsonAppendText(make([]byte, 0, max+16), d, false, 1, max)), max)
}

func bsonAppendText(out, d []byte, array bool, depth, max int) []byte {
	b, ok := bsonBody(d)
	if !ok || depth > bsonMaxDepth {
		return append(out, '?')
	}
	open, end := byte('{'), byte('}')
	if array {
		open, end = '[', ']'
	}
	out = append(out, open)
	for i := 0; len(b) > 0 && len(out) < max; i++ {
		e, rest, ok := bsonNext(b)
		if !ok {
			out = append(out, '?')
			break
		}
		b = rest
		if i > 0 {
			out = append(out, ',')
		}
		if !array {
			out = append(bsonAppendQuoted(out, e.key, max), ':')
		}
		switch e.typ {
		case bsonDouble:
			out = strconv.AppendFloat(out, math.Float64frombits(binary.LittleEndian.Uint64(e.val)), 'g', -1, 64)
		case bsonString, bsonCode, bsonRegex:
			out = bsonAppendQuoted(out, e.val, max)
		case bsonDocument, bsonArray:
			out = bsonAppendText(out, e.val, e.typ == bsonArray, depth+1, max)
		case bsonBinary:
			out = append(strconv.AppendInt(append(out, "Binary("...), int64(len(e.val)), 10), ')')
		case bsonOID:
			out = append(hex.AppendEncode(append(out, "ObjectId("...), e.val), ')')
		case bsonBool:
			out = strconv.AppendBool(out, e.val[0] != 0)
		case bsonDate:
			out = append(strconv.AppendInt(append(out, "Date("...), int64(binary.LittleEndian.Uint64(e.val)), 10), ')')
		case bsonInt32:
			out = strconv.AppendInt(out, int64(int32(binary.LittleEndian.Uint32(e.val))), 10)
		case bsonInt64:
			out = strconv.AppendInt(out, int64(binary.LittleEndian.Uint64(e.val)), 10)
		case bsonTimestamp:
			out = append(strconv.AppendUint(append(out, "Timestamp("...), binary.LittleEndian.Uint64(e.val), 10), ')')
		case bsonNull, bsonUndefined:
			out = append(out, "null"...)
		default: // Decimal128, MinKey, MaxKey
			out = append(out, '?')
		}
	}
	return append(out, end)
}

// bsonAppendQuoted haengt einen Text in Anfuehrungszeichen an (Steuerzeichen und ungueltiges UTF-8 entschaerft),
// bis out max Bytes hat.
func bsonAppendQuoted(out, s []byte, max int) []byte {
	out = append(out, '"')
	for len(s) > 0 && len(out) < max {
		r, n := utf8.DecodeRune(s)
		s = s[n:]
		switch {
		case r == '"' || r == '\\':
			out = append(out, '\\', byte(r))
		case r == '\n':
			out = append(out, '\\', 'n')
		case r == '\r':
			out = append(out, '\\', 'r')
		case r == '\t':
			out = append(out, '\\', 't')
		case r < 0x20 || r >= 0x7f && r < 0xa0 || r == utf8.RuneError:
			out = append(out, '?')
		default:
			out = utf8.AppendRune(out, r)
		}
	}
	return append(out, '"')
}

// --- BSON schreiben ---

// bsonB baut ein Dokument: bsonNew(), Felder anhaengen, end() setzt Abschluss und Laenge. Schluessel sind feste
// Texte ohne NUL.
type bsonB []byte

func bsonNew() bsonB { return make(bsonB, 4, 128) }

func (b bsonB) key(typ byte, k string) bsonB {
	b = append(b, typ)
	b = append(b, k...)
	return append(b, 0)
}

func (b bsonB) f64(k string, v float64) bsonB {
	return binary.LittleEndian.AppendUint64(b.key(bsonDouble, k), math.Float64bits(v))
}

func (b bsonB) str(k, v string) bsonB {
	b = binary.LittleEndian.AppendUint32(b.key(bsonString, k), uint32(len(v)+1))
	b = append(b, v...)
	return append(b, 0)
}

// doc haengt ein fertiges Dokument an (d von end()), arr ein Array (a von bsonArr).
func (b bsonB) doc(k string, d []byte) bsonB { return append(b.key(bsonDocument, k), d...) }
func (b bsonB) arr(k string, a []byte) bsonB { return append(b.key(bsonArray, k), a...) }

func (b bsonB) bin(k string, sub byte, v []byte) bsonB {
	b = binary.LittleEndian.AppendUint32(b.key(bsonBinary, k), uint32(len(v)))
	return append(append(b, sub), v...)
}

func (b bsonB) boolean(k string, v bool) bsonB {
	if v {
		return append(b.key(bsonBool, k), 1)
	}
	return append(b.key(bsonBool, k), 0)
}

func (b bsonB) date(k string, t time.Time) bsonB {
	return binary.LittleEndian.AppendUint64(b.key(bsonDate, k), uint64(t.UnixMilli()))
}

func (b bsonB) null(k string) bsonB { return b.key(bsonNull, k) }

func (b bsonB) i32(k string, v int32) bsonB {
	return binary.LittleEndian.AppendUint32(b.key(bsonInt32, k), uint32(v))
}

func (b bsonB) i64(k string, v int64) bsonB {
	return binary.LittleEndian.AppendUint64(b.key(bsonInt64, k), uint64(v))
}

func (b bsonB) end() []byte {
	b = append(b, 0)
	binary.LittleEndian.PutUint32(b, uint32(len(b)))
	return b
}

// ok schliesst eine Antwort mit ok: 1.0 ab.
func (b bsonB) ok() []byte { return b.f64("ok", 1).end() }

// bsonArr baut ein Array (Schluessel "0", "1", ...); add ist die passende Methode von bsonB (bsonB.str, bsonB.doc,
// bsonB.i32).
func bsonArr[T any](items []T, add func(bsonB, string, T) bsonB) []byte {
	a := bsonNew()
	for i, v := range items {
		a = add(a, strconv.Itoa(i), v)
	}
	return a.end()
}

// --- Nachrichten ---

// mongoReq ist ein Befehl aus einer OP_MSG oder einer OP_QUERY.
type mongoReq struct {
	legacy bool    // OP_QUERY: Antwort als OP_REPLY
	query  bool    // OP_QUERY auf eine Sammlung statt auf <db>.$cmd (alte Abfrage, wie find)
	quiet  bool    // OP_MSG mit moreToCome: der Client erwartet keine Antwort
	cmd    string  // erster Schluessel des Befehlsdokuments
	db     string  // Datenbank, gekuerzt und ohne Steuerzeichen
	coll   string  // Wert des ersten Schluessels, wenn Text (meist die Sammlung), ebenso
	doc    bsonDoc // Befehlsdokument, geprueft
	seq    string  // Kennung der ersten Dokumentfolge (documents, updates, deletes), "" = keine
	first  bsonDoc // deren erstes Dokument, geprueft
	count  int     // Dokumente in der Folge (hoechstens sensorMongoDocs)
}

// mongoParse zerlegt den Rumpf einer Nachricht (ohne Kopf); false bei Formfehler oder anderem opCode.
func mongoParse(op int32, b []byte) (mongoReq, bool) {
	switch op {
	case mongoOpMsg:
		return mongoParseMsg(b)
	case mongoOpQuery:
		return mongoParseQuery(b)
	}
	return mongoReq{}, false
}

// mongoParseMsg liest eine OP_MSG: flagBits, genau ein Abschnitt der Art 0 (Befehlsdokument) und beliebig viele der
// Art 1 (Dokumentfolgen). Von der ersten Folge wird das erste Dokument geprueft, die weiteren werden nur gezaehlt.
// Die Pruefsumme (checksumPresent) wird abgeschnitten, nicht geprueft.
func mongoParseMsg(b []byte) (r mongoReq, ok bool) {
	if len(b) < 4 {
		return r, false
	}
	flags := binary.LittleEndian.Uint32(b)
	b = b[4:]
	if flags&1 != 0 {
		if len(b) < 4 {
			return r, false
		}
		b = b[:len(b)-4]
	}
	r.quiet = flags&2 != 0
	for len(b) > 0 {
		kind := b[0]
		b = b[1:]
		switch kind {
		case 0:
			d, rest, ok := bsonCut(b)
			if !ok || r.doc != nil || !bsonValid(d, 1) {
				return r, false
			}
			r.doc, b = d, rest
		case 1: // Groesse (mit sich selbst), Kennung mit NUL, Dokumente
			if len(b) < 4 {
				return r, false
			}
			n := binary.LittleEndian.Uint32(b)
			if n < 5 || uint64(n) > uint64(len(b)) {
				return r, false
			}
			sec := b[4:n]
			b = b[n:]
			i := bytes.IndexByte(sec, 0)
			if i <= 0 || i > bsonMaxKey {
				return r, false
			}
			if r.seq != "" {
				continue
			}
			r.seq, sec = string(sec[:i]), sec[i+1:]
			for len(sec) > 0 && r.count < sensorMongoDocs {
				d, rest, ok := bsonCut(sec)
				if !ok || r.count == 0 && !bsonValid(d, 1) {
					return r, false
				}
				if r.count == 0 {
					r.first = d
				}
				r.count++
				sec = rest
			}
		default:
			return r, false
		}
	}
	e, ok := r.doc.first()
	if !ok {
		return r, false
	}
	r.cmd, r.coll = string(e.key), e.str(sensorMongoName)
	if v, ok := r.doc.get("$db"); ok {
		r.db = v.str(sensorMongoName)
	}
	return r, true
}

// mongoParseQuery liest eine OP_QUERY: flags, Name "<db>.<sammlung>" mit NUL, numberToSkip, numberToReturn,
// Abfragedokument (die Feldauswahl danach entfaellt). Auf "<db>.$cmd" ist es ein Befehl, auch in der Huelle
// {$query: {...}}.
func mongoParseQuery(b []byte) (r mongoReq, ok bool) {
	r.legacy = true
	if len(b) < 4 {
		return r, false
	}
	b = b[4:]
	i := bytes.IndexByte(b, 0)
	if i < 0 || i > 255 || len(b)-i-1 < 8 {
		return r, false
	}
	db, coll, _ := strings.Cut(string(b[:i]), ".")
	d, _, ok := bsonCut(b[i+9:])
	if !ok || !bsonValid(d, 1) {
		return r, false
	}
	r.doc, r.db = d, sensorPlainClip(db, sensorMongoName)
	if coll != "$cmd" {
		r.query, r.cmd, r.coll = true, "find", sensorPlainClip(coll, sensorMongoName)
		return r, true
	}
	e, ok := r.doc.first()
	if k := string(e.key); ok && (k == "$query" || k == "query") && e.typ == bsonDocument {
		r.doc = e.doc()
		e, ok = r.doc.first()
	}
	if !ok {
		return r, false
	}
	r.cmd, r.coll = string(e.key), e.str(sensorMongoName)
	return r, true
}

// mongoReply verpackt ein Antwortdokument: OP_MSG mit einem Abschnitt der Art 0, fuer OP_QUERY ein OP_REPLY (ohne
// Dokument: leeres Ergebnis einer alten Abfrage).
func mongoReply(legacy bool, id, to int32, doc []byte) []byte {
	b := make([]byte, 16, 36+len(doc))
	op := uint32(mongoOpMsg)
	if legacy {
		op = mongoOpReply
		b = binary.LittleEndian.AppendUint32(b, 8)                        // responseFlags: AwaitCapable
		b = append(b, make([]byte, 12)...)                                // cursorID, startingFrom
		b = binary.LittleEndian.AppendUint32(b, min(uint32(len(doc)), 1)) // numberReturned
	} else {
		b = append(b, 0, 0, 0, 0, 0) // flagBits, Abschnitt der Art 0
	}
	b = append(b, doc...)
	binary.LittleEndian.PutUint32(b, uint32(len(b)))
	binary.LittleEndian.PutUint32(b[4:], uint32(id))
	binary.LittleEndian.PutUint32(b[8:], uint32(to))
	binary.LittleEndian.PutUint32(b[12:], op)
	return b
}

// mongoErr ist eine Fehlerantwort (ok: 0).
func mongoErr(code int32, name, msg string) []byte {
	return bsonNew().f64("ok", 0).str("errmsg", msg).i32("code", code).str("codeName", name).end()
}

// mongoCursor ist eine Cursor-Antwort ohne weitere Seiten (id 0); batch ist firstBatch bzw. nextBatch.
func mongoCursor(ns, batch string, docs ...[]byte) []byte {
	return bsonNew().doc("cursor", bsonNew().arr(batch, bsonArr(docs, bsonB.doc)).i64("id", 0).str("ns", ns).end()).ok()
}

// mongoSASLUser liest den Benutzer aus der ersten SASL-Nachricht: SCRAM "n,,n=<user>,r=<nonce>" (gs2-Kopf, dann
// die Felder), PLAIN "<authzid> NUL <user> NUL <passwort>" (dort auch das Passwort).
func mongoSASLUser(mech string, p []byte) (user, pass string) {
	p = p[:min(len(p), sensorMongoSASL)]
	if strings.EqualFold(mech, "PLAIN") {
		if f := bytes.SplitN(p, []byte{0}, 3); len(f) == 3 {
			return string(f[1]), string(f[2])
		}
		return "", ""
	}
	for i, f := range bytes.Split(p, []byte{','}) {
		if v, ok := bytes.CutPrefix(f, []byte("n=")); ok && i >= 2 {
			return strings.NewReplacer("=2C", ",", "=3D", "=").Replace(string(v)), ""
		}
	}
	return "", ""
}

// mongoClient liest die Kennung des Clients aus dem hello-Dokument: Anwendung (client.application.name) und Treiber
// mit Version (client.driver), gekuerzt.
func mongoClient(d bsonDoc) string {
	app := d.path(sensorPlainClient, "client", "application", "name")
	drv := strings.TrimSpace(d.path(sensorPlainClient, "client", "driver", "name") + " " + d.path(sensorPlainClient, "client", "driver", "version"))
	switch {
	case app == "":
		app = drv
	case drv != "":
		app += " (" + drv + ")"
	}
	return sensorPlainClip(app, sensorPlainClient)
}

// mongoPayload waehlt das Dokument fuer den Payload eines schreibenden Befehls: das erste eingefuegte bzw.
// geaenderte (Dokumentfolge oder Array documents/updates/deletes, findAndModify: update), sonst der Befehl selbst.
func mongoPayload(r mongoReq) bsonDoc {
	if r.first != nil {
		return r.first
	}
	for _, k := range []string{"documents", "updates", "deletes"} {
		if v, ok := r.doc.get(k); ok && v.typ == bsonArray {
			if f, ok := v.doc().first(); ok && f.typ == bsonDocument {
				return f.doc()
			}
		}
	}
	if v, ok := r.doc.get("update"); ok && v.typ == bsonDocument {
		return v.doc()
	}
	return r.doc
}

// mongoCount zaehlt die Dokumente eines schreibenden Befehls (Dokumentfolge oder Array unter key).
func mongoCount(r mongoReq, key string) int32 {
	if r.seq == key {
		return int32(r.count)
	}
	if v, ok := r.doc.get(key); ok && v.typ == bsonArray {
		return int32(v.doc().count())
	}
	return 0
}

// --- erfundene Instanz ---

// mongoVersion ist die Version des Sensors (MongoDB 6.0, Patch-Stand stabil je Sensor).
func mongoVersion(id *sensorIdent) string {
	return "6.0." + id.choose("mongodb", "12", "14", "16", "19")
}

// mongoAppDB ist die erfundene Anwendungs-Datenbank des Sensors.
func mongoAppDB(id *sensorIdent) string {
	return id.choose("mongodb-db", "portal", "app", "shop", "webapp", "crm", "intranet", "backend", "prod")
}

// mongoAppSize ist deren Groesse auf der Platte (klein, in Seiten von 4 KiB).
func mongoAppSize(id *sensorIdent) int64 { return int64(24+id.pick("mongodb-size", 96)) * 4096 }

// mongoDatabases: listDatabases (nach Namen sortiert wie beim Server; nameOnly ohne Groessen).
func mongoDatabases(id *sensorIdent, nameOnly bool) []byte {
	type entry struct {
		name string
		size int64
	}
	dbs := []entry{{"admin", 40960}, {"config", int64(12+id.pick("mongodb-config", 20)) * 4096}, {"local", int64(16+id.pick("mongodb-local", 8)) * 4096},
		{mongoAppDB(id), mongoAppSize(id)}}
	slices.SortFunc(dbs, func(a, b entry) int { return strings.Compare(a.name, b.name) })
	var total int64
	docs := make([][]byte, 0, len(dbs))
	for _, d := range dbs {
		total += d.size
		b := bsonNew().str("name", d.name)
		if !nameOnly {
			b = b.i64("sizeOnDisk", d.size).boolean("empty", false)
		}
		docs = append(docs, b.end())
	}
	b := bsonNew().arr("databases", bsonArr(docs, bsonB.doc))
	if !nameOnly {
		b = b.i64("totalSize", total).i64("totalSizeMb", total>>20)
	}
	return b.ok()
}

// mongoIndex ist der Index auf _id, den jede Sammlung hat.
func mongoIndex() []byte {
	return bsonNew().i32("v", 2).doc("key", bsonNew().i32("_id", 1).end()).str("name", "_id_").end()
}

// mongoCollections: listCollections – nur die Anwendungs-Datenbank hat Sammlungen (uuid stabil je Sensor).
func mongoCollections(id *sensorIdent, db string) []byte {
	var docs [][]byte
	if db == mongoAppDB(id) {
		for _, name := range sensorMongoColls {
			uuid := id.sum("mongodb-uuid-" + name)
			docs = append(docs, bsonNew().str("name", name).str("type", "collection").doc("options", bsonNew().end()).
				doc("info", bsonNew().boolean("readOnly", false).bin("uuid", 4, uuid[:16]).end()).doc("idIndex", mongoIndex()).end())
		}
	}
	return mongoCursor(db+".$cmd.listCollections", "firstBatch", docs...)
}

// mongoDBStats: dbStats – ohne Dokumente, die Anwendungs-Datenbank mit ihren Sammlungen und etwas belegtem Platz.
func mongoDBStats(id *sensorIdent, db string) []byte {
	var colls, storage, index int64
	if db == mongoAppDB(id) {
		colls = int64(len(sensorMongoColls))
		index = colls * 4096
		storage = mongoAppSize(id) - index
	}
	return bsonNew().str("db", db).i64("collections", colls).i64("views", 0).i64("objects", 0).f64("avgObjSize", 0).f64("dataSize", 0).
		f64("storageSize", float64(storage)).i64("indexes", colls).f64("indexSize", float64(index)).f64("totalSize", float64(storage+index)).
		i64("scaleFactor", 1).ok()
}

// --- Sitzung ---

// sensorMongo ist eine Verbindung zur MongoDB-Falle.
type sensorMongo struct {
	s      *Sensor
	c      *trapConn
	br     *bufio.Reader
	end    time.Time // Ende der Gesamtzeit
	connID int32
	msgs   int      // gelesene Nachrichten
	head   []byte   // erste Bytes des Clients (Probe)
	cmds   []string // notierte Befehle (Probe)
	client string   // Anwendung und Treiber aus dem hello
	why    string   // Grund der Trennung (Probe), "" = Client hat getrennt
	other  bool     // anderes Ereignis gemeldet, keine Probe am Ende
	wrote  int      // gemeldete db:exploit
	held   *Event   // das letzte erlaubte db:exploit, wartet auf die Zahl der weiteren
	more   int      // weitere schreibende Befehle ohne eigenes Ereignis
}

func (s *Sensor) handleMongo(c *trapConn) {
	m := &sensorMongo{s: s, c: c, br: bufio.NewReaderSize(c, 4096), end: time.Now().Add(sensorMongoTotal)}
	m.connID = int32(20+s.personas().id.pick("mongodb-conn", 400)) + sensorMongoConn.Add(1)&0xffffff
	defer m.finish()
	for m.msgs < sensorMongoMsgs {
		id, op, body, why := m.read()
		if why != "" {
			m.why = strings.TrimPrefix(why, "-")
			return
		}
		r, ok := mongoParse(op, body)
		if !ok {
			m.why = "mongodb bad message"
			return
		}
		out := m.command(r)
		if r.quiet {
			continue
		}
		m.deadline()
		if _, err := c.Write(mongoReply(r.legacy, sensorMongoReq.Add(1), id, out)); err != nil {
			return
		}
	}
}

// deadline setzt das Zeitlimit fuer den naechsten Schritt (hoechstens bis zum Ende der Gesamtzeit).
func (m *sensorMongo) deadline() {
	t := time.Now().Add(sensorMongoWait)
	if t.After(m.end) {
		t = m.end
	}
	_ = m.c.SetDeadline(t)
}

// read liest eine Nachricht (Kopf 16 Bytes: messageLength, requestID, responseTo, opCode; dann der Rumpf) und merkt
// die ersten Bytes der Verbindung. why ist bei Fehler der Grund fuer die Probe ("-": nichts mehr gesendet). Zu
// grosse Nachrichten und andere opCodes werden nicht eingelesen.
func (m *sensorMongo) read() (id, op int32, body []byte, why string) {
	m.deadline()
	first := m.msgs == 0
	m.msgs++
	var h [16]byte
	n, err := io.ReadFull(m.br, h[:])
	if first {
		more, _ := m.br.Peek(min(m.br.Buffered(), MaxPayload-n))
		m.head = append(append(m.head, h[:n]...), more...)
	}
	if err != nil {
		if n == 0 {
			return 0, 0, nil, "-"
		}
		return 0, 0, nil, "mongodb short message"
	}
	size := binary.LittleEndian.Uint32(h[:])
	id, op = int32(binary.LittleEndian.Uint32(h[4:])), int32(binary.LittleEndian.Uint32(h[12:]))
	if size < 16 || size > sensorMongoMax {
		return id, op, nil, "mongodb bad length"
	}
	if op != mongoOpMsg && op != mongoOpQuery {
		return id, op, nil, "mongodb op=" + strconv.Itoa(int(op))
	}
	// ReadAll waechst mit den empfangenen Bytes, nicht mit der angekuendigten Laenge
	body, err = io.ReadAll(io.LimitReader(m.br, int64(size-16)))
	if first {
		m.head = append(m.head[:16], body[:min(len(body), MaxPayload-16)]...)
	}
	if err != nil || len(body) != int(size-16) {
		return id, op, nil, "mongodb short message"
	}
	return id, op, body, ""
}

// note merkt einen Befehl fuer die Probe (nur Buchstaben, Ziffern, "_" und "$", gekuerzt).
func (m *sensorMongo) note(cmd string) {
	if len(m.cmds) >= sensorMongoNotes {
		return
	}
	v := strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '$' {
			return r
		}
		return '?'
	}, cmd[:min(len(cmd), 24)])
	if v == "" {
		v = "-"
	}
	m.cmds = append(m.cmds, v)
}

// exploit meldet einen schreibenden Befehl als db:exploit. Das letzte erlaubte Ereignis der Verbindung wartet bis
// zum Ende und nennt dann die Zahl der weiteren Befehle (" +<n>").
func (m *sensorMongo) exploit(r mongoReq) {
	m.other = true
	if m.held != nil {
		m.more++
		return
	}
	e := m.c.event(KindDBExploit)
	e.Client = m.client
	e.Detail = "mongodb " + r.cmd + " db=" + r.db
	switch {
	case r.coll == "" || r.cmd == "eval" || r.cmd == "$eval": // eval: der erste Wert ist Code, steht im Payload
	case strings.HasSuffix(r.cmd, "User"):
		e.Detail += " user=" + r.coll
	default:
		e.Detail += " coll=" + r.coll
	}
	e.Payload = []byte(bsonText(mongoPayload(r), MaxPayload))
	if m.wrote++; m.wrote < sensorMongoEvents {
		m.s.emit(e)
		return
	}
	m.held = &e
}

// auth meldet einen Anmeldeversuch (db:bruteforce) und wartet wie ein Server vor der Ablehnung; ohne Benutzer wird
// der Befehl nur notiert.
func (m *sensorMongo) auth(cmd, user, pass, detail string) []byte {
	if user == "" && pass == "" {
		m.note(cmd)
	} else {
		m.other = true
		e := m.c.event(KindDBBrute)
		e.Username, e.Password, e.Detail, e.Client = user, pass, detail, m.client
		m.s.login(e)
		sensorPlainPause()
	}
	return mongoErr(18, "AuthenticationFailed", "Authentication failed.")
}

// finish meldet am Ende der Verbindung das zurueckgehaltene db:exploit bzw. die Probe (notierte Befehle und Grund
// der Trennung im Detail, erste Bytes als Payload).
func (m *sensorMongo) finish() {
	if m.held != nil {
		if m.more > 0 {
			m.held.Detail = storeClip(m.held.Detail, MaxText-8) + " +" + strconv.Itoa(m.more)
		}
		m.s.emit(*m.held)
	}
	if m.other {
		return
	}
	e := m.c.event(KindProbe)
	e.Client, e.Detail = m.client, m.why
	if len(m.cmds) > 0 {
		e.Detail = "mongodb " + strings.Join(m.cmds, ",")
		if m.why != "" {
			e.Detail += " (" + strings.TrimPrefix(m.why, "mongodb ") + ")"
		}
	}
	if strings.Contains(m.why, "op=2012") {
		// OP_COMPRESSED, obwohl die Falle im hello keine Kompression anbietet: so sieht ein Versuch auf MongoBleed aus
		// (fehlerhafte Laengen in zlib-komprimierten Nachrichten); wie in sensor_cve.go nur ein Etikett
		e.Kind = KindDBExploit
		e.Detail = storeClip(e.Detail, MaxText-24) + ",cve=CVE-2025-14847"
	}
	if len(m.head) > 0 {
		e.Payload = m.head[:min(len(m.head), MaxPayload)]
	}
	m.s.emit(e)
}

// command beantwortet einen Befehl: Ereignis bzw. Notiz, dann das Antwortdokument (nil: alte Abfrage auf eine
// Sammlung, leeres Ergebnis). Datenbank und Sammlung kommen gekuerzt in die Antwort, sonst nichts vom Client.
func (m *sensorMongo) command(r mongoReq) []byte {
	id := m.s.personas().id
	ns := r.db + "." + r.coll
	switch {
	case sensorMongoWrites[r.cmd]:
		m.exploit(r)
	case r.cmd != "saslStart" && r.cmd != "authenticate":
		m.note(r.cmd)
	}
	switch r.cmd {
	case "hello", "isMaster", "ismaster":
		if cl := mongoClient(r.doc); cl != "" {
			m.client = cl
		}
		b := bsonNew()
		if v, ok := r.doc.get("helloOk"); ok && v.truthy() {
			b = b.boolean("helloOk", true)
		}
		if r.cmd == "hello" {
			b = b.boolean("isWritablePrimary", true)
		} else {
			b = b.boolean("ismaster", true)
		}
		return b.i32("maxBsonObjectSize", 16777216).i32("maxMessageSizeBytes", 48000000).i32("maxWriteBatchSize", 100000).
			date("localTime", time.Now()).i32("logicalSessionTimeoutMinutes", 30).i32("connectionId", m.connID).
			i32("minWireVersion", 0).i32("maxWireVersion", 17).boolean("readOnly", false).ok()
	case "buildInfo", "buildinfo":
		ver := mongoVersion(id)
		arr := make([]int32, 0, 4)
		for _, p := range strings.Split(ver, ".") {
			n, _ := strconv.Atoi(p)
			arr = append(arr, int32(n))
		}
		return bsonNew().str("version", ver).str("gitVersion", id.hex("mongodb-git", 40)).arr("modules", bsonArr[string](nil, bsonB.str)).
			str("allocator", "tcmalloc").str("javascriptEngine", "mozjs").str("sysInfo", "deprecated").
			arr("versionArray", bsonArr(append(arr, 0), bsonB.i32)).i32("bits", 64).boolean("debug", false).
			i32("maxBsonObjectSize", 16777216).arr("storageEngines", bsonArr([]string{"devnull", "ephemeralForTest", "wiredTiger"}, bsonB.str)).ok()
	case "ping", "endSessions", "logout", "killCursors", "create", "renameCollection", "createUser", "updateUser", "dropUser",
		"grantRolesToUser", "copydb":
		return bsonNew().ok()
	case "getLastError":
		return bsonNew().i32("connectionId", m.connID).i32("n", 0).i32("syncMillis", 0).null("writtenTo").null("err").ok()
	case "whatsmyuri":
		src := m.c.src
		if !src.IsValid() {
			src = netip.IPv4Unspecified()
		}
		return bsonNew().str("you", netip.AddrPortFrom(src, uint16(m.c.srcPort)).String()).ok()
	case "getParameter":
		b := bsonNew()
		if _, ok := r.doc.get("featureCompatibilityVersion"); ok {
			b = b.doc("featureCompatibilityVersion", bsonNew().str("version", "6.0").end())
		}
		return b.ok()
	case "getFreeMonitoringStatus":
		return bsonNew().str("state", "undecided").ok()
	case "connectionStatus":
		none := bsonArr[[]byte](nil, bsonB.doc)
		return bsonNew().doc("authInfo", bsonNew().arr("authenticatedUsers", none).arr("authenticatedUserRoles", none).end()).ok()
	case "listDatabases":
		v, ok := r.doc.get("nameOnly")
		return mongoDatabases(id, ok && v.truthy())
	case "listCollections":
		return mongoCollections(id, r.db)
	case "listIndexes":
		return mongoCursor(r.db+".$cmd.listIndexes."+r.coll, "firstBatch", mongoIndex())
	case "find", "aggregate":
		if r.query {
			return nil
		}
		return mongoCursor(ns, "firstBatch")
	case "getMore":
		return mongoCursor(r.db+"."+r.doc.path(sensorMongoName, "collection"), "nextBatch")
	case "count":
		return bsonNew().i32("n", 0).ok()
	case "distinct":
		return bsonNew().arr("values", bsonArr[string](nil, bsonB.str)).ok()
	case "dbStats", "dbstats":
		return mongoDBStats(id, r.db)
	case "collStats", "collstats":
		return bsonNew().str("ns", ns).i32("size", 0).i32("count", 0).i32("storageSize", 4096).i32("nindexes", 1).i32("totalIndexSize", 4096).
			i32("totalSize", 8192).doc("indexSizes", bsonNew().i32("_id_", 4096).end()).i32("scaleFactor", 1).boolean("capped", false).ok()
	case "serverStatus":
		up := time.Since(sensorMongoStart)
		return bsonNew().str("host", id.host).str("version", mongoVersion(id)).str("process", "mongod").i64("pid", 1).
			f64("uptime", math.Floor(up.Seconds())).i64("uptimeMillis", up.Milliseconds()).i64("uptimeEstimate", int64(up.Seconds())).
			date("localTime", time.Now()).
			doc("connections", bsonNew().i32("current", 1).i32("available", 838859).i32("totalCreated", m.connID).end()).
			doc("storageEngine", bsonNew().str("name", "wiredTiger").boolean("persistent", true).end()).
			doc("mem", bsonNew().i32("bits", 64).i32("resident", int32(84+id.pick("mongodb-mem", 60))).i32("virtual", int32(1500+id.pick("mongodb-virt", 90))).
				boolean("supported", true).end()).ok()
	case "hostInfo":
		mem, _ := strconv.Atoi(id.choose("mongodb-ram", "3931", "7937", "15925", "32013"))
		cores, _ := strconv.Atoi(id.choose("mongodb-cpu", "2", "4", "8"))
		return bsonNew().doc("system", bsonNew().date("currentTime", time.Now()).str("hostname", id.host).i32("cpuAddrSize", 64).
			i32("memSizeMB", int32(mem)).i32("memLimitMB", int32(mem)).i32("numCores", int32(cores)).str("cpuArch", "x86_64").
			boolean("numaEnabled", false).end()).
			doc("os", bsonNew().str("type", "Linux").str("name", "Ubuntu").str("version", "22.04").end()).ok()
	case "getLog":
		switch r.coll {
		case "*":
			return bsonNew().arr("names", bsonArr([]string{"global", "startupWarnings"}, bsonB.str)).ok()
		case "startupWarnings": // die Warnung, die eine Instanz ohne Zugriffsschutz beim Start schreibt
			line := `{"t":{"$date":"` + sensorMongoStart.UTC().Format("2006-01-02T15:04:05.000+00:00") + `"},"s":"W",  "c":"CONTROL",  "id":22120,   ` +
				`"ctx":"initandlisten","msg":"Access control is not enabled for the database. Read and write access to data and ` +
				`configuration is unrestricted","tags":["startupWarnings"]}`
			return bsonNew().i32("totalLinesWritten", 1).arr("log", bsonArr([]string{line}, bsonB.str)).ok()
		}
		return bsonNew().i32("totalLinesWritten", 0).arr("log", bsonArr[string](nil, bsonB.str)).ok()
	case "getCmdLineOpts":
		return bsonNew().arr("argv", bsonArr([]string{"mongod", "--bind_ip_all"}, bsonB.str)).
			doc("parsed", bsonNew().doc("net", bsonNew().str("bindIp", "*").end()).end()).ok()
	case "replSetGetStatus":
		return mongoErr(76, "NoReplicationEnabled", "not running with --replSet")
	case "insert":
		return bsonNew().i32("n", mongoCount(r, "documents")).ok()
	case "update":
		n := mongoCount(r, "updates")
		return bsonNew().i32("n", n).i32("nModified", n).ok()
	case "delete":
		return bsonNew().i32("n", mongoCount(r, "deletes")).ok()
	case "findAndModify", "findandmodify":
		return bsonNew().doc("lastErrorObject", bsonNew().i32("n", 0).boolean("updatedExisting", false).end()).null("value").ok()
	case "drop":
		return bsonNew().i32("nIndexesWas", 1).str("ns", ns).ok()
	case "dropDatabase":
		return bsonNew().str("dropped", r.db).ok()
	case "createIndexes":
		return bsonNew().i32("numIndexesBefore", 1).i32("numIndexesAfter", 2).boolean("createdCollectionAutomatically", false).ok()
	case "eval", "$eval":
		return bsonNew().null("retval").ok()
	case "mapReduce", "mapreduce":
		return bsonNew().arr("results", bsonArr[[]byte](nil, bsonB.doc)).ok()
	case "fsync":
		return bsonNew().i32("numFiles", 1).ok()
	case "shutdown":
		return mongoErr(13, "Unauthorized", "shutdown must run from localhost when running db without auth")
	case "saslStart":
		mech := r.doc.path(32, "mechanism")
		var user, pass string
		if p, ok := r.doc.get("payload"); ok && (p.typ == bsonBinary || p.typ == bsonString) {
			user, pass = mongoSASLUser(mech, p.val)
		}
		if mech == "" {
			mech = "sasl"
		}
		return m.auth(r.cmd, user, pass, strings.ToLower(mech))
	case "authenticate":
		mech := r.doc.path(32, "mechanism")
		if mech == "" {
			mech = "mongodb-cr"
		}
		return m.auth(r.cmd, r.doc.path(MaxText, "user"), "", strings.ToLower(mech))
	case "saslContinue":
		return mongoErr(17, "ProtocolError", "No SASL session state found")
	}
	return mongoErr(59, "CommandNotFound", "no such command: '"+sensorPlainClip(r.cmd, sensorMongoName)+"'")
}
