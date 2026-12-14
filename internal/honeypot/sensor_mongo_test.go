package honeypot

import (
	"bytes"
	"encoding/binary"
	"math"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// mongoTestHead setzt den Kopf (16 Bytes am Anfang von b sind dafuer frei).
func mongoTestHead(b []byte, id int32, op uint32) []byte {
	binary.LittleEndian.PutUint32(b, uint32(len(b)))
	binary.LittleEndian.PutUint32(b[4:], uint32(id))
	binary.LittleEndian.PutUint32(b[12:], op)
	return b
}

// mongoTestMsg baut eine OP_MSG: Befehlsdokument und (seq != "") eine Dokumentfolge.
func mongoTestMsg(id int32, doc []byte, seq string, docs ...[]byte) []byte {
	b := append(make([]byte, 16, 64+len(doc)), 0, 0, 0, 0, 0) // flagBits, Abschnitt der Art 0
	b = append(b, doc...)
	if seq != "" {
		sec := append([]byte(seq), 0)
		for _, d := range docs {
			sec = append(sec, d...)
		}
		b = binary.LittleEndian.AppendUint32(append(b, 1), uint32(4+len(sec)))
		b = append(b, sec...)
	}
	return mongoTestHead(b, id, mongoOpMsg)
}

// mongoTestQuery baut eine OP_QUERY auf ns (Befehle: "<db>.$cmd").
func mongoTestQuery(id int32, ns string, doc []byte) []byte {
	b := append(make([]byte, 20, 64+len(doc)), ns...)    // Kopf, flags
	b = append(b, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff) // NUL, numberToSkip 0, numberToReturn -1
	return mongoTestHead(append(b, doc...), id, mongoOpQuery)
}

// mongoTestSplit trennt die erste Antwort von b ab: opCode, responseTo, Dokument (nil: OP_REPLY ohne Dokument).
func mongoTestSplit(t testing.TB, b []byte) (op, to int32, doc bsonDoc, rest []byte) {
	t.Helper()
	if len(b) < 16 {
		t.Fatalf("Antwort zu kurz: %x", b)
	}
	n := int(binary.LittleEndian.Uint32(b))
	op, to = int32(binary.LittleEndian.Uint32(b[12:])), int32(binary.LittleEndian.Uint32(b[8:]))
	if n < 21 || n > len(b) {
		t.Fatalf("Antwort: Laenge %d von %d", n, len(b))
	}
	body, rest := b[16:n], b[n:]
	switch {
	case op == mongoOpMsg && bytes.Equal(body[:5], make([]byte, 5)):
		doc = bsonDoc(body[5:])
	case op == mongoOpReply && len(body) >= 20 && binary.LittleEndian.Uint32(body[16:]) <= 1:
		if doc = bsonDoc(body[20:]); len(doc) == 0 && binary.LittleEndian.Uint32(body[16:]) == 0 {
			return op, to, nil, rest
		}
	default:
		t.Fatalf("Antwort: op %d, %x", op, body)
	}
	if !bsonValid(doc, 1) {
		t.Fatalf("Antwort: kein gueltiges BSON: %x", doc)
	}
	return op, to, doc, rest
}

// mongoTestSay schickt eine Nachricht und liefert opCode und Dokument der Antwort (responseTo geprueft).
func mongoTestSay(t *testing.T, c net.Conn, msg []byte) (int32, bsonDoc) {
	t.Helper()
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	h := sensorDBRead(t, c, 16)
	n := int(binary.LittleEndian.Uint32(h))
	if n < 16 || n > 1<<20 {
		t.Fatalf("Antwort: Laenge %d", n)
	}
	op, to, doc, _ := mongoTestSplit(t, append(h, sensorDBRead(t, c, n-16)...))
	if to != int32(binary.LittleEndian.Uint32(msg[4:])) {
		t.Fatalf("responseTo %d", to)
	}
	return op, doc
}

// mongoTestNum liefert eine Zahl bzw. einen Schalter aus einem Dokument (NaN: fehlt).
func mongoTestNum(d bsonDoc, key string) float64 {
	e, ok := d.get(key)
	switch {
	case ok && e.typ == bsonDouble:
		return math.Float64frombits(binary.LittleEndian.Uint64(e.val))
	case ok && e.typ == bsonInt32:
		return float64(int32(binary.LittleEndian.Uint32(e.val)))
	case ok && e.typ == bsonInt64:
		return float64(int64(binary.LittleEndian.Uint64(e.val)))
	case ok && e.typ == bsonBool:
		return float64(e.val[0])
	}
	return math.NaN()
}

// mongoTestNames liefert die Namen (Feld name) der Dokumente eines Arrays.
func mongoTestNames(arr bsonDoc) []string {
	var out []string
	arr.each(func(e bsonElem) bool {
		out = append(out, e.doc().path(64, "name"))
		return true
	})
	return out
}

func mongoTestCmd(cmd string, val any, db string) bsonB {
	b := bsonNew()
	switch v := val.(type) {
	case string:
		b = b.str(cmd, v)
	default:
		b = b.i32(cmd, 1)
	}
	return b.str("$db", db)
}

func mongoTestClear(rec *sensorRec) {
	rec.mu.Lock()
	rec.ev = nil
	rec.mu.Unlock()
}

// mongoTestEnd beendet die Verbindung des Clients und wartet, bis der Sensor sie geschlossen hat.
func mongoTestEnd(t *testing.T, c net.Conn) []byte {
	t.Helper()
	_ = c.(*net.TCPConn).CloseWrite()
	return sensorDBRest(t, c)
}

func TestSensorMongoHello(t *testing.T) {
	p := sensorFreePort(t)
	s, _ := sensorStart(t, Config{Services: []Service{{SvcMongo, p, ""}}})
	id := s.personas().id

	// hello ueber OP_MSG
	c := tdsTestDial(t, p)
	op, d := mongoTestSay(t, c, mongoTestMsg(7, mongoTestCmd("hello", 1, "admin").boolean("helloOk", true).end(), ""))
	if op != mongoOpMsg || mongoTestNum(d, "isWritablePrimary") != 1 || mongoTestNum(d, "helloOk") != 1 || mongoTestNum(d, "ok") != 1 ||
		mongoTestNum(d, "maxWireVersion") != 17 || mongoTestNum(d, "minWireVersion") != 0 || mongoTestNum(d, "maxBsonObjectSize") != 16777216 ||
		mongoTestNum(d, "maxMessageSizeBytes") != 48000000 || mongoTestNum(d, "maxWriteBatchSize") != 100000 ||
		mongoTestNum(d, "logicalSessionTimeoutMinutes") != 30 || mongoTestNum(d, "readOnly") != 0 || !(mongoTestNum(d, "connectionId") > 0) {
		t.Fatalf("hello: op %d %s", op, bsonText(d, 1024))
	}
	if lt, ok := d.get("localTime"); !ok || lt.typ != bsonDate {
		t.Fatalf("localTime: %s", bsonText(d, 1024))
	}
	if _, ok := d.get("ismaster"); ok {
		t.Fatal("hello mit ismaster")
	}

	// isMaster ueber OP_QUERY: Antwort als OP_REPLY, auch in der Huelle {$query: ...}
	for _, q := range [][]byte{bsonNew().i32("isMaster", 1).end(), bsonNew().doc("$query", bsonNew().i32("ismaster", 1).end()).end()} {
		op, d = mongoTestSay(t, c, mongoTestQuery(8, "admin.$cmd", q))
		if op != mongoOpReply || mongoTestNum(d, "ismaster") != 1 || mongoTestNum(d, "maxWireVersion") != 17 || mongoTestNum(d, "ok") != 1 {
			t.Fatalf("isMaster: op %d %s", op, bsonText(d, 1024))
		}
	}

	// buildInfo: 6.0.x, stabil je Sensor
	_, d = mongoTestSay(t, c, mongoTestMsg(9, mongoTestCmd("buildInfo", 1, "admin").end(), ""))
	ver := d.path(32, "version")
	if !strings.HasPrefix(ver, "6.0.") || ver != mongoVersion(id) || len(d.path(64, "gitVersion")) != 40 || mongoTestNum(d, "bits") != 64 ||
		mongoTestNum(d, "ok") != 1 {
		t.Fatalf("buildInfo: %s", bsonText(d, 1024))
	}
	va, _ := d.get("versionArray")
	if mod, ok := d.get("modules"); !ok || mod.typ != bsonArray || mod.doc().count() != 0 || va.doc().count() != 4 ||
		mongoTestNum(va.doc(), "0") != 6 || strconv.Itoa(int(mongoTestNum(va.doc(), "2"))) != ver[4:] {
		t.Fatalf("buildInfo: %s", bsonText(d, 1024))
	}
	_, d2 := mongoTestSay(t, c, mongoTestMsg(10, mongoTestCmd("buildinfo", 1, "admin").end(), ""))
	if d2.path(64, "gitVersion") != d.path(64, "gitVersion") {
		t.Fatal("gitVersion nicht stabil")
	}

	// whatsmyuri nennt die Quelle, unbekannte Befehle und replSetGetStatus sind Fehler
	_, d = mongoTestSay(t, c, mongoTestMsg(11, mongoTestCmd("whatsmyuri", 1, "admin").end(), ""))
	if d.path(64, "you") != c.LocalAddr().String() || mongoTestNum(d, "ok") != 1 {
		t.Fatalf("whatsmyuri: %s (%s)", bsonText(d, 1024), c.LocalAddr())
	}
	_, d = mongoTestSay(t, c, mongoTestMsg(12, mongoTestCmd("frobnicate\x01", 1, "admin").end(), ""))
	if mongoTestNum(d, "ok") != 0 || mongoTestNum(d, "code") != 59 || d.path(64, "codeName") != "CommandNotFound" ||
		d.path(64, "errmsg") != "no such command: 'frobnicate'" {
		t.Fatalf("unbekannt: %s", bsonText(d, 1024))
	}
	_, d = mongoTestSay(t, c, mongoTestMsg(13, mongoTestCmd("replSetGetStatus", 1, "admin").end(), ""))
	if mongoTestNum(d, "ok") != 0 || mongoTestNum(d, "code") != 76 || d.path(64, "errmsg") != "not running with --replSet" {
		t.Fatalf("replSetGetStatus: %s", bsonText(d, 1024))
	}
}

func TestSensorMongoList(t *testing.T) {
	p := sensorFreePort(t)
	s, rec := sensorStart(t, Config{Services: []Service{{SvcMongo, p, ""}}})
	app := mongoAppDB(s.personas().id)

	c := tdsTestDial(t, p)
	_, d := mongoTestSay(t, c, mongoTestMsg(1, mongoTestCmd("listDatabases", 1, "admin").end(), ""))
	dbs, _ := d.get("databases")
	names := mongoTestNames(dbs.doc())
	if len(names) != 4 || !strings.Contains(" "+strings.Join(names, " ")+" ", " "+app+" ") || mongoTestNum(d, "ok") != 1 ||
		!(mongoTestNum(d, "totalSize") > 0) || mongoTestNum(d, "totalSize") > 4<<20 {
		t.Fatalf("listDatabases: %s", bsonText(d, 1024))
	}
	for _, sys := range []string{"admin", "config", "local"} {
		if !strings.Contains(" "+strings.Join(names, " ")+" ", " "+sys+" ") {
			t.Fatalf("listDatabases ohne %s: %v", sys, names)
		}
	}
	var sum float64
	dbs.doc().each(func(e bsonElem) bool {
		sum += mongoTestNum(e.doc(), "sizeOnDisk")
		return true
	})
	if sum != mongoTestNum(d, "totalSize") {
		t.Fatalf("totalSize %v, Summe %v", mongoTestNum(d, "totalSize"), sum)
	}
	_, d = mongoTestSay(t, c, mongoTestMsg(2, mongoTestCmd("listDatabases", 1, "admin").boolean("nameOnly", true).end(), ""))
	if _, ok := d.get("totalSize"); ok || mongoTestNum(d, "ok") != 1 {
		t.Fatalf("nameOnly: %s", bsonText(d, 1024))
	}

	// Sammlungen nur in der Anwendungs-Datenbank
	_, d = mongoTestSay(t, c, mongoTestMsg(3, mongoTestCmd("listCollections", 1, app).end(), ""))
	batch, _ := d.path0("cursor").get("firstBatch")
	if got := mongoTestNames(batch.doc()); strings.Join(got, ",") != "users,sessions,settings" ||
		d.path(128, "cursor", "ns") != app+".$cmd.listCollections" || mongoTestNum(d.path0("cursor"), "id") != 0 || mongoTestNum(d, "ok") != 1 {
		t.Fatalf("listCollections: %s", bsonText(d, 2048))
	}
	_, d = mongoTestSay(t, c, mongoTestMsg(4, mongoTestCmd("listCollections", 1, "admin").end(), ""))
	if batch, ok := d.path0("cursor").get("firstBatch"); !ok || batch.typ != bsonArray || batch.doc().count() != 0 {
		t.Fatalf("listCollections admin: %s", bsonText(d, 1024))
	}

	// lesende Befehle: leer bzw. klein, alles gueltige Antworten mit ok
	for i, cmd := range []string{"find", "aggregate", "count", "distinct", "listIndexes", "dbStats", "collStats", "serverStatus", "hostInfo",
		"getLog", "getCmdLineOpts", "ping", "endSessions", "getLastError", "getParameter", "getFreeMonitoringStatus", "getMore"} {
		_, d = mongoTestSay(t, c, mongoTestMsg(int32(10+i), mongoTestCmd(cmd, "users", app).end(), ""))
		if mongoTestNum(d, "ok") != 1 {
			t.Fatalf("%s: %s", cmd, bsonText(d, 1024))
		}
		switch cmd {
		case "find":
			if b, ok := d.path0("cursor").get("firstBatch"); !ok || b.doc().count() != 0 || d.path(128, "cursor", "ns") != app+".users" {
				t.Fatalf("find: %s", bsonText(d, 1024))
			}
		case "count":
			if mongoTestNum(d, "n") != 0 {
				t.Fatalf("count: %s", bsonText(d, 1024))
			}
		case "hostInfo":
			if d.path(64, "system", "hostname") != s.personas().id.host {
				t.Fatalf("hostInfo: %s", bsonText(d, 1024))
			}
		}
	}

	// alte Abfrage auf eine Sammlung: leeres OP_REPLY
	op, d := mongoTestSay(t, c, mongoTestQuery(40, app+".users", bsonNew().end()))
	if op != mongoOpReply || d != nil {
		t.Fatalf("OP_QUERY: op %d %x", op, d)
	}
	mongoTestEnd(t, c)
	if rec.count(sensorKind(KindDBExploit)) != 0 || rec.count(sensorKind(KindDBBrute)) != 0 || rec.count(sensorKind(KindProbe)) != 1 {
		t.Fatalf("Ereignisse: %+v", rec.all())
	}
}

// path0 liefert ein Unterdokument der obersten Ebene (nur Tests).
func (d bsonDoc) path0(key string) bsonDoc {
	e, _ := d.get(key)
	return e.doc()
}

func TestSensorMongoRansom(t *testing.T) {
	p := sensorFreePort(t)
	s, rec := sensorStart(t, Config{Services: []Service{{SvcMongo, p, ""}}})
	app := mongoAppDB(s.personas().id)
	const text = "All your data is backed up. You must pay 0.0051 BTC to bc1qexample\nMail: recover@example.org"

	c := tdsTestDial(t, p)
	hello := mongoTestCmd("hello", 1, "admin").doc("client", bsonNew().doc("driver", bsonNew().str("name", "PyMongo").str("version", "4.6.1").end()).end())
	mongoTestSay(t, c, mongoTestMsg(1, hello.end(), ""))
	_, d := mongoTestSay(t, c, mongoTestMsg(2, mongoTestCmd("dropDatabase", 1, app).end(), ""))
	if mongoTestNum(d, "ok") != 1 || d.path(64, "dropped") != app {
		t.Fatalf("dropDatabase: %s", bsonText(d, 1024))
	}
	note := bsonNew().bin("_id", 0, []byte{1, 2, 3}).str("content", text).i32("n", 1).end()
	other := bsonNew().str("content", "zweites Dokument").end()
	_, d = mongoTestSay(t, c, mongoTestMsg(3, mongoTestCmd("insert", "README", "READ_ME_TO_RECOVER_YOUR_DATA").boolean("ordered", true).end(),
		"documents", note, other))
	if mongoTestNum(d, "ok") != 1 || mongoTestNum(d, "n") != 2 {
		t.Fatalf("insert: %s", bsonText(d, 1024))
	}
	e := rec.wait(t, func(e Event) bool {
		return e.Kind == KindDBExploit && strings.HasPrefix(e.Detail, "mongodb dropDatabase")
	})
	if e.Detail != "mongodb dropDatabase db="+app || e.Service != SvcMongo || e.Port != p || e.Client != "PyMongo 4.6.1" ||
		string(e.Payload) != `{"dropDatabase":1,"$db":"`+app+`"}` {
		t.Fatalf("dropDatabase: %+v %q", e, e.Payload)
	}
	e = rec.wait(t, func(e Event) bool { return e.Kind == KindDBExploit && strings.HasPrefix(e.Detail, "mongodb insert") })
	if e.Detail != "mongodb insert db=READ_ME_TO_RECOVER_YOUR_DATA coll=README" || len(e.Payload) > MaxPayload ||
		string(e.Payload) != `{"_id":Binary(3),"content":"`+strings.ReplaceAll(text, "\n", `\n`)+`","n":1}` {
		t.Fatalf("insert: %+v %q", e, e.Payload)
	}

	// dasselbe mit einem alten Treiber: OP_QUERY, Dokumente als Array im Befehl; lange Notiz wird gekuerzt
	long := bsonNew().str("msg", strings.Repeat("Zahle! ", 200)).end()
	q := bsonNew().str("insert", "note").arr("documents", bsonArr([][]byte{long}, bsonB.doc)).end()
	op, d := mongoTestSay(t, c, mongoTestQuery(4, "db1.$cmd", q))
	if op != mongoOpReply || mongoTestNum(d, "ok") != 1 || mongoTestNum(d, "n") != 1 {
		t.Fatalf("insert alt: %s", bsonText(d, 1024))
	}
	e = rec.wait(t, func(e Event) bool { return e.Kind == KindDBExploit && e.Detail == "mongodb insert db=db1 coll=note" })
	if len(e.Payload) != MaxPayload || !strings.HasPrefix(string(e.Payload), `{"msg":"Zahle! Zahle! `) {
		t.Fatalf("insert alt: %q", e.Payload)
	}

	// weitere schreibende Befehle: Antworten wie bei Erfolg, shutdown abgelehnt
	_, d = mongoTestSay(t, c, mongoTestMsg(5, mongoTestCmd("drop", "users", app).end(), ""))
	if mongoTestNum(d, "ok") != 1 || d.path(64, "ns") != app+".users" || mongoTestNum(d, "nIndexesWas") != 1 {
		t.Fatalf("drop: %s", bsonText(d, 1024))
	}
	del := bsonNew().doc("q", bsonNew().end()).i32("limit", 0).end()
	_, d = mongoTestSay(t, c, mongoTestMsg(6, mongoTestCmd("delete", "sessions", app).end(), "deletes", del))
	if mongoTestNum(d, "ok") != 1 || mongoTestNum(d, "n") != 1 {
		t.Fatalf("delete: %s", bsonText(d, 1024))
	}
	rec.wait(t, func(e Event) bool {
		return e.Kind == KindDBExploit && e.Detail == "mongodb delete db="+app+" coll=sessions" && string(e.Payload) == `{"q":{},"limit":0}`
	})
	_, d = mongoTestSay(t, c, mongoTestMsg(7, mongoTestCmd("createUser", "backdoor", "admin").str("pwd", "x").end(), ""))
	if mongoTestNum(d, "ok") != 1 {
		t.Fatalf("createUser: %s", bsonText(d, 1024))
	}
	rec.wait(t, func(e Event) bool {
		return e.Kind == KindDBExploit && e.Detail == "mongodb createUser db=admin user=backdoor"
	})
	_, d = mongoTestSay(t, c, mongoTestMsg(8, mongoTestCmd("shutdown", 1, "admin").end(), ""))
	if mongoTestNum(d, "ok") != 0 || mongoTestNum(d, "code") != 13 || d.path(64, "codeName") != "Unauthorized" {
		t.Fatalf("shutdown: %s", bsonText(d, 1024))
	}

	// moreToCome: keine Antwort, aber ein Ereignis; danach geht es normal weiter
	quiet := mongoTestMsg(9, mongoTestCmd("update", "settings", app).end(), "updates", bsonNew().doc("q", bsonNew().end()).end())
	binary.LittleEndian.PutUint32(quiet[16:], 2)
	if _, err := c.Write(quiet); err != nil {
		t.Fatal(err)
	}
	if _, d = mongoTestSay(t, c, mongoTestMsg(10, mongoTestCmd("ping", 1, "admin").end(), "")); mongoTestNum(d, "ok") != 1 {
		t.Fatalf("ping: %s", bsonText(d, 1024))
	}
	mongoTestEnd(t, c)
	if n := rec.count(sensorKind(KindDBExploit)); n != sensorMongoEvents || rec.count(sensorKind(KindProbe)) != 0 || s.counters.Logins.Load() != 0 {
		t.Fatalf("db:exploit %d, Proben %d: %+v", n, rec.count(sensorKind(KindProbe)), rec.all())
	}
}

func TestSensorMongoAuth(t *testing.T) {
	sensorPlainNoDelay(t)
	p := sensorFreePort(t)
	s, rec := sensorStart(t, Config{Services: []Service{{SvcMongo, p, ""}}})

	c := tdsTestDial(t, p)
	sasl := mongoTestCmd("saslStart", 1, "admin").str("mechanism", "SCRAM-SHA-256").bin("payload", 0, []byte("n,,n=ro=2Cot=3D,r=fyko+d2lbbFgONRv9qkxdawL"))
	_, d := mongoTestSay(t, c, mongoTestMsg(1, sasl.end(), ""))
	if mongoTestNum(d, "ok") != 0 || mongoTestNum(d, "code") != 18 || d.path(64, "codeName") != "AuthenticationFailed" ||
		d.path(64, "errmsg") != "Authentication failed." {
		t.Fatalf("saslStart: %s", bsonText(d, 1024))
	}
	e := rec.wait(t, sensorKind(KindDBBrute))
	if e.Username != "ro,ot=" || e.Password != "" || e.Detail != "scram-sha-256" || e.Service != SvcMongo || e.Port != p {
		t.Fatalf("saslStart: %+v", e)
	}
	mongoTestClear(rec)

	// SCRAM-SHA-1 ueber OP_QUERY, PLAIN mit Passwort, altes authenticate
	q := bsonNew().i32("saslStart", 1).str("mechanism", "SCRAM-SHA-1").bin("payload", 0, []byte("n,a=x,n=admin,r=abc")).end()
	if op, d := mongoTestSay(t, c, mongoTestQuery(2, "admin.$cmd", q)); op != mongoOpReply || mongoTestNum(d, "code") != 18 {
		t.Fatalf("saslStart alt: %s", bsonText(d, 1024))
	}
	rec.wait(t, func(e Event) bool { return e.Kind == KindDBBrute && e.Username == "admin" && e.Detail == "scram-sha-1" })
	plain := mongoTestCmd("saslStart", 1, "$external").str("mechanism", "PLAIN").bin("payload", 0, []byte("\x00svc\x00geheim"))
	mongoTestSay(t, c, mongoTestMsg(3, plain.end(), ""))
	rec.wait(t, func(e Event) bool {
		return e.Kind == KindDBBrute && e.Username == "svc" && e.Password == "geheim" && e.Detail == "plain"
	})
	_, d = mongoTestSay(t, c, mongoTestMsg(4, mongoTestCmd("authenticate", 1, "admin").str("user", "root").str("key", "00").end(), ""))
	if mongoTestNum(d, "code") != 18 {
		t.Fatalf("authenticate: %s", bsonText(d, 1024))
	}
	rec.wait(t, func(e Event) bool { return e.Kind == KindDBBrute && e.Username == "root" && e.Detail == "mongodb-cr" })

	// ohne Benutzer kein Anmeldeversuch; saslContinue und logout
	_, d = mongoTestSay(t, c, mongoTestMsg(5, mongoTestCmd("saslStart", 1, "admin").str("mechanism", "MONGODB-X509").end(), ""))
	if mongoTestNum(d, "code") != 18 {
		t.Fatalf("saslStart ohne Benutzer: %s", bsonText(d, 1024))
	}
	if _, d = mongoTestSay(t, c, mongoTestMsg(6, mongoTestCmd("saslContinue", 1, "admin").end(), "")); mongoTestNum(d, "ok") != 0 {
		t.Fatalf("saslContinue: %s", bsonText(d, 1024))
	}
	if _, d = mongoTestSay(t, c, mongoTestMsg(7, mongoTestCmd("logout", 1, "admin").end(), "")); mongoTestNum(d, "ok") != 1 {
		t.Fatalf("logout: %s", bsonText(d, 1024))
	}
	mongoTestEnd(t, c)
	if s.counters.Logins.Load() != 4 || rec.count(sensorKind(KindDBBrute)) != 3 || rec.count(sensorKind(KindProbe)) != 0 {
		t.Fatalf("Logins = %d: %+v", s.counters.Logins.Load(), rec.all())
	}

	// nur saslStart ohne Benutzer: Probe mit dem Befehl
	c2 := tdsTestDial(t, p)
	mongoTestSay(t, c2, mongoTestMsg(1, mongoTestCmd("saslStart", 1, "admin").end(), ""))
	mongoTestEnd(t, c2)
	rec.wait(t, func(e Event) bool { return e.Kind == KindProbe && e.Detail == "mongodb saslStart" })
}

func TestSensorMongoProbe(t *testing.T) {
	p := sensorFreePort(t)
	_, rec := sensorStart(t, Config{Services: []Service{{SvcMongo, p, ""}}})

	c := tdsTestDial(t, p)
	client := bsonNew().doc("application", bsonNew().str("name", "mongosh 2.1.1").end()).
		doc("driver", bsonNew().str("name", "nodejs|mongosh").str("version", "6.3.0|2.1.1").end()).end()
	first := mongoTestMsg(1, mongoTestCmd("hello", 1, "admin").doc("client", client).end(), "")
	mongoTestSay(t, c, first)
	mongoTestSay(t, c, mongoTestMsg(2, mongoTestCmd("listDatabases", 1, "admin").end(), ""))
	mongoTestSay(t, c, mongoTestQuery(3, "admin.$cmd", bsonNew().i32("ping", 1).end()))
	mongoTestSay(t, c, mongoTestMsg(4, mongoTestCmd("top,secret x", 1, "admin").end(), ""))
	mongoTestEnd(t, c)
	e := rec.wait(t, sensorKind(KindProbe))
	if e.Detail != "mongodb hello,listDatabases,ping,top?secret?x" || e.Client != "mongosh 2.1.1 (nodejs|mongosh 6.3.0|2.1.1)" ||
		e.Service != SvcMongo || e.Port != p || !bytes.Equal(e.Payload, first[:min(len(first), MaxPayload)]) {
		t.Fatalf("Probe: %+v %q", e, e.Payload)
	}
	if len(rec.all()) != 1 {
		t.Fatalf("Ereignisse: %+v", rec.all())
	}

	// hoechstens sensorMongoNotes Befehle im Detail
	mongoTestClear(rec)
	c2 := tdsTestDial(t, p)
	for i := 0; i < sensorMongoNotes+4; i++ {
		mongoTestSay(t, c2, mongoTestMsg(int32(i), mongoTestCmd("ping", 1, "admin").end(), ""))
	}
	mongoTestEnd(t, c2)
	if e = rec.wait(t, sensorKind(KindProbe)); e.Detail != "mongodb ping"+strings.Repeat(",ping", sensorMongoNotes-1) {
		t.Fatalf("Probe: %q", e.Detail)
	}
}

func TestSensorMongoJunk(t *testing.T) {
	p := sensorFreePort(t)
	_, rec := sensorStart(t, Config{Services: []Service{{SvcMongo, p, ""}}})

	ping := mongoTestMsg(1, mongoTestCmd("ping", 1, "admin").end(), "")
	raw := func(size uint32, op uint32, body []byte) []byte {
		b := mongoTestHead(append(make([]byte, 16), body...), 1, op)
		binary.LittleEndian.PutUint32(b, size)
		return b
	}
	probe := func(in []byte, detail string) {
		t.Helper()
		mongoTestClear(rec)
		c := tdsTestDial(t, p)
		if len(in) > 0 {
			_, _ = c.Write(in)
		}
		_ = c.(*net.TCPConn).CloseWrite()
		sensorDBRest(t, c)
		want := KindProbe
		if strings.Contains(detail, "cve=") { // unverlangte komprimierte Nachricht: Versuch auf MongoBleed
			want = KindDBExploit
		}
		e := rec.wait(t, sensorKind(want))
		if e.Detail != detail || len(e.Payload) > MaxPayload || !bytes.HasPrefix(in, e.Payload) || len(in) > 0 && len(e.Payload) == 0 {
			t.Fatalf("%s: %q, Payload %q", detail, e.Detail, e.Payload)
		}
		if len(rec.all()) != 1 {
			t.Fatalf("%s: %+v", detail, rec.all())
		}
	}
	probe(nil, "")
	probe([]byte{1, 2, 3}, "mongodb short message")
	probe([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"), "mongodb bad length") // anderes Protokoll
	probe(raw(15, mongoOpMsg, nil), "mongodb bad length")
	probe(raw(0xffffffff, mongoOpMsg, []byte("xx")), "mongodb bad length")
	probe(raw(sensorMongoMax+1, mongoOpMsg, make([]byte, 64)), "mongodb bad length") // zu gross: nicht eingelesen
	probe(raw(100, mongoOpMsg, make([]byte, 20)), "mongodb short message")           // abgeschnitten
	probe(raw(16, 2012, nil), "mongodb op=2012,cve=CVE-2025-14847")                  // OP_COMPRESSED
	probe(raw(40, 2002, make([]byte, 24)), "mongodb op=2002")                        // OP_INSERT (alt)
	probe(raw(16, mongoOpMsg, nil), "mongodb bad message")
	probe(raw(22, mongoOpMsg, []byte{0, 0, 0, 0, 0, 9}), "mongodb bad message") // Dokument abgeschnitten
	probe(mongoTestMsg(1, []byte{5, 0, 0, 0, 0}, ""), "mongodb bad message")    // leeres Dokument
	probe(mongoTestMsg(1, bsonNew().key(0x0c, "x").end(), ""), "mongodb bad message")
	probe(mongoTestQuery(1, "admin.$cmd", []byte{9, 0, 0, 0, 0}), "mongodb bad message")
	probe(append(append([]byte(nil), ping...), raw(16, 2012, nil)...), "mongodb ping (op=2012),cve=CVE-2025-14847")
	probe(append(append([]byte(nil), ping...), 1, 2, 3), "mongodb ping (short message)")

	// Pruefsumme (checksumPresent) wird toleriert
	sum := append(append([]byte(nil), ping...), 0xde, 0xad, 0xbe, 0xef)
	binary.LittleEndian.PutUint32(sum, uint32(len(sum)))
	binary.LittleEndian.PutUint32(sum[16:], 1)
	c := tdsTestDial(t, p)
	if _, d := mongoTestSay(t, c, sum); mongoTestNum(d, "ok") != 1 {
		t.Fatalf("Pruefsumme: %s", bsonText(d, 1024))
	}

	// groesste Nachricht: wird angenommen, Payload bleibt begrenzt
	mongoTestClear(rec)
	big := bsonNew().str("note", strings.Repeat("A", sensorMongoMax-200)).end()
	msg := mongoTestMsg(2, mongoTestCmd("insert", "c", "d").end(), "documents", big)
	if len(msg) > sensorMongoMax || len(msg) < sensorMongoMax-200 {
		t.Fatalf("Testnachricht: %d", len(msg))
	}
	if _, d := mongoTestSay(t, c, msg); mongoTestNum(d, "n") != 1 {
		t.Fatalf("gross: %s", bsonText(d, 1024))
	}
	if e := rec.wait(t, sensorKind(KindDBExploit)); len(e.Payload) != MaxPayload {
		t.Fatalf("Payload %d", len(e.Payload))
	}
	mongoTestEnd(t, c)

	// hoechstens sensorMongoMsgs Nachrichten, dann getrennt
	c2 := tdsTestDial(t, p)
	for i := 0; i < sensorMongoMsgs; i++ {
		mongoTestSay(t, c2, ping)
	}
	_, _ = c2.Write(ping)
	if out := sensorDBRest(t, c2); len(out) != 0 {
		t.Fatalf("Antwort nach %d Nachrichten: %x", sensorMongoMsgs, out)
	}

	// hoechstens sensorMongoEvents db:exploit, das letzte nennt die weiteren
	mongoTestClear(rec)
	c3 := tdsTestDial(t, p)
	for i := 0; i < sensorMongoEvents+4; i++ {
		mongoTestSay(t, c3, mongoTestMsg(int32(i), mongoTestCmd("drop", "c"+strconv.Itoa(i), "d").end(), ""))
	}
	mongoTestEnd(t, c3)
	rec.wait(t, func(e Event) bool {
		return e.Kind == KindDBExploit && e.Detail == "mongodb drop db=d coll=c"+strconv.Itoa(sensorMongoEvents-1)+" +4"
	})
	if n := rec.count(sensorKind(KindDBExploit)); n != sensorMongoEvents || len(rec.all()) != n {
		t.Fatalf("db:exploit %d: %+v", n, rec.all())
	}
}

func TestMongoBSON(t *testing.T) {
	nest := func(n int) []byte {
		d := bsonNew().end()
		for i := 1; i < n; i++ {
			d = bsonNew().doc("a", d).end()
		}
		return d
	}
	all := bsonNew().f64("d", 1.5).str("s", "x").doc("o", bsonNew().end()).arr("a", bsonArr([]int32{1, 2}, bsonB.i32)).bin("b", 0, []byte{1}).
		boolean("t", true).date("dt", time.UnixMilli(5)).null("z").i32("i", -7).i64("l", 1<<40)
	all = append(all.key(bsonOID, "id"), make([]byte, 12)...)
	all = append(all.key(bsonTimestamp, "ts"), make([]byte, 8)...)
	all = append(all.key(bsonRegex, "re"), 'a', 0, 'i', 0)
	all = append(binary.LittleEndian.AppendUint32(all.key(bsonCode, "js"), 2), 'f', 0)
	all = all.key(bsonMaxKeyVal, "mx")
	good := all.end()
	valid := []struct {
		name string
		d    []byte
		ok   bool
	}{
		{"leer", []byte{5, 0, 0, 0, 0}, true},
		{"alle Typen", good, true},
		{"Tiefe 8", nest(bsonMaxDepth), true},
		{"Tiefe 9", nest(bsonMaxDepth + 1), false},
		{"nil", nil, false},
		{"zu kurz", []byte{4, 0, 0, 0}, false},
		{"Laenge zu gross", []byte{6, 0, 0, 0, 0}, false},
		{"Laenge zu klein", []byte{5, 0, 0, 0, 0, 0}, false},
		{"ohne NUL", []byte{5, 0, 0, 0, 1}, false},
		{"unbekannter Typ", bsonNew().key(0x0c, "x").end(), false},
		{"Schluessel ohne NUL", []byte{7, 0, 0, 0, bsonNull, 'x', 0}, false},
		{"Schluessel zu lang", bsonNew().null(strings.Repeat("k", bsonMaxKey+1)).end(), false},
		{"Schluessel lang", bsonNew().null(strings.Repeat("k", bsonMaxKey)).end(), true},
		{"int32 abgeschnitten", append(bsonNew().key(bsonInt32, "i"), 1, 2).end(), false},
		{"Text Laenge 0", append(bsonNew().key(bsonString, "s"), 0, 0, 0, 0).end(), false},
		{"Text Laenge zu gross", append(bsonNew().key(bsonString, "s"), 0xff, 0xff, 0xff, 0x7f, 'x', 0).end(), false},
		{"Text negativ", append(bsonNew().key(bsonString, "s"), 0xff, 0xff, 0xff, 0xff, 'x', 0).end(), false},
		{"Text ohne NUL", append(bsonNew().key(bsonString, "s"), 2, 0, 0, 0, 'x', 'y').end(), false},
		{"Binaer zu gross", append(bsonNew().key(bsonBinary, "b"), 9, 0, 0, 0, 0, 1).end(), false},
		{"Unterdokument zu gross", append(bsonNew().key(bsonDocument, "o"), 99, 0, 0, 0, 0).end(), false},
		{"Unterdokument kaputt", append(bsonNew().key(bsonDocument, "o"), 6, 0, 0, 0, 1, 0).end(), false},
		{"Regex ohne Ende", append(bsonNew().key(bsonRegex, "r"), 'a', 0, 'i').end(), false},
	}
	for _, tc := range valid {
		if got := bsonValid(tc.d, 1); got != tc.ok {
			t.Errorf("%s: bsonValid = %v", tc.name, got)
		}
		if s := bsonText(tc.d, MaxPayload); len(s) > MaxPayload || !utf8.ValidString(s) {
			t.Errorf("%s: bsonText %q", tc.name, s)
		}
		bsonDoc(tc.d).get("x")
		bsonDoc(tc.d).count()
	}
	want := `{"d":1.5,"s":"x","o":{},"a":[1,2],"b":Binary(1),"t":true,"dt":Date(5),"z":null,"i":-7,"l":1099511627776,` +
		`"id":ObjectId(000000000000000000000000),"ts":Timestamp(0),"re":"a","js":"f","mx":?}`
	if got := bsonText(good, 1024); got != want {
		t.Errorf("bsonText:\n%s\n%s", got, want)
	}
	if got := bsonText(bsonNew().str("k\"", "a\x00b\x1b[31m\xff\u2028\\ \u00e4").end(), 1024); got != `{"k\"":"a?b?[31m?`+"\u2028"+`\\ `+"\u00e4"+`"}` {
		t.Errorf("bsonText Steuerzeichen: %q", got)
	}
	if got := bsonText(nest(bsonMaxDepth+2), 1024); !strings.Contains(got, "?") {
		t.Errorf("bsonText Tiefe: %q", got)
	}
	if got := bsonText(bsonNew().str("s", strings.Repeat("\u00e4", 200)).end(), 100); len(got) > 100 || !utf8.ValidString(got) {
		t.Errorf("bsonText gekuerzt: %d", len(got))
	}

	// Zugriffe
	d := bsonDoc(good)
	if e, ok := d.first(); !ok || string(e.key) != "d" || d.count() != 15 || d.path(8, "s") != "x" || d.path(8, "o", "s") != "" || d.path(8, "i") != "" {
		t.Errorf("Zugriffe: %v %d", ok, d.count())
	}
	if e, _ := bsonDoc(bsonNew().str("s", strings.Repeat("\u00e4", 100)+"\x00\n").end()).get("s"); e.str(11) != strings.Repeat("\u00e4", 5) {
		t.Errorf("str: %q", e.str(11))
	}

	// jede abgeschnittene und jede an einer Stelle veraenderte Nachricht: keine Panik
	msg := mongoTestMsg(1, mongoTestCmd("insert", "c", "d").doc("o", good).end(), "documents", good, good)[16:]
	qry := mongoTestQuery(1, "d.$cmd", bsonNew().doc("$query", good).end())[16:]
	for _, in := range [][]byte{msg, qry} {
		for i := 0; i <= len(in); i++ {
			for _, op := range []int32{mongoOpMsg, mongoOpQuery} {
				mongoParse(op, in[:i])
				if i < len(in) {
					mod := append([]byte(nil), in...)
					for _, x := range []byte{0, 1, 0x7f, 0xff} {
						mod[i] = x
						if r, ok := mongoParse(op, mod); ok && !bsonValid(r.doc, 1) {
							t.Fatalf("op %d, Byte %d = %x: Dokument ungueltig", op, i, x)
						}
					}
				}
			}
		}
	}
	if r, ok := mongoParse(mongoOpMsg, msg); !ok || r.cmd != "insert" || r.db != "d" || r.coll != "c" || r.seq != "documents" || r.count != 2 ||
		!bytes.Equal(r.first, good) {
		t.Errorf("OP_MSG: %+v", r)
	}
	if r, ok := mongoParse(mongoOpQuery, qry); !ok || !r.legacy || r.cmd != "d" || r.db != "d" || !bytes.Equal(r.doc, good) {
		t.Errorf("OP_QUERY: %+v", r)
	}
	if _, ok := mongoParse(2012, msg); ok {
		t.Error("OP_COMPRESSED angenommen")
	}

	// SASL
	for _, tc := range []struct{ mech, in, user, pass string }{
		{"SCRAM-SHA-256", "n,,n=user,r=abc", "user", ""},
		{"SCRAM-SHA-1", "y,,n=a=2Cb,r=abc", "a,b", ""},
		{"SCRAM-SHA-1", "p=tls-unique,a=z,n=u2,r=abc", "u2", ""},
		{"SCRAM-SHA-1", "n=nouser", "", ""},
		{"SCRAM-SHA-1", "", "", ""},
		{"plain", "z\x00u\x00p\x00q", "u", "p\x00q"},
		{"PLAIN", "nur", "", ""},
		{"SCRAM-SHA-256", strings.Repeat(",", 4000) + "n=spaet", "", ""},
	} {
		if u, p := mongoSASLUser(tc.mech, []byte(tc.in)); u != tc.user || p != tc.pass {
			t.Errorf("SASL %s %.20q: %q %q", tc.mech, tc.in, u, p)
		}
	}
}

// mongoTestConn ist eine Verbindung aus festen Bytes; die Antworten werden gesammelt.
type mongoTestConn struct {
	net.Conn
	in  *bytes.Reader
	out bytes.Buffer
}

func (c *mongoTestConn) Read(p []byte) (int, error)  { return c.in.Read(p) }
func (c *mongoTestConn) Write(p []byte) (int, error) { return c.out.Write(p) }
func (c *mongoTestConn) SetDeadline(time.Time) error { return nil }

// mongoTestRun laesst die Falle ohne Netz ueber in laufen und liefert alles, was sie geantwortet hat.
func mongoTestRun(s *Sensor, in []byte) []byte {
	fc := &mongoTestConn{in: bytes.NewReader(in)}
	c := &trapConn{Conn: fc, s: s, t: &trapService{key: sensorKey{Service: SvcMongo, Port: 27017}}}
	c.left.Store(256 << 10)
	s.handleMongo(c)
	return fc.out.Bytes()
}

func FuzzMongoParse(f *testing.F) {
	old := sensorPlainDelay
	sensorPlainDelay = 0
	f.Cleanup(func() { sensorPlainDelay = old })

	note := bsonNew().str("content", "All your data is backed up. Pay 0.01 BTC").i32("n", 1).end()
	deep := bsonNew().doc("a", bsonNew().arr("b", bsonArr([][]byte{note}, bsonB.doc)).end()).end()
	sasl := mongoTestCmd("saslStart", 1, "admin").str("mechanism", "SCRAM-SHA-256").bin("payload", 0, []byte("n,,n=root,r=abc")).end()
	sum := append(mongoTestMsg(6, mongoTestCmd("ping", 1, "admin").end(), ""), 1, 2, 3, 4)
	binary.LittleEndian.PutUint32(sum, uint32(len(sum)))
	binary.LittleEndian.PutUint32(sum[16:], 1)
	for _, seed := range [][]byte{
		mongoTestMsg(1, mongoTestCmd("hello", 1, "admin").doc("client", bsonNew().doc("driver", bsonNew().str("name", "x").end()).end()).end(), ""),
		mongoTestQuery(2, "admin.$cmd", bsonNew().i32("isMaster", 1).end()),
		mongoTestQuery(3, "portal.users", bsonNew().doc("$query", deep).end()),
		mongoTestMsg(4, mongoTestCmd("insert", "README", "db").end(), "documents", note, note),
		append(mongoTestMsg(5, mongoTestCmd("dropDatabase", 1, "portal").end(), ""), mongoTestMsg(5, sasl, "")...),
		sum,
		mongoTestMsg(7, mongoTestCmd("update", "c", "db").arr("updates", bsonArr([][]byte{deep}, bsonB.doc)).end(), ""),
		mongoTestMsg(8, mongoTestCmd("listCollections", 1, "portal").end(), "x", deep),
		mongoTestHead(make([]byte, 16), 9, 2012),
		note, deep, sasl,
		[]byte("GET / HTTP/1.1\r\n\r\n"),
		{},
	} {
		f.Add(seed)
	}

	s := NewSensor(sensorTestLog(), f.TempDir())
	var bad string
	sink := Sink(func(e Event) {
		if len(e.Payload) > MaxPayload || len(e.Detail) > MaxText || strings.ContainsFunc(e.Detail, func(r rune) bool { return r < 32 || r == 127 }) {
			bad = e.Kind + " " + strconv.Quote(e.Detail)
		}
	})
	s.sink.Store(&sink)
	f.Fuzz(func(t *testing.T, b []byte) {
		// die Eingabe als Datenstrom, als Rumpf einer OP_MSG bzw. OP_QUERY und als Befehlsdokument
		streams := [][]byte{b}
		if len(b) <= sensorMongoMax-32 {
			streams = append(streams,
				mongoTestHead(append(make([]byte, 16), b...), 1, mongoOpMsg),
				mongoTestHead(append(make([]byte, 16), b...), 1, mongoOpQuery),
				mongoTestMsg(1, b, ""), mongoTestMsg(1, mongoTestCmd("insert", "c", "d").end(), "documents", b))
		}
		for _, in := range streams {
			out, n := mongoTestRun(s, in), 0
			for ; len(out) > 0; n++ {
				_, _, _, out = mongoTestSplit(t, out)
			}
			if n > sensorMongoMsgs || bad != "" {
				t.Fatalf("%d Antworten, Ereignis %s", n, bad)
			}
		}
		for _, op := range []int32{mongoOpMsg, mongoOpQuery} {
			if r, ok := mongoParse(op, b); ok && (!bsonValid(r.doc, 1) || r.first != nil && !bsonValid(r.first, 1) || r.count > sensorMongoDocs ||
				len(r.db) > sensorMongoName || len(r.coll) > sensorMongoName) {
				t.Fatalf("op %d: %+v", op, r)
			}
		}
		if txt := bsonText(b, MaxPayload); len(txt) > MaxPayload || !utf8.ValidString(txt) {
			t.Fatalf("bsonText: %d Bytes", len(txt))
		}
		mongoSASLUser("PLAIN", b)
		mongoSASLUser("SCRAM-SHA-256", b)
	})
}
