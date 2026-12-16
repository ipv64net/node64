package vpn64

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ipv64net/node64/internal/ipv64api"
)

// Auftraege am Cloud Router 64. Der Cloud Router uebernimmt Aenderungen nicht sofort: die API antwortet mit
// "angenommen" und lehnt weitere Aenderungen am selben Eintrag ab, bis er wieder bereit ist. Jede Aenderung ist deshalb
// ein Auftrag mit Schritten. Ein Schritt wird abgeschickt und danach so lange abgefragt, bis der Eintrag bereit (bzw.
// verschwunden) ist; erst dann folgt der naechste. Auftraege liegen in der Datenbank und laufen nach einem Neustart
// von Node64 an derselben Stelle weiter - jeder Schritt laesst sich gefahrlos wiederholen (beim Anlegen merkt sich der
// Schritt vorher, was schon da ist, und uebernimmt einen inzwischen entstandenen Eintrag statt ihn doppelt anzulegen).
// Es laeuft immer nur ein Auftrag; das haelt die Reihenfolge einfach und die API ruhig.

// Zustaende eines Auftrags.
const (
	JobQueued   = "queued"
	JobRunning  = "running"
	JobDone     = "done"
	JobFailed   = "failed"   // steht: Schritt abgelehnt oder Wartegrenze erreicht - erneut versuchen oder abbrechen
	JobCanceled = "canceled" // abgebrochen; was der Auftrag angelegt hat, raeumt ein eigener Auftrag weg
)

// Zustaende eines Schritts.
const (
	stepPending = "pending"
	stepSending = "sending" // Anfrage geht gleich raus bzw. ist unterwegs (nach einem Neustart: pruefen, ob sie ankam)
	stepSent    = "sent"    // angenommen, warten bis bereit
	stepDone    = "done"
)

// Kurzcodes fuer das Scheitern eines Auftrags (daneben die Codes der API, z. B. limit_reached).
const (
	JobErrTimeout = "timeout"
	JobErrNoKey   = "no_key"
)

// Vorgaben fuer das Warten (gemessen in V0: der laengste Vorgang, eine Route anlegen, braucht rund 34 Sekunden).
const (
	defaultPoll        = 2 * time.Second
	defaultStepTimeout = 2 * time.Minute
	jobsKeep           = 60 // so viele erledigte Auftraege bleiben in der Liste
)

// Step ist ein Schritt eines Auftrags. Args duerfen mit "$name" auf Kennungen verweisen, die ein frueherer Schritt
// gemerkt hat (z. B. "$peer" nach peer.create).
type Step struct {
	Op    string            `json:"op"`
	Args  map[string]string `json:"args,omitempty"`
	State string            `json:"state"`
	Since int64             `json:"since,omitempty"` // erster Versuch (Unix-Sekunden), fuer die Wartegrenze
	Seen  []string          `json:"seen,omitempty"`  // beim Anlegen: was vorher schon da war
	Made  string            `json:"made,omitempty"`  // was der Schritt angelegt hat ("peer:<id>", "route:<router>:<id>")
}

type jobData struct {
	Steps   []Step            `json:"steps"`
	Vars    map[string]string `json:"vars,omitempty"`
	Cleaned bool              `json:"cleaned,omitempty"`
}

// Job ist ein Auftrag.
type Job struct {
	ID      int64
	Kind    string
	Subject string
	State   string
	Steps   []Step
	Vars    map[string]string
	Cleaned bool // das Angelegte wurde nach dem Scheitern bzw. Abbrechen wieder entfernt (eigener Auftrag)
	Error   string
	Code    string
	Actor   string
	Created time.Time
	Updated time.Time
}

// Active: der Auftrag wartet oder laeuft.
func (j Job) Active() bool { return j.State == JobQueued || j.State == JobRunning }

// Pos ist die Nummer des laufenden Schritts (1 bis Total; Total, wenn alle erledigt sind).
func (j Job) Pos() int {
	for i, s := range j.Steps {
		if s.State != stepDone {
			return i + 1
		}
	}
	return len(j.Steps)
}

// Total ist die Zahl der Schritte.
func (j Job) Total() int { return len(j.Steps) }

// StepOp ist die Art des laufenden Schritts (fuer den Text "Schritt 2 von 3: ...").
func (j Job) StepOp() string {
	if len(j.Steps) == 0 {
		return ""
	}
	return j.Steps[j.Pos()-1].Op
}

func (j *Job) current() int {
	for i, s := range j.Steps {
		if s.State != stepDone {
			return i
		}
	}
	return -1
}

// ---------------------------------------------------------------- Datenhaltung

const jobCols = `id, kind, subject, state, data, error, code, actor, created, updated`

func scanJob(row interface{ Scan(...any) error }) (Job, error) {
	var j Job
	var data string
	var created, updated int64
	if err := row.Scan(&j.ID, &j.Kind, &j.Subject, &j.State, &data, &j.Error, &j.Code, &j.Actor, &created, &updated); err != nil {
		return j, err
	}
	var d jobData
	if err := json.Unmarshal([]byte(data), &d); err != nil {
		return j, err
	}
	j.Steps, j.Vars, j.Cleaned, j.Created, j.Updated = d.Steps, d.Vars, d.Cleaned, fromUnix(created), fromUnix(updated)
	if j.Vars == nil {
		j.Vars = map[string]string{}
	}
	return j, nil
}

func jobJSON(j Job) string {
	b, _ := json.Marshal(jobData{Steps: j.Steps, Vars: j.Vars, Cleaned: j.Cleaned})
	return string(b)
}

// AddJob speichert einen neuen Auftrag (wartend).
func (s *Store) AddJob(ctx context.Context, j Job) (Job, error) {
	now := s.now().UTC()
	j.State, j.Created, j.Updated = JobQueued, now, now
	for i := range j.Steps {
		j.Steps[i].State = stepPending
	}
	res, err := s.core.Writer().ExecContext(ctx, `INSERT INTO vpn64_jobs (kind, subject, state, data, error, code, actor, created, updated) VALUES (?,?,?,?,?,?,?,?,?)`,
		j.Kind, j.Subject, j.State, jobJSON(j), "", "", j.Actor, toUnix(now), toUnix(now))
	if err != nil {
		return j, err
	}
	j.ID, err = res.LastInsertId()
	return j, err
}

// SaveJob schreibt den Stand eines Auftrags.
func (s *Store) SaveJob(ctx context.Context, j Job) error {
	_, err := s.core.Writer().ExecContext(ctx, `UPDATE vpn64_jobs SET state = ?, data = ?, error = ?, code = ?, updated = ? WHERE id = ?`,
		j.State, jobJSON(j), j.Error, j.Code, toUnix(s.now()), j.ID)
	return err
}

// Job liefert einen Auftrag.
func (s *Store) Job(ctx context.Context, id int64) (Job, error) {
	j, err := scanJob(s.core.Reader().QueryRowContext(ctx, `SELECT `+jobCols+` FROM vpn64_jobs WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return j, ErrNotFound
	}
	return j, err
}

// NextJob liefert den aeltesten Auftrag, der wartet oder laeuft.
func (s *Store) NextJob(ctx context.Context) (Job, bool, error) {
	j, err := scanJob(s.core.Reader().QueryRowContext(ctx, `SELECT `+jobCols+` FROM vpn64_jobs WHERE state IN (?, ?) ORDER BY id LIMIT 1`, JobQueued, JobRunning))
	if errors.Is(err, sql.ErrNoRows) {
		return j, false, nil
	}
	return j, err == nil, err
}

// LastJob liefert die Nummer des juengsten je angelegten Auftrags (0 = noch keiner). Geloeschte zaehlen mit.
func (s *Store) LastJob(ctx context.Context) (int64, error) {
	var id int64
	err := s.core.Reader().QueryRowContext(ctx, `SELECT COALESCE((SELECT seq FROM sqlite_sequence WHERE name = 'vpn64_jobs'), (SELECT MAX(id) FROM vpn64_jobs), 0)`).Scan(&id)
	return id, err
}

// Jobs liefert die neuesten Auftraege (neueste zuerst).
func (s *Store) Jobs(ctx context.Context, limit int) ([]Job, error) {
	rows, err := s.core.Reader().QueryContext(ctx, `SELECT `+jobCols+` FROM vpn64_jobs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Job
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// DeleteJob entfernt einen Auftrag aus der Liste.
func (s *Store) DeleteJob(ctx context.Context, id int64) error {
	_, err := s.core.Writer().ExecContext(ctx, `DELETE FROM vpn64_jobs WHERE id = ?`, id)
	return err
}

// PruneJobs laesst von den erledigten und abgebrochenen Auftraegen nur die neuesten stehen.
func (s *Store) PruneJobs(ctx context.Context) error {
	_, err := s.core.Writer().ExecContext(ctx, `DELETE FROM vpn64_jobs WHERE state IN (?, ?) AND id NOT IN (SELECT id FROM vpn64_jobs ORDER BY id DESC LIMIT ?)`,
		JobDone, JobCanceled, jobsKeep)
	return err
}

// ---------------------------------------------------------------- Schritte

func arg(a map[string]string, k string) *string {
	if v, ok := a[k]; ok {
		return &v
	}
	return nil
}

func argBool(a map[string]string, k string) *bool {
	if v, ok := a[k]; ok {
		b := v == "1" || v == "true"
		return &b
	}
	return nil
}

func argInt(a map[string]string, k string) *int {
	if v, ok := a[k]; ok {
		if n, err := strconv.Atoi(v); err == nil {
			return &n
		}
	}
	return nil
}

func argID(a map[string]string, k string) int64 {
	n, _ := strconv.ParseInt(a[k], 10, 64)
	return n
}

// resolve setzt gemerkte Kennungen in die Angaben eines Schritts ein.
func resolve(args, vars map[string]string) map[string]string {
	out := make(map[string]string, len(args))
	for k, v := range args {
		if strings.HasPrefix(v, "$") {
			if x, ok := vars[v[1:]]; ok {
				v = x
			}
		}
		out[k] = v
	}
	return out
}

// creates: Schritte, die etwas anlegen (vorher merken, was da ist).
func creates(op string) bool { return strings.HasSuffix(op, ".create") }

// deletes: Schritte, die etwas entfernen ("gibt es nicht mehr" heisst erledigt).
func deletes(op string) bool { return strings.HasSuffix(op, ".delete") }

// transient: ein Fehler, nach dem derselbe Schritt spaeter noch klappen kann (Netz, 5xx, zu viele Anfragen, "laeuft noch").
func transient(err error) bool {
	if ipv64api.CRBusy(err) || ipv64api.RateLimited(err) {
		return true
	}
	if errors.Is(err, ipv64api.ErrUnauthorized) {
		return false
	}
	var e *ipv64api.APIError
	if errors.As(err, &e) {
		return e.Status >= 500
	}
	return true // Netzfehler, Zeitueberschreitung
}

// existing listet, was es von der Art, die der Schritt anlegt, schon gibt (Kennungen).
func (m *Module) existing(ctx context.Context, c *ipv64api.Client, key, op string, a map[string]string) ([]string, error) {
	var ids []string
	switch op {
	case "router.create":
		list, err := c.CloudRouters(ctx, key)
		if err != nil {
			return nil, err
		}
		for _, r := range list {
			ids = append(ids, r.ID)
		}
	case "gateway.create":
		r, err := c.CloudRouter(ctx, key, a["router"])
		if err != nil {
			return nil, err
		}
		for _, g := range r.Gateways {
			ids = append(ids, g.ID)
		}
	case "peer.create":
		g, err := c.Gateway(ctx, key, a["gateway"])
		if err != nil {
			return nil, err
		}
		for _, p := range g.Peers {
			ids = append(ids, p.ID)
		}
	case "route.create":
		list, err := c.Routes(ctx, key, a["router"])
		if err != nil {
			return nil, err
		}
		for _, r := range list {
			ids = append(ids, strconv.FormatInt(r.ID, 10))
		}
	case "fwd.create":
		list, err := c.PortForwards(ctx, key, a["gateway"])
		if err != nil {
			return nil, err
		}
		for _, f := range list {
			ids = append(ids, strconv.FormatInt(f.ID, 10))
		}
	case "ip.create":
		r, err := c.CloudRouter(ctx, key, a["router"])
		if err != nil {
			return nil, err
		}
		for _, i := range r.PublicIPs {
			ids = append(ids, strconv.FormatInt(i.ID, 10))
		}
	}
	sort.Strings(ids)
	return ids, nil
}

// made traegt ein, was ein Schritt angelegt hat: Kennung merken und fuer das Aufraeumen festhalten.
func made(j *Job, st *Step, op string, a map[string]string, id string) {
	switch op {
	case "gateway.create":
		j.Vars["gateway"], st.Made = id, "gateway:"+id
	case "peer.create":
		j.Vars["peer"], st.Made = id, "peer:"+id
	case "route.create":
		j.Vars["route"], st.Made = id, "route:"+a["router"]+":"+id
	case "fwd.create":
		j.Vars["fwd"], st.Made = id, "fwd:"+a["gateway"]+":"+id
	case "ip.create":
		j.Vars["ip"], st.Made = id, "ip:"+a["router"]+":"+id
	}
}

// madeRouter merkt einen neuen Cloud Router samt dem Gateway und dem Peer, die ipv64 gleich mit anlegt.
func madeRouter(j *Job, st *Step, r *ipv64api.CRRouter) {
	j.Vars["router"], st.Made = r.ID, "router:"+r.ID
	if len(r.Gateways) > 0 {
		j.Vars["gateway"] = r.Gateways[0].ID
		if len(r.Gateways[0].Peers) > 0 {
			j.Vars["peer"] = r.Gateways[0].Peers[0].ID
		}
	}
}

// send schickt die Anfrage eines Schritts ab.
func (m *Module) send(ctx context.Context, c *ipv64api.Client, key string, j *Job, st *Step, a map[string]string) error {
	switch st.Op {
	case "router.create":
		r, err := c.CreateCloudRouter(ctx, key, a["name"])
		if err != nil {
			return err
		}
		madeRouter(j, st, r)
	case "router.delete": // ein Cloud Router verschwindet mit seinem letzten Gateway
		r, err := c.CloudRouter(ctx, key, a["router"])
		if err != nil {
			return err
		}
		for _, g := range r.Gateways {
			if g.State == ipv64api.CRDeleting {
				continue
			}
			if err := c.DeleteGateway(ctx, key, g.ID); err != nil && !ipv64api.CRGone(err) {
				return err
			}
		}
	case "gateway.create":
		g, err := c.CreateGateway(ctx, key, a["router"], a["name"])
		if err != nil {
			return err
		}
		made(j, st, st.Op, a, g.ID)
	case "gateway.patch":
		_, err := c.PatchGateway(ctx, key, a["gateway"], ipv64api.CRGatewayPatch{Name: arg(a, "name"), IPv4: arg(a, "ipv4"), IPv6: arg(a, "ipv6"), Disabled: argBool(a, "disabled")})
		return err
	case "gateway.rotate":
		return c.RotateGatewayKeys(ctx, key, a["gateway"])
	case "gateway.ospf":
		version, cost := 2, 1
		if v := argInt(a, "version"); v != nil {
			version = *v
		}
		if v := argInt(a, "cost"); v != nil {
			cost = *v
		}
		return c.SetOSPF(ctx, key, a["gateway"], a["area"], version, cost)
	case "gateway.ospf_off":
		return c.DeleteOSPF(ctx, key, a["gateway"])
	case "gateway.delete":
		return c.DeleteGateway(ctx, key, a["gateway"])
	case "peer.create":
		p, err := c.CreatePeer(ctx, key, a["gateway"], a["name"])
		if err != nil {
			return err
		}
		made(j, st, st.Op, a, p.ID)
	case "peer.patch":
		_, err := c.PatchPeer(ctx, key, a["peer"], ipv64api.CRPeerPatch{Name: arg(a, "name"), DNSServer: arg(a, "dns"), Keepalive: arg(a, "keepalive"), Endpoint: arg(a, "endpoint"),
			EndpointPort: argInt(a, "endpoint_port"), IPv4: arg(a, "ipv4"), IPv6: arg(a, "ipv6"), Disabled: argBool(a, "disabled"), SiteToSite: argBool(a, "s2s")})
		return err
	case "peer.allowed":
		if err := m.setAllowed(ctx, c, key, a["peer"], a["networks"]); err != nil {
			return err
		}
		switch a["auto"] { // folgen die AllowedIPs dem Routing (follow.go)?
		case "1":
			return m.setPeerAuto(ctx, a["peer"], a["networks"])
		case "0":
			return m.setPeerAuto(ctx, a["peer"], "")
		}
		return nil
	case "peer.rotate":
		return c.RotatePeerKeys(ctx, key, a["peer"])
	case "peer.rotate_psk":
		return c.RotatePeerPSK(ctx, key, a["peer"])
	case "peer.delete":
		return c.DeletePeer(ctx, key, a["peer"])
	case "route.create":
		in := ipv64api.CRRouteInput{Destination: a["destination"], Gateway: a["gateway"], Peer: a["peer"]}
		if d := argInt(a, "distance"); d != nil {
			in.Distance = *d
		}
		r, err := c.CreateRoute(ctx, key, a["router"], in)
		if err != nil {
			return err
		}
		made(j, st, st.Op, a, strconv.FormatInt(r.ID, 10))
	case "route.patch":
		return c.SetRouteDisabled(ctx, key, a["router"], argID(a, "id"), a["disabled"] == "1")
	case "route.delete":
		return c.DeleteRoute(ctx, key, a["router"], argID(a, "id"))
	case "fwd.create":
		in := ipv64api.CRPortForwardInput{Destination: a["destination"], Protocol: a["protocol"], Name: a["name"], PublicIP: a["public_ip"]}
		if p := argInt(a, "port"); p != nil {
			in.TargetPort = *p
		}
		f, err := c.CreatePortForward(ctx, key, a["gateway"], in)
		if err != nil {
			return err
		}
		made(j, st, st.Op, a, strconv.FormatInt(f.ID, 10))
	case "fwd.patch":
		return c.SetPortForwardDisabled(ctx, key, a["gateway"], argID(a, "id"), a["disabled"] == "1")
	case "fwd.delete":
		return c.DeletePortForward(ctx, key, a["gateway"], argID(a, "id"))
	case "ip.create":
		i, err := c.CreatePublicIP(ctx, key, a["router"])
		if err != nil {
			return err
		}
		made(j, st, st.Op, a, strconv.FormatInt(i.ID, 10))
	case "ip.patch":
		return c.SetPublicIPDisabled(ctx, key, a["router"], argID(a, "id"), a["disabled"] == "1")
	case "ip.delete":
		return c.DeletePublicIP(ctx, key, a["router"], argID(a, "id"))
	case "device.cloud": // Peer eines Geraets am Cloud Router merken bzw. vergessen (devcloud.go)
		return m.deviceCloudStep(ctx, c, key, a)
	default:
		return m.uplinkSend(ctx, c, key, st, a) // Schritte der Cloud-Verbindung (uplink.go)
	}
	return nil
}

// setAllowed bringt die AllowedIPs eines Peers auf genau diese Liste (wirkt sofort, ohne Warten).
func (m *Module) setAllowed(ctx context.Context, c *ipv64api.Client, key, peer, list string) error {
	want := map[string]bool{}
	for _, n := range strings.Split(list, ",") {
		if n = strings.TrimSpace(n); n != "" {
			want[n] = true
		}
	}
	p, err := c.Peer(ctx, key, peer)
	if err != nil {
		return err
	}
	for _, n := range p.AllowedIPs {
		if want[n.Network] {
			delete(want, n.Network)
			continue
		}
		if err := c.DeleteAllowedIP(ctx, key, peer, n.ID); err != nil && !ipv64api.CRGone(err) {
			return err
		}
	}
	rest := make([]string, 0, len(want))
	for n := range want {
		rest = append(rest, n)
	}
	sort.Strings(rest)
	for _, n := range rest {
		if _, err := c.AddAllowedIP(ctx, key, peer, n); err != nil && ipv64api.ErrorCode(err) != "exists" {
			return err
		}
	}
	return nil
}

// ready: der Eintrag, den der Schritt geaendert hat, ist wieder bereit (bzw. beim Loeschen: verschwunden).
func (m *Module) ready(ctx context.Context, c *ipv64api.Client, key string, j *Job, st *Step, a map[string]string) (bool, error) {
	kind, _, _ := strings.Cut(st.Op, ".")
	if kind == "device" {
		return true, nil
	}
	if kind == "uplink" {
		return m.uplinkReady(ctx, c, key, st, a)
	}
	del := deletes(st.Op)
	gone := func(err error) (bool, error) {
		if del && ipv64api.CRGone(err) {
			return true, nil
		}
		return false, err
	}
	switch kind {
	case "router":
		r, err := c.CloudRouter(ctx, key, a["router"])
		if st.Op == "router.create" {
			r, err = c.CloudRouter(ctx, key, strings.TrimPrefix(st.Made, "router:"))
		}
		if err != nil {
			return gone(err)
		}
		if del {
			return false, nil
		}
		for _, g := range r.Gateways {
			if g.State != ipv64api.CRReady {
				return false, nil
			}
			for _, p := range g.Peers {
				if p.State != ipv64api.CRReady {
					return false, nil
				}
			}
		}
		if st.Op == "router.create" {
			// ipv64 legt den ersten Peer erst an, wenn das Gateway fertig ist: bis dahin warten und seine Kennung merken
			if len(r.Gateways) == 0 || len(r.Gateways[0].Peers) == 0 {
				return false, nil
			}
			madeRouter(j, st, r)
		}
		return len(r.Gateways) > 0, nil
	case "gateway":
		id := a["gateway"]
		if st.Op == "gateway.create" {
			id = strings.TrimPrefix(st.Made, "gateway:")
		}
		g, err := c.Gateway(ctx, key, id)
		if err != nil {
			return gone(err)
		}
		return !del && g.State == ipv64api.CRReady, nil
	case "peer":
		if st.Op == "peer.allowed" {
			return true, nil
		}
		id := a["peer"]
		if st.Op == "peer.create" {
			id = strings.TrimPrefix(st.Made, "peer:")
		}
		p, err := c.Peer(ctx, key, id)
		if err != nil {
			return gone(err)
		}
		return !del && p.State == ipv64api.CRReady, nil
	}
	// Zeilen in Listen: Routen, Portmapping, oeffentliche IPs
	id := argID(a, "id")
	if creates(st.Op) {
		parts := strings.Split(st.Made, ":")
		id, _ = strconv.ParseInt(parts[len(parts)-1], 10, 64)
	}
	state := "" // leer = nicht (mehr) in der Liste
	switch kind {
	case "route":
		list, err := c.Routes(ctx, key, a["router"])
		if err != nil {
			return gone(err)
		}
		for _, r := range list {
			if r.ID == id {
				state = r.State
			}
		}
	case "fwd":
		list, err := c.PortForwards(ctx, key, a["gateway"])
		if err != nil {
			return gone(err)
		}
		for _, f := range list {
			if f.ID == id {
				state = f.State
			}
		}
	case "ip":
		r, err := c.CloudRouter(ctx, key, a["router"])
		if err != nil {
			return gone(err)
		}
		for _, i := range r.PublicIPs {
			if i.ID == id {
				state = i.State
			}
		}
	default:
		return false, errors.New("vpn64: unknown job step " + st.Op)
	}
	if del {
		return state == "", nil
	}
	return state == ipv64api.CRReady, nil
}

// errStepTimeout: ein Schritt ist nach der Wartegrenze noch nicht fertig.
var errStepTimeout = errors.New("vpn64: the cloud router did not finish this step in time")

// doStep bringt den laufenden Schritt voran. wait > 0: spaeter erneut; err: der Auftrag bleibt stehen.
func (m *Module) doStep(ctx context.Context, c *ipv64api.Client, key string, j *Job, i int) (wait time.Duration, err error) {
	st := &j.Steps[i]
	a := resolve(st.Args, j.Vars)
	now := m.now()
	if st.Since == 0 {
		st.Since = now.Unix()
	}
	late := now.Sub(time.Unix(st.Since, 0)) > m.stepTimeout
	later := func(err error) (time.Duration, error) {
		if late {
			if err == nil || ipv64api.CRBusy(err) {
				err = errStepTimeout
			}
			return 0, err
		}
		var e *ipv64api.APIError
		if errors.As(err, &e) && e.Status == 429 && e.RetryAfter > m.poll {
			return min(e.RetryAfter, 30*time.Second), nil
		}
		return m.poll, nil
	}
	if st.State == stepPending || st.State == stepSending {
		if creates(st.Op) {
			have, err := m.existing(ctx, c, key, st.Op, a)
			if err != nil {
				if transient(err) {
					return later(err)
				}
				return 0, err
			}
			if st.State == stepSending { // nach einem Neustart: ist der Eintrag inzwischen entstanden?
				seen := map[string]bool{}
				for _, id := range st.Seen {
					seen[id] = true
				}
				for _, id := range have {
					if seen[id] {
						continue
					}
					if st.Op == "router.create" {
						r, err := c.CloudRouter(ctx, key, id)
						if err != nil {
							return later(err)
						}
						madeRouter(j, st, r)
					} else {
						made(j, st, st.Op, a, id)
					}
					st.State = stepSent
					return 0, nil
				}
			}
			st.Seen, st.State = have, stepSending
			if err := m.st.SaveJob(ctx, *j); err != nil { // vor dem Abschicken festhalten
				return 0, err
			}
		}
		err := m.send(ctx, c, key, j, st, a)
		switch {
		case err == nil:
			st.State = stepSent
			m.cloudDirty()
			return 0, nil
		case deletes(st.Op) && ipv64api.CRGone(err):
			st.State = stepDone
			m.cloudDirty()
			return 0, nil
		case transient(err):
			return later(err)
		}
		return 0, err
	}
	ok, err := m.ready(ctx, c, key, j, st, a)
	if err != nil {
		if transient(err) {
			return later(err)
		}
		return 0, err
	}
	if ok {
		st.State = stepDone
		m.cloudDirty()
		return 0, nil
	}
	return later(nil)
}

// failJob laesst einen Auftrag stehen. An der Grenze der Kontoklasse wird gleich aufgeraeumt (erneut versuchen hilft nicht).
func (m *Module) failJob(ctx context.Context, j *Job, err error) {
	j.State, j.Error = JobFailed, err.Error()
	switch {
	case errors.Is(err, errStepTimeout):
		j.Code = JobErrTimeout
	case errors.Is(err, ErrNoKey), errors.Is(err, ipv64api.ErrUnauthorized):
		j.Code = JobErrNoKey
	default:
		j.Code = ipv64api.ErrorCode(err)
		var e *ipv64api.APIError
		if errors.As(err, &e) && e.Detail != "" {
			j.Error = e.Detail
		}
	}
	if j.Code == "limit_reached" {
		m.cleanup(ctx, j)
	}
	if err := m.st.SaveJob(ctx, *j); err != nil {
		m.log.Error("job not saved", "id", j.ID, "err", err)
	}
	m.log.Warn("cloud router job stopped", "id", j.ID, "kind", j.Kind, "step", j.StepOp(), "code", j.Code, "err", j.Error)
	m.cloudDirty()
}

// cleanup legt einen Auftrag an, der wieder entfernt, was j angelegt hat (in umgekehrter Reihenfolge). Ein neuer Cloud
// Router nimmt alles andere mit; ein neues Gateway seine Peers.
func (m *Module) cleanup(ctx context.Context, j *Job) {
	if j.Cleaned {
		return
	}
	var steps []Step
	router, gateway := false, false
	for _, s := range j.Steps {
		router = router || strings.HasPrefix(s.Made, "router:")
		gateway = gateway || strings.HasPrefix(s.Made, "gateway:")
	}
	for i := len(j.Steps) - 1; i >= 0; i-- {
		p := strings.Split(j.Steps[i].Made, ":")
		if len(p) < 2 {
			continue
		}
		switch {
		case p[0] == "router":
			steps = append(steps, Step{Op: "router.delete", Args: map[string]string{"router": p[1]}})
		case router:
		case p[0] == "gateway":
			steps = append(steps, Step{Op: "gateway.delete", Args: map[string]string{"gateway": p[1]}})
		case p[0] == "peer" && !gateway:
			steps = append(steps, Step{Op: "peer.delete", Args: map[string]string{"peer": p[1]}})
		case p[0] == "route" && len(p) == 3:
			steps = append(steps, Step{Op: "route.delete", Args: map[string]string{"router": p[1], "id": p[2]}})
		case p[0] == "fwd" && len(p) == 3 && !gateway:
			steps = append(steps, Step{Op: "fwd.delete", Args: map[string]string{"gateway": p[1], "id": p[2]}})
		case p[0] == "ip" && len(p) == 3:
			steps = append(steps, Step{Op: "ip.delete", Args: map[string]string{"router": p[1], "id": p[2]}})
		}
	}
	j.Cleaned = true
	if len(steps) == 0 {
		return
	}
	if _, err := m.st.AddJob(ctx, Job{Kind: "cleanup", Subject: j.Subject, Steps: steps, Actor: j.Actor}); err != nil {
		m.log.Error("cleanup job not created", "err", err)
		j.Cleaned = false
	}
}

// runJobsOnce bringt den aeltesten offenen Auftrag so weit wie moeglich voran. wait > 0: nach dieser Zeit weitermachen;
// more = false: nichts zu tun.
func (m *Module) runJobsOnce(ctx context.Context) (wait time.Duration, more bool) {
	m.jobMu.Lock()
	defer m.jobMu.Unlock()
	j, ok, err := m.st.NextJob(ctx)
	if err != nil {
		m.logErr("jobs not readable", err)
		return m.poll, true
	}
	if !ok {
		return 0, false
	}
	key, c := m.cloudKey(ctx)
	if key == "" {
		m.failJob(ctx, &j, ErrNoKey)
		return 0, true
	}
	if j.State == JobQueued {
		j.State = JobRunning
	}
	for {
		i := j.current()
		if i < 0 {
			j.State = JobDone
			if err := m.st.SaveJob(ctx, j); err != nil {
				m.log.Error("job not saved", "id", j.ID, "err", err)
			}
			_ = m.st.PruneJobs(ctx)
			m.cloudDirty()
			m.log.Info("cloud router job done", "id", j.ID, "kind", j.Kind)
			select {
			case m.driftWake <- struct{}{}:
			default:
			}
			return 0, true
		}
		wait, err := m.doStep(ctx, c, key, &j, i)
		if ctx.Err() != nil { // Node64 faehrt herunter: Stand behalten, beim naechsten Start weiter
			_ = m.st.SaveJob(context.WithoutCancel(ctx), j)
			return 0, false
		}
		if err != nil {
			m.failJob(ctx, &j, err)
			return 0, true
		}
		if err := m.st.SaveJob(ctx, j); err != nil {
			m.log.Error("job not saved", "id", j.ID, "err", err)
			return m.poll, true
		}
		if wait > 0 {
			return wait, true
		}
	}
}

// jobLoop arbeitet die Auftraege ab, bis ctx endet. Ohne Auftraege schlaeft sie, bis einer dazukommt (wakeJobs).
func (m *Module) jobLoop(ctx context.Context, done chan struct{}) {
	defer close(done)
	for {
		wait, more := m.runJobsOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		if more && wait == 0 {
			continue
		}
		var timer *time.Timer
		var t <-chan time.Time
		if more {
			timer = time.NewTimer(wait)
			t = timer.C
		}
		select {
		case <-ctx.Done():
		case <-m.jobWake:
		case <-t:
		}
		if timer != nil {
			timer.Stop()
		}
		if ctx.Err() != nil {
			return
		}
	}
}

func (m *Module) wakeJobs() {
	select {
	case m.jobWake <- struct{}{}:
	default:
	}
}

// enqueue speichert einen Auftrag und weckt die Abarbeitung.
func (m *Module) enqueue(ctx context.Context, actor, kind, subject string, steps ...Step) (Job, error) {
	j, err := m.st.AddJob(ctx, Job{Kind: kind, Subject: subject, Steps: steps, Actor: actor, Vars: map[string]string{}})
	if err == nil {
		m.wakeJobs()
		m.cloudDirty()
	}
	return j, err
}

// Jobs liefert die Auftraege fuer die Anzeige: offene und gescheiterte immer, erledigte nur kurz (zehn Minuten).
func (m *Module) Jobs(ctx context.Context) ([]Job, error) {
	all, err := m.st.Jobs(ctx, jobsKeep)
	if err != nil {
		return nil, err
	}
	var out []Job
	for _, j := range all {
		if j.Active() || j.State == JobFailed || m.now().Sub(j.Updated) < 10*time.Minute {
			out = append(out, j)
		}
	}
	return out, nil
}

// RetryJob setzt einen stehenden Auftrag fort (derselbe Schritt noch einmal, mit neuer Wartegrenze).
func (m *Module) RetryJob(ctx context.Context, id int64) error {
	m.jobMu.Lock()
	defer m.jobMu.Unlock()
	j, err := m.st.Job(ctx, id)
	if err != nil {
		return err
	}
	if j.State != JobFailed || j.Cleaned {
		return ErrJobState
	}
	if i := j.current(); i >= 0 {
		j.Steps[i].Since = 0
	}
	j.State, j.Error, j.Code = JobQueued, "", ""
	if err := m.st.SaveJob(ctx, j); err != nil {
		return err
	}
	m.wakeJobs()
	return nil
}

// CancelJob bricht einen Auftrag ab und raeumt weg, was er schon angelegt hat.
func (m *Module) CancelJob(ctx context.Context, id int64) error {
	m.jobMu.Lock()
	defer m.jobMu.Unlock()
	j, err := m.st.Job(ctx, id)
	if err != nil {
		return err
	}
	if j.State == JobDone || j.State == JobCanceled {
		return ErrJobState
	}
	m.cleanup(ctx, &j)
	j.State = JobCanceled
	if err := m.st.SaveJob(ctx, j); err != nil {
		return err
	}
	m.wakeJobs()
	m.cloudDirty()
	return nil
}

// DismissJob nimmt einen beendeten Auftrag aus der Liste.
func (m *Module) DismissJob(ctx context.Context, id int64) error {
	m.jobMu.Lock()
	defer m.jobMu.Unlock()
	j, err := m.st.Job(ctx, id)
	if err != nil {
		return err
	}
	if j.Active() {
		return ErrJobState
	}
	return m.st.DeleteJob(ctx, id)
}

// ErrJobState: der Auftrag ist nicht in dem Zustand, in dem das geht.
var ErrJobState = errors.New("vpn64: the job is not in a state that allows this")
