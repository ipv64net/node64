package dns64

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/ipv64net/node64/internal/dns64/filter"
	"github.com/ipv64net/node64/internal/dns64/upstream"
	"github.com/ipv64net/node64/internal/notify"
)

// Benachrichtigungen ueber die Standardkanaele des Kerns (immer lokal, in der Ruhezeit verworfen):
// Upstream-Server laenger gestoert bzw. wieder da, Blockliste mehrmals nicht ladbar.

const (
	setNotifyUpstream = "dns64.notify_upstream"
	setNotifyLists    = "dns64.notify_lists"

	monitorEvery  = 30 * time.Second
	upstreamGrace = 3 * time.Minute // erst melden, wenn ein Server so lange gestoert ist
	listFailures  = 3               // erst melden nach so vielen Fehlversuchen hintereinander
)

// SetNotifier installiert den Versand (Dispatcher des Kerns).
func (m *Module) SetNotifier(f func(notify.Alert)) { m.notifier = f }

// monitor merkt sich, was schon gemeldet wurde.
type monitor struct {
	badSince map[string]time.Time // URL -> gestoert seit
	upSent   map[string]bool      // URL -> Stoerung gemeldet
	listSent map[string]bool      // URL -> Liste gemeldet
	send     func(kind notify.Kind, name, reason, msg string)
}

func newMonitor(send func(kind notify.Kind, name, reason, msg string)) *monitor {
	return &monitor{badSince: map[string]time.Time{}, upSent: map[string]bool{}, listSent: map[string]bool{}, send: send}
}

func upName(s upstream.Stats) string {
	if l := protoLabel(s.Proto); l != "" {
		return s.Name + " (" + l + ")"
	}
	return s.Name
}

// check vergleicht den aktuellen Zustand mit dem gemeldeten. upOn/listsOn: Meldungen eingeschaltet. Was in derselben
// Pruefung faellig wird, geht als eine Meldung (#289: faellt das Internet aus, sind alle Upstreams gleichzeitig weg -
// eine Meldung mit allen Namen statt einer je Server).
func (x *monitor) check(now time.Time, ups []upstream.Stats, lists []filter.ListStatus, upOn, listsOn bool) {
	var down, back []upstream.Stats
	for _, s := range ups {
		bad := s.Requests > 0 && !s.Healthy
		switch {
		case bad && x.badSince[s.URL].IsZero():
			x.badSince[s.URL] = now
		case bad && !x.upSent[s.URL] && now.Sub(x.badSince[s.URL]) >= upstreamGrace:
			x.upSent[s.URL] = true
			down = append(down, s)
		case !bad:
			if x.upSent[s.URL] {
				back = append(back, s)
			}
			delete(x.badSince, s.URL)
			delete(x.upSent, s.URL)
		}
	}
	if upOn {
		x.sendUps(notify.KindDNS64Down, down)
		x.sendUps(notify.KindDNS64Up, back)
	}
	for _, l := range lists {
		switch {
		case l.Failures >= listFailures && !x.listSent[l.URL]:
			x.listSent[l.URL] = true
			if listsOn {
				x.send(notify.KindDNS64Lists, l.Name, l.Error, l.URL)
			}
		case l.Failures == 0:
			delete(x.listSent, l.URL)
		}
	}
}

// sendUps meldet Upstreams gemeinsam: Namen mit Komma, Grund des ersten, Adressen zeilenweise.
func (x *monitor) sendUps(kind notify.Kind, list []upstream.Stats) {
	if len(list) == 0 {
		return
	}
	names, urls := make([]string, len(list)), make([]string, len(list))
	for i, s := range list {
		names[i], urls[i] = upName(s), s.URL
	}
	reason := ""
	if kind == notify.KindDNS64Down {
		reason = list[0].LastError
	}
	x.send(kind, strings.Join(names, ", "), reason, strings.Join(urls, "\n"))
}

// runMonitor prueft alle 30 s die Upstreams und Blocklisten des laufenden Resolvers.
func (m *Module) runMonitor(ctx context.Context, e *engine) {
	x := newMonitor(func(kind notify.Kind, name, reason, msg string) {
		if m.notifier == nil {
			return
		}
		now := time.Now().UTC()
		m.log.Info("notification", "kind", kind, "name", name, "reason", reason)
		m.notifier(notify.Alert{EventID: "dns64-" + string(kind) + "-" + strconv.FormatInt(now.UnixNano(), 36), Kind: kind, Time: now,
			Check: notify.CheckInfo{Name: name, NotifyDown: true, NotifyUp: true, Local: true}, Reason: reason, Message: msg})
	})
	t := time.NewTicker(monitorEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		lists, _ := e.lists.Status()
		x.check(time.Now(), e.up.Stats(), lists, m.core.SettingOr(ctx, setNotifyUpstream, "1") == "1", m.core.SettingOr(ctx, setNotifyLists, "1") == "1")
	}
}
