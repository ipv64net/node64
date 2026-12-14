package upstream

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// holeProxy reicht TCP-Verbindungen an target weiter. kill() laesst alle bestehenden Verbindungen verstummen, ohne sie
// zu schliessen (wie ein Router, der die Verbindung nach einer Zwangstrennung nicht mehr kennt); neue gehen wieder.
type holeProxy struct {
	ln     net.Listener
	target string
	mu     sync.Mutex
	dead   map[net.Conn]chan struct{}
}

func newHoleProxy(t *testing.T, target string) *holeProxy {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &holeProxy{ln: ln, target: target, dead: map[net.Conn]chan struct{}{}}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp", target)
			if err != nil {
				c.Close()
				continue
			}
			stop := make(chan struct{})
			p.mu.Lock()
			p.dead[c] = stop
			p.mu.Unlock()
			pipe := func(dst, src net.Conn) {
				buf := make([]byte, 16<<10)
				for {
					n, err := src.Read(buf)
					select {
					case <-stop: // verstummt: lesen und verwerfen
						if err != nil {
							return
						}
						continue
					default:
					}
					if n > 0 {
						_, _ = dst.Write(buf[:n])
					}
					if err != nil {
						if err == io.EOF {
							dst.Close()
						}
						return
					}
				}
			}
			go pipe(up, c)
			go pipe(c, up)
		}
	}()
	return p
}

func (p *holeProxy) kill() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for c, stop := range p.dead {
		close(stop)
		delete(p.dead, c)
	}
}

// #310: Verstummt die bestehende DoH-Verbindung (kein RST), erkennt der Client das per HTTP/2-Ping, verwirft sie und
// baut neu auf - der Upstream antwortet nach hoechstens rund 15 s wieder. Ohne Ping blieb die tote Verbindung im
// Pool, bis der Kernel aufgab (~15 min).
func TestDoHDeadConnectionRecovers(t *testing.T) {
	if testing.Short() {
		t.Skip("takes about 15 s")
	}
	cert := testCert(t, "doh.test")
	f := &fakeDoH{n: 7, h2: true} // ueber HTTP/1.1 schliesst schon die abgebrochene Anfrage die Verbindung
	srv := f.start(t, cert)
	u, _ := url.Parse(srv.URL)
	px := newHoleProxy(t, net.JoinHostPort("127.0.0.1", u.Port()))
	srv.URL = "https://doh.test:" + px.ln.Addr().String()[len("127.0.0.1:"):] + "/dns-query"
	r := New([]Server{srv}, ModeOrdered)
	defer r.Close()
	if ip, _ := ask(t, r); ip != "192.0.2.7" {
		t.Fatalf("before: %s", ip)
	}
	if tr := r.ups[0].client.Transport.(*http.Transport); f.proto.Load() != 2 || tr.HTTP2 == nil {
		t.Fatalf("test must run over HTTP/2: proto %d", f.proto.Load())
	}
	px.kill()
	query := func() error {
		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)
		ctx, cancel := context.WithTimeout(context.Background(), attemptTimeout)
		defer cancel()
		_, _, err := r.Exchange(ctx, q)
		return err
	}
	if err := query(); err == nil {
		t.Fatal("query over the silent connection must fail")
	}
	deadline := time.Now().Add(40 * time.Second)
	for {
		if err := query(); err == nil {
			return
		} else if time.Now().After(deadline) {
			t.Fatalf("upstream did not recover from the dead connection: %v", err)
		}
		time.Sleep(time.Second)
	}
}
