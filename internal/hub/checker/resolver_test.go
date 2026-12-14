package checker

import (
	"context"
	"net"
	"testing"
	"time"
)

type fakeResolver struct {
	addrs []net.IPAddr
	err   error
	calls int
}

func (f *fakeResolver) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	f.calls++
	return f.addrs, f.err
}

// #315: Zeitueberschreitung beim Resolver des Servers -> zweiter Weg; "Name existiert nicht" bleibt ein Fehler.
func TestFallbackResolver(t *testing.T) {
	ok := []net.IPAddr{{IP: net.ParseIP("192.0.2.10")}}
	timeout := &net.DNSError{Err: "i/o timeout", Name: "x.example", IsTimeout: true}
	notFound := &net.DNSError{Err: "no such host", Name: "x.example", IsNotFound: true}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	p, a := &fakeResolver{err: timeout}, &fakeResolver{addrs: ok}
	f := &fallbackResolver{primary: p, alt: a}
	if got, err := f.LookupIPAddr(ctx, "x.example"); err != nil || len(got) != 1 || a.calls != 1 || f.used.Load() != 1 {
		t.Fatalf("timeout must use the second way: %v %v calls=%d", got, err, a.calls)
	}
	p, a = &fakeResolver{err: notFound}, &fakeResolver{addrs: ok}
	f = &fallbackResolver{primary: p, alt: a}
	if _, err := f.LookupIPAddr(ctx, "x.example"); err == nil || a.calls != 0 {
		t.Fatalf("not found must stay an error without second way: %v calls=%d", err, a.calls)
	}
	p, a = &fakeResolver{addrs: ok}, &fakeResolver{}
	f = &fallbackResolver{primary: p, alt: a}
	if _, err := f.LookupIPAddr(ctx, "x.example"); err != nil || a.calls != 0 {
		t.Fatalf("working resolver must not use the second way: %v", err)
	}
	p, a = &fakeResolver{err: timeout}, &fakeResolver{err: timeout}
	f = &fallbackResolver{primary: p, alt: a}
	if _, err := f.LookupIPAddr(ctx, "x.example"); err != timeout {
		t.Fatalf("both failing: first error expected, got %v", err)
	}
}
