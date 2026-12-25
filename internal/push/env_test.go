package push

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/SherClockHolmes/webpush-go"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/store"
)

type fakeAirlock struct {
	mu   sync.Mutex
	reqs []airlock.Request
	err  error
	// onPending runs during the fetch.
	onPending func()
}

func (f *fakeAirlock) Pending(context.Context) ([]airlock.Request, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.onPending != nil {
		f.onPending()
	}
	return slices.Clone(f.reqs), f.err
}

func (f *fakeAirlock) add(id, agent string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, airlock.Request{ID: id, AgentID: agent, Tool: "t", Kind: "call", ExpiresAt: time.Now().Add(time.Hour)})
}

func (f *fakeAirlock) done(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = slices.DeleteFunc(f.reqs, func(r airlock.Request) bool { return r.ID == id })
}

func (f *fakeAirlock) fail(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

// fakeService is the push service. The device name is the last part of the endpoint.
type fakeService struct {
	mu     sync.Mutex
	got    []string
	header http.Header
	status map[string]int
	hang   map[string]bool
	err    map[string]error
}

func (f *fakeService) Do(r *http.Request) (*http.Response, error) {
	dev := r.URL.Path[1:]
	f.mu.Lock()
	hang, st, err := f.hang[dev], f.status[dev], f.err[dev]
	f.mu.Unlock()
	if hang {
		<-r.Context().Done()
		return nil, &url.Error{Op: "Post", URL: r.URL.String(), Err: r.Context().Err()}
	}
	if err != nil {
		return nil, &url.Error{Op: "Post", URL: r.URL.String(), Err: err}
	}
	if st == 0 {
		st = 201
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.header = r.Header.Clone()
	f.got = append(f.got, dev)
	return &http.Response{StatusCode: st, Body: io.NopCloser(strings.NewReader(""))}, nil
}

func (f *fakeService) setStatus(dev string, st int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status[dev] = st
}

type fakeHalt struct {
	mu  sync.Mutex
	on  bool
	err error
}

func (f *fakeHalt) Halted(context.Context) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.on, f.err
}

func (f *fakeHalt) set(on bool, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.on, f.err = on, err
}

type env struct {
	t    *testing.T
	al   *fakeAirlock
	svc  *fakeService
	halt *fakeHalt
	st   *store.Store
	p    *Pusher
	path string
	stop func()
}

func subscription(dev string) webpush.Subscription {
	k, _ := ecdh.P256().GenerateKey(rand.Reader)
	auth := make([]byte, 16)
	rand.Read(auth)
	b64 := base64.RawURLEncoding.EncodeToString
	return webpush.Subscription{Endpoint: "https://web.push.apple.com/" + dev,
		Keys: webpush.Keys{P256dh: b64(k.PublicKey().Bytes()), Auth: b64(auth)}}
}

// bubble starts the pusher in virtual time; the start pause is over when fn runs.
func bubble(t *testing.T, devices []string, fn func(t *testing.T, e *env)) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "w.db")
	synctest.Test(t, func(t *testing.T) {
		e := &env{t: t, al: &fakeAirlock{}, halt: &fakeHalt{}, path: path,
			svc: &fakeService{status: map[string]int{}, hang: map[string]bool{}, err: map[string]error{}}}
		e.start()
		defer func() { e.stop() }()
		for _, d := range devices {
			e.session(d)
			if err := e.p.Subscribe(t.Context(), d, subscription(d)); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(startHold)
		fn(t, e)
	})
}

func (e *env) start() {
	e.t.Helper()
	st, err := store.Open(e.path)
	if err != nil {
		e.t.Fatal(err)
	}
	p, err := New(context.Background(), st, e.al, e.halt, Config{Subject: "https://warden.example", HTTP: e.svc})
	if err != nil {
		e.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.Run(ctx); close(done) }()
	e.st, e.p = st, p
	e.stop = func() { cancel(); <-done; st.Close() }
}

// session creates a session whose ID is the device name.
func (e *env) session(id string) {
	e.t.Helper()
	now := time.Now()
	cred := webauthn.Credential{ID: []byte("key")}
	if ps, _ := e.st.Passkeys(e.t.Context()); len(ps) == 0 {
		if err := e.st.AddPasskey(e.t.Context(), "k", cred, now); err != nil {
			e.t.Fatal(err)
		}
	}
	var hash [32]byte
	copy(hash[:], id)
	if err := e.st.StartSession(e.t.Context(), cred, cred, store.Session{ID: id, Name: id, ExpiresAt: now.Add(24 * time.Hour)}, hash, hash, "", now); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) notify(agent string, ids ...string) {
	for _, id := range ids {
		e.al.add(id, agent)
	}
	e.p.NotifyNew(e.t.Context(), ids)
}

func (e *env) presence(dev string, fg bool) { e.p.Presence(dev, "t1", fg, time.Now()) }

// beat keeps the app open with heartbeats for this many seconds.
func (e *env) beat(seconds int, fg bool, devs ...string) {
	for range seconds {
		for _, d := range devs {
			e.presence(d, fg)
		}
		time.Sleep(time.Second)
	}
}

// want checks all pushes that arrived since the last call, in any order.
func (e *env) want(devs ...string) {
	e.t.Helper()
	synctest.Wait()
	e.svc.mu.Lock()
	defer e.svc.mu.Unlock()
	got := slices.Sorted(slices.Values(e.svc.got))
	slices.Sort(devs)
	if !slices.Equal(got, devs) {
		e.t.Fatalf("pushes to %v, want %v", got, devs)
	}
	e.svc.got = nil
}
