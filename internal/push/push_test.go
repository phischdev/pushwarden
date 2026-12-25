package push

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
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
	// onPending läuft während der Abfrage.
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

// fakeService ist der Push-Dienst. Der Gerätename ist der letzte Teil des Endpunkts.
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

// bubble startet den Pusher in virtueller Zeit; die Startpause ist danach vorbei.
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

// session legt eine Sitzung an, deren ID der Gerätename ist.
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

// beat hält die App d Sekunden lang mit Lebenszeichen offen.
func (e *env) beat(seconds int, fg bool, devs ...string) {
	for range seconds {
		for _, d := range devs {
			e.presence(d, fg)
		}
		time.Sleep(time.Second)
	}
}

// want prüft alle seit dem letzten Aufruf angekommenen Pushes, ohne Reihenfolge.
func (e *env) want(devs ...string) {
	e.t.Helper()
	synctest.Wait()
	e.svc.mu.Lock()
	defer e.svc.mu.Unlock()
	got := slices.Sorted(slices.Values(e.svc.got))
	slices.Sort(devs)
	if !slices.Equal(got, devs) {
		e.t.Fatalf("Pushes an %v, erwartet %v", got, devs)
	}
	e.svc.got = nil
}

func TestPushPayloadIsFixedText(t *testing.T) {
	if payload != `{"title":"Warden","body":"New approval request"}` {
		t.Fatal(payload)
	}
	bubble(t, []string{"a"}, func(t *testing.T, e *env) {
		e.notify("agent-a", "r1")
		e.want("a")
		ttl, err := strconv.Atoi(e.svc.header.Get("TTL"))
		if err != nil || ttl < 1 || ttl > 300 || e.svc.header.Get("Urgency") != "high" {
			t.Fatalf("Kopfzeilen: %v", e.svc.header)
		}
	})
}

func TestPushRemoves404And410(t *testing.T) {
	bubble(t, []string{"a", "b", "c", "d"}, func(t *testing.T, e *env) {
		e.svc.setStatus("a", 404)
		e.svc.setStatus("b", 410)
		e.svc.setStatus("c", 400)
		e.notify("agent-a", "r1")
		e.want("a", "b", "c", "d")
		e.notify("codex", "r2")
		e.want("c", "d")
	})
}

func TestTransientFailureIsRetried(t *testing.T) {
	bubble(t, []string{"a", "b"}, func(t *testing.T, e *env) {
		e.svc.setStatus("a", 503)
		e.notify("agent-a", "r1")
		e.want("a", "b")
		e.svc.setStatus("a", 201)
		time.Sleep(agentLimit)
		e.want("a")
		time.Sleep(time.Minute)
		e.want()
	})
}

func TestSlowPushDoesNotBlockOthers(t *testing.T) {
	bubble(t, []string{"slow", "b"}, func(t *testing.T, e *env) {
		e.svc.hang["slow"] = true
		e.notify("agent-a", "r1")
		e.want("b")
		e.notify("codex", "r2")
		e.want("b")
		time.Sleep(2 * time.Minute)
		e.want()
	})
}

func TestStagedPushFirstOpenAppThenRest(t *testing.T) {
	bubble(t, []string{"open", "b", "c"}, func(t *testing.T, e *env) {
		e.presence("open", false)
		e.notify("agent-a", "r1")
		e.want("open")
		e.beat(9, false, "open")
		e.want()
		time.Sleep(time.Second)
		e.want("b", "c")
		time.Sleep(time.Minute)
		e.want()
	})
}

func TestNoSecondStageIfDecided(t *testing.T) {
	bubble(t, []string{"open", "b"}, func(t *testing.T, e *env) {
		e.presence("open", false)
		e.notify("agent-a", "r1")
		e.want("open")
		time.Sleep(5 * time.Second)
		e.al.done("r1")
		time.Sleep(time.Minute)
		e.want()
	})
}

func TestAllAtOnceWithoutOpenApp(t *testing.T) {
	bubble(t, []string{"a", "b"}, func(t *testing.T, e *env) {
		e.notify("agent-a", "r1")
		e.want("a", "b")
	})
}

// Eine offene App ohne Push-Anmeldung kann niemanden wecken, also wartet auch niemand auf sie.
func TestOpenAppWithoutSubscriptionDoesNotDelay(t *testing.T) {
	bubble(t, []string{"a"}, func(t *testing.T, e *env) {
		e.session("tab")
		e.presence("tab", false)
		e.notify("agent-a", "r1")
		e.want("a")
	})
}

func TestSecondStageAlsoAfterServerRestart(t *testing.T) {
	bubble(t, []string{"open", "b"}, func(t *testing.T, e *env) {
		e.presence("open", false)
		e.notify("agent-a", "r1")
		e.want("open")
		time.Sleep(3 * time.Second)
		e.stop()
		e.start()
		e.p.NotifyNew(t.Context(), []string{"r1"})
		time.Sleep(startHold)
		e.want()
		time.Sleep(time.Second)
		e.want("b")
		time.Sleep(time.Minute)
		e.want()
	})
}

func TestNoRepeatAfterRestart(t *testing.T) {
	bubble(t, []string{"a", "b"}, func(t *testing.T, e *env) {
		e.notify("agent-a", "r1")
		e.want("a", "b")
		e.p.NotifyNew(t.Context(), []string{"r1", "r1"})
		e.want()
		e.stop()
		e.start()
		e.p.NotifyNew(t.Context(), []string{"r1"})
		time.Sleep(time.Minute)
		e.want()
	})
}

// Nach einem Neustart kennt der Server den Vordergrund erst nach dem nächsten Lebenszeichen.
func TestRestartWhileForegroundStaysQuiet(t *testing.T) {
	bubble(t, []string{"a", "b"}, func(t *testing.T, e *env) {
		e.presence("a", true)
		e.notify("agent-a", "r1")
		e.p.Seen("a", "r1")
		synctest.Wait()
		e.stop()
		e.start()
		e.p.NotifyNew(t.Context(), []string{"r1"})
		time.Sleep(4 * time.Second)
		e.beat(60, true, "a")
		e.want()
	})
}

func TestStateIsCleanedUp(t *testing.T) {
	bubble(t, []string{"a"}, func(t *testing.T, e *env) {
		e.notify("agent-a", "r1")
		e.p.Seen("a", "r1")
		e.p.Seen("a", "nie-gemeldet")
		e.want("a")
		st, err := e.st.PushState(t.Context())
		if err != nil || len(st) == 0 {
			t.Fatalf("Stand fehlt: %v %v", st, err)
		}
		e.al.done("r1")
		time.Sleep(2 * cleanEvery)
		synctest.Wait()
		if st, err = e.st.PushState(t.Context()); err != nil || len(st) != 0 {
			t.Fatalf("nicht aufgeräumt: %v %v", st, err)
		}
		e.p.mu.Lock()
		defer e.p.mu.Unlock()
		if len(e.p.items) != 0 {
			t.Fatalf("Speicher nicht aufgeräumt: %d", len(e.p.items))
		}
	})
}

func TestNoPushAnywhereWhileForeground(t *testing.T) {
	bubble(t, []string{"a", "b"}, func(t *testing.T, e *env) {
		e.presence("a", true)
		e.notify("agent-a", "r1")
		time.Sleep(time.Second)
		e.p.Seen("a", "r1")
		e.beat(120, true, "a")
		e.want()
	})
}

// Die Seite fragt Airlock selbst ab und kann schneller sein als der Abgleich.
func TestSeenBeforeNotify(t *testing.T) {
	bubble(t, []string{"a", "b"}, func(t *testing.T, e *env) {
		e.presence("a", true)
		e.al.add("r1", "agent-a")
		e.p.Seen("a", "r1")
		time.Sleep(time.Second)
		e.p.NotifyNew(t.Context(), []string{"r1"})
		e.beat(60, true, "a")
		e.want()
	})
}

// Auch ein Browser-Tab ohne Push-Anmeldung zeigt die Anfrage.
func TestForegroundWithoutSubscriptionCounts(t *testing.T) {
	bubble(t, []string{"a"}, func(t *testing.T, e *env) {
		e.session("tab")
		e.presence("tab", true)
		e.notify("agent-a", "r1")
		e.p.Seen("tab", "r1")
		e.beat(30, true, "tab")
		e.want()
	})
}

func TestStagedPushWhenFocusLost(t *testing.T) {
	bubble(t, []string{"a", "b"}, func(t *testing.T, e *env) {
		e.presence("a", true)
		e.notify("agent-a", "r1")
		e.p.Seen("a", "r1")
		e.beat(60, true, "a")
		e.want()
		e.presence("a", false)
		e.want("a")
		e.beat(9, false, "a")
		e.want()
		time.Sleep(time.Second)
		e.want("b")
	})
}

// Stufe 1 ging raus, dann wurde die App geöffnet: Stufe 2 entfällt, bis der Fokus wieder weg ist.
func TestFocusDuringStagingHoldsSecondStage(t *testing.T) {
	bubble(t, []string{"a", "b"}, func(t *testing.T, e *env) {
		e.presence("a", false)
		e.notify("agent-a", "r1")
		e.want("a")
		time.Sleep(9 * time.Second)
		e.presence("a", true)
		time.Sleep(2 * time.Second)
		e.want()
		e.p.Seen("a", "r1")
		e.beat(30, true, "a")
		e.want()
		e.presence("a", false)
		e.beat(9, false, "a")
		e.want()
		time.Sleep(time.Second)
		e.want("b")
	})
}

func TestPushAfter3sIfForegroundDeviceDidNotSee(t *testing.T) {
	bubble(t, []string{"a", "b"}, func(t *testing.T, e *env) {
		e.presence("a", true)
		e.notify("agent-a", "r1")
		time.Sleep(3*time.Second - time.Millisecond)
		e.want()
		time.Sleep(time.Millisecond)
		e.want("a")
		e.beat(10, true, "a")
		e.want("b")
	})
}

func TestPresenceExpiresAfter10s(t *testing.T) {
	bubble(t, []string{"a", "b"}, func(t *testing.T, e *env) {
		e.presence("a", true)
		e.notify("agent-a", "r1")
		e.p.Seen("a", "r1")
		time.Sleep(10*time.Second - time.Millisecond)
		e.want()
		time.Sleep(time.Millisecond)
		e.want("a", "b")
	})
}

func TestRevokedSessionLosesPresenceAndPush(t *testing.T) {
	bubble(t, []string{"a", "b"}, func(t *testing.T, e *env) {
		e.presence("a", true)
		e.notify("agent-a", "r1")
		e.p.Seen("a", "r1")
		e.want()
		if err := e.st.EndSession(t.Context(), "a"); err != nil {
			t.Fatal(err)
		}
		e.p.Forget("a")
		e.want("b")
		// Ein verspätetes Lebenszeichen der beendeten Sitzung zählt nicht mehr.
		e.presence("a", true)
		e.p.Seen("a", "r2")
		e.notify("codex", "r2")
		e.want("b")
	})
}

func TestExpiredSessionGetsNoPush(t *testing.T) {
	bubble(t, []string{"a"}, func(t *testing.T, e *env) {
		time.Sleep(25 * time.Hour)
		e.notify("agent-a", "r1")
		time.Sleep(time.Minute)
		e.want()
	})
}

func TestPushRateLimitPerAgent(t *testing.T) {
	bubble(t, []string{"a", "b"}, func(t *testing.T, e *env) {
		e.notify("agent-a", "r1")
		e.want("a", "b")
		time.Sleep(5 * time.Second)
		e.notify("agent-a", "r2", "r3")
		e.want()
		e.notify("codex", "c1")
		e.want("a", "b")
		time.Sleep(25*time.Second - time.Millisecond)
		e.want()
		time.Sleep(time.Millisecond)
		// r2 und r3 zusammen: ein Push je Gerät.
		e.want("a", "b")
		time.Sleep(2 * time.Minute)
		e.want()
	})
}

func TestThrottledAndDecidedGetsNoPush(t *testing.T) {
	bubble(t, []string{"a"}, func(t *testing.T, e *env) {
		e.notify("agent-a", "r1")
		e.want("a")
		e.notify("agent-a", "r2")
		time.Sleep(10 * time.Second)
		e.al.done("r2")
		time.Sleep(time.Minute)
		e.want()
	})
}

func TestRateLimitSurvivesRestart(t *testing.T) {
	bubble(t, []string{"a"}, func(t *testing.T, e *env) {
		e.notify("agent-a", "r1")
		e.want("a")
		e.stop()
		e.start()
		e.notify("agent-a", "r2")
		time.Sleep(agentLimit - time.Second)
		e.want()
		time.Sleep(time.Second)
		e.want("a")
	})
}

func TestAirlockDownDelaysPush(t *testing.T) {
	bubble(t, []string{"a"}, func(t *testing.T, e *env) {
		e.al.fail(errors.New("weg"))
		e.notify("agent-a", "r1")
		time.Sleep(20 * time.Second)
		e.want()
		e.al.fail(nil)
		time.Sleep(retryPending)
		e.want("a")
	})
}

func TestStopDuringSlowPush(t *testing.T) {
	bubble(t, []string{"slow"}, func(t *testing.T, e *env) {
		e.svc.hang["slow"] = true
		e.notify("agent-a", "r1")
		synctest.Wait()
		t0 := time.Now()
		e.stop()
		if d := time.Since(t0); d > stopGrace {
			t.Fatalf("Beenden dauerte %v", d)
		}
		e.start()
	})
}

func TestPushHostAllowlist(t *testing.T) {
	good := []string{
		"https://web.push.apple.com/abc", "https://web.push.apple.com:443/abc", "https://api.push.apple.com/x?y=1",
		"https://fcm.googleapis.com/fcm/send/abc", "https://updates.push.services.mozilla.com/wpush/v2/abc",
	}
	bad := []string{
		"", "http://web.push.apple.com/a", "https://web.push.apple.com:8443/a", "https://push.apple.com/a",
		"https://.push.apple.com/a", "https://a..push.apple.com/a", "https://web.push.apple.com./a",
		"https://evilpush.apple.com/a", "https://web.push.apple.com.evil.com/a", "https://evil.com/.push.apple.com",
		"https://user@web.push.apple.com/a", "https://u:p@fcm.googleapis.com/a", "https://fcm.googleapis.com@evil.com/a",
		"https://x.fcm.googleapis.com/a", "https://googleapis.com/a", "https://127.0.0.1/a", "https://localhost/a",
		"https://evil.com#.push.apple.com", "https://evil.com\\.push.apple.com/a", "https://a%2eb.push.apple.com/a",
		"//web.push.apple.com/a", "https://web.push.apple.com/" + strings.Repeat("a", 3000), "https://web.push.apple.com:/a",
	}
	for _, u := range good {
		if err := checkEndpoint(u); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	for _, u := range bad {
		if checkEndpoint(u) == nil {
			t.Errorf("%q angenommen", u)
		}
	}
}

func TestSubscribeChecks(t *testing.T) {
	bubble(t, []string{"a", "b"}, func(t *testing.T, e *env) {
		s := subscription("x")
		s.Endpoint = "https://evil.com/x"
		noKey, badKey := subscription("x"), subscription("x")
		noKey.Keys.Auth = ""
		badKey.Keys.P256dh = base64.RawURLEncoding.EncodeToString(append([]byte{4}, make([]byte, 64)...))
		for i, s := range []webpush.Subscription{s, noKey, badKey} {
			if err := e.p.Subscribe(t.Context(), "a", s); !errors.Is(err, ErrSubscription) {
				t.Errorf("%d: %v", i, err)
			}
		}
		if err := e.p.Subscribe(t.Context(), "unbekannt", subscription("x")); !errors.Is(err, store.ErrNotFound) {
			t.Fatal(err)
		}
		// Dasselbe Gerät nach neuer Anmeldung: Die Anmeldung wandert, es klingelt nur einmal.
		e.session("a2")
		if err := e.p.Subscribe(t.Context(), "a2", subscription("a")); err != nil {
			t.Fatal(err)
		}
		e.notify("agent-a", "r1")
		e.want("a", "b")
	})
}

func TestHTTPClientIgnoresRedirectsAndProxy(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		http.Redirect(w, r, "/weiter", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	c := NewHTTPClient()
	resp, err := c.Post(srv.URL, "text/plain", strings.NewReader("x"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTemporaryRedirect || hits != 1 {
		t.Fatalf("Weiterleitung befolgt: %d, %d Aufrufe", resp.StatusCode, hits)
	}
	if c.Transport.(*http.Transport).Proxy != nil {
		t.Fatal("Proxy aus der Umgebung")
	}
}

func TestSubject(t *testing.T) {
	for in, want := range map[string]string{
		"mailto:a@b.example": "a@b.example", "https://warden.example": "https://warden.example",
	} {
		if got, err := Subject(in); err != nil || got != want {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"", "a@b.example", "http://x", "mailto:", "https://"} {
		if _, err := Subject(in); err == nil {
			t.Errorf("%q angenommen", in)
		}
	}
}

func TestVAPIDKeyIsStable(t *testing.T) {
	bubble(t, nil, func(t *testing.T, e *env) {
		k := e.p.PublicKey()
		raw, err := base64.RawURLEncoding.DecodeString(k)
		if err != nil || len(raw) != 65 {
			t.Fatal(k, err)
		}
		e.stop()
		e.start()
		if e.p.PublicKey() != k {
			t.Fatal("Schlüssel nach Neustart anders")
		}
	})
}

func TestErrorTextHasNoEndpoint(t *testing.T) {
	err := &url.Error{Op: "Post", URL: "https://web.push.apple.com/geheim", Err: errors.New("kaputt")}
	if s := fmt.Sprint(withoutURL(err)); strings.Contains(s, "geheim") || s != "kaputt" {
		t.Fatal(s)
	}
}

func TestNoPushWhileHalted(t *testing.T) {
	bubble(t, []string{"open", "b"}, func(t *testing.T, e *env) {
		e.presence("open", false)
		e.notify("codex", "c1")
		e.want("open")
		e.halt.set(true, nil)
		e.notify("agent-a", "r1", "r2")
		e.beat(120, false, "open")
		e.want()
		if st, err := e.st.PushState(t.Context()); err != nil || st["r1"] != nil || st["r2"] != nil {
			t.Fatalf("bei Halt als gemeldet vermerkt: %v %v", st, err)
		}
		e.al.done("c1")
		e.al.done("r2")
		e.presence("open", false)
		synctest.Wait()
		e.halt.set(false, nil)
		e.p.Resumed()
		// Die Staffelung beginnt mit dem Aufheben.
		e.want("open")
		e.beat(9, false, "open")
		e.want()
		time.Sleep(time.Second)
		e.want("b")
	})
}

// Der Halt kommt, während Airlock noch nach offenen Anfragen gefragt wird.
func TestHaltDuringFetch(t *testing.T) {
	bubble(t, []string{"a"}, func(t *testing.T, e *env) {
		e.al.mu.Lock()
		e.al.onPending = func() { e.halt.set(true, nil) }
		e.al.mu.Unlock()
		e.notify("agent-a", "r1")
		time.Sleep(time.Minute)
		e.want()
	})
}

func TestHaltStateUnreadableDelaysPush(t *testing.T) {
	bubble(t, []string{"a"}, func(t *testing.T, e *env) {
		e.halt.set(false, errors.New("kaputt"))
		e.notify("agent-a", "r1")
		time.Sleep(20 * time.Second)
		e.want()
		e.halt.set(false, nil)
		time.Sleep(retryPending)
		e.want("a")
	})
}

func TestItemsAreCleanedUpWhileHalted(t *testing.T) {
	bubble(t, []string{"a"}, func(t *testing.T, e *env) {
		e.halt.set(true, nil)
		e.notify("agent-a", "r1")
		synctest.Wait()
		e.al.done("r1")
		time.Sleep(2 * cleanEvery)
		synctest.Wait()
		e.p.mu.Lock()
		defer e.p.mu.Unlock()
		if len(e.p.items) != 0 {
			t.Fatal("nicht aufgeräumt")
		}
	})
}

func TestHangingDialCountsAsDialError(t *testing.T) {
	if dialTimeout >= sendTimeout {
		t.Fatal("Das Sendelimit griffe zuerst")
	}
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	resp, err := newHTTPClient(time.Nanosecond).Post(srv.URL, "text/plain", strings.NewReader("x"))
	if err == nil {
		resp.Body.Close()
		t.Fatal("Verbindungsfrist wirkt nicht")
	}
	if !notSent(err) {
		t.Fatalf("nicht als Verbindungsfehler erkannt: %v", err)
	}
	bubble(t, []string{"a"}, func(t *testing.T, e *env) {
		e.svc.err["a"] = err
		e.notify("agent-a", "r1")
		synctest.Wait()
		e.svc.mu.Lock()
		delete(e.svc.err, "a")
		e.svc.mu.Unlock()
		time.Sleep(agentLimit)
		e.want("a")
	})
}

func TestForegroundIfAnyTabIs(t *testing.T) {
	bubble(t, []string{"a", "b"}, func(t *testing.T, e *env) {
		tabs := func(front, back bool) {
			e.p.Presence("a", "vorn", front, time.Now())
			e.p.Presence("a", "hinten", back, time.Now())
		}
		tabs(true, false)
		e.notify("agent-a", "r1")
		e.p.Seen("a", "r1")
		for range 30 {
			tabs(true, false)
			time.Sleep(time.Second)
		}
		e.want()
		tabs(false, false)
		e.want("a")
	})
}

func TestTabsPerSessionAreLimited(t *testing.T) {
	bubble(t, nil, func(t *testing.T, e *env) {
		for i := range 3 * maxTabs {
			e.p.Presence("a", fmt.Sprint(i), false, time.Now())
			time.Sleep(time.Millisecond)
		}
		e.p.Presence("a", strings.Repeat("x", maxTabID+1), true, time.Now())
		e.p.mu.Lock()
		defer e.p.mu.Unlock()
		tabs := e.p.presence["a"]
		if _, newest := tabs[fmt.Sprint(3*maxTabs-1)]; len(tabs) != maxTabs || !newest {
			t.Fatalf("%v", tabs)
		}
	})
}

// Stufe 1 ging vor dem Halt raus: Nach dem Aufheben laufen die 10 s bis Stufe 2 neu.
func TestStagingRestartsAfterHalt(t *testing.T) {
	bubble(t, []string{"open", "b"}, func(t *testing.T, e *env) {
		e.presence("open", false)
		e.notify("agent-a", "r1")
		e.want("open")
		e.halt.set(true, nil)
		e.beat(30, false, "open")
		e.presence("open", false)
		synctest.Wait()
		e.halt.set(false, nil)
		e.p.Resumed()
		e.beat(9, false, "open")
		e.want()
		time.Sleep(time.Second)
		e.want("b")
	})
}
