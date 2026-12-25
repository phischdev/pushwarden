package decide

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/binding"
	"github.com/phischdev/pushwarden/internal/store"
	"github.com/phischdev/pushwarden/internal/testpasskey"
)

var ctx = context.Background()

const secretArg = "GEHEIMER-TESTWERT"

type call struct {
	id    string
	grant *airlock.Grant
}

type fakeAirlock struct {
	mu         sync.Mutex
	reqs       []airlock.Request
	grants     []string
	approved   []call
	denied     []string
	revoked    []string
	pendingErr error
	grantsErr  error
	revokeErr  error
	// onGrants und onRevoke laufen vor der Antwort, ohne Sperre.
	onGrants, onRevoke func()
	denyErr            error
	approveErr         error
	result             *airlock.Approved
	// onApprove läuft vor der Antwort, ohne Sperre.
	onApprove func(context.Context)
	onPending func(context.Context)
}

func (f *fakeAirlock) Pending(ctx context.Context) ([]airlock.Request, error) {
	if f.onPending != nil {
		f.onPending(ctx)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.reqs), f.pendingErr
}

func (f *fakeAirlock) Approve(ctx context.Context, id string, g *airlock.Grant) (airlock.Approved, error) {
	f.mu.Lock()
	f.approved = append(f.approved, call{id, g})
	f.mu.Unlock()
	if f.onApprove != nil {
		f.onApprove(ctx)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.approveErr != nil {
		return airlock.Approved{}, f.approveErr
	}
	if f.result != nil {
		return *f.result, nil
	}
	f.reqs = slices.DeleteFunc(f.reqs, func(r airlock.Request) bool { return r.ID == id })
	return airlock.Approved{IDs: []string{id}}, nil
}

func (f *fakeAirlock) Deny(_ context.Context, id, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.denyErr != nil {
		return f.denyErr
	}
	f.denied = append(f.denied, id)
	return nil
}

func (f *fakeAirlock) Grants(context.Context) ([]string, error) {
	if f.onGrants != nil {
		f.onGrants()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.grants), f.grantsErr
}

func (f *fakeAirlock) RevokeGrant(_ context.Context, id string) error {
	if f.onRevoke != nil {
		f.onRevoke()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.revokeErr != nil {
		return f.revokeErr
	}
	f.revoked = append(f.revoked, id)
	return nil
}

func (f *fakeAirlock) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.approved)
}

type env struct {
	t    *testing.T
	d    *Decider
	al   *fakeAirlock
	st   *store.Store
	key  *testpasskey.Key
	cfg  Config
	path string
	now  atomic.Int64 // Versatz in ns
	// onNow läuft bei jedem Blick auf die Uhr, also auch mitten in einer Prüfung.
	onNow func()
}

var start = time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)

func request(id, tool, args string) airlock.Request {
	return airlock.Request{ID: id, AgentID: "agent-a", Tool: tool, Kind: "call", Mode: "sync",
		Args: json.RawMessage(args), CreatedAt: start, ExpiresAt: start.Add(5 * time.Minute)}
}

func newEnv(t *testing.T, cfg Config) *env {
	t.Helper()
	e := &env{t: t, al: &fakeAirlock{}, key: testpasskey.New(t), cfg: cfg, path: filepath.Join(t.TempDir(), "w.db")}
	e.cfg.Now = func() time.Time {
		if e.onNow != nil {
			e.onNow()
		}
		return start.Add(time.Duration(e.now.Load()))
	}
	e.al.reqs = []airlock.Request{
		request("r1", "mail/send", `{"to":"a","text":"`+secretArg+`"}`),
		request("r2", "fire/key", `{"key":"up"}`),
	}
	e.restart()
	if err := e.st.AddPasskey(ctx, "test", e.key.Credential(t), start); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) restart() {
	e.t.Helper()
	if e.st != nil {
		e.st.Close()
	}
	st, err := store.Open(e.path)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { st.Close() })
	wa, err := webauthn.New(&webauthn.Config{RPID: "warden.example.test", RPDisplayName: "Warden",
		RPOrigins: []string{"https://warden.example.test"}})
	if err != nil {
		e.t.Fatal(err)
	}
	e.st = st
	if e.d, err = New(st, e.al, wa, e.cfg); err != nil {
		e.t.Fatal(err)
	}
}

// tryBegin meldet als angezeigten Stand den aktuellen, wie eine frisch geladene Seite.
func (e *env) tryBegin(session, id string, l Level) (*protocol.CredentialAssertion, error) {
	e.t.Helper()
	e.al.mu.Lock()
	r, _ := find(e.al.reqs, id)
	e.al.mu.Unlock()
	shown, _ := binding.ShownDigest(r)
	return e.d.Begin(ctx, session, id, l, shown)
}

func (e *env) begin(session, id string, l Level) *protocol.CredentialAssertion {
	e.t.Helper()
	ca, err := e.tryBegin(session, id, l)
	if err != nil {
		e.t.Fatal(err)
	}
	return ca
}

func (e *env) finish(session, id string, ca *protocol.CredentialAssertion, o testpasskey.Opts) error {
	e.t.Helper()
	_, err := e.d.Finish(ctx, session, id, e.key.Assert(e.t, ca, o))
	return err
}

func (e *env) wantErr(got, want error) {
	e.t.Helper()
	if !errors.Is(got, want) {
		e.t.Fatalf("Fehler %v, erwartet %v", got, want)
	}
}

func (e *env) wantApproves(n int) {
	e.t.Helper()
	if c := e.al.count(); c != n {
		e.t.Fatalf("%d Approve-Aufrufe, erwartet %d", c, n)
	}
}

func (e *env) log() []store.LogEntry {
	e.t.Helper()
	l, err := e.st.Log(ctx, 100)
	if err != nil {
		e.t.Fatal(err)
	}
	return l
}

func (e *env) lastResult() string {
	e.t.Helper()
	l := e.log()
	if len(l) == 0 {
		e.t.Fatal("Protokoll leer")
	}
	return l[0].Result
}

var all = Config{CallGrants: true, Harmless: map[string]struct{}{"fire/key": {}}}

func TestApproveOnce(t *testing.T) {
	e := newEnv(t, Config{})
	ca := e.begin("s1", "r1", binding.Once)
	if ca.Response.UserVerification != protocol.VerificationRequired || ca.Response.Timeout != 120000 ||
		len(ca.Response.AllowedCredentials) != 1 || len(ca.Response.Challenge) != 32 {
		t.Errorf("%+v", ca.Response)
	}
	res, err := e.d.Finish(ctx, "s1", "r1", e.key.Assert(t, ca, testpasskey.Opts{}))
	if err != nil || !slices.Equal(res.IDs, []string{"r1"}) {
		t.Fatal(res, err)
	}
	e.wantApproves(1)
	if c := e.al.approved[0]; c.id != "r1" || c.grant != nil {
		t.Errorf("%+v", c)
	}
	l := e.log()
	want := store.LogEntry{At: start, RequestID: "r1", Agent: "agent-a", Tool: "mail/send", Level: "once", SessionID: "s1", Result: ResultApproved}
	if len(l) != 1 || l[0] != want {
		t.Errorf("%+v", l)
	}
}

func TestGrantValues(t *testing.T) {
	for l, want := range map[Level]airlock.Grant{
		binding.Session: {Scope: "call", DurationMS: 3600000, SessionOnly: true},
		binding.For15m:  {Scope: "call", DurationMS: 900000},
		binding.Tool15m: {Scope: "tool", DurationMS: 900000},
	} {
		e := newEnv(t, all)
		if err := e.finish("s1", "r2", e.begin("s1", "r2", l), testpasskey.Opts{}); err != nil {
			t.Fatal(l, err)
		}
		if g := e.al.approved[0].grant; g == nil || *g != want {
			t.Errorf("%s: %+v", l, g)
		}
	}
	if _, err := grantFor("quatsch"); err == nil {
		t.Error("unbekannte Stufe darf nicht zu einer Freigabe ohne Grant werden")
	}
}

func TestReplayRejected(t *testing.T) {
	e := newEnv(t, Config{})
	ca := e.begin("s1", "r1", binding.Once)
	if err := e.finish("s1", "r1", ca, testpasskey.Opts{}); err != nil {
		t.Fatal(err)
	}
	e.al.reqs = []airlock.Request{request("r1", "mail/send", `{"to":"a","text":"`+secretArg+`"}`)}
	e.wantErr(e.finish("s1", "r1", ca, testpasskey.Opts{}), ErrCeremony)
	e.wantApproves(1)
}

func TestFailedAttemptConsumesCeremony(t *testing.T) {
	e := newEnv(t, Config{})
	ca := e.begin("s1", "r1", binding.Once)
	_, err := e.d.Finish(ctx, "s1", "r1", httptest.NewRequest("POST", "/", strings.NewReader("{")))
	e.wantErr(err, ErrCeremony)
	e.wantErr(e.finish("s1", "r1", ca, testpasskey.Opts{}), ErrCeremony)
	e.wantApproves(0)
	if e.lastResult() != ResultCeremony {
		t.Error(e.lastResult())
	}
}

func TestChallengeForOtherRequestRejected(t *testing.T) {
	e := newEnv(t, Config{})
	ca1 := e.begin("s1", "r1", binding.Once)
	e.wantErr(e.finish("s1", "r2", ca1, testpasskey.Opts{}), ErrCeremony)
	e.begin("s1", "r2", binding.Once)
	e.wantErr(e.finish("s1", "r2", ca1, testpasskey.Opts{}), ErrCeremony)
	e.wantApproves(0)
}

func TestOtherBrowserSessionRejected(t *testing.T) {
	e := newEnv(t, Config{})
	ca := e.begin("s1", "r1", binding.Once)
	e.wantErr(e.finish("s2", "r1", ca, testpasskey.Opts{}), ErrCeremony)
	e.wantApproves(0)
	// Der Versuch einer fremden Sitzung verbraucht nichts.
	if err := e.finish("s1", "r1", ca, testpasskey.Opts{}); err != nil {
		t.Fatal(err)
	}
}

func TestLevelSwapRejected(t *testing.T) {
	e := newEnv(t, all)
	once := e.begin("s1", "r1", binding.Once)
	e.begin("s1", "r1", binding.For15m)
	e.wantErr(e.finish("s1", "r1", once, testpasskey.Opts{}), ErrCeremony)
	e.wantApproves(0)
}

func TestNoUVRejected(t *testing.T) {
	e := newEnv(t, Config{})
	e.wantErr(e.finish("s1", "r1", e.begin("s1", "r1", binding.Once), testpasskey.Opts{NoUV: true}), ErrCeremony)
	e.wantApproves(0)
}

func TestForeignKeyRejected(t *testing.T) {
	e := newEnv(t, Config{})
	own := e.key
	e.key = testpasskey.New(t)
	e.wantErr(e.finish("s1", "r1", e.begin("s1", "r1", binding.Once), testpasskey.Opts{}), ErrCeremony)
	// Auch mit der bekannten ID reicht eine fremde Unterschrift nicht.
	e.key.ID = own.ID
	e.wantErr(e.finish("s1", "r1", e.begin("s1", "r1", binding.Once), testpasskey.Opts{}), ErrCeremony)
	e.wantApproves(0)
}

func TestWrongOriginRejected(t *testing.T) {
	for _, o := range []testpasskey.Opts{
		{Origin: "https://boese.example.test"},
		{Origin: "http://warden.example.test"},
		{Origin: "https://warden.example.test:8443"},
		{RPID: "example.test"},
		{CrossSite: true},
		{Challenge: make([]byte, 32)},
	} {
		e := newEnv(t, Config{})
		e.wantErr(e.finish("s1", "r1", e.begin("s1", "r1", binding.Once), o), ErrCeremony)
		e.wantApproves(0)
	}
}

func TestCeremonyExpiresAfter2Min(t *testing.T) {
	e := newEnv(t, Config{})
	ca := e.begin("s1", "r1", binding.Once)
	e.now.Store(int64(2 * time.Minute))
	e.wantErr(e.finish("s1", "r1", ca, testpasskey.Opts{}), ErrCeremony)
	e.wantApproves(0)
	ca = e.begin("s1", "r1", binding.Once)
	e.now.Add(int64(2*time.Minute - time.Millisecond))
	if err := e.finish("s1", "r1", ca, testpasskey.Opts{}); err != nil {
		t.Fatal(err)
	}
}

func TestArgsChangedIsErrChanged(t *testing.T) {
	for name, change := range map[string]func(*airlock.Request){
		"args":     func(r *airlock.Request) { r.Args = json.RawMessage(`{"to":"b"}`) },
		"doppelt":  func(r *airlock.Request) { r.Args = json.RawMessage(`{"to":"a","to":"b"}`) },
		"agent":    func(r *airlock.Request) { r.AgentID = "x" },
		"werkzeug": func(r *airlock.Request) { r.Tool = "mail/delete" },
		"ablauf":   func(r *airlock.Request) { r.ExpiresAt = r.ExpiresAt.Add(time.Second) },
	} {
		e := newEnv(t, Config{})
		ca := e.begin("s1", "r1", binding.Once)
		change(&e.al.reqs[0])
		if err := e.finish("s1", "r1", ca, testpasskey.Opts{}); !errors.Is(err, ErrChanged) {
			t.Errorf("%s: %v", name, err)
		}
		e.wantApproves(0)
	}
}

func TestGoneWhileFingerIsErrAlreadyDone(t *testing.T) {
	e := newEnv(t, Config{})
	ca := e.begin("s1", "r1", binding.Once)
	e.al.reqs = nil
	e.wantErr(e.finish("s1", "r1", ca, testpasskey.Opts{}), ErrAlreadyDone)
	e.wantApproves(0)

	// Verschwindet sie erst zwischen Abruf und Approve, meldet Airlock 404.
	e = newEnv(t, Config{})
	ca = e.begin("s1", "r1", binding.Once)
	e.al.approveErr = airlock.ErrGone
	e.wantErr(e.finish("s1", "r1", ca, testpasskey.Opts{}), ErrAlreadyDone)

	_, err := e.tryBegin("s1", "gibtsnicht", binding.Once)
	e.wantErr(err, ErrAlreadyDone)
}

func TestTwoDevicesOneApprove(t *testing.T) {
	e := newEnv(t, Config{})
	// Airlock listet die Anfrage weiter: Die Eindeutigkeit muss Warden selbst sichern.
	e.al.result = &airlock.Approved{IDs: []string{"r1"}}
	const n = 8
	bodies := make([]*http.Request, n)
	for i := range n {
		s := fmt.Sprint("s", i)
		bodies[i] = e.key.Assert(t, e.begin(s, "r1", binding.Once), testpasskey.Opts{})
	}
	var ok, done atomic.Int32
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			_, err := e.d.Finish(ctx, fmt.Sprint("s", i), "r1", bodies[i])
			switch {
			case err == nil:
				ok.Add(1)
			case errors.Is(err, ErrAlreadyDone):
				done.Add(1)
			default:
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if ok.Load() != 1 || done.Load() != n-1 {
		t.Errorf("ok=%d schon erledigt=%d", ok.Load(), done.Load())
	}
	e.wantApproves(1)
}

func TestEscalatedOnlyOnce(t *testing.T) {
	e := newEnv(t, all)
	e.al.reqs[1].Escalated = true
	if ls := e.d.Levels(e.al.reqs[1]); !slices.Equal(ls, []Level{binding.Once}) {
		t.Error(ls)
	}
	for _, l := range []Level{binding.Session, binding.For15m, binding.Tool15m, "", "quatsch"} {
		_, err := e.tryBegin("s1", "r2", l)
		e.wantErr(err, ErrLevel)
	}
	// Erst nach Begin hochgestuft: Finish prüft noch einmal.
	e.al.reqs[1].Escalated = false
	ca := e.begin("s1", "r2", binding.For15m)
	e.al.reqs[1].Escalated = true
	e.wantErr(e.finish("s1", "r2", ca, testpasskey.Opts{}), ErrLevel)
	e.wantApproves(0)
}

func TestPlanAndQuestionOnlyDeny(t *testing.T) {
	for _, k := range []string{"plan", "question", "", "Call"} {
		e := newEnv(t, all)
		e.al.reqs[1].Kind = k
		if ls := e.d.Levels(e.al.reqs[1]); len(ls) != 0 {
			t.Error(k, ls)
		}
		_, err := e.tryBegin("s1", "r2", binding.Once)
		e.wantErr(err, ErrLevel)
		if err := e.d.Deny(ctx, "s1", "r2"); err != nil {
			t.Error(err)
		}
		e.wantApproves(0)
	}
}

func TestUnbindableArgsOnlyDeny(t *testing.T) {
	e := newEnv(t, all)
	e.al.reqs[1].Args = json.RawMessage(`{"key":"up","key":"down"}`)
	if ls := e.d.Levels(e.al.reqs[1]); len(ls) != 0 {
		t.Error(ls)
	}
	_, err := e.tryBegin("s1", "r2", binding.Once)
	e.wantErr(err, ErrLevel)
}

func TestHaltDeniesPendingRevokesGrantsAndSurvivesRestart(t *testing.T) {
	e := newEnv(t, Config{})
	e.al.grants = []string{"g1", "g2"}
	ca := e.begin("s1", "r1", binding.Once)
	if err := e.d.Halt(ctx, "s9"); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(e.al.denied, []string{"r1", "r2"}) || !slices.Equal(e.al.revoked, []string{"g1", "g2"}) {
		t.Errorf("%v %v", e.al.denied, e.al.revoked)
	}
	e.wantErr(e.finish("s1", "r1", ca, testpasskey.Opts{}), ErrHalted)
	e.restart()
	if h, err := e.d.Halted(ctx); !h || err != nil {
		t.Fatal(h, err)
	}
	_, err := e.tryBegin("s1", "r1", binding.Once)
	e.wantErr(err, ErrHalted)
	if err := e.d.Deny(ctx, "s1", "r1"); err != nil {
		t.Error("Ablehnen geht auch bei Notfall-Aus:", err)
	}
	e.wantApproves(0)
}

func TestHaltStaysWhenAirlockFails(t *testing.T) {
	for name, c := range map[string]struct {
		set             func(*fakeAirlock)
		denied, revoked int
	}{
		"pending": {func(f *fakeAirlock) { f.pendingErr = airlock.ErrUnavailable }, 0, 1},
		"deny":    {func(f *fakeAirlock) { f.denyErr = airlock.ErrUnavailable }, 0, 1},
		"grants":  {func(f *fakeAirlock) { f.grantsErr = airlock.ErrUnavailable }, 2, 0},
		"revoke":  {func(f *fakeAirlock) { f.revokeErr = airlock.ErrUnavailable }, 2, 0},
	} {
		e := newEnv(t, Config{})
		e.al.grants = []string{"g1"}
		c.set(e.al)
		if err := e.d.Halt(ctx, "s9"); !errors.Is(err, airlock.ErrUnavailable) {
			t.Errorf("%s: Fehler nicht gemeldet: %v", name, err)
		}
		if len(e.al.denied) != c.denied || len(e.al.revoked) != c.revoked {
			t.Errorf("%s: abgelehnt %v, widerrufen %v", name, e.al.denied, e.al.revoked)
		}
		if h, _ := e.st.Halted(ctx); !h {
			t.Errorf("%s: Halt muss bestehen bleiben", name)
		}
	}
	// Schon Erledigtes ist kein Fehler.
	e := newEnv(t, Config{})
	e.al.grants = []string{"g1"}
	e.al.denyErr, e.al.revokeErr = airlock.ErrGone, airlock.ErrGone
	if err := e.d.Halt(ctx, "s9"); err != nil {
		t.Error(err)
	}
}

// waitForWriter wartet, bis jemand die Sperre schreibend verlangt: Ab dann kommt kein Leser mehr durch.
func (e *env) waitForWriter() {
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		if !e.d.gate.TryRLock() {
			return
		}
		e.d.gate.RUnlock()
	}
	e.t.Error("niemand wartet auf die Sperre")
}

// Wird während des Halts aufgehoben, bleibt etwas übrig; das darf nicht wie ein voller Halt aussehen.
func TestLiftedHaltReportsIncomplete(t *testing.T) {
	for _, side := range []string{"ablehnen", "widerrufen"} {
		e := newEnv(t, Config{})
		resumed := make(chan error, 1)
		other := make(chan struct{}) // die andere Seite ist schon fertig gelesen
		hook := once(func() {
			<-other
			// Erst jetzt, weil Halt ältere Zeremonien verwirft.
			body := e.key.Assert(t, e.beginResume("s1"), testpasskey.Opts{})
			go func() { resumed <- e.d.FinishResume(ctx, "s1", body) }()
			e.waitForWriter()
		})
		ready := once(func() { close(other) })
		if side == "ablehnen" {
			e.al.onPending, e.al.onGrants = func(context.Context) { hook() }, ready
		} else {
			e.al.reqs, e.al.grants = nil, []string{"a", "b"}
			e.al.onPending, e.al.onRevoke = func(context.Context) { ready() }, hook
		}
		err := e.d.Halt(ctx, "s9")
		if rerr := <-resumed; rerr != nil {
			t.Fatal(side, rerr)
		}
		if !errors.Is(err, ErrHaltLifted) {
			t.Errorf("%s: %v", side, err)
		}
		if !slices.ContainsFunc(e.log(), func(l store.LogEntry) bool { return l.Result == ResultHaltIncomplete }) {
			t.Errorf("%s: %+v", side, e.log())
		}
	}
}

func TestHaltGoesOnWhenStoreBreaksLater(t *testing.T) {
	e := newEnv(t, Config{})
	e.al.grants = []string{"g1", "g2"}
	var wg sync.WaitGroup // beide Seiten haben die Liste, dann fällt die Datenbank aus
	wg.Add(2)
	broken := func() { wg.Done(); wg.Wait(); e.st.Close() }
	e.al.onPending, e.al.onGrants = func(context.Context) { broken() }, broken
	if err := e.d.Halt(ctx, "s9"); err != nil {
		t.Error(err)
	}
	if len(e.al.denied) != 2 || len(e.al.revoked) != 2 {
		t.Errorf("abgelehnt %v, widerrufen %v", e.al.denied, e.al.revoked)
	}
	e.restart()
	if h, err := e.d.Halted(ctx); !h || err != nil {
		t.Error("nach Neustart gilt die Datenbank", h, err)
	}
}

func TestHaltIgnoresCancelledBrowser(t *testing.T) {
	e := newEnv(t, Config{})
	c, cancel := context.WithCancel(ctx)
	cancel()
	if err := e.d.Halt(c, "s9"); err != nil {
		t.Fatal(err)
	}
	if h, _ := e.st.Halted(ctx); !h || len(e.al.denied) != 2 {
		t.Error("Halt unvollständig")
	}
}

func TestHaltWithBrokenStoreStillBlocks(t *testing.T) {
	e := newEnv(t, Config{})
	e.al.grants = []string{"g1"}
	e.st.Close()
	if err := e.d.Halt(ctx, "s9"); err == nil {
		t.Error("nicht gespeicherter Halt muss gemeldet werden")
	}
	if h, _ := e.d.Halted(ctx); !h || len(e.al.denied) != 2 || len(e.al.revoked) != 1 {
		t.Error("Halt muss trotzdem wirken")
	}
}

// Ein laufendes Approve ist beantwortet, bevor Halt die Grants liest; danach kommt keines mehr.
func TestHaltWaitsForRunningApprove(t *testing.T) {
	e := newEnv(t, all)
	inApprove, release := make(chan struct{}), make(chan struct{})
	e.al.onApprove = func(context.Context) {
		close(inApprove)
		<-release
		e.al.mu.Lock()
		e.al.grants = []string{"neu"}
		e.al.mu.Unlock()
	}
	body1 := e.key.Assert(t, e.begin("s1", "r2", binding.Tool15m), testpasskey.Opts{})
	fin, halt := make(chan error, 1), make(chan error, 1)
	go func() { _, err := e.d.Finish(ctx, "s1", "r2", body1); fin <- err }()
	<-inApprove
	go func() { halt <- e.d.Halt(ctx, "s9") }()
	select {
	case <-halt:
		t.Error("Halt hat das laufende Approve überholt")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if err := <-fin; err != nil {
		t.Error(err)
	}
	if err := <-halt; err != nil {
		t.Error(err)
	}
	if !slices.Equal(e.al.revoked, []string{"neu"}) {
		t.Error("neuer Grant nicht widerrufen:", e.al.revoked)
	}
}

// Halt genau zwischen Passkey-Prüfung und Approve.
func TestHaltDuringFinishStopsApprove(t *testing.T) {
	e := newEnv(t, Config{})
	body := e.key.Assert(t, e.begin("s1", "r1", binding.Once), testpasskey.Opts{})
	var done atomic.Bool // Halt fragt selbst wieder ab
	e.al.onPending = func(context.Context) {
		if done.CompareAndSwap(false, true) {
			if err := e.d.Halt(ctx, "s9"); err != nil {
				t.Error(err)
			}
		}
	}
	_, err := e.d.Finish(ctx, "s1", "r1", body)
	e.wantErr(err, ErrHalted)
	e.wantApproves(0)
}

func TestHaltRace(t *testing.T) {
	for range 20 {
		e := newEnv(t, Config{})
		e.al.result = &airlock.Approved{}
		body := e.key.Assert(t, e.begin("s1", "r1", binding.Once), testpasskey.Opts{})
		var halted atomic.Bool
		e.al.onApprove = func(context.Context) {
			if h, _ := e.st.Halted(ctx); h || halted.Load() {
				t.Error("Approve nach aktivem Halt")
			}
		}
		var wg sync.WaitGroup
		wg.Go(func() { e.d.Finish(ctx, "s1", "r1", body) })
		wg.Go(func() { e.d.Halt(ctx, "s9"); halted.Store(true) })
		wg.Wait()
	}
}

func TestResumeNeedsPasskey(t *testing.T) {
	e := newEnv(t, Config{})
	_, err := e.d.BeginResume(ctx, "s1")
	e.wantErr(err, ErrAlreadyDone)
	approve := e.begin("s1", "r1", binding.Once)
	e.d.Halt(ctx, "s9")
	resume := func() *protocol.CredentialAssertion {
		t.Helper()
		ca, err := e.d.BeginResume(ctx, "s1")
		if err != nil {
			t.Fatal(err)
		}
		return ca
	}
	fin := func(s string, ca *protocol.CredentialAssertion, o testpasskey.Opts) error {
		return e.d.FinishResume(ctx, s, e.key.Assert(t, ca, o))
	}
	e.wantErr(fin("s1", approve, testpasskey.Opts{}), ErrCeremony)
	resume()
	e.wantErr(fin("s1", approve, testpasskey.Opts{}), ErrCeremony)
	e.wantErr(fin("s1", resume(), testpasskey.Opts{NoUV: true}), ErrCeremony)
	e.wantErr(fin("s2", resume(), testpasskey.Opts{}), ErrCeremony)
	old := resume()
	e.d.Halt(ctx, "s9") // ein neuer Halt entwertet das alte Aufheben
	e.wantErr(fin("s1", old, testpasskey.Opts{}), ErrCeremony)
	if h, _ := e.d.Halted(ctx); !h {
		t.Fatal("ohne gültigen Passkey aufgehoben")
	}
	ca := resume()
	if err := fin("s1", ca, testpasskey.Opts{}); err != nil {
		t.Fatal(err)
	}
	if h, _ := e.d.Halted(ctx); h {
		t.Fatal("nicht aufgehoben")
	}
	if e.lastResult() != ResultResumed {
		t.Error(e.lastResult())
	}
	e.wantErr(fin("s1", ca, testpasskey.Opts{}), ErrCeremony)
	// Zeremonien von vor dem Halt bleiben ungültig.
	e.wantErr(e.finish("s1", "r1", approve, testpasskey.Opts{}), ErrCeremony)
	if err := e.finish("s1", "r1", e.begin("s1", "r1", binding.Once), testpasskey.Opts{}); err != nil {
		t.Fatal(err)
	}
}

type readHook struct {
	io.Reader
	f func()
}

func (r readHook) Read(p []byte) (int, error) { r.f(); return r.Reader.Read(p) }
func (readHook) Close() error                 { return nil }

func (e *env) beginResume(session string) *protocol.CredentialAssertion {
	e.t.Helper()
	ca, err := e.d.BeginResume(ctx, session)
	if err != nil {
		e.t.Fatal(err)
	}
	return ca
}

func (e *env) resume() {
	e.t.Helper()
	if err := e.d.FinishResume(ctx, "s9", e.key.Assert(e.t, e.beginResume("s9"), testpasskey.Opts{})); err != nil {
		e.t.Fatal(err)
	}
}

// once führt f genau beim ersten Aufruf aus, auch wenn f selbst wieder hierher führt.
func once(f func()) func() {
	var done atomic.Bool
	return func() {
		if done.CompareAndSwap(false, true) {
			f()
		}
	}
}

// Halt, während ein Aufheben schon geprüft wird: Der neuere Halt gewinnt.
func TestHaltDuringResumeWins(t *testing.T) {
	e := newEnv(t, Config{})
	e.d.Halt(ctx, "s9")
	body := e.key.Assert(t, e.beginResume("s1"), testpasskey.Opts{})
	// Der erste Blick auf die Uhr kommt nach dem Verbrauch der Zeremonie.
	e.onNow = once(func() { e.d.Halt(ctx, "s9") })
	e.wantErr(e.d.FinishResume(ctx, "s1", body), ErrCeremony)
	if h, _ := e.d.Halted(ctx); !h {
		t.Error("neuer Halt wurde aufgehoben")
	}
}

// Halt und Aufheben komplett während eines Finish: Die alte Prüfung zählt trotzdem nicht mehr.
func TestLiftedHaltStillInvalidatesOldFinish(t *testing.T) {
	e := newEnv(t, Config{})
	body := e.key.Assert(t, e.begin("s1", "r1", binding.Once), testpasskey.Opts{})
	hook := once(func() { e.d.Halt(ctx, "s9"); e.resume() })
	e.al.onPending = func(context.Context) { hook() }
	_, err := e.d.Finish(ctx, "s1", "r1", body)
	e.wantErr(err, ErrCeremony)
	e.wantApproves(0)
}

func TestLiftedHaltStillInvalidatesOldBegin(t *testing.T) {
	e := newEnv(t, Config{})
	hook := once(func() { e.d.Halt(ctx, "s9"); e.resume() })
	e.al.onPending = func(context.Context) { hook() }
	_, err := e.tryBegin("s1", "r1", binding.Once)
	e.wantErr(err, ErrCeremony)
}

func TestSlowBodyCannotStretchDeadline(t *testing.T) {
	e := newEnv(t, Config{})
	slow := func(ca *protocol.CredentialAssertion) *http.Request {
		body := e.key.Assert(t, ca, testpasskey.Opts{})
		body.Body = readHook{body.Body, once(func() { e.now.Add(int64(ceremonyTTL)) })}
		return body
	}
	_, err := e.d.Finish(ctx, "s1", "r1", slow(e.begin("s1", "r1", binding.Once)))
	e.wantErr(err, ErrCeremony)
	e.wantApproves(0)
	e.d.Halt(ctx, "s9")
	e.wantErr(e.d.FinishResume(ctx, "s1", slow(e.beginResume("s1"))), ErrCeremony)
	if h, _ := e.d.Halted(ctx); !h {
		t.Error("zu spät aufgehoben")
	}
}

func TestUnreadableBodyDoesNotConsume(t *testing.T) {
	e := newEnv(t, Config{})
	ca := e.begin("s1", "r1", binding.Once)
	body := httptest.NewRequest("POST", "/", iotest.ErrReader(errors.New("getrennt")))
	_, err := e.d.Finish(ctx, "s1", "r1", body)
	e.wantErr(err, ErrCeremony)
	if err := e.finish("s1", "r1", ca, testpasskey.Opts{}); err != nil {
		t.Fatal("Zeremonie vor dem vollständigen Lesen verbraucht:", err)
	}
}

// Die Frist läuft erst nach der Passkey-Prüfung ab, z. B. weil Airlock langsam antwortet.
func TestDeadlineCheckedRightBeforeApprove(t *testing.T) {
	e := newEnv(t, Config{})
	ca := e.begin("s1", "r1", binding.Once)
	e.al.onPending = func(context.Context) { e.now.Store(int64(ceremonyTTL)) }
	e.wantErr(e.finish("s1", "r1", ca, testpasskey.Opts{}), ErrCeremony)
	e.wantApproves(0)
	if e.lastResult() != ResultCeremony {
		t.Error(e.lastResult())
	}
	// Es wurde nichts gesendet, ein neuer Versuch bleibt möglich.
	e.al.onPending = nil
	if err := e.finish("s1", "r1", e.begin("s1", "r1", binding.Once), testpasskey.Opts{}); err != nil {
		t.Fatal(err)
	}
}

func TestDeadlineCheckedRightBeforeResume(t *testing.T) {
	e := newEnv(t, Config{})
	e.d.Halt(ctx, "s9")
	body := e.key.Assert(t, e.beginResume("s1"), testpasskey.Opts{})
	n := 0
	e.onNow = func() {
		if n++; n == 2 { // erster Blick: nach dem Verbrauch
			e.now.Store(int64(ceremonyTTL))
		}
	}
	e.wantErr(e.d.FinishResume(ctx, "s1", body), ErrCeremony)
	if h, _ := e.d.Halted(ctx); !h {
		t.Error("nach Ablauf aufgehoben")
	}
}

// crashCopy ist der Stand auf der Platte, als wäre der Prozess genau jetzt gestorben.
func (e *env) crashCopy() string {
	dst := filepath.Join(e.t.TempDir(), "w.db")
	for _, suffix := range []string{"", "-wal"} {
		b, err := os.ReadFile(e.path + suffix)
		if err != nil {
			e.t.Error(err)
		}
		if err := os.WriteFile(dst+suffix, b, 0o600); err != nil {
			e.t.Error(err)
		}
	}
	return dst
}

func TestCrashAfterSendIsUnclear(t *testing.T) {
	e := newEnv(t, all)
	var copied string
	e.al.onApprove = func(context.Context) { copied = e.crashCopy() }
	if err := e.finish("s1", "r2", e.begin("s1", "r2", binding.Tool15m), testpasskey.Opts{}); err != nil {
		t.Fatal(err)
	}
	e.wantCrashTrace(copied, "r2", "fire/key", "tool15m")
}

func TestCrashBeforeSendIsUnclear(t *testing.T) {
	e := newEnv(t, Config{})
	entry := store.LogEntry{At: start, RequestID: "r1", Agent: "agent-a", Tool: "mail/send", Level: "once", SessionID: "s1", Result: ResultSending}
	if ok, err := e.st.Claim(ctx, "r1", entry); !ok || err != nil {
		t.Fatal(ok, err)
	}
	e.wantCrashTrace(e.crashCopy(), "r1", "mail/send", "once")
}

func (e *env) wantCrashTrace(path, id, tool, level string) {
	e.t.Helper()
	e.al.reqs = []airlock.Request{request(id, tool, `{}`)} // Airlock führt sie noch
	e.al.onApprove = nil
	before := e.al.count()
	e.path = path
	e.restart()
	want := store.LogEntry{At: start, RequestID: id, Agent: "agent-a", Tool: tool, Level: level, SessionID: "s1", Result: ResultSending}
	if l := e.log(); len(l) != 1 || l[0] != want {
		e.t.Fatalf("keine Spur: %+v", l)
	}
	// Auch ohne Recover sieht es nie erledigt aus.
	_, err := e.tryBegin("s1", id, binding.Once)
	e.wantErr(err, ErrUnclear)
	if err := e.d.Recover(ctx); err != nil {
		e.t.Fatal(err)
	}
	if st, _ := e.st.ClaimState(ctx, id); st != store.ClaimUnclear {
		e.t.Error(st)
	}
	want.Result = ResultInterrupted
	if l := e.log(); len(l) != 1 || l[0] != want {
		e.t.Errorf("%+v", l)
	}
	_, err = e.tryBegin("s1", id, binding.Once)
	e.wantErr(err, ErrUnclear)
	e.wantApproves(before)
}

func TestRecoverLeavesFinishedClaimsAlone(t *testing.T) {
	e := newEnv(t, Config{})
	if err := e.finish("s1", "r1", e.begin("s1", "r1", binding.Once), testpasskey.Opts{}); err != nil {
		t.Fatal(err)
	}
	e.restart()
	if err := e.d.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.st.ClaimState(ctx, "r1"); st != store.ClaimDone || e.lastResult() != ResultApproved {
		t.Error(st, e.lastResult())
	}
}

// Lässt sich der unklare Ausgang nicht speichern, darf die Anfrage nie erledigt aussehen.
func TestUnsavedUnclearNeverLooksDone(t *testing.T) {
	e := newEnv(t, Config{})
	second := e.key.Assert(t, e.begin("s2", "r1", binding.Once), testpasskey.Opts{})
	e.al.approveErr = airlock.ErrUnavailable
	e.al.onApprove = func(context.Context) { e.st.Close() }
	e.wantErr(e.finish("s1", "r1", e.begin("s1", "r1", binding.Once), testpasskey.Opts{}), ErrUnclear)
	e.restart()
	_, err := e.tryBegin("s1", "r1", binding.Once)
	e.wantErr(err, ErrUnclear)
	_, err = e.d.Finish(ctx, "s2", "r1", second)
	e.wantErr(err, ErrUnclear)
	e.wantApproves(1)
}

func TestBeginNeedsShownState(t *testing.T) {
	for name, change := range map[string]func(*airlock.Request){
		"args":      func(r *airlock.Request) { r.Args = json.RawMessage(`{"to":"b"}`) },
		"grund":     func(r *airlock.Request) { r.Reason = "anders" },
		"eskaliert": func(r *airlock.Request) { r.Escalated = true },
	} {
		e := newEnv(t, Config{})
		shown, err := binding.ShownDigest(e.al.reqs[0])
		if err != nil {
			t.Fatal(err)
		}
		change(&e.al.reqs[0])
		if _, err := e.d.Begin(ctx, "s1", "r1", binding.Once, shown); !errors.Is(err, ErrChanged) {
			t.Errorf("%s: %v", name, err)
		}
	}
	e := newEnv(t, Config{})
	_, err := e.d.Begin(ctx, "s1", "r1", binding.Once, [32]byte{})
	e.wantErr(err, ErrChanged)
}

func TestHaltLogsSession(t *testing.T) {
	e := newEnv(t, Config{})
	if err := e.d.Halt(ctx, "s7"); err != nil {
		t.Fatal(err)
	}
	l := e.log()
	if len(l) != 3 {
		t.Fatalf("%+v", l)
	}
	for _, x := range l {
		if x.SessionID != "s7" {
			t.Errorf("%+v", x)
		}
	}
}

func TestSweepHalted(t *testing.T) {
	e := newEnv(t, Config{})
	e.al.grants = []string{"g1"}
	if err := e.d.SweepHalted(ctx); err != nil || len(e.al.revoked) != 0 || len(e.log()) != 0 {
		t.Fatal("ohne Halt muss nichts passieren", err, e.al.revoked)
	}
	e.al.grants = nil
	e.d.Halt(ctx, "s9")
	if err := e.d.SweepHalted(ctx); err != nil || e.lastResult() == ResultSwept {
		t.Error("nichts widerrufen, also auch kein Eintrag", err)
	}
	e.al.grants = []string{"spaet"}
	if err := e.d.SweepHalted(ctx); err != nil || !slices.Equal(e.al.revoked, []string{"spaet"}) || e.lastResult() != ResultSwept {
		t.Error(err, e.al.revoked, e.lastResult())
	}
	e.al.revokeErr = airlock.ErrUnavailable
	e.wantErr(e.d.SweepHalted(ctx), airlock.ErrUnavailable)
}

// Aufheben wartet auf einen laufenden Aufruf; danach wird nichts mehr widerrufen.
func TestSweepNeverOutlivesResume(t *testing.T) {
	for _, at := range []string{"lesen", "widerrufen"} {
		e := newEnv(t, Config{})
		e.d.Halt(ctx, "s9")
		e.al.grants = []string{"a", "b"}
		body := e.key.Assert(t, e.beginResume("s1"), testpasskey.Opts{})
		resumed := make(chan error, 1)
		var isResumed atomic.Bool
		hook := once(func() {
			go func() { err := e.d.FinishResume(ctx, "s1", body); isResumed.Store(true); resumed <- err }()
			e.waitForWriter()
			if isResumed.Load() {
				t.Error(at, ": Aufheben hat einen laufenden Aufruf überholt")
			}
		})
		if at == "lesen" {
			e.al.onGrants = hook
		}
		e.al.onRevoke = func() {
			if at == "widerrufen" {
				hook()
			}
			if h, _ := e.st.Halted(ctx); !h {
				t.Error(at, ": Widerruf nach dem Aufheben")
			}
		}
		if err := e.d.SweepHalted(ctx); err != nil {
			t.Error(at, err)
		}
		if err := <-resumed; err != nil {
			t.Error(at, err)
		}
		if want := map[string]int{"lesen": 0, "widerrufen": 1}[at]; len(e.al.revoked) != want {
			t.Error(at, e.al.revoked)
		}
	}
}

func TestTimedGrantLogsAllApprovedIDs(t *testing.T) {
	e := newEnv(t, all)
	e.al.reqs = append(e.al.reqs, request("r3", "fire/key", `{"key":"down"}`))
	e.al.result = &airlock.Approved{IDs: []string{"r2", "r3", "spaet"}, GrantID: "g"}
	if err := e.finish("s1", "r2", e.begin("s1", "r2", binding.Tool15m), testpasskey.Opts{}); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, l := range e.log() {
		if l.Agent != "agent-a" || l.Tool != "fire/key" || l.Level != "tool15m" || l.SessionID != "s1" {
			t.Errorf("%+v", l)
		}
		got[l.RequestID] = l.Result
	}
	if len(got) != 3 || got["r2"] != ResultApproved || got["r3"] != ResultAlsoApproved || got["spaet"] != ResultAlsoApproved {
		t.Errorf("%v", got)
	}
}

func TestIncompleteIsLogged(t *testing.T) {
	e := newEnv(t, all)
	e.al.result = &airlock.Approved{IDs: []string{"r2"}, Incomplete: true}
	res, err := e.d.Finish(ctx, "s1", "r2", e.key.Assert(t, e.begin("s1", "r2", binding.Tool15m), testpasskey.Opts{}))
	if err != nil || !res.Incomplete || e.lastResult() != ResultIncomplete {
		t.Error(res, err, e.lastResult())
	}
}

func TestSessionAnd15mNeedCallGrants(t *testing.T) {
	e := newEnv(t, Config{})
	for _, l := range []Level{binding.Session, binding.For15m} {
		_, err := e.tryBegin("s1", "r1", l)
		e.wantErr(err, ErrLevel)
	}
	e.cfg.CallGrants = true
	e.restart()
	ca := e.begin("s1", "r1", binding.For15m)
	e.cfg.CallGrants = false
	e.restart()
	e.wantErr(e.finish("s1", "r1", ca, testpasskey.Opts{}), ErrLevel)
	e.wantApproves(0)
}

func TestNeverFallsBackToToolScope(t *testing.T) {
	for _, l := range []Level{binding.Session, binding.For15m} {
		for _, aerr := range []error{airlock.ErrScopeUnsupported, airlock.ErrNoSession} {
			e := newEnv(t, all)
			e.al.approveErr = aerr
			e.wantErr(e.finish("s1", "r2", e.begin("s1", "r2", l), testpasskey.Opts{}), aerr)
			e.wantApproves(1)
			if g := e.al.approved[0].grant; g.Scope != "call" {
				t.Error(g)
			}
			if e.lastResult() != ResultFailed {
				t.Error(e.lastResult())
			}
			// Airlock hat sicher nichts freigegeben: „Einmal“ mit neuem Finger bleibt möglich.
			e.al.approveErr = nil
			if err := e.finish("s1", "r2", e.begin("s1", "r2", binding.Once), testpasskey.Opts{}); err != nil {
				t.Error(err)
			}
		}
	}
}

func TestTool15mOnlyForHarmless(t *testing.T) {
	e := newEnv(t, all)
	for _, tool := range []string{"fire/key2", "fire/ke", "Fire/key", "fire/key ", "x/fire/key", "mail/send"} {
		e.al.reqs[1].Tool = tool
		_, err := e.tryBegin("s1", "r2", binding.Tool15m)
		e.wantErr(err, ErrLevel)
	}
	e.al.reqs[1].Tool = "fire/key"
	if ls := e.d.Levels(e.al.reqs[1]); !slices.Equal(ls, []Level{binding.Once, binding.Session, binding.For15m, binding.Tool15m}) {
		t.Error(ls)
	}
	e.begin("s1", "r2", binding.Tool15m)
}

func TestHarmlessRecheckedInFinish(t *testing.T) {
	e := newEnv(t, all)
	ca := e.begin("s1", "r2", binding.Tool15m)
	e.cfg.Harmless = nil
	e.restart()
	e.wantErr(e.finish("s1", "r2", ca, testpasskey.Opts{}), ErrLevel)
	e.wantApproves(0)
}

func TestCoveredSameArgsOnlyForCallScope(t *testing.T) {
	e := newEnv(t, all)
	r := request("a", "fire/key", `{"key":"up","n":1}`)
	same := request("b", "fire/key", ` {"n":1, "key":"up"}`)
	other := request("c", "fire/key", `{"key":"up","n":1.0}`)
	esc := request("d", "fire/key", `{"key":"up","n":1}`)
	esc.Escalated = true
	agent := request("e", "fire/key", `{"key":"up","n":1}`)
	agent.AgentID = "x"
	plan := request("f", "fire/key", `{"key":"up","n":1}`)
	plan.Kind = "plan"
	reqs := []airlock.Request{r, same, other, esc, agent, plan, request("g", "mail/send", `{"key":"up","n":1}`)}
	for l, want := range map[Level]int{binding.Once: 0, binding.Session: 2, binding.For15m: 2, binding.Tool15m: 2, "quatsch": 0} {
		if n := e.d.Covered(reqs, r, l); n != want {
			t.Errorf("%s: %d statt %d", l, n, want)
		}
	}
}

func TestLogHasNoArgs(t *testing.T) {
	e := newEnv(t, all)
	if err := e.finish("s1", "r1", e.begin("s1", "r1", binding.For15m), testpasskey.Opts{}); err != nil {
		t.Fatal(err)
	}
	e.begin("s1", "r2", binding.Once)
	e.al.reqs = append(e.al.reqs, request("r4", "mail/send", `{"text":"`+secretArg+`"}`))
	e.begin("s1", "r4", binding.Once)
	e.d.Deny(ctx, "s1", "r4")
	e.d.Halt(ctx, "s9")
	files, _ := filepath.Glob(e.path + "*")
	if len(files) < 2 {
		t.Fatal(files)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(b, []byte(secretArg)) {
			t.Error("Argument in", f)
		}
	}
	if s := fmt.Sprintf("%+v", e.log()); strings.Contains(s, secretArg) {
		t.Error("Argument im Protokoll")
	}
}

func TestLongToolNameIsShortenedInLog(t *testing.T) {
	e := newEnv(t, Config{})
	e.al.reqs[0].Tool = strings.Repeat("ä", 5000)
	if err := e.d.Deny(ctx, "s1", "r1"); err != nil {
		t.Fatal(err)
	}
	if n := len([]rune(e.log()[0].Tool)); n != 201 {
		t.Error(n)
	}
}

func TestAirlockDownApprovesNothing(t *testing.T) {
	e := newEnv(t, Config{})
	ca := e.begin("s1", "r1", binding.Once)
	e.al.pendingErr = airlock.ErrUnavailable
	err := e.finish("s1", "r1", ca, testpasskey.Opts{})
	e.wantErr(err, airlock.ErrUnavailable)
	if errors.Is(err, ErrUnclear) {
		t.Error("vor dem Approve ist nichts unklar")
	}
	_, err = e.tryBegin("s1", "r1", binding.Once)
	e.wantErr(err, airlock.ErrUnavailable)
	e.wantApproves(0)
}

func TestUnclearApproveIsNeverRepeated(t *testing.T) {
	for _, aerr := range []error{airlock.ErrUnavailable, context.DeadlineExceeded, context.Canceled} {
		e := newEnv(t, Config{})
		second := e.key.Assert(t, e.begin("s2", "r1", binding.Once), testpasskey.Opts{})
		e.al.approveErr = aerr
		e.wantErr(e.finish("s1", "r1", e.begin("s1", "r1", binding.Once), testpasskey.Opts{}), ErrUnclear)
		if e.lastResult() != ResultUnclear {
			t.Error(e.lastResult())
		}
		e.al.approveErr = nil
		if _, err := e.d.Finish(ctx, "s2", "r1", second); !errors.Is(err, ErrUnclear) {
			t.Error(err)
		}
		e.restart()
		_, err := e.tryBegin("s1", "r1", binding.Once)
		e.wantErr(err, ErrUnclear)
		e.wantApproves(1)
		if err := e.d.Deny(ctx, "s1", "r1"); err != nil {
			t.Error("Ablehnen muss möglich bleiben:", err)
		}
	}
}

func TestBrowserDisconnectDoesNotCancelApprove(t *testing.T) {
	e := newEnv(t, Config{})
	body := e.key.Assert(t, e.begin("s1", "r1", binding.Once), testpasskey.Opts{})
	c, cancel := context.WithCancel(ctx)
	e.al.onPending = func(context.Context) { cancel() }
	e.al.onApprove = func(actx context.Context) {
		if actx.Err() != nil {
			t.Error("Approve mit abgebrochenem Kontext")
		}
		if dl, ok := actx.Deadline(); !ok || time.Until(dl) < 5*time.Second {
			t.Error("eigene Frist fehlt oder ist kürzer als die des Clients")
		}
	}
	if _, err := e.d.Finish(c, "s1", "r1", body); err != nil {
		t.Fatal(err)
	}
	if e.lastResult() != ResultApproved {
		t.Error(e.lastResult())
	}
}

func TestLogFailureAfterApproveIsStillApproved(t *testing.T) {
	e := newEnv(t, Config{})
	e.al.onApprove = func(context.Context) { e.st.Close() }
	res, err := e.d.Finish(ctx, "s1", "r1", e.key.Assert(t, e.begin("s1", "r1", binding.Once), testpasskey.Opts{}))
	if err != nil || !slices.Equal(res.IDs, []string{"r1"}) {
		t.Error(res, err)
	}
}

func TestSignCount(t *testing.T) {
	e := newEnv(t, Config{})
	use := func(count uint32) error {
		e.al.reqs = []airlock.Request{request(fmt.Sprintf("x%d-%d", count, len(e.log())), "t", `{}`)}
		id := e.al.reqs[0].ID
		return e.finish("s1", id, e.begin("s1", id, binding.Once), testpasskey.Opts{Count: count})
	}
	for _, c := range []uint32{0, 0, 5, 6} {
		if err := use(c); err != nil {
			t.Fatal(c, err)
		}
	}
	for _, c := range []uint32{6, 3, 0} {
		e.wantErr(use(c), ErrCeremony)
	}
	if err := use(7); err != nil {
		t.Error("echter Schlüssel muss weiter gehen:", err)
	}
}

func TestSecondPasskeyWorks(t *testing.T) {
	e := newEnv(t, Config{})
	k2 := testpasskey.New(t)
	if err := e.st.AddPasskey(ctx, "reserve", k2.Credential(t), start); err != nil {
		t.Fatal(err)
	}
	e.key = k2
	if err := e.finish("s1", "r1", e.begin("s1", "r1", binding.Once), testpasskey.Opts{}); err != nil {
		t.Fatal(err)
	}
}

func TestDeny(t *testing.T) {
	e := newEnv(t, Config{})
	if err := e.d.Deny(ctx, "s1", "r1"); err != nil {
		t.Fatal(err)
	}
	want := store.LogEntry{At: start, RequestID: "r1", Agent: "agent-a", Tool: "mail/send", SessionID: "s1", Result: ResultDenied}
	if l := e.log(); l[0] != want {
		t.Errorf("%+v", l[0])
	}
	e.al.denyErr = airlock.ErrGone
	e.wantErr(e.d.Deny(ctx, "s1", "r1"), ErrAlreadyDone)
	e.al.denyErr = airlock.ErrUnavailable
	e.wantErr(e.d.Deny(ctx, "s1", "r1"), airlock.ErrUnavailable)
	if e.lastResult() != ResultDenyUnclear {
		t.Error(e.lastResult())
	}
	// Ohne lesbare Liste wird trotzdem abgelehnt.
	e.al.denyErr, e.al.pendingErr = nil, airlock.ErrUnavailable
	if err := e.d.Deny(ctx, "s1", "r2"); err != nil {
		t.Error(err)
	}
}

func TestExpiredRequestIsDone(t *testing.T) {
	e := newEnv(t, Config{})
	e.now.Store(int64(5*time.Minute - time.Second))
	ca := e.begin("s1", "r1", binding.Once)
	e.now.Add(int64(time.Second))
	e.wantErr(e.finish("s1", "r1", ca, testpasskey.Opts{}), ErrAlreadyDone)
	_, err := e.tryBegin("s1", "r1", binding.Once)
	e.wantErr(err, ErrAlreadyDone)
	e.wantApproves(0)
}

func TestEmptySessionRejected(t *testing.T) {
	e := newEnv(t, Config{})
	_, err := e.tryBegin("", "r1", binding.Once)
	e.wantErr(err, ErrCeremony)
	_, err = e.d.BeginResume(ctx, "")
	e.wantErr(err, ErrCeremony)
	e.wantErr(e.d.Deny(ctx, "", "r1"), ErrCeremony)
}

var _ Airlock = (*airlock.Client)(nil)
