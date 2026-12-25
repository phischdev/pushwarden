package decide

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/binding"
	"github.com/phischdev/pushwarden/internal/store"
	"github.com/phischdev/pushwarden/internal/testpasskey"
)

var ctx = context.Background()

const secretArg = "SECRET-TEST-VALUE"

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
	// onGrants and onRevoke run before the answer, without the lock.
	onGrants, onRevoke func()
	denyErr            error
	approveErr         error
	result             *airlock.Approved
	// onApprove runs before the answer, without the lock.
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

var _ Airlock = (*airlock.Client)(nil)

type env struct {
	t    *testing.T
	d    *Decider
	al   *fakeAirlock
	st   *store.Store
	key  *testpasskey.Key
	cfg  Config
	path string
	now  atomic.Int64 // offset in ns
	// onNow runs on every look at the clock, so also in the middle of a check.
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

// tryBegin reports the current state as shown, like a freshly loaded page.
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

func (e *env) wantErr(got, want error) {
	e.t.Helper()
	if !errors.Is(got, want) {
		e.t.Fatalf("error %v, want %v", got, want)
	}
}

func (e *env) wantApproves(n int) {
	e.t.Helper()
	if c := e.al.count(); c != n {
		e.t.Fatalf("%d Approve calls, want %d", c, n)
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
		e.t.Fatal("log is empty")
	}
	return l[0].Result
}

var all = Config{CallGrants: true, Harmless: map[string]struct{}{"fire/key": {}}}

// once runs f only on the first call, even if f itself leads back here.
func once(f func()) func() {
	var done atomic.Bool
	return func() {
		if done.CompareAndSwap(false, true) {
			f()
		}
	}
}
