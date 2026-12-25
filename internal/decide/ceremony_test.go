package decide

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/binding"
	"github.com/phischdev/pushwarden/internal/testpasskey"
)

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
	// An attempt from another session uses nothing up.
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
	// Even with the known ID, a foreign signature is not enough.
	e.key.ID = own.ID
	e.wantErr(e.finish("s1", "r1", e.begin("s1", "r1", binding.Once), testpasskey.Opts{}), ErrCeremony)
	e.wantApproves(0)
}

func TestWrongOriginRejected(t *testing.T) {
	for _, o := range []testpasskey.Opts{
		{Origin: "https://evil.example.test"},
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

type readHook struct {
	io.Reader
	f func()
}

func (r readHook) Read(p []byte) (int, error) { r.f(); return r.Reader.Read(p) }

func (readHook) Close() error { return nil }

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
		t.Error("lifted too late")
	}
}

func TestUnreadableBodyDoesNotConsume(t *testing.T) {
	e := newEnv(t, Config{})
	ca := e.begin("s1", "r1", binding.Once)
	body := httptest.NewRequest("POST", "/", iotest.ErrReader(errors.New("disconnected")))
	_, err := e.d.Finish(ctx, "s1", "r1", body)
	e.wantErr(err, ErrCeremony)
	if err := e.finish("s1", "r1", ca, testpasskey.Opts{}); err != nil {
		t.Fatal("ceremony used up before everything was read:", err)
	}
}

// The deadline passes only after the passkey check, for example because Airlock answers slowly.
func TestDeadlineCheckedRightBeforeApprove(t *testing.T) {
	e := newEnv(t, Config{})
	ca := e.begin("s1", "r1", binding.Once)
	e.al.onPending = func(context.Context) { e.now.Store(int64(ceremonyTTL)) }
	e.wantErr(e.finish("s1", "r1", ca, testpasskey.Opts{}), ErrCeremony)
	e.wantApproves(0)
	if e.lastResult() != ResultCeremony {
		t.Error(e.lastResult())
	}
	// Nothing was sent, so a new attempt is still possible.
	e.al.onPending = nil
	if err := e.finish("s1", "r1", e.begin("s1", "r1", binding.Once), testpasskey.Opts{}); err != nil {
		t.Fatal(err)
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
		t.Error("the real key must keep working:", err)
	}
}

func TestSecondPasskeyWorks(t *testing.T) {
	e := newEnv(t, Config{})
	k2 := testpasskey.New(t)
	if err := e.st.AddPasskey(ctx, "spare", k2.Credential(t), start); err != nil {
		t.Fatal(err)
	}
	e.key = k2
	if err := e.finish("s1", "r1", e.begin("s1", "r1", binding.Once), testpasskey.Opts{}); err != nil {
		t.Fatal(err)
	}
}

func TestEmptySessionRejected(t *testing.T) {
	e := newEnv(t, Config{})
	_, err := e.tryBegin("", "r1", binding.Once)
	e.wantErr(err, ErrCeremony)
	_, err = e.d.BeginResume(ctx, "")
	e.wantErr(err, ErrCeremony)
	e.wantErr(e.d.Deny(ctx, "", "r1"), ErrCeremony)
}
