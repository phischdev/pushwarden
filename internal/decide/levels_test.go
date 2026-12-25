package decide

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/binding"
	"github.com/phischdev/pushwarden/internal/testpasskey"
)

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
	if _, err := grantFor("nonsense"); err == nil {
		t.Error("an unknown level must not become an approval without a grant")
	}
}

func TestEscalatedOnlyOnce(t *testing.T) {
	e := newEnv(t, all)
	e.al.reqs[1].Escalated = true
	if ls := e.d.Levels(e.al.reqs[1]); !slices.Equal(ls, []Level{binding.Once}) {
		t.Error(ls)
	}
	for _, l := range []Level{binding.Session, binding.For15m, binding.Tool15m, "", "nonsense"} {
		_, err := e.tryBegin("s1", "r2", l)
		e.wantErr(err, ErrLevel)
	}
	// Escalated only after Begin: Finish checks again.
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
			// Airlock certainly approved nothing: "once" with a new passkey check is still possible.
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
