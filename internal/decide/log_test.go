package decide

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/binding"
	"github.com/phischdev/pushwarden/internal/store"
	"github.com/phischdev/pushwarden/internal/testpasskey"
)

func TestTimedGrantLogsAllApprovedIDs(t *testing.T) {
	e := newEnv(t, all)
	e.al.reqs = append(e.al.reqs, request("r3", "fire/key", `{"key":"down"}`))
	e.al.result = &airlock.Approved{IDs: []string{"r2", "r3", "late"}, GrantID: "g"}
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
	if len(got) != 3 || got["r2"] != ResultApproved || got["r3"] != ResultAlsoApproved || got["late"] != ResultAlsoApproved {
		t.Errorf("%v", got)
	}
}

// A rule for a group or a node also decides requests of other agents, tools and sessions. The log names what it knows
// about them and never guesses from the main request.
func TestAlsoApprovedNamesTheOtherRequest(t *testing.T) {
	e := newEnv(t, all)
	r := request("r1", "mail/send", `{}`)
	r.Session, r.SessionID = "a:1", "s1"
	other := request("r2", "mail/read", `{}`)
	other.AgentID, other.Session = "agent-b", "b:1"
	type who struct{ agent, tool, session string }
	mine := who{"agent-a", "mail/send", "a:1"}
	for name, c := range map[string]struct {
		grant *airlock.Grant
		late  who
	}{
		"tool":         {&airlock.Grant{Scope: "tool"}, who{mine.agent, mine.tool, ""}},
		"session":      {&airlock.Grant{Scope: "call", SessionOnly: true}, mine},
		"group":        {&airlock.Grant{Scope: "call", Who: airlock.Node{Kind: "group", Name: "g"}}, who{"", mine.tool, ""}},
		"everyone":     {&airlock.Grant{Scope: "node", Node: "mail", Who: airlock.Node{Kind: "everyone"}}, who{}},
		"agent node":   {&airlock.Grant{Scope: "node", Node: "mail", Who: airlock.Node{Kind: "agent", Name: "agent-a"}}, who{mine.agent, "", ""}},
		"session node": {&airlock.Grant{Scope: "node", Node: "mail", Who: airlock.Node{Kind: "session", Name: "agent-a", Session: "s1"}}, who{mine.agent, "", mine.session}},
		"no grant":     {nil, who{}},
	} {
		main := store.LogEntry{SessionID: "p", RequestID: "r1", Agent: mine.agent, Tool: mine.tool, AgentSession: mine.session, Level: "l"}
		got := e.d.alsoApproved([]airlock.Request{r, other}, r, c.grant, airlock.Approved{IDs: []string{"r1", "r2", "late"}}, main)
		if len(got) != 2 {
			t.Fatalf("%s: %+v", name, got)
		}
		if g := got[0]; g.RequestID != "r2" || (who{g.Agent, g.Tool, g.AgentSession}) != (who{"agent-b", "mail/read", "b:1"}) || g.SessionID != "p" || g.Level != "l" || g.Result != ResultAlsoApproved {
			t.Errorf("%s: %+v", name, g)
		}
		if g := got[1]; g.RequestID != "late" || (who{g.Agent, g.Tool, g.AgentSession}) != c.late {
			t.Errorf("%s: late %+v, want %+v", name, g, c.late)
		}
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
			t.Error("argument in", f)
		}
	}
	if s := fmt.Sprintf("%+v", e.log()); strings.Contains(s, secretArg) {
		t.Error("argument in the log")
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

func TestLogFailureAfterApproveIsStillApproved(t *testing.T) {
	e := newEnv(t, Config{})
	e.al.onApprove = func(context.Context) { e.st.Close() }
	res, err := e.d.Finish(ctx, "s1", "r1", e.key.Assert(t, e.begin("s1", "r1", binding.Once), testpasskey.Opts{}))
	if err != nil || !slices.Equal(res.IDs, []string{"r1"}) {
		t.Error(res, err)
	}
}
