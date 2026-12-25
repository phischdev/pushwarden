package binding

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
)

func req(args string) airlock.Request {
	return airlock.Request{ID: "id1", AgentID: "agent-a", Tool: "mail/send", Kind: "call",
		Args: json.RawMessage(args), ExpiresAt: time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)}
}

func digest(t *testing.T, r airlock.Request, l Level) [32]byte {
	t.Helper()
	d, err := Digest(r, l)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// sameArgs: ambiguous arguments equal nothing, not even themselves.
func sameArgs(a, b string) bool {
	ca, errA := canonical([]byte(a))
	cb, errB := canonical([]byte(b))
	return errA == nil && errB == nil && bytes.Equal(ca, cb)
}

func TestCanonicalEqual(t *testing.T) {
	for _, c := range [][2]string{
		{`{"b":1,"a":2}`, ` { "a" : 2, "b" : 1 } `},
		{`{"x":{"d":[1,{"z":1,"y":2}],"c":null}}`, `{"x":{"c":null,"d":[1,{"y":2,"z":1}]}}`},
		{`{"a":"ä/"}`, `{"a":"\u00e4\/"}`},
		{`{"a":"😀"}`, `{"a":"\ud83d\ude00"}`},
	} {
		if digest(t, req(c[0]), Once) != digest(t, req(c[1]), Once) || !sameArgs(c[0], c[1]) {
			t.Errorf("should be equal: %s / %s", c[0], c[1])
		}
	}
}

func TestCanonicalDifferent(t *testing.T) {
	for _, c := range [][2]string{
		{`{"a":1}`, `{"a":1.0}`},
		{`{"a":9007199254740993}`, `{"a":9007199254740992}`},
		{`{"a":1e2}`, `{"a":100}`},
		{`{"a":1}`, `{"a":"1"}`},
		{`{"a":[1,2]}`, `{"a":[2,1]}`},
		{`{"a":[1,[2]]}`, `{"a":[[1],2]}`},
		{`{"a":null}`, `{}`},
		{`{"a":{}}`, `{"a":[]}`},
		{`{"a":"x"}`, `{"a":"x "}`},
		{`{"a":"b\",\"c\":\"d"}`, `{"a":"b","c":"d"}`},
		{`{"a":"<b>"}`, `{"a":"\\u003cb\\u003e"}`},
	} {
		if digest(t, req(c[0]), Once) == digest(t, req(c[1]), Once) || sameArgs(c[0], c[1]) {
			t.Errorf("should differ: %s / %s", c[0], c[1])
		}
	}
}

func TestCanonicalRejects(t *testing.T) {
	for name, a := range map[string]string{
		"duplicate":                 `{"to":"a","to":"b"}`,
		"duplicate, same value":     `{"to":"a","to":"a"}`,
		"duplicate, escaped":        `{"to":"a","\u0074o":"b"}`,
		"duplicate, nested":         `{"x":[{"a":1,"a":2}]}`,
		"empty":                     ``,
		"trailing data":             `{} {}`,
		"broken":                    `{"a":`,
		"invalid UTF-8":             "{\"a\":\"\xff\"}",
		"half surrogate":            `{"a":"\ud800"}`,
		"surrogate without a start": `{"a":"\udc00"}`,
		"wrong surrogate":           `{"a":"\ud800A"}`,
		"too deep":                  strings.Repeat("[", 20000) + strings.Repeat("]", 20000),
	} {
		if _, err := Digest(req(a), Once); err == nil {
			t.Errorf("%s: want an error", name)
		}
		if sameArgs(a, a) {
			t.Errorf("%s: never counts as equal", name)
		}
	}
	// An escaped backslash before u is not a surrogate.
	if _, err := Digest(req(`{"a":"\\ud800"}`), Once); err != nil {
		t.Error(err)
	}
}

func TestDigestCoversEveryField(t *testing.T) {
	base := req(`{"a":1}`)
	seen := map[[32]byte]string{digest(t, base, Once): "base"}
	add := func(name string, r airlock.Request, l Level) {
		d := digest(t, r, l)
		if o, ok := seen[d]; ok {
			t.Errorf("%s has the same digest as %s", name, o)
		}
		seen[d] = name
	}
	for _, l := range []Level{Session, For15m, Tool15m} {
		add(string(l), base, l)
	}
	r := base
	r.ID = "id2"
	add("id", r, Once)
	r = base
	r.AgentID = "x"
	add("agent", r, Once)
	r = base
	r.Tool = "x"
	add("tool", r, Once)
	r = base
	r.ExpiresAt = r.ExpiresAt.Add(time.Millisecond)
	add("expiry", r, Once)
	add("args", req(`{"a":2}`), Once)
	// Shifted field boundaries must not collide.
	r = base
	r.AgentID, r.Tool = "agent-am", "ail/send"
	add("boundary", r, Once)
	r = base
	r.ExpiresAt = r.ExpiresAt.In(time.FixedZone("x", 3600))
	if digest(t, r, Once) != digest(t, base, Once) {
		t.Error("the time zone must not matter")
	}
}

func TestDigestNeedsExpiryAndCleanNames(t *testing.T) {
	r := req(`{}`)
	r.ExpiresAt = time.Time{}
	if _, err := Digest(r, Once); err == nil {
		t.Error("cannot be bound without an expiry")
	}
	r = req(`{}`)
	r.Tool = "a\uFFFDb"
	if _, err := Digest(r, Once); err == nil {
		t.Error("replaced characters in the tool name are ambiguous")
	}
}

func TestShownDigest(t *testing.T) {
	base := req(`{"a":1}`)
	shown := func(r airlock.Request) [32]byte {
		d, err := ShownDigest(r)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	seen := map[[32]byte]bool{shown(base): true, digest(t, base, Once): true, digest(t, base, "shown"): true}
	for i, change := range []func(*airlock.Request){
		func(r *airlock.Request) { r.ID = "x" },
		func(r *airlock.Request) { r.AgentID = "x" },
		func(r *airlock.Request) { r.Tool = "x" },
		func(r *airlock.Request) { r.Args = []byte(`{"a":2}`) },
		func(r *airlock.Request) { r.ExpiresAt = r.ExpiresAt.Add(time.Second) },
		func(r *airlock.Request) { r.Kind = "plan" },
		func(r *airlock.Request) { r.Reason = "x" },
		func(r *airlock.Request) { r.Note = "x" },
		func(r *airlock.Request) { r.EscalationReason = "x" },
		func(r *airlock.Request) { r.Escalated = true },
	} {
		r := base
		change(&r)
		if d := shown(r); seen[d] {
			t.Errorf("change %d is not noticed", i)
		} else {
			seen[d] = true
		}
	}
	if shown(base) != shown(req(` { "a" : 1 } `)) {
		t.Error("spelling must not matter")
	}
	if _, err := ShownDigest(req(`{"a":1,"a":2}`)); err == nil {
		t.Error("ambiguous")
	}
}

func TestChallenge(t *testing.T) {
	d := digest(t, req(`{}`), Once)
	a, b := Challenge([32]byte{1}, d), Challenge([32]byte{2}, d)
	if len(a) != 32 || string(a) == string(b) || string(a) == string(Challenge([32]byte{1}, ResumeDigest())) {
		t.Error("challenge does not depend on nonce and digest")
	}
	if string(a) != string(Challenge([32]byte{1}, d)) {
		t.Error("challenge must be reproducible")
	}
}
