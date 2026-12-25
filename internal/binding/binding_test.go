package binding

import (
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

func TestCanonicalEqual(t *testing.T) {
	for _, c := range [][2]string{
		{`{"b":1,"a":2}`, ` { "a" : 2, "b" : 1 } `},
		{`{"x":{"d":[1,{"z":1,"y":2}],"c":null}}`, `{"x":{"c":null,"d":[1,{"y":2,"z":1}]}}`},
		{`{"a":"ä/"}`, `{"a":"ä/"}`},
		{`{"a":"😀"}`, `{"a":"😀"}`},
	} {
		if digest(t, req(c[0]), Once) != digest(t, req(c[1]), Once) || !SameArgs([]byte(c[0]), []byte(c[1])) {
			t.Errorf("sollte gleich sein: %s / %s", c[0], c[1])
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
		if digest(t, req(c[0]), Once) == digest(t, req(c[1]), Once) || SameArgs([]byte(c[0]), []byte(c[1])) {
			t.Errorf("sollte verschieden sein: %s / %s", c[0], c[1])
		}
	}
}

func TestCanonicalRejects(t *testing.T) {
	for name, a := range map[string]string{
		"doppelt":              `{"to":"a","to":"b"}`,
		"doppelt gleich":       `{"to":"a","to":"a"}`,
		"doppelt escaped":      `{"to":"a","to":"b"}`,
		"doppelt tief":         `{"x":[{"a":1,"a":2}]}`,
		"leer":                 ``,
		"anhang":               `{} {}`,
		"kaputt":               `{"a":`,
		"ungültiges UTF-8":     "{\"a\":\"\xff\"}",
		"halbes Surrogat":      `{"a":"\ud800"}`,
		"Surrogat ohne Anfang": `{"a":"\udc00"}`,
		"Surrogat falsch":      `{"a":"\ud800A"}`,
		"zu tief":              strings.Repeat("[", 20000) + strings.Repeat("]", 20000),
	} {
		if _, err := Digest(req(a), Once); err == nil {
			t.Errorf("%s: Fehler erwartet", name)
		}
		if SameArgs([]byte(a), []byte(a)) {
			t.Errorf("%s: gilt nie als gleich", name)
		}
	}
	// Ein maskierter Backslash vor u ist kein Surrogat.
	if _, err := Digest(req(`{"a":"\\ud800"}`), Once); err != nil {
		t.Error(err)
	}
}

func TestDigestCoversEveryField(t *testing.T) {
	base := req(`{"a":1}`)
	seen := map[[32]byte]string{digest(t, base, Once): "basis"}
	add := func(name string, r airlock.Request, l Level) {
		d := digest(t, r, l)
		if o, ok := seen[d]; ok {
			t.Errorf("%s hat denselben Digest wie %s", name, o)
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
	add("ablauf", r, Once)
	add("args", req(`{"a":2}`), Once)
	// Verschobene Feldgrenzen dürfen nicht zusammenfallen.
	r = base
	r.AgentID, r.Tool = "agent-am", "ail/send"
	add("grenze", r, Once)
	r = base
	r.ExpiresAt = r.ExpiresAt.In(time.FixedZone("x", 3600))
	if digest(t, r, Once) != digest(t, base, Once) {
		t.Error("Zeitzone darf nichts ändern")
	}
}

func TestDigestNeedsExpiryAndCleanNames(t *testing.T) {
	r := req(`{}`)
	r.ExpiresAt = time.Time{}
	if _, err := Digest(r, Once); err == nil {
		t.Error("ohne Ablauf nicht bindbar")
	}
	r = req(`{}`)
	r.Tool = "a\uFFFDb"
	if _, err := Digest(r, Once); err == nil {
		t.Error("ersetzte Zeichen im Werkzeugnamen sind nicht eindeutig")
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
			t.Errorf("Änderung %d fällt nicht auf", i)
		} else {
			seen[d] = true
		}
	}
	if shown(base) != shown(req(` { "a" : 1 } `)) {
		t.Error("Schreibweise darf nichts ändern")
	}
	if _, err := ShownDigest(req(`{"a":1,"a":2}`)); err == nil {
		t.Error("nicht eindeutig")
	}
}

func TestChallenge(t *testing.T) {
	d := digest(t, req(`{}`), Once)
	a, b := Challenge([32]byte{1}, d), Challenge([32]byte{2}, d)
	if len(a) != 32 || string(a) == string(b) || string(a) == string(Challenge([32]byte{1}, ResumeDigest())) {
		t.Error("Challenge hängt nicht an Nonce und Digest")
	}
	if string(a) != string(Challenge([32]byte{1}, d)) {
		t.Error("Challenge muss nachrechenbar sein")
	}
}
