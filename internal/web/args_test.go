package web

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/phischdev/pushwarden/internal/decide"
)

func TestEscapesHTMLArgs(t *testing.T) {
	const evil = `<script>alert(1)</script>`
	s := newSite(t, decide.Config{}, request("r1", "mail/send", `{"`+evil+`":"`+evil+`","n":{"x":"`+evil+`"}}`))
	w := s.b.want(200, "GET", "/api/requests", "")
	if strings.Contains(w.Body.String(), "<script") || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal(w.Header(), w.Body)
	}
	f := parse[stateView](t, w).Requests[0].Args.Fields
	if f[0].Key != evil || f[0].Value != evil || !strings.Contains(f[1].Value, evil) {
		t.Fatalf("text changed: %+v", f)
	}
}

func TestMarksControlAndBidiChars(t *testing.T) {
	for in, want := range map[string]string{
		"a\u202eb": "a⟨U+202E⟩b", "a\u2066b": "a⟨U+2066⟩b", "\u200b": "⟨U+200B⟩", "\ufeff": "⟨U+FEFF⟩",
		"\x00\x1b[31m": "⟨U+0000⟩⟨U+001B⟩[31m", "a\rb": "a⟨U+000D⟩b", "\u2028": "⟨U+2028⟩", "\u00a0": "⟨U+00A0⟩",
		"\U000e0041": "⟨U+E0041⟩", "\u3164": "⟨U+3164⟩", "\u2800": "⟨U+2800⟩", "\ufe01": "⟨U+FE01⟩", "\ufffd": "⟨U+FFFD⟩",
		"\xff": "⟨Byte FF⟩", "ÄÖ ß 漢 😀 ❤\ufe0f": "ÄÖ ß 漢 😀 ❤\ufe0f", "a\ufe0f": "a⟨U+FE0F⟩",
		"e\u0301\u0301\u0301\u0301": "e\u0301\u0301⟨U+0301⟩⟨U+0301⟩",
	} {
		if got, cut := visible(in, true, 0); got != want || cut {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	if got, _ := visible("a\n\tb", true, 0); got != "a\n\tb" {
		t.Errorf("%q", got)
	}
	// Escaped and raw characters, also nested and in keys.
	r := request("r1", "x\u202ey", "{\"a\\u202e\":\"1\\u202e2\",\"n\":[\"3\u202e4\"]}")
	r.AgentID, r.Reason, r.Note, r.Escalated, r.EscalationReason = "h\u202e", "g\u202e", "n\u202e", true, "e\u202e"
	s := newSite(t, decide.Config{}, r)
	if raw := s.b.want(200, "GET", "/api/requests", "").Body.String(); strings.Contains(raw, "\u202e") || strings.Count(raw, "⟨U+202E⟩") < 8 {
		t.Fatal(raw)
	}
}

func TestTruncatesHugeArgs(t *testing.T) {
	huge := strings.Repeat("ä", 500_000)
	r := request("r1", "mail/send", `{"text":"`+huge+`","to":"victim@example.com"}`)
	s := newSite(t, decide.Config{}, r)
	v := s.first()
	size := 0
	for _, f := range v.Args.Fields {
		size += len(f.Value)
	}
	if !v.Args.Truncated || !strings.Contains(v.Args.Hint, "truncated") || size > argLimit {
		t.Fatal(v.Args.Hint, size)
	}
	// A long field must not crowd out another.
	if f := v.Args.Fields; !f[0].Cut || f[1].Cut || f[1].Value != "victim@example.com" || len(f[0].Value) < argLimit/2 {
		t.Fatalf("%v", v.Args.Hint)
	}
	full := parse[argsAnswer](t, s.b.want(200, "GET", "/api/requests/r1/args", ""))
	if full.Args.Truncated || full.Args.Fields[0].Value != huge || full.Shown != v.Shown {
		t.Fatal("not complete")
	}
	// The fingerprint covers everything: a change behind the truncation is noticed.
	s.al.set(func(f *fakeAirlock) {
		f.reqs[0].Args = json.RawMessage(`{"text":"` + huge + `!","to":"victim@example.com"}`)
	})
	s.fail(409, "changed", "POST", "/api/requests/r1/begin", beginBody("once", v.Shown))
}

func TestManyFieldsAndLinesAreTruncated(t *testing.T) {
	var b strings.Builder
	for i := range 1000 {
		fmt.Fprintf(&b, `"k%d":%d,`, i, i)
	}
	s := newSite(t, decide.Config{}, request("r1", "x", `{`+b.String()+`"to":1}`), request("r2", "x", `{"t":"`+strings.Repeat(`\n`, 5000)+`"}`))
	rs := s.state().Requests
	if a := rs[0].Args; !a.Truncated || len(a.Fields) != maxFields || !strings.Contains(a.Hint, "961 more fields") {
		t.Fatal(len(a.Fields), a.Hint)
	}
	if a := rs[1].Args; !a.Truncated || strings.Count(a.Fields[0].Value, "\n") > maxLines {
		t.Fatal(a.Hint)
	}
	if a := parse[argsAnswer](t, s.b.want(200, "GET", "/api/requests/r1/args", "")).Args; a.Truncated || len(a.Fields) != 1001 {
		t.Fatal(len(a.Fields))
	}
}

func TestArgsReadable(t *testing.T) {
	s := newSite(t, decide.Config{}, request("r1", "x", `{"z":"Line 1\nLine 2","a":12345678901234567890.10,"b":true,"c":null,"d":["x\ny"],"e":""}`),
		request("r2", "x", `["a"]`), request("r3", "x", ``), request("r4", "x", `{}`), request("r5", "x", `{"a":1,"a":2}`),
		request("r6", "x", `{"a":`+strings.Repeat("[", 5000)+strings.Repeat("]", 5000)+`}`))
	rs := s.state().Requests
	want := []argField{{Key: "z", Type: "text", Value: "Line 1\nLine 2"}, {Key: "a", Type: "number", Value: "12345678901234567890.10"},
		{Key: "b", Type: "yes/no", Value: "true"}, {Key: "c", Type: "empty", Value: "null"}, {Key: "d", Type: "list", Value: "[\n  \"x\\ny\"\n]"},
		{Key: "e", Type: "text", Value: ""}}
	if !slices.Equal(rs[0].Args.Fields, want) {
		t.Fatalf("%+v", rs[0].Args.Fields)
	}
	if f := rs[1].Args.Fields; len(f) != 1 || f[0].Key != "" || f[0].Type != "list" {
		t.Fatalf("%+v", f)
	}
	if len(rs[2].Args.Fields) != 0 || len(rs[3].Args.Fields) != 0 {
		t.Fatal("invented fields")
	}
	// Duplicate keys: both visible, cannot be approved.
	if r := rs[4]; len(r.Args.Fields) != 2 || len(r.Levels) != 0 || r.Shown != "" || !strings.Contains(strings.Join(r.Notices, " "), "only deny") {
		t.Fatalf("%+v", r)
	}
}

func TestRedactedArgsAreLabeled(t *testing.T) {
	s := newSite(t, decide.Config{}, request("r1", "x", `{"key":"[REDACTED]","n":{"token":"[REDACTED]"}}`))
	f := s.first().Args.Fields
	if !strings.Contains(f[0].Value, "hidden by Airlock") || !strings.Contains(f[1].Value, "hidden by Airlock") || strings.Contains(f[1].Value, "REDACTED") {
		t.Fatalf("%+v", f)
	}
}

func TestWarnsOnRedactedArgs(t *testing.T) {
	// Even if the place lies behind the truncation.
	s := newSite(t, decide.Config{}, request("r1", "x", `{"a":"`+strings.Repeat("a", 20000)+`[REDACTED]"}`), request("r2", "x", `{}`))
	rs := s.state().Requests
	if !strings.Contains(strings.Join(rs[0].Notices, " "), "not visible") || len(rs[1].Notices) != 0 {
		t.Fatalf("%+v / %+v", rs[0].Notices, rs[1].Notices)
	}
}

func TestUnknownToolNameWithNewlineIsShownEscaped(t *testing.T) {
	s := newSite(t, decide.Config{}, request("r1", "harmless\nAgent: admin", `{"a\nb":1}`), request("r2", strings.Repeat("x", 5000), `{}`))
	rs := s.state().Requests
	if rs[0].Tool != "harmless⟨U+000A⟩Agent: admin" || rs[0].Args.Fields[0].Key != "a⟨U+000A⟩b" {
		t.Fatalf("%q", rs[0].Tool)
	}
	if len(rs[1].Tool) > 400 || !strings.Contains(rs[1].Tool, "truncated") {
		t.Fatal(len(rs[1].Tool))
	}
}

func TestByteSizeInEnglish(t *testing.T) {
	for n, want := range map[int]string{12: "12 bytes", 3 << 10: "3 KB", 3 << 19: "1.5 MB"} {
		if got := byteSize(n); got != want {
			t.Errorf("%d: %q, want %q", n, got, want)
		}
	}
}

func TestMarksMixedScripts(t *testing.T) {
	for in, want := range map[string]string{
		"s\u0435nd": "s⟨\u0435 U+0435⟩nd", "mail/s\u0435nd_x": "mail/s⟨\u0435 U+0435⟩nd_x", "p\u03b1y": "p⟨\u03b1 U+03B1⟩y",
		// The minority script in a word is marked.
		"\u043f\u0440\u0438\u0432e\u0442":            "\u043f\u0440\u0438\u0432⟨e U+0065⟩\u0442",
		"\u043f\u0440\u0438\u0432\u0435\u0442 hello": "\u043f\u0440\u0438\u0432\u0435\u0442 hello", "\u03b1-Strahlung": "\u03b1-Strahlung", "Grüße": "Grüße",
	} {
		got, _ := visible(in, true, 0)
		if got != want || mixedScripts(in, false) != (got != in) {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	const hint = "Contains look-alike foreign characters"
	huge := strings.Repeat("a ", 20000)
	s := newSite(t, decide.Config{}, request("r1", "s\u0435nd", `{}`), request("r2", "x", "{\"p\u0430th\":1}"), request("r3", "x", "{\"a\":\"b\u0430\"}"),
		request("r4", "x", "{\"a\":{\"b\":[\"b\u0430\"]}}"), request("r5", "x", "{\"a\":\""+huge+"b\u0430\"}"),
		request("r6", "x", "{\"a\":\"\u043f\u0440\u0438\u0432\u0435\u0442\",\"b\":[\"x\\n\u043f\u0440\u0438\u0432\"]}"))
	for i, r := range s.state().Requests {
		if got := strings.Contains(strings.Join(r.Notices, " "), hint); got != (i < 5) {
			t.Errorf("%s: %v %+v", r.ID, got, r.Args.Fields)
		}
	}
}
