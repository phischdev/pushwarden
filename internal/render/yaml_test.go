package render

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const example = `# A comment
domain: warden.example.com
https: none
approval_timeout: 30m
`

func TestYAMLGivesTheSameAsJSON(t *testing.T) {
	y, err := decode(strings.NewReader(example))
	if err != nil {
		t.Fatal(err)
	}
	j := doc(t, `{"domain":"warden.example.com","https":"none","approval_timeout":"30m"}`)
	render := func(v *value) string {
		c, err := parse(v)
		if err != nil {
			t.Fatal(err)
		}
		user := air(t, "providers: { demo: {}, github: {} }\nagents: { claude-code: { groups: [coding] } }")
		if err := c.readAgents(user); err != nil {
			t.Fatal(err)
		}
		cfg, _ := c.airlockConfig(user, map[string]string{"claude-code": "h"}, secrets{"s", "k"})
		raw, _ := json.Marshal(cfg)
		return string(raw)
	}
	if render(y) != render(j) {
		t.Error("YAML and JSON give different results")
	}
}

func TestYAMLEdges(t *testing.T) {
	for in, want := range map[string]string{
		"a: 1\na: 2\n":      `key "a" appears twice`,
		"? [x]\n: 1\n":      "a key must be text",
		"a: 1\n---\nb: 2\n": "more than one document",
		"a: [1, 2\n":        "", // syntax error: any message
		"x: &a [*a]\n":      "",
	} {
		_, err := decode(strings.NewReader(in))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", in, err)
		}
	}
	// An empty file is an empty document, and then required values are missing.
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "warden.yaml"), []byte("# only a comment\n"), 0o600)
	if _, err := Run(Options{Input: filepath.Join(dir, "warden.yaml")}); err == nil || !strings.Contains(err.Error(), "domain") {
		t.Error(err)
	}
	// yes and on are text, as in YAML 1.2.
	if v, err := decode(strings.NewReader("a: yes\nb: on\nc: 12\nd: true\ne: ~\n")); err != nil || v.get("a").text != "yes" || v.get("b").text != "on" ||
		v.get("c").kind != number || v.get("d").kind != boolean || !v.get("d").yes || v.get("e").kind != null {
		t.Errorf("%+v %v", v, err)
	}
	// Anchors work; they are only a shorthand.
	v, err := decode(strings.NewReader("base: &t [echo]\nservers:\n  a:\n    tools:\n      read: *t\n"))
	if err != nil || v.get("servers").get("a").get("tools").get("read").list[0].text != "echo" {
		t.Error(err)
	}
}

// Four levels of ten make about 11,000 values: just over the limit, and harmless if the limit is broken.
func TestAliasesCannotBlowUpAFile(t *testing.T) {
	const file = `a: &a [x, x, x, x, x, x, x, x, x, x]
b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]
c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]
d: [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]
`
	for name, read := range map[string]func(io.Reader) (*value, error){"warden.yaml": decode, "airlock.yaml": decodeLoose} {
		if _, err := read(strings.NewReader(file)); err == nil || !strings.Contains(err.Error(), "aliases repeat too many values") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The limit is for aliases only; a long file without them is fine.
	if _, err := decodeLoose(strings.NewReader("a: [" + strings.Repeat("x, ", maxCopied+1) + "x]")); err != nil {
		t.Error(err)
	}
}
