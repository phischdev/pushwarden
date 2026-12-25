package decide

import (
	"os"
	"path/filepath"
	"testing"
)

func harmlessFile(t *testing.T, s string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "harmless")
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestHarmlessRejectsGlobsAndLogin(t *testing.T) {
	for _, s := range []string{
		"fire/*", "fire/key\n*\n", "fire/key?", "fire/[ab]", "fire/{a,b}",
		"login/github", "  login/x", "Login/x", "login/",
		"fire/key # comment after it", "a b", "fire/\u200bkey", "\ufefffire/key",
	} {
		if _, err := LoadConfig("", harmlessFile(t, s)); err == nil {
			t.Errorf("%q: the start must fail", s)
		}
	}
}

func TestLoadConfig(t *testing.T) {
	c, err := LoadConfig("", "")
	if err != nil || c.CallGrants || len(c.Harmless) != 0 {
		t.Errorf("default: %+v %v", c, err)
	}
	c, err = LoadConfig("true", harmlessFile(t, "# remote control\n\n fire/key \r\nfire/tap\n  # end"))
	if err != nil || !c.CallGrants || len(c.Harmless) != 2 || !c.harmless("fire/key") || !c.harmless("fire/tap") {
		t.Errorf("%+v %v", c, err)
	}
	if c, err := LoadConfig("false", ""); err != nil || c.CallGrants {
		t.Error("false", err)
	}
	for _, s := range []string{"1", "TRUE", "yes", " true"} {
		if _, err := LoadConfig(s, ""); err == nil {
			t.Errorf("%q must fail", s)
		}
	}
	if _, err := LoadConfig("", filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("a file that is set but missing must fail")
	}
	if (Config{Harmless: map[string]struct{}{"login/x": {}}}).harmless("login/x") {
		t.Error("login/ is never harmless, not even without LoadConfig")
	}
}
