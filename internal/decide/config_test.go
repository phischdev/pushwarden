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
		"fire/key # Kommentar dahinter", "a b", "fire/\u200bkey", "\ufefffire/key",
	} {
		if _, err := LoadConfig("", harmlessFile(t, s)); err == nil {
			t.Errorf("%q: Start muss abbrechen", s)
		}
	}
}

func TestLoadConfig(t *testing.T) {
	c, err := LoadConfig("", "")
	if err != nil || c.CallGrants || len(c.Harmless) != 0 {
		t.Errorf("Standard: %+v %v", c, err)
	}
	c, err = LoadConfig("true", harmlessFile(t, "# Fernbedienung\n\n fire/key \r\nfire/tap\n  # Ende"))
	if err != nil || !c.CallGrants || len(c.Harmless) != 2 || !c.harmless("fire/key") || !c.harmless("fire/tap") {
		t.Errorf("%+v %v", c, err)
	}
	if c, err := LoadConfig("false", ""); err != nil || c.CallGrants {
		t.Error("false", err)
	}
	for _, s := range []string{"1", "TRUE", "ja", " true"} {
		if _, err := LoadConfig(s, ""); err == nil {
			t.Errorf("%q muss abbrechen", s)
		}
	}
	if _, err := LoadConfig("", filepath.Join(t.TempDir(), "fehlt")); err == nil {
		t.Error("gesetzte, aber fehlende Datei muss abbrechen")
	}
	if (Config{Harmless: map[string]struct{}{"login/x": {}}}).harmless("login/x") {
		t.Error("login/ ist nie harmlos, auch nicht an LoadConfig vorbei")
	}
}
