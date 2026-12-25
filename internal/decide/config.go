package decide

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode"

	"github.com/phischdev/pushwarden/internal/airlock"
)

// Config wird einmal beim Start geladen und danach nicht verändert.
type Config struct {
	// CallGrants erlaubt "session" und "15m"; Airlock 0.4.1 kann den Umfang "call" noch nicht.
	CallGrants bool
	// Rules: Regel-Stufen aus drei Achsen (Für, Was, Dauer; freigeben und sperren). Braucht Airlock mit den
	// Warden-Patches grant-this-call und deny-grants, deshalb abschaltbar (WARDEN_RULES).
	Rules bool
	// Harmless: exakte Werkzeugnamen, für die "tool15m" erlaubt ist.
	Harmless map[string]struct{}
	// Now ist nur für Tests; leer heißt time.Now.
	Now func() time.Time
}

// LoadConfig prüft die Werte von WARDEN_CALL_GRANTS und WARDEN_HARMLESS_FILE (leer = nicht gesetzt).
// Jeder Fehler muss den Start abbrechen.
func LoadConfig(callGrants, harmlessFile string) (Config, error) {
	var c Config
	switch callGrants {
	case "", "false":
	case "true":
		c.CallGrants = true
	default:
		return Config{}, fmt.Errorf("WARDEN_CALL_GRANTS: nur true oder false, nicht %q", callGrants)
	}
	if harmlessFile == "" {
		return c, nil
	}
	f, err := os.Open(harmlessFile)
	if err != nil {
		return Config{}, fmt.Errorf("WARDEN_HARMLESS_FILE: %w", err)
	}
	defer f.Close()
	if c.Harmless, err = parseHarmless(f); err != nil {
		return Config{}, fmt.Errorf("WARDEN_HARMLESS_FILE: %w", err)
	}
	return c, nil
}

// ParseSwitch liest einen Schalter wie WARDEN_RULES: leer oder "false" heißt aus, "true" an, sonst Fehler.
func ParseSwitch(name, v string) (bool, error) {
	switch v {
	case "", "false":
		return false, nil
	case "true":
		return true, nil
	}
	return false, fmt.Errorf("%s: nur true oder false, nicht %q", name, v)
}

func parseHarmless(r io.Reader) (map[string]struct{}, error) {
	out := map[string]struct{}{}
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		name := strings.TrimSpace(sc.Text())
		if name == "" || strings.HasPrefix(name, "#") {
			continue
		}
		if strings.ContainsAny(name, "*?[]{}") {
			return nil, fmt.Errorf("Zeile %d: Muster sind nicht erlaubt: %q", n, name)
		}
		// Auch unsichtbare Zeichen: Der Eintrag sähe richtig aus und träfe trotzdem nie oder falsch.
		if strings.ContainsFunc(name, func(r rune) bool { return unicode.IsSpace(r) || !unicode.IsPrint(r) }) {
			return nil, fmt.Errorf("Zeile %d: nur ein Werkzeugname je Zeile: %q", n, name)
		}
		if airlock.IsLogin(name) {
			return nil, fmt.Errorf("Zeile %d: Logins sind nie harmlos: %q", n, name)
		}
		out[name] = struct{}{}
	}
	return out, sc.Err()
}

func (c Config) harmless(tool string) bool {
	_, ok := c.Harmless[tool]
	return ok && !airlock.IsLogin(tool)
}
