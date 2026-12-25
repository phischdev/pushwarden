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

// Config is loaded once at the start and does not change afterwards.
type Config struct {
	// CallGrants allows "session" and "15m"; Airlock 0.4.1 does not know the scope "call" yet.
	CallGrants bool
	// Rules: rule levels with three axes (who, what, how long; allow and block). Needs Airlock with the Warden
	// patches grant-this-call and deny-grants, so it can be switched off (WARDEN_RULES).
	Rules bool
	// Harmless: exact tool names that may use "tool15m".
	Harmless map[string]struct{}
	// Now is only for tests; empty means time.Now.
	Now func() time.Time
}

// LoadConfig checks the values of WARDEN_CALL_GRANTS and WARDEN_HARMLESS_FILE (empty = not set). Every error
// must stop the start.
func LoadConfig(callGrants, harmlessFile string) (Config, error) {
	var c Config
	switch callGrants {
	case "", "false":
	case "true":
		c.CallGrants = true
	default:
		return Config{}, fmt.Errorf("WARDEN_CALL_GRANTS: only true or false, not %q", callGrants)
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

// ParseSwitch reads a switch such as WARDEN_RULES: empty or "false" is off, "true" is on, anything else is an
// error.
func ParseSwitch(name, v string) (bool, error) {
	switch v {
	case "", "false":
		return false, nil
	case "true":
		return true, nil
	}
	return false, fmt.Errorf("%s: only true or false, not %q", name, v)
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
			return nil, fmt.Errorf("line %d: patterns are not allowed: %q", n, name)
		}
		// Invisible characters too: the entry would look right and still never match, or match the wrong tool.
		if strings.ContainsFunc(name, func(r rune) bool { return unicode.IsSpace(r) || !unicode.IsPrint(r) }) {
			return nil, fmt.Errorf("line %d: only one tool name per line: %q", n, name)
		}
		if airlock.IsLogin(name) {
			return nil, fmt.Errorf("line %d: logins are never harmless: %q", n, name)
		}
		out[name] = struct{}{}
	}
	return out, sc.Err()
}

func (c Config) harmless(tool string) bool {
	_, ok := c.Harmless[tool]
	return ok && !airlock.IsLogin(tool)
}
