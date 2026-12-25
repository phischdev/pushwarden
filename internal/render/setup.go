package render

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"sort"
)

// Owner says who should own a file. The zero value changes nothing: the file stays with whoever runs render.
type Owner struct {
	UID, GID int
	Set      bool
}

func (o Owner) set() bool { return o.Set }

// Env returns the variables docker compose needs.
func Env(input string) (string, error) {
	doc, err := Load(input)
	if err != nil {
		return "", err
	}
	c, err := parse(doc)
	if err != nil {
		return "", err
	}
	profiles := ""
	if c.HTTPS == "caddy" {
		profiles = "caddy"
	}
	return fmt.Sprintf("# Written by ./warden apply, do not edit. Source: warden.yaml\nWARDEN_DOMAIN=%s\nWARDEN_ORIGIN=%s\nCOMPOSE_PROFILES=%s\n", c.Domain, c.Origin(), profiles), nil
}

// Token creates a new token for a client (an agent from airlock.yaml) and returns it once. Only its SHA-256 is stored.
// The old token works until the next render.
func Token(airlock, hashes, client string) (string, error) {
	user, err := readAirlock(airlock)
	if err != nil {
		return "", err
	}
	c := &Config{}
	if err := c.readAgents(user); err != nil {
		return "", err
	}
	if !slices.Contains(c.Clients, client) {
		return "", &Error{fmt.Sprintf("agents: no agent %q in airlock.yaml", client)}
	}
	all, err := readHashes(hashes)
	if err != nil {
		return "", err
	}
	b := make([]byte, 32)
	rand.Read(b)
	value := base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(value))
	all[client] = hex.EncodeToString(sum[:])
	raw, err := json.Marshal(all)
	if err != nil {
		return "", err
	}
	return value, writeAtomic(hashes, raw, 0o400)
}

func readHashes(name string) (map[string]string, error) {
	out := map[string]string{}
	raw, err := os.ReadFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return out, nil
}

// refsRE matches ${NAME} the way Airlock replaces it: any valid variable name, upper or lower case.
var refsRE = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// Refs returns the names from secrets.env that a configuration needs. Placeholders for them are enough for a check.
func Refs(text []byte) []string {
	seen := map[string]bool{}
	for _, m := range refsRE.FindAllSubmatch(text, -1) {
		seen[string(m[1])] = true
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// own gives a file to its owner. Only needed when render runs as root and writes for other containers.
func own(name string, o Owner) error {
	if !o.set() {
		return nil
	}
	return os.Chown(name, o.UID, o.GID)
}

// claim hands a directory that Docker created as root to the service that uses it, readable by nobody else.
func claim(dir string, o Owner) error {
	if !o.set() || dir == "" {
		return nil
	}
	st, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if uid, ok := fileUID(st); ok && uid == o.UID {
		return nil
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	return os.Chown(dir, o.UID, o.GID)
}
