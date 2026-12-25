package render

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Options says where render reads from and writes to.
type Options struct {
	Input string // warden.yaml
	// Airlock is the user's airlock.yaml in Airlock's own format. It is only read.
	Airlock string
	Hashes  string // clients.json: client -> SHA-256 of its token. A missing file means that no client has a token yet.
	Secret  string // management secret; created if the file is missing
	// SessionKey is the key for Airlock's session ids; created if the file is missing. Empty means session-id-key next to
	// Secret.
	SessionKey string
	Output     string // the generated configuration for Airlock
	// Tools is a file with Airlock's answer to GET /admin/tools, only for the draft of "warden tools".
	Tools string
	// OutputOwner owns Output (the gateway). If set, only the owner can read the file (0400).
	OutputOwner Owner
	// SecretCopy is a second copy of the secret for the app, with an owner of its own.
	SecretCopy      string
	SecretCopyOwner Owner
	// Data is the gateway's data directory (audit log, rules). It is given to DataOwner alone.
	Data      string
	DataOwner Owner
	// Draft: write only a draft to this place, for a check by Airlock, and touch nothing else.
	Draft string
}

// Result says what render did.
type Result struct {
	// Refs are the names from secrets.env that the configuration needs (only with Draft).
	Refs    []string
	Changed bool
	// Missing are clients without a token. They cannot sign in yet.
	Missing []string
	Config  *Config
}

// Run reads everything, builds the configuration and writes it only if it changed.
func Run(o Options) (Result, error) {
	for _, out := range []string{o.Output, o.Draft} {
		if out != "" && samePath(o.Airlock, out) {
			return Result{}, &Error{o.Airlock + " is your own file, write the generated one somewhere else (-output)"}
		}
	}
	c, user, err := readConfig(o)
	if err != nil {
		return Result{}, err
	}
	secret, err := readSecrets(o)
	if err != nil {
		return Result{}, err
	}
	hashes, err := readHashes(o.Hashes)
	if err != nil {
		return Result{}, err
	}
	var missing []string
	for _, name := range c.Clients {
		if hashes[name] == "" {
			missing = append(missing, name)
			hashes[name] = placeholderHash(name, secret.management)
		}
	}
	cfg, err := c.airlockConfig(user, hashes, secret)
	if err != nil {
		return Result{}, err
	}
	text, err := json.MarshalIndent(cfg, "", " ") // JSON is valid YAML
	if err != nil {
		return Result{}, err
	}
	text = append(text, '\n')
	res := Result{Missing: missing, Config: c}
	if o.Draft != "" {
		res.Refs = Refs(text)
		return res, writeAtomic(o.Draft, text, 0o400)
	}
	res.Changed, err = writeAll(o, text, secret.management)
	return res, err
}

// readConfig reads and checks both files of the user. It creates nothing, so wrong input leaves no files behind.
func readConfig(o Options) (*Config, *value, error) {
	doc, err := Load(o.Input)
	if err != nil {
		return nil, nil, err
	}
	c, err := parse(doc)
	if err != nil {
		return nil, nil, err
	}
	user, err := readAirlock(o.Airlock)
	if err != nil {
		return nil, nil, err
	}
	if err := c.readAgents(user); err != nil {
		return nil, nil, err
	}
	if _, err := c.airlockConfig(user, nil, secrets{}); err != nil {
		return nil, nil, err
	}
	c.Notes = append(c.Notes, c.airlockNotes(user)...)
	return c, user, nil
}

func readSecrets(o Options) (secrets, error) {
	management, err := secretAt(o.Secret)
	if err != nil {
		return secrets{}, err
	}
	if o.SessionKey == "" {
		o.SessionKey = filepath.Join(filepath.Dir(o.Secret), "session-id-key")
	}
	sessionKey, err := secretAt(o.SessionKey)
	return secrets{management, sessionKey}, err
}

// writeAll writes the configuration and the copy of the secret, each only if its content changed. It reports whether the
// configuration changed.
func writeAll(o Options, text []byte, secret string) (changed bool, err error) {
	// The audit log contains arguments of calls, so only the gateway may read it.
	if err := claim(o.Data, o.DataOwner); err != nil {
		return false, err
	}
	mode := fs.FileMode(0o600)
	if o.OutputOwner.set() {
		mode = 0o400
	}
	if old, err := os.ReadFile(o.Output); err != nil || !bytes.Equal(old, text) {
		changed = true
		if err := writeOwned(o.Output, text, mode, o.OutputOwner); err != nil {
			return changed, err
		}
	}
	if o.SecretCopy == "" {
		return changed, nil
	}
	if old, err := os.ReadFile(o.SecretCopy); err != nil || string(old) != secret {
		return changed, writeOwned(o.SecretCopy, []byte(secret), 0o400, o.SecretCopyOwner)
	}
	return changed, nil
}

// Load reads warden.yaml.
func Load(input string) (*value, error) { return readWith(input, decode) }

func readWith(name string, decode func(io.Reader) (*value, error)) (*value, error) {
	f, err := os.Open(name)
	if base := filepath.Base(name); errors.Is(err, fs.ErrNotExist) && (base == "warden.yaml" || base == airlockFile) {
		return nil, &Error{fmt.Sprintf("%s is missing: cp %s.example.yaml %s", base, strings.TrimSuffix(base, ".yaml"), base)}
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	v, err := decode(f)
	if err != nil {
		return nil, &Error{fmt.Sprintf("%s: %v", filepath.Base(name), err)}
	}
	if v.kind == null {
		v = &value{kind: mapping, items: map[string]*value{}}
	}
	return v, nil
}

// secretAt reads a secret and creates it if the file is missing. An empty file is an error: an empty secret would protect
// nothing, and replacing the file could cut off a service that already uses another one.
func secretAt(name string) (string, error) {
	raw, err := os.ReadFile(name)
	if err == nil {
		s := string(bytes.TrimSpace(raw))
		if s == "" {
			return "", &Error{name + " is empty; delete it and a new secret is created"}
		}
		return s, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	b := make([]byte, 32)
	rand.Read(b)
	s := hex.EncodeToString(b)
	return s, writeAtomic(name, []byte(s), 0o400)
}

// writeAtomic writes a file next to the target and renames it. A reader sees the old or the new version, never half of
// one.
func writeAtomic(name string, data []byte, mode fs.FileMode) error {
	return writeOwned(name, data, mode, Owner{})
}

// writeOwned is writeAtomic with an owner, set before the file appears under its name.
func writeOwned(name string, data []byte, mode fs.FileMode, owner Owner) error {
	f, err := os.CreateTemp(filepath.Dir(name), "."+filepath.Base(name)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp, mode)
	}
	if err == nil {
		err = own(tmp, owner)
	}
	if err == nil {
		err = os.Rename(tmp, name)
	}
	if err != nil {
		return err
	}
	if d, err := os.Open(filepath.Dir(name)); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}
