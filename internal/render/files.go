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

// Options: woher render liest und wohin es schreibt.
type Options struct {
	Input string // warden.yaml
	// Airlock: airlock.yaml des Nutzers, Airlocks eigenes Format, vor allem die Provider. Wird nur gelesen.
	Airlock string
	Hashes  string // clients.json: Client -> SHA-256 seines Tokens. Fehlt eine Datei, hat noch kein Client einen Token.
	Secret  string // Management-Geheimnis; wird angelegt, wenn es fehlt
	// SessionKey: Schlüssel für Airlocks Session-IDs; wird angelegt, wenn er fehlt. Leer heißt: session-id-key neben Secret.
	SessionKey string
	Output     string // die erzeugte Konfiguration für Airlock
	// Tools: Airlocks Antwort auf GET /admin/tools als Datei, nur für den Entwurf von „warden tools“.
	Tools string
	// OutputOwner: Besitzer von airlock.yaml (der Gateway). Gesetzt heißt: nur lesbar für ihn (0400).
	OutputOwner Owner
	// SecretCopy: das Geheimnis noch einmal für die App, mit eigenem Besitzer.
	SecretCopy      string
	SecretCopyOwner Owner
	// Data: Datenverzeichnis des Gateways (Audit-Log, Regeln). Bekommt DataOwner, nur für ihn.
	Data      string
	DataOwner Owner
	// Draft: nur einen Entwurf hierhin schreiben, zum Prüfen mit Airlock. Sonst wird nichts angefasst.
	Draft string
}

// Result: was render getan hat. Missing: Clients ohne Token, sie können sich noch nicht anmelden.
type Result struct {
	// Refs: Namen aus secrets.env, die die Konfiguration braucht (nur bei Draft).
	Refs    []string
	Changed bool
	Missing []string
	Config  *Config
}

// Run liest alles ein, rechnet und schreibt airlock.yaml nur, wenn sich etwas ändert, und dann atomar.
func Run(o Options) (Result, error) {
	for _, out := range []string{o.Output, o.Draft} {
		if out != "" && samePath(o.Airlock, out) {
			return Result{}, &Error{o.Airlock + " is your own file, write the generated one somewhere else (-output)"}
		}
	}
	doc, err := Load(o.Input)
	if err != nil {
		return Result{}, err
	}
	c, err := parse(doc)
	if err != nil {
		return Result{}, err
	}
	user, err := readAirlock(o.Airlock)
	if err != nil {
		return Result{}, err
	}
	if err := c.readAgents(user); err != nil {
		return Result{}, err
	}
	// Erst prüfen, dann Dateien anlegen.
	if _, err := c.airlockConfig(user, nil, secrets{}); err != nil {
		return Result{}, err
	}
	c.Notes = append(c.Notes, c.airlockNotes(user)...)
	secret, err := secretAt(o.Secret)
	if err != nil {
		return Result{}, err
	}
	if o.SessionKey == "" {
		o.SessionKey = filepath.Join(filepath.Dir(o.Secret), "session-id-key")
	}
	sessionKey, err := secretAt(o.SessionKey)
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
			hashes[name] = placeholderHash(name, secret)
		}
	}
	cfg, err := c.airlockConfig(user, hashes, secrets{secret, sessionKey})
	if err != nil {
		return Result{}, err
	}
	text, err := json.MarshalIndent(cfg, "", " ") // JSON ist gültiges YAML
	if err != nil {
		return Result{}, err
	}
	text = append(text, '\n')
	res := Result{Missing: missing, Config: c}
	if o.Draft != "" {
		res.Refs = Refs(text)
		return res, writeAtomic(o.Draft, text, 0o400)
	}
	// Das Audit-Log enthält Argumente: nur für den Gateway.
	if err := claim(o.Data, o.DataOwner); err != nil {
		return res, err
	}
	mode := fs.FileMode(0o600)
	if o.OutputOwner.set() {
		mode = 0o400
	}
	if old, err := os.ReadFile(o.Output); err != nil || !bytes.Equal(old, text) {
		res.Changed = true
		if err := writeOwned(o.Output, text, mode, o.OutputOwner); err != nil {
			return res, err
		}
	}
	if o.SecretCopy != "" {
		if old, err := os.ReadFile(o.SecretCopy); err != nil || string(old) != secret {
			if err := writeOwned(o.SecretCopy, []byte(secret), 0o400, o.SecretCopyOwner); err != nil {
				return res, err
			}
		}
	}
	return res, nil
}

// Load liest warden.yaml. Dienste, Ebenen und Agenten stehen in airlock.yaml; warden.d gibt es nicht mehr.
func Load(input string) (*value, error) { return readFile(input) }

func readFile(name string) (*value, error) { return readWith(name, decode) }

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

func secretAt(name string) (string, error) {
	raw, err := os.ReadFile(name)
	if err == nil {
		return string(bytes.TrimSpace(raw)), nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	b := make([]byte, 32)
	rand.Read(b)
	s := hex.EncodeToString(b)
	return s, writeAtomic(name, []byte(s), 0o400)
}

// writeAtomic: erst eine Datei daneben vollständig schreiben, dann umbenennen. Wer mitliest, sieht die alte oder die
// neue Fassung, nie eine halbe.
func writeAtomic(name string, data []byte, mode fs.FileMode) error {
	return writeOwned(name, data, mode, Owner{})
}

// writeOwned: wie writeAtomic, und die Zwischendatei bekommt ihren Besitzer, bevor sie sichtbar wird.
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
