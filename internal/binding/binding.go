// Package binding bindet eine Passkey-Prüfung an genau eine Anfrage und Stufe.
package binding

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/phischdev/pushwarden/internal/airlock"
)

type Level string

const (
	Once    Level = "once"
	Session Level = "session"
	For15m  Level = "15m"
	Tool15m Level = "tool15m"
)

// ErrUnbindable: Die Anfrage lässt sich nicht eindeutig abbilden und ist darum nicht freigebbar.
var ErrUnbindable = errors.New("binding: Anfrage nicht eindeutig")

const (
	approvalPrefix   = "warden-approval-v1\n"
	resumePrefix     = "warden-resume-v1\n"
	addPasskeyPrefix = "warden-add-passkey-v1\n"
	unblockPrefix    = "warden-unblock-v1\n"
	shownPrefix      = "warden-shown-v1\n"
)

// Digest ist SHA-256 über ID, Agent, Werkzeug, Argumente, Ablauf und Stufe.
func Digest(r airlock.Request, l Level) ([32]byte, error) {
	args, err := canonical(r.Args)
	if err != nil {
		return [32]byte{}, err
	}
	// Ohne lesbaren Ablauf könnten sich zwei verschiedene Zeitangaben gleichen.
	if r.ExpiresAt.IsZero() {
		return [32]byte{}, fmt.Errorf("%w: Ablauf fehlt", ErrUnbindable)
	}
	for _, s := range []string{r.ID, r.AgentID, r.Tool, string(l)} {
		// U+FFFD entsteht beim Einlesen aus kaputten Zeichen; verschiedene Namen sähen dann gleich aus.
		if s == "" || !utf8.ValidString(s) || strings.ContainsRune(s, utf8.RuneError) {
			return [32]byte{}, fmt.Errorf("%w: Feld leer oder unlesbar", ErrUnbindable)
		}
	}
	data, err := json.Marshal(struct {
		Agent   string          `json:"agent"`
		Args    json.RawMessage `json:"args"`
		Expires string          `json:"expires"`
		ID      string          `json:"id"`
		Level   Level           `json:"level"`
		Tool    string          `json:"tool"`
	}{r.AgentID, args, r.ExpiresAt.UTC().Format(time.RFC3339Nano), r.ID, l, r.Tool})
	if err != nil {
		return [32]byte{}, fmt.Errorf("%w: nicht kodierbar", ErrUnbindable)
	}
	return sha256.Sum256(append([]byte(approvalPrefix), data...)), nil
}

// ShownDigest steht für das, was die Seite angezeigt hat, noch ohne Stufe. Er umfasst auch Texte, die
// Digest auslässt, denn auch sie beeinflussen die Entscheidung.
func ShownDigest(r airlock.Request) ([32]byte, error) {
	// Digest prüft die Eindeutigkeit; die Stufe ist hier nur ein fester Platzhalter.
	d, err := Digest(r, "shown")
	if err != nil {
		return [32]byte{}, err
	}
	data, err := json.Marshal(struct {
		Digest                               [32]byte
		Kind, Reason, Note, EscalationReason string
		Escalated                            bool
	}{d, r.Kind, r.Reason, r.Note, r.EscalationReason, r.Escalated})
	if err != nil {
		return [32]byte{}, fmt.Errorf("%w: nicht kodierbar", ErrUnbindable)
	}
	return sha256.Sum256(append([]byte(shownPrefix), data...)), nil
}

// ResumeDigest steht für „Notfall-Aus aufheben“ und fällt nie mit einer Freigabe zusammen.
func ResumeDigest() [32]byte { return sha256.Sum256([]byte(resumePrefix)) }

// AddPasskeyDigest steht für „Code für einen weiteren Passkey ausgeben“.
func AddPasskeyDigest() [32]byte { return sha256.Sum256([]byte(addPasskeyPrefix)) }

// UnblockDigest steht für „diese Sperre aufheben“.
func UnblockDigest(ruleID string) [32]byte {
	return sha256.Sum256([]byte(unblockPrefix + ruleID))
}

func Challenge(nonce, d [32]byte) []byte {
	sum := sha256.Sum256(append(nonce[:], d[:]...))
	return sum[:]
}

// SameArgs vergleicht kanonisch; nicht eindeutige Argumente gleichen nichts.
func SameArgs(a, b json.RawMessage) bool {
	ca, err := canonical(a)
	if err != nil {
		return false
	}
	cb, err := canonical(b)
	return err == nil && bytes.Equal(ca, cb)
}

// canonical sortiert Schlüssel und behält Zahlen als Text. Alles, was der Go-Parser still
// vereinheitlichen würde (doppelte Schlüssel, kaputte Zeichen), ist ein Fehler.
func canonical(raw json.RawMessage) ([]byte, error) {
	// json.Valid begrenzt auch die Tiefe, sonst könnte die Rekursion den Stack sprengen.
	if !json.Valid(raw) {
		return nil, fmt.Errorf("%w: kein gültiges JSON", ErrUnbindable)
	}
	if !utf8.Valid(raw) || loneSurrogate(raw) {
		return nil, fmt.Errorf("%w: ungültige Zeichen", ErrUnbindable)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	v, err := readValue(dec)
	if err != nil {
		return nil, err
	}
	// Marshal sortiert die Schlüssel von Maps und schreibt json.Number unverändert.
	return json.Marshal(v)
}

func readValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: kein gültiges JSON", ErrUnbindable)
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	if delim == '[' {
		list := []any{}
		for dec.More() {
			v, err := readValue(dec)
			if err != nil {
				return nil, err
			}
			list = append(list, v)
		}
		_, err = dec.Token()
		return list, err
	}
	obj := map[string]any{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, _ := tok.(string)
		if _, dup := obj[key]; dup {
			return nil, fmt.Errorf("%w: doppelter Schlüssel", ErrUnbindable)
		}
		if obj[key], err = readValue(dec); err != nil {
			return nil, err
		}
	}
	_, err = dec.Token()
	return obj, err
}

// loneSurrogate findet \uD800–\uDFFF ohne Partner; der Parser machte daraus immer U+FFFD.
// raw ist gültiges JSON, ein Backslash steht also nur in Zeichenketten.
func loneSurrogate(raw []byte) bool {
	unit := func(i int) (uint64, bool) {
		if i+6 > len(raw) || raw[i] != '\\' || raw[i+1] != 'u' {
			return 0, false
		}
		v, err := strconv.ParseUint(string(raw[i+2:i+6]), 16, 16)
		return v, err == nil
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		v, ok := unit(i)
		switch {
		case !ok:
			i++
		case v >= 0xD800 && v < 0xDC00:
			if lo, ok := unit(i + 6); !ok || lo < 0xDC00 || lo > 0xDFFF {
				return true
			}
			i += 11
		case v >= 0xDC00 && v <= 0xDFFF:
			return true
		default:
			i += 5
		}
	}
	return false
}
