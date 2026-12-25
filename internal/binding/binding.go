// Package binding ties a passkey check to exactly one request and level.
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

// ErrUnbindable: the request has no unambiguous form, so it cannot be approved.
var ErrUnbindable = errors.New("binding: request is ambiguous")

const (
	approvalPrefix      = "warden-approval-v1\n"
	resumePrefix        = "warden-resume-v1\n"
	addPasskeyPrefix    = "warden-add-passkey-v1\n"
	unblockPrefix       = "warden-unblock-v1\n"
	removePasskeyPrefix = "warden-remove-passkey-v1\n"
	shownPrefix         = "warden-shown-v1\n"
)

// Digest is SHA-256 over ID, agent, tool, arguments, expiry and level.
func Digest(r airlock.Request, l Level) ([32]byte, error) {
	args, err := canonical(r.Args)
	if err != nil {
		return [32]byte{}, err
	}
	// Without a readable expiry two different times could look the same.
	if r.ExpiresAt.IsZero() {
		return [32]byte{}, fmt.Errorf("%w: expiry missing", ErrUnbindable)
	}
	for _, s := range []string{r.ID, r.AgentID, r.Tool, string(l)} {
		// U+FFFD appears when broken characters are read; different names would then look the same.
		if s == "" || !utf8.ValidString(s) || strings.ContainsRune(s, utf8.RuneError) {
			return [32]byte{}, fmt.Errorf("%w: field empty or unreadable", ErrUnbindable)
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
		return [32]byte{}, fmt.Errorf("%w: cannot be encoded", ErrUnbindable)
	}
	return sha256.Sum256(append([]byte(approvalPrefix), data...)), nil
}

// ShownDigest stands for what the page showed, without a level yet. It also covers texts that Digest leaves
// out, because they influence the decision too.
func ShownDigest(r airlock.Request) ([32]byte, error) {
	// Digest checks that the request is unambiguous; the level is only a fixed placeholder here.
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
		return [32]byte{}, fmt.Errorf("%w: cannot be encoded", ErrUnbindable)
	}
	return sha256.Sum256(append([]byte(shownPrefix), data...)), nil
}

// ResumeDigest stands for "lift the emergency stop" and never equals an approval.
func ResumeDigest() [32]byte { return sha256.Sum256([]byte(resumePrefix)) }

// AddPasskeyDigest stands for "issue a code for another passkey".
func AddPasskeyDigest() [32]byte { return sha256.Sum256([]byte(addPasskeyPrefix)) }

// UnblockDigest stands for "lift this block".
func UnblockDigest(ruleID string) [32]byte {
	return sha256.Sum256([]byte(unblockPrefix + ruleID))
}

// RemovePasskeyDigest stands for "remove this passkey".
func RemovePasskeyDigest(passkeyID string) [32]byte {
	return sha256.Sum256([]byte(removePasskeyPrefix + passkeyID))
}

func Challenge(nonce, d [32]byte) []byte {
	sum := sha256.Sum256(append(nonce[:], d[:]...))
	return sum[:]
}

// canonical sorts keys and keeps numbers as text. Anything the Go parser would silently unify (duplicate keys,
// broken characters) is an error.
func canonical(raw json.RawMessage) ([]byte, error) {
	// json.Valid also limits the depth, otherwise the recursion could overflow the stack.
	if !json.Valid(raw) {
		return nil, fmt.Errorf("%w: not valid JSON", ErrUnbindable)
	}
	if !utf8.Valid(raw) || loneSurrogate(raw) {
		return nil, fmt.Errorf("%w: invalid characters", ErrUnbindable)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	v, err := readValue(dec)
	if err != nil {
		return nil, err
	}
	// Marshal sorts map keys and writes json.Number unchanged.
	return json.Marshal(v)
}

func readValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: not valid JSON", ErrUnbindable)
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
			return nil, fmt.Errorf("%w: duplicate key", ErrUnbindable)
		}
		if obj[key], err = readValue(dec); err != nil {
			return nil, err
		}
	}
	_, err = dec.Token()
	return obj, err
}

// loneSurrogate finds \uD800–\uDFFF without a partner; the parser would always turn them into U+FFFD. raw is
// valid JSON, so a backslash only occurs inside strings.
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
