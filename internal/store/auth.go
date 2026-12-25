package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

// ErrLastPasskey: without a passkey the user could only get back in through the server.
var ErrLastPasskey = errors.New("store: last passkey")

// Session tokens, one-time codes and ceremony cookies are stored only as SHA-256. auth_ceremonies is separate
// from ceremonies because the emergency stop empties and locks that table, and signing in is needed just then.
const migrationAuth = `
CREATE TABLE sessions (
	id         TEXT PRIMARY KEY,
	token_hash BLOB NOT NULL UNIQUE,
	name       TEXT NOT NULL,
	passkey_id BLOB NOT NULL,
	created_at INTEGER NOT NULL,
	used_at    INTEGER NOT NULL,
	expires_at INTEGER NOT NULL
) STRICT;
CREATE TABLE codes (
	hash       BLOB PRIMARY KEY,
	expires_at INTEGER NOT NULL
) STRICT;
CREATE TABLE auth_ceremonies (
	token_hash BLOB PRIMARY KEY,
	kind       TEXT NOT NULL,
	name       TEXT NOT NULL,
	session    TEXT NOT NULL,
	expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX auth_ceremonies_expires ON auth_ceremonies (expires_at);
`

// migrationLogin: sign-in ceremonies now live only sealed in the cookie, otherwise anyone on the network could
// keep the database busy. Only the challenge of a successful sign-in is remembered.
const migrationLogin = `
DELETE FROM auth_ceremonies;
ALTER TABLE auth_ceremonies DROP COLUMN kind;
CREATE TABLE used_challenges (
	hash       BLOB PRIMARY KEY,
	expires_at INTEGER NOT NULL
) STRICT;
`

const (
	// usedEvery saves one write per page view.
	usedEvery = 5 * time.Minute
	// Longer than any ceremony is valid.
	challengeMemory = 10 * time.Minute
)

// AuthCeremony is a running registration.
type AuthCeremony struct {
	Name      string
	Session   webauthn.SessionData
	ExpiresAt time.Time
}

type Session struct {
	ID, Name                     string
	CreatedAt, UsedAt, ExpiresAt time.Time
	// Only Sessions sets HasPush.
	HasPush bool
}

type Passkey struct {
	ID        []byte
	Name      string
	CreatedAt time.Time
	UsedAt    time.Time // zero: never
}

func (s *Store) AddCode(ctx context.Context, hash [32]byte, now, expires time.Time) error {
	if _, err := s.exec(ctx, `DELETE FROM codes WHERE expires_at <= ?`, now.UnixMilli()); err != nil {
		return err
	}
	_, err := s.exec(ctx, `INSERT INTO codes (hash, expires_at) VALUES (?, ?)`, hash[:], expires.UnixMilli())
	return err
}

// StartRegistration uses up the code and creates the ceremony in the same step. ErrNotFound: code unknown, used
// up or expired.
func (s *Store) StartRegistration(ctx context.Context, code, token [32]byte, c AuthCeremony, now time.Time) error {
	// Only read at first: anyone can send wrong codes, and they should not take a write lock.
	if err := s.exists(ctx, `SELECT 1 FROM codes WHERE hash = ? AND expires_at > ?`, code[:], now.UnixMilli()); err != nil {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		n, err := execTx(ctx, tx, `DELETE FROM codes WHERE hash = ? AND expires_at > ?`, code[:], now.UnixMilli())
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrNotFound
		}
		return putAuthCeremony(ctx, tx, token, c, now)
	})
}

func (s *Store) exists(ctx context.Context, q string, args ...any) error {
	var one int
	err := s.db.QueryRowContext(ctx, q, args...).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

func execTx(ctx context.Context, tx *sql.Tx, q string, args ...any) (int64, error) {
	res, err := tx.ExecContext(ctx, q, args...)
	if err != nil {
		return 0, fmt.Errorf("store: %w", err)
	}
	return res.RowsAffected()
}

func putAuthCeremony(ctx context.Context, tx *sql.Tx, token [32]byte, c AuthCeremony, now time.Time) error {
	raw, err := json.Marshal(c.Session)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	if _, err := execTx(ctx, tx, `DELETE FROM auth_ceremonies WHERE expires_at <= ?`, now.UnixMilli()); err != nil {
		return err
	}
	_, err = execTx(ctx, tx, `INSERT INTO auth_ceremonies (token_hash, name, session, expires_at) VALUES (?, ?, ?, ?)`,
		token[:], c.Name, string(raw), c.ExpiresAt.UnixMilli())
	return err
}

// TakeAuthCeremony returns and deletes in one step. ErrNotFound also for expired ones.
func (s *Store) TakeAuthCeremony(ctx context.Context, token [32]byte, now time.Time) (AuthCeremony, error) {
	if err := s.exists(ctx, `SELECT 1 FROM auth_ceremonies WHERE token_hash = ?`, token[:]); err != nil {
		return AuthCeremony{}, err
	}
	var c AuthCeremony
	var raw []byte
	var exp int64
	err := s.db.QueryRowContext(ctx, `DELETE FROM auth_ceremonies WHERE token_hash = ? RETURNING name, session, expires_at`,
		token[:]).Scan(&c.Name, &raw, &exp)
	if errors.Is(err, sql.ErrNoRows) || err == nil && exp <= now.UnixMilli() {
		return AuthCeremony{}, ErrNotFound
	}
	if err != nil {
		return AuthCeremony{}, fmt.Errorf("store: %w", err)
	}
	if err := json.Unmarshal(raw, &c.Session); err != nil {
		return AuthCeremony{}, fmt.Errorf("store: ceremony is damaged: %w", err)
	}
	c.ExpiresAt = time.UnixMilli(exp)
	return c, nil
}

// StartSession writes back the checked passkey and creates the session, both or neither. old is the state
// before the check: if another check has moved the counter since, or the passkey was removed, there is no
// session (ErrNotFound). replace ends the browser's previous session. challenge is the hash of the answered
// challenge and counts only once.
func (s *Store) StartSession(ctx context.Context, old, cred webauthn.Credential, sess Session, token, challenge [32]byte, replace string, now time.Time) error {
	raw, err := json.Marshal(cred)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := execTx(ctx, tx, `DELETE FROM used_challenges WHERE expires_at <= ?`, now.UnixMilli()); err != nil {
			return err
		}
		n, err := execTx(ctx, tx, `INSERT INTO used_challenges (hash, expires_at) VALUES (?, ?) ON CONFLICT DO NOTHING`,
			challenge[:], now.Add(challengeMemory).UnixMilli())
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrNotFound
		}
		var stored []byte
		err = tx.QueryRowContext(ctx, `SELECT credential FROM passkeys WHERE id = ?`, cred.ID).Scan(&stored)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		var cur webauthn.Credential
		if err := json.Unmarshal(stored, &cur); err != nil {
			return fmt.Errorf("store: passkey not readable: %w", err)
		}
		if cur.Authenticator.SignCount != old.Authenticator.SignCount {
			return ErrNotFound
		}
		if _, err := execTx(ctx, tx, `UPDATE passkeys SET credential = ?, used_at = ? WHERE id = ?`, string(raw), now.UnixMilli(), cred.ID); err != nil {
			return err
		}
		if _, err := execTx(ctx, tx, `DELETE FROM sessions WHERE id = ? OR expires_at <= ?`, replace, now.UnixMilli()); err != nil {
			return err
		}
		_, err = execTx(ctx, tx, `INSERT INTO sessions (id, token_hash, name, passkey_id, created_at, used_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			sess.ID, token[:], sess.Name, cred.ID, now.UnixMilli(), now.UnixMilli(), sess.ExpiresAt.UnixMilli())
		return err
	})
}

// SessionByToken returns only valid sessions, otherwise ErrNotFound.
func (s *Store) SessionByToken(ctx context.Context, token [32]byte, now time.Time) (Session, error) {
	var x Session
	var created, used, exp int64
	err := s.db.QueryRowContext(ctx, `SELECT id, name, created_at, used_at, expires_at FROM sessions WHERE token_hash = ? AND expires_at > ?`,
		token[:], now.UnixMilli()).Scan(&x.ID, &x.Name, &created, &used, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrNotFound
	}
	if err != nil {
		return Session{}, fmt.Errorf("store: %w", err)
	}
	if now.UnixMilli()-used >= usedEvery.Milliseconds() {
		if _, err := s.exec(ctx, `UPDATE sessions SET used_at = ? WHERE id = ?`, now.UnixMilli(), x.ID); err != nil {
			return Session{}, err
		}
		used = now.UnixMilli()
	}
	x.CreatedAt, x.UsedAt, x.ExpiresAt = time.UnixMilli(created), time.UnixMilli(used), time.UnixMilli(exp)
	return x, nil
}

func (s *Store) Sessions(ctx context.Context, now time.Time) ([]Session, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, created_at, used_at, expires_at, EXISTS (SELECT 1 FROM push_subs WHERE session_id = sessions.id)
		FROM sessions WHERE expires_at > ? ORDER BY created_at DESC, id`, now.UnixMilli())
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	defer rows.Close()
	var out []Session
	for rows.Next() {
		var x Session
		var created, used, exp int64
		if err := rows.Scan(&x.ID, &x.Name, &created, &used, &exp, &x.HasPush); err != nil {
			return nil, fmt.Errorf("store: %w", err)
		}
		x.CreatedAt, x.UsedAt, x.ExpiresAt = time.UnixMilli(created), time.UnixMilli(used), time.UnixMilli(exp)
		out = append(out, x)
	}
	return out, rows.Err()
}

// EndSession also removes the push subscription, through the trigger.
func (s *Store) EndSession(ctx context.Context, id string) error {
	n, err := s.exec(ctx, `DELETE FROM sessions WHERE id = ?`, id)
	if err == nil && n != 1 {
		return ErrNotFound
	}
	return err
}

func (s *Store) Passkeys(ctx context.Context) ([]Passkey, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, created_at, used_at FROM passkeys ORDER BY created_at, id`)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	defer rows.Close()
	var out []Passkey
	for rows.Next() {
		var p Passkey
		var created int64
		var used sql.NullInt64
		if err := rows.Scan(&p.ID, &p.Name, &created, &used); err != nil {
			return nil, fmt.Errorf("store: %w", err)
		}
		p.CreatedAt = time.UnixMilli(created)
		if used.Valid {
			p.UsedAt = time.UnixMilli(used.Int64)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// RemovePasskey also ends all sessions opened with it except keep, and returns their IDs.
func (s *Store) RemovePasskey(ctx context.Context, id []byte, keep string) ([]string, error) {
	var ended []string
	err := s.tx(ctx, func(tx *sql.Tx) error {
		n, err := execTx(ctx, tx, `DELETE FROM passkeys WHERE id = ?`, id)
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrNotFound
		}
		var left int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM passkeys`).Scan(&left); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if left == 0 {
			return ErrLastPasskey
		}
		rows, err := tx.QueryContext(ctx, `DELETE FROM sessions WHERE passkey_id = ? AND id <> ? RETURNING id`, id, keep)
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				return fmt.Errorf("store: %w", err)
			}
			ended = append(ended, s)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return ended, nil
}
