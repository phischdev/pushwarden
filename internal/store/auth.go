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

// ErrLastPasskey: Ohne Passkey käme der Nutzer nur noch über den Server wieder hinein.
var ErrLastPasskey = errors.New("store: letzter Passkey")

// Sitzungstoken, Einmal-Codes und Zeremonie-Cookies stehen nur als SHA-256 in der Datenbank.
// auth_ceremonies ist von ceremonies getrennt, weil das Notfall-Aus jene leert und sperrt,
// die Anmeldung aber gerade dann gebraucht wird.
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

// migrationLogin: Login-Zeremonien stehen nur noch versiegelt im Cookie, sonst könnte jeder im Netz
// die Datenbank beschäftigen. Gemerkt wird allein die Challenge eines gelungenen Logins.
const migrationLogin = `
DELETE FROM auth_ceremonies;
ALTER TABLE auth_ceremonies DROP COLUMN kind;
CREATE TABLE used_challenges (
	hash       BLOB PRIMARY KEY,
	expires_at INTEGER NOT NULL
) STRICT;
`

const (
	// usedEvery spart einen Schreibvorgang je Seitenaufruf.
	usedEvery = 5 * time.Minute
	// Länger als jede Zeremonie gilt.
	challengeMemory = 10 * time.Minute
)

// AuthCeremony ist eine laufende Registrierung.
type AuthCeremony struct {
	Name      string
	Session   webauthn.SessionData
	ExpiresAt time.Time
}

type Session struct {
	ID, Name                     string
	CreatedAt, UsedAt, ExpiresAt time.Time
	// HasPush füllt nur Sessions.
	HasPush bool
}

type Passkey struct {
	ID        []byte
	Name      string
	CreatedAt time.Time
	UsedAt    time.Time // Nullzeit: nie
}

func (s *Store) AddCode(ctx context.Context, hash [32]byte, now, expires time.Time) error {
	if _, err := s.exec(ctx, `DELETE FROM codes WHERE expires_at <= ?`, now.UnixMilli()); err != nil {
		return err
	}
	_, err := s.exec(ctx, `INSERT INTO codes (hash, expires_at) VALUES (?, ?)`, hash[:], expires.UnixMilli())
	return err
}

// StartRegistration verbraucht den Code und legt im selben Schritt die Zeremonie an.
// ErrNotFound: Code unbekannt, verbraucht oder abgelaufen.
func (s *Store) StartRegistration(ctx context.Context, code, token [32]byte, c AuthCeremony, now time.Time) error {
	// Erst nur lesen: Falsche Codes kann jeder schicken, sie sollen keine Schreibsperre holen.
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

// TakeAuthCeremony liefert und löscht in einem Schritt. ErrNotFound auch bei abgelaufenen.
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
		return AuthCeremony{}, fmt.Errorf("store: Zeremonie beschädigt: %w", err)
	}
	c.ExpiresAt = time.UnixMilli(exp)
	return c, nil
}

// StartSession schreibt den geprüften Passkey zurück und legt die Sitzung an, beides oder nichts.
// old ist der Stand vor der Prüfung: Hat inzwischen eine andere Prüfung den Zähler bewegt oder
// wurde der Passkey entfernt, gibt es keine Sitzung (ErrNotFound). replace beendet die bisherige
// Sitzung desselben Browsers. challenge ist der Hash der beantworteten Challenge und gilt nur einmal.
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
			return fmt.Errorf("store: Passkey nicht lesbar: %w", err)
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

// SessionByToken liefert nur gültige Sitzungen, sonst ErrNotFound.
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

// EndSession entfernt über den Trigger auch die Push-Anmeldung.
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

// RemovePasskey beendet auch alle damit geöffneten Sitzungen außer keep und nennt deren IDs.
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
