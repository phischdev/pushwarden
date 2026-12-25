package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

// User is the only user and implements webauthn.User. The name only shows up in the password manager. Existing
// passkeys depend on the ID; it must never change.
type User struct {
	ID       []byte
	Passkeys []webauthn.Credential
}

func (u User) WebAuthnID() []byte { return u.ID }

func (u User) WebAuthnName() string { return "owner" }

func (u User) WebAuthnDisplayName() string { return "Warden owner" }

func (u User) WebAuthnCredentials() []webauthn.Credential { return u.Passkeys }

func (s *Store) User(ctx context.Context) (User, error) {
	var u User
	if err := s.db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = 'user_id'`).Scan(&u.ID); err != nil {
		return User{}, fmt.Errorf("store: %w", err)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT credential FROM passkeys ORDER BY created_at, id`)
	if err != nil {
		return User{}, fmt.Errorf("store: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		var c webauthn.Credential
		if err := rows.Scan(&raw); err != nil {
			return User{}, fmt.Errorf("store: %w", err)
		}
		if err := json.Unmarshal(raw, &c); err != nil {
			return User{}, fmt.Errorf("store: passkey not readable: %w", err)
		}
		u.Passkeys = append(u.Passkeys, c)
	}
	if err := rows.Err(); err != nil {
		return User{}, fmt.Errorf("store: %w", err)
	}
	return u, nil
}

func (s *Store) AddPasskey(ctx context.Context, name string, c webauthn.Credential, now time.Time) error {
	raw, err := json.Marshal(c)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	_, err = s.exec(ctx, `INSERT INTO passkeys (id, name, credential, created_at) VALUES (?, ?, ?, ?)`,
		c.ID, name, string(raw), now.UnixMilli())
	return err
}

// UpdatePasskey writes back the counter and flags after a successful check.
func (s *Store) UpdatePasskey(ctx context.Context, c webauthn.Credential, now time.Time) error {
	raw, err := json.Marshal(c)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	n, err := s.exec(ctx, `UPDATE passkeys SET credential = ?, used_at = ? WHERE id = ?`, string(raw), now.UnixMilli(), c.ID)
	if err == nil && n != 1 {
		return ErrNotFound
	}
	return err
}
