package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

type Kind string

const (
	KindApprove Kind = "approve"
	KindResume  Kind = "resume"
	// KindAddPasskey: a code for another passkey; like an approval, only without an emergency stop.
	KindAddPasskey Kind = "add-passkey"
	// KindUnblock: lift a block, also only without an emergency stop.
	KindUnblock       Kind = "unblock"
	KindRemovePasskey Kind = "remove-passkey"
)

// DuringHalt: removing a passkey only takes rights away. Someone who lost a device triggers the emergency stop first and
// must not have to lift it to remove the lost key.
func (k Kind) DuringHalt() bool { return k == KindRemovePasskey }

type Ceremony struct {
	SessionID string
	Kind      Kind
	RequestID string // request for KindApprove, rule for KindUnblock, passkey for KindRemovePasskey
	Nonce     [32]byte
	Challenge []byte
	Digest    [32]byte
	Level     string
	ExpiresAt time.Time
}

// PutCeremony replaces an earlier ceremony of the same session, kind and request. It checks the emergency stop
// in the same statement, otherwise a ceremony could stay valid across a stop.
func (s *Store) PutCeremony(ctx context.Context, c Ceremony, now time.Time) error {
	if _, err := s.exec(ctx, `DELETE FROM ceremonies WHERE expires_at <= ?`, now.UnixMilli()); err != nil {
		return err
	}
	n, err := s.exec(ctx, `
		INSERT OR REPLACE INTO ceremonies (session_id, kind, request_id, nonce, challenge, digest, level, expires_at)
		SELECT ?, ?, ?, ?, ?, ?, ?, ? WHERE ? OR (SELECT value FROM meta WHERE key = 'halted') = ?`,
		c.SessionID, c.Kind, c.RequestID, c.Nonce[:], c.Challenge, c.Digest[:], c.Level, c.ExpiresAt.UnixMilli(),
		c.Kind.DuringHalt(), haltValue(c.Kind == KindResume))
	if err == nil && n != 1 {
		return ErrHaltState
	}
	return err
}

// TakeCeremony returns and deletes in one step, so at most once. The caller checks the expiry.
func (s *Store) TakeCeremony(ctx context.Context, sessionID string, k Kind, requestID string) (Ceremony, error) {
	c := Ceremony{SessionID: sessionID, Kind: k, RequestID: requestID}
	var nonce, digest []byte
	var exp int64
	err := s.db.QueryRowContext(ctx, `
		DELETE FROM ceremonies WHERE session_id = ? AND kind = ? AND request_id = ?
		RETURNING nonce, challenge, digest, level, expires_at`, sessionID, k, requestID).
		Scan(&nonce, &c.Challenge, &digest, &c.Level, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return Ceremony{}, ErrNotFound
	}
	if err != nil {
		return Ceremony{}, fmt.Errorf("store: %w", err)
	}
	if len(nonce) != 32 || len(digest) != 32 {
		return Ceremony{}, errors.New("store: ceremony is damaged")
	}
	copy(c.Nonce[:], nonce)
	copy(c.Digest[:], digest)
	c.ExpiresAt = time.UnixMilli(exp)
	return c, nil
}

func haltValue(on bool) []byte {
	if on {
		return []byte{1}
	}
	return []byte{0}
}

func (s *Store) Halted(ctx context.Context) (bool, error) {
	var v []byte
	if err := s.db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = 'halted'`).Scan(&v); err != nil {
		return true, fmt.Errorf("store: %w", err)
	}
	return len(v) != 1 || v[0] != 0, nil
}

// SetHalted also drops all running ceremonies.
func (s *Store) SetHalted(ctx context.Context, on bool) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE meta SET value = ? WHERE key = 'halted'`, haltValue(on)); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM ceremonies`); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		return nil
	})
}
