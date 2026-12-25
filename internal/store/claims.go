package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

type ClaimStatus string

const (
	ClaimNone ClaimStatus = ""
	// ClaimSent: Approve is on its way. If this is left over after a crash, the outcome is unknown.
	ClaimSent    ClaimStatus = "sent"
	ClaimUnclear ClaimStatus = "unclear"
	ClaimDone    ClaimStatus = "done"
)

// Claim gives out the right to send an Approve for this request exactly once. Claim and log entry are stored
// together before sending, so a crash always leaves a trace.
func (s *Store) Claim(ctx context.Context, requestID string, e LogEntry) (bool, error) {
	won := false
	err := s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO claims (request_id, at, status) VALUES (?, ?, ?) ON CONFLICT DO NOTHING`,
			requestID, e.At.UnixMilli(), ClaimSent)
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return err
		}
		id, err := insertLog(ctx, tx, e)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE claims SET log_id = ? WHERE request_id = ?`, id, requestID); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		won = true
		return nil
	})
	return won && err == nil, err
}

func (s *Store) ClaimState(ctx context.Context, requestID string) (ClaimStatus, error) {
	var st ClaimStatus
	err := s.db.QueryRowContext(ctx, `SELECT status FROM claims WHERE request_id = ?`, requestID).Scan(&st)
	if errors.Is(err, sql.ErrNoRows) {
		return ClaimNone, nil
	}
	if err != nil {
		return ClaimUnclear, fmt.Errorf("store: %w", err)
	}
	return st, nil
}

// FinishClaim completes claim and log entry together. ClaimNone frees the request again and is only allowed if
// Airlock certainly did not accept the approval.
func (s *Store) FinishClaim(ctx context.Context, requestID string, st ClaimStatus, result string, also ...LogEntry) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
			UPDATE log SET result = ? WHERE id = (SELECT log_id FROM claims WHERE request_id = ?)`, result, requestID); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		var err error
		if st == ClaimNone {
			_, err = tx.ExecContext(ctx, `DELETE FROM claims WHERE request_id = ?`, requestID)
		} else {
			_, err = tx.ExecContext(ctx, `UPDATE claims SET status = ? WHERE request_id = ?`, st, requestID)
		}
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		for _, e := range also {
			if _, err := insertLog(ctx, tx, e); err != nil {
				return err
			}
		}
		return nil
	})
}

// RecoverClaims marks leftover claims as unclear and writes result to the log.
func (s *Store) RecoverClaims(ctx context.Context, result string) (int, error) {
	var n int64
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
			UPDATE log SET result = ? WHERE id IN (SELECT log_id FROM claims WHERE status = ?)`, result, ClaimSent); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		res, err := tx.ExecContext(ctx, `UPDATE claims SET status = ? WHERE status = ?`, ClaimUnclear, ClaimSent)
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		n, err = res.RowsAffected()
		return err
	})
	return int(n), err
}
