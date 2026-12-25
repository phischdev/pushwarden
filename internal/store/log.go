package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// LogEntry has no field for arguments on purpose. SessionID must be an identifier, not a cookie value.
type LogEntry struct {
	At                                               time.Time
	RequestID, Agent, Tool, Level, SessionID, Result string
	// AgentSession: the session the agent named (claimed), not the session in Warden.
	AgentSession string
}

func insertLog(ctx context.Context, tx *sql.Tx, e LogEntry) (int64, error) {
	res, err := tx.ExecContext(ctx, `
		INSERT INTO log (at, request_id, agent, tool, level, session_id, result, agent_session) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		e.At.UnixMilli(), e.RequestID, e.Agent, e.Tool, e.Level, e.SessionID, e.Result, e.AgentSession)
	if err != nil {
		return 0, fmt.Errorf("store: %w", err)
	}
	return res.LastInsertId()
}

// AppendLog writes all entries or none and removes what is older than 90 days.
func (s *Store) AppendLog(ctx context.Context, es ...LogEntry) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, e := range es {
			if _, err := tx.ExecContext(ctx, `DELETE FROM log WHERE at < ?`, e.At.Add(-retention).UnixMilli()); err != nil {
				return fmt.Errorf("store: %w", err)
			}
			if _, err := insertLog(ctx, tx, e); err != nil {
				return err
			}
		}
		return nil
	})
}

// Log returns the newest entries first.
func (s *Store) Log(ctx context.Context, limit int) ([]LogEntry, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT at, request_id, agent, tool, level, session_id, result, agent_session FROM log ORDER BY at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	defer rows.Close()
	var out []LogEntry
	for rows.Next() {
		var e LogEntry
		var at int64
		if err := rows.Scan(&at, &e.RequestID, &e.Agent, &e.Tool, &e.Level, &e.SessionID, &e.Result, &e.AgentSession); err != nil {
			return nil, fmt.Errorf("store: %w", err)
		}
		e.At = time.UnixMilli(at).UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}

// Prune deletes everything older than 90 days. Meant for the start and then daily, because AppendLog cleans up
// nothing without new entries.
func (s *Store) Prune(ctx context.Context, now time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, q := range []string{`DELETE FROM log WHERE at < ?`, `DELETE FROM claims WHERE at < ?`} {
			if _, err := tx.ExecContext(ctx, q, now.Add(-retention).UnixMilli()); err != nil {
				return fmt.Errorf("store: %w", err)
			}
		}
		return nil
	})
}
