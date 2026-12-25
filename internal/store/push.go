package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// device ist ein Hash des Endpunkts: dasselbe Gerät bleibt auch nach neuer Anmeldung erkennbar.
const migrationPush = `
CREATE TABLE push_subs (
	session_id TEXT PRIMARY KEY,
	endpoint   TEXT NOT NULL UNIQUE,
	p256dh     TEXT NOT NULL,
	auth       TEXT NOT NULL,
	created_at INTEGER NOT NULL
) STRICT;
CREATE TRIGGER sessions_push AFTER DELETE ON sessions BEGIN
	DELETE FROM push_subs WHERE session_id = OLD.id;
END;
CREATE TABLE push_requests (
	request_id TEXT PRIMARY KEY,
	base_at    INTEGER NOT NULL,
	everyone   INTEGER NOT NULL
) STRICT;
CREATE TABLE push_sent (
	request_id TEXT NOT NULL,
	device     TEXT NOT NULL,
	PRIMARY KEY (request_id, device)
) STRICT;
CREATE TABLE push_seen (
	request_id TEXT NOT NULL,
	session_id TEXT NOT NULL,
	PRIMARY KEY (request_id, session_id)
) STRICT;
CREATE TABLE push_last (
	agent  TEXT NOT NULL,
	device TEXT NOT NULL,
	at     INTEGER NOT NULL,
	PRIMARY KEY (agent, device)
) STRICT;
`

type PushSub struct{ Endpoint, P256dh, Auth string }

// PushTarget ist eine gültige Sitzung; Sub ist nil, wenn sie keine Push-Anmeldung hat.
type PushTarget struct {
	SessionID string
	Sub       *PushSub
}

// PushRequest ist der Meldestand einer offenen Anfrage.
type PushRequest struct {
	ID string
	// Base ist der Beginn der Staffelung, Nullzeit solange nie gestaffelt wurde.
	Base     time.Time
	Everyone bool
	Sent     []string // Geräte
	Seen     []string // Sitzungen
}

// PushLast ist der letzte Push eines Agenten an ein Gerät.
type PushLast struct {
	Agent, Device string
	At            time.Time
}

type PushSent struct{ RequestID, Device string }

// PutPushSub ersetzt die Anmeldung der Sitzung. Derselbe Endpunkt wandert von einer alten Sitzung mit.
func (s *Store) PutPushSub(ctx context.Context, sessionID string, sub PushSub, now time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := execTx(ctx, tx, `DELETE FROM push_subs WHERE session_id = ? OR endpoint = ?`, sessionID, sub.Endpoint); err != nil {
			return err
		}
		n, err := execTx(ctx, tx, `INSERT INTO push_subs (session_id, endpoint, p256dh, auth, created_at)
			SELECT id, ?, ?, ?, ? FROM sessions WHERE id = ? AND expires_at > ?`,
			sub.Endpoint, sub.P256dh, sub.Auth, now.UnixMilli(), sessionID, now.UnixMilli())
		if err == nil && n != 1 {
			return ErrNotFound
		}
		return err
	})
}

func (s *Store) DropPushSub(ctx context.Context, endpoint string) error {
	_, err := s.exec(ctx, `DELETE FROM push_subs WHERE endpoint = ?`, endpoint)
	return err
}

func (s *Store) PushTargets(ctx context.Context, now time.Time) ([]PushTarget, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT s.id, p.endpoint, p.p256dh, p.auth
		FROM sessions s LEFT JOIN push_subs p ON p.session_id = s.id WHERE s.expires_at > ? ORDER BY s.id`, now.UnixMilli())
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	defer rows.Close()
	var out []PushTarget
	for rows.Next() {
		var t PushTarget
		var e, p, a sql.NullString
		if err := rows.Scan(&t.SessionID, &e, &p, &a); err != nil {
			return nil, fmt.Errorf("store: %w", err)
		}
		if e.Valid {
			t.Sub = &PushSub{Endpoint: e.String, P256dh: p.String, Auth: a.String}
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// SavePush hält fest, was gleich verschickt wird, beides in einem Schritt.
func (s *Store) SavePush(ctx context.Context, reqs []PushRequest, sent []PushSent, last []PushLast, forgetLast time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, r := range reqs {
			if _, err := execTx(ctx, tx, `INSERT OR REPLACE INTO push_requests (request_id, base_at, everyone) VALUES (?, ?, ?)`,
				r.ID, r.Base.UnixMilli(), r.Everyone); err != nil {
				return err
			}
		}
		for _, x := range sent {
			if _, err := execTx(ctx, tx, `INSERT INTO push_sent (request_id, device) VALUES (?, ?) ON CONFLICT DO NOTHING`, x.RequestID, x.Device); err != nil {
				return err
			}
		}
		for _, l := range last {
			if _, err := execTx(ctx, tx, `INSERT OR REPLACE INTO push_last (agent, device, at) VALUES (?, ?, ?)`, l.Agent, l.Device, l.At.UnixMilli()); err != nil {
				return err
			}
		}
		_, err := execTx(ctx, tx, `DELETE FROM push_last WHERE at < ?`, forgetLast.UnixMilli())
		return err
	})
}

// UnmarkPush: Der Dienst hat den Push sicher nicht angenommen, er darf wiederholt werden.
func (s *Store) UnmarkPush(ctx context.Context, device string, requestIDs []string) error {
	ids, err := jsonList(requestIDs)
	if err != nil {
		return err
	}
	_, err = s.exec(ctx, `DELETE FROM push_sent WHERE device = ? AND request_id IN (SELECT value FROM json_each(?))`, device, ids)
	return err
}

func jsonList(ids []string) (string, error) {
	raw, err := json.Marshal(ids)
	if err != nil {
		return "", fmt.Errorf("store: %w", err)
	}
	return string(raw), nil
}

func (s *Store) MarkSeen(ctx context.Context, requestID, sessionID string) error {
	_, err := s.exec(ctx, `INSERT INTO push_seen (request_id, session_id) VALUES (?, ?) ON CONFLICT DO NOTHING`, requestID, sessionID)
	return err
}

func (s *Store) DeletePush(ctx context.Context, requestIDs []string) error {
	ids, err := jsonList(requestIDs)
	if err != nil {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, t := range []string{"push_requests", "push_sent", "push_seen"} {
			if _, err := execTx(ctx, tx, `DELETE FROM `+t+` WHERE request_id IN (SELECT value FROM json_each(?))`, ids); err != nil {
				return err
			}
		}
		return nil
	})
}

// PushState liefert den Meldestand aller noch nicht aufgeräumten Anfragen.
func (s *Store) PushState(ctx context.Context) (map[string]*PushRequest, error) {
	out := map[string]*PushRequest{}
	get := func(id string) *PushRequest {
		if out[id] == nil {
			out[id] = &PushRequest{ID: id}
		}
		return out[id]
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT 0, request_id, '', base_at, everyone FROM push_requests
		UNION ALL SELECT 1, request_id, device, 0, 0 FROM push_sent
		UNION ALL SELECT 2, request_id, session_id, 0, 0 FROM push_seen`)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var kind int
		var id, who string
		var base int64
		var everyone bool
		if err := rows.Scan(&kind, &id, &who, &base, &everyone); err != nil {
			return nil, fmt.Errorf("store: %w", err)
		}
		r := get(id)
		switch kind {
		case 0:
			r.Base, r.Everyone = time.UnixMilli(base), everyone
		case 1:
			r.Sent = append(r.Sent, who)
		case 2:
			r.Seen = append(r.Seen, who)
		}
	}
	return out, rows.Err()
}

func (s *Store) PushLast(ctx context.Context) ([]PushLast, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT agent, device, at FROM push_last`)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	defer rows.Close()
	var out []PushLast
	for rows.Next() {
		var l PushLast
		var at int64
		if err := rows.Scan(&l.Agent, &l.Device, &at); err != nil {
			return nil, fmt.Errorf("store: %w", err)
		}
		l.At = time.UnixMilli(at)
		out = append(out, l)
	}
	return out, rows.Err()
}

// VAPIDKey liefert den gespeicherten privaten Push-Schlüssel oder speichert fresh als ersten.
func (s *Store) VAPIDKey(ctx context.Context, fresh []byte) ([]byte, error) {
	if _, err := s.exec(ctx, `INSERT INTO meta (key, value) VALUES ('vapid_key', ?) ON CONFLICT DO NOTHING`, fresh); err != nil {
		return nil, err
	}
	var key []byte
	if err := s.db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = 'vapid_key'`).Scan(&key); err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	if len(key) != 32 {
		return nil, errors.New("store: Push-Schlüssel beschädigt")
	}
	return key, nil
}
