// Package store hält Wardens dauerhaften Zustand in SQLite. Argumente von Anfragen gehören nie hierher.
package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"modernc.org/sqlite"
)

var (
	ErrNotFound = errors.New("store: nicht vorhanden")
	// ErrHaltState: Die Zeremonie passt nicht zum Notfall-Aus (Freigabe bei Halt, Aufheben ohne Halt).
	ErrHaltState = errors.New("store: Notfall-Aus-Zustand passt nicht")
)

const (
	retention   = 90 * 24 * time.Hour
	busyTimeout = 5 * time.Second
)

// migrations[i] hebt das Schema von Version i auf i+1 (PRAGMA user_version). Nur anhängen.
var migrations = []string{`
CREATE TABLE meta (key TEXT PRIMARY KEY, value BLOB NOT NULL) STRICT;
CREATE TABLE passkeys (
	id         BLOB PRIMARY KEY,
	name       TEXT NOT NULL,
	credential TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	used_at    INTEGER
) STRICT;
CREATE TABLE ceremonies (
	session_id TEXT NOT NULL,
	kind       TEXT NOT NULL,
	request_id TEXT NOT NULL,
	nonce      BLOB NOT NULL,
	challenge  BLOB NOT NULL,
	digest     BLOB NOT NULL,
	level      TEXT NOT NULL,
	expires_at INTEGER NOT NULL,
	PRIMARY KEY (session_id, kind, request_id)
) STRICT;
CREATE TABLE claims (
	request_id TEXT PRIMARY KEY,
	at         INTEGER NOT NULL,
	unclear    INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE TABLE log (
	id         INTEGER PRIMARY KEY,
	at         INTEGER NOT NULL,
	request_id TEXT NOT NULL,
	agent      TEXT NOT NULL,
	tool       TEXT NOT NULL,
	level      TEXT NOT NULL,
	session_id TEXT NOT NULL,
	result     TEXT NOT NULL
) STRICT;
CREATE INDEX log_at ON log (at);
INSERT INTO meta (key, value) VALUES ('halted', x'00');
`, migrationClaims, migrationAuth, migrationPush, migrationLogin}

// migrationClaims ersetzt den Wahrheitswert durch einen Status, der einen Absturz erkennen lässt.
const migrationClaims = `
-- Altbestand gilt als unklar, nie als erledigt.
ALTER TABLE claims ADD COLUMN status TEXT NOT NULL DEFAULT 'unklar';
ALTER TABLE claims ADD COLUMN log_id INTEGER;
ALTER TABLE claims DROP COLUMN unclear;
`

type Store struct{ db *sql.DB }

func Open(path string) (*Store, error) {
	// Vor SQLite anlegen: WAL- und SHM-Datei übernehmen die Rechte der Datenbank.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	err = f.Chmod(0o600)
	f.Close()
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	// synchronous=FULL: Das Notfall-Aus muss auch einen Stromausfall überstehen.
	dsn := url.URL{Scheme: "file", Path: abs, RawQuery: "_txlock=immediate&_pragma=busy_timeout(" + strconv.FormatInt(busyTimeout.Milliseconds(), 10) +
		")&_pragma=synchronous(FULL)"}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err := s.useWAL(); err != nil {
		db.Close()
		return nil, err
	}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// useWAL wiederholt selbst: Legen zwei Prozesse die Datenbank gleichzeitig an, meldet SQLite beim
// Wechsel nach WAL sofort SQLITE_BUSY, ohne busy_timeout zu beachten. Der Wechsel bleibt in der Datei.
func (s *Store) useWAL() error {
	for end := time.Now().Add(busyTimeout); ; time.Sleep(10 * time.Millisecond) {
		var mode string
		err := s.db.QueryRow(`PRAGMA journal_mode = WAL`).Scan(&mode)
		if err == nil && mode != "wal" {
			return fmt.Errorf("store: WAL nicht möglich, Modus %q", mode)
		}
		if err == nil {
			return nil
		}
		// Das untere Byte ist der Grundfehler, 5 ist SQLITE_BUSY.
		if se := (*sqlite.Error)(nil); !errors.As(err, &se) || se.Code()&0xff != 5 || time.Now().After(end) {
			return fmt.Errorf("store: %w", err)
		}
	}
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

func (s *Store) migrate() error {
	return s.tx(context.Background(), func(tx *sql.Tx) error {
		var v int
		if err := tx.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if v > len(migrations) {
			return fmt.Errorf("store: Schema-Version %d ist neuer als dieses Programm (%d)", v, len(migrations))
		}
		for ; v < len(migrations); v++ {
			if _, err := tx.Exec(migrations[v]); err != nil {
				return fmt.Errorf("store: Schema-Version %d: %w", v+1, err)
			}
		}
		// Absichtlich ohne neue Version: Ein Rollback auf ein älteres Programm kommt mit der Spalte zurecht, mit
		// einer höheren Version startete es nicht mehr.
		var has int
		if err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info('log') WHERE name = 'agent_session'`).Scan(&has); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if has == 0 {
			if _, err := tx.Exec(`ALTER TABLE log ADD COLUMN agent_session TEXT NOT NULL DEFAULT ''`); err != nil {
				return fmt.Errorf("store: %w", err)
			}
		}
		if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, v)); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		id := make([]byte, 32)
		rand.Read(id)
		if _, err := tx.Exec(`INSERT INTO meta (key, value) VALUES ('user_id', ?) ON CONFLICT DO NOTHING`, id); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		return nil
	})
}

func (s *Store) exec(ctx context.Context, q string, args ...any) (int64, error) {
	res, err := s.db.ExecContext(ctx, q, args...)
	if err != nil {
		return 0, fmt.Errorf("store: %w", err)
	}
	return res.RowsAffected()
}

// User ist der einzige Benutzer und erfüllt webauthn.User. Der Name steht nur im Passkey-Manager. Woran vorhandene
// Passkeys hängen, ist die ID; sie darf sich nie ändern.
type User struct {
	ID       []byte
	Passkeys []webauthn.Credential
}

func (u User) WebAuthnID() []byte                         { return u.ID }
func (u User) WebAuthnName() string                       { return "owner" }
func (u User) WebAuthnDisplayName() string                { return "Warden owner" }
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
			return User{}, fmt.Errorf("store: Passkey nicht lesbar: %w", err)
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

// UpdatePasskey schreibt Zähler und Flags nach einer gelungenen Prüfung zurück.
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

type Kind string

const (
	KindApprove Kind = "approve"
	KindResume  Kind = "resume"
	// KindAddPasskey: Code für einen weiteren Passkey, geht wie eine Freigabe nur ohne Notfall-Aus.
	KindAddPasskey Kind = "add-passkey"
	// KindUnblock: eine Sperre aufheben, ebenfalls nur ohne Notfall-Aus.
	KindUnblock Kind = "unblock"
)

type Ceremony struct {
	SessionID string
	Kind      Kind
	RequestID string // Anfrage bei KindApprove, Regel bei KindUnblock
	Nonce     [32]byte
	Challenge []byte
	Digest    [32]byte
	Level     string
	ExpiresAt time.Time
}

// PutCeremony ersetzt eine frühere Zeremonie derselben Sitzung, Art und Anfrage. Die Prüfung des
// Notfall-Aus steht im selben Befehl, sonst bliebe eine Zeremonie über einen Halt hinweg gültig.
func (s *Store) PutCeremony(ctx context.Context, c Ceremony, now time.Time) error {
	if _, err := s.exec(ctx, `DELETE FROM ceremonies WHERE expires_at <= ?`, now.UnixMilli()); err != nil {
		return err
	}
	n, err := s.exec(ctx, `
		INSERT OR REPLACE INTO ceremonies (session_id, kind, request_id, nonce, challenge, digest, level, expires_at)
		SELECT ?, ?, ?, ?, ?, ?, ?, ? WHERE (SELECT value FROM meta WHERE key = 'halted') = ?`,
		c.SessionID, c.Kind, c.RequestID, c.Nonce[:], c.Challenge, c.Digest[:], c.Level, c.ExpiresAt.UnixMilli(),
		haltValue(c.Kind == KindResume))
	if err == nil && n != 1 {
		return ErrHaltState
	}
	return err
}

// TakeCeremony liefert und löscht in einem Schritt, also höchstens einmal. Den Ablauf prüft der Aufrufer.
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
		return Ceremony{}, errors.New("store: Zeremonie beschädigt")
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

// SetHalted verwirft auch alle laufenden Zeremonien.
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

type ClaimStatus string

const (
	ClaimNone ClaimStatus = ""
	// ClaimSent: Approve ist unterwegs. Bleibt das nach einem Absturz stehen, ist der Ausgang unbekannt.
	ClaimSent    ClaimStatus = "gesendet"
	ClaimUnclear ClaimStatus = "unklar"
	ClaimDone    ClaimStatus = "erledigt"
)

// Claim vergibt das Recht, für diese Anfrage ein Approve zu senden, genau einmal. Anspruch und
// Protokolleintrag stehen vor dem Senden zusammen fest, damit ein Absturz immer eine Spur hinterlässt.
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

// FinishClaim schließt Anspruch und Protokolleintrag gemeinsam ab. ClaimNone gibt die Anfrage wieder
// frei und ist nur erlaubt, wenn Airlock die Freigabe sicher nicht angenommen hat.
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

// RecoverClaims setzt liegen gebliebene Ansprüche auf unklar und trägt result ins Protokoll ein.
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

// Prune löscht, was älter als 90 Tage ist. Gedacht für den Start und danach täglich, denn ohne neue
// Einträge räumt AppendLog nichts auf.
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

func insertLog(ctx context.Context, tx *sql.Tx, e LogEntry) (int64, error) {
	res, err := tx.ExecContext(ctx, `
		INSERT INTO log (at, request_id, agent, tool, level, session_id, result, agent_session) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		e.At.UnixMilli(), e.RequestID, e.Agent, e.Tool, e.Level, e.SessionID, e.Result, e.AgentSession)
	if err != nil {
		return 0, fmt.Errorf("store: %w", err)
	}
	return res.LastInsertId()
}

// LogEntry hat absichtlich kein Feld für Argumente. SessionID muss eine Kennung sein, kein Cookie-Wert.
type LogEntry struct {
	At                                               time.Time
	RequestID, Agent, Tool, Level, SessionID, Result string
	// AgentSession: die Sitzung, die der Agent genannt hat (behauptet), nicht die Sitzung in Warden.
	AgentSession string
}

// AppendLog schreibt alle Einträge oder keinen und entfernt, was älter als 90 Tage ist.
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

// Log liefert die neuesten Einträge zuerst.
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
