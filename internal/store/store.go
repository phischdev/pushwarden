// Package store keeps Warden's permanent state in SQLite. Request arguments never belong here.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"modernc.org/sqlite"
)

var (
	ErrNotFound = errors.New("store: not found")
	// ErrHaltState: the ceremony does not fit the emergency stop (approval while stopped, resume while not
	// stopped).
	ErrHaltState = errors.New("store: emergency stop state does not fit")
)

const (
	retention   = 90 * 24 * time.Hour
	busyTimeout = 5 * time.Second
)

type Store struct{ db *sql.DB }

func Open(path string) (*Store, error) {
	// Create it before SQLite does: the WAL and SHM files inherit the database's permissions.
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
	// synchronous=FULL: the emergency stop must survive a power cut.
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

// useWAL retries by itself: if two processes create the database at the same time, SQLite reports SQLITE_BUSY
// at once when switching to WAL and ignores busy_timeout. The switch is stored in the file.
func (s *Store) useWAL() error {
	for end := time.Now().Add(busyTimeout); ; time.Sleep(10 * time.Millisecond) {
		var mode string
		err := s.db.QueryRow(`PRAGMA journal_mode = WAL`).Scan(&mode)
		if err == nil && mode != "wal" {
			return fmt.Errorf("store: WAL not possible, mode %q", mode)
		}
		if err == nil {
			return nil
		}
		// The low byte is the primary error code, 5 is SQLITE_BUSY.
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

func (s *Store) exec(ctx context.Context, q string, args ...any) (int64, error) {
	res, err := s.db.ExecContext(ctx, q, args...)
	if err != nil {
		return 0, fmt.Errorf("store: %w", err)
	}
	return res.RowsAffected()
}
