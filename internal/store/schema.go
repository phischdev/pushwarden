package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"fmt"
)

// migrations[i] takes the schema from version i to i+1 (PRAGMA user_version). Only append.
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
`, migrationClaims, migrationAuth, migrationPush, migrationLogin, migrationEnglish}

// migrationClaims replaces the boolean with a status that makes a crash visible.
const migrationClaims = `
-- Old claims count as unclear, never as done.
ALTER TABLE claims ADD COLUMN status TEXT NOT NULL DEFAULT 'unklar';
ALTER TABLE claims ADD COLUMN log_id INTEGER;
ALTER TABLE claims DROP COLUMN unclear;
`

func (s *Store) migrate() error {
	return s.tx(context.Background(), func(tx *sql.Tx) error {
		var v int
		if err := tx.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if v > len(migrations) {
			return fmt.Errorf("store: schema version %d is newer than this program (%d)", v, len(migrations))
		}
		for ; v < len(migrations); v++ {
			if _, err := tx.Exec(migrations[v]); err != nil {
				return fmt.Errorf("store: schema version %d: %w", v+1, err)
			}
		}
		// No new version on purpose: after a rollback an older program can live with the extra column, but it
		// would not start with a higher version.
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
