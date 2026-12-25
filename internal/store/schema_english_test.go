package store

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A database from 0.1 keeps its passkeys, sessions and emergency stop; only the German words change.
func TestMigrationToEnglish(t *testing.T) {
	p := filepath.Join(t.TempDir(), "w.db")
	db, err := sql.Open("sqlite", p)
	if err != nil {
		t.Fatal(err)
	}
	last := len(migrations) - 1
	old := strings.Join(migrations[:last], "\n") + fmt.Sprintf(`
		ALTER TABLE log ADD COLUMN agent_session TEXT NOT NULL DEFAULT '';
		PRAGMA user_version = %d;
		UPDATE meta SET value = x'01' WHERE key = 'halted';
		INSERT INTO meta (key, value) VALUES ('user_id', x'0102');
		INSERT INTO passkeys (id, name, credential, created_at) VALUES (x'0a', 'phone', '{}', 1);
		INSERT INTO ceremonies VALUES ('s', 'approve', 'r', x'00', x'00', x'00', 'r|allow|agent|tool|immer', 9999999999999);
		INSERT INTO log (id, at, request_id, agent, tool, level, session_id, result) VALUES
			(1, 1, 'r1', 'a', 'immer', 'r|allow|agent|tool|immer', 's', 'freigegeben'),
			(2, 2, 'r2', 'a', 't', 'r|deny|agent|tool|15m', 's', 'abgelehnt und gesperrt'),
			(3, 3, 'r3', 'a', 't', 'once', 's', 'approved');
		INSERT INTO claims (request_id, at, status, log_id) VALUES ('r1', 1, 'erledigt', 1), ('r2', 2, 'gesendet', 2), ('r3', 3, 'unklar', 3);`, last)
	if _, err := db.Exec(old); err != nil {
		t.Fatal(err)
	}
	db.Close()

	s := open(t, p)
	for id, want := range map[string]ClaimStatus{"r1": ClaimDone, "r2": ClaimSent, "r3": ClaimUnclear} {
		if got, err := s.ClaimState(ctx, id); got != want || err != nil {
			t.Errorf("%s: %q %v, want %q", id, got, err, want)
		}
	}
	// The claim still points to its log entry, and still allows only one approval.
	if won, err := s.Claim(ctx, "r1", LogEntry{At: time.UnixMilli(9)}); won || err != nil {
		t.Error("a decided request could be approved again:", won, err)
	}
	if n, err := s.RecoverClaims(ctx, "recovered"); n != 1 || err != nil {
		t.Error(n, err)
	}
	l, err := s.Log(ctx, 10)
	if err != nil || len(l) != 3 {
		t.Fatal(len(l), err)
	}
	if l[2].Result != "approved" || l[2].Level != "r|allow|agent|tool|always" || l[2].Tool != "immer" ||
		l[1].Result != "recovered" || l[1].Level != "r|deny|agent|tool|15m" || l[0].Result != "approved" || l[0].Level != "once" {
		t.Errorf("%+v", l)
	}
	var ceremonies int
	s.db.QueryRow(`SELECT count(*) FROM ceremonies`).Scan(&ceremonies)
	ps, err := s.Passkeys(ctx)
	halted, herr := s.Halted(ctx)
	if ceremonies != 0 || err != nil || len(ps) != 1 || ps[0].Name != "phone" || !halted || herr != nil {
		t.Error(ceremonies, ps, err, halted, herr)
	}
}
