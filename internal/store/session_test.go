package store

import (
	"path/filepath"
	"testing"
	"time"
)

// Eine Datenbank ohne die Spalte agent_session bekommt sie beim Öffnen; die Version bleibt, damit ein Rollback startet.
func TestAgentSessionColumnKeepsVersion(t *testing.T) {
	p := filepath.Join(t.TempDir(), "w.db")
	s, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`ALTER TABLE log DROP COLUMN agent_session`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO log (at, request_id, agent, tool, level, session_id, result) VALUES (?, 'r0', 'a', 't', '', '', 'x')`, time.Now().UnixMilli()-1000); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if s, err = Open(p); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.AppendLog(t.Context(), LogEntry{At: time.Now(), RequestID: "r1", AgentSession: "agent-a:x"}); err != nil {
		t.Fatal(err)
	}
	es, err := s.Log(t.Context(), 5)
	if err != nil || len(es) != 2 || es[0].AgentSession != "agent-a:x" || es[1].AgentSession != "" {
		t.Fatal(es, err)
	}
	var v int
	if s.db.QueryRow(`PRAGMA user_version`).Scan(&v); v != len(migrations) {
		t.Fatal(v)
	}
}
