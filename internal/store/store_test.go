package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

var (
	ctx = context.Background()
	t0  = time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
)

func open(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func cer(session string, k Kind, id string) Ceremony {
	return Ceremony{SessionID: session, Kind: k, RequestID: id, Nonce: [32]byte{1}, Challenge: []byte("c"),
		Digest: [32]byte{2}, Level: "once", ExpiresAt: t0.Add(time.Minute)}
}

func TestFileModeWALAndVersion(t *testing.T) {
	p := filepath.Join(t.TempDir(), "mit leer?zeichen#.db")
	if err := os.WriteFile(p, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	s := open(t, p)
	for _, f := range []string{p, p + "-wal", p + "-shm"} {
		fi, err := os.Stat(f)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v", f, fi.Mode())
		}
	}
	var mode string
	var version, syncMode int
	s.db.QueryRow(`PRAGMA journal_mode`).Scan(&mode)
	s.db.QueryRow(`PRAGMA user_version`).Scan(&version)
	s.db.QueryRow(`PRAGMA synchronous`).Scan(&syncMode)
	if mode != "wal" || version != len(migrations) || syncMode != 2 {
		t.Errorf("mode=%s version=%d synchronous=%d", mode, version, syncMode)
	}
}

func TestNewerSchemaIsRejected(t *testing.T) {
	p := filepath.Join(t.TempDir(), "w.db")
	s := open(t, p)
	if _, err := s.db.Exec(`PRAGMA user_version = 99`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := Open(p); err == nil {
		t.Fatal("neueres Schema muss abgelehnt werden")
	}
}

func TestUserIDIsStableAndRandom(t *testing.T) {
	p := filepath.Join(t.TempDir(), "w.db")
	u1, err := open(t, p).User(ctx)
	if err != nil {
		t.Fatal(err)
	}
	u2, _ := open(t, p).User(ctx)
	u3, _ := open(t, filepath.Join(t.TempDir(), "w.db")).User(ctx)
	if len(u1.ID) != 32 || !bytes.Equal(u1.ID, u2.ID) || bytes.Equal(u1.ID, u3.ID) {
		t.Errorf("%x %x %x", u1.ID, u2.ID, u3.ID)
	}
}

func TestPasskeysRoundtrip(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "w.db"))
	a := webauthn.Credential{ID: []byte("a"), PublicKey: []byte("pa"), Flags: webauthn.NewCredentialFlags(0x1d)}
	b := webauthn.Credential{ID: []byte("b"), PublicKey: []byte("pb")}
	for _, c := range []webauthn.Credential{a, b} {
		if err := s.AddPasskey(ctx, "x", c, t0); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.AddPasskey(ctx, "x", a, t0); err == nil {
		t.Error("derselbe Passkey zweimal")
	}
	a.Authenticator.SignCount = 7
	if err := s.UpdatePasskey(ctx, a, t0); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdatePasskey(ctx, webauthn.Credential{ID: []byte("fremd")}, t0); err == nil {
		t.Error("unbekannter Passkey darf nicht still durchgehen")
	}
	u, err := s.User(ctx)
	if err != nil || len(u.Passkeys) != 2 {
		t.Fatal(err, len(u.Passkeys))
	}
	if u.Passkeys[0].Authenticator.SignCount != 7 || !u.Passkeys[0].Flags.BackupEligible {
		t.Errorf("%+v", u.Passkeys[0])
	}
}

func TestCeremonyOnceAndBound(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "w.db"))
	if err := s.PutCeremony(ctx, cer("s1", KindApprove, "r1"), t0); err != nil {
		t.Fatal(err)
	}
	for _, k := range []struct {
		s  string
		k  Kind
		id string
	}{{"s2", KindApprove, "r1"}, {"s1", KindResume, "r1"}, {"s1", KindApprove, "r2"}} {
		if _, err := s.TakeCeremony(ctx, k.s, k.k, k.id); !errors.Is(err, ErrNotFound) {
			t.Errorf("%+v: %v", k, err)
		}
	}
	var got atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			c, err := s.TakeCeremony(ctx, "s1", KindApprove, "r1")
			if err == nil && c.Nonce == [32]byte{1} && c.Digest == [32]byte{2} && c.ExpiresAt.Equal(t0.Add(time.Minute)) {
				got.Add(1)
			}
		})
	}
	wg.Wait()
	if got.Load() != 1 {
		t.Errorf("%d mal verbraucht", got.Load())
	}
}

func TestHaltDropsCeremoniesAndBlocksNew(t *testing.T) {
	p := filepath.Join(t.TempDir(), "w.db")
	s := open(t, p)
	if err := s.PutCeremony(ctx, cer("s1", KindResume, ""), t0); !errors.Is(err, ErrHaltState) {
		t.Error("Aufheben ohne Notfall-Aus:", err)
	}
	s.PutCeremony(ctx, cer("s1", KindApprove, "r1"), t0)
	if err := s.SetHalted(ctx, true); err != nil {
		t.Fatal(err)
	}
	s = open(t, p)
	if h, err := s.Halted(ctx); err != nil || !h {
		t.Fatal(h, err)
	}
	if _, err := s.TakeCeremony(ctx, "s1", KindApprove, "r1"); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	if err := s.PutCeremony(ctx, cer("s1", KindApprove, "r1"), t0); !errors.Is(err, ErrHaltState) {
		t.Error(err)
	}
	if err := s.PutCeremony(ctx, cer("s1", KindResume, ""), t0); err != nil {
		t.Error(err)
	}
	s.SetHalted(ctx, false)
	if h, _ := s.Halted(ctx); h {
		t.Error("nicht aufgehoben")
	}
}

func TestClaim(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "w.db"))
	e := LogEntry{At: t0, RequestID: "r1", Agent: "a", Tool: "t", Level: "once", SessionID: "s", Result: "läuft"}
	if ok, err := s.Claim(ctx, "r1", e); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if ok, err := s.Claim(ctx, "r1", e); ok || err != nil {
		t.Error("doppelt vergeben", err)
	}
	if st, _ := s.ClaimState(ctx, "r1"); st != ClaimSent {
		t.Error(st)
	}
	if l, _ := s.Log(ctx, 10); len(l) != 1 || l[0] != e {
		t.Errorf("genau ein Eintrag erwartet: %+v", l)
	}
	also := e
	also.RequestID, also.Result = "r2", "mit"
	if err := s.FinishClaim(ctx, "r1", ClaimDone, "fertig", also); err != nil {
		t.Fatal(err)
	}
	if n, err := s.RecoverClaims(ctx, "unterbrochen"); n != 0 || err != nil {
		t.Error(n, err)
	}
	e.Result = "fertig"
	if l, _ := s.Log(ctx, 10); len(l) != 2 || l[0] != also || l[1] != e {
		t.Errorf("%+v", l)
	}
	if st, _ := s.ClaimState(ctx, "r1"); st != ClaimDone {
		t.Error(st)
	}
	if err := s.FinishClaim(ctx, "r1", ClaimNone, "frei"); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.ClaimState(ctx, "r1"); st != ClaimNone {
		t.Error(st)
	}
}

func TestPruneWithoutNewEntries(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "w.db"))
	s.Claim(ctx, "alt", LogEntry{At: t0, Result: "alt"})
	s.Claim(ctx, "jung", LogEntry{At: t0.Add(time.Hour), Result: "jung"})
	if err := s.Prune(ctx, t0.Add(retention+time.Minute)); err != nil {
		t.Fatal(err)
	}
	l, _ := s.Log(ctx, 10)
	a, _ := s.ClaimState(ctx, "alt")
	j, _ := s.ClaimState(ctx, "jung")
	if len(l) != 1 || l[0].Result != "jung" || a != ClaimNone || j != ClaimSent {
		t.Errorf("%+v %q %q", l, a, j)
	}
}

// Ansprüche aus dem ersten Schema tragen keinen Status und dürfen nicht erledigt aussehen.
func TestMigrationFromVersion1(t *testing.T) {
	p := filepath.Join(t.TempDir(), "w.db")
	db, err := sql.Open("sqlite", p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(migrations[0] + `; PRAGMA user_version = 1; INSERT INTO claims (request_id, at) VALUES ('r1', 1)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	s := open(t, p)
	if st, err := s.ClaimState(ctx, "r1"); st != ClaimUnclear || err != nil {
		t.Error(st, err)
	}
}

func TestLogKeeps90Days(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "w.db"))
	s.AppendLog(ctx, LogEntry{At: t0.Add(-91 * 24 * time.Hour), Result: "alt"})
	s.AppendLog(ctx, LogEntry{At: t0.Add(-89 * 24 * time.Hour), Result: "jung"})
	e := LogEntry{At: t0, RequestID: "r", Agent: "a", Tool: "t", Level: "once", SessionID: "s", Result: "ok"}
	if err := s.AppendLog(ctx, e, e); err != nil {
		t.Fatal(err)
	}
	l, err := s.Log(ctx, 10)
	if err != nil || len(l) != 3 || l[0] != e || l[2].Result != "jung" {
		t.Errorf("%v %+v", err, l)
	}
}

// Ein zweiter Prozess (warden code) darf gleichzeitig starten und schreiben.
func TestTwoProcessesOpenAtOnce(t *testing.T) {
	p := filepath.Join(t.TempDir(), "w.db")
	var wg sync.WaitGroup
	ids := make([][]byte, 8)
	for i := range ids {
		wg.Go(func() {
			s, err := Open(p)
			if err != nil {
				t.Error(err)
				return
			}
			defer s.Close()
			u, err := s.User(ctx)
			if err != nil {
				t.Error(err)
			}
			ids[i] = u.ID
		})
	}
	wg.Wait()
	for _, id := range ids {
		if !bytes.Equal(id, ids[0]) {
			t.Error("verschiedene Benutzer-IDs")
		}
	}
}
