package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

// The address of a push subscription is a secret and must not outlive its session, however that ends.
func TestPushSubIsDeletedWithSession(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "w.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now()
	k1, k2 := webauthn.Credential{ID: []byte("k1")}, webauthn.Credential{ID: []byte("k2")}
	for _, k := range []webauthn.Credential{k1, k2} {
		if err := st.AddPasskey(ctx, "k", k, now); err != nil {
			t.Fatal(err)
		}
	}
	start := func(id string, k webauthn.Credential, replace string, at time.Time) {
		t.Helper()
		var token [32]byte
		copy(token[:], id)
		if err := st.StartSession(ctx, k, k, Session{ID: id, ExpiresAt: at.Add(time.Hour)}, token, token, replace, at); err != nil {
			t.Fatal(err)
		}
		if err := st.PutPushSub(ctx, id, PushSub{Endpoint: id}, at); err != nil {
			t.Fatal(err)
		}
	}
	want := func(what string, n int) {
		t.Helper()
		var got int
		if err := st.db.QueryRow(`SELECT count(*) FROM push_subs`).Scan(&got); err != nil || got != n {
			t.Errorf("%s: %d subscriptions, want %d (%v)", what, got, n, err)
		}
	}
	start("a", k1, "", now)
	start("b", k2, "", now)
	want("created", 2)
	if err := st.EndSession(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	want("ended", 1)
	start("c", k1, "b", now)
	want("replaced", 1)
	if _, err := st.RemovePasskey(ctx, k1.ID, ""); err != nil {
		t.Fatal(err)
	}
	want("passkey removed", 0)
	start("d", k2, "", now)
	start("e", k2, "", now.Add(2*time.Hour))
	want("expired", 1)
}
