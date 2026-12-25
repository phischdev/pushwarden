package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/decide"
)

// lift revokes an approval or lifts a block, whichever id is.
func lift(s *site, status int, id string) string {
	s.t.Helper()
	if id == "allow" {
		return s.b.want(status, "DELETE", "/api/rules/allow", "").Body.String()
	}
	return s.b.want(status, "POST", "/api/rules/"+id+"/unblock/finish", s.unblock(id)).Body.String()
}

// The connection breaks after sending: Airlock may have lifted the rule, so Warden looks instead of claiming that
// nothing happened.
func TestLiftAfterLostAnswer(t *testing.T) {
	for id, want := range map[string]string{"allow": decide.ResultRevoked, "block": decide.ResultUnblocked} {
		s, ra := blockSite(t)
		ra.err, ra.lost = airlock.ErrUnavailable, true
		lift(s, 200, id)
		if es, err := s.st.Log(t.Context(), 1); err != nil || es[0].Result != want || es[0].Agent != "agent-a" || es[0].SessionID != s.id {
			t.Errorf("%s: %+v %v", id, es, err)
		}

		s, ra = blockSite(t)
		ra.err = airlock.ErrUnavailable
		if raw := lift(s, 503, id); !strings.Contains(raw, "check whether") || strings.Contains(raw, "Nothing") {
			t.Errorf("%s: %s", id, raw)
		}
		es, err := s.st.Log(t.Context(), 1)
		if err != nil || es[0].Result != decide.ResultUnclear {
			t.Fatalf("%s: %+v %v", id, es, err)
		}
		if v := buildEvents(es, nil); len(v) != 1 || !strings.Contains(v[0].Reason, "didn’t confirm") {
			t.Errorf("%s: the log tab hides it: %+v", id, v)
		}
	}
}

// The phone gives up while Airlock is working: the rule is lifted, so the log has to say so.
func TestRevokeIsLoggedWhenThePageIsGone(t *testing.T) {
	s, ra := blockSite(t)
	ctx, cancel := context.WithCancel(t.Context())
	ra.onLift = cancel
	s.app.cfg.Airlock = ctxAirlock{ra}
	r := httptest.NewRequest("DELETE", "/api/rules/allow", nil).WithContext(ctx)
	r.Header.Set("Origin", origin)
	r.AddCookie(&http.Cookie{Name: SessionCookie, Value: s.b.cookies[SessionCookie]})
	s.h.ServeHTTP(httptest.NewRecorder(), r)
	if es, err := s.st.Log(t.Context(), 1); err != nil || len(es) != 1 || es[0].Result != decide.ResultRevoked {
		t.Errorf("%+v %v", es, err)
	}
}

// ctxAirlock fails like the real client if the context of a call has ended.
type ctxAirlock struct{ *ruleAirlock }

func (f ctxAirlock) RevokeGrant(ctx context.Context, id string) error {
	err := f.ruleAirlock.RevokeGrant(ctx, id)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}
