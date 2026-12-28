package web

import (
	"context"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/decide"
	"github.com/phischdev/pushwarden/internal/store"
)

// The Rules tab: read and lift approvals and blocks. Airlock is the only source; Warden's log only adds which
// device created a rule, and for which session.

type RuleSource interface {
	Rules(ctx context.Context) ([]airlock.Rule, error)
	RevokeGrant(ctx context.Context, id string) error
}

// Sections of the tab; every rule is in exactly one.
const (
	groupTime    = "time"    // has an end, even if it holds for one session only
	groupSession = "session" // no end, but bound to one session
	groupAlways  = "always"
)

type ruleView struct {
	ID    string `json:"id"`
	Group string `json:"group"`
	Deny  bool   `json:"deny"`
	// Who and What as in the panel, from broad to narrow; On marks what the rule applies to.
	Who  []crumbView `json:"who"`
	What []crumbView `json:"what"`
	// Exact: only this call with exactly these arguments.
	Exact bool `json:"exact,omitempty"`
	// Includes: what an approval also covers through includes, in words (“write and read”).
	Includes string `json:"includes,omitempty"`
	// Website: the rule applies to exactly one login on this site.
	Website string `json:"website,omitempty"`
	// Text: one sentence, for confirmations and screen readers.
	Text    string     `json:"text"`
	Expires *time.Time `json:"expires,omitempty"`
	Created *time.Time `json:"created,omitempty"`
	// By: the device that created it, as long as Warden's log still knows (90 days).
	By string `json:"by,omitempty"`
	// Clash: a block takes away the effect of this approval, fully or partly.
	Clash *clashView `json:"clash,omitempty"`
}

func (a *App) rules(w http.ResponseWriter, r *http.Request) {
	list, err := a.cfg.Airlock.Rules(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	decisions, names, err := a.history(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	// Without the policy only the hints about overlaps are missing; the rules themselves are still shown.
	var p *airlock.Policy
	if got, err := a.policy.get(r.Context(), a.cfg.Airlock, a.now()); err == nil {
		p = &got
	} else {
		slog.Warn("policy for the rules not readable", "err", err)
	}
	writeJSON(w, http.StatusOK, viewRules(list, list, decisions, names, p))
}

// viewRules sorts by section; inside a section the next to expire comes first, otherwise the newest. all also
// holds the blocks that are not in list but may cut into an approval in it.
func viewRules(list, all []airlock.Rule, decisions []store.LogEntry, names map[string]string, p *airlock.Policy) []ruleView {
	from := map[string]store.LogEntry{}
	for _, e := range decisions {
		if _, ok := decide.ParseRule(decide.Level(e.Level)); e.RequestID != "" && (ok || e.Result == decide.ResultPaused) {
			from[e.RequestID] = e
		}
	}
	slices.SortStableFunc(list, func(x, y airlock.Rule) int {
		if gx, gy := groupOf(x), groupOf(y); gx != gy {
			order := []string{groupTime, groupSession, groupAlways}
			return slices.Index(order, gx) - slices.Index(order, gy)
		} else if gx == groupTime {
			return x.ExpiresAt.Compare(y.ExpiresAt)
		}
		return y.CreatedAt.Compare(x.CreatedAt)
	})
	out := make([]ruleView, 0, len(list))
	for _, g := range list {
		e, known := from[g.RequestID]
		if strings.HasPrefix(g.Label, markPrefix) {
			e, known = from[g.Label]
		}
		v := ruleView{ID: g.ID, Group: groupOf(g), Deny: g.Deny, Exact: g.Kind == "call"}
		if !g.Deny {
			var inc []string
			for _, n := range g.What {
				inc = append(inc, g.Includes[n.Name]...)
			}
			v.Includes = includesText(inc)
		}
		if i := slices.IndexFunc(g.What, func(n airlock.Node) bool { return n.Kind == "call" }); i >= 0 {
			v.Website = short(g.What[i].Login.Website, textLimit)
			v.Exact = v.Website == ""
		}
		v.Who, v.What = ruleWho(g, e.AgentSession), ruleWhat(g)
		setKinds(&v, g)
		v.Text = ruleText(g, e.AgentSession)
		if v.Group == groupTime {
			v.Expires = utc(g.ExpiresAt)
		}
		v.Created = utc(g.CreatedAt)
		if p != nil && !g.Deny {
			v.Clash = reachOf(g, all, *p)
		}
		if known {
			if v.By = names[e.SessionID]; v.By == "" {
				v.By = "ended session"
			}
		}
		out = append(out, v)
	}
	return out
}

func utc(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	t = t.UTC()
	return &t
}

// groupOf: “always” is an approval with a fixed, very long lifetime in Airlock. It is recognised by exactly the
// lifetime Warden sets when creating it, not by how long it still holds.
func groupOf(g airlock.Rule) string {
	switch {
	case !g.ExpiresAt.IsZero() && !decide.IsAlways(g.ExpiresAt.Sub(g.CreatedAt)):
		return groupTime
	case g.SessionOnly:
		return groupSession
	}
	return groupAlways
}

func ruleWho(g airlock.Rule, session string) []crumbView {
	if g.Kind == airlock.KindAny {
		return whoCrumbs(g.Who)
	}
	if !g.SessionOnly {
		return []crumbView{{Label: short(g.AgentID, nameLimit), On: true}}
	}
	label := "one session"
	if session != "" {
		label = short(sessionName(airlock.Request{AgentID: g.AgentID, Session: session}), nameLimit)
	}
	return []crumbView{{Label: short(g.AgentID, nameLimit)}, {Label: label, On: true, Claimed: true}}
}

func ruleWhat(g airlock.Rule) []crumbView {
	if g.Kind == airlock.KindAny {
		return whatCrumbs(g.What)
	}
	var out []crumbView
	if g.Kind == "tier" {
		return []crumbView{{Label: "all " + short(g.Target, nameLimit) + " tools", On: true}}
	}
	if l := ruleLogin(g); l != (airlock.Login{}) {
		out = loginPath(g.Target, l)
	} else {
		out = whatPath(g.Display())
	}
	if g.Kind == "node" || g.Kind == "profile" || g.Kind == "provider" {
		out = append(out, crumbView{Label: "everything"})
	}
	out[len(out)-1].On = true
	return out
}

// ruleLogin: the one login that an approval or block made from a request applies to.
func ruleLogin(g airlock.Rule) airlock.Login {
	if len(g.What) != 1 {
		return airlock.Login{}
	}
	return g.What[0].Login
}

// ruleText uses the same sentences as the panel that creates rules.
func ruleText(g airlock.Rule, session string) string {
	if g.Kind == airlock.KindAny {
		return anyText(g)
	}
	r := withLogin(airlock.Request{AgentID: g.AgentID, Tool: g.Target, Path: g.TargetPath, Session: session, Includes: g.Includes}, ruleLogin(g))
	rule := decide.Rule{Dir: "allow", Who: "agent", What: g.Kind, Dur: "15m"}
	if g.Deny {
		rule.Dir = "deny"
	}
	if g.SessionOnly {
		rule.Who = "session"
		if session == "" {
			r.Session = "one session"
		}
	}
	if g.Kind == "node" || g.Kind == "profile" || g.Kind == "provider" || g.Kind == "tier" {
		rule.What = ruleNode + g.Target
	}
	if groupOf(g) != groupTime {
		rule.Dur = "always"
		return ruleLabel(r, rule)
	}
	return ruleSentence(r, rule)
}
