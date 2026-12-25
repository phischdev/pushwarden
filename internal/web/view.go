package web

import (
	"context"
	"slices"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/store"
)

const (
	nameLimit = 300
	textLimit = 2000
	// renewBefore: when the session ends, push notifications stop too, without any message.
	renewBefore = 5 * 24 * time.Hour
)

type noticeView struct {
	Code string `json:"code"`
	Text string `json:"text"`
}

type stateView struct {
	Now      time.Time     `json:"now"`
	Airlock  bool          `json:"airlock"`
	Halted   bool          `json:"halted"`
	PushKey  string        `json:"push_key"`
	Notices  []noticeView  `json:"notices"`
	Requests []requestView `json:"requests"`
	// More counts open requests left out because of maxShown.
	More int `json:"more"`
}

type factView struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// groupView separates what Airlock verified from what the agent only claims.
type groupView struct {
	Title string     `json:"title"`
	Facts []factView `json:"facts"`
}

type levelView struct {
	Level   string `json:"level"`
	Label   string `json:"label"`
	Primary bool   `json:"primary"`
	// Rule: a rule level (who, what, how long); the page shows it as a selection, not as its own button.
	Rule        bool   `json:"rule,omitempty"`
	Deny        bool   `json:"deny,omitempty"`
	Scope       string `json:"scope,omitempty"`
	Covered     int    `json:"covered"`
	CoveredText string `json:"covered_text,omitempty"`
}

type requestView struct {
	ID string `json:"id"`
	// Shown is empty if the request is ambiguous and so cannot be approved.
	Shown      string      `json:"shown"`
	Kind       string      `json:"kind"`
	Tool       string      `json:"tool"`
	Groups     []groupView `json:"groups"`
	Escalation string      `json:"escalation,omitempty"`
	Args       argsView    `json:"args"`
	Created    time.Time   `json:"created"`
	Expires    time.Time   `json:"expires"`
	Notices    []string    `json:"notices"`
	Levels     []levelView `json:"levels"`
	Deny       string      `json:"deny"`
	// Rules: the choices for who and what. Missing if no rule is possible.
	Rules *rulesView `json:"rules,omitempty"`
	// Chain: who asks, for the header line, e.g. “agent-a › project-x” (the session is claimed by the agent).
	Chain string `json:"chain,omitempty"`
	// Login: the request is a login, with its own title instead of the arguments.
	Login *loginView `json:"login,omitempty"`
}

type choiceView struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	// Claimed: only claimed by the agent (the session), not verified by Airlock.
	Claimed bool `json:"claimed,omitempty"`
}

type rulesView struct {
	Who  []choiceView `json:"who"`
	What []choiceView `json:"what"`
	// OnlyBlock and Neither explain why a selection cannot be approved, or neither approved nor blocked (only
	// where every call is approved one at a time).
	OnlyBlock string `json:"only_block,omitempty"`
	Neither   string `json:"neither,omitempty"`
}

type argsAnswer struct {
	// Shown tells the page whether the loaded arguments still belong to the request it displays.
	Shown string   `json:"shown"`
	Args  argsView `json:"args"`
}

// notices are the hints above the list.
func (a *App) notices(ctx context.Context, s store.Session, up, halted bool) ([]noticeView, error) {
	out := []noticeView{}
	if !up {
		out = append(out, noticeView{"airlock_down", "Airlock is unreachable. Nothing can be approved right now. Warden keeps trying."})
	}
	if halted {
		out = append(out, noticeView{"halted", "Emergency stop is on. Nothing gets approved until you lift it."})
	}
	if left := s.ExpiresAt.Sub(a.now()); left <= renewBefore {
		out = append(out, noticeView{"session_ends", "Please sign in again, or notifications will stop."})
	}
	ps, err := a.cfg.Store.Passkeys(ctx)
	if err != nil {
		return nil, err
	}
	if len(ps) < 2 {
		out = append(out, noticeView{"reserve", "There is only one passkey. Add a second one as a backup, or you'll be locked out if you lose it."})
	}
	return out, nil
}

func (a *App) viewState(ctx context.Context, s store.Session) (stateView, error) {
	// If Warden cannot read the state, the emergency stop counts as on.
	halted, err := a.cfg.Decider.Halted(ctx)
	if err != nil {
		a.logError("emergency stop not readable", err)
	}
	turn := a.selection.begin()
	reqs, perr := a.cfg.Airlock.Pending(ctx)
	v := stateView{Now: a.now().UTC(), Airlock: perr == nil, Halted: halted, PushKey: a.cfg.Pusher.PublicKey(), Requests: []requestView{}}
	if perr != nil {
		reqs = nil
	}
	// Oldest first: new requests appear below and never push a button away from under the finger.
	slices.SortStableFunc(reqs, func(x, y airlock.Request) int { return x.CreatedAt.Compare(y.CreatedAt) })
	shown := reqs
	if perr == nil {
		shown = a.selection.pick(turn, reqs)
	}
	v.More = len(reqs) - len(shown)
	cover := a.cfg.Decider.Coverage(reqs)
	for _, r := range shown {
		rv, err := a.viewRequest(ctx, cover, r, halted)
		if err != nil {
			return v, err
		}
		v.Requests = append(v.Requests, rv)
	}
	v.Notices, err = a.notices(ctx, s, perr == nil, halted)
	return v, err
}
