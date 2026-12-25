package web

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/decide"
	"github.com/phischdev/pushwarden/internal/store"
)

// Reiter „Rules“: Freigaben und Sperren lesen und aufheben. Einzige Quelle ist Airlock; aus Wardens Protokoll
// kommt nur dazu, von welchem Gerät und für welche Sitzung eine Regel angelegt wurde.

// RuleSource: airlock.Client erfüllt es.
type RuleSource interface {
	Rules(ctx context.Context) ([]airlock.Rule, error)
	RevokeGrant(ctx context.Context, id string) error
}

// Abschnitte des Reiters, jede Regel steht in genau einem.
const (
	groupTime    = "time"    // hat ein Ende, auch wenn sie nur für eine Sitzung gilt
	groupSession = "session" // ohne Ende, aber an eine Sitzung gebunden
	groupAlways  = "always"
)

type ruleView struct {
	ID    string `json:"id"`
	Group string `json:"group"`
	Deny  bool   `json:"deny"`
	// Who und What wie im Bedienfeld, von breit nach eng; On: hierauf gilt die Regel.
	Who  []crumbView `json:"who"`
	What []crumbView `json:"what"`
	// Exact: nur dieser Aufruf mit genau diesen Argumenten.
	Exact bool `json:"exact,omitempty"`
	// Includes: was eine Freigabe über includes zusätzlich einschließt, in Worten („write and read“).
	Includes string `json:"includes,omitempty"`
	// Website: Die Regel gilt genau einem Login auf dieser Seite.
	Website string `json:"website,omitempty"`
	// Text: in einem Satz, für Rückfragen und Vorlesehilfen.
	Text    string     `json:"text"`
	Expires *time.Time `json:"expires,omitempty"`
	Created *time.Time `json:"created,omitempty"`
	// By: das Gerät, mit dem sie angelegt wurde, solange Wardens Protokoll das noch weiß (90 Tage).
	By string `json:"by,omitempty"`
	// Clash: eine Sperre nimmt dieser Freigabe die Wirkung, ganz oder teilweise.
	Clash *clashView `json:"clash,omitempty"`
}

func (a *App) ruleSource(w http.ResponseWriter) (RuleSource, bool) {
	rs, ok := a.cfg.Airlock.(RuleSource)
	if !ok {
		writeJSON(w, http.StatusNotImplemented, apiError{"Rules are not available here.", "internal"})
	}
	return rs, ok
}

func (a *App) rules(w http.ResponseWriter, r *http.Request) {
	rs, ok := a.ruleSource(w)
	if !ok {
		return
	}
	list, err := rs.Rules(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	decisions, err := a.cfg.Store.Log(r.Context(), decisionRows)
	if err != nil {
		a.fail(w, err)
		return
	}
	names, err := a.sessionNames(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	// Ohne Policy fehlen nur die Hinweise auf Überschneidungen, die Regeln selbst stehen trotzdem da.
	var p *airlock.Policy
	if src, ok := a.cfg.Airlock.(policySource); ok {
		if got, err := a.policy.get(r.Context(), src, a.now()); err == nil {
			p = &got
		} else {
			slog.Warn("Policy für die Regeln nicht lesbar", "fehler", err)
		}
	}
	writeJSON(w, http.StatusOK, viewRules(list, list, decisions, names, p))
}

// viewRules ordnet nach Abschnitt; darin bald Ablaufendes zuerst, sonst das Neueste. all: auch die Sperren, die nicht
// in list stehen, aber eine Freigabe darin schneiden können.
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

// groupOf: „always“ ist in Airlock eine Freigabe mit fester, sehr langer Laufzeit. Erkannt wird sie an genau
// dieser Laufzeit, die Warden beim Anlegen mitgibt, nicht daran, wie lange sie noch gilt.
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

// ruleLogin: der eine Login, dem eine Freigabe oder Sperre an einer Anfrage gilt.
func ruleLogin(g airlock.Rule) airlock.Login {
	if len(g.What) != 1 {
		return airlock.Login{}
	}
	return g.What[0].Login
}

// ruleText nutzt dieselben Sätze wie das Bedienfeld beim Anlegen.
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
		rule.Dur = "immer"
		return ruleLabel(r, rule)
	}
	return ruleSentence(r, rule)
}

func (a *App) findRule(ctx context.Context, rs RuleSource, id string) (airlock.Rule, error) {
	list, err := rs.Rules(ctx)
	if err != nil {
		return airlock.Rule{}, err
	}
	if i := slices.IndexFunc(list, func(g airlock.Rule) bool { return g.ID == id }); i >= 0 {
		return list[i], nil
	}
	return airlock.Rule{}, airlock.ErrGone
}

var errNeedsPasskey = errors.New("web: Sperre aufheben braucht einen Passkey")

// revokeRule hebt eine Freigabe auf. Das nimmt nur Rechte weg, darum genügt die Sitzung. Eine Sperre aufzuheben
// lockert dagegen den Schutz (eine breitere Freigabe daneben gälte sofort wieder), das geht nur mit Passkey.
func (a *App) revokeRule(w http.ResponseWriter, r *http.Request) {
	rs, ok := a.ruleSource(w)
	if !ok {
		return
	}
	g, err := a.findRule(r.Context(), rs, r.PathValue("id"))
	if err == nil && g.Deny {
		err = errNeedsPasskey
	}
	if err == nil {
		err = rs.RevokeGrant(r.Context(), g.ID)
	}
	if errors.Is(err, errNeedsPasskey) {
		writeJSON(w, http.StatusForbidden, apiError{"Lifting a block needs your passkey.", "passkey"})
		return
	}
	if err != nil {
		a.failRule(w, err)
		return
	}
	s := SessionFrom(r.Context())
	slog.Info("Regel widerrufen", "sitzung", short(s.Name, nameLimit))
	a.cfg.Decider.Record(r.Context(), store.LogEntry{SessionID: s.ID, Agent: ruleAgent(g), Tool: ruleTool(g), Result: decide.ResultRevoked})
	writeJSON(w, http.StatusOK, answer{"Approval revoked. Matching calls ask again."})
}

func (a *App) unblockBegin(w http.ResponseWriter, r *http.Request) {
	rs, ok := a.ruleSource(w)
	if !ok {
		return
	}
	g, err := a.findRule(r.Context(), rs, r.PathValue("id"))
	if err == nil && !g.Deny {
		err = airlock.ErrGone
	}
	if err != nil {
		a.failRule(w, err)
		return
	}
	ca, err := a.cfg.Decider.BeginUnblock(r.Context(), SessionFrom(r.Context()).ID, g.ID)
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ca)
}

func (a *App) unblockFinish(w http.ResponseWriter, r *http.Request) {
	rs, ok := a.ruleSource(w)
	if !ok {
		return
	}
	id := r.PathValue("id")
	entry := store.LogEntry{SessionID: SessionFrom(r.Context()).ID}
	err := a.cfg.Decider.FinishUnblock(r.Context(), id, r, &entry, func(ctx context.Context) error {
		g, err := a.findRule(ctx, rs, id)
		if err != nil {
			return err
		}
		entry.Agent, entry.Tool = ruleAgent(g), ruleTool(g)
		return rs.RevokeGrant(ctx, id)
	})
	if err != nil {
		a.failRule(w, err)
		return
	}
	writeJSON(w, http.StatusOK, answer{"Block lifted."})
}

// failRule: „gibt es nicht mehr“ heißt hier, dass die Regel weg ist, nicht eine Anfrage.
func (a *App) failRule(w http.ResponseWriter, err error) {
	if errors.Is(err, airlock.ErrGone) {
		writeJSON(w, http.StatusNotFound, apiError{"This rule is already gone.", "gone"})
		return
	}
	a.fail(w, err)
}
