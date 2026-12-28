package decide

import (
	"slices"
	"strings"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/binding"
)

// Rule levels (three axes): "r|direction|who|what|duration", for example
// "r|deny|session|node:firetv:elevated|15m". The passkey covers the whole string (binding.Digest), so the page
// cannot send a broader rule than it showed.
const (
	ruleAllow, ruleDeny    = "allow", "deny"
	ruleSession, ruleAgent = "session", "agent"
	// All clients. "group:<name>" only where every call is approved one by one.
	ruleGroup, ruleEveryone = "group:", "everyone"
	ruleCall, ruleTool      = "call", "tool"
	// ruleNode comes before a node of the tool tree, "node:firetv" or "node:firetv:elevated".
	ruleNode            = "node:"
	rule15m, ruleAlways = "15m", "always"
	durationAlways      = int64(10 * 365 * 24 * time.Hour / time.Millisecond)
	durationQuarterHour = int64(15 * time.Minute / time.Millisecond)
)

// Rule is a rule level split into its parts.
type Rule struct{ Dir, Who, What, Dur string }

// ParseRule returns false for anything that is not a valid rule level.
func ParseRule(l Level) (Rule, bool) {
	p := strings.Split(string(l), "|")
	if len(p) != 5 || p[0] != "r" {
		return Rule{}, false
	}
	r := Rule{p[1], p[2], p[3], p[4]}
	group, isGroup := strings.CutPrefix(r.Who, ruleGroup)
	ok := (r.Dir == ruleAllow || r.Dir == ruleDeny) && (r.Who == ruleSession || r.Who == ruleAgent || r.Who == ruleEveryone || isGroup && group != "" && r.What == ruleCall) &&
		(r.What == ruleCall || r.What == ruleTool || strings.HasPrefix(r.What, ruleNode) && len(r.What) > len(ruleNode)) &&
		(r.Dur == rule15m || r.Dur == ruleAlways)
	return r, ok
}

func ruleLevel(dir, who, what, dur string) Level {
	return Level("r|" + dir + "|" + who + "|" + what + "|" + dur)
}

// ruleLevels returns all combinations that fit the request. Escalated requests can only be blocked, never
// broadly approved (Airlock exempts them from broad approvals anyway).
func ruleLevels(r airlock.Request) []Level {
	whos := []string{ruleAgent, ruleEveryone}
	if r.Session != "" {
		whos = append(whos, ruleSession)
	}
	if r.OneByOne() {
		return exactLevels(r)
	}
	whats := append([]string{ruleCall, ruleTool}, nodeWhats(r)...)
	dirs := []string{ruleAllow, ruleDeny}
	if r.Escalated {
		dirs = []string{ruleDeny}
	}
	var out []Level
	for _, dir := range dirs {
		for _, who := range whos {
			for _, what := range whats {
				for _, dur := range []string{rule15m, ruleAlways} {
					out = append(out, ruleLevel(dir, who, what, dur))
				}
			}
		}
	}
	return out
}

// exactLevels: only exactly this call can be approved. For a login, the whole tool would mean every entry in
// the password store. Blocks may be broader. Groups and all clients can be chosen and, if the agent sends one,
// the session.
func exactLevels(r airlock.Request) []Level {
	var out []Level
	add := func(dir, who, what string) {
		out = append(out, ruleLevel(dir, who, what, rule15m), ruleLevel(dir, who, what, ruleAlways))
	}
	whos := []string{ruleAgent}
	for _, g := range r.Groups {
		whos = append(whos, ruleGroup+g)
	}
	whos = append(whos, ruleEveryone)
	if r.Session != "" {
		whos = append(whos, ruleSession)
	}
	for _, who := range whos {
		if !r.Escalated {
			add(ruleAllow, who, ruleCall)
		}
		add(ruleDeny, who, ruleCall)
	}
	for _, what := range append([]string{ruleTool}, nodeWhats(r)...) {
		add(ruleDeny, ruleAgent, what)
	}
	return out
}

// nodeWhats returns the nodes above the tool as the What of a rule. "|" separates the axes and must not occur
// in it.
func nodeWhats(r airlock.Request) []string {
	var out []string
	for _, n := range r.Nodes {
		if n != "" && !strings.Contains(n, "|") {
			out = append(out, ruleNode+n)
		}
	}
	return out
}

// Levels lists the allowed levels, once first. Empty means: can only be denied.
func (d *Decider) Levels(r airlock.Request) []Level {
	if r.Kind != "call" {
		return nil
	}
	if _, err := binding.Digest(r, binding.Once); err != nil {
		return nil
	}
	ls := []Level{binding.Once}
	var rules []Level
	if d.cfg.Rules {
		rules = ruleLevels(r)
	}
	if r.Escalated {
		return append(ls, rules...)
	}
	ls = append(ls, rules...)
	if d.cfg.CallGrants {
		ls = append(ls, binding.Session, binding.For15m)
	}
	if d.cfg.harmless(r.Tool) && !r.OneByOne() {
		ls = append(ls, binding.Tool15m)
	}
	return ls
}

func (d *Decider) checkLevel(r airlock.Request, l Level) error {
	if !slices.Contains(d.Levels(r), l) {
		return ErrLevel
	}
	return nil
}

func grantFor(l Level) (*airlock.Grant, error) {
	if r, ok := ParseRule(l); ok {
		g := &airlock.Grant{Scope: r.What, DurationMS: durationQuarterHour, SessionOnly: r.Who == ruleSession, Deny: r.Dir == ruleDeny}
		if node, ok := strings.CutPrefix(r.What, ruleNode); ok {
			g.Scope, g.Node = "node", node
		}
		if r.Dur == ruleAlways {
			g.DurationMS = durationAlways
		}
		if group, ok := strings.CutPrefix(r.Who, ruleGroup); ok {
			g.Who = airlock.Node{Kind: "group", Name: group}
		} else if r.Who == ruleEveryone {
			g.Who = airlock.Node{Kind: "everyone"}
		}
		return g, nil
	}
	switch l {
	case binding.Once:
		return nil, nil
	case binding.Session:
		return &airlock.Grant{Scope: "call", DurationMS: 3600000, SessionOnly: true}, nil
	case binding.For15m:
		return &airlock.Grant{Scope: "call", DurationMS: 900000}, nil
	case binding.Tool15m:
		return &airlock.Grant{Scope: "tool", DurationMS: 900000}, nil
	}
	return nil, ErrLevel
}

// nameTarget: Airlock creates a node, and anything for all clients, only as a rule over lists. So the rule must name
// what it means: the tool, and with a node the client or the session, as Airlock names them in the request.
func nameTarget(g *airlock.Grant, r airlock.Request) error {
	if g != nil && g.Scope == "tool" && g.Who.Kind != "" {
		g.Tool = r.Tool
	}
	if g == nil || g.Scope != "node" || g.Who.Kind != "" {
		return nil
	}
	g.Who = airlock.Node{Kind: "agent", Name: r.AgentID}
	if g.SessionOnly {
		if r.SessionID == "" {
			return ErrLevel
		}
		g.Who, g.SessionOnly = airlock.Node{Kind: "session", Name: r.AgentID, Session: r.SessionID}, false
	}
	return nil
}

// IsAlways recognises the duration Warden gives an "always" rule. Airlock sets start and end separately, hence
// one minute of tolerance.
func IsAlways(d time.Duration) bool {
	return d >= time.Duration(durationAlways)*time.Millisecond-time.Minute
}
