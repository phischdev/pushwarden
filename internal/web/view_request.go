package web

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/binding"
	"github.com/phischdev/pushwarden/internal/decide"
	"github.com/phischdev/pushwarden/internal/store"
)

var levelLabels = map[binding.Level]string{
	binding.Once: "Once", binding.Session: "This session", binding.For15m: "15 minutes",
	binding.Tool15m: "Whole tool, 15 minutes",
}

func shownOf(r airlock.Request) string {
	d, err := binding.ShownDigest(r)
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(d[:])
}

func (a *App) viewRequest(ctx context.Context, cover *decide.Coverage, r airlock.Request, halted bool) (requestView, error) {
	claim, err := a.cfg.Store.ClaimState(ctx, r.ID)
	if err != nil {
		return requestView{}, err
	}
	v := requestView{
		ID: r.ID, Shown: shownOf(r), Kind: kindLabel(r.Kind), Tool: short(toolTitle(r), nameLimit), Args: viewArgs(r.Args, false),
		Groups:  []groupView{{"verified", verifiedFacts(r)}},
		Created: r.CreatedAt.UTC(), Expires: r.ExpiresAt.UTC(), Notices: []string{}, Levels: []levelView{}, Deny: "Deny",
	}
	v.Chain, v.Login = chainText(r), viewLogin(r)
	var claimed []factView
	for _, f := range []factView{{"Session", r.Session}, {"Reason", reasonText(r.Reason)}, {"Note", r.Note}} {
		if f.Value != "" {
			text, cut := visible(f.Value, true, textLimit)
			if cut {
				text += " … (truncated)"
			}
			claimed = append(claimed, factView{f.Label, text})
		}
	}
	if claimed != nil {
		v.Groups = append(v.Groups, groupView{"claimed by the agent", claimed})
	}
	if r.Escalated {
		v.Escalation = "Flagged by a security check in Airlock."
		if r.EscalationReason != "" {
			v.Escalation = "Flagged by a security check in Airlock: " + short(r.EscalationReason, textLimit)
		}
	}

	levels := a.cfg.Decider.Levels(r)
	expired := !r.ExpiresAt.IsZero() && !a.now().Before(r.ExpiresAt)
	switch {
	case expired:
		v.Notices = append(v.Notices, "The request has expired.")
	case claim == store.ClaimUnclear:
		v.Notices = append(v.Notices, "Outcome unclear: Warden sent the approval but got no clear answer. You can only deny.")
	case claim == store.ClaimSent:
		v.Notices = append(v.Notices, "The approval is on its way. If this stays, the outcome is unclear and you can only deny.")
	case claim == store.ClaimDone:
		v.Notices = append(v.Notices, "Already done.")
	case r.Kind == "result":
		v.Notices = append(v.Notices, "The tool has run and its result is held back. Warden can't show the result, so you can only deny it here.")
	case r.Kind != "call":
		v.Notices = append(v.Notices, "This is not a tool call. You can only deny it here.")
	case len(levels) == 0:
		v.Notices = append(v.Notices, "The request can't be read unambiguously. You can only deny it.")
	}
	if hasForeignLetters(r) {
		v.Notices = append(v.Notices, "Contains look-alike foreign characters. They are shown in ⟨ ⟩.")
	}
	if bytes.Contains(r.Args, []byte(redacted)) {
		v.Notices = append(v.Notices, "Airlock hides at least one value. What really runs there is not visible here.")
	}
	if halted || expired || claim != store.ClaimNone {
		return v, nil
	}
	for _, l := range levels {
		if rule, ok := decide.ParseRule(l); ok {
			v.Levels = append(v.Levels, levelView{Level: string(l), Label: ruleLabel(r, rule), Rule: true, Deny: rule.Dir == "deny"})
			if v.Rules == nil {
				v.Rules = ruleChoices(r)
			}
			continue
		}
		lv := levelView{Level: string(l), Label: levelLabels[l], Primary: l == binding.Once, Scope: scopeText(r, l)}
		if l != binding.Once {
			lv.Covered = cover.Covered(r, l)
			// Airlock does not name the session of waiting requests, and hidden values all look the same.
			lv.CoveredText = coveredText(lv.Covered, l == binding.Session || l == binding.For15m && bytes.Contains(r.Args, []byte(redacted)))
		}
		v.Levels = append(v.Levels, lv)
	}
	if v.Rules != nil {
		dropSessionFact(&v)
	}
	return v, nil
}

// verifiedFacts: what Airlock verified. If the title shows the path in the tool tree, this names the tool as its
// server knows it.
func verifiedFacts(r airlock.Request) []factView {
	out := []factView{{"Agent", short(r.AgentID, nameLimit)}}
	if t := chainFact(r.Chain); t != "" {
		out = append(out, factView{"Started by", t})
	}
	if r.Path != "" {
		out = append(out, factView{"Server tool", short(r.Tool, nameLimit)})
	}
	return out
}

// chainFact: who started the request, “agent-a › browser-login › login”: the first agent, then the tools of the
// chain. An agent is named again when it differs from the previous one.
func chainFact(chain []airlock.Step) string {
	var parts []string
	last := ""
	for _, s := range chain {
		if s.Agent != last {
			parts = append(parts, short(s.Agent, nameLimit))
			last = s.Agent
		}
		tool := s.Tool
		if s.Path != "" {
			tool = s.Path
		}
		parts = append(parts, short(pathText(tool), nameLimit))
	}
	return strings.Join(parts, " › ")
}

// dropSessionFact: with rules, the (claimed) session is already a breadcrumb in the Who row.
func dropSessionFact(v *requestView) {
	groups := v.Groups[:0]
	for _, g := range v.Groups {
		g.Facts = slices.DeleteFunc(g.Facts, func(f factView) bool { return g.Title == "claimed by the agent" && f.Label == "Session" })
		if len(g.Facts) > 0 {
			groups = append(groups, g)
		}
	}
	v.Groups = groups
}

func kindLabel(kind string) string {
	switch kind {
	case "call":
		return "Tool call"
	case "plan":
		return "Plan"
	case "question":
		return "Question"
	case "result":
		return "Read result"
	}
	return "Unknown kind"
}

func scopeText(r airlock.Request, l binding.Level) string {
	agent, tool := short(r.AgentID, nameLimit), short(toolTitle(r), nameLimit)
	switch l {
	case binding.Session:
		return "Allows only this exact request with the same arguments, in this agent session, for at most 1 hour."
	case binding.For15m:
		return "Allows only this exact request with the same arguments, in all sessions of " + agent + "."
	case binding.Tool15m:
		return fmt.Sprintf("Agent %s, tool %s: all arguments, all sessions.", agent, tool)
	}
	return ""
}

func coveredText(n int, atMost bool) string {
	prefix := "Also approves "
	if atMost {
		prefix = "Also approves up to "
	}
	switch n {
	case 0:
		return "No other matching request is waiting."
	case 1:
		return prefix + "1 more waiting request right away."
	}
	return fmt.Sprintf("%s%d more waiting requests right away.", prefix, n)
}
