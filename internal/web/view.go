package web

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/binding"
	"github.com/phischdev/pushwarden/internal/decide"
	"github.com/phischdev/pushwarden/internal/store"
)

const (
	nameLimit = 300
	textLimit = 2000
	// renewBefore: Mit der Sitzung endet auch die Push-Anmeldung, und zwar ohne jede Meldung.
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
	// More zählt offene Anfragen, die wegen maxShown fehlen.
	More int `json:"more"`
}

type factView struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// groupView trennt, was Airlock geprüft hat, von dem, was der Agent nur behauptet.
type groupView struct {
	Title string     `json:"title"`
	Facts []factView `json:"facts"`
}

type levelView struct {
	Level   string `json:"level"`
	Label   string `json:"label"`
	Primary bool   `json:"primary"`
	// Rule: Regel-Stufe (Für/Was/Dauer); die Seite zeigt sie als Auswahl, nicht als eigene Knöpfe.
	Rule        bool   `json:"rule,omitempty"`
	Deny        bool   `json:"deny,omitempty"`
	Scope       string `json:"scope,omitempty"`
	Covered     int    `json:"covered"`
	CoveredText string `json:"covered_text,omitempty"`
}

type requestView struct {
	ID string `json:"id"`
	// Shown ist leer, wenn die Anfrage nicht eindeutig und damit nicht freigebbar ist.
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
	// Rules: die Auswahl „Für“ und „Was“, engste zuerst. Fehlt, wenn keine Regel möglich ist.
	Rules *rulesView `json:"rules,omitempty"`
	// Chain: Wer-Kette für die Kopfzeile, z. B. „agent-a › project-x“ (Sitzung vom Agenten behauptet).
	Chain string `json:"chain,omitempty"`
	// Login: Die Anfrage ist ein Login, mit eigener Überschrift statt der Argumente.
	Login *loginView `json:"login,omitempty"`
}

type choiceView struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	// Claimed: vom Agenten nur behauptet (die Sitzung), nicht von Airlock geprüft.
	Claimed bool `json:"claimed,omitempty"`
}

type rulesView struct {
	Who  []choiceView `json:"who"`
	What []choiceView `json:"what"`
	// OnlyBlock und Neither erklären, warum bei einer Auswahl das Freigeben oder beides fehlt (nur, wo jeder Aufruf einzeln freigegeben wird).
	OnlyBlock string `json:"only_block,omitempty"`
	Neither   string `json:"neither,omitempty"`
}

type argsAnswer struct {
	// Shown sagt der Seite, ob die nachgeladenen Argumente noch zur angezeigten Anfrage gehören.
	Shown string   `json:"shown"`
	Args  argsView `json:"args"`
}

type logView struct {
	At      time.Time `json:"at"`
	Agent   string    `json:"agent"`
	Tool    string    `json:"tool"`
	Level   string    `json:"level"`
	Session string    `json:"session"`
	Result  string    `json:"result"`
}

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
			// Airlock nennt die Sitzung der wartenden Anfragen nicht, und verdeckte Werte sehen gleich aus.
			lv.CoveredText = coveredText(lv.Covered, l == binding.Session || l == binding.For15m && bytes.Contains(r.Args, []byte(redacted)))
		}
		v.Levels = append(v.Levels, lv)
	}
	if v.Rules != nil {
		dropSessionFact(&v)
	}
	return v, nil
}

// verifiedFacts: Was Airlock geprüft hat. Steht über der Anfrage der Pfad im Werkzeugbaum, nennt das den Namen beim
// Server, unter dem das Werkzeug wirklich läuft.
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

// chainFact: wer die Anfrage ausgelöst hat, „agent-a › browser-login › login“: der erste Agent, dann die Werkzeuge der
// Kette. Ein Agent, der anders heißt als der vorige, steht dabei.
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

// dropSessionFact: Mit Regeln steht die Sitzung als (behauptete) Brotkrume in der Zeile Who, nicht doppelt.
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
	}
	return "Unknown kind"
}

// pathText: Knoten und Pfade im Werkzeugbaum lesbar, "firetv:elevated:install-apk" -> "firetv › elevated › install-apk".
// Ein Rohname wird zu "mcpjungle › fire-tv__x".
func pathText(p string) string { return pathArrows.Replace(p) }

var pathArrows = strings.NewReplacer("/", " › ", ":", " › ")

// toolTitle: der Pfad im Werkzeugbaum, sonst der Rohname, wie Airlock ihn nennt.
func toolTitle(r airlock.Request) string {
	if r.Path != "" {
		return pathText(r.Path)
	}
	return r.Tool
}

// lastPart: "firetv:elevated" -> "elevated", "firetv" -> "firetv"
func lastPart(p string) string {
	if i := strings.LastIndexAny(p, "/:"); i >= 0 {
		return p[i+1:]
	}
	return p
}

// ruleNode: so steht ein Knoten in einer Regel-Stufe (decide).
const ruleNode = "node:"

// includesText: was eine Freigabe auf dem Knoten über includes mit einschließt, in Worten („read and write“).
func includesText(inc []string) string {
	var names []string
	for _, n := range inc {
		names = append(names, short(lastPart(n), nameLimit))
	}
	switch len(names) {
	case 0:
		return ""
	case 1:
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// ruleChoices: beide Zeilen als Brotkrumen von breit nach eng, englische Namen:
// Who „agent-a › project-x“, What „firetv › elevated › list-build-profiles“. Vorgewählt wird die engste.
func ruleChoices(r airlock.Request) *rulesView {
	// Knoten aus dem Werkzeugbaum, breit zuerst; "|" trennt in der Regel-Stufe die Achsen.
	var ns []string
	for _, n := range r.Nodes {
		if !strings.Contains(n, "|") {
			ns = append(ns, ruleNode+n)
		}
	}
	if r.OneByOne() {
		return exactChoices(r, ns)
	}
	rv := &rulesView{Who: []choiceView{{Key: "agent", Label: short(r.AgentID, nameLimit)}}}
	if r.Session != "" {
		rv.Who = append(rv.Who, sessionChoice())
	}
	for _, p := range ns {
		rv.What = append(rv.What, choiceView{Key: p, Label: short(lastPart(p), nameLimit)})
	}
	// Das Werkzeug ist die engste Stufe: ein eigenes „call“ (gleiche Argumente) wäre dasselbe.
	rv.What = append(rv.What, choiceView{Key: "tool", Label: short(lastPart(r.Display()), nameLimit)})
	return rv
}

// sessionChoice: die letzte Krume bei Who, wenn der Agent eine Sitzung schickt. Welche, steht oben in der Kette.
func sessionChoice() choiceView {
	return choiceView{Key: "session", Label: "this session", Claimed: true}
}

// sessionName: die Sitzung ohne den vorangestellten Agentennamen („agent-a:project-x“ -> „project-x“).
func sessionName(r airlock.Request) string {
	return strings.ReplaceAll(strings.TrimPrefix(r.Session, r.AgentID+":"), ":", " › ")
}

// chainText: Agent und, falls geschickt, die Sitzung als Pfad. Beginnt die Sitzung mit dem Agentennamen,
// steht er nur einmal da („agent-a:project-x“ -> „agent-a › project-x“).
func chainText(r airlock.Request) string {
	if r.Session == "" {
		return ""
	}
	rest := strings.TrimPrefix(r.Session, r.AgentID+":")
	return short(r.AgentID+" › "+strings.ReplaceAll(rest, ":", " › "), nameLimit)
}

// ruleLabel sagt in einem Satz, was die Regel bewirkt, z. B. „agent-a darf alles unter firetv › elevated
// 15 Minuten“ oder „Nie: agent-a darf dieses Werkzeug nicht“.
func ruleLabel(r airlock.Request, rule decide.Rule) string {
	s := ruleSentence(r, rule)
	if rule.Dur != "immer" {
		s = strings.TrimSuffix(s, limitedTime) + " for 15 min"
	}
	return s
}

// limitedTime: Wie lange eine bestehende Regel noch gilt, steht daneben; der Satz nennt keine Dauer.
const limitedTime = " for a limited time"

func ruleSentence(r airlock.Request, rule decide.Rule) string {
	tool := short(pathText(r.Display()), nameLimit)
	what := map[string]string{"call": "exactly this call of " + tool, "tool": tool}[rule.What]
	if what == "" {
		node := strings.TrimPrefix(rule.What, ruleNode)
		what = "everything under "
		if rule.Dir == "deny" {
			what = "anything under "
		}
		what += short(pathText(node), nameLimit)
		// Eine Freigabe folgt includes, eine Sperre nicht.
		if inc := includesText(r.Includes[node]); inc != "" && rule.Dir == "allow" {
			what += " (including " + inc + ")"
		}
	}
	who := short(r.AgentID, nameLimit)
	if rule.Who == "session" {
		who += " (only in session " + short(sessionName(r), nameLimit) + ")"
	}
	if many, ok := manyName(rule.Who); ok {
		who = many
	}
	use := " use "
	if l, ok := loginOf(r); ok && rule.What == "call" {
		use, what = " sign in to ", loginName(l)
	}
	switch {
	case rule.Dir == "allow" && rule.Dur == "immer":
		return who + " may always" + use + what
	case rule.Dir == "allow":
		return who + " may" + use + what + limitedTime
	case rule.Dur == "immer":
		return who + " may never" + use + what
	}
	return who + " may not" + use + what + limitedTime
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

// notices sind die Hinweise über der Liste.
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
	// Kann Warden den Zustand nicht lesen, gilt das Notfall-Aus als aktiv.
	halted, err := a.cfg.Decider.Halted(ctx)
	if err != nil {
		a.logError("Notfall-Aus nicht lesbar", err)
	}
	turn := a.selection.begin()
	reqs, perr := a.cfg.Airlock.Pending(ctx)
	v := stateView{Now: a.now().UTC(), Airlock: perr == nil, Halted: halted, PushKey: a.cfg.Pusher.PublicKey(), Requests: []requestView{}}
	if perr != nil {
		reqs = nil
	}
	// Älteste zuerst: Neues erscheint darunter und schiebt keinen Knopf unter dem Finger weg.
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

func (a *App) viewLog(ctx context.Context) ([]logView, error) {
	es, err := a.cfg.Store.Log(ctx, 200)
	if err != nil {
		return nil, err
	}
	ss, err := a.cfg.Store.Sessions(ctx, a.now())
	if err != nil {
		return nil, err
	}
	names := map[string]string{"": ""}
	for _, s := range ss {
		names[s.ID] = s.Name
	}
	out := make([]logView, 0, len(es))
	for _, e := range es {
		name, ok := names[e.SessionID]
		if !ok {
			name = "ended session"
		}
		out = append(out, logView{At: e.At, Agent: short(e.Agent, nameLimit), Tool: short(e.Tool, nameLimit),
			Level: levelLabels[binding.Level(e.Level)], Session: name, Result: resultText(e.Result)})
	}
	return out, nil
}

// noReason: Diesen Text setzt der Airlock-Patch no-reason-waits ein, wenn der Agent keinen Grund nennt.
const noReason = "(no reason given)"

func withoutReason(s string) bool { return s == noReason }

func reasonText(s string) string {
	if withoutReason(s) {
		return noReason
	}
	return s
}

// legacyResults: Frühe Versionen von Warden haben deutsch protokolliert.
var legacyResults = map[string]string{
	"freigegeben": "approved", "freigegeben, Antwort unvollständig": "approved, answer incomplete", "mitfreigegeben": "approved along",
	"wird freigegeben": "approving", "unklar": "unclear", "unklar, Warden wurde beim Freigeben unterbrochen": "unclear, Warden was interrupted while approving",
	"abgelehnt": "denied", "abgelehnt und gesperrt": "denied and blocked", "mitgesperrt": "blocked along", "Ablehnung unklar": "denial unclear",
	"abgelehnt durch Notfall-Aus": "denied by emergency stop", "Notfall-Aus": "emergency stop",
	"Notfall-Aus, nicht alles abgelehnt oder widerrufen": "emergency stop, not everything denied or revoked",
	"verspätete Zeitfreigabe bei Notfall-Aus widerrufen": "late timed approval revoked during emergency stop",
	"Notfall-Aus aufgehoben":                             "emergency stop lifted", "schon erledigt": "already done", "Anfrage geändert": "request changed",
	"gesperrt durch Notfall-Aus": "blocked by emergency stop", "Stufe nicht erlaubt": "level not allowed",
	"Passkey-Prüfung ungültig": "passkey check invalid", "fehlgeschlagen": "failed",
}

func resultText(s string) string {
	if en, ok := legacyResults[s]; ok {
		return en
	}
	return s
}
