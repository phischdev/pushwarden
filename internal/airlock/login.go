package airlock

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"
)

// Logins: Wer sich mit einem Eintrag aus dem Passwortspeicher anmelden darf, entscheidet Warden je Eintrag, nie für das
// ganze Werkzeug. Zu erkennen sind sie am Namensraum „login/“, unabhängig von den Argumenten, die der Agent schickt.

func IsLogin(tool string) bool { return strings.HasPrefix(strings.ToLower(tool), "login/") }

// Login: was der Agent zum Anmelden angibt. Behauptet; browser-login vergleicht beides nach der Freigabe mit dem Speicher.
type Login struct{ Entry, Website string }

// LoginOf liest Eintrag und Webseite. false, wenn etwas fehlt oder noch etwas anderes dabei ist: Dann muss alles
// einzeln zu sehen sein. Airlocks eigenes Feld _airlock zählt nicht.
func LoginOf(tool string, args json.RawMessage) (Login, bool) {
	if !IsLogin(tool) {
		return Login{}, false
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(args, &m) != nil {
		return Login{}, false
	}
	delete(m, "_airlock")
	var l Login
	if len(m) != 2 || json.Unmarshal(m["entry"], &l.Entry) != nil || json.Unmarshal(m["website"], &l.Website) != nil {
		return Login{}, false
	}
	return l, strings.TrimSpace(l.Entry) != "" && strings.TrimSpace(l.Website) != ""
}

// policyAge: Die Policy ändert sich nur mit der Konfiguration, und Airlock rechnet spürbar daran.
const policyAge = time.Minute

// policyRetry: so lange nach einem gescheiterten Abruf nicht wieder fragen.
const policyRetry = 10 * time.Second

// cachedPolicy: höchstens policyAge alt. false, wenn Airlock sie noch nie geliefert hat.
func (c *Client) cachedPolicy(ctx context.Context) (Policy, bool) {
	c.policyMu.Lock()
	defer c.policyMu.Unlock()
	now := time.Now()
	// Nach einem Fehlschlag erst nach policyRetry wieder fragen, sonst kostete jede Anfrage einen Versuch mehr.
	if (c.policyAt.IsZero() || now.Sub(c.policyAt) >= policyAge) && now.Sub(c.policyTried) >= policyRetry {
		c.policyTried = now
		if p, err := c.Policy(ctx); err == nil {
			c.policy, c.policyAt = p, now
		}
	}
	return c.policy, !c.policyAt.IsZero()
}

// addPolicy ergänzt Pfad und Knoten aus dem Werkzeugbaum und, wo sich nur einzeln freigeben lässt, die Gruppen des
// Clients. Gelingt es nicht, fehlt nur diese Auswahl; freigeben lässt sich dann noch das Werkzeug.
func (c *Client) addPolicy(ctx context.Context, reqs []Request) {
	if len(reqs) == 0 {
		return
	}
	p, ok := c.cachedPolicy(ctx)
	if !ok {
		return
	}
	for i := range reqs {
		for k, s := range reqs[i].Chain {
			if t, ok := p.Tool(s.Tool); ok {
				reqs[i].Chain[k].Path = t.Path
			}
		}
		if t, ok := p.Tool(reqs[i].Tool); ok {
			reqs[i].Path, reqs[i].Nodes = t.Path, t.Nodes()
			for _, n := range reqs[i].Nodes {
				if inc := p.Includes(n); inc != nil {
					if reqs[i].Includes == nil {
						reqs[i].Includes = map[string][]string{}
					}
					reqs[i].Includes[n] = inc
				}
			}
		}
		if reqs[i].OneByOne() {
			reqs[i].Groups = groupsFor(p, reqs[i].AgentID)
		}
	}
}

// PathOf: der Pfad eines Werkzeugs zum Anzeigen, sonst der Rohname.
func PathOf(p Policy, original string) string {
	if t, ok := p.Tool(original); ok {
		return t.Path
	}
	return original
}

// groupsFor: größte zuerst, wie überall von breit nach eng. Eine Gruppe mit nur einem Client wäre dasselbe wie dieser.
func groupsFor(p Policy, agent string) []string {
	var out []string
	for name, members := range p.Groups {
		// "|" trennt in Wardens Stufen die Achsen.
		if len(members) > 1 && slices.Contains(members, agent) && !strings.Contains(name, "|") {
			out = append(out, name)
		}
	}
	slices.SortFunc(out, func(a, b string) int {
		if d := len(p.Groups[b]) - len(p.Groups[a]); d != 0 {
			return d
		}
		return strings.Compare(a, b)
	})
	return out
}
