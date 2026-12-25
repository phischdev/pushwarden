package web

import (
	"encoding/json"
	"net/url"
	"strings"

	"github.com/phischdev/pushwarden/internal/airlock"
)

// Logins: “agent-a wants to sign in to account.example.com” instead of a tool call. The agent claims the entry and
// the website; browser-login compares them with the vault after the approval and stops if they differ.

// loginServer: the name of the service that signs in (login/ in this repo).
const loginServer = "browser-login"

const loginCheck = "Compared with your vault after you approve. If it doesn’t match, nothing is filled in."

type loginView struct {
	Title   string `json:"title"`
	Website string `json:"website"`
	Check   string `json:"check"`
}

func viewLogin(r airlock.Request) *loginView {
	l, ok := loginOf(r)
	if !ok {
		return nil
	}
	return &loginView{Title: short(r.AgentID, nameLimit) + " wants to sign in to " + loginName(l), Website: short(l.Website, textLimit), Check: loginCheck}
}

// loginOf also returns false for overlong values. Truncated, the user would not see everything, so they are shown
// as arguments.
func loginOf(r airlock.Request) (airlock.Login, bool) {
	l, ok := airlock.LoginOf(r.Tool, r.Args)
	return l, ok && len(l.Entry) <= nameLimit && len(l.Website) <= textLimit
}

// withLogin gives a rebuilt request its login back, so rules and log use the same sentences.
func withLogin(r airlock.Request, l airlock.Login) airlock.Request {
	if l != (airlock.Login{}) {
		r.Args, _ = json.Marshal(map[string]string{"entry": l.Entry, "website": l.Website})
	}
	return r
}

// loginName: the host name of the website. If the entry has another name, it is added, because a website can have
// several.
func loginName(l airlock.Login) string {
	entry := short(l.Entry, nameLimit)
	u, err := url.Parse(l.Website)
	if err != nil || u.Hostname() == "" {
		return entry
	}
	host := short(u.Hostname(), nameLimit)
	if strings.EqualFold(host, entry) {
		return host
	}
	return host + " with “" + entry + "”"
}

// loginPath: browser-login › login › account.example.com
func loginPath(tool string, l airlock.Login) []crumbView {
	return []crumbView{{Label: loginServer}, {Label: short(lastPart(tool), nameLimit)}, {Label: short(l.Entry, nameLimit)}}
}

// exactChoices: only the last step can be approved, the broader ones only blocked (decide.exactLevels). Groups and
// all clients are offered, and the session last if the agent sends one.
func exactChoices(r airlock.Request, ns []string) *rulesView {
	rv := &rulesView{Who: []choiceView{{Key: "everyone", Label: "all clients"}},
		OnlyBlock: "These calls are approved one at a time, so this can only be blocked.",
		Neither:   "For more than one client, pick the last step under What."}
	login := airlock.IsLogin(r.Tool)
	if login {
		rv.OnlyBlock, rv.Neither = "Logins are approved one at a time, so this can only be blocked.", "For more than one client, pick a single login under What."
	}
	for _, g := range r.Groups {
		rv.Who = append(rv.Who, choiceView{Key: "group:" + g, Label: groupLabel(g)})
	}
	rv.Who = append(rv.Who, choiceView{Key: "agent", Label: short(r.AgentID, nameLimit)})
	if r.Session != "" {
		rv.Who = append(rv.Who, sessionChoice())
	}
	for i, n := range ns {
		if !login {
			rv.What = append(rv.What, choiceView{Key: n, Label: short(lastPart(n), nameLimit)})
		} else if i == 0 {
			rv.What = append(rv.What, choiceView{Key: n, Label: loginServer})
		}
	}
	rv.What = append(rv.What, choiceView{Key: "tool", Label: short(lastPart(r.Display()), nameLimit)})
	this := "this exact call"
	if l, ok := loginOf(r); ok {
		this = short(l.Entry, nameLimit)
	}
	rv.What = append(rv.What, choiceView{Key: "call", Label: this})
	return rv
}

func groupLabel(name string) string { return "all " + short(name, nameLimit) + " clients" }

// manyName: “group:agent-a” or “everyone” from a rule level, in words.
func manyName(who string) (string, bool) {
	if g, ok := strings.CutPrefix(who, "group:"); ok {
		return groupLabel(g), true
	}
	return "everyone", who == "everyone"
}
