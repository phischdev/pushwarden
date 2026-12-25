package airlock

import (
	"encoding/json"
	"strings"
)

// Logins: Warden decides for each entry of the password store who may use it to log in, never for the whole
// tool. The namespace "login/" marks them, no matter which arguments the agent sends.

func IsLogin(tool string) bool { return strings.HasPrefix(strings.ToLower(tool), "login/") }

// Login is what the agent states for a login. It is only a claim; browser-login compares both with the store
// after the approval.
type Login struct{ Entry, Website string }

// LoginOf reads entry and website. false if something is missing or anything else is present: then everything
// must be shown one by one. Airlock's own field _airlock does not count.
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
