package web

import (
	"testing"

	"github.com/phischdev/pushwarden/internal/decide"
)

// The server accepts only levels it offers for the request itself; the page cannot send anything broader.
func TestPanelOnlyAcceptsOfferedLevels(t *testing.T) {
	r := request("r1", "firetv/elevated:install-apk", `{}`)
	r.Nodes = []string{"firetv:elevated"}
	esc := request("r2", "firetv/elevated:install-apk", `{}`)
	esc.Escalated = true
	s := newSite(t, decide.Config{Rules: true}, r, esc)
	reqs := s.state().Requests
	for _, l := range []string{"r|allow|agent|node:firetv|15m", "r|allow|session|tool|15m", "r|allow|agent|node:mail|always"} {
		s.fail(403, "level", "POST", "/api/requests/r1/begin", beginBody(l, reqs[0].Shown))
	}
	s.begin(reqs[0], "r|allow|agent|node:firetv:elevated|15m")
	// Suspicious: only block, never approve broadly.
	s.fail(403, "level", "POST", "/api/requests/r2/begin", beginBody("r|allow|agent|tool|15m", reqs[1].Shown))
	s.begin(reqs[1], "r|deny|agent|tool|always")
}
