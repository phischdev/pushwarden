package web

import (
	"strings"

	"github.com/phischdev/pushwarden/internal/airlock"
)

// pathText makes nodes and paths of the tool tree readable: "firetv:elevated:install-apk" -> "firetv › elevated ›
// install-apk". A raw name becomes "mcpjungle › fire-tv__x".
func pathText(p string) string { return pathArrows.Replace(p) }

var pathArrows = strings.NewReplacer("/", " › ", ":", " › ")

// toolTitle: the path in the tool tree, or else the raw name Airlock uses.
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

// sessionName: the session without the agent name in front (“agent-a:project-x” -> “project-x”).
func sessionName(r airlock.Request) string {
	return strings.ReplaceAll(strings.TrimPrefix(r.Session, r.AgentID+":"), ":", " › ")
}

// chainText: the agent and, if sent, the session as a path. If the session starts with the agent name, that name
// appears only once (“agent-a:project-x” -> “agent-a › project-x”).
func chainText(r airlock.Request) string {
	if r.Session == "" {
		return ""
	}
	rest := strings.TrimPrefix(r.Session, r.AgentID+":")
	return short(r.AgentID+" › "+strings.ReplaceAll(rest, ":", " › "), nameLimit)
}
