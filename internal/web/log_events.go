package web

import (
	"strconv"
	"strings"

	"github.com/phischdev/pushwarden/internal/decide"
	"github.com/phischdev/pushwarden/internal/store"
)

// Events in Warden itself that belong to no call. The Log tab lists them as rows of their own: the user should
// notice a passkey code or an emergency stop they know nothing about.

const kindEvent = "event"

// eventNotes: which results in Warden's log get a row of their own, with a sentence about each. Everything else
// there is a decision about a call and is shown at that call.
var eventNotes = map[string]string{
	decide.ResultHalt:           "Everything waiting was denied. Nothing runs until it’s lifted.",
	decide.ResultHaltIncomplete: "Some requests or rules may still be active.",
	decide.ResultSwept:          "An approval that arrived late was taken back.",
	decide.ResultResumed:        "Calls can run again.",
	decide.ResultPasskeyCode:    "With it, a new device can approve calls. If that wasn’t you, use Emergency stop and check your passkeys in Settings.",
	decide.ResultPasskeyRemoved: "It can no longer approve anything. If that wasn’t you, use Emergency stop and check your passkeys in Settings.",
	decide.ResultRevoked:        "",
	decide.ResultUnblocked:      "",
	decide.ResultPaused:         "Its calls through Warden are blocked until you resume it.",
	decide.ResultCeremony:       "A passkey check failed or took too long. Nothing was approved.",
}

// buildEvents: newest first, as the log returns them.
func buildEvents(log []store.LogEntry, names map[string]string) []activityView {
	out := []activityView{}
	for i, e := range log {
		result := e.Result
		note, ok := eventNotes[result]
		if result == decide.ResultUnclear && e.RequestID == "" {
			// Approvals name their request and are shown at the call; only a lifted rule has none.
			note, ok = "Airlock didn’t confirm that this rule was lifted. Check whether it is still there.", true
		}
		if !ok {
			continue
		}
		v := activityView{ID: "event-" + strconv.FormatInt(e.At.UnixMilli(), 10) + "-" + strconv.Itoa(len(log)-i), At: e.At.UTC(),
			Agent: short(e.Agent, nameLimit), Tool: short(e.Tool, nameLimit), Reason: note, Outcome: result, Kind: kindEvent,
			Who: []crumbView{}, What: []crumbView{}}
		if e.SessionID != "" {
			if v.By = names[e.SessionID]; v.By == "" {
				v.By = "ended session"
			}
		}
		if e.Agent != "" {
			v.Who = whoPath(e.Agent, e.AgentSession)
		}
		if strings.TrimSpace(e.Tool) != "" {
			v.What = whatPath(e.Tool)
		}
		out = append(out, v)
	}
	return out
}

// mergeEvents sorts the events in between the calls, both newest first.
func mergeEvents(calls, events []activityView) []activityView {
	out := make([]activityView, 0, len(calls)+len(events))
	for _, c := range calls {
		for len(events) > 0 && !events[0].At.Before(c.At) {
			out, events = append(out, events[0]), events[1:]
		}
		out = append(out, c)
	}
	return append(out, events...)
}
