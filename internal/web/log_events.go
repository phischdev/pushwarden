package web

import (
	"strconv"
	"strings"

	"github.com/phischdev/pushwarden/internal/decide"
	"github.com/phischdev/pushwarden/internal/store"
)

// Ereignisse in Warden selbst, die zu keinem Aufruf gehören. Im Reiter „Log“ stehen sie als eigene Zeilen: Ein
// Passkey-Code oder ein Notfall-Aus, von dem der Nutzer nichts weiß, soll ihm auffallen.

const kindEvent = "event"

// eventNotes: welche Ergebnisse aus Wardens Protokoll eigene Zeilen sind, und ein Satz dazu. Alles andere dort
// sind Entscheidungen über einen Aufruf; die stehen an dessen Zeile.
var eventNotes = map[string]string{
	decide.ResultHalt:           "Everything waiting was denied. Nothing runs until it’s lifted.",
	decide.ResultHaltIncomplete: "Some requests or rules may still be active.",
	decide.ResultSwept:          "An approval that arrived late was taken back.",
	decide.ResultResumed:        "Calls can run again.",
	decide.ResultPasskeyCode:    "With it, a new device can approve calls. If that wasn’t you, use Emergency stop and check your passkeys in Settings.",
	decide.ResultRevoked:        "",
	decide.ResultUnblocked:      "",
	decide.ResultPaused:         "Its calls through Warden are blocked until you resume it.",
	decide.ResultCeremony:       "A passkey check failed or took too long. Nothing was approved.",
}

// buildEvents: neueste zuerst, wie es aus dem Protokoll kommt.
func buildEvents(log []store.LogEntry, names map[string]string) []activityView {
	out := []activityView{}
	for i, e := range log {
		result := resultText(e.Result)
		note, ok := eventNotes[result]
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

// mergeEvents sortiert die Ereignisse zwischen die Aufrufe, beide neueste zuerst.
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
