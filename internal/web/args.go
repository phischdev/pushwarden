package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/phischdev/pushwarden/internal/airlock"
)

const (
	argLimit  = 8 << 10
	maxFields = 40
	keyLimit  = 200
	// Deeper nesting is not indented, or the output would grow quadratically.
	maxIndentDepth = 32

	redacted     = "[REDACTED]"
	redactedText = "[hidden by Airlock]"
)

type argField struct {
	// Key is empty if the arguments are not an object.
	Key   string `json:"key"`
	Type  string `json:"type"`
	Value string `json:"value"`
	Cut   bool   `json:"cut"`
}

type argsView struct {
	Fields []argField `json:"fields"`
	// Total counts all fields, also those left out.
	Total     int    `json:"total"`
	Truncated bool   `json:"truncated"`
	Hint      string `json:"hint,omitempty"`
}

// viewArgs shows every field separately: in one shared text block a line break in a value could fake further
// fields. full turns truncation off.
func viewArgs(raw json.RawMessage, full bool) argsView {
	return argsWithin(splitArgs(raw), len(raw), full, argLimit, maxFields)
}

// The log shows many calls on one page, so each gets less room. The request itself shows everything.
const (
	logArgLimit  = 1 << 10
	logMaxFields = 12
)

// logArgs: the parameters of a call in the log, displayed as on the request, without Airlock's own field _airlock.
func logArgs(raw json.RawMessage) argsView {
	fields := slices.DeleteFunc(splitArgs(raw), func(f rawField) bool { return f.key == "_airlock" })
	return argsWithin(fields, len(raw), false, logArgLimit, logMaxFields)
}

func argsWithin(fields []rawField, size int, full bool, argLimit, maxFields int) argsView {
	v := argsView{Fields: []argField{}, Total: len(fields)}
	more := 0
	if !full && len(fields) > maxFields {
		more = len(fields) - maxFields
		fields = fields[:maxFields]
	}
	limit := argLimit
	if full {
		limit = 0
	}
	sizes := make([]int, 0, len(fields))
	for _, f := range fields {
		a := f.view(limit)
		v.Fields = append(v.Fields, a)
		sizes = append(sizes, len(a.Value))
	}
	if !full {
		if share := fairShare(sizes, argLimit); share < argLimit {
			for i, f := range fields {
				if sizes[i] > share {
					v.Fields[i] = f.view(share)
				}
			}
		}
	}
	v.Truncated = more > 0 || slices.ContainsFunc(v.Fields, func(f argField) bool { return f.Cut })
	if v.Truncated {
		v.Hint = fmt.Sprintf("Arguments truncated, %s in total.", byteSize(size))
		if more > 0 {
			v.Hint += fmt.Sprintf(" %d more fields are missing here.", more)
		}
	}
	return v
}

// fairShare divides total so that small fields stay whole and a large one crowds out none.
func fairShare(sizes []int, total int) int {
	s := slices.Sorted(slices.Values(sizes))
	for i, n := range s {
		share := total / (len(s) - i)
		if n > share {
			return share
		}
		total -= n
	}
	return argLimit
}

func byteSize(n int) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%d KB", n>>10)
	}
	return fmt.Sprintf("%d bytes", n)
}

type rawField struct {
	key string
	raw json.RawMessage
}

// splitArgs keeps the order and duplicate keys; a map would lose both.
func splitArgs(raw json.RawMessage) []rawField {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil
	}
	whole := []rawField{{"", raw}}
	if raw[0] != '{' || !json.Valid(raw) {
		return whole
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.Token()
	var out []rawField
	for dec.More() {
		tok, err := dec.Token()
		key, ok := tok.(string)
		if err != nil || !ok {
			return whole
		}
		var v json.RawMessage
		if dec.Decode(&v) != nil {
			return whole
		}
		out = append(out, rawField{key, v})
	}
	return out
}

func (f rawField) view(limit int) argField {
	a := argField{Key: short(f.key, keyLimit), Type: "unreadable"}
	text, nested := f.text()
	switch f.raw[0] {
	case '"':
		a.Type = "text"
	case '{':
		a.Type = "object"
	case '[':
		a.Type = "list"
	case 't', 'f':
		a.Type = "yes/no"
	case 'n':
		a.Type = "empty"
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		a.Type = "number"
	}
	text = strings.ReplaceAll(text, redacted, redactedText)
	a.Value, a.Cut = render(text, foreignLetters(text, nested), true, limit)
	return a
}

// text returns strings decoded. Nested values stay JSON (nested), including their escapes.
func (f rawField) text() (text string, nested bool) {
	switch f.raw[0] {
	case '"':
		var s string
		if json.Unmarshal(f.raw, &s) == nil {
			return s, false
		}
	case '{', '[':
		return indent(f.raw), true
	}
	return string(f.raw), true
}

// hasForeignLetters checks everything, including what truncation hides.
func hasForeignLetters(r airlock.Request) bool {
	for _, s := range []string{r.Tool, r.AgentID, r.Reason, r.Note} {
		if mixedScripts(s, false) {
			return true
		}
	}
	return slices.ContainsFunc(splitArgs(r.Args), func(f rawField) bool {
		text, nested := f.text()
		return mixedScripts(f.key, false) || mixedScripts(text, nested)
	})
}

func indent(raw []byte) string {
	var b bytes.Buffer
	if depth(raw) > maxIndentDepth || json.Indent(&b, raw, "", "  ") != nil {
		return string(raw)
	}
	return b.String()
}

func depth(raw []byte) int {
	d, deepest, inString := 0, 0, false
	for i := 0; i < len(raw); i++ {
		switch c := raw[i]; {
		case inString && c == '\\':
			i++
		case c == '"':
			inString = !inString
		case inString:
		case c == '{' || c == '[':
			d++
			deepest = max(deepest, d)
		case c == '}' || c == ']':
			d--
		}
	}
	return deepest
}
