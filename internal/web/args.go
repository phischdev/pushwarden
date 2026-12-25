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
	// Tiefer verschachteltes wird nicht eingerückt, die Ausgabe wüchse sonst quadratisch.
	maxIndentDepth = 32

	redacted     = "[REDACTED]"
	redactedText = "[hidden by Airlock]"
)

type argField struct {
	// Key ist leer, wenn die Argumente kein Objekt sind.
	Key   string `json:"key"`
	Type  string `json:"type"`
	Value string `json:"value"`
	Cut   bool   `json:"cut"`
}

type argsView struct {
	Fields    []argField `json:"fields"`
	Truncated bool       `json:"truncated"`
	Hint      string     `json:"hint,omitempty"`
}

// viewArgs zeigt jedes Feld einzeln: In einem gemeinsamen Textblock könnte ein Zeilenumbruch im Wert
// weitere Felder vortäuschen. full hebt die Kürzung auf.
func viewArgs(raw json.RawMessage, full bool) argsView {
	return argsWithin(splitArgs(raw), len(raw), full, argLimit, maxFields)
}

// Im Log stehen viele Aufrufe auf einer Seite: dort weniger je Aufruf. Ganz zu sehen ist alles an der Anfrage selbst.
const (
	logArgLimit  = 1 << 10
	logMaxFields = 12
)

// logArgs: die Parameter eines Aufrufs im Log, wie an der Anfrage dargestellt, ohne Airlocks eigenes Feld _airlock.
func logArgs(raw json.RawMessage) argsView {
	fields := slices.DeleteFunc(splitArgs(raw), func(f rawField) bool { return f.key == "_airlock" })
	return argsWithin(fields, len(raw), false, logArgLimit, logMaxFields)
}

func argsWithin(fields []rawField, size int, full bool, argLimit, maxFields int) argsView {
	v := argsView{Fields: []argField{}}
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

// fairShare teilt total so auf, dass kleine Felder ganz bleiben und ein großes keines verdrängt.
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
		return strings.Replace(fmt.Sprintf("%.1f MB", float64(n)/(1<<20)), ".", ",", 1)
	case n >= 1<<10:
		return fmt.Sprintf("%d KB", n>>10)
	}
	return fmt.Sprintf("%d Byte", n)
}

type rawField struct {
	key string
	raw json.RawMessage
}

// splitArgs behält Reihenfolge und doppelte Schlüssel, eine Map verschluckte beides.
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

// text liefert Zeichenketten entschlüsselt. Verschachteltes bleibt JSON (nested), samt seinen Escapes.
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

// hasForeignLetters prüft alles, auch was gekürzt nicht zu sehen ist.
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
