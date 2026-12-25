package render

import (
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// decode liest genau ein YAML-Dokument (JSON ist auch YAML) in die geordnete Form. Schlüssel müssen Text sein und
// dürfen nicht doppelt vorkommen; eine leere Datei ist ein leeres Dokument.
func decode(r io.Reader) (*value, error) { return decodeWith(r, false) }

// decodeLoose liest Dateien, die Warden nur durchreicht: Jeder einfache Wert darf Schlüssel sein, wie in Airlock.
func decodeLoose(r io.Reader) (*value, error) { return decodeWith(r, true) }

func decodeWith(r io.Reader, loose bool) (*value, error) {
	d := yaml.NewDecoder(r)
	var n yaml.Node
	if err := d.Decode(&n); errors.Is(err, io.EOF) {
		return &value{kind: null}, nil
	} else if err != nil {
		return nil, err
	}
	var extra yaml.Node
	if err := d.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("more than one document")
	}
	return fromNode(&n, 0, loose)
}

// fromNode: Verweise (*anker) werden aufgelöst, aber nicht zu tief, sonst ließe sich eine kleine Datei aufblähen.
func fromNode(n *yaml.Node, depth int, loose bool) (*value, error) {
	if depth > 64 {
		return nil, fmt.Errorf("line %d: nested too deeply", n.Line)
	}
	switch n.Kind {
	case yaml.DocumentNode:
		if len(n.Content) == 0 {
			return &value{kind: null}, nil
		}
		return fromNode(n.Content[0], depth+1, loose)
	case yaml.AliasNode:
		return fromNode(n.Alias, depth+1, loose)
	case yaml.MappingNode:
		v := &value{kind: mapping, items: map[string]*value{}}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind != yaml.ScalarNode || !loose && k.ShortTag() != "!!str" {
				return nil, fmt.Errorf("line %d: a key must be text", k.Line)
			}
			if _, dup := v.items[k.Value]; dup {
				return nil, fmt.Errorf("line %d: key %q appears twice", k.Line, k.Value)
			}
			item, err := fromNode(n.Content[i+1], depth+1, loose)
			if err != nil {
				return nil, err
			}
			v.keys, v.items[k.Value] = append(v.keys, k.Value), item
		}
		return v, nil
	case yaml.SequenceNode:
		v := &value{kind: sequence, list: []*value{}}
		for _, c := range n.Content {
			item, err := fromNode(c, depth+1, loose)
			if err != nil {
				return nil, err
			}
			v.list = append(v.list, item)
		}
		return v, nil
	case yaml.ScalarNode:
		switch n.ShortTag() {
		case "!!null":
			return &value{kind: null}, nil
		case "!!bool":
			return &value{kind: boolean, yes: strings.EqualFold(n.Value, "true")}, nil
		case "!!int", "!!float":
			if f, err := strconv.ParseFloat(n.Value, 64); err == nil && !math.IsInf(f, 0) && !math.IsNaN(f) {
				return &value{kind: number, num: f}, nil
			}
			if i, err := strconv.ParseInt(n.Value, 0, 64); err == nil && !strings.Contains(n.Value, "_") {
				return &value{kind: number, num: float64(i)}, nil
			}
			return &value{kind: text, text: n.Value}, nil
		case "!!str", "!!timestamp": // ein Datum ist in Airlocks YAML Text
			return &value{kind: text, text: n.Value}, nil
		}
		return nil, fmt.Errorf("line %d: unsupported value %s", n.Line, n.ShortTag())
	}
	return nil, fmt.Errorf("line %d: unsupported value", n.Line)
}
