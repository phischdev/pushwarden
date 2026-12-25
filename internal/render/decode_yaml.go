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

const (
	maxDepth = 64
	// maxCopied limits the values that aliases (*name) add. A few nested aliases can turn a tiny file into billions of
	// values; the YAML library only guards against that when it decodes into Go types, not into nodes.
	maxCopied = 10_000
)

// decode reads exactly one YAML document (JSON is YAML too). Keys must be text and appear once; an empty file is an
// empty document.
func decode(r io.Reader) (*value, error) { return decodeWith(r, false) }

// decodeLoose is for files Warden only passes on: like Airlock, it takes any plain value as a key.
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
	return (&converter{loose: loose}).value(&n, 0, false)
}

// converter turns YAML nodes into values and resolves aliases on the way.
type converter struct {
	loose  bool
	copied int
}

// value converts one node. inAlias is true for everything below an alias.
func (c *converter) value(n *yaml.Node, depth int, inAlias bool) (*value, error) {
	if depth > maxDepth {
		return nil, fmt.Errorf("line %d: nested too deeply", n.Line)
	}
	if inAlias {
		if c.copied++; c.copied > maxCopied {
			return nil, fmt.Errorf("line %d: aliases repeat too many values", n.Line)
		}
	}
	switch n.Kind {
	case yaml.DocumentNode:
		if len(n.Content) == 0 {
			return &value{kind: null}, nil
		}
		return c.value(n.Content[0], depth+1, inAlias)
	case yaml.AliasNode:
		return c.value(n.Alias, depth+1, true)
	case yaml.MappingNode:
		return c.mapping(n, depth, inAlias)
	case yaml.SequenceNode:
		v := &value{kind: sequence, list: []*value{}}
		for _, child := range n.Content {
			item, err := c.value(child, depth+1, inAlias)
			if err != nil {
				return nil, err
			}
			v.list = append(v.list, item)
		}
		return v, nil
	case yaml.ScalarNode:
		return scalar(n)
	}
	return nil, fmt.Errorf("line %d: unsupported value", n.Line)
}

func (c *converter) mapping(n *yaml.Node, depth int, inAlias bool) (*value, error) {
	v := &value{kind: mapping, items: map[string]*value{}}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i]
		if k.Kind != yaml.ScalarNode || !c.loose && k.ShortTag() != "!!str" {
			return nil, fmt.Errorf("line %d: a key must be text", k.Line)
		}
		if _, dup := v.items[k.Value]; dup {
			return nil, fmt.Errorf("line %d: key %q appears twice", k.Line, k.Value)
		}
		item, err := c.value(n.Content[i+1], depth+1, inAlias)
		if err != nil {
			return nil, err
		}
		v.keys, v.items[k.Value] = append(v.keys, k.Value), item
	}
	return v, nil
}

func scalar(n *yaml.Node) (*value, error) {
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
	case "!!str", "!!timestamp": // Airlock's YAML reads a date as text
		return &value{kind: text, text: n.Value}, nil
	}
	return nil, fmt.Errorf("line %d: unsupported value %s", n.Line, n.ShortTag())
}
