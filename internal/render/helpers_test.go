package render

import (
	"encoding/json"
	"fmt"
	"io"
)

func put(m *value, key string, v *value) {
	if _, ok := m.items[key]; !ok {
		m.keys = append(m.keys, key)
	}
	m.items[key] = v
}

// readJSON builds values without the YAML decoder, so tests can compare the two.
func readJSON(r io.Reader) (*value, error) {
	d := json.NewDecoder(r)
	d.UseNumber()
	v, err := next(d)
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, fmt.Errorf("more than one document")
	}
	return v, nil
}

func next(d *json.Decoder) (*value, error) {
	t, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch t := t.(type) {
	case json.Delim:
		if t == '[' {
			v := &value{kind: sequence, list: []*value{}}
			for d.More() {
				item, err := next(d)
				if err != nil {
					return nil, err
				}
				v.list = append(v.list, item)
			}
			_, err := d.Token()
			return v, err
		}
		v := &value{kind: mapping, items: map[string]*value{}}
		for d.More() {
			k, err := d.Token()
			if err != nil {
				return nil, err
			}
			key := k.(string)
			if _, dup := v.items[key]; dup {
				return nil, fmt.Errorf("key %q appears twice", key)
			}
			item, err := next(d)
			if err != nil {
				return nil, err
			}
			v.keys, v.items[key] = append(v.keys, key), item
		}
		_, err := d.Token()
		return v, err
	case string:
		return &value{kind: text, text: t}, nil
	case json.Number:
		f, err := t.Float64()
		return &value{kind: number, num: f}, err
	case bool:
		return &value{kind: boolean, yes: t}, nil
	}
	return &value{kind: null}, nil
}
