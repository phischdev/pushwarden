package render

import (
	"encoding/json"
	"fmt"
	"io"
)

// value: ein Knoten der Eingabe, mit Schlüsseln in der Reihenfolge der Datei. So nennt eine Fehlermeldung immer
// dieselbe Stelle, und unbekannte Schlüssel lassen sich finden.
type value struct {
	kind  kind
	keys  []string
	items map[string]*value
	list  []*value
	text  string
	num   float64
	yes   bool
}

type kind int

const (
	null kind = iota
	mapping
	sequence
	text
	number
	boolean
)

func (v *value) isMap() bool { return v != nil && v.kind == mapping }

// get: nil, wenn der Schlüssel fehlt. Ein Schlüssel mit leerem Wert (null) ist dagegen da.
func (v *value) get(key string) *value {
	if !v.isMap() {
		return nil
	}
	return v.items[key]
}

func (v *value) str() (string, bool) {
	if v == nil || v.kind != text {
		return "", false
	}
	return v.text, true
}

// readJSON liest JSON, das zugleich YAML ist. Doppelte Schlüssel sind ein Fehler.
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
