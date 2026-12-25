package render

// value is one node of the input. It keeps the keys in file order, so an error always names the same place, and unknown
// keys can be found.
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

// get returns nil if the key is missing. A key with an empty value (null) is not missing.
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
