package policy

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/f5devcentral/f5-waf-policy-editor/internal/ojson"
)

// RefKey is the property that points a policy section at an external file.
const RefKey = "$ref"

// Node is a read-only view of one schema location. It resolves internal
// references and looks through "inline value or external reference"
// alternatives, so callers only see the inline shape. Children are computed on
// demand because the schema is recursive (urls -> parameters -> urls).
type Node struct {
	raw map[string]any
	alt []map[string]any // inline alternatives, when there is more than one
	// Entity is set when the location embeds an item of another section
	// (for example the "url" of a login page).
	Entity bool
	// External is set when {"$ref": "<uri>"} may replace the inline value.
	External bool
}

// Prop is a named child of an object node.
type Prop struct {
	Name string
	Node *Node
}

func newNode(raw map[string]any) *Node {
	n := &Node{raw: raw}
	for {
		ref, ok := n.raw["$ref"].(string)
		if !ok {
			break
		}
		target, ok := lookupPointer(schemaData().root, strings.TrimPrefix(ref, "#")).(map[string]any)
		if !ok {
			break
		}
		n.raw, n.Entity = target, true
	}
	alts, ok := n.raw["anyOf"].([]any)
	if !ok {
		return n
	}
	for _, a := range alts {
		m, _ := a.(map[string]any)
		if isExternalRef(m) {
			n.External = true
		} else {
			n.alt = append(n.alt, m)
		}
	}
	if len(n.alt) == 1 {
		merged := map[string]any{}
		for k, v := range n.raw {
			if k != "anyOf" {
				merged[k] = v
			}
		}
		for k, v := range n.alt[0] {
			merged[k] = v
		}
		n.raw, n.alt = merged, nil
	}
	return n
}

func isExternalRef(m map[string]any) bool {
	ref, _ := m["$ref"].(string)
	return strings.HasPrefix(ref, "#/definitions/")
}

// lookupPointer resolves a JSON pointer ("/properties/policy/anyOf/0").
func lookupPointer(root any, pointer string) any {
	cur := root
	for _, t := range strings.Split(pointer, "/") {
		if t == "" {
			continue
		}
		t = strings.ReplaceAll(strings.ReplaceAll(t, "~1", "/"), "~0", "~")
		switch c := cur.(type) {
		case map[string]any:
			cur = c[t]
		case []any:
			var i int
			if _, err := fmt.Sscanf(t, "%d", &i); err != nil || i < 0 || i >= len(c) {
				return nil
			}
			cur = c[i]
		default:
			return nil
		}
	}
	return cur
}

// SchemaNode returns the schema of a policy-relative path. Array steps are
// written "[]" or "[3]"; "" is the policy itself.
func SchemaNode(path string) (*Node, bool) {
	s := schemaData()
	if s.err != nil {
		return nil, false
	}
	n := newNode(s.policy)
	segs := ojson.ParsePath(path)
	if len(segs) > 0 && segs[0].Key == ModificationsKey {
		n = newNode(s.root)
	}
	for _, seg := range segs {
		if seg.IsIndex || seg.Key == "" {
			n = n.Items()
		} else {
			n = n.Prop(seg.Key)
		}
		if n == nil {
			return nil, false
		}
	}
	return n, true
}

// Type is the JSON type: object, array, string, boolean, integer or number.
// Numbers that also accept a keyword such as "any" report the number type.
func (n *Node) Type() string {
	if t, ok := n.raw["type"].(string); ok {
		return t
	}
	for _, a := range n.alt {
		if t, ok := a["type"].(string); ok {
			return t
		}
	}
	return ""
}

// Description is the schema's documentation for the location.
func (n *Node) Description() string {
	s, _ := n.raw["description"].(string)
	return s
}

func stringsOf(v any) []string {
	arr, _ := v.([]any)
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		out = append(out, ojson.Display(x))
	}
	return out
}

// Enum lists the only allowed values, if the schema restricts them.
func (n *Node) Enum() []string { return stringsOf(n.raw["enum"]) }

// Keywords lists the strings a numeric property accepts besides numbers.
func (n *Node) Keywords() []string {
	var out []string
	for _, a := range n.alt {
		out = append(out, stringsOf(a["enum"])...)
	}
	return out
}

// Range describes the numeric limits, e.g. "1 to 65536"; "" if unlimited.
func (n *Node) Range() string {
	src := n.raw
	if len(n.alt) > 0 {
		src = n.alt[0]
	}
	lo, hasLo := src["minimum"].(json.Number)
	hi, hasHi := src["maximum"].(json.Number)
	switch {
	case hasLo && hasHi:
		return lo.String() + " to " + hi.String()
	case hasLo:
		return lo.String() + " or more"
	case hasHi:
		return hi.String() + " or less"
	}
	return ""
}

// Minimum is the lower numeric limit, if any.
func (n *Node) Minimum() (json.Number, bool) {
	v, ok := n.raw["minimum"].(json.Number)
	return v, ok
}

// Required lists the mandatory properties of an object.
func (n *Node) Required() []string { return stringsOf(n.raw["required"]) }

// IsRequired reports whether an object must have the property.
func (n *Node) IsRequired(name string) bool { return slices.Contains(n.Required(), name) }

// Items is the element schema of an array, or nil.
func (n *Node) Items() *Node {
	m, ok := n.raw["items"].(map[string]any)
	if !ok {
		return nil
	}
	return newNode(m)
}

func (n *Node) rawProps() map[string]any {
	out := map[string]any{}
	for _, src := range append([]map[string]any{n.raw}, n.alt...) {
		props, _ := src["properties"].(map[string]any)
		for k, v := range props {
			out[k] = v
		}
	}
	// A list item with several shapes, one of them a reference
	// (open-api-files), offers the reference like any other property.
	if len(n.alt) > 0 && n.External {
		out[RefKey] = map[string]any{"type": "string", "format": "uri"}
	}
	return out
}

// Prop returns a child property, or nil.
func (n *Node) Prop(name string) *Node {
	m, ok := n.rawProps()[name].(map[string]any)
	if !ok {
		return nil
	}
	return newNode(m)
}

// Props lists the child properties: required ones first, then by name.
func (n *Node) Props() []Prop {
	raw := n.rawProps()
	out := make([]Prop, 0, len(raw))
	for k := range raw {
		out = append(out, Prop{Name: k, Node: n.Prop(k)})
	}
	rank := func(name string) int {
		switch {
		case n.IsRequired(name) || name == "name":
			return 0
		case name == "$action":
			return 2
		}
		return 1
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i].Name, out[j].Name
		if ra, rb := rank(a), rank(b); ra != rb {
			return ra < rb
		}
		return strings.ToLower(a) < strings.ToLower(b)
	})
	return out
}

// EnumAt returns the allowed values of a policy-relative path.
func EnumAt(path string) []string {
	n, ok := SchemaNode(path)
	if !ok {
		return nil
	}
	return n.Enum()
}
