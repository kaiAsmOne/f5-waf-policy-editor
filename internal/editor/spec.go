// Package editor describes the policy editor's pages declaratively and
// implements the edits they make to a policy document.
package editor

import (
	"sort"
	"strings"

	"github.com/f5devcentral/f5-waf-policy-editor/internal/ojson"
	"github.com/f5devcentral/f5-waf-policy-editor/internal/policy"
)

// Kind is the type of form control used for a field.
type Kind int

const (
	Label  Kind = iota
	Text        // single-line text
	Number      // integer
	Check       // check box: true or false
	Drop        // free text with suggestions
	Bool        // not set, true or false
	Select      // one of a fixed list of values
	Area        // multi-line text
	JSON        // free-form object, edited as JSON text
)

// Field is one editable property of a list row or an object.
type Field struct {
	Title string
	// Path relative to the row or object. "" means the row value itself, for
	// lists of strings or numbers.
	Path  string
	Kind  Kind
	Items []string // Drop: suggestions; Select: the allowed values
	Help  string   // documentation from the schema
	Hint  string   // placeholder
	// MakeNumber stores numeric text input as a JSON number.
	MakeNumber bool
	// Exact, with MakeNumber, only converts input that is a number as a whole
	// and keeps anything else as text ("any", or a mistake to be reported).
	Exact bool
	// DefaultAsLabel renders template ("default") rows read-only.
	DefaultAsLabel bool
	// LabelText overrides how a Label displays its value.
	LabelText func(v any) string
}

// ID is the HTML id the original UI gave the control (its value path).
func (f Field) ID() string { return f.Path }

// Picker adds rows by choosing from a searchable list.
type Picker struct {
	Items []string
	// Build returns the row seed for Items[i].
	Build func(i int) any
}

// Grid is a page section that edits a list in the policy.
type Grid struct {
	ID             string // stable identifier used by actions
	Header         string // toolbar header text
	SettingsName   string // table/pane ids and drawer title
	AddButton      string
	AddInscription string // "No data" call to action
	Path           string // policy-relative list path
	Titles         []string
	Basic          []Field // table columns; the drawer shows every property
	DnD            bool    // rows can be reordered (wildcardOrder)
	// Key identifies an item when hiding template rows that already exist.
	// nil compares whole values.
	Key        func(item any) string
	Keep       []string // properties besides the required ones that Key uses
	NoDefaults bool     // never show template rows
	// New returns a new item for position order, seeded by item (may be nil).
	New    func(order int, item any) any
	Picker *Picker
	// Pane gives the section the "pane-<SettingsName>" id of the original
	// generic grid page (bot defense mitigations).
	Pane bool
	// Minimal marks grids whose New already returns the smallest useful item.
	// Other new items are reduced to the properties the schema requires.
	Minimal bool
}

// HasDrawer reports whether rows have properties beyond the table columns.
func (g *Grid) HasDrawer() bool {
	n, ok := policy.SchemaNode(g.Path + "[]")
	return ok && n.Type() == "object" && len(n.Props()) > len(g.Basic)
}

// PickerItems are the picker entries sorted for display, with their indexes.
func (g *Grid) PickerItems() []PickerItem {
	if g.Picker == nil {
		return nil
	}
	out := make([]PickerItem, len(g.Picker.Items))
	for i, s := range g.Picker.Items {
		out[i] = PickerItem{Index: i, Text: s}
	}
	sortPicker(out)
	return out
}

// PickerItem is one choice in a picker.
type PickerItem struct {
	Index int
	Text  string
}

// Settings is a page section that edits a single object in the policy.
type Settings struct {
	ID       string
	Header   string
	GridName string // HTML id of the field grid
	Path     string // policy-relative object path; "" is the policy itself
	// Fields are only set for objects the schema does not describe
	// (bot-defense). Otherwise the form is built from the schema.
	Fields []Field
	Only   []string          // show just these properties, in this order
	Skip   []string          // properties that other sections edit
	Hints  map[string]string // placeholders (the default values)
}

// Part is one section of a page.
type Part struct {
	Grid     *Grid
	Settings *Settings
}

// Page is an entry of the sidebar menu.
type Page struct {
	ID       string
	Label    string
	Category string
	Parts    []Part
}

// Group is a sidebar menu group.
type Group struct {
	Label string
	Icon  string // file name under /static/icons
	Pages []*Page
}

// --- helpers to build items -------------------------------------------------

func obj(kv ...any) *ojson.Object {
	o := ojson.NewObject()
	for i := 0; i+1 < len(kv); i += 2 {
		v := kv[i+1]
		if n, ok := v.(int); ok {
			v = ojson.Int(n)
		}
		o.Set(kv[i].(string), v)
	}
	return o
}

func withOrder(item any, order int) any {
	o, ok := item.(*ojson.Object)
	if !ok {
		return item
	}
	c := ojson.Clone(o).(*ojson.Object)
	c.Set("wildcardOrder", ojson.Int(order))
	return c
}

func seedOr(item any, def func() any) any {
	if item != nil {
		return ojson.Clone(item)
	}
	return def()
}

func keyField(name string) func(any) string {
	return func(item any) string {
		o, _ := item.(*ojson.Object)
		if o == nil {
			return "\x00missing"
		}
		v, ok := ojson.Get(o, name)
		if !ok {
			return "\x00missing"
		}
		return ojson.Display(v)
	}
}

// identityKey identifies items by several properties, each given as "name" or
// "name=value assumed when it is missing".
func identityKey(props ...string) func(any) string {
	return func(item any) string {
		key := ""
		for _, p := range props {
			name, def, _ := strings.Cut(p, "=")
			o, _ := item.(*ojson.Object)
			v, ok := any(nil), false
			if o != nil {
				v, ok = ojson.Get(o, name)
			}
			if ok {
				def = ojson.Display(v)
			}
			key += def + "\x00"
		}
		return key
	}
}

func wholeJSON(item any) string { return ojson.Marshal(item) }

func pickerFromStrings(items []string, build func(s string) any) *Picker {
	return &Picker{Items: items, Build: func(i int) any { return build(items[i]) }}
}

func sortPicker(items []PickerItem) {
	sort.SliceStable(items, func(i, j int) bool { return items[i].Text < items[j].Text })
}
