package web

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"github.com/f5devcentral/f5-waf-policy-editor/internal/editor"
	"github.com/f5devcentral/f5-waf-policy-editor/internal/ojson"
)

// view bundles what templates need for one render.
type view struct {
	St   *State
	Errs editor.Errors
}

func newView(st *State) *view {
	return &view{St: st, Errs: editor.IndexErrors(st.Errors)}
}

// ctl describes one rendered form control.
type ctl struct {
	ID      string
	Kind    editor.Kind
	Value   string
	Checked bool
	Hint    string
	Err     string
	Vals    string   // hx-vals JSON
	ListID  string   // datalist id for drop-downs
	Items   []string // choices of a Select
	Unset   bool     // the policy does not say; the template decides
	Default string   // what an unset value inherits, "" if unknown
}

func valsJSON(m map[string]any) string {
	b, _ := json.Marshal(m)
	return string(b)
}

func datalistID(section string, f editor.Field) string {
	return "dl-" + section + "-" + idChars.Replace(f.Path)
}

// idChars makes a policy path usable in an HTML id.
var idChars = strings.NewReplacer(".", "-", " ", "-", "[", "-", "]", "")

func truthy(v any) bool {
	b, _ := v.(bool)
	return b
}

func labelText(f editor.Field, v any) string {
	if f.LabelText != nil {
		return f.LabelText(v)
	}
	return ojson.Display(v)
}

// gridCtl builds the control for field f of row r in grid g.
func (vw *view) gridCtl(g *editor.Grid, r editor.Row, f editor.Field) ctl {
	v, ok := f.RowValue(r.Value)
	c := ctl{
		ID:     f.ID(),
		Kind:   f.Kind,
		Items:  f.Items,
		Hint:   g.Hint(f),
		Err:    vw.Errs.For(g.ErrorKey(r, f)),
		ListID: datalistID(g.ID, f),
		Vals: valsJSON(map[string]any{
			"action": "set", "grid": g.ID, "row": r.Index, "def": r.DefIndex, "field": f.Path,
		}),
	}
	if r.IsDefault() && f.DefaultAsLabel {
		c.Kind = editor.Label
	}
	c.setValue(f, v, ok)
	if !r.IsDefault() {
		c.inherit(vw.St.Doc, ojson.Join(itemPath(g, r), f.Path))
	}
	return c
}

// settingsCtl builds the control for a field of a settings section that the
// schema does not describe.
func (vw *view) settingsCtl(s *editor.Settings, f editor.Field) ctl {
	c := vw.valueCtl(s.Path, f)
	c.Vals = valsJSON(map[string]any{"action": "set", "settings": s.ID, "field": f.Path})
	return c
}

// valueCtl builds the control for field f of the object (or scalar) at base.
func (vw *view) valueCtl(base string, f editor.Field) ctl {
	path := ojson.Join(base, f.Path)
	c := ctl{
		ID:     path,
		Kind:   f.Kind,
		Hint:   f.Hint,
		Items:  f.Items,
		Err:    vw.Errs.For(path),
		ListID: "dl-" + idChars.Replace(path),
		Vals:   valsJSON(map[string]any{"action": "set-value", "path": path}),
	}
	v, ok := editor.Value(vw.St.Doc, path)
	c.setValue(f, v, ok)
	c.inherit(vw.St.Doc, path)
	return c
}

// inherit looks up what an unset value gets from the policy template.
func (c *ctl) inherit(doc any, path string) {
	if !c.Unset {
		return
	}
	if v, ok := editor.Inherited(doc, path); ok {
		if c.Default = ojson.Display(v); c.Default != "" {
			c.Hint = "template: " + c.Default
		}
	}
}

// unsetText describes an unset value.
func (c ctl) unsetText() string {
	if c.Default != "" {
		return "(template: " + c.Default + ")"
	}
	return "(not set)"
}

func (c *ctl) setValue(f editor.Field, v any, present bool) {
	c.Unset = !present
	switch c.Kind {
	case editor.Check:
		c.Checked = truthy(v)
	case editor.Label:
		c.Value = labelText(f, v)
	default:
		c.Value = ojson.Display(v)
	}
	if c.Kind == editor.Text && strings.Contains(c.Value, "\n") {
		// a single-line input would drop the line breaks
		c.Kind = editor.Area
	}
}

// options lists the choices of a select, always including the current value so
// that a value unknown to the schema is shown (and flagged), not hidden.
func (c ctl) options() []string {
	items := c.Items
	if c.Kind == editor.Bool {
		items = []string{"true", "false"}
	}
	if c.Value != "" && !slices.Contains(items, c.Value) {
		items = append([]string{c.Value}, items...)
	}
	return items
}

func areaRows(c ctl) string {
	return strconv.Itoa(min(12, max(3, strings.Count(c.Value, "\n")+1)))
}

// itemPath is the path of a row of a grid.
func itemPath(g *editor.Grid, r editor.Row) string { return ojson.Index(g.Path, r.Index) }

// drawerErr is the first error of a row that its table cells do not show.
func (vw *view) drawerErr(g *editor.Grid, r editor.Row) string {
	if r.IsDefault() {
		return ""
	}
	var shown []string
	for _, f := range g.Basic {
		shown = append(shown, g.ErrorKey(r, f))
	}
	return vw.Errs.Under(itemPath(g, r), shown...)
}

// listErr is drawerErr for item i of a nested list.
func (vw *view) listErr(l *editor.List, item string) string {
	var shown []string
	for _, f := range l.Columns {
		shown = append(shown, ojson.Join(item, f.Path))
	}
	return vw.Errs.Under(item, shown...)
}

func (vw *view) items(path string) []string {
	v, _ := editor.Value(vw.St.Doc, path)
	arr, _ := v.([]any)
	out := make([]string, len(arr))
	for i := range arr {
		out[i] = ojson.Index(path, i)
	}
	return out
}

// refState describes how a section relates to external files.
type refState struct {
	Section string
	Ref     editor.Ref
	Active  bool // the section comes from an external file
	Offer   bool // the section is empty and could be one
	Part    bool // path is only a part of the section, managed on another card
}

func (vw *view) refState(path string) refState {
	var r refState
	r.Ref, r.Active = editor.ExternalRef(vw.St.Doc, path)
	if r.Active {
		r.Section = r.Ref.Section
		r.Part = path != r.Section
		return r
	}
	section, can := editor.CanReference(path)
	r.Section = section
	if can && section == path {
		_, inline := editor.Value(vw.St.Doc, section)
		r.Offer = !inline
	}
	return r
}

func (vw *view) rows(g *editor.Grid) []editor.Row {
	return g.Rows(vw.St.Doc, vw.St.ShowDefaults && !g.NoDefaults)
}

func rowKey(r editor.Row) string {
	if r.IsDefault() {
		return "def-" + strconv.Itoa(r.DefIndex)
	}
	return "val-" + strconv.Itoa(r.Index)
}

func itoa(i int) string { return strconv.Itoa(i) }

func actionVals(kv ...any) string {
	m := map[string]any{}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i].(string)] = kv[i+1]
	}
	return valsJSON(m)
}

func errorsJSON(st *State) string {
	if len(st.Errors) == 0 {
		return "[]"
	}
	b, _ := json.Marshal(st.Errors)
	return string(b)
}

func inputType(c ctl) string {
	if c.Kind == editor.Number {
		return "number"
	}
	return "text"
}

// uniqueDrops returns drop-down fields with distinct datalist ids.
func uniqueDrops(fields []editor.Field) []editor.Field {
	seen := map[string]bool{}
	var out []editor.Field
	for _, f := range fields {
		if f.Kind != editor.Drop || seen[f.Path] {
			continue
		}
		seen[f.Path] = true
		out = append(out, f)
	}
	return out
}

// filteredMenu applies the sidebar search box like the original editor.
func filteredMenu(filter string) []editor.Group {
	f := strings.ToLower(strings.TrimSpace(filter))
	if f == "" {
		return editor.Menu
	}
	var out []editor.Group
	for _, g := range editor.Menu {
		var pages []*editor.Page
		for _, p := range g.Pages {
			if strings.Contains(strings.ToLower(p.Label), f) {
				pages = append(pages, p)
			}
		}
		if len(pages) > 0 {
			out = append(out, editor.Group{Label: g.Label, Icon: g.Icon, Pages: pages})
		}
	}
	return out
}

// noDataAdd is the hx-vals of the "No data" call to action; grids with a
// picker open it instead (handled in the browser).
func noDataAdd(g *editor.Grid) string { return actionVals("action", "add", "grid", g.ID) }

type templateApp struct {
	App, Description, GitHub, Edit string
}

var policyTemplates = []templateApp{
	{
		App:         "Wordpress",
		Description: "Welcome to the world’s most popular website builder",
		GitHub:      "https://github.com/464d41/waf-policy-templates/blob/master/policies/wordpress.json",
		Edit:        "/?ref=https://raw.githubusercontent.com/464d41/waf-policy-templates/master/policies/wordpress.json",
	},
	{
		App:         "Sharepoint",
		Description: "Share and manage content, knowledge, and applications to empower teamwork, quickly find information, and seamlessly collaborate across the organization",
	},
	{
		App:         "Mega CRM",
		Description: "Customer relationship management is a process in which a business or other organization administers its interactions with customers, typically using data analysis to study large amounts of information",
	},
	{
		App:         "Super ERP",
		Description: "Enterprise resource planning is the integrated management of main business processes, often in real time and mediated by software and technology.",
	},
}
