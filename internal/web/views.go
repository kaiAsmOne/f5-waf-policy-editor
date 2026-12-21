package web

import (
	"encoding/json"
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
	Vals    string // hx-vals JSON
	ListID  string // datalist id for drop-downs
	Static  bool   // displays a value, edits nothing
}

func valsJSON(m map[string]any) string {
	b, _ := json.Marshal(m)
	return string(b)
}

func datalistID(section string, f editor.Field) string {
	return "dl-" + section + "-" + strings.NewReplacer(".", "-", " ", "-").Replace(f.Path)
}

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
	v, _ := f.RowValue(r.Value)
	c := ctl{
		ID:     f.ID(),
		Kind:   f.Kind,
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
	switch c.Kind {
	case editor.Check:
		c.Checked = truthy(v)
	case editor.Label:
		c.Value = labelText(f, v)
	default:
		c.Value = ojson.Display(v)
	}
	return c
}

// settingsCtl builds the control for field f of a settings section.
func (vw *view) settingsCtl(s *editor.Settings, f editor.Field) ctl {
	c := ctl{
		ID:     f.ID(),
		Kind:   f.Kind,
		Hint:   s.Hints[f.Path],
		Err:    vw.Errs.For(s.ErrorKey(f)),
		ListID: datalistID(s.ID, f),
		Vals:   valsJSON(map[string]any{"action": "set", "settings": s.ID, "field": f.Path}),
	}
	if f.Static != "" {
		c.Static = true
		c.Value = f.Static
		return c
	}
	v, _ := s.Value(vw.St.Doc, f)
	switch f.Kind {
	case editor.Check:
		c.Checked = truthy(v)
	case editor.Label:
		c.Value = labelText(f, v)
	default:
		c.Value = ojson.Display(v)
	}
	return c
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
		if f.Kind != editor.Drop || f.Static != "" || seen[f.Path] {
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
