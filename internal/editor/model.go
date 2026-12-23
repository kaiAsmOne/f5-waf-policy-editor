package editor

import (
	"slices"
	"strconv"
	"strings"

	"github.com/f5devcentral/f5-waf-policy-editor/internal/ojson"
	"github.com/f5devcentral/f5-waf-policy-editor/internal/policy"
)

// Row is one line of a grid: an item of the policy list, or a template row
// from the policy template that the policy does not override yet.
type Row struct {
	Index    int // position in the policy list; -1 for template rows
	DefIndex int // position among template rows; -1 for policy rows
	Value    any
}

// IsDefault reports whether the row comes from the base template.
func (r Row) IsDefault() bool { return r.Index < 0 }

// policyPath turns an editor path into a document path. Everything lives under
// "policy", except the "modifications" list next to it.
func policyPath(rel string) string {
	if segs := ojson.ParsePath(rel); len(segs) > 0 && segs[0].Key == policy.ModificationsKey {
		return rel
	}
	return ojson.Join("policy", rel)
}

// Value returns the value at an editor path.
func Value(doc any, path string) (any, bool) { return ojson.Get(doc, policyPath(path)) }

// Template returns the contents of the policy's template, if the editor has them.
func Template(doc any) (any, bool) {
	v, _ := Value(doc, "template.name")
	name, _ := v.(string)
	return policy.TemplatePolicy(name)
}

// Inherited returns the value the policy gets from its template at an editor
// path. List items inherit from the template's item with the same identity,
// e.g. the URL with the same name, method and protocol.
func Inherited(doc any, path string) (any, bool) {
	tpl, ok := Template(doc)
	if !ok {
		return nil, false
	}
	list, i, rest, indexed := splitItem(path)
	if !indexed {
		return Value(tpl, path)
	}
	if strings.Contains(rest, "[") {
		return nil, false // nested lists have no identity to match by
	}
	for _, g := range gridsByID {
		if g.Path != list || g.Key == nil {
			continue
		}
		items := g.Items(doc)
		if i >= len(items) {
			return nil, false
		}
		for _, t := range g.Items(tpl) {
			if g.Key(t) == g.Key(items[i]) {
				return ojson.Get(t, rest)
			}
		}
	}
	return nil, false
}

// splitItem splits "urls[2].name" into "urls", 2 and "name".
func splitItem(path string) (list string, i int, rest string, ok bool) {
	open := strings.IndexByte(path, '[')
	if open < 0 {
		return "", 0, "", false
	}
	end := strings.IndexByte(path, ']')
	if end < open {
		return "", 0, "", false
	}
	i, err := strconv.Atoi(path[open+1 : end])
	return path[:open], i, strings.TrimPrefix(path[end+1:], "."), err == nil && i >= 0
}

// Items returns the policy's list for the grid.
func (g *Grid) Items(doc any) []any { return ojson.GetArray(doc, policyPath(g.Path)) }

// Defaults returns template items not yet present in the policy.
func (g *Grid) Defaults(doc any) []any {
	tpl, ok := Template(doc)
	if g.NoDefaults || !ok {
		return nil
	}
	defs := g.Items(tpl)
	if len(defs) == 0 {
		return nil
	}
	items := g.Items(doc)
	var out []any
	for _, d := range defs {
		found := false
		for _, it := range items {
			if g.Key != nil {
				if _, ok := it.(*ojson.Object); ok && g.Key(it) == g.Key(d) {
					found = true
				}
			} else if ojson.Equal(it, d) {
				found = true
			}
			if found {
				break
			}
		}
		if !found {
			out = append(out, d)
		}
	}
	return out
}

// Rows returns the rows to display.
func (g *Grid) Rows(doc any, showDefaults bool) []Row {
	items := g.Items(doc)
	rows := make([]Row, 0, len(items))
	for i, it := range items {
		rows = append(rows, Row{Index: i, DefIndex: -1, Value: it})
	}
	if showDefaults {
		for i, d := range g.Defaults(doc) {
			rows = append(rows, Row{Index: -1, DefIndex: i, Value: d})
		}
	}
	return rows
}

// Field returns the grid field with the given path.
func (g *Grid) Field(path string) (Field, bool) {
	for _, f := range g.Basic {
		if f.Path == path {
			return f, true
		}
	}
	return fieldAt(ojson.Join(g.Path+"[]", path), path)
}

// Field returns the settings field with the given path.
func (s *Settings) Field(path string) (Field, bool) {
	for _, f := range s.Fields {
		if f.Path == path {
			return f, true
		}
	}
	return fieldAt(ojson.Join(s.Path, path), path)
}

// RowValue returns a field's value within a row.
func (f Field) RowValue(row any) (any, bool) {
	if f.Path == "" {
		return row, row != nil
	}
	return ojson.Get(row, f.Path)
}

// Hint is the placeholder shown when a grid field is empty: the value a new
// item would get.
func (g *Grid) Hint(f Field) string {
	if f.Path == "" {
		return f.Hint
	}
	v, ok := ojson.Get(g.New(0, nil), f.Path)
	if !ok || ojson.Display(v) == "" {
		return f.Hint
	}
	return ojson.Display(v)
}

// ErrorKey is the validation key for a grid cell ("" for template rows).
func (g *Grid) ErrorKey(r Row, f Field) string {
	if r.IsDefault() {
		return ""
	}
	return ojson.Join(ojson.Index(g.Path, r.Index), f.Path)
}

// Errors indexes validation errors by key.
type Errors map[string]string

// IndexErrors builds an Errors map (first message per key wins).
func IndexErrors(errs []policy.ValidationError) Errors {
	m := Errors{}
	for _, e := range errs {
		if _, ok := m[e.Key]; !ok {
			m[e.Key] = e.Message
		}
	}
	return m
}

// For returns the error for key, if any.
func (e Errors) For(key string) string {
	if key == "" {
		return ""
	}
	return e[key]
}

// Under returns the first error at or below path, skipping the given keys.
func (e Errors) Under(path string, skip ...string) string {
	best := ""
	for k := range e {
		if k != path && !strings.HasPrefix(k, path+".") && !strings.HasPrefix(k, path+"[") {
			continue
		}
		if !slices.Contains(skip, k) && (best == "" || k < best) {
			best = k
		}
	}
	if best == "" {
		return ""
	}
	return strings.TrimPrefix(strings.TrimPrefix(best, path), ".") + ": " + e[best]
}
