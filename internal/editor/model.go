package editor

import (
	"github.com/f5devcentral/f5-waf-policy-editor/internal/ojson"
	"github.com/f5devcentral/f5-waf-policy-editor/internal/policy"
)

// Row is one line of a grid: an item of the policy list, or a template row
// from the NGINX base policy that the policy does not override yet.
type Row struct {
	Index    int // position in the policy list; -1 for template rows
	DefIndex int // position among template rows; -1 for policy rows
	Value    any
}

// IsDefault reports whether the row comes from the base template.
func (r Row) IsDefault() bool { return r.Index < 0 }

func policyPath(rel string) string { return ojson.Join("policy", rel) }

// Items returns the policy's list for the grid.
func (g *Grid) Items(doc any) []any { return ojson.GetArray(doc, policyPath(g.Path)) }

// Defaults returns template items not yet present in the policy.
func (g *Grid) Defaults(doc any) []any {
	if g.NoDefaults {
		return nil
	}
	defs := ojson.GetArray(policy.NginxDefaultPolicy(), policyPath(g.Path))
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
	for _, f := range g.Advanced {
		if f.Path == path {
			return f, true
		}
	}
	return Field{}, false
}

// Field returns the settings field with the given path.
func (s *Settings) Field(path string) (Field, bool) {
	for _, f := range s.Fields {
		if f.Path == path && f.Static == "" {
			return f, true
		}
	}
	return Field{}, false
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
		return ""
	}
	v, ok := ojson.Get(g.New(0, nil), f.Path)
	if !ok {
		return ""
	}
	return ojson.Display(v)
}

// Value returns a settings field's value.
func (s *Settings) Value(doc any, f Field) (any, bool) {
	return ojson.Get(doc, policyPath(ojson.Join(s.Path, f.Path)))
}

// ErrorKey is the validation key for a grid cell ("" for template rows).
func (g *Grid) ErrorKey(r Row, f Field) string {
	if r.IsDefault() {
		return ""
	}
	return ojson.Join(ojson.Index(g.Path, r.Index), f.Path)
}

// ErrorKey is the validation key for a settings field.
func (s *Settings) ErrorKey(f Field) string {
	if f.Static != "" {
		return ""
	}
	return ojson.Join(s.Path, f.Path)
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
