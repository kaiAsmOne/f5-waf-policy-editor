package editor

import (
	"errors"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/f5devcentral/f5-waf-policy-editor/internal/ojson"
	"github.com/f5devcentral/f5-waf-policy-editor/internal/policy"
)

// ErrBadAction is returned for requests that do not match the page spec.
var ErrBadAction = errors.New("invalid editor action")

// SetField changes one field of a settings section.
func SetField(doc any, settingsID, fieldPath, raw string) (any, error) {
	s, ok := SettingsByID(settingsID)
	if !ok {
		return doc, ErrBadAction
	}
	f, ok := s.Field(fieldPath)
	if !ok {
		return doc, ErrBadAction
	}
	path := policyPath(ojson.Join(s.Path, f.Path))
	applyValue(doc, path, f, raw)
	return ojson.Collapse(doc), nil
}

// SetRowField changes one field of a policy row (row >= 0) or turns a
// template row into a policy row carrying the change (row < 0, def >= 0).
func SetRowField(doc any, gridID string, row, def int, fieldPath, raw string) (any, error) {
	g, ok := GridByID(gridID)
	if !ok {
		return doc, ErrBadAction
	}
	f, ok := g.Field(fieldPath)
	if !ok || f.Kind == Label {
		return doc, ErrBadAction
	}
	if row >= 0 {
		if row >= len(g.Items(doc)) {
			return doc, ErrBadAction
		}
		applyValue(doc, policyPath(ojson.Join(ojson.Index(g.Path, row), f.Path)), f, raw)
		return ojson.Collapse(doc), nil
	}

	defs := g.Defaults(doc)
	if def < 0 || def >= len(defs) {
		return doc, ErrBadAction
	}
	seed := ojson.Clone(defs[def])
	val, unset := convert(f, raw)
	switch {
	case f.Path == "":
		if !unset {
			seed = val
		}
	default:
		o, ok := seed.(*ojson.Object)
		if !ok {
			return doc, ErrBadAction
		}
		if unset {
			o.Delete(f.Path)
		} else {
			o.Set(f.Path, val)
		}
	}
	add(doc, g, seed, f.Path)
	return ojson.Collapse(doc), nil
}

// AddRow appends a new item to a grid; pick selects a picker entry (-1: none).
func AddRow(doc any, gridID string, pick int) (any, error) {
	g, ok := GridByID(gridID)
	if !ok {
		return doc, ErrBadAction
	}
	var seed any
	if pick >= 0 {
		if g.Picker == nil || pick >= len(g.Picker.Items) {
			return doc, ErrBadAction
		}
		seed = g.Picker.Build(pick)
	}
	add(doc, g, seed, "")
	return ojson.Collapse(doc), nil
}

// add pushes a new item. Object items are reduced to their required fields
// (plus name, description, wildcardOrder and keep) to keep policies minimal.
func add(doc any, g *Grid, seed any, keep string) {
	root, ok := doc.(*ojson.Object)
	if !ok {
		return
	}
	items := g.Items(root)
	v := g.New(len(items), seed)
	if o, ok := v.(*ojson.Object); ok {
		v = policy.ShrinkToRequired(o, g.Path, keep)
	}
	ojson.Set(root, policyPath(g.Path), append(items, v))
}

// RemoveRows deletes the given policy rows.
func RemoveRows(doc any, gridID string, rows []int) (any, error) {
	g, ok := GridByID(gridID)
	if !ok {
		return doc, ErrBadAction
	}
	items := g.Items(doc)
	drop := map[int]bool{}
	for _, r := range rows {
		if r >= 0 && r < len(items) {
			drop[r] = true
		}
	}
	if len(drop) == 0 {
		return doc, nil
	}
	kept := make([]any, 0, len(items)-len(drop))
	for i, it := range items {
		if !drop[i] {
			kept = append(kept, it)
		}
	}
	if g.DnD {
		for i, it := range kept {
			if o, ok := it.(*ojson.Object); ok {
				if _, has := o.Get("wildcardOrder"); has {
					o.Set("wildcardOrder", ojson.Int(i))
				}
			}
		}
	}
	ojson.Set(doc, policyPath(g.Path), kept)
	return ojson.Collapse(doc), nil
}

// MoveRow reorders a drag-and-drop grid and renumbers wildcardOrder.
func MoveRow(doc any, gridID string, from, to int) (any, error) {
	g, ok := GridByID(gridID)
	if !ok || !g.DnD {
		return doc, ErrBadAction
	}
	items := g.Items(doc)
	if from < 0 || from >= len(items) {
		return doc, nil
	}
	if to < 0 {
		to = 0
	}
	if to >= len(items) {
		to = len(items) - 1
	}
	item := items[from]
	items = append(items[:from], items[from+1:]...)
	items = append(items[:to], append([]any{item}, items[to:]...)...)
	for i, it := range items {
		if o, ok := it.(*ojson.Object); ok {
			o.Set("wildcardOrder", ojson.Int(i))
		}
	}
	ojson.Set(doc, policyPath(g.Path), items)
	return ojson.Collapse(doc), nil
}

// applyValue sets or clears the value at path according to the field kind.
func applyValue(doc any, path string, f Field, raw string) {
	val, unset := convert(f, raw)
	if unset {
		ojson.Unset(doc, path)
		return
	}
	ojson.Set(doc, path, val)
}

var (
	leadingInt   = regexp.MustCompile(`^\s*[+-]?\d+`)
	leadingFloat = regexp.MustCompile(`^\s*[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?`)
)

// convert turns form input into a JSON value, mirroring the original UI:
// empty input removes the property, numbers are parsed like parseInt /
// parseFloat, check boxes are always stored.
func convert(f Field, raw string) (val any, unset bool) {
	switch f.Kind {
	case Check:
		return raw == "true" || raw == "on", false
	case Number:
		m := leadingInt.FindString(raw)
		if m == "" {
			return nil, true
		}
		n, err := strconv.Atoi(strings.TrimPrefix(strings.TrimSpace(m), "+"))
		if err != nil {
			return nil, true
		}
		return ojson.Int(n), false
	case Text:
		if raw == "" {
			return nil, true
		}
		if f.MakeNumber {
			if m := leadingFloat.FindString(raw); m != "" {
				if n, err := strconv.ParseFloat(strings.TrimSpace(m), 64); err == nil {
					return ojson.Number(n), false
				}
			}
		}
		return raw, false
	case Drop:
		if raw == "" {
			return nil, true
		}
		return raw, false
	}
	return nil, true
}

// Preprocess prepares a policy loaded from a link: lists that use
// wildcardOrder are sorted by it. Unparsable text is returned unchanged.
func Preprocess(body string) string {
	parsed, err := ojson.ParseString(body)
	if err != nil {
		return body
	}
	root, ok := parsed.(*ojson.Object)
	if !ok {
		return body
	}
	pv, _ := root.Get("policy")
	out := ojson.NewObject()
	if p, ok := pv.(*ojson.Object); ok {
		for _, k := range p.Keys() {
			v, _ := p.Get(k)
			arr, ok := v.([]any)
			if !ok || len(arr) == 0 {
				continue
			}
			first, ok := arr[0].(*ojson.Object)
			if !ok {
				continue
			}
			if _, has := first.Get("wildcardOrder"); !has {
				continue
			}
			sort.SliceStable(arr, func(i, j int) bool { return wildcardOrder(arr[i]) < wildcardOrder(arr[j]) })
		}
		out.Set("policy", p)
	} else if pv != nil {
		out.Set("policy", pv)
	}
	return ojson.Marshal(out)
}

func wildcardOrder(v any) float64 {
	o, ok := v.(*ojson.Object)
	if !ok {
		return 0
	}
	w, _ := o.Get("wildcardOrder")
	n, ok := w.(interface{ Float64() (float64, error) })
	if !ok {
		return 0
	}
	f, _ := n.Float64()
	return f
}
