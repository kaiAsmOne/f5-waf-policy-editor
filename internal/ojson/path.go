package ojson

import (
	"strconv"
	"strings"
)

// Seg is one step of a path: an object key or an array index.
type Seg struct {
	Key     string
	Index   int
	IsIndex bool
}

// ParsePath parses paths such as `policy.blocking-settings.violations[3].name`.
// Keys may contain any character except '.', '[' and ']'.
func ParsePath(p string) []Seg {
	var segs []Seg
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			segs = append(segs, Seg{Key: cur.String()})
			cur.Reset()
		}
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch c {
		case '.':
			flush()
		case '[':
			flush()
			end := strings.IndexByte(p[i:], ']')
			if end < 0 {
				cur.WriteString(p[i:])
				i = len(p)
				continue
			}
			inner := p[i+1 : i+end]
			if n, err := strconv.Atoi(inner); err == nil && n >= 0 {
				segs = append(segs, Seg{Index: n, IsIndex: true})
			} else {
				segs = append(segs, Seg{Key: strings.Trim(inner, `'"`)})
			}
			i += end
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return segs
}

// Join builds a path string from a base and a relative path.
func Join(base, rel string) string {
	switch {
	case base == "":
		return rel
	case rel == "":
		return base
	case strings.HasPrefix(rel, "["):
		return base + rel
	default:
		return base + "." + rel
	}
}

// Index appends an array index to a path.
func Index(base string, i int) string { return base + "[" + strconv.Itoa(i) + "]" }

// Get returns the value at path.
func Get(root any, path string) (any, bool) {
	cur := root
	for _, s := range ParsePath(path) {
		switch t := cur.(type) {
		case *Object:
			if s.IsIndex {
				v, ok := t.Get(strconv.Itoa(s.Index))
				if !ok {
					return nil, false
				}
				cur = v
				continue
			}
			v, ok := t.Get(s.Key)
			if !ok {
				return nil, false
			}
			cur = v
		case []any:
			idx := s.Index
			if !s.IsIndex {
				n, err := strconv.Atoi(s.Key)
				if err != nil {
					return nil, false
				}
				idx = n
			}
			if idx < 0 || idx >= len(t) {
				return nil, false
			}
			cur = t[idx]
		default:
			return nil, false
		}
	}
	return cur, true
}

// GetArray returns the array at path, or nil.
func GetArray(root any, path string) []any {
	v, _ := Get(root, path)
	arr, _ := v.([]any)
	return arr
}

// GetObject returns the object at path, or nil.
func GetObject(root any, path string) *Object {
	v, _ := Get(root, path)
	obj, _ := v.(*Object)
	return obj
}

// Set stores val at path, creating intermediate objects/arrays like lodash's _.set.
// Root must be an *Object; anything else is left untouched.
func Set(root any, path string, val any) {
	segs := ParsePath(path)
	if len(segs) == 0 {
		return
	}
	setIn(root, segs, val)
}

// setIn returns the (possibly re-allocated) container.
func setIn(container any, segs []Seg, val any) any {
	s := segs[0]
	last := len(segs) == 1
	child := func(existing any, ok bool) any {
		if last {
			return val
		}
		if ok {
			switch existing.(type) {
			case *Object, []any:
				return setIn(existing, segs[1:], val)
			}
		}
		var fresh any
		if segs[1].IsIndex {
			fresh = []any{}
		} else {
			fresh = NewObject()
		}
		return setIn(fresh, segs[1:], val)
	}
	switch t := container.(type) {
	case *Object:
		key := s.Key
		if s.IsIndex {
			key = strconv.Itoa(s.Index)
		}
		existing, ok := t.Get(key)
		t.Set(key, child(existing, ok))
		return t
	case []any:
		idx := s.Index
		if !s.IsIndex {
			n, err := strconv.Atoi(s.Key)
			if err != nil {
				return t
			}
			idx = n
		}
		for len(t) <= idx {
			t = append(t, nil)
		}
		t[idx] = child(t[idx], true)
		return t
	}
	return container
}

// Unset removes the value at path. Removing an array element leaves a hole
// (nil), like lodash's _.unset; Collapse cleans those up.
func Unset(root any, path string) {
	segs := ParsePath(path)
	if len(segs) == 0 {
		return
	}
	parentPath := segs[:len(segs)-1]
	parent := root
	for _, s := range parentPath {
		next, ok := step(parent, s)
		if !ok {
			return
		}
		parent = next
	}
	s := segs[len(segs)-1]
	switch t := parent.(type) {
	case *Object:
		if s.IsIndex {
			t.Delete(strconv.Itoa(s.Index))
		} else {
			t.Delete(s.Key)
		}
	case []any:
		if s.IsIndex && s.Index < len(t) {
			t[s.Index] = nil
		}
	}
}

func step(cur any, s Seg) (any, bool) {
	switch t := cur.(type) {
	case *Object:
		if s.IsIndex {
			return t.Get(strconv.Itoa(s.Index))
		}
		return t.Get(s.Key)
	case []any:
		if s.IsIndex && s.Index >= 0 && s.Index < len(t) {
			return t[s.Index], true
		}
	}
	return nil, false
}

// isEmpty reports values the editor never keeps in a policy: null, [], {} and
// objects whose only key is wildcardOrder.
func isEmpty(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case []any:
		return len(t) == 0
	case *Object:
		if t.Len() == 0 {
			return true
		}
		if t.Len() == 1 {
			_, ok := t.Get("wildcardOrder")
			return ok
		}
	}
	return false
}

// Collapse recursively removes empty values (see isEmpty) from objects and
// arrays, so that deleting the last item of a list also removes the list and
// any parent object that became empty.
func Collapse(v any) any {
	switch t := v.(type) {
	case *Object:
		for _, k := range append([]string(nil), t.keys...) {
			c := Collapse(t.vals[k])
			if isEmpty(c) {
				t.Delete(k)
			} else {
				t.vals[k] = c
			}
		}
		return t
	case []any:
		out := t[:0]
		for _, item := range t {
			c := Collapse(item)
			if !isEmpty(c) {
				out = append(out, c)
			}
		}
		return out
	}
	return v
}
