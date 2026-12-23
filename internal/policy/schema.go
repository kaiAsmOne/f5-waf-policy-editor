package policy

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"

	"github.com/f5devcentral/f5-waf-policy-editor/internal/ojson"
)

//go:embed data
var dataFS embed.FS

const schemaURL = "schema.policy.json"

// ValidationError is one schema violation.
type ValidationError struct {
	Message string `json:"message"`
	// Property is the location in the style of the JS "jsonschema" package,
	// e.g. `instance.urls[0].name` (kept for compatibility with UI tests).
	Property string `json:"property"`
	Path     []any  `json:"path"`
	// Key is the editor's canonical policy-relative path, e.g. `urls[0].name`,
	// used to attach the error to a form control.
	Key string `json:"-"`
}

type schemaState struct {
	root     map[string]any // merged schema document
	policy   map[string]any // root.properties.policy
	compiled *jsonschema.Schema
	err      error
}

var (
	schemaOnce sync.Once
	schemaVal  schemaState
)

func loadJSON(name string) (map[string]any, error) {
	raw, err := dataFS.ReadFile("data/" + name)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return m, nil
}

// normalize adapts F5's published schema so that it can judge real policies.
//
// It uses oneOf for "inline value or external reference", but the inline
// object shapes allow any property, so a valid {"$ref": ...} matches both
// alternatives and oneOf rejects it. anyOf is what is meant.
//
// It also demands an "id" of every JSON/XML/IDL validation file. No such
// property is declared there or listed in F5's v17.1 reference, so that rule is
// dropped; it would flag every inline file.
func normalize(v any) {
	switch t := v.(type) {
	case map[string]any:
		for k, c := range t {
			if ref, ok := c.(string); ok && k == "$ref" {
				t[k] = strings.ReplaceAll(ref, "/oneOf/", "/anyOf/")
			}
			normalize(c)
		}
		if alts, ok := t["oneOf"]; ok {
			delete(t, "oneOf")
			if !onlyRequiredRules(alts) {
				t["anyOf"] = alts
			}
		}
	case []any:
		for _, c := range t {
			normalize(c)
		}
	}
}

func onlyRequiredRules(alts any) bool {
	arr, _ := alts.([]any)
	for _, a := range arr {
		m, _ := a.(map[string]any)
		if _, ok := m["required"]; !ok || len(m) != 1 {
			return false
		}
	}
	return len(arr) > 0
}

// ModificationsKey is the list next to "policy" in a declarative policy. F5
// documents it but leaves it out of the schema; it is described in
// custom-updates.policy-schema.json. Paths to it start with this key, all
// other paths are relative to "policy".
const ModificationsKey = "modifications"

// addCustomRules deep-merges the editor's extra rules into the schema. F5's
// own keywords win. Rules are written against the inline shape, so a location
// that also allows a reference gets them on its inline alternative.
func addCustomRules(dst, rules map[string]any) {
	if alts, ok := dst["anyOf"].([]any); ok {
		for _, a := range alts {
			if m, _ := a.(map[string]any); m != nil && !isExternalRef(m) {
				addCustomRules(m, rules)
			}
		}
		return
	}
	for k, rv := range rules {
		dv, exists := dst[k]
		if !exists {
			dst[k] = rv
			continue
		}
		dm, ok1 := dv.(map[string]any)
		rm, ok2 := rv.(map[string]any)
		if ok1 && ok2 {
			addCustomRules(dm, rm)
		}
	}
}

func schemaData() *schemaState {
	schemaOnce.Do(func() {
		waf, err := loadJSON("policy-schema.json")
		if err != nil {
			schemaVal.err = err
			return
		}
		custom, err := loadJSON("custom-updates.policy-schema.json")
		if err != nil {
			schemaVal.err = err
			return
		}
		normalize(waf)
		addCustomRules(waf, custom)
		schemaVal.root = waf
		schemaVal.policy = waf["properties"].(map[string]any)["policy"].(map[string]any)

		c := jsonschema.NewCompiler()
		c.AssertFormat()
		if err := c.AddResource(schemaURL, waf); err != nil {
			schemaVal.err = err
			return
		}
		schemaVal.compiled, schemaVal.err = c.Compile(schemaURL)
	})
	return &schemaVal
}

// SchemaError reports a problem loading the embedded schema (nil when fine).
func SchemaError() error { return schemaData().err }

// Validate checks a whole document ({"policy": {...}}) against the schema.
func Validate(doc any) []ValidationError {
	s := schemaData()
	if s.err != nil || s.compiled == nil {
		return nil
	}
	err := s.compiled.Validate(ojson.ToPlain(doc))
	if err == nil {
		return nil
	}
	verr, ok := err.(*jsonschema.ValidationError)
	if !ok {
		return nil
	}
	var leaves []*jsonschema.ValidationError
	collectLeaves(verr, &leaves)

	out := make([]ValidationError, 0, len(leaves))
	seen := map[string]bool{}
	for _, l := range leaves {
		loc := l.InstanceLocation
		if len(loc) > 0 && loc[0] == "policy" {
			loc = loc[1:]
		}
		msg := l.ErrorKind.LocalizedString(printer)
		keyword := ""
		if kp := l.ErrorKind.KeywordPath(); len(kp) > 0 {
			keyword = kp[len(kp)-1]
		}
		if req, ok := l.ErrorKind.(*kind.Required); ok {
			// one error per missing property, attached to that property
			for _, missing := range req.Missing {
				p := append(append([]string(nil), loc...), missing)
				add(&out, seen, ValidationError{
					Message:  fmt.Sprintf("requires property %q", missing),
					Property: jsProperty(p),
					Path:     jsPath(p),
					Key:      canonical(p),
				})
			}
			continue
		}
		if m := numberOrKeyword(loc); m != "" {
			msg = m
		}
		if custom := customMessage(s.root, l.SchemaURL, keyword); custom != "" {
			msg = custom
		}
		add(&out, seen, ValidationError{
			Message:  msg,
			Property: jsProperty(loc),
			Path:     jsPath(loc),
			Key:      canonical(loc),
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

func add(out *[]ValidationError, seen map[string]bool, e ValidationError) {
	id := e.Key + "\x00" + e.Message
	if seen[id] {
		return
	}
	seen[id] = true
	*out = append(*out, e)
}

func collectLeaves(e *jsonschema.ValidationError, out *[]*jsonschema.ValidationError) {
	if len(e.Causes) == 0 {
		*out = append(*out, e)
		return
	}
	causes := e.Causes
	if _, ok := e.ErrorKind.(*kind.AnyOf); ok {
		causes = closestAlternatives(e)
	}
	for _, c := range causes {
		collectLeaves(c, out)
	}
}

// closestAlternatives drops the failed alternatives the author evidently did
// not mean: a list is not a malformed reference, and an open-api-files item
// with a bad "link" is not missing its "filename".
func closestAlternatives(e *jsonschema.ValidationError) []*jsonschema.ValidationError {
	var best []*jsonschema.ValidationError
	bestRank := 3
	for _, c := range e.Causes {
		var leaves []*jsonschema.ValidationError
		collectLeaves(c, &leaves)
		rank := 0
		for _, l := range leaves {
			if len(l.InstanceLocation) != len(e.InstanceLocation) {
				continue
			}
			switch l.ErrorKind.(type) {
			case *kind.Type:
				rank = max(rank, 2)
			case *kind.Required:
				rank = max(rank, 1)
			}
		}
		if rank < bestRank {
			best, bestRank = nil, rank
		}
		if rank == bestRank {
			best = append(best, c)
		}
	}
	return best
}

// numberOrKeyword is the message for properties that take a number or a
// keyword such as "any"; "" for every other location.
func numberOrKeyword(loc []string) string {
	n, ok := SchemaNode(canonical(loc))
	if !ok || len(n.Keywords()) == 0 {
		return ""
	}
	msg := "must be a number"
	if r := n.Range(); r != "" {
		msg += " (" + r + ")"
	}
	return msg + ` or "` + strings.Join(n.Keywords(), `", "`) + `"`
}

// customMessage looks up `"message": {"<keyword>": "..."}` next to the
// failing keyword (an extension used by custom-updates.policy-schema.json).
func customMessage(root map[string]any, schemaURL, keyword string) string {
	if keyword == "" {
		return ""
	}
	i := strings.IndexByte(schemaURL, '#')
	if i < 0 {
		return ""
	}
	tokens := strings.Split(strings.TrimPrefix(schemaURL[i+1:], "/"), "/")
	// SchemaURL points at the keyword itself; its parent is the subschema.
	if len(tokens) > 0 && tokens[len(tokens)-1] == keyword {
		tokens = tokens[:len(tokens)-1]
	}
	m, ok := lookupPointer(root, strings.Join(tokens, "/")).(map[string]any)
	if !ok {
		return ""
	}
	msgs, ok := m["message"].(map[string]any)
	if !ok {
		return ""
	}
	s, _ := msgs[keyword].(string)
	return s
}

func isIdent(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		if r == '_' || r == '$' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (i > 0 && r >= '0' && r <= '9') {
			continue
		}
		return false
	}
	return true
}

func isIndex(s string) bool {
	_, err := strconv.Atoi(s)
	return err == nil && s != "" && s[0] != '-'
}

// jsProperty renders a location like the JS jsonschema package:
// instance.urls[0].name, instance["blocking-settings"].violations[1]
func jsProperty(loc []string) string {
	var b strings.Builder
	b.WriteString("instance")
	for _, t := range loc {
		switch {
		case isIndex(t):
			b.WriteString("[" + t + "]")
		case isIdent(t):
			b.WriteString("." + t)
		default:
			q, _ := json.Marshal(t)
			b.WriteString("[" + string(q) + "]")
		}
	}
	return b.String()
}

func jsPath(loc []string) []any {
	out := make([]any, len(loc))
	for i, t := range loc {
		if isIndex(t) {
			n, _ := strconv.Atoi(t)
			out[i] = n
		} else {
			out[i] = t
		}
	}
	return out
}

// canonical renders the editor's path format: blocking-settings.violations[1].name
func canonical(loc []string) string {
	var b strings.Builder
	for _, t := range loc {
		if isIndex(t) {
			b.WriteString("[" + t + "]")
			continue
		}
		if b.Len() > 0 {
			b.WriteByte('.')
		}
		b.WriteString(t)
	}
	return b.String()
}

// IsFieldRequired reports whether the schema lists the last segment of path
// as required in its parent. Array steps are written with a "[]" suffix,
// e.g. "urls[].name".
func IsFieldRequired(path string) bool {
	i := strings.LastIndexByte(path, '.')
	if i < 0 {
		return false
	}
	parent, ok := SchemaNode(path[:i])
	return ok && parent.IsRequired(path[i+1:])
}

// ShrinkToRequired keeps only required properties of a new list item (plus
// name, description and wildcardOrder), so new rows stay minimal.
// basePath is the policy-relative list path, e.g. "urls". Keys listed in keep
// are retained too.
func ShrinkToRequired(obj *ojson.Object, basePath string, keep ...string) *ojson.Object {
	out := ojson.NewObject()
	for _, k := range obj.Keys() {
		v, _ := obj.Get(k)
		kept := false
		for _, kk := range keep {
			kept = kept || (kk != "" && kk == k)
		}
		if kept || k == "name" || k == "description" || k == "wildcardOrder" || IsFieldRequired(basePath+"[]."+k) {
			out.Set(k, v)
		}
	}
	return out
}
