package editor

import (
	"slices"
	"strings"
	"unicode"

	"github.com/f5devcentral/f5-waf-policy-editor/internal/ojson"
	"github.com/f5devcentral/f5-waf-policy-editor/internal/policy"
)

// Form is the editor for one policy object, derived from the schema.
type Form struct {
	Items []FormItem
}

// FormItem is one property of a form. Exactly one of Field, Group and List is
// set. Paths are relative to the object the form edits.
type FormItem struct {
	Title string
	Help  string
	Path  string
	Field *Field
	Group *Form
	List  *List
	// Drill marks an embedded item of another section, such as the URL of a
	// login page. The group only identifies it; its other properties open in
	// a drawer of their own (the schema is recursive, so they cannot be shown
	// in place).
	Drill bool
}

// List is a list nested in a form.
type List struct {
	Columns []Field // relative to the list item
	More    bool    // items have properties beyond the columns
}

const maxColumns = 5

// FormFor builds the form for the object at a policy path. It returns false
// if the schema has no such object.
func FormFor(path string) (*Form, bool) {
	n, ok := policy.SchemaNode(path)
	if !ok || n.Type() != "object" || len(n.Props()) == 0 {
		return nil, false
	}
	return buildForm(n, path, "", nil), true
}

// Form builds the form of a settings section.
func (s *Settings) Form() *Form {
	if s.Fields != nil {
		f := &Form{}
		for i := range s.Fields {
			f.Items = append(f.Items, FormItem{Title: s.Fields[i].Title, Path: s.Fields[i].Path, Field: &s.Fields[i]})
		}
		return f
	}
	f := &Form{}
	if s.Only != nil {
		for _, p := range s.Only {
			if fd, ok := fieldAt(ojson.Join(s.Path, p), p); ok {
				f.Items = append(f.Items, FormItem{Title: fd.Title, Help: fd.Help, Path: p, Field: &fd})
			}
		}
	} else if n, ok := policy.SchemaNode(s.Path); ok {
		f = buildForm(n, s.Path, "", s.Skip)
	}
	for i := range f.Items {
		if fd := f.Items[i].Field; fd != nil && s.Hints[fd.Path] != "" {
			fd.Hint = s.Hints[fd.Path]
		}
	}
	return f
}

// buildForm lists scalars first, then groups and lists.
func buildForm(n *policy.Node, base, rel string, skip []string) *Form {
	var scalars, nested []FormItem
	for _, p := range n.Props() {
		if slices.Contains(skip, p.Name) {
			continue
		}
		path := ojson.Join(rel, p.Name)
		full := ojson.Join(base, path)
		it := FormItem{Title: humanize(p.Name), Help: p.Node.Description(), Path: path}
		if f, ok := fieldAt(full, path); ok {
			it.Field = &f
			scalars = append(scalars, it)
			continue
		}
		switch {
		case p.Node.Type() == "array":
			cols, more := columns(full + "[]")
			it.List = &List{Columns: cols, More: more}
		case p.Node.Entity:
			it.Group, it.Drill = &Form{}, true
			for _, f := range identity(full, path) {
				it.Group.Items = append(it.Group.Items, FormItem{Title: f.Title, Help: f.Help, Path: f.Path, Field: &f})
			}
		default:
			it.Group = buildForm(p.Node, base, path, nil)
		}
		nested = append(nested, it)
	}
	return &Form{Items: append(scalars, nested...)}
}

// columns picks the table columns for a nested list, and reports whether its
// items have more properties than that.
func columns(item string) ([]Field, bool) {
	if f, ok := fieldAt(item, ""); ok {
		return []Field{f}, false
	}
	n, ok := policy.SchemaNode(item)
	if !ok {
		return nil, false
	}
	var cols []Field
	more := false
	for _, p := range n.Props() {
		if f, ok := fieldAt(item+"."+p.Name, p.Name); ok {
			cols = append(cols, f)
			continue
		}
		more = true
		if p.Node.Entity {
			cols = append(cols, identity(item+"."+p.Name, p.Name)...)
		}
	}
	if len(cols) > maxColumns {
		cols, more = cols[:maxColumns], true
	}
	return cols, more
}

// identity returns the fields that tell which entity an embedded item is.
func identity(full, rel string) []Field {
	n, ok := policy.SchemaNode(full)
	if !ok {
		return nil
	}
	var out []Field
	for _, k := range []string{"name", "fileName", "method", "protocol"} {
		if f, ok := fieldAt(full+"."+k, rel+"."+k); ok {
			out = append(out, f)
		}
	}
	if len(out) == 0 {
		for _, k := range n.Required() { // a login page is identified by its URL
			out = append(out, identity(full+"."+k, rel+"."+k)...)
		}
	}
	for i := range out {
		if !strings.HasPrefix(out[i].Title, "URL ") && strings.HasSuffix(strings.ToLower(rel), "url") {
			out[i].Title = "URL " + out[i].Title
		}
	}
	return out
}

// multiline lists text properties that usually span several lines.
var multiline = map[string]bool{
	"ajaxCustomContent": true, "body": true, "contents": true,
	"responseBody": true, "responseContent": true, "responseHeader": true, "responseHeaders": true,
}

// fieldAt builds the control for the value at a schema path; rel is the path
// the field reports. It returns false for objects, lists and unknown paths.
func fieldAt(path, rel string) (Field, bool) {
	n, ok := policy.SchemaNode(path)
	if !ok {
		return Field{}, false
	}
	segs := ojson.ParsePath(path)
	name := ""
	if len(segs) > 0 {
		name = segs[len(segs)-1].Key
	}
	f := Field{Title: humanize(name), Path: rel, Help: n.Description()}
	switch n.Type() {
	case "boolean":
		f.Kind = Bool
	case "integer":
		f.Kind, f.Hint = Number, n.Range()
		if kw := n.Keywords(); len(kw) > 0 {
			f.Kind, f.Items, f.MakeNumber, f.Exact = Text, kw, true, true
			f.Hint = strings.TrimPrefix(f.Hint+" or "+strings.Join(kw, ", "), " or ")
		}
	case "number":
		f.Kind, f.MakeNumber, f.Exact, f.Hint = Text, true, true, n.Range()
	case "string":
		f.Kind = Text
		if multiline[name] {
			f.Kind = Area
		} else if enum := n.Enum(); len(enum) > 0 {
			f.Kind, f.Items = Select, enum
		} else if path == "template.name" {
			f.Title, f.Kind, f.Items = "Policy Template", Select, policy.Templates()
		} else if s := suggestions(path); len(s) > 0 {
			f.Kind, f.Items = Drop, s
		}
	case "object":
		if len(n.Props()) > 0 {
			return Field{}, false
		}
		f.Kind = JSON
	default:
		return Field{}, false
	}
	return f, true
}

// suggestions are known values the schema itself does not list. F5 documents
// them, but policies may use others (custom signature sets, for example).
func suggestions(path string) []string {
	var keys []string
	for _, s := range ojson.ParsePath(path) {
		if !s.IsIndex && s.Key != "" {
			keys = append(keys, s.Key)
		}
	}
	switch key := strings.Join(keys, "."); {
	case key == "signature-sets.name":
		return policy.SignatureSets()
	case key == "modifications.action":
		return []string{"add-or-update", "delete", "update-append"}
	case key == "modifications.entityType":
		return []string{"filetype", "signature", "url"}
	case strings.HasSuffix(key, "erverTechnologyName"):
		return policy.ServerTechnologies()
	case strings.HasSuffix(key, "iolations.name"), strings.HasSuffix(key, "violationOverrides.name"):
		all := policy.Violations()
		out := make([]string, len(all))
		for i, v := range all {
			out[i] = v.Name
		}
		slices.Sort(out)
		return out
	}
	return nil
}

// seed is the smallest useful new item for a schema path: its required
// properties, or else the one that identifies it. Values are left empty for
// the user to fill in, so validation points at what is missing.
func seed(path string) any {
	n, ok := policy.SchemaNode(path)
	if !ok {
		return ""
	}
	switch n.Type() {
	case "boolean":
		return false
	case "integer", "number":
		if kw := n.Keywords(); len(kw) > 0 {
			return kw[0]
		}
		if m, ok := n.Minimum(); ok {
			return m
		}
		return ojson.Int(0)
	case "object":
		keys := n.Required()
		if len(keys) == 0 {
			for _, k := range []string{"signatureId", "url", "name", "fileName", "description"} {
				if n.Prop(k) != nil {
					keys = []string{k}
					break
				}
			}
		}
		if len(keys) == 0 {
			for _, p := range n.Props() {
				keys = []string{p.Name}
				break
			}
		}
		o := ojson.NewObject()
		for _, k := range keys {
			o.Set(k, seed(path+"."+k))
		}
		return o
	}
	return ""
}

// Drawer describes an object that can be opened in the edit drawer.
type Drawer struct {
	Path   string
	Title  string
	Parent string // path of the enclosing drawer, "" if none
	Form   *Form
}

// DrawerFor returns the drawer for a list item or embedded entity.
func DrawerFor(doc any, path string) (*Drawer, bool) {
	if path == "" || !exists(doc, path) {
		return nil, false
	}
	if _, ok := ExternalRef(doc, path); ok {
		return nil, false
	}
	form, ok := FormFor(path)
	if !ok {
		return nil, false
	}
	d := &Drawer{Path: path, Form: form}
	cur := ""
	var stops []string
	title := ""
	for _, s := range ojson.ParsePath(path) {
		if s.IsIndex {
			cur = ojson.Index(cur, s.Index)
			stops = append(stops, cur)
			continue
		}
		cur = ojson.Join(cur, s.Key)
		title = humanize(s.Key)
		if n, ok := policy.SchemaNode(cur); ok && n.Entity {
			stops = append(stops, cur)
		}
	}
	if len(stops) == 0 || stops[len(stops)-1] != path {
		return nil, false
	}
	if len(stops) > 1 {
		d.Parent = stops[len(stops)-2]
	}
	d.Title = title
	return d, true
}

var acronyms = map[string]string{
	"ajax": "AJAX", "asm": "ASM", "cdata": "CDATA", "ccn": "CCN", "csrf": "CSRF", "cve": "CVE",
	"dtds": "DTDs", "graphql": "GraphQL", "gwt": "GWT", "html": "HTML", "html5": "HTML5",
	"http": "HTTP", "https": "HTTPS", "id": "ID", "idl": "IDL", "ip": "IP", "ips": "IPs",
	"irule": "iRule", "json": "JSON", "ns": "NS", "pb": "Policy Builder", "soap": "SOAP",
	"ssn": "SSN", "ssrf": "SSRF", "uri": "URI", "url": "URL", "urls": "URLs",
	"websocket": "WebSocket", "wss": "WSS", "xff": "XFF", "xml": "XML",
}

// humanize turns a property name into a label: "checkUrlLength" -> "Check URL
// Length", "maximumTotalLengthOfJSONData" -> "Maximum Total Length Of JSON Data".
func humanize(name string) string {
	switch name {
	case policy.RefKey:
		return "External File ($ref)"
	case "allowDTDs":
		return "Allow DTDs"
	case "$action":
		return "Remove From Template ($action)"
	}
	var words []string
	rs := []rune(name)
	start := 0
	for i := 1; i <= len(rs); i++ {
		if i < len(rs) {
			boundary := rs[i] == '-' ||
				unicode.IsUpper(rs[i]) && (!unicode.IsUpper(rs[i-1]) || i+1 < len(rs) && unicode.IsLower(rs[i+1]))
			if !boundary {
				continue
			}
		}
		if w := strings.Trim(string(rs[start:i]), "-"); w != "" {
			words = append(words, w)
		}
		start = i
	}
	for i, w := range words {
		if a, ok := acronyms[strings.ToLower(w)]; ok {
			words[i] = a
		} else {
			words[i] = strings.ToUpper(w[:1]) + w[1:]
		}
	}
	return strings.Join(words, " ")
}
