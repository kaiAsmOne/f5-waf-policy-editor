package editor

import (
	"strings"

	"github.com/f5devcentral/f5-waf-policy-editor/internal/ojson"
	"github.com/f5devcentral/f5-waf-policy-editor/internal/policy"
)

// Ref is a policy section that is kept in an external file.
type Ref struct {
	Section string // the section, e.g. "urls"
	Path    string // where the reference is, e.g. "urls" or "urlReference"
	Prop    string // "$ref" or "link"
	URI     string
}

// sectionOf returns the outermost part of path that may be a reference.
func sectionOf(path string) string {
	segs := ojson.ParsePath(path)
	cur := ""
	for _, s := range segs {
		if s.IsIndex || s.Key == "" {
			break
		}
		cur = ojson.Join(cur, s.Key)
		if cur == policy.ModificationsKey {
			return cur
		}
		if n, ok := policy.SchemaNode(cur); ok && n.External {
			return cur
		}
	}
	return ""
}

// CanReference reports whether the section containing path may be replaced by
// an external reference, and returns that section.
func CanReference(path string) (string, bool) {
	s := sectionOf(path)
	return s, s != ""
}

// ExternalRef returns the external reference that provides the section
// containing path. BIG-IP knows two notations: {"urls": {"$ref": "..."}},
// which the v17.1 schema describes, and {"urlReference": {"link": "..."}}
// from F5's guide to declarative policies.
func ExternalRef(doc any, path string) (Ref, bool) {
	section := sectionOf(path)
	if section == "" {
		if first := ojson.ParsePath(path); len(first) > 0 {
			section = first[0].Key // open-api-files: openApiFileReference
		}
	}
	if section == "" {
		return Ref{}, false
	}
	if v, ok := Value(doc, section); ok {
		if o, ok := v.(*ojson.Object); ok {
			if uri, ok := o.Get(policy.RefKey); ok {
				return Ref{Section: section, Path: section, Prop: policy.RefKey, URI: ojson.Display(uri)}, true
			}
		}
	}
	alt := referenceName(section)
	if o := ojson.GetObject(doc, refDocPath(alt)); o != nil {
		uri, _ := o.Get("link")
		return Ref{Section: section, Path: alt, Prop: "link", URI: ojson.Display(uri)}, true
	}
	return Ref{}, false
}

const modificationsReference = policy.ModificationsKey + "Reference"

func refDocPath(path string) string {
	if path == modificationsReference {
		return path
	}
	return policyPath(path)
}

// referenceName is the "...Reference" property for a section: singular and in
// camel case, e.g. whitelist-ips -> whitelistIpReference.
func referenceName(section string) string {
	if section == policy.ModificationsKey {
		return modificationsReference
	}
	prefix, name := "", section
	if i := strings.LastIndexByte(section, '.'); i >= 0 {
		prefix, name = section[:i+1], section[i+1:]
	}
	if n, ok := policy.SchemaNode(section); ok && n.Type() == "array" {
		if strings.HasSuffix(name, "ies") {
			name = strings.TrimSuffix(name, "ies") + "y"
		} else {
			name = strings.TrimSuffix(name, "s")
		}
	}
	parts := strings.Split(name, "-")
	for i := 1; i < len(parts); i++ {
		if parts[i] != "" {
			parts[i] = strings.ToUpper(parts[i][:1]) + parts[i][1:]
		}
	}
	return prefix + strings.Join(parts, "") + "Reference"
}

// SetExternal points the section at an external file. It never replaces
// inline content: that has to be removed first.
func SetExternal(doc any, section, uri string) (any, error) {
	root, ok := doc.(*ojson.Object)
	if s, can := CanReference(section); !ok || !can || s != section {
		return doc, ErrBadAction
	}
	if ref, ok := ExternalRef(doc, section); ok {
		ojson.GetObject(doc, refDocPath(ref.Path)).Set(ref.Prop, uri)
		return doc, nil
	}
	if _, inline := Value(doc, section); inline {
		return doc, ErrBadAction
	}
	if section == policy.ModificationsKey {
		ojson.Set(root, modificationsReference, obj("link", uri))
	} else {
		ojson.Set(root, policyPath(section), obj(policy.RefKey, uri))
	}
	return doc, nil
}

// RemoveExternal deletes the section's external reference.
func RemoveExternal(doc any, section string) (any, error) {
	ref, ok := ExternalRef(doc, section)
	if !ok {
		return doc, ErrBadAction
	}
	ojson.Unset(doc, refDocPath(ref.Path))
	return ojson.Collapse(doc), nil
}
