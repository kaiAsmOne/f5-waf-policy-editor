package editor

import (
	"regexp"
	"testing"

	"github.com/f5devcentral/f5-waf-policy-editor/internal/ojson"
	"github.com/f5devcentral/f5-waf-policy-editor/internal/policy"
)

// schemaLeaves lists every editable location below path. Embedded items of
// other sections are listed themselves, not descended into.
func schemaLeaves(path string, out map[string]bool) {
	n, ok := policy.SchemaNode(path)
	if !ok {
		return
	}
	switch {
	case n.Entity && path != "":
		out[path] = true
	case n.Type() == "array":
		schemaLeaves(path+"[]", out)
	case n.Type() == "object" && len(n.Props()) > 0:
		for _, p := range n.Props() {
			schemaLeaves(ojson.Join(path, p.Name), out)
		}
	default:
		out[path] = true
	}
}

func markForm(base string, f *Form, seen map[string]bool) {
	for _, it := range f.Items {
		full := ojson.Join(base, it.Path)
		switch {
		case it.Field != nil:
			seen[full] = true
		case it.List != nil:
			for _, c := range it.List.Columns {
				seen[ojson.Join(full+"[]", c.Path)] = true
			}
			if it.List.More {
				if d, ok := FormFor(full + "[]"); ok {
					markForm(full+"[]", d, seen)
				}
			}
		case it.Drill:
			if _, ok := FormFor(full); ok && len(it.Group.Items) > 0 {
				seen[full] = true
			}
		default:
			markForm(base, it.Group, seen)
		}
	}
}

// TestEverySchemaPropertyIsEditable guards against drift between the UI and
// the BIG-IP schema: updating policy-schema.json fails here until every new
// property can be reached from some page.
func TestEverySchemaPropertyIsEditable(t *testing.T) {
	want := map[string]bool{}
	schemaLeaves("", want)
	schemaLeaves(policy.ModificationsKey, want)
	if len(want) < 600 {
		t.Fatalf("only %d schema properties found, is the walk broken?", len(want))
	}

	seen := map[string]bool{}
	for _, g := range gridsByID {
		for _, f := range g.Basic {
			seen[ojson.Join(g.Path+"[]", f.Path)] = true
		}
		if g.HasDrawer() {
			f, _ := FormFor(g.Path + "[]")
			markForm(g.Path+"[]", f, seen)
		}
	}
	for _, s := range settingsByID {
		if s.Fields == nil {
			markForm(s.Path, s.Form(), seen)
		}
	}
	for p := range want {
		if !seen[p] {
			t.Errorf("no page edits %s", p)
		}
	}
	t.Logf("%d schema properties covered", len(want))
}

// TestEveryControlExistsInSchema is the other direction: no control may write
// a property BIG-IP does not know.
func TestEveryControlExistsInSchema(t *testing.T) {
	for _, g := range gridsByID {
		if regexp.MustCompile(`^bot-defense`).MatchString(g.Path) {
			continue // NGINX App Protect only
		}
		for _, f := range g.Basic {
			if _, ok := policy.SchemaNode(ojson.Join(g.Path+"[]", f.Path)); !ok {
				t.Errorf("%s: unknown property %q", g.ID, f.Path)
			}
		}
		if o, ok := g.New(0, nil).(*ojson.Object); ok {
			for _, k := range o.Keys() {
				if _, ok := policy.SchemaNode(g.Path + "[]." + k); !ok {
					t.Errorf("%s: new items have unknown property %q", g.ID, k)
				}
			}
		}
	}
}

// TestAddEverywhere adds an item to every list of every section, at any
// depth, and expects it to be there afterwards.
func TestAddEverywhere(t *testing.T) {
	var fill func(doc any, base string, f *Form, depth int) any
	fill = func(doc any, base string, f *Form, depth int) any {
		for _, it := range f.Items {
			path := ojson.Join(base, it.Path)
			if it.Group != nil {
				doc = fill(doc, base, it.Group, depth)
			}
			if it.List == nil {
				continue
			}
			var err error
			if doc, err = AddItem(doc, path); err != nil {
				t.Fatalf("add to %s: %v", path, err)
			}
			v, _ := Value(doc, path)
			if items, _ := v.([]any); len(items) != 1 {
				t.Errorf("%s: new item vanished", path)
				continue
			}
			if d, ok := DrawerFor(doc, path+"[0]"); ok && depth < 3 {
				doc = fill(doc, path+"[0]", d.Form, depth+1)
			} else if it.List.More && depth < 3 {
				t.Errorf("%s[0]: no drawer", path)
			}
		}
		return doc
	}
	for id, g := range gridsByID {
		doc := any(DefaultPolicy())
		pick := -1
		if g.Picker != nil {
			pick = 0
		}
		doc, err := AddRow(doc, id, pick)
		if err != nil || len(g.Items(doc)) != 1 {
			t.Errorf("%s: new row vanished (%v)", id, err)
			continue
		}
		if g.HasDrawer() {
			path := g.Path + "[0]"
			d, ok := DrawerFor(doc, path)
			if !ok {
				t.Errorf("%s: no drawer", id)
				continue
			}
			fill(doc, path, d.Form, 0)
		}
	}
	for _, s := range settingsByID {
		fill(DefaultPolicy(), s.Path, s.Form(), 0)
	}
}

func TestSetValue(t *testing.T) {
	doc := parse(t, `{"policy":{"urls":[{"name":"/a","html5CrossOriginRequestsEnforcement":{"crossDomainAllowedOrigin":[{"originName":"x"}]}}],
		"response-pages":[{"responsePageType":"default","responseHeader":"HTTP/1.1 200 OK\r\nPragma: no-cache"}]}}`)
	set := func(path, raw string) {
		t.Helper()
		doc = mustOK(t)(SetValue(doc, path, raw))
	}
	origin := "urls[0].html5CrossOriginRequestsEnforcement.crossDomainAllowedOrigin[0]"
	set(origin+".originPort", "443")
	if v, _ := Value(doc, origin+".originPort"); !ojson.IsNumber(v) {
		t.Errorf("port should be a number: %#v", v)
	}
	set(origin+".originPort", "all")
	set(origin+".includeSubDomains", "false")
	if get(t, doc, "policy."+origin+".originPort") != "all" || get(t, doc, "policy."+origin+".includeSubDomains") != "false" {
		t.Error("nested values not stored")
	}
	set(origin+".includeSubDomains", "")
	if _, ok := Value(doc, origin+".includeSubDomains"); ok {
		t.Error("a boolean can be unset again")
	}
	set("response-pages[0].responseHeader", "HTTP/1.1 403\r\nX: y")
	if v, _ := Value(doc, "response-pages[0].responseHeader"); v != "HTTP/1.1 403\r\nX: y" {
		t.Errorf("CRLF must be kept: %q", v)
	}
	set("response-pages[0].responseContent", "a\r\nb")
	if v, _ := Value(doc, "response-pages[0].responseContent"); v != "a\nb" {
		t.Errorf("form line ends: %q", v)
	}
	for _, bad := range []string{"", "urls", "urls[1].name", "urls[].name", "urls[0].nope", "urls[0]", "nope"} {
		if _, err := SetValue(doc, bad, "x"); err != ErrBadAction {
			t.Errorf("SetValue(%q) = %v", bad, err)
		}
	}
	doc = mustOK(t)(RemoveItem(doc, origin))
	if _, ok := Value(doc, "urls[0].html5CrossOriginRequestsEnforcement"); ok {
		t.Error("the emptied parents should be gone")
	}
}

func TestExternalReferences(t *testing.T) {
	for _, src := range []string{
		`{"policy":{"urls":{"$ref":"https://x/urls.json"}}}`,
		`{"policy":{"urlReference":{"link":"https://x/urls.json"}}}`,
	} {
		doc := parse(t, src)
		ref, ok := ExternalRef(doc, "urls[0].name")
		if !ok || ref.URI != "https://x/urls.json" {
			t.Fatalf("%s: ref not found: %+v", src, ref)
		}
		if errs := policy.Validate(doc); len(IndexErrors(errs).Under("urls")) != 0 {
			t.Errorf("%s: %v", src, errs)
		}
		before := ojson.Marshal(doc)
		if _, err := AddRow(doc, "urls", -1); err != ErrExternal {
			t.Errorf("AddRow must not replace a reference: %v", err)
		}
		if _, err := AddItem(doc, "urls"); err != ErrExternal {
			t.Errorf("AddItem must not replace a reference: %v", err)
		}
		if ojson.Marshal(doc) != before {
			t.Fatal("document changed")
		}
		doc = mustOK(t)(SetExternal(doc, "urls", "file:///u.json"))
		if ref, _ := ExternalRef(doc, "urls"); ref.URI != "file:///u.json" {
			t.Errorf("uri: %+v", ref)
		}
		doc = mustOK(t)(RemoveExternal(doc, "urls"))
		if _, ok := ExternalRef(doc, "urls"); ok {
			t.Error("reference still there")
		}
	}
	names := map[string]string{
		"whitelist-ips": "whitelistIpReference", "data-guard": "dataGuardReference",
		"filetypes": "filetypeReference", "open-api-files": "openApiFileReference",
		"modifications": "modificationsReference", "server-technologies": "serverTechnologyReference",
	}
	for section, want := range names {
		if got := referenceName(section); got != want {
			t.Errorf("referenceName(%s) = %s, want %s", section, got, want)
		}
	}
	doc := parse(t, `{"policy":{"urls":[{"name":"/a"}]}}`)
	if _, err := SetExternal(doc, "urls", "x"); err != ErrBadAction {
		t.Error("a reference must not replace inline content")
	}
	doc = mustOK(t)(SetExternal(doc, "modifications", "file:///m.json"))
	if get(t, doc, "modificationsReference.link") != "file:///m.json" {
		t.Error("modifications are referenced next to the policy")
	}
}

func TestModifications(t *testing.T) {
	doc := any(DefaultPolicy())
	doc = mustOK(t)(AddRow(doc, "modifications", -1))
	doc = mustOK(t)(SetValue(doc, "modifications[0].action", "delete"))
	doc = mustOK(t)(SetValue(doc, "modifications[0].entityType", "filetype"))
	doc = mustOK(t)(SetValue(doc, "modifications[0].entity", `{"name": "log"}`))
	if get(t, doc, "modifications[0].entity.name") != "log" || get(t, doc, "policy.modifications") != "<missing>" {
		t.Fatalf("modifications belong next to the policy: %s", ojson.Marshal(doc))
	}
	if errs := policy.Validate(doc); len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	doc = mustOK(t)(SetValue(doc, "modifications[0].entity", `{"name": `))
	if IndexErrors(policy.Validate(doc)).For("modifications[0].entity") == "" {
		t.Fatal("broken JSON must be reported")
	}
}

func TestTemplateContents(t *testing.T) {
	doc := parse(t, `{"policy":{"template":{"name":"POLICY_TEMPLATE_DRUPAL"}}}`)
	if _, ok := Inherited(doc, "enforcementMode"); ok || violations.Defaults(doc) != nil {
		t.Fatal("nothing is known about this template")
	}
	doc = parse(t, `{"policy":{"template":{"name":"POLICY_TEMPLATE_FUNDAMENTAL"},
		"urls":[{"name":"/x"}],"blocking-settings":{"violations":[{"name":"VIOL_FILETYPE"}]}}}`)
	if v, _ := Inherited(doc, "applicationLanguage"); v != "auto-detect" {
		t.Errorf("language: %v", v)
	}
	if v, ok := Inherited(doc, "blocking-settings.violations[0].alarm"); !ok || v != true {
		t.Errorf("violation: %v", v)
	}
	if _, ok := Inherited(doc, "urls[0].isAllowed"); ok {
		t.Error("a new URL inherits nothing")
	}

	// The template has a "*" URL for http and another for https.
	defs := urls.Defaults(doc)
	if len(defs) != 2 {
		t.Fatalf("urls: %s", ojson.Marshal(defs))
	}
	i := 0
	if get(t, defs[i], "protocol") != "https" {
		i = 1
	}
	order := get(t, defs[i], "wildcardOrder")
	doc = mustOK(t)(SetRowField(doc, "urls", -1, i, "type", "explicit"))
	row := urls.Items(doc)[1]
	if get(t, row, "protocol") != "https" || get(t, row, "wildcardOrder") != order {
		t.Errorf("the override must keep its identity: %s", ojson.Marshal(row))
	}
	if left := urls.Defaults(doc); len(left) != 1 || get(t, left[0], "protocol") != "http" {
		t.Errorf("only the https URL is overridden: %s", ojson.Marshal(left))
	}
	if v, ok := Inherited(doc, "urls[1].attackSignaturesCheck"); !ok || v != true {
		t.Errorf("the override inherits the rest: %v", v)
	}
}

func TestDrawerParents(t *testing.T) {
	doc := parse(t, `{"policy":{"urls":[{"name":"/a","positionalParameters":[{"urlSegmentIndex":1,"parameter":{"name":"p"}}]}]}}`)
	d, ok := DrawerFor(doc, "urls[0].positionalParameters[0].parameter")
	if !ok || d.Parent != "urls[0].positionalParameters[0]" {
		t.Fatalf("%+v", d)
	}
	for _, bad := range []string{"", "urls", "urls[1]", "urls[0].name", "urls[0].html5CrossOriginRequestsEnforcement", "x[0]"} {
		if _, ok := DrawerFor(doc, bad); ok {
			t.Errorf("drawer for %q", bad)
		}
	}
}

func TestHumanize(t *testing.T) {
	for in, want := range map[string]string{
		"checkUrlLength":                      "Check URL Length",
		"maximumTotalLengthOfJSONData":        "Maximum Total Length Of JSON Data",
		"policy-builder-url":                  "Policy Builder URL",
		"maximumNSDeclarations":               "Maximum NS Declarations",
		"html5CrossOriginRequestsEnforcement": "HTML5 Cross Origin Requests Enforcement",
	} {
		if got := humanize(in); got != want {
			t.Errorf("humanize(%s) = %q", in, got)
		}
	}
}
