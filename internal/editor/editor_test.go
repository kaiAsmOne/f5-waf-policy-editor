package editor

import (
	"slices"
	"strings"
	"testing"

	"github.com/f5devcentral/f5-waf-policy-editor/internal/ojson"
	"github.com/f5devcentral/f5-waf-policy-editor/internal/policy"
)

func parse(t *testing.T, s string) any {
	t.Helper()
	v, err := ojson.ParseString(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func get(t *testing.T, doc any, path string) string {
	t.Helper()
	v, ok := ojson.Get(doc, path)
	if !ok {
		return "<missing>"
	}
	return ojson.Display(v)
}

func mustOK(t *testing.T) func(doc any, err error) any {
	return func(doc any, err error) any {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return doc
	}
}

func TestMenuIsConsistent(t *testing.T) {
	pages, parts := 0, 0
	for _, g := range Menu {
		pages += len(g.Pages)
		for _, p := range g.Pages {
			parts += len(p.Parts)
		}
	}
	if len(pagesByID) != pages || len(gridsByID)+len(settingsByID) != parts {
		t.Fatal("two pages or sections share an id")
	}
	for id, g := range gridsByID {
		if len(g.Titles) == 0 || len(g.Titles) != len(g.Basic) || g.New == nil {
			t.Errorf("grid %s incomplete", id)
		}
	}
}

func TestAddRowShrinksToRequired(t *testing.T) {
	doc := any(DefaultPolicy())
	doc = mustOK(t)(AddRow(doc, "urls", -1))
	doc = mustOK(t)(AddRow(doc, "urls", -1))
	if got := ojson.Marshal(ojson.GetArray(doc, "policy.urls")); got != "[\n  {\n    \"name\": \"\",\n    \"wildcardOrder\": 0\n  },\n  {\n    \"name\": \"\",\n    \"wildcardOrder\": 1\n  }\n]" {
		t.Fatalf("urls: %s", got)
	}
	// the picker seed is shrunk too: violations items have no required fields
	doc = mustOK(t)(AddRow(doc, "violations", 0))
	v := ojson.GetArray(doc, "policy.blocking-settings.violations")
	if len(v) != 1 || get(t, v[0], "name") != policy.Violations()[0].Name || get(t, v[0], "alarm") != "<missing>" {
		t.Fatalf("violation: %s", ojson.Marshal(v))
	}
	// whitelist keeps the required ipAddress/ipMask and the description
	doc = mustOK(t)(AddRow(doc, "whitelist-ips", -1))
	w := ojson.GetArray(doc, "policy.whitelist-ips")[0]
	if get(t, w, "ipMask") != "" || get(t, w, "description") != "" || get(t, w, "blockRequests") != "<missing>" {
		t.Fatalf("whitelist: %s", ojson.Marshal(w))
	}
	// scalar lists
	doc = mustOK(t)(AddRow(doc, "response-codes", 26))
	if got := get(t, doc, "policy.general.allowedResponseCodes[0]"); got != "404" {
		t.Fatalf("response code %s", got)
	}
}

func TestSetRowFieldConversions(t *testing.T) {
	doc := parse(t, `{"policy":{"filetypes":[{"name":"php"}],"cookie-settings":{}}}`)
	doc = mustOK(t)(SetRowField(doc, "filetypes", 0, -1, "urlLength", "12abc"))
	if got := get(t, doc, "policy.filetypes[0].urlLength"); got != "12" {
		t.Fatalf("parseInt semantics: %s", got)
	}
	doc = mustOK(t)(SetRowField(doc, "filetypes", 0, -1, "allowed", "")) // a table check box
	if got := get(t, doc, "policy.filetypes[0].allowed"); got != "false" {
		t.Fatalf("unchecked box: %s", got)
	}
	doc = mustOK(t)(SetRowField(doc, "filetypes", 0, -1, "type", "wildcard"))
	doc = mustOK(t)(SetRowField(doc, "filetypes", 0, -1, "type", ""))
	if got := get(t, doc, "policy.filetypes[0].type"); got != "<missing>" {
		t.Fatalf("empty drop-down must unset: %s", got)
	}
	doc = mustOK(t)(SetField(doc, "cookie-settings", "maximumCookieHeaderLength", "4096"))
	if v, _ := ojson.Get(doc, "policy.cookie-settings.maximumCookieHeaderLength"); !ojson.IsNumber(v) {
		t.Fatalf("makeNumber should store a number, got %#v", v)
	}
	doc = mustOK(t)(SetField(doc, "cookie-settings", "maximumCookieHeaderLength", "any"))
	if got := get(t, doc, "policy.cookie-settings.maximumCookieHeaderLength"); got != "any" {
		t.Fatalf("text: %s", got)
	}
	// clearing the only field removes the now-empty object
	doc = mustOK(t)(SetField(doc, "cookie-settings", "maximumCookieHeaderLength", ""))
	if got := get(t, doc, "policy.cookie-settings"); got != "<missing>" {
		t.Fatalf("collapse: %s", got)
	}
	if _, err := SetRowField(doc, "filetypes", 0, -1, "not-a-field", "x"); err != ErrBadAction {
		t.Fatalf("expected ErrBadAction, got %v", err)
	}
	if _, err := SetRowField(doc, "filetypes", 5, -1, "name", "x"); err != ErrBadAction {
		t.Fatalf("expected ErrBadAction for row out of range, got %v", err)
	}
}

func TestScalarRowEditAndClear(t *testing.T) {
	doc := parse(t, `{"policy":{"general":{"customXffHeaders":["a","b"]}}}`)
	doc = mustOK(t)(SetRowField(doc, "xff", 1, -1, "", "X-Forwarded"))
	if got := get(t, doc, "policy.general.customXffHeaders[1]"); got != "X-Forwarded" {
		t.Fatal(got)
	}
	doc = mustOK(t)(SetRowField(doc, "xff", 0, -1, "", ""))
	if got := ojson.Marshal(ojson.GetArray(doc, "policy.general.customXffHeaders")); got != "[\n  \"X-Forwarded\"\n]" {
		t.Fatalf("clearing a scalar removes it: %s", got)
	}
}

func TestTemplateIsADropDown(t *testing.T) {
	name, _ := Value(DefaultPolicy(), "template.name")
	f, ok := generalSettings.Field("template.name")
	if name != "POLICY_TEMPLATE_FUNDAMENTAL" || !ok || f.Kind != Select || !slices.Contains(f.Items, "POLICY_TEMPLATE_FUNDAMENTAL") {
		t.Fatalf("template %v, field %+v", name, f)
	}
}

func TestTemplateRows(t *testing.T) {
	doc := mustOK(t)(SetValue(DefaultPolicy(), "template.name", "POLICY_TEMPLATE_NGINX_BASE"))
	defs := violations.Defaults(doc)
	if len(defs) == 0 {
		t.Fatal("expected template violations")
	}
	name := get(t, defs[0], "name")
	doc = mustOK(t)(SetRowField(doc, "violations", -1, 0, "block", "true"))
	items := violations.Items(doc)
	if len(items) != 1 || get(t, items[0], "name") != name || get(t, items[0], "block") != "true" {
		t.Fatalf("materialized: %s", ojson.Marshal(items))
	}
	if len(violations.Defaults(doc)) != len(defs)-1 {
		t.Fatal("materialized row must leave the template list")
	}
	rows := violations.Rows(doc, true)
	if !rows[1].IsDefault() || rows[0].IsDefault() || rows[1].DefIndex != 0 {
		t.Fatalf("rows order: %+v", rows[:2])
	}
	if openAPI.Defaults(doc) != nil {
		t.Fatal("open api has no template rows")
	}
}

func TestRemoveRowsRenumbersAndCollapses(t *testing.T) {
	doc := parse(t, `{"policy":{"urls":[{"name":"a","wildcardOrder":0},{"name":"b","wildcardOrder":1},{"name":"c","wildcardOrder":2}],"blocking-settings":{"violations":[{"name":"V"}]}}}`)
	doc = mustOK(t)(RemoveRows(doc, "urls", []int{0, 2, 9}))
	if got := ojson.Marshal(ojson.GetArray(doc, "policy.urls")); got != "[\n  {\n    \"name\": \"b\",\n    \"wildcardOrder\": 0\n  }\n]" {
		t.Fatalf("urls: %s", got)
	}
	doc = mustOK(t)(RemoveRows(doc, "violations", []int{0}))
	if get(t, doc, "policy.blocking-settings") != "<missing>" {
		t.Fatal("empty blocking-settings must be removed")
	}
}

func TestMoveRow(t *testing.T) {
	doc := parse(t, `{"policy":{"cookies":[{"name":"a"},{"name":"b"},{"name":"c"}]}}`)
	doc = mustOK(t)(MoveRow(doc, "cookies", 0, 2))
	var names []string
	for _, c := range ojson.GetArray(doc, "policy.cookies") {
		names = append(names, get(t, c, "name")+get(t, c, "wildcardOrder"))
	}
	if strings.Join(names, ",") != "b0,c1,a2" {
		t.Fatalf("order: %v", names)
	}
	if _, err := MoveRow(doc, "methods", 0, 1); err != ErrBadAction {
		t.Fatal("methods are not reorderable")
	}
}

func TestPreprocessSortsByWildcardOrder(t *testing.T) {
	out := Preprocess(`{"policy":{"name":"x","urls":[{"name":"b","wildcardOrder":2},{"name":"a","wildcardOrder":1}]},"extra":1}`)
	// "modifications" and other keys next to "policy" must survive
	if strings.Index(out, `"a"`) > strings.Index(out, `"b"`) || !strings.Contains(out, "extra") {
		t.Fatalf("preprocess: %s", out)
	}
	if Preprocess("not json") != "not json" {
		t.Fatal("invalid input must pass through")
	}
}

func TestErrorsAttachToControls(t *testing.T) {
	doc := parse(t, `{"policy":{"methods":[{"name":""}],"whitelist-ips":[{"ipAddress":"1.2.3.4","ipMask":"bad"}]}}`)
	errs := IndexErrors(policy.Validate(doc))
	if msg := errs.For(methods.ErrorKey(Row{Index: 0}, methods.Basic[0])); msg != "Method must not be empty" {
		t.Fatalf("methods error: %q (%v)", msg, errs)
	}
	f, _ := whitelistIPs.Field("ipMask")
	if msg := errs.For(whitelistIPs.ErrorKey(Row{Index: 0}, f)); !strings.Contains(msg, "IPv4") {
		t.Fatalf("ipMask error: %q", msg)
	}
}
