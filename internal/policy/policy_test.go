package policy

import (
	"testing"

	"github.com/f5devcentral/f5-waf-policy-editor/internal/ojson"
)

func doc(t *testing.T, s string) any {
	t.Helper()
	v, err := ojson.ParseString(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestSchemaLoads(t *testing.T) {
	if err := SchemaError(); err != nil {
		t.Fatal(err)
	}
}

func TestValidPolicy(t *testing.T) {
	d := doc(t, `{"policy":{"name":"p","template":{"name":"POLICY_TEMPLATE_NGINX_BASE"},"applicationLanguage":"utf-8","enforcementMode":"blocking"}}`)
	if errs := Validate(d); len(errs) != 0 {
		t.Fatalf("unexpected errors: %+v", errs)
	}
}

func TestValidationErrors(t *testing.T) {
	d := doc(t, `{"policy":{"enforcementMode":"nope","urls":[{"wildcardOrder":0}],"blocking-settings":{"violations":[{"name":"V","alarm":"yes"}]},"methods":[{"name":""}]}}`)
	byKey := map[string]ValidationError{}
	for _, e := range Validate(d) {
		byKey[e.Key] = e
	}
	if e, ok := byKey["urls[0].name"]; !ok || e.Message != `requires property "name"` || e.Property != "instance.urls[0].name" {
		t.Errorf("required error: %+v", e)
	}
	if e, ok := byKey["blocking-settings.violations[0].alarm"]; !ok || e.Property != `instance["blocking-settings"].violations[0].alarm` {
		t.Errorf("type error: %+v", e)
	}
	if e := byKey["methods[0].name"]; e.Message != "Method must not be empty" {
		t.Errorf("custom message: %+v", e)
	}
	if _, ok := byKey["enforcementMode"]; !ok {
		t.Errorf("enum error missing: %v", byKey)
	}
}

func TestIsFieldRequired(t *testing.T) {
	cases := map[string]bool{
		"urls[].name":            true,
		"urls[].protocol":        false,
		"whitelist-ips[].ipMask": true,
		"server-technologies[].serverTechnologyName": true, // from custom-updates
		"blocking-settings.evasions[].description":   true,
		"blocking-settings.violations[].alarm":       false,
		"nope[].name":                                false,
	}
	for path, want := range cases {
		if got := IsFieldRequired(path); got != want {
			t.Errorf("IsFieldRequired(%s) = %v, want %v", path, got, want)
		}
	}
}

func TestConstants(t *testing.T) {
	if len(Violations()) < 50 || ViolationTitle("VIOL_COOKIE_LENGTH") != "Illegal cookie length" {
		t.Fatal("violations not loaded")
	}
	if ViolationTitle("UNKNOWN") != "UNKNOWN" {
		t.Fatal("unknown titles fall back to the name")
	}
	if len(SignatureSets()) == 0 || len(ServerTechnologies()) == 0 || len(ResponseCodes()) == 0 {
		t.Fatal("constants not loaded")
	}
	if _, ok := TemplatePolicy("POLICY_TEMPLATE_NGINX_BASE"); !ok {
		t.Fatal("NGINX policy not loaded")
	}
}

// The published schema's oneOf rejects these valid documents; see normalize.
func TestReferencesAndFilesAreValid(t *testing.T) {
	d := doc(t, `{"policy":{"name":"p","template":{"name":"POLICY_TEMPLATE_FUNDAMENTAL"},
		"data-guard":{"$ref":"https://example.com/dg.json"},
		"urls":{"$ref":"file:///urls.json"},
		"json-validation-files":[{"fileName":"a.json","contents":"{}"},{"$ref":"file:///b.json"}],
		"open-api-files":[{"link":"https://example.com/a.yaml"},{"filename":"file://b.yaml"}],
		"brute-force-attack-preventions":[{"preventionDuration":"90000","url":{"name":"/login"}}],
		"whitelist-ips":[{"ipAddress":"2001:db8::1","ipMask":"ffff:ffff::"}]},
		"modifications":[{"action":"delete","entityType":"filetype","entity":{"name":"log"}}]}`)
	if errs := Validate(d); len(errs) != 0 {
		t.Fatalf("unexpected errors: %+v", errs)
	}
}

func TestAlternativesReportOneClearError(t *testing.T) {
	d := doc(t, `{"policy":{"name":"p","template":{"name":"t"},
		"cookie-settings":{"maximumCookieHeaderLength":70000},
		"open-api-files":[{"link":"nope"}],
		"urls":[{"name":"/","protocol":"ftp"}],
		"parameters":[{"name":"p","url":{"method":"*"}}]}}`)
	got := map[string]string{}
	for _, e := range Validate(d) {
		got[e.Key] = e.Message
	}
	if len(got) != 4 {
		t.Errorf("one error per mistake expected: %v", got)
	}
	if got["cookie-settings.maximumCookieHeaderLength"] != `must be a number (1 to 65536) or "any"` {
		t.Errorf("number or keyword: %v", got)
	}
	for _, k := range []string{"open-api-files[0].link", "urls[0].protocol", "parameters[0].url.name"} {
		if got[k] == "" {
			t.Errorf("no error for %s: %v", k, got)
		}
	}
}

func TestSchemaNode(t *testing.T) {
	n, ok := SchemaNode("urls[3].positionalParameters[].parameter.url")
	if !ok || !n.Entity || n.Type() != "object" || !n.IsRequired("name") {
		t.Fatal("recursive references must resolve")
	}
	if n, _ := SchemaNode("cookie-settings"); !n.External {
		t.Error("cookie-settings may be an external reference")
	}
	if _, ok := SchemaNode("urls[].nope"); ok {
		t.Error("unknown property found")
	}
	if len(EnumAt("blocking-settings.evasions[].description")) != 12 || len(EnumAt("disallowed-geolocations[].countryName")) < 200 {
		t.Error("enums")
	}
}

// The bundled templates are real exports, so they also check the validator.
func TestBundledTemplates(t *testing.T) {
	if len(Templates()) != 10 {
		t.Fatalf("templates: %v", Templates())
	}
	var unknown func(v any, path string)
	unknown = func(v any, path string) {
		if _, ok := SchemaNode(path); !ok {
			t.Errorf("%s is not in the schema", path)
			return
		}
		switch x := v.(type) {
		case *ojson.Object:
			for _, k := range x.Keys() {
				c, _ := x.Get(k)
				unknown(c, ojson.Join(path, k))
			}
		case []any:
			for _, c := range x {
				unknown(c, path+"[]")
			}
		}
	}
	for _, name := range Templates() {
		d, ok := TemplatePolicy(name)
		if v, _ := ojson.Get(d, "policy.template.name"); !ok || v != name {
			t.Errorf("%s: wrong template name %v", name, v)
		}
		for _, e := range Validate(d) {
			if e.Key != "name" { // left out on purpose
				t.Errorf("%s: %s: %s", name, e.Key, e.Message)
			}
		}
		p, _ := ojson.Get(d, "policy")
		unknown(p, "")
	}
}
