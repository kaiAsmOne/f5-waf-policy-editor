package policy

import (
	"strings"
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
	if !strings.Contains(ojson.Marshal(NginxDefaultPolicy()), "POLICY_TEMPLATE_NGINX_BASE") {
		t.Fatal("default policy not loaded")
	}
}
