package web

import (
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

var policyField = regexp.MustCompile(`(?s)<textarea name="policy" id="state-policy">(.*?)</textarea>`)

func postUI(t *testing.T, form url.Values) (string, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/ui", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	New().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	m := policyField.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no policy field in response")
	}
	return body, html.UnescapeString(m[1])
}

func TestIndex(t *testing.T) {
	rec := httptest.NewRecorder()
	New().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	body := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(body, `id="general-settings-grid"`) || !strings.Contains(body, `"policy_name"`) {
		t.Fatalf("index: %d", rec.Code)
	}
	for _, id := range []string{`id="errJsonParse"`, `id="errJsonValidation"`, `id="current-policy-json"`} {
		if !strings.Contains(body, id) {
			t.Errorf("missing %s", id)
		}
	}
}

func TestLegacyRedirect(t *testing.T) {
	rec := httptest.NewRecorder()
	New().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/prod/?ref=https://x/y.json", nil))
	if rec.Code != http.StatusMovedPermanently || rec.Header().Get("Location") != "/?ref=https://x/y.json" {
		t.Fatalf("redirect: %d %s", rec.Code, rec.Header().Get("Location"))
	}
}

func TestStatic(t *testing.T) {
	for _, p := range []string{"/static/app.js", "/static/app.css", "/static/vendor/htmx.min.js", "/static/icons/no-data.svg", "/favicon.ico", "/healthz"} {
		rec := httptest.NewRecorder()
		New().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != 200 {
			t.Errorf("%s: %d", p, rec.Code)
		}
	}
}

func TestAddEditRemoveFlow(t *testing.T) {
	_, pol := postUI(t, url.Values{"page": {"methods"}, "action": {"add"}, "grid": {"methods"}})
	if !strings.Contains(pol, `"methods": [`) {
		t.Fatalf("add: %s", pol)
	}
	body, pol := postUI(t, url.Values{"policy": {pol}, "page": {"methods"}, "action": {"set"}, "grid": {"methods"}, "row": {"0"}, "def": {"-1"}, "field": {"name"}, "value": {"GET"}})
	if !strings.Contains(pol, `"name": "GET"`) || !strings.Contains(body, `id="Methods-table"`) {
		t.Fatalf("set: %s", pol)
	}
	_, pol = postUI(t, url.Values{"policy": {pol}, "page": {"methods"}, "action": {"remove"}, "grid": {"methods"}, "rows": {"0"}})
	if strings.Contains(pol, "methods") {
		t.Fatalf("remove: %s", pol)
	}
}

func TestValidationIsRendered(t *testing.T) {
	body, _ := postUI(t, url.Values{"page": {"methods"}, "action": {"add"}, "grid": {"methods"}})
	if !strings.Contains(body, "Method must not be empty") || !strings.Contains(body, "code-editor invalid") {
		t.Fatal("expected validation error on the empty method")
	}
	if !strings.Contains(body, `instance.methods[0].name`) {
		t.Fatal("errJsonValidation must carry jsonschema-style properties")
	}
}

func TestInvalidJSONKeepsLastValidPolicy(t *testing.T) {
	valid := `{"policy":{"name":"kept","methods":[{"name":"GET"}]}}`
	body, pol := postUI(t, url.Values{"policy": {`{"policy":`}, "policy_valid": {valid}, "page": {"methods"}, "action": {"json"}})
	if pol != `{"policy":` {
		t.Fatalf("typed text must be echoed unchanged: %q", pol)
	}
	if !strings.Contains(body, `id="errJsonParse" value="true"`) || !strings.Contains(body, "parse-error-overlay") || !strings.Contains(body, `value="GET"`) {
		t.Fatal("expected parse error with the last valid policy rendered")
	}
	// an edit while the text is invalid applies to the last valid policy
	_, pol = postUI(t, url.Values{"policy": {`{"policy":`}, "policy_valid": {valid}, "page": {"methods"}, "action": {"add"}, "grid": {"methods"}})
	if !strings.Contains(pol, `"kept"`) || strings.Count(pol, `"name"`) != 3 {
		t.Fatalf("edit on last valid: %s", pol)
	}
}

func TestLoadAndLoadFailed(t *testing.T) {
	body, pol := postUI(t, url.Values{"action": {"load"}, "src_url": {"https://example/p.json"}, "loaded": {`{"policy":{"name":"remote","urls":[{"name":"b","wildcardOrder":1},{"name":"a","wildcardOrder":0}]}}`}})
	if !strings.Contains(pol, "remote") || strings.Index(pol, `"a"`) > strings.Index(pol, `"b"`) || !strings.Contains(body, `value="https://example/p.json"`) {
		t.Fatalf("load: %s", pol)
	}
	body, pol = postUI(t, url.Values{"action": {"load-failed"}, "src_url": {"https://example/p.json"}})
	if !strings.Contains(body, "Cannot get the policy by the link") || !strings.Contains(pol, "policy_name") {
		t.Fatal("load-failed should fall back to the default policy")
	}
}

func TestBadActionStillRenders(t *testing.T) {
	_, pol := postUI(t, url.Values{"action": {"set"}, "grid": {"nope"}, "field": {"x"}})
	if !strings.Contains(pol, "policy_name") {
		t.Fatal("bad action should leave the policy untouched")
	}
}

func TestEditorModuleSwitch(t *testing.T) {
	body, _ := postUI(t, url.Values{"action": {"module"}, "value": {"templates"}})
	if !strings.Contains(body, "templates-table") || strings.Contains(body, `id="current-policy-json"`) {
		t.Fatal("templates module")
	}
	body, _ = postUI(t, url.Values{"action": {"module"}, "value": {"bogus"}})
	if !strings.Contains(body, `id="current-policy-json"`) {
		t.Fatal("unknown module falls back to the editor")
	}
}

func TestEveryPageRenders(t *testing.T) {
	for _, p := range []string{"summary", "hostnames", "xff", "open-api", "whitelist-ips", "cookie-settings", "violations", "evasions", "http-protocols", "methods", "urls", "parameters", "filetypes", "headers", "response-codes", "signature-sets", "signatures", "server-technologies", "bot-defense", "csrf", "data-guard"} {
		for _, def := range []string{"false", "true"} {
			body, _ := postUI(t, url.Values{"action": {"page"}, "value": {p}, "show_default": {def}})
			if !strings.Contains(body, `class="menu-item selected"`) {
				t.Errorf("%s: no selected menu item", p)
			}
		}
	}
}
