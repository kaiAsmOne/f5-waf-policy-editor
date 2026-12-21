package ojson

import (
	"strings"
	"testing"
)

func mustParse(t *testing.T, s string) any {
	t.Helper()
	v, err := ParseString(s)
	if err != nil {
		t.Fatalf("parse %q: %v", s, err)
	}
	return v
}

func TestRoundTripKeepsKeyOrder(t *testing.T) {
	in := "{\n  \"z\": 1,\n  \"a\": {\n    \"y\": [\n      true,\n      null,\n      \"s\"\n    ],\n    \"b\": {}\n  },\n  \"m\": []\n}"
	if got := Marshal(mustParse(t, in)); got != in {
		t.Fatalf("round trip changed text:\n%s", got)
	}
}

func TestMarshalLikeJSONStringify(t *testing.T) {
	cases := map[string]string{
		`"<a & b>"`:                      `"<a & b>"`, // no HTML escaping
		`"tab\there"`:                    `"tab\there"`,
		`"\u0001"`:                       `"\u0001"`,
		`1.50`:                           `1.5`,
		`1e3`:                            `1000`,
		`-0`:                             `0`,
		`123456789012345678901234567890`: `123456789012345678901234567890`,
		`1e-7`:                           `1e-07`,
	}
	for in, want := range cases {
		if got := Marshal(mustParse(t, in)); got != want {
			t.Errorf("Marshal(%s) = %s, want %s", in, got, want)
		}
	}
}

func TestParseErrors(t *testing.T) {
	for _, s := range []string{`{`, `{"a":1}x`, `[1,]`, ``, `{"a" 1}`} {
		if _, err := ParseString(s); err == nil {
			t.Errorf("expected error for %q", s)
		}
	}
}

func TestDuplicateKeysLastWinsFirstPosition(t *testing.T) {
	got := Marshal(mustParse(t, `{"a":1,"b":2,"a":3}`))
	if !strings.Contains(got, `"a": 3,`) || strings.Index(got, `"a"`) > strings.Index(got, `"b"`) {
		t.Fatalf("unexpected: %s", got)
	}
}

func TestParsePath(t *testing.T) {
	segs := ParsePath(`policy.blocking-settings.violations[3].name`)
	want := []Seg{{Key: "policy"}, {Key: "blocking-settings"}, {Key: "violations"}, {Index: 3, IsIndex: true}, {Key: "name"}}
	if len(segs) != len(want) {
		t.Fatalf("bad segs %+v", segs)
	}
	for i := range want {
		if segs[i] != want[i] {
			t.Fatalf("seg %d = %+v, want %+v", i, segs[i], want[i])
		}
	}
	segs = ParsePath(`policy['blocking-settings'].violations`)
	if len(segs) != 3 || segs[1].Key != "blocking-settings" {
		t.Fatalf("bracket key: %+v", segs)
	}
}

func TestSetCreatesIntermediates(t *testing.T) {
	doc := NewObject()
	Set(doc, "policy.urls[1].name", "x")
	got := Marshal(doc)
	want := "{\n  \"policy\": {\n    \"urls\": [\n      null,\n      {\n        \"name\": \"x\"\n      }\n    ]\n  }\n}"
	if got != want {
		t.Fatalf("got\n%s", got)
	}
	if v, ok := Get(doc, "policy.urls[1].name"); !ok || v != "x" {
		t.Fatalf("Get = %v %v", v, ok)
	}
	Set(doc, "policy.urls[1].name", "y")
	if v, _ := Get(doc, "policy.urls[1].name"); v != "y" {
		t.Fatalf("overwrite failed: %v", v)
	}
}

func TestUnsetAndCollapse(t *testing.T) {
	doc := mustParse(t, `{"policy":{"name":"p","general":{"customXffHeaders":["a"]},"urls":[{"name":"","wildcardOrder":0}]}}`)
	Unset(doc, "policy.general.customXffHeaders[0]")
	Unset(doc, "policy.urls[0].name")
	doc = Collapse(doc)
	if got := Marshal(doc); got != "{\n  \"policy\": {\n    \"name\": \"p\"\n  }\n}" {
		t.Fatalf("collapse result:\n%s", got)
	}
}

func TestCollapseKeepsScalarsAndNestedContent(t *testing.T) {
	doc := mustParse(t, `{"a":"","b":0,"c":false,"d":[{"x":{}}, {"y":1}],"e":[[]]}`)
	got := Marshal(Collapse(doc))
	want := "{\n  \"a\": \"\",\n  \"b\": 0,\n  \"c\": false,\n  \"d\": [\n    {\n      \"y\": 1\n    }\n  ]\n}"
	if got != want {
		t.Fatalf("got\n%s", got)
	}
}

func TestEqual(t *testing.T) {
	a := mustParse(t, `{"a":1,"b":[1,{"c":"x"}]}`)
	b := mustParse(t, `{"b":[1.0,{"c":"x"}],"a":1}`)
	if !Equal(a, b) {
		t.Fatal("expected equal")
	}
	if Equal(a, mustParse(t, `{"a":2,"b":[1,{"c":"x"}]}`)) {
		t.Fatal("expected different")
	}
}
