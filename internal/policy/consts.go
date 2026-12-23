package policy

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"golang.org/x/text/language"
	"golang.org/x/text/message"

	"github.com/f5devcentral/f5-waf-policy-editor/internal/ojson"
)

var printer = message.NewPrinter(language.English)

// Violation describes a BIG-IP violation and its default flags.
type Violation struct {
	Name  string `json:"name"`
	Title string `json:"title"`
	Alarm bool   `json:"alarm"`
	Block bool   `json:"block"`
}

// ResponseCode is an HTTP status code with its reason phrase.
type ResponseCode struct {
	Code        int    `json:"code"`
	Description string `json:"description"`
}

type constants struct {
	violations  []Violation
	serverTechs []string
	sigSets     []string
	respCodes   []ResponseCode
	templates   []string       // names of data/templates/*.json
	contents    map[string]any // template name -> policy document
}

var (
	constOnce sync.Once
	constVal  constants
)

func mustUnmarshal(name string, v any) {
	raw, err := dataFS.ReadFile("data/" + name)
	if err != nil {
		panic(err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		panic(fmt.Errorf("%s: %w", name, err))
	}
}

func consts() *constants {
	constOnce.Do(func() {
		mustUnmarshal("violations.json", &constVal.violations)
		mustUnmarshal("server-technologies.json", &constVal.serverTechs)
		mustUnmarshal("signature-sets.json", &constVal.sigSets)
		mustUnmarshal("response-codes.json", &constVal.respCodes)
		constVal.contents = map[string]any{}
		files, err := dataFS.ReadDir("data/templates")
		if err != nil {
			panic(err)
		}
		for _, f := range files {
			raw, err := dataFS.ReadFile("data/templates/" + f.Name())
			if err != nil {
				panic(err)
			}
			doc, err := ojson.Parse(raw)
			if err != nil {
				panic(fmt.Errorf("%s: %w", f.Name(), err))
			}
			name := strings.TrimSuffix(f.Name(), ".json")
			constVal.templates = append(constVal.templates, name)
			constVal.contents[name] = doc
		}
		raw, err := dataFS.ReadFile("data/default-policy.json")
		if err != nil {
			panic(err)
		}
		nginx, err := ojson.Parse(raw)
		if err != nil {
			panic(err)
		}
		constVal.contents["POLICY_TEMPLATE_NGINX_BASE"] = nginx
	})
	return &constVal
}

// Violations lists all known violations.
func Violations() []Violation { return consts().violations }

// ViolationTitle maps a violation name to its human-readable title.
func ViolationTitle(name string) string {
	for _, v := range consts().violations {
		if v.Name == name {
			return v.Title
		}
	}
	return name
}

// ServerTechnologies lists all known server technology names.
func ServerTechnologies() []string { return consts().serverTechs }

// SignatureSets lists all known signature set names.
func SignatureSets() []string { return consts().sigSets }

// ResponseCodes lists HTTP status codes.
func ResponseCodes() []ResponseCode { return consts().respCodes }

// Templates lists the policy templates offered to the user: those whose
// contents are bundled in data/templates, exported from a BIG-IP v17.1.3.
func Templates() []string { return consts().templates }

// TemplatePolicy returns the policy a template creates, for showing what a
// policy inherits. Treat it as read-only. POLICY_TEMPLATE_NGINX_BASE is known
// too, for existing policies, although it is not offered.
func TemplatePolicy(name string) (any, bool) {
	doc, ok := consts().contents[name]
	return doc, ok
}

// Enumerations for bot-defense, which only NGINX App Protect supports. All
// other lists of values come from the schema (see EnumAt).
var (
	ClassActions   = []string{"alarm", "block", "detect", "ignore"}
	AnomalyActions = []string{"alarm", "block", "default", "detect", "ignore"}
	BrowserActions = []string{"alarm", "block", "detect"}
)
