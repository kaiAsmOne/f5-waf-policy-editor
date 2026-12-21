package policy

import (
	"encoding/json"
	"fmt"
	"sync"

	"golang.org/x/text/language"
	"golang.org/x/text/message"

	"github.com/f5devcentral/f5-waf-policy-editor/internal/ojson"
)

var printer = message.NewPrinter(language.English)

// Violation describes an NGINX App Protect violation and its default flags.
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
	violations   []Violation
	serverTechs  []string
	sigSets      []string
	respCodes    []ResponseCode
	nginxDefault any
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
		raw, err := dataFS.ReadFile("data/default-policy.json")
		if err != nil {
			panic(err)
		}
		constVal.nginxDefault, err = ojson.Parse(raw)
		if err != nil {
			panic(err)
		}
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

// NginxDefaultPolicy is the NGINX App Protect base policy, used to show
// "default" rows when "Apply policy template" is on. Treat as read-only.
func NginxDefaultPolicy() any { return consts().nginxDefault }

// Enumerations offered by drop-down lists (from the policy schema).
var (
	ClassActions           = []string{"alarm", "block", "detect", "ignore"}
	AnomalyActions         = []string{"alarm", "block", "default", "detect", "ignore"}
	BrowserActions         = []string{"alarm", "block", "detect"}
	NameTypes              = []string{"explicit", "wildcard"}
	URLProtocols           = []string{"http", "https"}
	AllowRenderingInFrames = []string{"never", "only-from", "only-same"}
	ParameterLevels        = []string{"flow", "global", "url"}
	ParameterLocations     = []string{"any", "cookie", "form-data", "header", "path", "query"}
	ParameterValueTypes    = []string{"array", "auto-detect", "dynamic-content", "dynamic-parameter-name", "ignore", "json", "object", "openapi-array", "static-content", "user-input", "xml"}
	DecodeBase64Options    = []string{"disabled", "enabled", "required"}
	EnforcementTypes       = []string{"allow", "enforce"}
	SameSiteOptions        = []string{"lax", "none", "none-value", "strict"}
	BlockRequestsOptions   = []string{"always", "never", "policy-default"}
	CsrfEnforcementActions = []string{"none", "verify-origin"}
	CsrfMethods            = []string{"GET", "POST", "any"}
	DataGuardModes         = []string{"enforce-urls-in-list", "ignore-urls-in-list"}
	PolicyTypes            = []string{"App Protect", "Advanced WAF"}

	URLMethods = []string{"ACL", "BCOPY", "BDELETE", "BMOVE", "BPROPFIND", "BPROPPATCH", "CHECKIN", "CHECKOUT", "CONNECT", "COPY", "DELETE", "*", "GET", "HEAD", "LINK", "LOCK", "MERGE", "MKCOL", "MKWORKSPACE", "MOVE", "NOTIFY", "OPTIONS", "PATCH", "POLL", "POST", "PROPFIND", "PROPPATCH", "PUT", "RPC_IN_DATA", "RPC_OUT_DATA", "REPORT", "SEARCH", "SUBSCRIBE", "TRACE", "TRACK", "UNLINK", "UNLOCK", "UNSUBSCRIBE", "VERSION_CONTROL", "X-MS-ENUMATTS"}

	Evasions = []string{"Apache whitespace", "Bad unescape", "Bare byte decoding", "Directory traversals", "IIS backslashes", "IIS Unicode codepoints", "Multiple decoding", "%u decoding"}

	HTTPProtocols = []string{"Bad HTTP version", "Bad host header value", "Bad multipart/form-data request parsing", "Bad multipart parameters parsing", "Body in GET or HEAD requests", "CRLF characters before request start", "Check maximum number of headers", "Check maximum number of parameters", "Chunked request with Content-Length header", "Content length should be a positive number", "Header name with no header value", "High ASCII characters in headers", "Host header contains IP address", "Multiple host headers", "No Host header in HTTP/1.1 request", "Null in request", "POST request with Content-Length: 0", "Several Content-Length headers", "Unescaped space in URL", "Unparsable request content"}
)
