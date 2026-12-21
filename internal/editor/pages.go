package editor

import (
	"fmt"

	"github.com/f5devcentral/f5-waf-policy-editor/internal/ojson"
	"github.com/f5devcentral/f5-waf-policy-editor/internal/policy"
)

// DefaultPolicy is the policy a new session starts with.
func DefaultPolicy() *ojson.Object {
	return obj("policy", obj(
		"name", "policy_name",
		"template", obj("name", "POLICY_TEMPLATE_NGINX_BASE"),
		"applicationLanguage", "utf-8",
		"enforcementMode", "blocking",
	))
}

func text(title, path string) Field  { return Field{Title: title, Path: path, Kind: Text} }
func num(title, path string) Field   { return Field{Title: title, Path: path, Kind: Number} }
func check(title, path string) Field { return Field{Title: title, Path: path, Kind: Check} }
func label(title, path string) Field { return Field{Title: title, Path: path, Kind: Label} }
func drop(title, path string, items []string) Field {
	return Field{Title: title, Path: path, Kind: Drop, Items: items}
}
func textNum(title, path string) Field {
	return Field{Title: title, Path: path, Kind: Text, MakeNumber: true}
}

var (
	generalSettings = &Settings{
		ID: "general", Header: "Summary", GridName: "general-settings-grid", Path: "",
		Fields: []Field{
			{Title: "Policy Type", Kind: Drop, Items: policy.PolicyTypes, Static: "App Protect"},
			text("Policy Name", "name"),
			text("Application Language", "applicationLanguage"),
			text("Enforcement Mode", "enforcementMode"),
			text("Template", "template.name"),
		},
	}

	hostnames = &Grid{
		ID: "host-names", Header: "Hostnames", SettingsName: "Host Names",
		AddButton: "Add Hostname", AddInscription: "add Hostname", Path: "host-names",
		Titles: []string{"Name", "Include Subdomains"},
		Basic:  []Field{text("Name", "name"), check("Include Subdomains", "includeSubdomains")},
		Key:    keyField("name"),
		New: func(_ int, item any) any {
			return seedOr(item, func() any { return obj("includeSubdomains", true, "name", "") })
		},
	}

	xffHeaders = &Grid{
		ID: "xff", Header: "XFF Headers", SettingsName: "Custom XFF Headers",
		AddButton: "Add XFF Header", AddInscription: "add XFF Header", Path: "general.customXffHeaders",
		Titles: []string{"XFF Header"},
		Basic:  []Field{{Path: "", Kind: Text, DefaultAsLabel: true}},
		New:    func(_ int, item any) any { return seedOr(item, func() any { return "" }) },
	}

	openAPI = &Grid{
		ID: "open-api", Header: "Open API References URLs", SettingsName: "HTTP Protocols",
		AddButton: "Add OpenAPI Link", AddInscription: "add Url", Path: "open-api-files",
		Titles: []string{"Link"}, NoDefaults: true,
		Basic: []Field{text("Link", "link")},
		New:   func(_ int, item any) any { return seedOr(item, func() any { return obj("link", "") }) },
	}

	whitelistIPs = &Grid{
		ID: "whitelist-ips", Header: "IP addresses", SettingsName: "Whitelist IPs",
		AddButton: "Add IP", AddInscription: "add IP", Path: "whitelist-ips",
		Titles: []string{"Block Requests", "Description", "IP Address", "IP Mask"},
		Basic: []Field{
			drop("Block Requests", "blockRequests", policy.BlockRequestsOptions),
			text("Description", "description"),
			text("IP Address", "ipAddress"),
			text("IP Mask", "ipMask"),
		},
		Key: wholeJSON,
		New: func(_ int, item any) any {
			return seedOr(item, func() any {
				return obj("blockRequests", "policy-default", "description", "", "ipAddress", "", "ipMask", "")
			})
		},
	}

	cookieSettings = &Settings{
		ID: "cookie-settings", Header: "Cookies Settings", GridName: "cookie-settings-grid", Path: "cookie-settings",
		Fields: []Field{textNum("Maximum Cookie Header Length", "maximumCookieHeaderLength")},
		Hints:  map[string]string{"maximumCookieHeaderLength": "any"},
	}

	cookies = &Grid{
		ID: "cookies", Header: "Cookies", SettingsName: "Cookies",
		AddButton: "Add Cookie", AddInscription: "add Cookie", Path: "cookies", DnD: true,
		Titles: []string{"Name", "Type"},
		Basic:  []Field{text("Name", "name"), drop("Type", "type", policy.NameTypes)},
		Advanced: []Field{
			text("Name", "name"),
			check("Accessible Only Through The Http Protocol", "accessibleOnlyThroughTheHttpProtocol"),
			check("Attack Signatures Check", "attackSignaturesCheck"),
			drop("Decode Value As Base64", "decodeValueAsBase64", policy.DecodeBase64Options),
			drop("Enforcement Type", "enforcementType", policy.EnforcementTypes),
			drop("Insert Same Site Attribute", "insertSameSiteAttribute", policy.SameSiteOptions),
			check("Secured Over Https Connection", "securedOverHttpsConnection"),
			drop("Type", "type", policy.NameTypes),
		},
		Key: keyField("name"),
		New: func(order int, item any) any {
			if item != nil {
				return withOrder(item, order)
			}
			return obj("name", "",
				"accessibleOnlyThroughTheHttpProtocol", true,
				"attackSignaturesCheck", true,
				"decodeValueAsBase64", "enabled",
				"enforcementType", "allow",
				"insertSameSiteAttribute", "none",
				"securedOverHttpsConnection", true,
				"type", "explicit",
				"wildcardOrder", order)
		},
	}

	violations = &Grid{
		ID: "violations", Header: "Violations", SettingsName: "Violations",
		AddButton: "Add Violation", AddInscription: "add Violation", Path: "blocking-settings.violations",
		Titles: []string{"Violation", "Alarm", "Block"},
		Basic: []Field{
			{Title: "", Path: "name", Kind: Label, LabelText: func(v any) string { return policy.ViolationTitle(ojson.Display(v)) }},
			check("Alarm", "alarm"),
			check("Block", "block"),
		},
		Key: keyField("name"),
		New: func(_ int, item any) any {
			return seedOr(item, func() any { return obj("name", "", "block", false, "alarm", false) })
		},
		Picker: violationPicker(),
	}

	evasions = &Grid{
		ID: "evasions", Header: "Evasions", SettingsName: "Evasions",
		AddButton: "Add Evasion", AddInscription: "add Evasions", Path: "blocking-settings.evasions",
		Titles: []string{"Description", "Enabled", "Max Decoding Passes"},
		Basic: []Field{
			label("Description", "description"),
			check("Enabled", "enabled"),
			num("Max Decoding Passes", "maxDecodingPasses"),
		},
		Key: keyField("description"),
		New: func(_ int, item any) any {
			return seedOr(item, func() any { return obj("description", "", "enabled", true, "maxDecodingPasses", 2) })
		},
		Picker: pickerFromStrings(policy.Evasions, func(s string) any {
			return obj("description", s, "enabled", true, "maxDecodingPasses", 2)
		}),
	}

	httpProtocols = &Grid{
		ID: "http-protocols", Header: "HTTP Compliance", SettingsName: "HTTP Protocols",
		AddButton: "Add Http Protocol Compliance", AddInscription: "add Protocol Compliance",
		Path:   "blocking-settings.http-protocols",
		Titles: []string{"Description", "Enabled", "Max Headers", "Max Params"},
		Basic: []Field{
			label("Description", "description"),
			check("Enabled", "enabled"),
			num("Max Headers", "maxHeaders"),
			num("Max Params", "maxParams"),
		},
		Key: keyField("description"),
		New: func(_ int, item any) any {
			return seedOr(item, func() any {
				return obj("maxParams", 1, "maxHeaders", 1, "enabled", true, "description", "")
			})
		},
		Picker: pickerFromStrings(policy.HTTPProtocols, func(s string) any {
			return obj("maxParams", 1, "maxHeaders", 1, "enabled", true, "description", s)
		}),
	}

	methods = &Grid{
		ID: "methods", Header: "Methods", SettingsName: "Methods",
		AddButton: "Add Method", AddInscription: "add Method", Path: "methods",
		Titles: []string{"Method Name"},
		Basic:  []Field{text("Name", "name")},
		Key:    keyField("name"),
		New:    func(_ int, item any) any { return seedOr(item, func() any { return obj("name", "") }) },
	}

	urls = &Grid{
		ID: "urls", Header: "URLs", SettingsName: "URLs",
		AddButton: "Add URL", AddInscription: "add URL", Path: "urls", DnD: true,
		Titles: []string{"Protocol", "Method", "Path"},
		Basic: []Field{
			drop("Protocol", "protocol", policy.URLProtocols),
			text("Method", "method"),
			text("Path", "name"),
		},
		Advanced: []Field{
			drop("Protocol", "protocol", policy.URLProtocols),
			drop("Method", "method", policy.URLMethods),
			text("Path", "name"),
			drop("Type", "type", policy.NameTypes),
			check("Check Signatures", "attackSignaturesCheck"),
			check("Check Metachars", "metacharsOnUrlCheck"),
			check("Can change domain cookie", "canChangeDomainCookie"),
			check("Clickjacking Protection", "clickjackingProtection"),
			check("Is Allowed", "isAllowed"),
			check("Mandatory Body", "mandatoryBody"),
			check("Disallow File Upload Of Executables", "disallowFileUploadOfExecutables"),
			drop("Allow Rendering in frames", "allowRenderingInFrames", policy.AllowRenderingInFrames),
			text("Allow Rendering in frames only from", "allowRenderingInFramesOnlyFrom"),
			text("Operation Id", "operationId"),
		},
		Key: keyField("name"),
		New: func(order int, item any) any {
			if item != nil {
				return withOrder(item, order)
			}
			return obj("name", "", "type", "explicit", "method", "*", "protocol", "http",
				"attackSignaturesCheck", true, "metacharsOnUrlCheck", true, "wildcardOrder", order)
		},
	}

	parameters = &Grid{
		ID: "parameters", Header: "Parameters", SettingsName: "Parameters",
		AddButton: "Add Parameter", AddInscription: "add Parameter", Path: "parameters",
		Titles: []string{"Name", "Type"},
		Basic:  []Field{text("Name", "name"), drop("Type", "type", policy.NameTypes)},
		Advanced: []Field{
			text("Name", "name"),
			drop("Type", "type", policy.NameTypes),
			drop("Level", "level", policy.ParameterLevels),
			drop("Location", "parameterLocation", policy.ParameterLocations),
			drop("Value type", "valueType", policy.ParameterValueTypes),
			check("Allow Empty Value", "allowEmptyValue"),
			check("Check Max Value Length", "checkMaxValueLength"),
			check("Allow Repeated", "allowRepeatedParameterName"),
			check("Sensitive", "sensitiveParameter"),
			check("Check Attack Signatures", "attackSignaturesCheck"),
			check("Check Metachars", "checkMetachars"),
			check("Check Metachars on Value", "metacharsOnParameterValueCheck"),
		},
		Key: keyField("name"),
		New: func(_ int, item any) any {
			return seedOr(item, func() any {
				return obj("name", "", "type", "wildcard", "level", "global", "parameterLocation", "any",
					"valueType", "auto-detect", "allowEmptyValue", true, "checkMaxValueLength", false,
					"allowRepeatedParameterName", true, "sensitiveParameter", false,
					"attackSignaturesCheck", true, "checkMetachars", true, "metacharsOnParameterValueCheck", true)
			})
		},
	}

	fileTypes = &Grid{
		ID: "filetypes", Header: "File Types", SettingsName: "Filetypes",
		AddButton: "Add Filetype", AddInscription: "add Filetype", Path: "filetypes", DnD: true,
		Titles: []string{"Name", "Type"},
		Basic:  []Field{text("Filetype Name", "name"), drop("Type", "type", policy.NameTypes)},
		Advanced: []Field{
			text("Filetype Name", "name"),
			drop("Type", "type", policy.NameTypes),
			check("Allowed", "allowed"),
			check("Check URL Length", "checkUrlLength"),
			num("URL Length", "urlLength"),
			check("Check QS Length", "checkQueryStringLength"),
			num("QS Length", "queryStringLength"),
			check("Check POST Data Length", "checkPostDataLength"),
			num("POST Data Length", "postDataLength"),
			check("Check Request Length", "checkRequestLength"),
			num("Request Length", "requestLength"),
			check("Check Response", "responseCheck"),
		},
		Key: keyField("name"),
		New: func(order int, item any) any {
			return seedOr(item, func() any {
				return obj("name", "", "type", "explicit", "allowed", true,
					"checkUrlLength", true, "urlLength", 2048,
					"checkQueryStringLength", true, "queryStringLength", 2048,
					"checkPostDataLength", false, "postDataLength", 4096,
					"checkRequestLength", false, "requestLength", 8192,
					"responseCheck", false, "wildcardOrder", order)
			})
		},
	}

	headers = &Grid{
		ID: "headers", Header: "Headers", SettingsName: "Headers",
		AddButton: "Add Header", AddInscription: "add Header", Path: "headers",
		Titles: []string{"Name", "Type"},
		Basic:  []Field{text("Header Name", "name"), drop("Type", "type", policy.NameTypes)},
		Advanced: []Field{
			text("Header Name", "name"),
			drop("Type", "type", policy.NameTypes),
			check("Mandatory", "mandatory"),
			check("Check Signatures", "checkSignatures"),
			check("Normalize HTML", "htmlNormalization"),
			drop("Decode Value As Base64", "decodeValueAsBase64", policy.DecodeBase64Options),
			check("Allow Repeated", "allowRepeatedOccurrences"),
		},
		Key: keyField("name"),
		New: func(_ int, item any) any {
			return seedOr(item, func() any {
				return obj("name", "", "type", "explicit", "decodeValueAsBase64", "enabled",
					"htmlNormalization", true, "mandatory", true, "allowRepeatedOccurrences", false,
					"checkSignatures", true)
			})
		},
	}

	responseCodes = &Grid{
		ID: "response-codes", Header: "Response codes", SettingsName: "Allowed Response Codes",
		AddButton: "Add Response Code", AddInscription: "add Response Code", Path: "general.allowedResponseCodes",
		Titles: []string{"Response Code"},
		Basic:  []Field{{Path: "", Kind: Number, DefaultAsLabel: true}},
		New:    func(_ int, item any) any { return seedOr(item, func() any { return ojson.Int(200) }) },
		Picker: responseCodePicker(),
	}

	signatureSets = &Grid{
		ID: "signature-sets", Header: "Signature Sets", SettingsName: "Signature Sets",
		AddButton: "Add Signature Set", AddInscription: "add Signature Set", Path: "signature-sets",
		Titles: []string{"Name", "Alarm", "Block"},
		Basic:  []Field{label("Name", "name"), check("Alarm", "alarm"), check("Block", "block")},
		Key:    keyField("name"),
		New: func(_ int, item any) any {
			return seedOr(item, func() any { return obj("alarm", true, "block", true, "name", "") })
		},
		Picker: pickerFromStrings(policy.SignatureSets(), func(s string) any {
			return obj("name", s, "alarm", true, "block", true)
		}),
	}

	signatures = &Grid{
		ID: "signatures", Header: "Signatures", SettingsName: "Signatures",
		AddButton: "Add Signature", AddInscription: "add Signature", Path: "signatures",
		Titles: []string{"Name", "Enabled", "Signature Id", "Tag"}, NoDefaults: true,
		Basic: []Field{text("Name", "name"), check("Enabled", "enabled"), num("Signature Id", "signatureId"), text("Tag", "tag")},
		New: func(_ int, item any) any {
			return seedOr(item, func() any { return obj("enabled", true, "name", "", "signatureId", 0, "tag", "") })
		},
	}

	serverTechnologies = &Grid{
		ID: "server-technologies", Header: "Server Technologies", SettingsName: "Server Technologies",
		AddButton: "Add Server Technology", AddInscription: "add Server Technology", Path: "server-technologies",
		Titles: []string{"Server Technology Name"}, NoDefaults: true,
		Basic: []Field{label("", "serverTechnologyName")},
		New: func(_ int, item any) any {
			return seedOr(item, func() any { return obj("serverTechnologyName", "") })
		},
		Picker: pickerFromStrings(policy.ServerTechnologies(), func(s string) any {
			return obj("serverTechnologyName", s)
		}),
	}

	botDefenseSettings = &Settings{
		ID: "bot-defense", Header: "Bot Defense Settings", GridName: "bot-defense-grid", Path: "bot-defense.settings",
		Fields: []Field{check("Enabled", "isEnabled")},
	}

	botBrowsers = mitigationGrid("bot-browsers", "Mitigations Browser", "Add Browser", "bot-defense.mitigations.browsers",
		[]string{"Name", "Action", "Max Version", "Min Version"},
		[]Field{text("Name", "name"), drop("Action", "action", policy.BrowserActions), num("Max Version", "maxVersion"), num("Min Version", "minVersion")},
		func() any { return obj("action", "", "maxVersion", 1, "minVersion", 1, "name", "") })

	botAnomalies = mitigationGrid("bot-anomalies", "Mitigations Anomaly", "Add Anomaly", "bot-defense.mitigations.anomalies",
		[]string{"Name", "Action", "Score Threshold"},
		[]Field{text("Name", "name"), drop("Action", "action", policy.AnomalyActions), textNum("Score Threshold", "scoreThreshold")},
		func() any { return obj("name", "", "action", "", "scoreThreshold", "default") })

	botClasses = mitigationGrid("bot-classes", "Mitigations Class", "Add Class", "bot-defense.mitigations.classes",
		[]string{"Name", "Action"},
		[]Field{text("Name", "name"), drop("Action", "action", policy.ClassActions)},
		func() any { return obj("name", "", "action", "") })

	botSignatures = mitigationGrid("bot-signatures", "Mitigations Signature", "Add Signature", "bot-defense.mitigations.signatures",
		[]string{"Name", "Action"},
		[]Field{text("Name", "name"), drop("Action", "action", policy.ClassActions)},
		func() any { return obj("action", "", "name", "") })

	csrfProtection = &Settings{
		ID: "csrf-protection", Header: "CSRF Protection Settings", GridName: "csrf-settings-grid", Path: "csrf-protection",
		Fields: []Field{
			check("CSRF Protection Enabled", "enabled"),
			textNum("Expiration time in seconds", "expirationTimeInSeconds"),
			check("SSL Only", "sslOnly"),
		},
		Hints: map[string]string{"expirationTimeInSeconds": "disabled"},
	}

	csrfURLs = &Grid{
		ID: "csrf-urls", Header: "CSRF URLs", SettingsName: "CSRF URLs",
		AddButton: "Add CSRF URL", AddInscription: "add CSRF URL", Path: "csrf-urls", DnD: true,
		Titles: []string{"Enforcement Action", "Method", "Url"},
		Basic: []Field{
			drop("Enforcement Action", "enforcementAction", policy.CsrfEnforcementActions),
			drop("Method", "method", policy.CsrfMethods),
			text("Url", "url"),
		},
		Key: func(item any) string { return keyField("url")(item) + "::" + keyField("method")(item) },
		New: func(order int, item any) any {
			if item != nil {
				return withOrder(item, order)
			}
			return obj("enforcementAction", "none", "method", "any", "url", "", "wildcardOrder", order)
		},
	}

	dataGuardSettings = &Settings{
		ID: "data-guard", Header: "Settings", GridName: "settings-grid", Path: "data-guard",
		Fields: []Field{
			check("Credit Card Numbers", "creditCardNumbers"),
			check("Enabled", "enabled"),
			drop("Enforcement Mode", "enforcementMode", policy.DataGuardModes),
			check("Mask Data", "maskData"),
			check("SSN", "usSocialSecurityNumbers"),
		},
		Hints: map[string]string{"enforcementMode": "enforce-urls-in-list"},
	}

	dataGuardURLs = &Grid{
		ID: "data-guard-urls", Header: "Enforcement URLs", SettingsName: "Data Guard",
		AddButton: "Add Enforcement URL", AddInscription: "add URL", Path: "data-guard.enforcementUrls",
		Titles: []string{"Enforcement Url"},
		Basic:  []Field{{Path: "", Kind: Text, DefaultAsLabel: true}},
		New:    func(_ int, item any) any { return seedOr(item, func() any { return "" }) },
	}
)

func mitigationGrid(id, name, add, path string, titles []string, fields []Field, def func() any) *Grid {
	return &Grid{
		ID: id, Header: name, SettingsName: name, AddButton: add, AddInscription: "add " + name,
		Path: path, Titles: titles, Basic: fields, Key: keyField("name"), Pane: true,
		New: func(_ int, item any) any { return seedOr(item, def) },
	}
}

func violationPicker() *Picker {
	all := policy.Violations()
	items := make([]string, len(all))
	for i, v := range all {
		items[i] = v.Title
	}
	return &Picker{Items: items, Build: func(i int) any {
		v := all[i]
		return obj("name", v.Name, "alarm", v.Alarm, "block", v.Block)
	}}
}

func responseCodePicker() *Picker {
	all := policy.ResponseCodes()
	items := make([]string, len(all))
	for i, c := range all {
		items[i] = fmt.Sprintf("%d - %s", c.Code, c.Description)
	}
	return &Picker{Items: items, Build: func(i int) any { return ojson.Int(all[i].Code) }}
}

func grid(g *Grid) Part         { return Part{Grid: g} }
func settings(s *Settings) Part { return Part{Settings: s} }

// Menu is the sidebar, in display order.
var Menu = []Group{
	{Label: "General Settings", Icon: "general-settings.svg", Pages: []*Page{
		{ID: "summary", Label: "Summary", Parts: []Part{settings(generalSettings)}},
		{ID: "hostnames", Label: "Hostnames", Parts: []Part{grid(hostnames)}},
		{ID: "xff", Label: "XFF", Parts: []Part{grid(xffHeaders)}},
		{ID: "open-api", Label: "Open API References", Parts: []Part{grid(openAPI)}},
		{ID: "whitelist-ips", Label: "Deny/Allow List", Parts: []Part{grid(whitelistIPs)}},
		{ID: "cookie-settings", Label: "Enforcer Cookie Settings", Parts: []Part{settings(cookieSettings), grid(cookies)}},
	}},
	{Label: "Block Settings", Icon: "block-settings.svg", Pages: []*Page{
		{ID: "violations", Label: "Violations", Parts: []Part{grid(violations)}},
		{ID: "evasions", Label: "Evasions", Parts: []Part{grid(evasions)}},
		{ID: "http-protocols", Label: "HTTP Compliance", Parts: []Part{grid(httpProtocols)}},
	}},
	{Label: "Request/Response", Icon: "request-response.svg", Pages: []*Page{
		{ID: "methods", Label: "Methods", Parts: []Part{grid(methods)}},
		{ID: "urls", Label: "URLs", Parts: []Part{grid(urls)}},
		{ID: "parameters", Label: "Parameters", Parts: []Part{grid(parameters)}},
		{ID: "filetypes", Label: "File Types", Parts: []Part{grid(fileTypes)}},
		{ID: "headers", Label: "Headers", Parts: []Part{grid(headers)}},
		{ID: "response-codes", Label: "Response Codes", Parts: []Part{grid(responseCodes)}},
	}},
	{Label: "Signature Based", Icon: "signature-based.svg", Pages: []*Page{
		{ID: "signature-sets", Label: "Sets", Parts: []Part{grid(signatureSets)}},
		{ID: "signatures", Label: "Signatures", Parts: []Part{grid(signatures)}},
		{ID: "server-technologies", Label: "Server Technologies", Parts: []Part{grid(serverTechnologies)}},
	}},
	{Label: "Advanced Features", Icon: "advanced-settings.svg", Pages: []*Page{
		{ID: "bot-defense", Label: "Bot Defense", Parts: []Part{
			settings(botDefenseSettings), grid(botBrowsers), grid(botAnomalies), grid(botClasses), grid(botSignatures),
		}},
		{ID: "csrf", Label: "CSRF", Parts: []Part{settings(csrfProtection), grid(csrfURLs)}},
		{ID: "data-guard", Label: "Data Guard", Parts: []Part{settings(dataGuardSettings), grid(dataGuardURLs)}},
	}},
}

var (
	pagesByID    = map[string]*Page{}
	gridsByID    = map[string]*Grid{}
	settingsByID = map[string]*Settings{}
)

func init() {
	for _, g := range Menu {
		for _, p := range g.Pages {
			p.Category = g.Label
			pagesByID[p.ID] = p
			for _, part := range p.Parts {
				if part.Grid != nil {
					gridsByID[part.Grid.ID] = part.Grid
				}
				if part.Settings != nil {
					settingsByID[part.Settings.ID] = part.Settings
				}
			}
		}
	}
}

// DefaultPageID is the page a new session opens on.
const DefaultPageID = "summary"

// PageByID returns a page, falling back to the summary page.
func PageByID(id string) *Page {
	if p, ok := pagesByID[id]; ok {
		return p
	}
	return pagesByID[DefaultPageID]
}

// GridByID looks up a grid section.
func GridByID(id string) (*Grid, bool) { g, ok := gridsByID[id]; return g, ok }

// SettingsByID looks up a settings section.
func SettingsByID(id string) (*Settings, bool) { s, ok := settingsByID[id]; return s, ok }
