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
		"template", obj("name", "POLICY_TEMPLATE_FUNDAMENTAL"),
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
		Only: []string{
			"name", "fullPath", "description", "type", "template.name", "enforcementMode",
			"applicationLanguage", "caseInsensitive", "protocolIndependent", "enablePassiveMode", "softwareVersion",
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
		Titles: []string{"Link", "File Name", "External File ($ref)"}, NoDefaults: true, Minimal: true,
		Basic: cols("open-api-files[]", "link", "filename", "$ref"),
		New:   func(_ int, item any) any { return seedOr(item, func() any { return obj("link", "") }) },
	}

	whitelistIPs = &Grid{
		ID: "whitelist-ips", Header: "IP addresses", SettingsName: "Whitelist IPs",
		AddButton: "Add IP", AddInscription: "add IP", Path: "whitelist-ips",
		Titles: []string{"Block Requests", "Description", "IP Address", "IP Mask"},
		Basic:  cols("whitelist-ips[]", "blockRequests", "description", "ipAddress", "ipMask"),
		Key:    wholeJSON,
		New: func(_ int, item any) any {
			return seedOr(item, func() any {
				return obj("blockRequests", "policy-default", "description", "", "ipAddress", "", "ipMask", "")
			})
		},
	}

	cookieSettings = objectSection("cookie-settings", "Cookies Settings", "cookie-settings")

	cookies = &Grid{
		ID: "cookies", Header: "Cookies", SettingsName: "Cookies",
		AddButton: "Add Cookie", AddInscription: "add Cookie", Path: "cookies", DnD: true,
		Titles: []string{"Name", "Type", "Enforcement Type"},
		Basic:  cols("cookies[]", "name", "type", "enforcementType"),
		Key:    keyField("name"),
		New: func(order int, item any) any {
			if item != nil {
				return withOrder(item, order)
			}
			return obj("name", "",
				"accessibleOnlyThroughTheHttpProtocol", true,
				"attackSignaturesCheck", true,
				"isBase64", false,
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
		Titles: []string{"Violation", "Learn", "Alarm", "Block"},
		Basic: []Field{
			{Title: "", Path: "name", Kind: Label, LabelText: func(v any) string { return policy.ViolationTitle(ojson.Display(v)) }},
			check("Learn", "learn"),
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
		Titles: []string{"Description", "Enabled", "Learn", "Max Decoding Passes"},
		Basic:  append([]Field{label("Description", "description")}, cols("blocking-settings.evasions[]", "enabled", "learn", "maxDecodingPasses")...),
		Key:    keyField("description"),
		New: func(_ int, item any) any {
			return seedOr(item, func() any { return obj("description", "", "enabled", true, "maxDecodingPasses", 2) })
		},
		Picker: pickerFromStrings(policy.EnumAt("blocking-settings.evasions[].description"), func(s string) any {
			return obj("description", s, "enabled", true, "maxDecodingPasses", 2)
		}),
	}

	httpProtocols = &Grid{
		ID: "http-protocols", Header: "HTTP Compliance", SettingsName: "HTTP Protocols",
		AddButton: "Add Http Protocol Compliance", AddInscription: "add Protocol Compliance",
		Path:   "blocking-settings.http-protocols",
		Titles: []string{"Description", "Enabled", "Learn", "Max Headers", "Max Params", "Max Cookies"},
		Basic:  append([]Field{label("Description", "description")}, cols("blocking-settings.http-protocols[]", "enabled", "learn", "maxHeaders", "maxParams", "maxCookies")...),
		Key:    keyField("description"),
		New: func(_ int, item any) any {
			return seedOr(item, func() any {
				return obj("maxParams", 1, "maxHeaders", 1, "enabled", true, "description", "")
			})
		},
		Picker: pickerFromStrings(policy.EnumAt("blocking-settings.http-protocols[].description"), func(s string) any {
			return obj("maxParams", 1, "maxHeaders", 1, "enabled", true, "description", s)
		}),
	}

	methods = &Grid{
		ID: "methods", Header: "Methods", SettingsName: "Methods",
		AddButton: "Add Method", AddInscription: "add Method", Path: "methods",
		Titles: []string{"Method Name", "Act As Method"},
		Basic:  cols("methods[]", "name", "actAsMethod"),
		Key:    keyField("name"),
		New:    func(_ int, item any) any { return seedOr(item, func() any { return obj("name", "") }) },
	}

	urls = &Grid{
		ID: "urls", Header: "URLs", SettingsName: "URLs",
		AddButton: "Add URL", AddInscription: "add URL", Path: "urls", DnD: true,
		Titles: []string{"Protocol", "Method", "Path", "Type"},
		Basic:  cols("urls[]", "protocol", "method", "name", "type"),
		Key:    identityKey("name", "protocol=http", "method=*"),
		Keep:   []string{"protocol", "method"},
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
		AddButton: "Add Parameter", AddInscription: "add Parameter", Path: "parameters", DnD: true,
		Titles: []string{"Name", "Type", "Level", "Value Type"},
		Basic:  cols("parameters[]", "name", "type", "level", "valueType"),
		Key:    identityKey("name", "level=global", "url.name"),
		Keep:   []string{"level", "url"},
		New: func(order int, item any) any {
			if item != nil {
				return withOrder(item, order)
			}
			return obj("name", "", "type", "wildcard", "level", "global", "parameterLocation", "any",
				"valueType", "auto-detect", "allowEmptyValue", true, "checkMaxValueLength", false,
				"allowRepeatedParameterName", true, "sensitiveParameter", false,
				"attackSignaturesCheck", true, "checkMetachars", true, "metacharsOnParameterValueCheck", true, "wildcardOrder", order)
		},
	}

	fileTypes = &Grid{
		ID: "filetypes", Header: "File Types", SettingsName: "Filetypes",
		AddButton: "Add Filetype", AddInscription: "add Filetype", Path: "filetypes", DnD: true,
		Titles: []string{"Name", "Type", "Allowed"},
		Basic:  cols("filetypes[]", "name", "type", "allowed"),
		Key:    keyField("name"),
		New: func(order int, item any) any {
			if item != nil {
				return withOrder(item, order)
			}
			return obj("name", "", "type", "explicit", "allowed", true,
				"checkUrlLength", true, "urlLength", 2048,
				"checkQueryStringLength", true, "queryStringLength", 2048,
				"checkPostDataLength", false, "postDataLength", 4096,
				"checkRequestLength", false, "requestLength", 8192,
				"responseCheck", false, "wildcardOrder", order)
		},
	}

	headers = &Grid{
		ID: "headers", Header: "Headers", SettingsName: "Headers",
		AddButton: "Add Header", AddInscription: "add Header", Path: "headers", DnD: true,
		Titles: []string{"Name", "Type", "Mandatory"},
		Basic:  cols("headers[]", "name", "type", "mandatory"),
		Key:    keyField("name"),
		New: func(order int, item any) any {
			if item != nil {
				return withOrder(item, order)
			}
			return obj("name", "", "type", "explicit", "base64Decoding", false,
				"htmlNormalization", true, "mandatory", true, "allowRepeatedOccurrences", false,
				"checkSignatures", true, "wildcardOrder", order)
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
		Titles: []string{"Name", "Learn", "Alarm", "Block"},
		Basic:  cols("signature-sets[]", "name", "learn", "alarm", "block"),
		Key:    keyField("name"),
		New: func(_ int, item any) any {
			return seedOr(item, func() any { return obj("alarm", true, "block", true, "name", "") })
		},
		Picker: signatureSetPicker(),
	}

	signatures = &Grid{
		ID: "signatures", Header: "Signatures", SettingsName: "Signatures",
		AddButton: "Add Signature", AddInscription: "add Signature", Path: "signatures",
		Titles: []string{"Signature ID", "Name", "Tag", "Enabled", "Staging"}, NoDefaults: true,
		Basic:   cols("signatures[]", "signatureId", "name", "tag", "enabled", "performStaging"),
		Minimal: true,
		New: func(_ int, item any) any {
			return seedOr(item, func() any { return obj("signatureId", 0) })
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

	csrfProtection = objectSection("csrf-protection", "CSRF Protection Settings", "csrf-protection")

	csrfURLs = &Grid{
		ID: "csrf-urls", Header: "CSRF URLs", SettingsName: "CSRF URLs",
		AddButton: "Add CSRF URL", AddInscription: "add CSRF URL", Path: "csrf-urls", DnD: true,
		Titles: []string{"Enforcement Action", "Method", "Url"},
		Basic:  cols("csrf-urls[]", "enforcementAction", "method", "url"),
		Key:    identityKey("url", "method=any"),
		Keep:   []string{"method"},
		New: func(order int, item any) any {
			if item != nil {
				return withOrder(item, order)
			}
			return obj("enforcementAction", "none", "method", "any", "url", "", "wildcardOrder", order)
		},
	}

	dataGuardSettings = objectSection("data-guard", "Settings", "data-guard", "enforcementUrls")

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

func signatureSetPicker() *Picker {
	items := append([]string{"(Custom signature set)"}, policy.SignatureSets()...)
	return &Picker{Items: items, Build: func(i int) any {
		if i == 0 {
			return obj("name", "")
		}
		return obj("name", items[i])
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
