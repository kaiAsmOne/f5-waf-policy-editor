package editor

import (
	"fmt"
	"slices"

	"github.com/f5devcentral/f5-waf-policy-editor/internal/ojson"
	"github.com/f5devcentral/f5-waf-policy-editor/internal/policy"
)

// cols builds table columns from the schema. Booleans become check boxes to
// keep tables compact. Naming a property the schema does not have is a
// programming error and stops the program at start-up.
func cols(item string, names ...string) []Field {
	out := make([]Field, 0, len(names))
	for _, name := range names {
		f, ok := fieldAt(ojson.Join(item, name), name)
		if !ok {
			panic(fmt.Sprintf("editor: %s has no field %q in the schema", item, name))
		}
		if f.Kind == Bool {
			f.Kind = Check
		}
		out = append(out, f)
	}
	return out
}

// listSection is a page section for a list described by the schema. noun
// names one item; columns are the properties shown in the table.
func listSection(id, header, noun, path string, columns ...string) *Grid {
	item := path + "[]"
	n, ok := policy.SchemaNode(item)
	if !ok {
		panic("editor: no list in the schema at " + path)
	}
	g := &Grid{
		ID: id, Header: header, SettingsName: header,
		AddButton: "Add " + noun, AddInscription: "add " + noun,
		Path: path, Basic: cols(item, columns...), Minimal: true,
		DnD: n.Prop("wildcardOrder") != nil,
	}
	for _, f := range g.Basic {
		g.Titles = append(g.Titles, f.Title)
	}
	g.Key = func(it any) string {
		key := ""
		for _, k := range n.Required() {
			key += keyField(k)(it) + "\x00"
		}
		if key == "" {
			key = keyField(columns[0])(it)
		}
		return key
	}
	g.New = func(order int, it any) any {
		v := seedOr(it, func() any { return seed(item) })
		if g.DnD {
			return withOrder(v, order)
		}
		return v
	}
	return g
}

// picked makes a section's rows come from the allowed values of its first
// column, which then identifies the row and is not editable.
func picked(g *Grid) *Grid {
	key := g.Basic[0]
	g.Basic[0].Kind = Label
	g.Picker = pickerFromStrings(key.Items, func(s string) any { return obj(key.Path, s) })
	return g
}

// objectSection is a page section for an object described by the schema,
// without the properties in skip, which other sections edit.
func objectSection(id, header, path string, skip ...string) *Settings {
	n, ok := policy.SchemaNode(path)
	if !ok || n.Type() != "object" {
		panic("editor: no object in the schema at " + path)
	}
	for _, s := range skip {
		if n.Prop(s) == nil {
			panic(fmt.Sprintf("editor: %s has no property %q in the schema", path, s))
		}
	}
	return &Settings{ID: id, Header: header, GridName: id + "-grid", Path: path, Skip: slices.Clone(skip)}
}

func grid(g *Grid) Part         { return Part{Grid: g} }
func settings(s *Settings) Part { return Part{Settings: s} }

func page(id, label string, parts ...Part) *Page { return &Page{ID: id, Label: label, Parts: parts} }

// Menu is the sidebar, in display order.
var Menu = []Group{
	{Label: "General Settings", Icon: "general-settings.svg", Pages: []*Page{
		page("summary", "Summary", settings(generalSettings)),
		page("general", "Advanced Settings", settings(objectSection("general-advanced", "Advanced Settings", "general", "allowedResponseCodes", "customXffHeaders"))),
		page("hostnames", "Hostnames", grid(hostnames)),
		page("xff", "XFF", grid(xffHeaders)),
		page("open-api", "Open API References", grid(openAPI)),
		page("whitelist-ips", "Deny/Allow List", grid(whitelistIPs)),
		page("cookie-settings", "Enforcer Cookie Settings", settings(cookieSettings), grid(cookies)),
		page("disallowed-geolocations", "Geolocations", grid(picked(listSection("disallowed-geolocations", "Disallowed Geolocations", "Country", "disallowed-geolocations", "countryName", "countryCode")))),
		page("ip-intelligence", "IP Intelligence",
			settings(objectSection("ip-intelligence", "IP Intelligence", "ip-intelligence", "ipIntelligenceCategories")),
			grid(picked(listSection("ip-intelligence-categories", "IP Intelligence Categories", "Category", "ip-intelligence.ipIntelligenceCategories", "category", "alarm", "block")))),
		page("response-pages", "Response Pages", grid(picked(listSection("response-pages", "Response Pages", "Response Page", "response-pages", "responsePageType", "responseActionType")))),
		page("webhooks", "Webhooks", grid(listSection("webhooks", "Webhooks", "Webhook", "webhooks", "name", "triggerEvent", "url"))),
		page("disabled-action-items", "Disabled Action Items", grid(picked(listSection("disabled-action-items", "Disabled Action Items", "Action Item", "disabled-action-items", "type")))),
		page("modifications", "Modifications", grid(listSection("modifications", "Modifications", "Modification", policy.ModificationsKey, "action", "entityType", "description"))),
	}},
	{Label: "Block Settings", Icon: "block-settings.svg", Pages: []*Page{
		page("violations", "Violations", grid(violations)),
		page("evasions", "Evasions", grid(evasions)),
		page("http-protocols", "HTTP Compliance", grid(httpProtocols)),
		page("web-services-securities", "Web Services Security", grid(picked(listSection("web-services-securities", "Web Services Security", "Check", "blocking-settings.web-services-securities", "description", "enabled", "learn")))),
	}},
	{Label: "Request/Response", Icon: "request-response.svg", Pages: []*Page{
		page("methods", "Methods", grid(methods)),
		page("urls", "URLs", grid(urls)),
		page("websocket-urls", "WebSocket URLs", grid(websocketURLs())),
		page("parameters", "Parameters", grid(parameters)),
		page("sensitive-parameters", "Sensitive Parameters", grid(listSection("sensitive-parameters", "Sensitive Parameters", "Sensitive Parameter", "sensitive-parameters", "name"))),
		page("navigation-parameters", "Navigation Parameters", grid(listSection("navigation-parameters", "Navigation Parameters", "Navigation Parameter", "navigation-parameters", "urlName", "name"))),
		page("filetypes", "File Types", grid(fileTypes)),
		page("headers", "Headers", settings(objectSection("header-settings", "Header Settings", "header-settings")), grid(headers)),
		page("response-codes", "Response Codes", grid(responseCodes)),
		page("character-sets", "Character Sets", grid(picked(listSection("character-sets", "Character Sets", "Character Set", "character-sets", "characterSetType")))),
		page("redirection-protection", "Redirection Protection",
			settings(objectSection("redirection-protection", "Redirection Protection", "redirection-protection")),
			grid(listSection("redirection-protection-domains", "Redirection Protection Domains", "Domain", "redirection-protection-domains", "domainName", "includeSubdomains", "type"))),
	}},
	{Label: "Content Profiles", Icon: "request-response.svg", Pages: []*Page{
		page("json-profiles", "JSON", profile("json", "JSON"), files("json-validation-files", "JSON Schema Files")),
		page("xml-profiles", "XML", profile("xml", "XML"), files("xml-validation-files", "XML Schema Files")),
		page("graphql-profiles", "GraphQL", profile("graphql", "GraphQL"), files("idl-files", "IDL Files")),
		page("plain-text-profiles", "Plain Text", profile("plain-text", "Plain Text")),
		page("gwt-profiles", "GWT", profile("gwt", "GWT")),
	}},
	{Label: "Signature Based", Icon: "signature-based.svg", Pages: []*Page{
		page("signature-settings", "Settings", settings(objectSection("signature-settings", "Signature Settings", "signature-settings"))),
		page("signature-sets", "Sets", grid(signatureSets)),
		page("signatures", "Signatures", grid(signatures)),
		page("signature-requirements", "Requirements", grid(listSection("signature-requirements", "Signature Requirements", "Requirement", "signature-requirements", "tag", "minRevisionDatetime", "maxRevisionDatetime"))),
		page("server-technologies", "Server Technologies", grid(serverTechnologies)),
		page("threat-campaigns", "Threat Campaigns",
			settings(objectSection("threat-campaign-settings", "Threat Campaign Settings", "threat-campaign-settings")),
			grid(listSection("threat-campaigns", "Threat Campaigns", "Threat Campaign", "threat-campaigns", "name", "displayName", "isEnabled", "performStaging"))),
	}},
	{Label: "Sessions and Logins", Icon: "advanced-settings.svg", Pages: []*Page{
		page("login-pages", "Login Pages", grid(listSection("login-pages", "Login Pages", "Login Page", "login-pages", "url.name", "authenticationType", "usernameParameterName", "passwordParameterName"))),
		page("login-enforcement", "Login Enforcement", settings(objectSection("login-enforcement", "Login Enforcement", "login-enforcement"))),
		page("brute-force", "Brute Force Protection", grid(listSection("brute-force", "Brute Force Protection", "Brute Force Protection", "brute-force-attack-preventions", "url.name", "bruteForceProtectionForAllLoginPages", "measurementPeriod", "preventionDuration"))),
		page("session-tracking", "Session Tracking",
			settings(objectSection("session-tracking", "Session Tracking", "session-tracking")),
			grid(listSection("session-tracking-statuses", "Session Tracking Statuses", "Status", "session-tracking-statuses", "scope", "action", "value"))),
	}},
	{Label: "Advanced Features", Icon: "advanced-settings.svg", Pages: []*Page{
		page("csrf", "CSRF", settings(csrfProtection), grid(csrfURLs)),
		page("ssrf-hosts", "SSRF Hosts", grid(listSection("ssrf-hosts", "SSRF Hosts", "Host", "ssrf-hosts", "host", "action"))),
		page("data-guard", "Data Guard", settings(dataGuardSettings), grid(dataGuardURLs)),
		page("antivirus", "Antivirus", settings(objectSection("antivirus", "Antivirus", "antivirus"))),
		page("behavioral-enforcement", "Behavioral Enforcement", settings(objectSection("behavioral-enforcement", "Behavioral Enforcement", "behavioral-enforcement"))),
		page("database-protection", "Database Protection", settings(objectSection("database-protection", "Database Protection", "database-protection"))),
		page("deception", "Deception",
			settings(objectSection("deception-settings", "Deception Settings", "deception-settings")),
			grid(listSection("deception-response-pages", "Deception Response Pages", "Response Page", "deception-response-pages", "responseStatusCode", "responseBody"))),
		page("microservices", "Microservices", grid(listSection("microservices", "Microservices", "Microservice", "microservices", "hostName", "urlName", "enforcementMode"))),
	}},
	{Label: "Policy Builder", Icon: "general-settings.svg", Pages: []*Page{
		builder("", "Learning Settings"),
		builder("-central-configuration", "Central Configuration"),
		builder("-url", "URLs"),
		builder("-parameter", "Parameters"),
		builder("-filetype", "File Types"),
		builder("-cookie", "Cookies"),
		builder("-header", "Host Names"),
		builder("-redirection-protection", "Redirection Protection"),
		builder("-server-technologies", "Server Technologies"),
		builder("-sessions-and-logins", "Sessions and Logins"),
	}},
	// Not part of the BIG-IP schema.
	{Label: "NGINX App Protect Only", Icon: "advanced-settings.svg", Pages: []*Page{
		page("bot-defense", "Bot Defense", settings(botDefenseSettings), grid(botBrowsers), grid(botAnomalies), grid(botClasses), grid(botSignatures)),
	}},
}

func websocketURLs() *Grid {
	g := listSection("websocket-urls", "WebSocket URLs", "WebSocket URL", "websocket-urls", "protocol", "name", "type", "isAllowed")
	g.Key, g.Keep = identityKey("name", "protocol=ws"), []string{"protocol"}
	return g
}

func profile(kind, title string) Part {
	id := kind + "-profiles"
	return grid(listSection(id, title+" Profiles", title+" Profile", id, "name", "description"))
}

func files(id, title string) Part {
	return grid(listSection(id, title, "File", id, "fileName", "link", "$ref"))
}

func builder(suffix, label string) *Page {
	id := "policy-builder" + suffix
	return page(id, label, settings(objectSection(id, "Policy Builder: "+label, id)))
}
