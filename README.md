# F5 WAF Policy Editor

A web UI for editing F5 BIG-IP Advanced WAF / ASM declarative policies
([waffler.dev](https://waffler.dev/)). It covers every property of the **BIG-IP
Declarative WAF v17.1** schema. Bot Defense, the one page for NGINX App Protect only, is
marked as such in the menu.

The editor is a single Go binary built with [Echo](https://echo.labstack.com/),
[templ](https://templ.guide/) and [htmx](https://htmx.org/). Pages are rendered on the
server; a small script handles what must happen in the browser.

## Running

```sh
go run ./cmd/server            # http://localhost:8080
```

You need Go 1.26 or newer. The listen address comes from `ADDR` (default `:8080`).
If `ADDR` is unset, `PORT` is used, which suits most container platforms.

As a container, with nerdctl (Rancher Desktop with containerd, for example):

```sh
nerdctl build -t f5-waf-policy-editor .
nerdctl run --rm -p 8080:8080 f5-waf-policy-editor
```

`make docker` runs the same build. Set `CONTAINER=docker` to use Docker instead.

Images are published to `ghcr.io/<owner>/f5-waf-policy-editor` by the
`Docker image` workflow on pushes to `main` and on `v*` tags.

### Opening a policy from a link

`/?ref=<url>` loads the policy at `<url>`, for example:

```
http://localhost:8080/?ref=https://raw.githubusercontent.com/464d41/waf-policy-templates/master/policies/wordpress.json
```

The browser fetches the URL (the server never fetches user-supplied URLs), so the
host must allow cross-origin requests. Raw GitHub URLs do. Old links of the form
`/prod/?ref=…` (also `/dev`, `/rc`, `/newui`) redirect to `/?ref=…`.

## How it works

- **No server-side sessions.** The policy and UI state live in the browser, as before,
  and the browser keeps them in `sessionStorage`. Every interaction posts that state to
  `POST /ui` with one action (`set`, `add`, `remove`, `move`, `json`, `page`, …). The
  server applies the action, validates the policy, and returns the re-rendered app.
  htmx morphs the result into the page with idiomorph, so focus and in-progress typing survive.
- **Key order is preserved.** `internal/ojson` is an order-preserving JSON model. A
  policy you load comes back out with its keys in the same order, formatted like
  `JSON.stringify(policy, null, 2)`.
- **Forms come from the schema.** Controls, allowed values, limits, help texts and nested
  lists are derived from `internal/policy/data/policy-schema.json`. The menu and the table
  columns are chosen in `internal/editor/sections.go` and `pages.go`.
- **Unset is not false.** A property missing from the policy keeps the value of its policy
  template. Forms show it as "(not set)", tables as a dash in the check box.
- **A policy only holds the differences from its template.** The BIG-IP copies the template
  and applies the JSON on top when it imports the policy. Unset fields show the inherited
  value, and "Show template defaults" lists the inherited rows. The templates on offer are
  the files in `internal/policy/data/templates/`, exported from a BIG-IP v17.1.3.
- **External references are respected.** A section loaded from a file (`"urls": {"$ref": …}`
  or `"urlReference": {"link": …}`) is shown as a reference and never overwritten by an edit.

### Differences from F5's schema file

`internal/policy/schema.go` and `custom-updates.policy-schema.json` adjust the published schema:

- `oneOf` is read as `anyOf`; taken literally, it rejects valid `$ref` references.
- The `id` it requires on JSON/XML/IDL validation files is not enforced. No such property
  is declared, and F5's own examples leave it out.
- `headers[].autoDetectBinaryValue` is added; BIG-IP v17.1.3 exports it.
- `modifications`, the list next to `policy`, is added from F5's documentation.

```
cmd/server/            entrypoint
internal/ojson/        ordered JSON values, path get/set/unset, empty-value collapse
internal/policy/       JSON schema validation, required-field rules, NGINX constants
internal/policy/data/  policy schema, custom schema rules, NGINX base policy, lists
internal/editor/       page specs, grid rows/template rows, edit operations
internal/web/          Echo handlers, templ views, static assets (embedded)
```

### Updating to a newer schema

1. Replace `internal/policy/data/policy-schema.json` with F5's schema.
2. Run `make test`. `TestEverySchemaPropertyIsEditable` lists each new property that no page
   can reach. New properties of existing sections appear in the forms by themselves.
3. For a new section, add a `page(...)` with `listSection` (a list) or `objectSection` (a
   single object) to `Menu` in `internal/editor/sections.go`.
4. Update the lists F5 documents outside the schema: `violations.json`,
   `server-technologies.json` and `signature-sets.json`.
5. Export an unmodified policy per template from the new version into
   `internal/policy/data/templates/<TEMPLATE_NAME>.json`. Set `template.name` to the
   template (exports say `POLICY_TEMPLATE_BLANK`) and drop `name`, `fullPath`,
   `softwareVersion` and `description`.

## Development

```sh
make test      # templ generate, go vet, go test
make dev       # live reload at http://localhost:7331
make build     # bin/waf-policy-editor
```

Generated `*_templ.go` files are committed so that `go build` works without running
templ. CI fails if they are out of date, so run `make generate` (or
`go tool templ generate`) after editing a `.templ` file.

## Feedback

Any feedback is appreciated. Please submit your thoughts directly to the project's "issues".
