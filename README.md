# F5 WAF Policy Editor

A web UI for editing F5 / NGINX App Protect WAF policies ([waffler.dev](https://waffler.dev/)).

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
- **Pages are declarative.** `internal/editor/pages.go` describes every menu page: the
  policy path it edits, its columns, its drawer fields, defaults and pickers. Generic
  code renders the pages and applies the edits.

```
cmd/server/            entrypoint
internal/ojson/        ordered JSON values, path get/set/unset, empty-value collapse
internal/policy/       JSON schema validation, required-field rules, NGINX constants
internal/policy/data/  policy schema, custom schema rules, NGINX base policy, lists
internal/editor/       page specs, grid rows/template rows, edit operations
internal/web/          Echo handlers, templ views, static assets (embedded)
```

### Adding a page

1. Add a `Grid` (an editable list) or a `Settings` (a single object) in
   `internal/editor/pages.go`.
2. Add it to `Menu`.

Field kinds are `Text`, `Number`, `Check`, `Drop` (free text with suggestions) and
`Label`.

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
