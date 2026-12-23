// Package web serves the policy editor UI with Echo, templ and htmx.
package web

import (
	"embed"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/a-h/templ"
	"github.com/labstack/echo/v5"
	"github.com/labstack/echo/v5/middleware"

	"github.com/f5devcentral/f5-waf-policy-editor/internal/editor"
	"github.com/f5devcentral/f5-waf-policy-editor/internal/ojson"
)

//go:embed static
var staticFS embed.FS

// MaxBodyBytes bounds request bodies (policies travel with every request).
const MaxBodyBytes = 16 << 20

// New builds the HTTP server.
func New() *echo.Echo {
	e := echo.New()
	e.Use(middleware.Recover())
	e.Use(middleware.RequestLogger())
	e.Use(middleware.Secure())
	e.Use(middleware.Gzip())
	e.Use(middleware.BodyLimit(MaxBodyBytes))

	static, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err)
	}
	e.StaticFS("/static", static)
	e.GET("/favicon.ico", func(c *echo.Context) error {
		return c.FileFS("favicon.ico", static)
	})
	e.GET("/healthz", func(c *echo.Context) error { return c.String(http.StatusOK, "ok") })
	e.GET("/", index)
	e.POST("/ui", ui)
	// The React app was published under /prod/, /dev/, /rc/ and /newui/;
	// keep old links (e.g. /prod/?ref=...) working.
	for _, env := range []string{"prod", "dev", "rc", "newui"} {
		e.GET("/"+env, legacyRedirect)
		e.GET("/"+env+"/", legacyRedirect)
	}
	return e
}

func legacyRedirect(c *echo.Context) error {
	target := "/"
	if q := c.Request().URL.RawQuery; q != "" {
		target += "?" + q
	}
	return c.Redirect(http.StatusMovedPermanently, target)
}

func render(c *echo.Context, status int, t templ.Component) error {
	c.Response().Header().Set(echo.HeaderContentType, echo.MIMETextHTMLCharsetUTF8)
	c.Response().WriteHeader(status)
	return t.Render(c.Request().Context(), c.Response())
}

// index renders the full page with a fresh default state. The browser then
// restores its saved state, or loads the policy given by ?ref=, via /ui.
func index(c *echo.Context) error {
	st := newState()
	if p := c.QueryParam("page"); p != "" {
		st.Page = editor.PageByID(p).ID
	}
	return render(c, http.StatusOK, Document(st))
}

type formValues struct{ c *echo.Context }

func (f formValues) Get(name string) string { return f.c.FormValue(name) }

// ui applies one action to the state sent by the browser and re-renders the app.
func ui(c *echo.Context) error {
	form := formValues{c}
	st := stateFrom(form)
	if err := apply(st, form); err != nil {
		if errors.Is(err, editor.ErrBadAction) {
			slog.Warn("rejected action", "action", form.Get("action"), "err", err)
		} else if errors.Is(err, editor.ErrExternal) {
			st.Snackbar = err.Error()
		} else {
			return err
		}
	}
	return render(c, http.StatusOK, App(st))
}

func atoi(s string, def int) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return def
	}
	return n
}

func apply(st *State, v Values) error {
	open, _ := editor.Value(st.Doc, st.Dialog)
	edit := func(doc any, err error) error {
		if err != nil {
			return err
		}
		st.SetDoc(doc)
		// Clearing an item's last property removes it from its list. Close
		// the drawer then: its path now belongs to the next item.
		if o, ok := open.(*ojson.Object); ok {
			if now, _ := editor.Value(doc, st.Dialog); now != any(o) {
				st.Dialog = ""
			}
		}
		return nil
	}

	switch v.Get("action") {
	case "", "restore", "json", "filter":
		// state already applied
	case "page":
		st.Page = editor.PageByID(v.Get("value")).ID
		st.Dialog = ""
	case "defaults":
		st.ShowDefaults = v.Get("value") == "true" || v.Get("value") == "on"
	case "module":
		st.Module = v.Get("value")
		if st.Module != ModuleWizard && st.Module != ModuleTemplates {
			st.Module = ModuleEditor
		}
	case "dialog":
		st.Dialog = v.Get("path")
	case "dialog-close":
		st.Dialog = ""
	case "load":
		st.SrcURL = v.Get("src_url")
		st.SetText(editor.Preprocess(v.Get("loaded")), "")
	case "load-failed":
		st.SrcURL = v.Get("src_url")
		st.SetDoc(editor.DefaultPolicy())
		st.Snackbar = "Cannot get the policy by the link. The default policy will be used"
	case "set":
		if id := v.Get("settings"); id != "" {
			return edit(editor.SetField(st.Doc, id, v.Get("field"), v.Get("value")))
		}
		return edit(editor.SetRowField(st.Doc, v.Get("grid"), atoi(v.Get("row"), -1), atoi(v.Get("def"), -1), v.Get("field"), v.Get("value")))
	case "set-value":
		return edit(editor.SetValue(st.Doc, v.Get("path"), v.Get("value")))
	case "add-item":
		return edit(editor.AddItem(st.Doc, v.Get("path")))
	case "remove-item":
		return edit(editor.RemoveItem(st.Doc, v.Get("path")))
	case "set-ref":
		return edit(editor.SetExternal(st.Doc, v.Get("section"), v.Get("value")))
	case "remove-ref":
		return edit(editor.RemoveExternal(st.Doc, v.Get("section")))
	case "add":
		return edit(editor.AddRow(st.Doc, v.Get("grid"), atoi(v.Get("pick"), -1)))
	case "remove":
		var rows []int
		for _, r := range strings.Split(v.Get("rows"), ",") {
			if n := atoi(r, -1); n >= 0 {
				rows = append(rows, n)
			}
		}
		st.Dialog = ""
		return edit(editor.RemoveRows(st.Doc, v.Get("grid"), rows))
	case "move":
		return edit(editor.MoveRow(st.Doc, v.Get("grid"), atoi(v.Get("from"), -1), atoi(v.Get("to"), -1)))
	default:
		return editor.ErrBadAction
	}
	return nil
}
