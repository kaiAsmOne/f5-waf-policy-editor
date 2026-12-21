package web

import (
	"strconv"
	"strings"

	"github.com/f5devcentral/f5-waf-policy-editor/internal/editor"
	"github.com/f5devcentral/f5-waf-policy-editor/internal/ojson"
	"github.com/f5devcentral/f5-waf-policy-editor/internal/policy"
)

// Modules selectable in the sidebar.
const (
	ModuleEditor    = "editor"
	ModuleWizard    = "wizard"
	ModuleTemplates = "templates"
)

// State is everything the UI shows. The server keeps no session: the browser
// sends the state with every request (and keeps it in sessionStorage), just
// like the original single-page app kept it in the browser.
type State struct {
	Text         string // JSON editor text (may be invalid)
	Doc          any    // last successfully parsed policy document
	ParseError   bool
	Errors       []policy.ValidationError
	Page         string
	ShowDefaults bool
	Module       string
	SrcURL       string
	Dialog       string // "<gridID>:<row>" of the open edit drawer
	MenuFilter   string
	Snackbar     string
}

// Values abstracts form access for tests.
type Values interface {
	Get(name string) string
}

func newState() *State {
	s := &State{Page: editor.DefaultPageID, Module: ModuleEditor}
	s.SetDoc(editor.DefaultPolicy())
	return s
}

func stateFrom(v Values) *State {
	s := &State{
		Page:         editor.PageByID(v.Get("page")).ID,
		ShowDefaults: v.Get("show_default") == "true",
		Module:       v.Get("module"),
		SrcURL:       v.Get("src_url"),
		Dialog:       v.Get("dialog"),
		MenuFilter:   v.Get("menu_filter"),
	}
	switch s.Module {
	case ModuleEditor, ModuleWizard, ModuleTemplates:
	default:
		s.Module = ModuleEditor
	}
	s.SetText(v.Get("policy"), v.Get("policy_valid"))
	return s
}

// SetDoc replaces the policy with a document (after an edit).
func (s *State) SetDoc(doc any) {
	s.Doc = doc
	s.Text = ojson.Marshal(doc)
	s.ParseError = false
	s.Errors = policy.Validate(doc)
}

// SetText applies editor text. Unparsable text is kept for display while the
// last valid document stays in effect, as in the original editor.
func (s *State) SetText(text, lastValid string) {
	if strings.TrimSpace(text) == "" {
		text = lastValid
	}
	if strings.TrimSpace(text) == "" {
		s.SetDoc(editor.DefaultPolicy())
		return
	}
	s.Text = text
	if doc, err := ojson.ParseString(text); err == nil {
		s.Doc = doc
		s.ParseError = false
	} else {
		s.ParseError = true
		s.Doc = nil
		if lastValid != "" {
			if doc, err := ojson.ParseString(lastValid); err == nil {
				s.Doc = doc
			}
		}
		if s.Doc == nil {
			s.Doc = editor.DefaultPolicy()
		}
	}
	s.Errors = policy.Validate(s.Doc)
}

// ValidText is the text of the last valid document.
func (s *State) ValidText() string {
	if !s.ParseError {
		return s.Text
	}
	return ojson.Marshal(s.Doc)
}

// CurrentPage returns the open page.
func (s *State) CurrentPage() *editor.Page { return editor.PageByID(s.Page) }

// DialogFor returns the row whose drawer is open in grid g, or -1.
func (s *State) DialogFor(g *editor.Grid) int {
	id, row, ok := strings.Cut(s.Dialog, ":")
	if !ok || id != g.ID {
		return -1
	}
	n, err := strconv.Atoi(row)
	if err != nil || n < 0 || n >= len(g.Items(s.Doc)) {
		return -1
	}
	return n
}
