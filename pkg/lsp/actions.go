// SPDX-License-Identifier: Apache-2.0

package lsp

import (
	"fmt"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/config"
	"github.com/NullPunktsystems/syubil/pkg/explain"
)

// Config controls LSP server behavior, mirroring `[lsp]` in syubil.toml v2.
type Config struct {
	DebounceMS     int  `json:"debounce_ms"`
	HoverProofs    bool `json:"hover_proofs"`
	CodeActions    bool `json:"code_actions"`
	InlayContracts bool `json:"inlay_contracts"`
}

// DefaultConfig returns the default LSP server configuration.
func DefaultConfig() Config {
	return ConfigFromLSP(config.DefaultLSPConfig())
}

// ConfigFromLSP converts a pkg/config.LSPConfig into an lsp.Config.
func ConfigFromLSP(c config.LSPConfig) Config {
	return Config{
		DebounceMS:     c.DebounceMS,
		HoverProofs:    c.HoverProofs,
		CodeActions:    c.CodeActions,
		InlayContracts: c.InlayContracts,
	}
}

// CodeActionParams carries textDocument/codeAction request parameters.
type CodeActionParams struct {
	TextDocument TextDocumentIdentifier `json:"textDocument"`
	Range        Range                  `json:"range"`
	Context      CodeActionContext      `json:"context"`
}

// CodeActionContext carries diagnostics overlapping the requested range.
type CodeActionContext struct {
	Diagnostics []Diagnostic `json:"diagnostics"`
}

// TextEdit represents a single textual edit to a document.
type TextEdit struct {
	Range   Range  `json:"range"`
	NewText string `json:"newText"`
}

// WorkspaceEdit describes edits grouped by document URI.
type WorkspaceEdit struct {
	Changes map[string][]TextEdit `json:"changes,omitempty"`
}

// Command represents a client-executable LSP command.
type Command struct {
	Title     string `json:"title"`
	Command   string `json:"command"`
	Arguments []any  `json:"arguments,omitempty"`
}

// CodeAction represents a quick-fix or documentation action returned by textDocument/codeAction.
type CodeAction struct {
	Title       string         `json:"title"`
	Kind        string         `json:"kind,omitempty"`
	Diagnostics []Diagnostic   `json:"diagnostics,omitempty"`
	Edit        *WorkspaceEdit `json:"edit,omitempty"`
	Command     *Command       `json:"command,omitempty"`
}

// InlayHintParams carries textDocument/inlayHint request parameters.
type InlayHintParams struct {
	TextDocument TextDocumentIdentifier `json:"textDocument"`
	Range        Range                  `json:"range"`
}

// InlayHint represents a single inline proof/contract hint.
type InlayHint struct {
	Position Position `json:"position"`
	Label    string   `json:"label"`
	Kind     int      `json:"kind,omitempty"`
	Tooltip  string   `json:"tooltip,omitempty"`
}

func (s *Server) computeCodeActions(params CodeActionParams) []CodeAction {
	if !s.cfg.CodeActions {
		return []CodeAction{}
	}
	s.mu.Lock()
	doc := s.docs[params.TextDocument.URI]
	s.mu.Unlock()

	diags := params.Context.Diagnostics
	if len(diags) == 0 && doc != nil {
		// Fall back to cached diagnostics overlapping params.Range.
		for _, d := range doc.diagnostics {
			if rangesOverlap(d.Range, params.Range) {
				diags = append(diags, d)
			}
		}
	}

	actions := make([]CodeAction, 0, len(diags)*2)
	for _, d := range diags {
		ruleCode := normalizeDiagnosticRule(d.Code)
		if ruleCode == "" {
			continue
		}
		indent := ""
		if doc != nil {
			indent = lineIndent(doc.text, d.Range.Start.Line)
		}
		insertPos := Position{Line: d.Range.Start.Line, Character: 0}
		editText := fmt.Sprintf("%s//syubil:ignore %s reason=\"TODO: justify suppression\"\n", indent, ruleCode)
		actions = append(actions, CodeAction{
			Title:       fmt.Sprintf("Suppress %s with //syubil:ignore", ruleCode),
			Kind:        "quickfix",
			Diagnostics: []Diagnostic{d},
			Edit: &WorkspaceEdit{
				Changes: map[string][]TextEdit{
					params.TextDocument.URI: {{
						Range:   Range{Start: insertPos, End: insertPos},
						NewText: editText,
					}},
				},
			},
		})

		if ruleDoc, ok := explain.Lookup(ruleCode); ok {
			actions = append(actions, CodeAction{
				Title:       fmt.Sprintf("Explain %s: %s", ruleDoc.ID, ruleDoc.Title),
				Kind:        "quickfix",
				Diagnostics: []Diagnostic{d},
				Command: &Command{
					Title:     fmt.Sprintf("Show Syubil rule documentation for %s", ruleDoc.ID),
					Command:   "syubil.explainRule",
					Arguments: []any{ruleDoc.ID, ruleDoc.Summary, ruleDoc.MinimalFix},
				},
			})
		}
	}
	return actions
}

func (s *Server) computeInlayHints(params InlayHintParams) []InlayHint {
	if !s.cfg.InlayContracts {
		return []InlayHint{}
	}
	s.mu.Lock()
	doc := s.docs[params.TextDocument.URI]
	s.mu.Unlock()
	if doc == nil {
		return []InlayHint{}
	}

	hints := make([]InlayHint, 0, len(doc.funcs))
	for _, fi := range doc.funcs {
		line0 := fi.startLine - 1
		if line0 < params.Range.Start.Line || line0 > params.Range.End.Line {
			continue
		}
		if fi.res == nil {
			continue
		}
		status := "PROVED"
		if !fi.res.Proved {
			status = fmt.Sprintf("FAILED (%d)", len(fi.res.Findings))
		}
		hints = append(hints, InlayHint{
			Position: Position{Line: line0, Character: lineLength(doc.text, line0)},
			Label:    fmt.Sprintf(" // syubil: %s (%d checks)", status, fi.res.Checks),
			Kind:     1,
			Tooltip:  renderFuncHover(fi),
		})
	}
	return hints
}

func normalizeDiagnosticRule(code string) string {
	c := strings.TrimSpace(code)
	if c == "" || c == "parse_error" {
		return ""
	}
	if norm := explain.NormalizeRuleID(c); strings.HasPrefix(norm, "SYUBIL") {
		return norm
	}
	switch strings.ToLower(c) {
	case "div_zero", "divzero":
		return "SYUBIL001"
	case "math_domain":
		return "SYUBIL002"
	case "nan_clamp":
		return "SYUBIL003"
	case "slice_oob", "bounds":
		return "SYUBIL004"
	case "nil_deref":
		return "SYUBIL005"
	default:
		return strings.ToUpper(c)
	}
}

func rangesOverlap(a, b Range) bool {
	if a.End.Line < b.Start.Line || b.End.Line < a.Start.Line {
		return false
	}
	return true
}

func lineIndent(text string, targetLine int) string {
	lines := strings.Split(text, "\n")
	if targetLine < 0 || targetLine >= len(lines) {
		return ""
	}
	line := lines[targetLine]
	i := 0
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	return line[:i]
}
