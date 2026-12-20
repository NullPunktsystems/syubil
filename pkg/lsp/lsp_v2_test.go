// SPDX-License-Identifier: Apache-2.0

package lsp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/NullPunktsystems/syubil/pkg/config"
)

func TestLSPConfigWiringCodeActionsAndInlayHints(t *testing.T) {
	cfg := ConfigFromLSP(config.LSPConfig{
		DebounceMS:     200,
		HoverProofs:    true,
		CodeActions:    true,
		InlayContracts: true,
	})

	var in bytes.Buffer
	var out bytes.Buffer

	writeReq := func(id int, method string, params any) {
		pBytes, _ := json.Marshal(params)
		req := RequestMessage{
			JSONRPC: "2.0",
			ID:      json.RawMessage(json.Number(string(rune('0' + id)))),
			Method:  method,
			Params:  pBytes,
		}
		if id >= 10 {
			req.ID = json.RawMessage(`10`)
		}
		raw, _ := json.Marshal(req)
		_ = WriteMessage(&in, raw)
	}
	writeNotif := func(method string, params any) {
		pBytes, _ := json.Marshal(params)
		req := RequestMessage{
			JSONRPC: "2.0",
			Method:  method,
			Params:  pBytes,
		}
		raw, _ := json.Marshal(req)
		_ = WriteMessage(&in, raw)
	}

	uri := "file:///tmp/demo.go"
	src := `package demo

//syubil:requires b >= 0
func Div(a, b int) int {
	return a / b
}
`
	writeReq(1, "initialize", InitializeParams{})
	writeNotif("textDocument/didOpen", DidOpenTextDocumentParams{
		TextDocument: TextDocumentItem{
			URI:        uri,
			LanguageID: "go",
			Version:    1,
			Text:       src,
		},
	})
	writeReq(2, "textDocument/codeAction", CodeActionParams{
		TextDocument: TextDocumentIdentifier{URI: uri},
		Range: Range{
			Start: Position{Line: 4, Character: 0},
			End:   Position{Line: 4, Character: 15},
		},
		Context: CodeActionContext{
			Diagnostics: []Diagnostic{{
				Range:   Range{Start: Position{Line: 4, Character: 1}, End: Position{Line: 4, Character: 14}},
				Code:    "div_zero",
				Source:  "syubil",
				Message: "potential division by zero",
			}},
		},
	})
	writeReq(3, "textDocument/inlayHint", InlayHintParams{
		TextDocument: TextDocumentIdentifier{URI: uri},
		Range:        Range{Start: Position{Line: 0, Character: 0}, End: Position{Line: 10, Character: 0}},
	})
	writeNotif("exit", nil)

	srv := NewServerWithConfig(&in, &out, cfg)
	if srv.Config().DebounceMS != 200 {
		t.Fatalf("DebounceMS = %d, want 200", srv.Config().DebounceMS)
	}
	if err := srv.Serve(); err != nil {
		t.Fatalf("Serve: %v", err)
	}

	// Read all outgoing messages.
	r := bufio.NewReader(&out)
	var msgs []json.RawMessage
	for {
		m, err := ReadMessage(r)
		if err != nil {
			break
		}
		msgs = append(msgs, m)
	}
	if len(msgs) < 4 {
		t.Fatalf("expected >= 4 LSP messages (init, diags, codeAction, inlayHint), got %d", len(msgs))
	}

	// Verify initialize advertised codeActionProvider and inlayHintProvider.
	if !strings.Contains(string(msgs[0]), `"codeActionProvider":true`) || !strings.Contains(string(msgs[0]), `"inlayHintProvider":true`) {
		t.Fatalf("initialize missing capabilities: %s", string(msgs[0]))
	}

	// Verify codeAction response contains both //syubil:ignore quickfix and Explain rule lookup.
	caMsg := string(msgs[2])
	if !strings.Contains(caMsg, "//syubil:ignore SYUBIL001 reason=") {
		t.Fatalf("codeAction missing //syubil:ignore quickfix: %s", caMsg)
	}
	if !strings.Contains(caMsg, "syubil.explainRule") || !strings.Contains(caMsg, "SYUBIL001") {
		t.Fatalf("codeAction missing rule docs lookup action: %s", caMsg)
	}

	// Verify inlayHint response contains proof hint.
	ihMsg := string(msgs[3])
	if !strings.Contains(ihMsg, "syubil:") {
		t.Fatalf("inlayHint missing proof annotation: %s", ihMsg)
	}
}
