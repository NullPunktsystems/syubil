package lsp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

type rawMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *ResponseError  `json:"error,omitempty"`
}

func sendLSP(t *testing.T, w io.Writer, msg any) {
	t.Helper()
	b, err := json.Marshal(msg)
	if err != nil {
		t.Fatalf("marshal client message: %v", err)
	}
	if err := WriteMessage(w, b); err != nil {
		t.Fatalf("WriteMessage: %v", err)
	}
}

func readLSP(t *testing.T, r *bufio.Reader) rawMessage {
	t.Helper()
	payload, err := ReadMessage(r)
	if err != nil {
		t.Fatalf("ReadMessage: %v", err)
	}
	var m rawMessage
	if err := json.Unmarshal(payload, &m); err != nil {
		t.Fatalf("unmarshal server message: %v", err)
	}
	return m
}

func TestLSPRoundTripNaNClampBugToFix(t *testing.T) {
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()

	srv := NewServer(c2sR, s2cW)
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Run(context.Background())
		_ = s2cW.Close()
	}()

	reader := bufio.NewReader(s2cR)

	// 1. initialize
	sendLSP(t, c2sW, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params":  InitializeParams{ProcessID: 42, RootURI: "file:///tmp/syubil-lsp-test"},
	})
	initResp := readLSP(t, reader)
	if initResp.Error != nil {
		t.Fatalf("initialize error: %+v", initResp.Error)
	}
	var initRes InitializeResult
	if err := json.Unmarshal(initResp.Result, &initRes); err != nil {
		t.Fatalf("unmarshal InitializeResult: %v", err)
	}
	if !initRes.Capabilities.HoverProvider || initRes.Capabilities.TextDocumentSync == nil {
		t.Fatalf("unexpected capabilities: %+v", initRes.Capabilities)
	}

	// 2. initialized
	sendLSP(t, c2sW, map[string]any{
		"jsonrpc": "2.0",
		"method":  "initialized",
		"params":  map[string]any{},
	})

	// 3. didOpen with a classic IEEE-754 NaN-clamp bug:
	//    `if x < 0 { x = 0 }` does NOT filter NaN, so math.Sqrt(x) violates //syubil:no_nan!
	uri := "file:///tmp/syubil-lsp-test/clamp.go"
	buggySrc := `package demo

import "math"

//syubil:no_nan
func SafeSqrt(x float64) float64 {
	if x < 0 {
		x = 0
	}
	return math.Sqrt(x)
}
`
	sendLSP(t, c2sW, map[string]any{
		"jsonrpc": "2.0",
		"method":  "textDocument/didOpen",
		"params": DidOpenTextDocumentParams{
			TextDocument: TextDocumentItem{
				URI:        uri,
				LanguageID: "go",
				Version:    1,
				Text:       buggySrc,
			},
		},
	})

	diagMsg := readLSP(t, reader)
	if diagMsg.Method != "textDocument/publishDiagnostics" {
		t.Fatalf("expected publishDiagnostics, got %q", diagMsg.Method)
	}
	var pub1 PublishDiagnosticsParams
	if err := json.Unmarshal(diagMsg.Params, &pub1); err != nil {
		t.Fatalf("unmarshal publishDiagnostics: %v", err)
	}
	if pub1.URI != uri {
		t.Fatalf("unexpected URI %q", pub1.URI)
	}
	if len(pub1.Diagnostics) == 0 {
		t.Fatalf("expected >= 1 NaN-clamp diagnostic, got 0")
	}
	foundNaN := false
	for _, d := range pub1.Diagnostics {
		if d.Source != "syubil" {
			t.Errorf("expected source=syubil, got %q", d.Source)
		}
		if d.Code == "no_nan" || strings.Contains(d.Message, "NaN") {
			foundNaN = true
		}
	}
	if !foundNaN {
		t.Fatalf("expected no_nan diagnostic, got %+v", pub1.Diagnostics)
	}

	// 4. hover on buggy function signature (0-based line 5: `func SafeSqrt...`)
	sendLSP(t, c2sW, map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "textDocument/hover",
		"params": HoverParams{
			TextDocument: TextDocumentIdentifier{URI: uri},
			Position:     Position{Line: 5, Character: 6},
		},
	})
	hoverBugResp := readLSP(t, reader)
	var hoverBug Hover
	if err := json.Unmarshal(hoverBugResp.Result, &hoverBug); err != nil {
		t.Fatalf("unmarshal hoverBug: %v", err)
	}
	if !strings.Contains(hoverBug.Contents.Value, "FAILED") || !strings.Contains(hoverBug.Contents.Value, "no_nan") {
		t.Fatalf("expected FAILED hover with no_nan contract, got:\n%s", hoverBug.Contents.Value)
	}

	// 5. hover directly on `math.Sqrt` call (0-based line 9: `\treturn math.Sqrt(x)`)
	sendLSP(t, c2sW, map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "textDocument/hover",
		"params": HoverParams{
			TextDocument: TextDocumentIdentifier{URI: uri},
			Position:     Position{Line: 9, Character: 10},
		},
	})
	hoverStdResp := readLSP(t, reader)
	var hoverStd Hover
	if err := json.Unmarshal(hoverStdResp.Result, &hoverStd); err != nil {
		t.Fatalf("unmarshal hoverStd: %v", err)
	}
	if !strings.Contains(hoverStd.Contents.Value, "math.Sqrt") {
		t.Fatalf("expected math.Sqrt stdlib contract hover, got:\n%s", hoverStd.Contents.Value)
	}

	// 6. didChange with fixed code (explicitly guards NaN and Inf and x < 0)
	fixedSrc := `package demo

import "math"

//syubil:no_nan
func SafeSqrt(x float64) float64 {
	if math.IsNaN(x) || math.IsInf(x, 0) || x < 0 {
		return 0
	}
	return math.Sqrt(x)
}
`
	sendLSP(t, c2sW, map[string]any{
		"jsonrpc": "2.0",
		"method":  "textDocument/didChange",
		"params": DidChangeTextDocumentParams{
			TextDocument: VersionedTextDocumentIdentifier{URI: uri, Version: 2},
			ContentChanges: []TextDocumentContentChangeEvent{
				{Text: fixedSrc},
			},
		},
	})
	diagMsg2 := readLSP(t, reader)
	var pub2 PublishDiagnosticsParams
	if err := json.Unmarshal(diagMsg2.Params, &pub2); err != nil {
		t.Fatalf("unmarshal publishDiagnostics after fix: %v", err)
	}
	if len(pub2.Diagnostics) != 0 {
		t.Fatalf("expected 0 diagnostics after fix, got %+v", pub2.Diagnostics)
	}

	// 7. hover on fixed function -> PROVED!
	sendLSP(t, c2sW, map[string]any{
		"jsonrpc": "2.0",
		"id":      4,
		"method":  "textDocument/hover",
		"params": HoverParams{
			TextDocument: TextDocumentIdentifier{URI: uri},
			Position:     Position{Line: 5, Character: 6},
		},
	})
	hoverFixedResp := readLSP(t, reader)
	var hoverFixed Hover
	if err := json.Unmarshal(hoverFixedResp.Result, &hoverFixed); err != nil {
		t.Fatalf("unmarshal hoverFixed: %v", err)
	}
	if !strings.Contains(hoverFixed.Contents.Value, "PROVED") || !strings.Contains(hoverFixed.Contents.Value, "no_nan") {
		t.Fatalf("expected PROVED hover, got:\n%s", hoverFixed.Contents.Value)
	}

	// 8. didSave + didClose
	sendLSP(t, c2sW, map[string]any{
		"jsonrpc": "2.0",
		"method":  "textDocument/didSave",
		"params": DidSaveTextDocumentParams{
			TextDocument: TextDocumentIdentifier{URI: uri},
			Text:         &fixedSrc,
		},
	})
	_ = readLSP(t, reader) // publishDiagnostics for didSave

	sendLSP(t, c2sW, map[string]any{
		"jsonrpc": "2.0",
		"method":  "textDocument/didClose",
		"params": DidCloseTextDocumentParams{
			TextDocument: TextDocumentIdentifier{URI: uri},
		},
	})
	closeDiag := readLSP(t, reader)
	var pubClose PublishDiagnosticsParams
	if err := json.Unmarshal(closeDiag.Params, &pubClose); err != nil {
		t.Fatalf("unmarshal didClose diagnostics: %v", err)
	}
	if len(pubClose.Diagnostics) != 0 {
		t.Fatalf("expected empty diagnostics on didClose, got %+v", pubClose.Diagnostics)
	}

	// 9. shutdown + exit
	sendLSP(t, c2sW, map[string]any{
		"jsonrpc": "2.0",
		"id":      5,
		"method":  "shutdown",
	})
	shutResp := readLSP(t, reader)
	if shutResp.Error != nil {
		t.Fatalf("shutdown error: %+v", shutResp.Error)
	}

	sendLSP(t, c2sW, map[string]any{
		"jsonrpc": "2.0",
		"method":  "exit",
	})
	_ = c2sW.Close()

	if err := <-errCh; err != nil {
		t.Fatalf("server Run returned error: %v", err)
	}
}

func TestFramingAndHelpers(t *testing.T) {
	var buf bytes.Buffer
	payload := []byte(`{"jsonrpc":"2.0","method":"exit"}`)
	if err := WriteMessage(&buf, payload); err != nil {
		t.Fatalf("WriteMessage: %v", err)
	}
	got, err := ReadMessage(bufio.NewReader(&buf))
	if err != nil {
		t.Fatalf("ReadMessage: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("framed payload mismatch: got %q want %q", got, payload)
	}

	// Incremental change application
	orig := "line0\nline1\nline2\n"
	edited := applyContentChanges(orig, []TextDocumentContentChangeEvent{
		{
			Range: &Range{
				Start: Position{Line: 1, Character: 0},
				End:   Position{Line: 1, Character: 5},
			},
			Text: "FIXED",
		},
	})
	if edited != "line0\nFIXED\nline2\n" {
		t.Fatalf("incremental edit mismatch: %q", edited)
	}

	// URI round-trip
	p := "/tmp/example/main.go"
	if back := URIToPath(PathToURI(p)); back != p {
		t.Fatalf("URI round-trip mismatch: got %q want %q", back, p)
	}
}
