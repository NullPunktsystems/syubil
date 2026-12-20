package lsp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/scanner"
	"go/token"
	"io"
	"strings"
	"sync"

	"github.com/NullPunktsystems/syubil/pkg/contract"
	"github.com/NullPunktsystems/syubil/pkg/prover"
	"github.com/NullPunktsystems/syubil/pkg/stdcontracts"
)

// ServerVersion is reported in LSP initialize ServerInfo.
const ServerVersion = "0.10.1"

type funcHoverInfo struct {
	name      string
	startLine int // 1-based (including //syubil: doc comments)
	endLine   int // 1-based (closing brace of func)
	fc        *contract.FuncContract
	res       *prover.FuncResult
}

type stdCallInfo struct {
	line     int // 1-based
	startCol int // 0-based
	endCol   int // 0-based
	summary  stdcontracts.StdSummary
}

type documentState struct {
	uri         string
	path        string
	version     int
	text        string
	report      *prover.Report
	diagnostics []Diagnostic
	funcs       []funcHoverInfo
	stdCalls    []stdCallInfo
}

// Server is a stateful, zero-dependency JSON-RPC 2.0 LSP server for Syubil.
type Server struct {
	in      *bufio.Reader
	out     io.Writer
	writeMu sync.Mutex

	cfg Config

	mu          sync.Mutex
	initialized bool
	shutdown    bool
	docs        map[string]*documentState
}

// NewServer constructs an LSP server reading from in and writing to out
// using DefaultConfig().
func NewServer(in io.Reader, out io.Writer) *Server {
	return NewServerWithConfig(in, out, DefaultConfig())
}

// NewServerWithConfig constructs an LSP server configured by cfg (`[lsp]`).
func NewServerWithConfig(in io.Reader, out io.Writer, cfg Config) *Server {
	return &Server{
		in:   bufio.NewReader(in),
		out:  out,
		cfg:  cfg,
		docs: make(map[string]*documentState),
	}
}

// Config returns the active LSP server configuration.
func (s *Server) Config() Config {
	return s.cfg
}

// Serve runs the LSP message loop until EOF or an exit notification.
func (s *Server) Serve() error {
	return s.Run(context.Background())
}

// Run runs the LSP message loop until ctx is canceled, EOF, or exit.
func (s *Server) Run(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		payload, err := ReadMessage(s.in)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		var req RequestMessage
		if err := json.Unmarshal(payload, &req); err != nil {
			if writeErr := s.sendError(nil, -32700, "parse error: "+err.Error()); writeErr != nil {
				return writeErr
			}
			continue
		}
		exitNow, err := s.handleMessage(&req)
		if err != nil {
			return err
		}
		if exitNow {
			return nil
		}
	}
}

func (s *Server) handleMessage(req *RequestMessage) (bool, error) {
	switch req.Method {
	case "initialize":
		res := InitializeResult{
			Capabilities: ServerCapabilities{
				TextDocumentSync: &TextDocumentSyncOptions{
					OpenClose: true,
					Change:    TextDocumentSyncFull,
					Save:      &SaveOptions{IncludeText: true},
				},
				HoverProvider:      s.cfg.HoverProofs,
				CodeActionProvider: s.cfg.CodeActions,
				InlayHintProvider:  s.cfg.InlayContracts,
			},
			ServerInfo: &ServerInfo{
				Name:    "syubil-lsp",
				Version: ServerVersion,
			},
		}
		return false, s.sendResult(req.ID, res)

	case "initialized":
		s.mu.Lock()
		s.initialized = true
		s.mu.Unlock()
		return false, nil

	case "shutdown":
		s.mu.Lock()
		s.shutdown = true
		s.mu.Unlock()
		return false, s.sendResult(req.ID, nil)

	case "exit":
		return true, nil

	case "textDocument/didOpen":
		var params DidOpenTextDocumentParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return false, nil
		}
		v := params.TextDocument.Version
		diags := s.analyzeAndStore(params.TextDocument.URI, v, params.TextDocument.Text)
		return false, s.publishDiagnostics(params.TextDocument.URI, &v, diags)

	case "textDocument/didChange":
		var params DidChangeTextDocumentParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return false, nil
		}
		s.mu.Lock()
		cur := ""
		if doc, ok := s.docs[params.TextDocument.URI]; ok {
			cur = doc.text
		}
		s.mu.Unlock()
		updated := applyContentChanges(cur, params.ContentChanges)
		v := params.TextDocument.Version
		diags := s.analyzeAndStore(params.TextDocument.URI, v, updated)
		return false, s.publishDiagnostics(params.TextDocument.URI, &v, diags)

	case "textDocument/didSave":
		var params DidSaveTextDocumentParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return false, nil
		}
		s.mu.Lock()
		doc, ok := s.docs[params.TextDocument.URI]
		text := ""
		version := 0
		if ok {
			text = doc.text
			version = doc.version
		}
		s.mu.Unlock()
		if params.Text != nil {
			text = *params.Text
		}
		diags := s.analyzeAndStore(params.TextDocument.URI, version, text)
		return false, s.publishDiagnostics(params.TextDocument.URI, &version, diags)

	case "textDocument/didClose":
		var params DidCloseTextDocumentParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return false, nil
		}
		s.mu.Lock()
		delete(s.docs, params.TextDocument.URI)
		s.mu.Unlock()
		return false, s.publishDiagnostics(params.TextDocument.URI, nil, []Diagnostic{})

	case "textDocument/hover":
		var params HoverParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return false, s.sendError(req.ID, -32602, "invalid hover params: "+err.Error())
		}
		if !s.cfg.HoverProofs {
			return false, s.sendResult(req.ID, nil)
		}
		hover := s.computeHover(params.TextDocument.URI, params.Position)
		return false, s.sendResult(req.ID, hover)

	case "textDocument/codeAction":
		var params CodeActionParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return false, s.sendError(req.ID, -32602, "invalid codeAction params: "+err.Error())
		}
		return false, s.sendResult(req.ID, s.computeCodeActions(params))

	case "textDocument/inlayHint":
		var params InlayHintParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return false, s.sendError(req.ID, -32602, "invalid inlayHint params: "+err.Error())
		}
		return false, s.sendResult(req.ID, s.computeInlayHints(params))

	default:
		// Ignore unknown notifications; return MethodNotFound for unknown requests.
		if len(req.ID) > 0 && string(req.ID) != "null" {
			return false, s.sendError(req.ID, -32601, "method not found: "+req.Method)
		}
		return false, nil
	}
}

func (s *Server) analyzeAndStore(uri string, version int, text string) []Diagnostic {
	path := URIToPath(uri)
	doc := &documentState{
		uri:     uri,
		path:    path,
		version: version,
		text:    text,
	}

	diags := make([]Diagnostic, 0)
	rep, err := prover.VerifySource(path, text)
	if err != nil {
		diags = append(diags, parseErrToDiagnostics(err)...)
	} else {
		doc.report = rep
		for _, f := range rep.Findings() {
			diags = append(diags, findingToDiagnostic(f, text))
		}
		doc.funcs, doc.stdCalls = indexDocumentAST(path, text, rep)
	}

	doc.diagnostics = diags
	s.mu.Lock()
	s.docs[uri] = doc
	s.mu.Unlock()
	return diags
}

func findingToDiagnostic(f prover.Finding, text string) Diagnostic {
	line := f.Line - 1
	if line < 0 {
		line = 0
	}
	startCol := f.Col - 1
	if startCol < 0 {
		startCol = 0
	}
	endCol := lineLength(text, line)
	if endCol < startCol {
		endCol = startCol + 1
	}
	msg := f.Message
	if f.Counterexample != "" {
		msg = fmt.Sprintf("%s (counterexample: %s)", msg, f.Counterexample)
	}
	return Diagnostic{
		Range: Range{
			Start: Position{Line: line, Character: startCol},
			End:   Position{Line: line, Character: endCol},
		},
		Severity: SeverityError,
		Code:     f.Kind,
		Source:   "syubil",
		Message:  msg,
	}
}

func parseErrToDiagnostics(err error) []Diagnostic {
	var list scanner.ErrorList
	if errors.As(err, &list) && len(list) > 0 {
		out := make([]Diagnostic, 0, len(list))
		for _, e := range list {
			line := e.Pos.Line - 1
			if line < 0 {
				line = 0
			}
			col := e.Pos.Column - 1
			if col < 0 {
				col = 0
			}
			out = append(out, Diagnostic{
				Range: Range{
					Start: Position{Line: line, Character: col},
					End:   Position{Line: line, Character: col + 1},
				},
				Severity: SeverityError,
				Code:     "parse_error",
				Source:   "syubil",
				Message:  e.Msg,
			})
		}
		return out
	}
	return []Diagnostic{{
		Range:    Range{Start: Position{Line: 0, Character: 0}, End: Position{Line: 0, Character: 1}},
		Severity: SeverityError,
		Code:     "parse_error",
		Source:   "syubil",
		Message:  err.Error(),
	}}
}

func indexDocumentAST(path, text string, rep *prover.Report) ([]funcHoverInfo, []stdCallInfo) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, text, parser.ParseComments)
	if err != nil {
		return nil, nil
	}

	resByKey := make(map[string]*prover.FuncResult)
	if rep != nil {
		for pi := range rep.Packages {
			for fi := range rep.Packages[pi].Functions {
				fn := &rep.Packages[pi].Functions[fi]
				key := fmt.Sprintf("%s:%d", fn.FuncName, fn.Line)
				resByKey[key] = fn
			}
		}
	}

	// Map local import aliases to canonical import paths.
	importPaths := make(map[string]string)
	for _, imp := range file.Imports {
		pkgPath := strings.Trim(imp.Path.Value, `"`)
		alias := pkgPath
		if idx := strings.LastIndexByte(pkgPath, '/'); idx >= 0 {
			alias = pkgPath[idx+1:]
		}
		if imp.Name != nil && imp.Name.Name != "" && imp.Name.Name != "_" && imp.Name.Name != "." {
			alias = imp.Name.Name
		}
		importPaths[alias] = pkgPath
	}

	var funcs []funcHoverInfo
	var stdCalls []stdCallInfo

	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		fc, _ := contract.Extract(fset, fn)
		startPos := fset.Position(fn.Pos())
		if fn.Doc != nil && len(fn.Doc.List) > 0 {
			startPos = fset.Position(fn.Doc.Pos())
		}
		endPos := fset.Position(fn.End())
		fnLine := fset.Position(fn.Pos()).Line
		res := resByKey[fmt.Sprintf("%s:%d", fn.Name.Name, fnLine)]
		if fc != nil || res != nil {
			funcs = append(funcs, funcHoverInfo{
				name:      fn.Name.Name,
				startLine: startPos.Line,
				endLine:   endPos.Line,
				fc:        fc,
				res:       res,
			})
		}
	}

	ast.Inspect(file, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		ident, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		pkgPath := ident.Name
		if mapped, ok := importPaths[ident.Name]; ok {
			pkgPath = mapped
		}
		sum, ok := stdcontracts.Lookup(pkgPath, sel.Sel.Name)
		if !ok {
			return true
		}
		sp := fset.Position(sel.Pos())
		ep := fset.Position(sel.End())
		stdCalls = append(stdCalls, stdCallInfo{
			line:     sp.Line,
			startCol: sp.Column - 1,
			endCol:   ep.Column - 1,
			summary:  sum,
		})
		return true
	})

	return funcs, stdCalls
}

func (s *Server) computeHover(uri string, pos Position) *Hover {
	s.mu.Lock()
	doc, ok := s.docs[uri]
	s.mu.Unlock()
	if !ok || doc == nil {
		return nil
	}

	targetLine := pos.Line + 1 // 1-based Go line

	// 1. Check if cursor is directly on a known stdlib contract call (e.g. math.Sqrt).
	for _, sc := range doc.stdCalls {
		if sc.line == targetLine && pos.Character >= sc.startCol && pos.Character <= sc.endCol {
			var b strings.Builder
			fmt.Fprintf(&b, "### Syubil Stdlib Contract: `%s`\n\n", sc.summary.Key())
			fmt.Fprintf(&b, "```go\n%s\n```\n\n", sc.summary.Signature)
			fmt.Fprintf(&b, "%s\n", sc.summary.Doc)
			if len(sc.summary.ArgDomains) > 0 {
				var reqs []string
				for i, d := range sc.summary.ArgDomains {
					if d != stdcontracts.DomainAny {
						reqs = append(reqs, fmt.Sprintf("arg[%d]: %s", i, d))
					}
				}
				if len(reqs) > 0 {
					fmt.Fprintf(&b, "\n**Preconditions:** %s\n", strings.Join(reqs, ", "))
				}
			}
			return &Hover{
				Contents: MarkupContent{Kind: "markdown", Value: b.String()},
				Range: &Range{
					Start: Position{Line: pos.Line, Character: sc.startCol},
					End:   Position{Line: pos.Line, Character: sc.endCol},
				},
			}
		}
	}

	// 2. Otherwise find the contracted function enclosing targetLine.
	for _, fi := range doc.funcs {
		if targetLine >= fi.startLine && targetLine <= fi.endLine {
			return &Hover{
				Contents: MarkupContent{Kind: "markdown", Value: renderFuncHover(fi)},
			}
		}
	}
	return nil
}

func renderFuncHover(fi funcHoverInfo) string {
	var b strings.Builder
	status := "UNCHECKED"
	checks := 0
	if fi.res != nil {
		checks = fi.res.Checks
		if fi.res.Proved {
			status = "PROVED"
		} else {
			status = "FAILED"
		}
	}
	fmt.Fprintf(&b, "### Syubil Verification: `%s` - **%s** (%d checks)\n", fi.name, status, checks)

	if fi.fc != nil && len(fi.fc.Directives) > 0 {
		b.WriteString("\n**Contracts:**\n")
		for _, d := range fi.fc.Directives {
			raw := strings.TrimSpace(d.Raw)
			if raw == "" {
				raw = fmt.Sprintf("//syubil:%s", d.Kind)
			}
			fmt.Fprintf(&b, "- `%s`\n", raw)
		}
	}

	if fi.res != nil && len(fi.res.Findings) > 0 {
		b.WriteString("\n**Findings:**\n")
		for _, f := range fi.res.Findings {
			if f.Counterexample != "" {
				fmt.Fprintf(&b, "- Line %d `[%s]`: %s *(counterexample: `%s`)*\n", f.Line, f.Kind, f.Message, f.Counterexample)
			} else {
				fmt.Fprintf(&b, "- Line %d `[%s]`: %s\n", f.Line, f.Kind, f.Message)
			}
		}
	}
	return b.String()
}

func (s *Server) sendResult(id json.RawMessage, result any) error {
	resp := ResponseMessage{
		JSONRPC: "2.0",
		ID:      id,
		Result:  result,
	}
	return s.writeJSON(resp)
}

func (s *Server) sendError(id json.RawMessage, code int, msg string) error {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	resp := ResponseMessage{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &ResponseError{Code: code, Message: msg},
	}
	return s.writeJSON(resp)
}

func (s *Server) publishDiagnostics(uri string, version *int, diags []Diagnostic) error {
	if diags == nil {
		diags = []Diagnostic{}
	}
	notif := NotificationMessage{
		JSONRPC: "2.0",
		Method:  "textDocument/publishDiagnostics",
		Params: PublishDiagnosticsParams{
			URI:         uri,
			Version:     version,
			Diagnostics: diags,
		},
	}
	return s.writeJSON(notif)
}

func (s *Server) writeJSON(v any) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("marshal lsp message: %w", err)
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return WriteMessage(s.out, payload)
}

func applyContentChanges(text string, changes []TextDocumentContentChangeEvent) string {
	for _, ch := range changes {
		if ch.Range == nil {
			text = ch.Text
			continue
		}
		startOff := positionToOffset(text, ch.Range.Start)
		endOff := positionToOffset(text, ch.Range.End)
		if endOff < startOff {
			endOff = startOff
		}
		text = text[:startOff] + ch.Text + text[endOff:]
	}
	return text
}

func positionToOffset(text string, pos Position) int {
	line := 0
	col := 0
	for i, r := range text {
		if line == pos.Line && col == pos.Character {
			return i
		}
		if r == '\n' {
			if line == pos.Line {
				return i
			}
			line++
			col = 0
		} else {
			col++
		}
	}
	return len(text)
}

func lineLength(text string, targetLine int) int {
	lines := strings.Split(text, "\n")
	if targetLine < 0 || targetLine >= len(lines) {
		return 1
	}
	return len(strings.TrimRight(lines[targetLine], "\r"))
}
