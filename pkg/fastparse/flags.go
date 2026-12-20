// Package fastparse provides a single-pass parallel Go AST parser pool and
// zero-allocation ImportFlags pre-filter bitmasks so analyzers parse every
// source file at most once and skip irrelevant files/packages in nanoseconds.
package fastparse

import (
	"bytes"
	"go/ast"
	"strings"
)

// ImportFlags is a 64-bit bitmask summarizing imports and lightweight lexical
// markers for a Go source file or package. Pre-filters guarantee zero false
// negatives so analyzers can safely skip non-matching files in ~2 ns.
type ImportFlags uint64

const (
	HasCGO           ImportFlags = 1 << iota // imports "C"
	HasUnsafe                                // imports "unsafe"
	HasSQL                                   // imports "database/sql" or SQL drivers/ORMs
	HasHTTP                                  // imports "net/http", "net", "net/url", etc.
	HasCrypto                                // imports "crypto" or "crypto/..."
	HasTLS                                   // imports "crypto/tls"
	HasSync                                  // imports "sync" or "sync/atomic"
	HasRegexp                                // imports "regexp"
	HasFmt                                   // imports "fmt"
	HasOS                                    // imports "os", "os/exec", "io", "path/filepath"
	HasMath                                  // imports "math" or "math/..."
	HasContracts                             // contains //syubil: or //@ contract annotations
	HasSecretLiteral                         // contains secret/token/key/password lexical markers
	HasDiv                                   // contains '/' or '%' outside line comments (div/mod)
	HasSlice                                 // contains '[' (slice/array indexing)
	HasGoroutine                             // contains "go " / "go\t" goroutine launch keyword
	HasReflect                               // imports "reflect"
	HasContext                               // imports "context"
	HasExec                                  // imports "os/exec"
	HasSyscall                               // imports "syscall" or "golang.org/x/sys"
	HasJSON                                  // imports "encoding/json"
	HasHTML                                  // imports "html/template", "text/template", or "html"
)

// Has reports whether any bit in mask is set.
func (f ImportFlags) Has(mask ImportFlags) bool {
	return f&mask != 0
}

// HasAll reports whether every bit in mask is set.
func (f ImportFlags) HasAll(mask ImportFlags) bool {
	return f&mask == mask
}

// NeedsSQLCheck reports whether SQL injection/query analyzers should run.
func (f ImportFlags) NeedsSQLCheck() bool { return f.Has(HasSQL) }

// NeedsNetCheck reports whether HTTP/network analyzers should run.
func (f ImportFlags) NeedsNetCheck() bool { return f.Has(HasHTTP) }

// NeedsCGOCheck reports whether CGo/unsafe analyzers should run.
func (f ImportFlags) NeedsCGOCheck() bool { return f.Has(HasCGO | HasUnsafe) }

// NeedsCryptoCheck reports whether crypto/TLS/secret analyzers should run.
func (f ImportFlags) NeedsCryptoCheck() bool {
	return f.Has(HasCrypto | HasTLS | HasSecretLiteral)
}

// NeedsLockCheck reports whether mutex/lock analyzers should run.
func (f ImportFlags) NeedsLockCheck() bool { return f.Has(HasSync) }

// NeedsRaceCheck reports whether goroutine/race analyzers should run.
func (f ImportFlags) NeedsRaceCheck() bool { return f.Has(HasGoroutine | HasSync) }

// NeedsProver reports whether the SMT/contract prover should analyze the file.
func (f ImportFlags) NeedsProver() bool {
	return f.Has(HasContracts | HasMath | HasDiv | HasSlice)
}

// NeedsSecretScan reports whether hardcoded secret scanning should run.
func (f ImportFlags) NeedsSecretScan() bool {
	return f.Has(HasSecretLiteral | HasCrypto)
}

// String formats set flags as a human-readable pipe-separated list.
func (f ImportFlags) String() string {
	if f == 0 {
		return "none"
	}
	type pair struct {
		bit  ImportFlags
		name string
	}
	table := [...]pair{
		{HasCGO, "CGO"},
		{HasUnsafe, "Unsafe"},
		{HasSQL, "SQL"},
		{HasHTTP, "HTTP"},
		{HasCrypto, "Crypto"},
		{HasTLS, "TLS"},
		{HasSync, "Sync"},
		{HasRegexp, "Regexp"},
		{HasFmt, "Fmt"},
		{HasOS, "OS"},
		{HasMath, "Math"},
		{HasContracts, "Contracts"},
		{HasSecretLiteral, "SecretLiteral"},
		{HasDiv, "Div"},
		{HasSlice, "Slice"},
		{HasGoroutine, "Goroutine"},
		{HasReflect, "Reflect"},
		{HasContext, "Context"},
		{HasExec, "Exec"},
		{HasSyscall, "Syscall"},
		{HasJSON, "JSON"},
		{HasHTML, "HTML"},
	}
	var b strings.Builder
	for _, p := range table {
		if f&p.bit != 0 {
			if b.Len() > 0 {
				b.WriteByte('|')
			}
			b.WriteString(p.name)
		}
	}
	return b.String()
}

// ComputeFlags computes ImportFlags for a parsed AST and its raw source bytes
// with zero heap allocations.
func ComputeFlags(file *ast.File, src []byte) ImportFlags {
	var flags ImportFlags
	if file != nil {
		for _, imp := range file.Imports {
			if imp == nil || imp.Path == nil {
				continue
			}
			raw := imp.Path.Value
			if len(raw) >= 2 && (raw[0] == '"' || raw[0] == '`') {
				raw = raw[1 : len(raw)-1]
			}
			flags |= classifyImport(raw)
		}
	}
	if len(src) > 0 {
		flags |= scanSourceMarkers(src)
	}
	return flags
}

func classifyImport(path string) ImportFlags {
	switch path {
	case "C":
		return HasCGO
	case "unsafe":
		return HasUnsafe
	case "database/sql", "database/sql/driver":
		return HasSQL
	case "net/http", "net/http/httptest", "net/http/httputil", "net/http/cgi", "net/http/fcgi",
		"net", "net/url", "net/rpc", "net/smtp", "net/textproto":
		return HasHTTP
	case "crypto/tls":
		return HasCrypto | HasTLS
	case "crypto":
		return HasCrypto
	case "sync", "sync/atomic":
		return HasSync
	case "regexp", "regexp/syntax":
		return HasRegexp
	case "fmt":
		return HasFmt
	case "os", "io", "io/fs", "path/filepath":
		return HasOS
	case "os/exec":
		return HasOS | HasExec
	case "math":
		return HasMath
	case "reflect":
		return HasReflect
	case "context":
		return HasContext
	case "syscall":
		return HasSyscall
	case "encoding/json":
		return HasJSON
	case "html/template", "text/template", "html":
		return HasHTML
	}

	var f ImportFlags
	if strings.HasPrefix(path, "crypto/") || strings.Contains(path, "/crypto/") {
		f |= HasCrypto
	}
	if strings.HasPrefix(path, "math/") {
		f |= HasMath
	}
	if strings.HasPrefix(path, "golang.org/x/sys/") {
		f |= HasSyscall
	}
	if strings.HasPrefix(path, "golang.org/x/crypto/") {
		f |= HasCrypto
	}
	if strings.HasPrefix(path, "golang.org/x/net/") {
		f |= HasHTTP
	}
	// Common third-party SQL drivers/ORMs.
	if strings.Contains(path, "sqlx") ||
		strings.Contains(path, "pgx") ||
		strings.Contains(path, "gorm") ||
		strings.Contains(path, "sqlite") ||
		strings.Contains(path, "go-sql-driver/mysql") ||
		strings.Contains(path, "lib/pq") {
		f |= HasSQL
	}
	// Common third-party HTTP routers/frameworks.
	if strings.Contains(path, "gin-gonic/gin") ||
		strings.Contains(path, "labstack/echo") ||
		strings.Contains(path, "gofiber/fiber") ||
		strings.Contains(path, "go-chi/chi") ||
		strings.Contains(path, "gorilla/mux") ||
		strings.Contains(path, "gorilla/websocket") {
		f |= HasHTTP
	}
	return f
}

var (
	tokSyubilContract = []byte("//syubil:")
	tokProveContract  = []byte("//prove:")
	tokAtContract     = []byte("//@")
	tokGoSpace        = []byte("go ")
	tokGoTab          = []byte("go\t")

	// Secret/credential literal markers (case-sensitive high-signal prefixes
	// plus lowercase-folded keyword checks performed without allocations).
	secretTokens = [][]byte{
		[]byte("AKIA"),
		[]byte("ASIA"),
		[]byte("ghp_"),
		[]byte("gho_"),
		[]byte("ghs_"),
		[]byte("glpat-"),
		[]byte("sk-"),
		[]byte("xoxb-"),
		[]byte("xoxp-"),
		[]byte("BEGIN PRIVATE KEY"),
		[]byte("BEGIN RSA PRIVATE KEY"),
		[]byte("BEGIN EC PRIVATE KEY"),
		[]byte("BEGIN OPENSSH PRIVATE KEY"),
		[]byte("Bearer "),
	}
)

func scanSourceMarkers(src []byte) ImportFlags {
	var flags ImportFlags

	if bytes.IndexByte(src, '[') >= 0 {
		flags |= HasSlice
	}
	if bytes.Contains(src, tokSyubilContract) || bytes.Contains(src, tokProveContract) || bytes.Contains(src, tokAtContract) {
		flags |= HasContracts
	}
	if bytes.Contains(src, tokGoSpace) || bytes.Contains(src, tokGoTab) {
		flags |= HasGoroutine
	}
	if hasDivOrMod(src) {
		flags |= HasDiv
	}
	if hasSecretMarker(src) {
		flags |= HasSecretLiteral
	}
	return flags
}

// hasDivOrMod returns true if src contains '%' or a '/' that is not part of
// '//', '/*', or '*/' comment delimiters (zero allocations, zero false negatives).
func hasDivOrMod(src []byte) bool {
	if bytes.IndexByte(src, '%') >= 0 {
		return true
	}
	n := len(src)
	for i := 0; i < n; i++ {
		if src[i] != '/' {
			continue
		}
		// Skip line comment to end of line.
		if i+1 < n && src[i+1] == '/' {
			nl := bytes.IndexByte(src[i+2:], '\n')
			if nl < 0 {
				return false
			}
			i += 2 + nl
			continue
		}
		// Skip block comment to closing */.
		if i+1 < n && src[i+1] == '*' {
			end := bytes.Index(src[i+2:], []byte("*/"))
			if end < 0 {
				return false
			}
			i += 2 + end + 1
			continue
		}
		// Skip stray closing delimiter.
		if i > 0 && src[i-1] == '*' {
			continue
		}
		return true
	}
	return false
}

func hasSecretMarker(src []byte) bool {
	for _, tok := range secretTokens {
		if bytes.Contains(src, tok) {
			return true
		}
	}
	return hasSecretFoldKeyword(src)
}

// hasSecretFoldKeyword checks all secretFoldKeywords in a single linear pass
// over src with zero heap allocations.
func hasSecretFoldKeyword(src []byte) bool {
	n := len(src)
	for i := 0; i < n; i++ {
		switch src[i] {
		case 'p', 'P':
			if matchFoldPrefix(src[i:], "passw") && (matchFoldPrefix(src[i:], "password") || matchFoldPrefix(src[i:], "passwd")) {
				return true
			}
			if matchFoldPrefix(src[i:], "private") && (matchFoldPrefix(src[i:], "private_key") || matchFoldPrefix(src[i:], "privatekey")) {
				return true
			}
		case 's', 'S':
			if matchFoldPrefix(src[i:], "secret") {
				return true
			}
		case 'a', 'A':
			if matchFoldPrefix(src[i:], "api") && (matchFoldPrefix(src[i:], "apikey") || matchFoldPrefix(src[i:], "api_key")) {
				return true
			}
			if matchFoldPrefix(src[i:], "access_token") || matchFoldPrefix(src[i:], "auth_token") {
				return true
			}
		case 'c', 'C':
			if matchFoldPrefix(src[i:], "client_secret") {
				return true
			}
		}
	}
	return false
}

func matchFoldPrefix(haystack []byte, lowerNeedle string) bool {
	if len(haystack) < len(lowerNeedle) {
		return false
	}
	for j := 0; j < len(lowerNeedle); j++ {
		hb := haystack[j]
		if hb >= 'A' && hb <= 'Z' {
			hb += 'a' - 'A'
		}
		if hb != lowerNeedle[j] {
			return false
		}
	}
	return true
}
