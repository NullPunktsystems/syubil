package security

import (
	"fmt"
	"go/ast"
	"go/token"
	"math"
	"regexp"
	"strings"
	"unicode"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

// SYUBIL014: Weak Crypto & Timing Leaks Prover.
// Detects:
//   - math/rand (or math/rand/v2) used in security/token/key/nonce/auth functions
//   - == / != / bytes.Equal on HMAC/digest/signature/secret values instead of subtle.ConstantTimeCompare
//   - tls.Config{InsecureSkipVerify: true} or cfg.InsecureSkipVerify = true
//   - crypto/md5 and crypto/sha1 usage
func checkWeakCryptoAndTiming(fset *token.FileSet, pkgName, fnName string, fd *ast.FuncDecl, im importMap) []report.Finding {
	var findings []report.Finding
	secFunc := isSecurityContextName(fnName)
	usesMathRand := im.hasPath["math/rand"] || im.hasPath["math/rand/v2"]

	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			// 1. Weak hash: crypto/md5 or crypto/sha1.
			if im.matchCall(node, "crypto/md5", "New") || im.matchCall(node, "crypto/md5", "Sum") {
				findings = append(findings, makeFinding(
					fset, RuleWeakCrypto, "weak_hash_md5", pkgName, fnName, node.Pos(),
					report.SeverityWarning,
					"crypto/md5 is cryptographically broken and vulnerable to collision attacks",
					"use `crypto/sha256` or `crypto/sha512` (or `blake2b` / `argon2` for passwords)",
				))
			}
			if im.matchCall(node, "crypto/sha1", "New") || im.matchCall(node, "crypto/sha1", "Sum") {
				findings = append(findings, makeFinding(
					fset, RuleWeakCrypto, "weak_hash_sha1", pkgName, fnName, node.Pos(),
					report.SeverityWarning,
					"crypto/sha1 is cryptographically weak and vulnerable to chosen-prefix collisions",
					"use `crypto/sha256` or `crypto/sha512`",
				))
			}

			// 2. math/rand inside security-sensitive function.
			if usesMathRand && secFunc && isMathRandCall(node, im) {
				findings = append(findings, makeFinding(
					fset, RuleWeakCrypto, "weak_rand", pkgName, fnName, node.Pos(),
					report.SeverityError,
					fmt.Sprintf("predictable math/rand used in security-sensitive function %s", fnName),
					"use `crypto/rand` (`rand.Read` or `rand.Text` / `rand.Int`) for tokens, keys, nonces, and secrets",
				))
			}

			// 3. bytes.Equal(hmacA, hmacB) timing leak.
			if im.matchCall(node, "bytes", "Equal") && len(node.Args) == 2 {
				if isSecretComparisonOperands(node.Args[0], node.Args[1]) {
					findings = append(findings, makeFinding(
						fset, RuleWeakCrypto, "timing_leak", pkgName, fnName, node.Pos(),
						report.SeverityError,
						"non-constant-time bytes.Equal comparison on secret/HMAC/digest leaks timing side-channel",
						"use `subtle.ConstantTimeCompare(a, b) == 1` or `hmac.Equal(a, b)`",
					))
				}
			}

		case *ast.BinaryExpr:
			// 4. == or != on secret/HMAC/digest/token (excluding empty string / nil checks).
			if node.Op == token.EQL || node.Op == token.NEQ {
				if isSecretComparisonOperands(node.X, node.Y) {
					findings = append(findings, makeFinding(
						fset, RuleWeakCrypto, "timing_leak", pkgName, fnName, node.Pos(),
						report.SeverityError,
						"non-constant-time string/value comparison (`==`/`!=`) on secret/HMAC/digest leaks timing side-channel",
						"use `subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1` or `hmac.Equal`",
					))
				}
			}

		case *ast.CompositeLit:
			if im.hasPath["crypto/tls"] && isTLSConfigType(node.Type, im) {
				if pos, ok := findInsecureSkipVerifyTrue(node); ok {
					findings = append(findings, makeFinding(
						fset, RuleWeakCrypto, "tls_insecure_skip_verify", pkgName, fnName, pos,
						report.SeverityError,
						"tls.Config sets InsecureSkipVerify: true, disabling TLS certificate verification and enabling MITM attacks",
						"remove `InsecureSkipVerify: true` and configure a proper `RootCAs` pool",
					))
				}
			}

		case *ast.AssignStmt:
			if im.hasPath["crypto/tls"] && len(node.Lhs) == 1 && len(node.Rhs) == 1 {
				if sel, ok := node.Lhs[0].(*ast.SelectorExpr); ok && sel.Sel.Name == "InsecureSkipVerify" {
					if id, ok := node.Rhs[0].(*ast.Ident); ok && id.Name == "true" {
						findings = append(findings, makeFinding(
							fset, RuleWeakCrypto, "tls_insecure_skip_verify", pkgName, fnName, node.Pos(),
							report.SeverityError,
							"setting InsecureSkipVerify = true disables TLS certificate verification and enables MITM attacks",
							"remove `InsecureSkipVerify = true` and verify peer certificates",
						))
					}
				}
			}
		}
		return true
	})

	return findings
}

func checkFileLevelWeakCrypto(fset *token.FileSet, pkgName string, f *ast.File, im importMap) []report.Finding {
	if !im.hasPath["crypto/tls"] {
		return nil
	}
	var findings []report.Finding
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.VAR {
			continue
		}
		ast.Inspect(gd, func(n ast.Node) bool {
			cl, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			if isTLSConfigType(cl.Type, im) {
				if pos, found := findInsecureSkipVerifyTrue(cl); found {
					findings = append(findings, makeFinding(
						fset, RuleWeakCrypto, "tls_insecure_skip_verify", pkgName, "<pkg-init>", pos,
						report.SeverityError,
						"package-level tls.Config sets InsecureSkipVerify: true, disabling TLS certificate verification",
						"remove `InsecureSkipVerify: true` and configure a proper `RootCAs` pool",
					))
				}
			}
			return true
		})
	}
	return findings
}

// SYUBIL015: Network / HTTP DoS Traps Prover.
// Detects:
//   - http.DefaultClient or http.Get/Post/PostForm/Head (zero timeout -> goroutine/FD exhaustion)
//   - &http.Client{} / http.Client{} without Timeout set
//   - &http.Server{} / http.Server{} without ReadHeaderTimeout set (Slowloris DoS)
func checkHTTPDoS(fset *token.FileSet, pkgName, fnName string, fd *ast.FuncDecl, im importMap) []report.Finding {
	if !im.hasPath["net/http"] {
		return nil
	}

	var findings []report.Finding
	timeoutAssigned := make(map[string]bool)
	readHeaderAssigned := make(map[string]bool)

	// Pass 1: find post-construction field assignments (c.Timeout = ..., srv.ReadHeaderTimeout = ...).
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok || len(as.Lhs) != 1 {
			return true
		}
		sel, ok := as.Lhs[0].(*ast.SelectorExpr)
		if !ok {
			return true
		}
		base := exprIdentName(sel.X)
		if base == "" {
			return true
		}
		switch sel.Sel.Name {
		case "Timeout":
			timeoutAssigned[base] = true
		case "ReadHeaderTimeout":
			readHeaderAssigned[base] = true
		}
		return true
	})

	// Track which CompositeLit belongs to which assigned variable.
	litOwner := make(map[*ast.CompositeLit]string)
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
			return true
		}
		name := exprIdentName(as.Lhs[0])
		if name == "" {
			return true
		}
		rhs := as.Rhs[0]
		if ue, ok := rhs.(*ast.UnaryExpr); ok && ue.Op == token.AND {
			rhs = ue.X
		}
		if cl, ok := rhs.(*ast.CompositeLit); ok {
			litOwner[cl] = name
		}
		return true
	})

	// Pass 2: check http.DefaultClient, http.Get/Post/PostForm/Head, http.Client{}, http.Server{}.
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.SelectorExpr:
			if im.matchSelector(node, "net/http", "DefaultClient") {
				findings = append(findings, makeFinding(
					fset, RuleHTTPDoS, "http_default_client", pkgName, fnName, node.Pos(),
					report.SeverityWarning,
					"http.DefaultClient has no timeout and can hang indefinitely on slow/malicious peers",
					"construct a dedicated `&http.Client{Timeout: 30 * time.Second}`",
				))
			}
		case *ast.CallExpr:
			if im.matchCall(node, "net/http", "Get") ||
				im.matchCall(node, "net/http", "Post") ||
				im.matchCall(node, "net/http", "PostForm") ||
				im.matchCall(node, "net/http", "Head") {
				findings = append(findings, makeFinding(
					fset, RuleHTTPDoS, "http_default_client_call", pkgName, fnName, node.Pos(),
					report.SeverityWarning,
					"package-level net/http helper uses http.DefaultClient with no timeout",
					"use a configured `&http.Client{Timeout: ...}` with `http.NewRequestWithContext`",
				))
			}
		case *ast.CompositeLit:
			if isHTTPType(node.Type, im, "Client") {
				owner := litOwner[node]
				if !hasCompositeField(node, "Timeout") && (owner == "" || !timeoutAssigned[owner]) {
					findings = append(findings, makeFinding(
						fset, RuleHTTPDoS, "http_client_no_timeout", pkgName, fnName, node.Pos(),
						report.SeverityWarning,
						"http.Client initialized without Timeout can hang indefinitely on unresponsive peers",
						"set `Timeout: 30 * time.Second` (or an explicit bounded duration) on http.Client",
					))
				}
			}
			if isHTTPType(node.Type, im, "Server") {
				owner := litOwner[node]
				if !hasCompositeField(node, "ReadHeaderTimeout") && (owner == "" || !readHeaderAssigned[owner]) {
					findings = append(findings, makeFinding(
						fset, RuleHTTPDoS, "http_server_no_read_header_timeout", pkgName, fnName, node.Pos(),
						report.SeverityError,
						"http.Server initialized without ReadHeaderTimeout is vulnerable to Slowloris DoS",
						"set `ReadHeaderTimeout: 10 * time.Second` on http.Server",
					))
				}
			}
		}
		return true
	})

	return findings
}

func checkFileLevelHTTPDoS(fset *token.FileSet, pkgName string, f *ast.File, im importMap) []report.Finding {
	if !im.hasPath["net/http"] {
		return nil
	}
	var findings []report.Finding
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.VAR {
			continue
		}
		ast.Inspect(gd, func(n ast.Node) bool {
			cl, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			if isHTTPType(cl.Type, im, "Client") && !hasCompositeField(cl, "Timeout") {
				findings = append(findings, makeFinding(
					fset, RuleHTTPDoS, "http_client_no_timeout", pkgName, "<pkg-init>", cl.Pos(),
					report.SeverityWarning,
					"package-level http.Client initialized without Timeout can hang indefinitely",
					"set `Timeout: 30 * time.Second` on http.Client",
				))
			}
			if isHTTPType(cl.Type, im, "Server") && !hasCompositeField(cl, "ReadHeaderTimeout") {
				findings = append(findings, makeFinding(
					fset, RuleHTTPDoS, "http_server_no_read_header_timeout", pkgName, "<pkg-init>", cl.Pos(),
					report.SeverityError,
					"package-level http.Server initialized without ReadHeaderTimeout is vulnerable to Slowloris DoS",
					"set `ReadHeaderTimeout: 10 * time.Second` on http.Server",
				))
			}
			return true
		})
	}
	return findings
}

// SYUBIL016: Hardcoded Secrets & Private Keys Prover.
var (
	rePrivateKeyPEM = regexp.MustCompile(`-----BEGIN (RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----`)
	reKnownAPIKeys  = []*regexp.Regexp{
		regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
		regexp.MustCompile(`ghp_[A-Za-z0-9]{36}`),
		regexp.MustCompile(`gho_[A-Za-z0-9]{36}`),
		regexp.MustCompile(`github_pat_[A-Za-z0-9_]{22,}`),
		regexp.MustCompile(`sk_live_[A-Za-z0-9]{20,}`),
		regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`),
		regexp.MustCompile(`AIza[0-9A-Za-z\-_]{35}`),
		regexp.MustCompile(`sk-ant-[A-Za-z0-9\-_]{32,}`),
		regexp.MustCompile(`sk-[A-Za-z0-9]{32,}`),
	}
)

func checkHardcodedSecrets(fset *token.FileSet, pkgName string, f *ast.File) []report.Finding {
	var findings []report.Finding
	reportedPos := make(map[token.Pos]bool)

	checkString := func(fnName, varName, val string, pos token.Pos) {
		if reportedPos[pos] || val == "" {
			return
		}
		if rePrivateKeyPEM.MatchString(val) {
			reportedPos[pos] = true
			findings = append(findings, makeFinding(
				fset, RuleHardcodedSecret, "hardcoded_private_key", pkgName, fnName, pos,
				report.SeverityError,
				"hardcoded private key PEM material detected in source code",
				"load private keys from a secrets manager, KMS, or restricted file path via environment/config",
			))
			return
		}
		if isPlaceholderSecret(val) {
			return
		}
		for _, re := range reKnownAPIKeys {
			if re.MatchString(val) {
				reportedPos[pos] = true
				findings = append(findings, makeFinding(
					fset, RuleHardcodedSecret, "hardcoded_api_key", pkgName, fnName, pos,
					report.SeverityError,
					"hardcoded provider API key/token detected in source code",
					"revoke/rotate this credential immediately and inject it via environment variables or a secret store",
				))
				return
			}
		}
		if varName != "" && isSecretVarName(varName) && isHighEntropySecret(val) {
			reportedPos[pos] = true
			findings = append(findings, makeFinding(
				fset, RuleHardcodedSecret, "hardcoded_secret", pkgName, fnName, pos,
				report.SeverityError,
				fmt.Sprintf("hardcoded high-entropy secret assigned to %q", varName),
				"load secrets at runtime from environment variables or a secret manager rather than embedding literals",
			))
		}
	}

	inspectDecls := func(fnName string, root ast.Node) {
		ast.Inspect(root, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.ValueSpec:
				for i, valExpr := range node.Values {
					if s, ok := isStringLit(valExpr); ok {
						name := ""
						if i < len(node.Names) {
							name = node.Names[i].Name
						}
						checkString(fnName, name, s, valExpr.Pos())
					}
				}
			case *ast.AssignStmt:
				for i, rhs := range node.Rhs {
					if s, ok := isStringLit(rhs); ok {
						name := ""
						if i < len(node.Lhs) {
							name = assignTargetName(node.Lhs[i])
						}
						checkString(fnName, name, s, rhs.Pos())
					}
				}
			case *ast.KeyValueExpr:
				if s, ok := isStringLit(node.Value); ok {
					keyName := assignTargetName(node.Key)
					if keyLit, ok := isStringLit(node.Key); ok {
						keyName = keyLit
					}
					checkString(fnName, keyName, s, node.Value.Pos())
				}
			case *ast.BasicLit:
				// Catch standalone PEM headers or known provider keys even outside named assignments.
				if node.Kind == token.STRING && !reportedPos[node.Pos()] {
					if s, ok := isStringLit(node); ok {
						checkString(fnName, "", s, node.Pos())
					}
				}
			}
			return true
		})
	}

	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Body != nil {
				inspectDecls(formatFuncName(d), d.Body)
			}
		case *ast.GenDecl:
			inspectDecls("<pkg-init>", d)
		}
	}
	return findings
}

func isSecurityContextName(name string) bool {
	lower := strings.ToLower(name)
	keywords := []string{
		"token", "secret", "key", "nonce", "salt", "password", "passwd",
		"auth", "session", "csrf", "otp", "hmac", "sign", "cipher",
		"crypt", "apikey", "bearer", "cookie", "challenge", "jwt",
	}
	for _, kw := range keywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func isMathRandCall(ce *ast.CallExpr, im importMap) bool {
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	p := im.pkgPathOf(sel.X)
	if p != "math/rand" && p != "math/rand/v2" {
		return false
	}
	switch sel.Sel.Name {
	case "Int", "Intn", "IntN", "Int31", "Int31n", "Int63", "Int63n", "Int64", "Int64N",
		"Uint32", "Uint64", "UintN", "Float32", "Float64", "Read", "Perm", "Shuffle", "New", "NewSource":
		return true
	}
	return false
}

func isSecretComparisonOperands(a, b ast.Expr) bool {
	// Comparing against empty string or nil is a presence check, never a timing leak.
	if isEmptyOrNilExpr(a) || isEmptyOrNilExpr(b) {
		return false
	}
	return exprLooksLikeSecretOrMAC(a) || exprLooksLikeSecretOrMAC(b)
}

func isEmptyOrNilExpr(e ast.Expr) bool {
	if s, ok := isStringLit(e); ok && s == "" {
		return true
	}
	if id, ok := e.(*ast.Ident); ok && id.Name == "nil" {
		return true
	}
	return false
}

func exprLooksLikeSecretOrMAC(e ast.Expr) bool {
	name := ""
	switch x := e.(type) {
	case *ast.Ident:
		name = x.Name
	case *ast.SelectorExpr:
		// Ignore package-qualified enum constants like token.ADD_ASSIGN.
		if isAllUpperIdent(x.Sel.Name) {
			return false
		}
		name = x.Sel.Name
	case *ast.CallExpr:
		// e.g. string(expectedMAC) or hex.EncodeToString(mac)
		if len(x.Args) == 1 {
			return exprLooksLikeSecretOrMAC(x.Args[0])
		}
	default:
		return false
	}
	lower := strings.ToLower(name)
	for _, kw := range []string{
		"hmac", "digest", "signature", "secret", "apikey", "api_key",
		"passwd", "password", "expectedmac", "computedmac", "authtoken", "auth_token",
	} {
		if lower == kw || strings.Contains(lower, kw) {
			return true
		}
	}
	// Exact word "mac"/"sig" or camelCase/snake_case boundary (avoid "machine", "assign", "signal").
	if lower == "mac" || strings.HasSuffix(name, "MAC") || strings.HasPrefix(lower, "mac_") || strings.HasSuffix(lower, "_mac") {
		return true
	}
	if lower == "sig" || strings.HasSuffix(name, "Sig") || strings.HasPrefix(lower, "sig_") || strings.HasSuffix(lower, "_sig") {
		return true
	}
	return false
}

func isAllUpperIdent(s string) bool {
	if s == "" {
		return false
	}
	hasLetter := false
	for _, r := range s {
		if unicode.IsLower(r) {
			return false
		}
		if unicode.IsUpper(r) {
			hasLetter = true
		}
	}
	return hasLetter
}

func isTLSConfigType(t ast.Expr, im importMap) bool {
	sel, ok := t.(*ast.SelectorExpr)
	return ok && im.matchSelector(sel, "crypto/tls", "Config")
}

func findInsecureSkipVerifyTrue(cl *ast.CompositeLit) (token.Pos, bool) {
	for _, elt := range cl.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if id, ok := kv.Key.(*ast.Ident); ok && id.Name == "InsecureSkipVerify" {
			if val, ok := kv.Value.(*ast.Ident); ok && val.Name == "true" {
				return kv.Pos(), true
			}
		}
	}
	return token.NoPos, false
}

func isHTTPType(t ast.Expr, im importMap, typeName string) bool {
	sel, ok := t.(*ast.SelectorExpr)
	return ok && im.matchSelector(sel, "net/http", typeName)
}

func hasCompositeField(cl *ast.CompositeLit, fieldName string) bool {
	for _, elt := range cl.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if id, ok := kv.Key.(*ast.Ident); ok && id.Name == fieldName {
				return true
			}
		}
	}
	return false
}

func assignTargetName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return x.Sel.Name
	}
	return ""
}

func isSecretVarName(name string) bool {
	lower := strings.ToLower(name)
	for _, kw := range []string{
		"secret", "apikey", "api_key", "privatekey", "private_key",
		"password", "passwd", "authtoken", "auth_token", "accesskey",
		"access_key", "clientsecret", "client_secret", "signingkey", "signing_key",
	} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func isPlaceholderSecret(val string) bool {
	lower := strings.ToLower(val)
	if strings.Contains(lower, "://") || strings.HasPrefix(lower, "/") || strings.Contains(lower, "${") || strings.Contains(lower, "{{") {
		return true
	}
	for _, marker := range []string{
		"example", "placeholder", "changeme", "your_", "your-", "dummy",
		"fake", "test_", "test-", "sample", "xxxx", "000000", "123456",
		"replace_me", "replace-me", "todo", "<your", "not-a-secret",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func isHighEntropySecret(s string) bool {
	if len(s) < 20 || strings.ContainsAny(s, " \t\n\r") {
		return false
	}
	var hasUpper, hasLower, hasDigit, hasSymbol bool
	freq := make(map[rune]int, len(s))
	total := 0
	for _, r := range s {
		freq[r]++
		total++
		switch {
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsDigit(r):
			hasDigit = true
		default:
			hasSymbol = true
		}
	}
	classes := 0
	if hasUpper {
		classes++
	}
	if hasLower {
		classes++
	}
	if hasDigit {
		classes++
	}
	if hasSymbol {
		classes++
	}
	if classes < 2 {
		return false
	}
	entropy := 0.0
	fTotal := float64(total)
	for _, c := range freq {
		p := float64(c) / fTotal
		entropy -= p * math.Log2(p)
	}
	return entropy >= 3.5
}
