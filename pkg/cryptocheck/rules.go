package cryptocheck

import (
	"fmt"
	"go/ast"
	"go/token"
	"regexp"
	"strconv"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

var (
	reAWSKey  = regexp.MustCompile(`^AKIA[0-9A-Z]{16}$`)
	reGHKey   = regexp.MustCompile(`^(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}$|^github_pat_[A-Za-z0-9_]{20,}$`)
	reJWT     = regexp.MustCompile(`^eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$`)
	reBearer  = regexp.MustCompile(`^Bearer\s+[A-Za-z0-9._~+/=-]{20,}$`)
	weakPkgs  = map[string]string{
		"crypto/md5":  "MD5 is cryptographically broken; use crypto/sha256 or crypto/sha512 (or blake2b).",
		"crypto/sha1": "SHA-1 is vulnerable to collision attacks; use crypto/sha256 or crypto/sha512.",
		"crypto/rc4":  "RC4 is cryptographically broken; use AES-GCM (crypto/aes + crypto/cipher) or ChaCha20-Poly1305.",
		"crypto/des":  "DES/3DES has an insecure block/key size; use AES-GCM (crypto/aes + crypto/cipher).",
	}
	weakTLSMinVersions = map[string]bool{
		"VersionSSL30": true,
		"VersionTLS10": true,
		"VersionTLS11": true,
	}
)

func checkFileCrypto(fset *token.FileSet, pkgName string, f *ast.File, imports importMap) []report.Finding {
	var out []report.Finding

	// 1. Weak crypto algorithm imports.
	for _, spec := range f.Imports {
		if spec.Path == nil {
			continue
		}
		impPath, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		if suggestion, weak := weakPkgs[impPath]; weak {
			out = append(out, makeFinding(
				fset, "weak_crypto_algo", pkgName, "", spec.Pos(), report.SeverityError,
				fmt.Sprintf("weak cryptographic package %q imported", impPath),
				suggestion,
			))
		}
	}

	// 2. Package-level declarations (hardcoded secrets & TLS configs).
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			out = append(out, checkGenDeclSecretsAndTLS(fset, pkgName, d, imports)...)
		case *ast.FuncDecl:
			if d.Body == nil {
				continue
			}
			fnName := formatFuncName(d)
			out = append(out, checkFuncCrypto(fset, pkgName, fnName, d, imports)...)
		}
	}
	return out
}

func checkGenDeclSecretsAndTLS(fset *token.FileSet, pkgName string, gd *ast.GenDecl, imports importMap) []report.Finding {
	var out []report.Finding
	ast.Inspect(gd, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BasicLit:
			if x.Kind == token.STRING {
				if kind, msg := detectHardcodedSecretLit(x); kind != "" {
					out = append(out, makeFinding(
						fset, "hardcoded_secret", pkgName, "", x.Pos(), report.SeverityError,
						msg,
						"Load secrets and private keys from environment variables, a secret manager, or encrypted runtime vaults instead of source literals.",
					))
				}
			}
		case *ast.CompositeLit:
			out = append(out, checkTLSConfigLit(fset, pkgName, "", x, imports)...)
		}
		return true
	})
	return out
}

func checkFuncCrypto(fset *token.FileSet, pkgName, fnName string, fd *ast.FuncDecl, imports importMap) []report.Finding {
	var out []report.Finding
	fnIsSec := isSecuritySensitiveName(fnName)

	// Track zero-initialized byte slices (`nonce := make([]byte, 12)` or `var nonce [12]byte`)
	// and whether they are populated via crypto/rand or io.ReadFull before Seal().
	zeroNonces := make(map[string]bool)
	populatedNonces := make(map[string]bool)

	ast.Inspect(fd.Body, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		switch x := n.(type) {
		case *ast.BasicLit:
			if x.Kind == token.STRING {
				if kind, msg := detectHardcodedSecretLit(x); kind != "" {
					out = append(out, makeFinding(
						fset, "hardcoded_secret", pkgName, fnName, x.Pos(), report.SeverityError,
						msg,
						"Load secrets and private keys from environment variables, a secret manager, or encrypted runtime vaults.",
					))
				}
			}

		case *ast.CompositeLit:
			out = append(out, checkTLSConfigLit(fset, pkgName, fnName, x, imports)...)

		case *ast.DeclStmt:
			if gd, ok := x.Decl.(*ast.GenDecl); ok && gd.Tok == token.VAR {
				for _, spec := range gd.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok || len(vs.Values) > 0 {
						continue
					}
					if isByteArrayOrSliceType(vs.Type) {
						for _, name := range vs.Names {
							zeroNonces[name.Name] = true
						}
					}
				}
			}

		case *ast.AssignStmt:
			for i, lhs := range x.Lhs {
				lhsName := identName(lhs)
				if i < len(x.Rhs) {
					rhs := x.Rhs[i]
					if isZeroMakeByteSlice(rhs) && lhsName != "" {
						zeroNonces[lhsName] = true
					}
					if isConstByteExpr(rhs) && lhsName != "" {
						zeroNonces[lhsName] = true
					}
					// Check math/rand assigned to security-sensitive variable.
					if (fnIsSec || isSecuritySensitiveName(lhsName)) && exprUsesMathRand(rhs, imports) {
						out = append(out, makeFinding(
							fset, "insecure_rand_secret", pkgName, fnName, rhs.Pos(), report.SeverityError,
							fmt.Sprintf("math/rand used for security-sensitive value %q", lhsName),
							"Use crypto/rand (rand.Read or rand.Int) for secrets, tokens, keys, salts, and nonces.",
						))
					}
				}
			}

		case *ast.CallExpr:
			// Track nonce population via rand.Read(nonce) / io.ReadFull(rand.Reader, nonce).
			if imports.matchCall(x, "crypto/rand", "Read") && len(x.Args) >= 1 {
				if name := rootIdentName(x.Args[0]); name != "" {
					populatedNonces[name] = true
				}
			}
			if imports.matchCall(x, "io", "ReadFull") && len(x.Args) >= 2 {
				if name := rootIdentName(x.Args[1]); name != "" {
					populatedNonces[name] = true
				}
			}

			// Check math/rand.Read(...) inside security-sensitive function.
			if fnIsSec && isMathRandCall(x, imports) {
				out = append(out, makeFinding(
					fset, "insecure_rand_secret", pkgName, fnName, x.Pos(), report.SeverityError,
					fmt.Sprintf("math/rand called in security-sensitive function %q", fnName),
					"Use crypto/rand instead of math/rand for cryptographic tokens, keys, or nonces.",
				))
			}

			// Check bytes.Equal / strings.EqualFold on secret/token/mac/sig/hmac/digest.
			if (imports.matchCall(x, "bytes", "Equal") || imports.matchCall(x, "strings", "EqualFold")) && len(x.Args) == 2 {
				if !isEmptyOrNilExpr(x.Args[0]) && !isEmptyOrNilExpr(x.Args[1]) &&
					(exprHasSecretCompareName(x.Args[0]) || exprHasSecretCompareName(x.Args[1])) {
					out = append(out, makeFinding(
						fset, "non_constant_time_compare", pkgName, fnName, x.Pos(), report.SeverityError,
						"non-constant-time comparison on secret/MAC/signature value leaks timing side-channel",
						"Use crypto/subtle.ConstantTimeCompare (or hmac.Equal) when comparing secrets, tokens, MACs, or digests.",
					))
				}
			}

			// Check AEAD/GCM Seal(dst, nonce, plaintext, additionalData) with zero/constant nonce.
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Seal" && len(x.Args) == 4 {
				nonceArg := x.Args[1]
				if isConstByteExpr(nonceArg) || isZeroMakeByteSlice(nonceArg) {
					out = append(out, makeFinding(
						fset, "constant_gcm_nonce", pkgName, fnName, nonceArg.Pos(), report.SeverityError,
						"constant or zero nonce passed to AEAD/GCM Seal() catastrophically breaks confidentiality and authenticity",
						"Generate a fresh random nonce via crypto/rand.Read(nonce) (or io.ReadFull(rand.Reader, nonce)) for every Seal() call.",
					))
				} else if name := rootIdentName(nonceArg); name != "" && zeroNonces[name] && !populatedNonces[name] {
					out = append(out, makeFinding(
						fset, "constant_gcm_nonce", pkgName, fnName, nonceArg.Pos(), report.SeverityError,
						fmt.Sprintf("zero-initialized or constant nonce %q passed to AEAD/GCM Seal() without crypto/rand.Read", name),
						"Populate the nonce with crypto/rand.Read(nonce) (or io.ReadFull(rand.Reader, nonce)) before calling Seal().",
					))
				}
			}

		case *ast.BinaryExpr:
			if x.Op == token.EQL || x.Op == token.NEQ {
				if !isEmptyOrNilExpr(x.X) && !isEmptyOrNilExpr(x.Y) &&
					!isLenCall(x.X) && !isLenCall(x.Y) &&
					(exprHasSecretCompareName(x.X) || exprHasSecretCompareName(x.Y)) {
					out = append(out, makeFinding(
						fset, "non_constant_time_compare", pkgName, fnName, x.Pos(), report.SeverityError,
						"non-constant-time equality check on secret/token/MAC/signature leaks timing information",
						"Use crypto/subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 instead of == / !=.",
					))
				}
			}
		}
		return true
	})

	return out
}

func checkTLSConfigLit(fset *token.FileSet, pkgName, fnName string, cl *ast.CompositeLit, imports importMap) []report.Finding {
	sel, ok := cl.Type.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Config" || imports.pkgPathOf(sel.X) != "crypto/tls" {
		return nil
	}
	var out []report.Finding
	for _, elt := range cl.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key := identName(kv.Key)
		switch key {
		case "InsecureSkipVerify":
			if identName(kv.Value) == "true" {
				out = append(out, makeFinding(
					fset, "insecure_tls_config", pkgName, fnName, kv.Pos(), report.SeverityError,
					"tls.Config sets InsecureSkipVerify: true, disabling TLS certificate verification",
					"Remove InsecureSkipVerify: true and configure proper RootCAs / ServerName verification.",
				))
			}
		case "MinVersion":
			if vsel, ok := kv.Value.(*ast.SelectorExpr); ok && imports.pkgPathOf(vsel.X) == "crypto/tls" {
				if weakTLSMinVersions[vsel.Sel.Name] {
					out = append(out, makeFinding(
						fset, "insecure_tls_config", pkgName, fnName, kv.Pos(), report.SeverityError,
						fmt.Sprintf("tls.Config sets deprecated MinVersion tls.%s (< TLS 1.2)", vsel.Sel.Name),
						"Set MinVersion to tls.VersionTLS12 or tls.VersionTLS13.",
					))
				}
			}
		}
	}
	return out
}

func detectHardcodedSecretLit(bl *ast.BasicLit) (string, string) {
	val, err := strconv.Unquote(bl.Value)
	if err != nil || len(val) < 16 {
		return "", ""
	}
	if strings.Contains(val, "-----BEGIN ") && strings.Contains(val, "PRIVATE KEY-----") {
		return "pem", "hardcoded private key PEM block detected in source literal"
	}
	trimmed := strings.TrimSpace(val)
	if reAWSKey.MatchString(trimmed) {
		return "aws", "hardcoded AWS access key ID detected in source literal"
	}
	if reGHKey.MatchString(trimmed) {
		return "github", "hardcoded GitHub personal access token detected in source literal"
	}
	if reJWT.MatchString(trimmed) {
		return "jwt", "hardcoded JWT token detected in source literal"
	}
	if reBearer.MatchString(trimmed) && !looksLikePlaceholder(trimmed) {
		return "bearer", "hardcoded Bearer authorization token detected in source literal"
	}
	return "", ""
}

func looksLikePlaceholder(s string) bool {
	low := strings.ToLower(s)
	return strings.Contains(low, "example") || strings.Contains(low, "placeholder") ||
		strings.Contains(low, "your_") || strings.Contains(low, "xxxx") || strings.Contains(low, "dummy")
}

func isSecuritySensitiveName(name string) bool {
	if name == "" {
		return false
	}
	low := strings.ToLower(name)
	for _, kw := range []string{"secret", "token", "nonce", "apikey", "api_key", "salt", "passwd", "password", "csrf", "hmac", "sessionid", "session_id", "otp"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func exprHasSecretCompareName(e ast.Expr) bool {
	name := ""
	switch x := e.(type) {
	case *ast.Ident:
		name = x.Name
	case *ast.SelectorExpr:
		name = x.Sel.Name
	default:
		return false
	}
	low := strings.ToLower(name)
	for _, kw := range []string{"secret", "token", "hmac", "digest", "signature", "apikey", "api_key", "passwd", "password"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return low == "mac" || low == "sig" || strings.HasSuffix(low, "mac") || strings.HasSuffix(low, "sig")
}

func isEmptyOrNilExpr(e ast.Expr) bool {
	if id, ok := e.(*ast.Ident); ok && id.Name == "nil" {
		return true
	}
	if bl, ok := e.(*ast.BasicLit); ok && bl.Kind == token.STRING {
		s, err := strconv.Unquote(bl.Value)
		return err == nil && s == ""
	}
	return false
}

func isLenCall(e ast.Expr) bool {
	ce, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	id, ok := ce.Fun.(*ast.Ident)
	return ok && id.Name == "len"
}

func isMathRandCall(ce *ast.CallExpr, imports importMap) bool {
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	p := imports.pkgPathOf(sel.X)
	return p == "math/rand" || p == "math/rand/v2"
}

func exprUsesMathRand(e ast.Expr, imports importMap) bool {
	hit := false
	ast.Inspect(e, func(n ast.Node) bool {
		if hit || n == nil {
			return false
		}
		if ce, ok := n.(*ast.CallExpr); ok && isMathRandCall(ce, imports) {
			hit = true
			return false
		}
		return true
	})
	return hit
}

func isByteArrayOrSliceType(e ast.Expr) bool {
	at, ok := e.(*ast.ArrayType)
	if !ok {
		return false
	}
	return identName(at.Elt) == "byte"
}

func isZeroMakeByteSlice(e ast.Expr) bool {
	ce, ok := e.(*ast.CallExpr)
	if !ok || identName(ce.Fun) != "make" || len(ce.Args) < 2 {
		return false
	}
	return isByteArrayOrSliceType(ce.Args[0])
}

func isConstByteExpr(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.CompositeLit:
		return isByteArrayOrSliceType(x.Type)
	case *ast.CallExpr:
		if isByteArrayOrSliceType(x.Fun) && len(x.Args) == 1 {
			if bl, ok := x.Args[0].(*ast.BasicLit); ok && bl.Kind == token.STRING {
				return true
			}
		}
	}
	return false
}

func identName(e ast.Expr) string {
	if id, ok := e.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func rootIdentName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SliceExpr:
		return rootIdentName(x.X)
	}
	return ""
}
