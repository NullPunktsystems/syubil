<p align="center">
  <img src="assets/syubil.svg" alt="Syubil logo" width="128" height="128" />
</p>

<h1 align="center">Syubil (슈빌)</h1>

<p align="center">
  <strong>Ultra-fast, 100% pure-Go static formal contract verifier, 33-rule security/concurrency/performance prover, Git hook/verify orchestrator, LSP server, and two-stage test runner.</strong>
</p>

<p align="center">
  Apache 2.0 &middot; Zero external dependencies &middot; <code>CGO_ENABLED=0</code> &middot; 33 Rules (<code>SYUBIL001</code>..<code>SYUBIL033</code>) &middot; Millisecond build-time proofs
</p>

---

## Overview

Syubil (`슈빌`) v0.7.0 mathematically proves Go function contracts across **all possible inputs** at build time without compiling test binaries, forking the Go compiler, or shipping C/C++ solver dependencies. It combines an IEEE-754 interval and exact-rational (`*big.Rat`) Octagon + Dual-Simplex SMT prover, 75 formally audited Go standard-library mathematical contracts, 33 static security/concurrency/performance/hygiene rules (`SYUBIL001`..`SYUBIL033`), a parallel `syubil verify` and millisecond fail-closed `syubil hook` (pre-commit/pre-push) engine, compiled binary hygiene auditing (`syubil binary-audit`), parallel native Go fuzz burst execution (`syubil fuzz --run`), an inline JSON-RPC 2.0 LSP server (`syubil lsp`), content-fingerprinted baselines with auto-ratchet (`syubil baseline`), and a two-stage `syubil test` runner.

Standard Go doc comments declare preconditions, postconditions, and safety properties:

```go
// Clamp restricts x to [lo, hi], returning lo if x is NaN or infinite.
//syubil:requires finite(lo) && finite(hi) && lo <= hi
//syubil:ensures finite(result) && result >= lo && result <= hi
//syubil:no_nan
func Clamp(x, lo, hi float64) float64 {
	if math.IsNaN(x) || math.IsInf(x, 0) {
		return lo
	}
	if x < lo {
		return lo
	}
	if x > hi {
		return hi
	}
	return x
}
```

When a proof fails, Syubil pinpoints the exact file and line and synthesizes a concrete counterexample:

```text
FAIL clamp.go:12: BuggyClamp [no_nan]: return value x may be NaN or Inf (counterexample: x = NaN)
FAIL prandtl.go:8: BadPrandtl [no_nan]: math.Sqrt(1.0 - Mach * Mach) argument may be negative or NaN (counterexample: Mach = 1.2)
FAIL div.go:5: BadDiv [no_div_zero]: float division by d may divide by zero or NaN (counterexample: d = 0)
FAIL slice.go:6: BadIndex [no_oob]: slice index s[i] may be out of bounds (counterexample: i = -1)
```

## Formal SMT Prover & Stdlib Contracts

Syubil's verification engine is 100% pure Go (`CGO_ENABLED=0`, zero external dependencies):

- **Exact-Rational Octagon + Dual-Simplex SMT (`pkg/smt`, `pkg/domain`):** Models relational linear constraints (`x - y <= c`, `a*x + b*y <= c`) using arbitrary-precision `*big.Rat` arithmetic, verified across **2,500 randomized SMT parity checks** with zero soundness discrepancies.
- **IEEE-754 Interval & Overflow Arithmetic:** Tracks `NaN`, `+Inf`, `-Inf`, signed zeros (`-0.0`, `+0.0`), subnormals, and exact signed/unsigned integer bit-widths (`int8..int64`, `uint8..uint64`).
- **75 Pre-Baked Go Stdlib Contracts (`pkg/stdcontracts`):** Covers 31 `math.*` functions plus 44 functions across `strings`, `bytes`, `slices`, `strconv`, `path/filepath`, `errors`, `fmt`, `io`, and `crypto/subtle`. Audited across **41,840 randomized and IEEE-754 boundary checks** (`NaN`, `+/-Inf`, `+/-0`, subnormals, `+/-MaxFloat64`) with **0 soundness violations**.

### Contract Directives

Syubil parses standard Go comments prefixed with `//syubil:` (or `//prove:`):

| Directive | Proves |
| :--- | :--- |
| `//syubil:requires <expr>` | Precondition assumed on entry and verified at inter-procedural call sites. |
| `//syubil:ensures <expr>` | Postcondition verified at every `return` statement (`result` or named returns). |
| `//syubil:no_nan` | No `NaN` or `+/-Inf` can be produced or returned (`math.Sqrt`, `math.Acos`, `math.Asin`, `math.Log`, `0/0`, `Inf-Inf`, `0*Inf`). |
| `//syubil:no_div_zero` | Every `/` and `%` denominator provably excludes `0` and `NaN`. |
| `//syubil:no_oob` | Every `s[i]` and `s[lo:hi]` satisfies `0 <= i < len(s)` and `0 <= lo <= hi <= len(s)`. |
| `//syubil:no_nil` | Every pointer dereference (`*p`, `p.Field`) is provably non-nil. |
| `//syubil:no_overflow` | Signed/unsigned integer arithmetic and narrowing casts cannot overflow or truncate. |
| `//syubil:no_alloc` / `//syubil:zero_alloc` | Function body avoids heap-escaping allocations (`SYUBIL011` / `SYUBIL026`). |

## Full 33-Rule Catalog (`SYUBIL001`..`SYUBIL033`)

See [docs/RULES.md](docs/RULES.md) for detailed root causes, CWE mappings, and bad/good Go examples, or run `syubil explain <RULE_ID>`.

| Rule ID | Category | Package | Detects |
| :--- | :--- | :--- | :--- |
| `SYUBIL001` | Math / Safety | `pkg/prover` | Division or modulo by zero without a provable non-zero guard |
| `SYUBIL002` | Math / Safety | `pkg/prover` | `math.Sqrt`, `math.Log`, `math.Acos`, or `math.Asin` domain violation (`NaN`) |
| `SYUBIL003` | Math / Safety | `pkg/prover` | Floating-point clamp vulnerable to IEEE-754 `NaN` bypass |
| `SYUBIL004` | Memory Safety | `pkg/prover` | Slice or array indexing out of bounds without length guard |
| `SYUBIL005` | Memory Safety | `pkg/prover` | Pointer dereference without nil check |
| `SYUBIL006` | Reliability | `pkg/bullshit` | Resource, `context.WithCancel`, `time.Ticker`, or goroutine leak |
| `SYUBIL007` | Memory Safety | `pkg/bullshit` | `unsafe.Slice` overflow or 2-index subslice backing-array aliasing on `append` |
| `SYUBIL008` | Test Hygiene | `pkg/bullshit` | Flaky wall-clock `time.Sleep` or absolute latency assertion in non-benchmark tests |
| `SYUBIL009` | Security / DoS | `pkg/bullshit` | Integer overflow in allocation size or unbounded `io.ReadAll` on untrusted stream |
| `SYUBIL010` | Panic Safety | `pkg/bullshit` | Unchecked type assertion, nil map write, or ignored writable-file `Close()` error |
| `SYUBIL011` | Performance | `pkg/bullshit` | Heap allocation inside a `//syubil:no_alloc` function |
| `SYUBIL012` | Security | `pkg/security` | Path traversal (`filepath.Join` / `os.Open`) and symlink TOCTOU races |
| `SYUBIL013` | Security | `pkg/security` | Command, SQL, and HTML/template injection via inter-procedural taint flow |
| `SYUBIL014` | Security | `pkg/security` | Weak cryptography (MD5/SHA1/RC4/DES), insecure TLS, and timing side-channels |
| `SYUBIL015` | Security / DoS | `pkg/security` | HTTP server missing timeouts, unbounded request body reads, or SSRF |
| `SYUBIL016` | Security | `pkg/security` | Hardcoded private keys, cloud credentials, API tokens, or passwords |
| `SYUBIL017` | Concurrency | `pkg/lockcheck` | Static AB-BA mutex deadlock cycle across lock acquisition graph |
| `SYUBIL018` | Concurrency | `pkg/lockcheck` | Recursive self-deadlock on non-reentrant `sync.Mutex` / `sync.RWMutex` |
| `SYUBIL019` | Concurrency | `pkg/concurrency` | Lock held across blocking I/O, network call, or channel send/receive |
| `SYUBIL020` | Concurrency | `pkg/concurrency` | `time.After` timer leak in loop, unbuffered signal channel, or `sync.Mutex` value copy |
| `SYUBIL021` | Performance | `pkg/complexity` | Accidental `O(N^2)` string concat, `regexp` in loop, hot-loop `Sprintf`/`json.Marshal`, nested linear scan |
| `SYUBIL022` | Hygiene | `pkg/hygiene` | Broken error wrapping (`%v` instead of `%w`), dropped `context.Context`, `defer` inside loop |
| `SYUBIL023` | Dead Code | `pkg/deadcode` | SMT-proved unreachable branch, tautological/contradictory guard, or dead store |
| `SYUBIL024` | Architecture | `pkg/archcheck` | Forbidden import, layer-direction violation, GUI/headless boundary leak, or import cycle |
| `SYUBIL025` | Concurrency | `pkg/racecheck` | Unsynchronized goroutine variable capture, unprotected shared field, or `WaitGroup.Add` inside goroutine |
| `SYUBIL026` | Performance | `pkg/alloccheck` | Hot-loop heap escape, un-preallocated slice growth, boxing, or `//syubil:zero_alloc` violation |
| `SYUBIL027` | Cryptography | `pkg/cryptocheck` | Weak crypto algos, `math/rand` for secrets, non-constant-time compare, PEM/AWS/GH/JWT secrets, constant GCM nonce |
| `SYUBIL028` | API Compat | `pkg/apiwatch` | Public Go API breaking change (`REMOVED_EXPORT`, `SIGNATURE_CHANGED`, `STRUCT_FIELD_REMOVED`, `INTERFACE_CHANGED`, `CONST_TYPE_CHANGED`) |
| `SYUBIL029` | SQL / DB | `pkg/sqlcheck` | Dynamic SQL query injection, unclosed `*sql.Rows`, missing `rows.Err()`, unfinalized `*sql.Tx` |
| `SYUBIL030` | Network / HTTP | `pkg/netcheck` | Default `http.Get`/`DefaultClient` (no timeout), `http.Server` missing timeouts, unbounded `ReadAll`, unclosed `resp.Body` |
| `SYUBIL031` | Supply Chain | `pkg/depcheck` | Local `replace` in `go.mod`, disallowed CGO/`unsafe`/`go:linkname`, deprecated stdlib, `go.sum` integrity |
| `SYUBIL032` | Hygiene | `pkg/lineguard` | Configurable per-file line-count limit enforcer (default 1000 lines, extensions, excludes, per-file overrides) |
| `SYUBIL033` | Security | `pkg/secretscan` | Polyglot non-AST secret scanner (PEM keys, AWS, GitHub tokens, Bearer/JWT, 64B hex keys, custom regexes) |

## CLI Command Suite

Install or build with pure Go (`CGO_ENABLED=0`):

```bash
CGO_ENABLED=0 go install github.com/NullPunktsystems/syubil/cmd/syubil@latest
```

| Command | Purpose |
| :--- | :--- |
| `syubil verify [--mode pre-commit\|verify\|full\|release]` | Parallel verification orchestrator (gitguard, lineguard, secretscan, static checks, tests, binary-audit, fuzz burst, external gates) writing `.git/syubil-stamps/<HEAD>.json` on PASS. |
| `syubil hook <pre-commit\|pre-push>` | Fast Git hooks: staged secret/lineguard/protected-path checks on pre-commit, branch policy + millisecond fail-closed stamp verification on pre-push. |
| `syubil binary-audit` | Builds configured `[[binary]]` targets to temp files, scans raw bytes for required/forbidden strings and home-path leaks, and cleans up temp binaries. |
| `syubil check ./...` | Run formal contract proofs + static rules (`--format terminal\|json\|sarif\|junit\|github`, `--baseline`, `--workers`). |
| `syubil test ./...` | Two-stage runner: static proofs + contract-guided property tests + parallel `go test -race`. |
| `syubil mutate ./...` | Pure-Go AST mutation testing engine measuring real test suite kill rate. |
| `syubil diff --base origin/main` | Git-diff scoped verification reporting only new findings on changed lines/functions. |
| `syubil fuzz [--run --fuzztime=2s] ./...` | SMT-seeded native Go `Fuzz*` test generator and bounded parallel native fuzz burst runner (`--run`). |
| `syubil fix ./...` | Safe AST autofixer (`--dry-run` / `--write`) for NaN clamps, `%w` wrapping, and hygiene fixes. |
| `syubil watch ./...` | Incremental file-watcher daemon re-verifying changed packages in milliseconds. |
| `syubil doctor` | Environment, config, toolchain, and cache health diagnostic check. |
| `syubil lsp` | Zero-dependency JSON-RPC 2.0 LSP server (`publishDiagnostics` + live `PROVED`/`FAILED` contract hover). |
| `syubil explain <RULE_ID>` | Detailed root cause, proof trace, CWE mapping, and bad/good Go snippets for `SYUBIL001`..`SYUBIL033`. |
| `syubil bench` | Deterministic benchmark regression and allocation-budget gate (Welch t-test + `max_allocs_per_op`). |
| `syubil cov` | Unified formal-proof + Go `coverprofile` assurance engine with zero-dep SVG badge generation. |
| `syubil baseline` | Content-fingerprinted `.syubil-baseline.json` manager (`--update`, `--ratchet`). |
| `syubil compat <old> <new>` | Public Go API semantic-versioning breaking-change diff (`SYUBIL028`). |
| `syubil init` | Scaffolds `syubil.toml` and `.github/workflows/syubil.yml` SARIF CI gate. |

## Configuration (`syubil.toml`)

```toml
[check]
workers = 4
format = "terminal"
exclude = ["vendor", "testdata", ".git"]
disabled_rules = []

[baseline]
file = ".syubil-baseline.json"
ratchet = true

[benchgate]
max_regression_pct = 10.0
alpha = 0.05

[[benchgate.budget]]
name = "BenchmarkHotPath"
max_allocs_per_op = 0

[arch]
forbid_replace = true
headless_packages = ["pkg/..."]
gui_imports = ["gioui.org/..."]
```

## Benchmarks

Measured on AMD Ryzen 5 7600 (Linux amd64, `CGO_ENABLED=0`, zero external dependencies):

| Workload | Result | Notes |
| :--- | :--- | :--- |
| Large multi-module repo cold scan (`15,530` functions) | **4.04 s** | Full AST + SMT + static rules |
| Warm incremental cache scan (`15,530` functions) | **224.6 ms** | **18.0x** speedup via content-hashed cache |
| `pkg/complexity` (`SYUBIL021` `CheckSources`) | **90.3 us/op** | `16.0 KB/op`, `237 allocs/op` |
| `pkg/hygiene` (`SYUBIL022` `CheckSources`) | **81.5 us/op** | `12.7 KB/op`, `229 allocs/op` |
| `pkg/cryptocheck` (`SYUBIL027` `CheckSources`) | **155.9 us/op** | `17.4 KB/op`, `243 allocs/op` |
| `pkg/apiwatch` (`SYUBIL028` `DiffSources`) | **440.6 us/op** | `139.7 KB/op`, `547 allocs/op` |
| `pkg/sqlcheck` (`SYUBIL029` `CheckSources`) | **111.1 us/op** | `11.4 KB/op`, `187 allocs/op` |
| `pkg/netcheck` (`SYUBIL030` `CheckSources`) | **75.4 us/op** | `11.7 KB/op`, `178 allocs/op` |
| `pkg/baseline` (`Filter` 100 findings) | **726.9 us/op** | `119.6 KB/op`, `532 allocs/op` |

## License

Apache License 2.0. See [LICENSE](LICENSE).
