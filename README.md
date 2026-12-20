<p align="center">
  <img src="assets/syubil.svg" alt="Syubil logo" width="128" height="128" />
</p>

<h1 align="center">Syubil (슈빌)</h1>

<p align="center">
  <strong>Pure-Go static contract verifier, 34-rule orthogonal security/concurrency/FFI/policy analyzer, single-pass AST + binary stat cache engine, Git hook/verify orchestrator, LSP server, and two-stage test runner.</strong>
</p>

<p align="center">
  Apache 2.0 &middot; Zero external dependencies &middot; <code>CGO_ENABLED=0</code> &middot; 34 Orthogonal Rules (<code>SYUBIL001</code>..<code>SYUBIL034</code>) &middot; 19 CLI Commands
</p>

---

## Overview

Syubil (`슈빌`) v0.8.0 is a pure-Go (`CGO_ENABLED=0`, zero external dependencies) static verifier and verification orchestrator for Go repositories. It combines an exact-rational (`*big.Rat`) octagonal/linear SMT contract checker with 34 non-overlapping static rules (`SYUBIL001`..`SYUBIL034`), a declarative `syubil.rules.json` hard-rules policy engine, a single-pass parallel AST parser with binary `(mtime, size)` caching, and fast Git hook/verify automation. Standard Go doc comments declare function contracts checked directly from source without compiling test binaries or shipping C/C++ solvers:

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

When a contract fails, Syubil pinpoints the file and line and emits a concrete counterexample:

```text
FAIL clamp.go:12: BuggyClamp [no_nan]: return value x may be NaN or Inf (counterexample: x = NaN)
FAIL prandtl.go:8: BadPrandtl [no_nan]: math.Sqrt(1.0 - Mach * Mach) argument may be negative or NaN (counterexample: Mach = 1.2)
FAIL div.go:5: BadDiv [no_div_zero]: float division by d may divide by zero or NaN (counterexample: d = 0)
FAIL slice.go:6: BadIndex [no_oob]: slice index s[i] may be out of bounds (counterexample: i = -1)
```

## Contract Checker, Stdlib Models & Scope

Syubil's contract engine (`pkg/prover`, `pkg/smt`, `pkg/domain`, `pkg/stdcontracts`) operates directly on Go ASTs:

- **Exact-Rational Octagon + Dual-Simplex SMT (`pkg/smt`, `pkg/domain`):** Models relational linear constraints (`x - y <= c`, `a*x + b*y <= c`) using arbitrary-precision `*big.Rat` arithmetic, cross-checked across 2,500 randomized differential solver consistency tests.
- **IEEE-754 Interval & Integer Overflow Domains:** Tracks `NaN`, `+Inf`, `-Inf`, signed zeros (`-0.0`, `+0.0`), subnormals, and exact signed/unsigned integer bit-widths (`int8..int64`, `uint8..uint64`).
- **75 Go Stdlib Models (`pkg/stdcontracts`):** Models 31 `math.*` functions plus 44 functions across `strings`, `bytes`, `slices`, `strconv`, `path/filepath`, `errors`, `fmt`, `io`, and `crypto/subtle`, differentially checked across 41,840 randomized and IEEE-754 boundary inputs.
- **Intraprocedural & Bounded Interprocedural `//syubil:` Contracts:** Checks preconditions on entry and at direct call sites, postconditions on every return path, and safety annotations (`no_nan`, `no_div_zero`, `no_oob`, `no_nil`, `no_overflow`, `no_alloc`/`zero_alloc`).

### Scope & Limitations

Syubil is a practical build-time static verifier, not a mechanized theorem prover for the full Go language specification:

- **Abstract interpretation boundaries:** Complex pointer aliasing, dynamic interface dispatch, `reflect`, `unsafe` pointer arithmetic, and unbounded loops beyond widening are approximated conservatively or skipped rather than modeled completely.
- **Differential testing vs. formal soundness:** Randomized differential test suites verify solver and stdlib-model consistency on sampled inputs, not machine-checked mathematical soundness proofs.
- **Static heuristics:** Non-contract rules (`SYUBIL006`..`SYUBIL034`) are AST and dataflow analyzers tuned for high signal and low false positives; pair `syubil check` with `go test -race` and `syubil fuzz --run` for dynamic coverage.

### Contract Directives

| Directive | Checks |
| :--- | :--- |
| `//syubil:requires <expr>` | Precondition assumed on entry and checked at direct interprocedural call sites. |
| `//syubil:ensures <expr>` | Postcondition checked at every `return` statement (`result` or named returns). |
| `//syubil:no_nan` | Flags potential `NaN` or `+/-Inf` results (`math.Sqrt`, `math.Acos`, `math.Asin`, `math.Log`, `0/0`, `Inf-Inf`, `0*Inf`). |
| `//syubil:no_div_zero` | Checks that `/` and `%` denominators exclude `0` and `NaN`. |
| `//syubil:no_oob` | Checks that `s[i]` and `s[lo:hi]` satisfy `0 <= i < len(s)` and `0 <= lo <= hi <= len(s)`. |
| `//syubil:no_nil` | Checks that pointer dereferences (`*p`, `p.Field`) are non-nil. |
| `//syubil:no_overflow` | Checks signed/unsigned integer arithmetic and narrowing casts for overflow or truncation. |
| `//syubil:no_alloc` / `//syubil:zero_alloc` | Flags heap-allocating operations inside annotated functions (`SYUBIL011`). |

## Full 34-Rule Orthogonal Catalog (`SYUBIL001`..`SYUBIL034`)

Every rule has a single authoritative owner with zero duplicate detections across packages. See [docs/RULES.md](docs/RULES.md) for root causes, CWE mappings, and examples, or run `syubil explain <RULE_ID>`.

| Rule ID | Category | Package | Detects |
| :--- | :--- | :--- | :--- |
| `SYUBIL001` | Math / Safety | `pkg/prover` | Division or modulo by zero without a non-zero guard |
| `SYUBIL002` | Math / Safety | `pkg/prover` | `math.Sqrt`, `math.Log`, `math.Acos`, or `math.Asin` domain violation (`NaN`) |
| `SYUBIL003` | Math / Safety | `pkg/prover` | Floating-point clamp vulnerable to IEEE-754 `NaN` bypass |
| `SYUBIL004` | Memory Safety | `pkg/prover` | Slice or array indexing out of bounds without length guard |
| `SYUBIL005` | Memory Safety | `pkg/prover` | Pointer dereference without nil check |
| `SYUBIL006` | Reliability | `pkg/safety` | Resource, `context.WithCancel`, `time.Ticker`, or goroutine leak |
| `SYUBIL007` | Memory Safety | `pkg/safety` | `unsafe.Slice` overflow or 2-index subslice backing-array aliasing on `append` |
| `SYUBIL008` | Test Hygiene | `pkg/safety` | Flaky wall-clock `time.Sleep` or absolute latency assertion in non-benchmark tests |
| `SYUBIL009` | Security / DoS | `pkg/safety` | Integer overflow in allocation size or unbounded `io.ReadAll` on untrusted stream |
| `SYUBIL010` | Panic Safety | `pkg/safety` | Unchecked single-value type assertion or ignored writable-file `Write`/`Close()` error |
| `SYUBIL011` | Performance | `pkg/alloccheck` | Hot-loop heap escape, un-preallocated slice growth, boxing, and `//syubil:no_alloc`/`zero_alloc` |
| `SYUBIL012` | Security | `pkg/security` | Path traversal (`filepath.Join` / `os.Open`) and symlink `Lstat`->`Open` TOCTOU races |
| `SYUBIL013` | Security | `pkg/security` | Command (`exec.Command`) and HTML/template injection via interprocedural taint flow |
| `SYUBIL014` | Cryptography | `pkg/cryptocheck` | Weak crypto (`md5`/`sha1`/`rc4`/`des`), `math/rand` secrets, timing leaks, insecure TLS, constant GCM nonce |
| `SYUBIL015` | Network / HTTP | `pkg/netcheck` | Timeout-less `http.Get`/`DefaultClient`, `http.Server` missing timeouts, unbounded body read, unclosed `resp.Body` |
| `SYUBIL016` | Security | `pkg/secretscan` | Polyglot Go/config/text secret scanner (PEM keys, AWS, GitHub tokens, Bearer/JWT, 64B hex keys, custom regexes) |
| `SYUBIL017` | Concurrency | `pkg/lockcheck` | Static AB-BA mutex deadlock cycle across lock acquisition graph (repo-relative paths) |
| `SYUBIL018` | Concurrency | `pkg/lockcheck` | Recursive self-deadlock on non-reentrant `sync.Mutex` / `sync.RWMutex` |
| `SYUBIL019` | Concurrency | `pkg/concurrency` | Lock held across blocking I/O, network call, or channel send/receive |
| `SYUBIL020` | Concurrency | `pkg/concurrency` | `time.After` timer leak in loop, unbuffered signal channel, or value-copied `sync` primitives |
| `SYUBIL021` | Performance | `pkg/complexity` | Accidental `O(N^2)` string concat, `regexp` in loop, hot-loop `Sprintf`/`json.Marshal`, nested linear scan |
| `SYUBIL022` | Hygiene | `pkg/hygiene` | Broken error wrapping (`%v` instead of `%w`), dropped `context.Context`, `defer` inside loop |
| `SYUBIL023` | Dead Code | `pkg/deadcode` | SMT unreachable branch, tautological/contradictory guard, or dead store |
| `SYUBIL024` | Architecture | `pkg/archcheck` | Forbidden import, layer-direction violation, GUI/headless boundary leak, or import cycle |
| `SYUBIL025` | Concurrency | `pkg/racecheck` | Unsynchronized goroutine variable capture, unprotected shared field, or `WaitGroup.Add` inside goroutine |
| `SYUBIL026` | API Compat | `pkg/apiwatch` | Public Go API breaking change (`REMOVED_EXPORT`, `SIGNATURE_CHANGED`, `STRUCT_FIELD_REMOVED`, `INTERFACE_CHANGED`, `CONST_TYPE_CHANGED`) |
| `SYUBIL027` | SQL / DB | `pkg/sqlcheck` | Dynamic SQL query injection, unclosed `*sql.Rows`, missing `rows.Err()`, unfinalized `*sql.Tx` |
| `SYUBIL028` | Supply Chain | `pkg/depcheck` | Local `replace` in `go.mod`, disallowed CGO/`unsafe`/`go:linkname`, deprecated stdlib, `go.sum` integrity |
| `SYUBIL029` | Hygiene | `pkg/lineguard` | Configurable per-file line-count limit enforcer (default 1000 lines, extensions, excludes, per-file overrides) |
| `SYUBIL030` | CGO / FFI | `pkg/cgocheck` | Unpinned Go-pointer-to-Go-pointer in `C.*`, leaked `C.CString`/`C.CBytes`/`C.malloc`, unpinned `runtime.Pinner`, raw `unsafe.Pointer(uintptr)` |
| `SYUBIL031` | Correctness | `pkg/errcheck` | Ignored error-returning calls, empty `if err != nil {}` blocks, and silent failure swallowing |
| `SYUBIL032` | Policy | `pkg/policy` | Project-wide `syubil.rules.json` hard rules: scoped `import_rules`, AST `forbid_calls`, regex `forbid_patterns`, `file_rules`, and `layer_dag` |
| `SYUBIL033` | Nil Safety | `pkg/nilflow` | Typed-nil interface trap, dereference after `if x == nil` without exit, write to uninitialized nil map, literal `nil` `context.Context` |
| `SYUBIL034` | Correctness | `pkg/structcheck` | Shadowed `err` hiding outer return, unkeyed external struct literals, and range-loop mutation hazards |

## CLI Command Suite (19 Commands)

Install or build with pure Go (`CGO_ENABLED=0`):

```bash
CGO_ENABLED=0 go install github.com/NullPunktsystems/syubil/cmd/syubil@latest
```

| Command | Purpose |
| :--- | :--- |
| `syubil verify [--mode pre-commit\|verify\|full\|release]` | Parallel verification orchestrator (gitguard, lineguard, secretscan, policy, archcheck, static checks, tests, binary-audit, fuzz burst, external gates) writing `.git/syubil-stamps/<HEAD>.json` on PASS. |
| `syubil hook <pre-commit\|pre-push>` | Fast Git hooks: staged secret/lineguard/policy/protected-path checks on pre-commit, branch policy + millisecond fail-closed stamp verification on pre-push. |
| `syubil policy <validate\|init>` | Validates `syubil.rules.json` schema/regexes or scaffolds a starter hard-rules policy file (`SYUBIL032`). |
| `syubil binary-audit` | Builds configured `[[binary]]` targets to temp files, scans raw bytes for required/forbidden strings and home-path leaks, and cleans up temp binaries. |
| `syubil check ./...` | Run formal contract checks + 34 orthogonal static rules (`--format terminal\|json\|sarif\|junit\|github`, `--baseline`, `--workers`). |
| `syubil test ./...` | Two-stage runner: static checks + contract-guided property tests + parallel `go test -race`. |
| `syubil mutate ./...` | Pure-Go AST mutation testing engine measuring real test suite kill rate. |
| `syubil diff --base origin/main` | Git-diff scoped verification reporting only new findings on changed lines/functions. |
| `syubil fuzz [--run --fuzztime=2s] ./...` | SMT-seeded native Go `Fuzz*` test generator and bounded parallel native fuzz burst runner (`--run`). |
| `syubil fix ./...` | Safe AST autofixer (`--dry-run` / `--write`) for NaN clamps, `%w` wrapping, and hygiene fixes. |
| `syubil watch ./...` | Incremental file-watcher daemon re-verifying changed packages in milliseconds. |
| `syubil doctor` | Environment, config, toolchain, and cache health diagnostic check. |
| `syubil lsp` | Zero-dependency JSON-RPC 2.0 LSP server (`publishDiagnostics` + live `PROVED`/`FAILED` contract hover). |
| `syubil explain <RULE_ID>` | Detailed root cause, proof trace, CWE mapping, and bad/good Go snippets for `SYUBIL001`..`SYUBIL034`. |
| `syubil bench` | Deterministic benchmark regression and allocation-budget gate (Welch t-test + `max_allocs_per_op`). |
| `syubil cov` | Unified contract-check + Go `coverprofile` assurance engine with zero-dep SVG badge generation. |
| `syubil baseline` | Content-fingerprinted `.syubil-baseline.json` manager (`--update`, `--ratchet`). |
| `syubil compat <old> <new>` | Public Go API semantic-versioning breaking-change diff (`SYUBIL026`). |
| `syubil init` | Scaffolds `syubil.toml` and `.github/workflows/syubil.yml` SARIF CI gate. |

## Project-Wide Hard Rules (`syubil.rules.json`, `SYUBIL032`)

Drop a `syubil.rules.json` at your repository root (or run `syubil policy init`) to enforce project-specific import boundaries, banned AST calls, polyglot regex rules, file limits, and layer DAGs automatically across `syubil check`, `syubil verify`, and `syubil hook`:

```json
{
  "version": "1",
  "import_rules": [
    {
      "id": "facade-only-ui",
      "scope_globs": ["internal/ui/**"],
      "allow_only": ["github.com/acme/ui/facade"],
      "forbid": ["github.com/acme/ui/**"],
      "message": "UI views must import only the facade package",
      "severity": "error"
    }
  ],
  "forbid_calls": [
    {
      "id": "no-time-sleep-tests",
      "scope_globs": ["**/*_test.go"],
      "pkg": "time",
      "func": "Sleep",
      "message": "Use deterministic channels instead of time.Sleep in tests",
      "severity": "error"
    }
  ],
  "forbid_patterns": [
    {
      "id": "no-local-replace",
      "file_globs": ["go.mod"],
      "regex": "(?m)^replace\\s+",
      "message": "Local replace directives are forbidden in go.mod",
      "severity": "error"
    }
  ],
  "file_rules": [
    {
      "id": "max-go-file-lines",
      "file_globs": ["**/*.go"],
      "except_globs": ["**/*_test.go"],
      "max_lines": 1000,
      "message": "Keep Go source files at or below 1000 lines"
    }
  ],
  "layer_dag": {
    "layers": ["pkg/math", "pkg/geom", "pkg/sim", "cmd"],
    "forbid_cycles": true
  }
}
```

## Single-Pass AST Pool & Binary Stat Cache (`pkg/fastparse`, `pkg/cache`)

- **Single-Pass Parallel AST (`pkg/fastparse`):** Parses every `.go` file once across parallel workers and computes a per-file `ImportFlags` bitmask (`HasCGO`, `HasUnsafe`, `HasSQL`, `HasHTTP`, `HasCrypto`, `HasSync`, `HasMath`, `HasContracts`, `HasGoroutine`, etc.). Analyzers skip irrelevant files in ~1.5 ns with 0 allocations.
- **Compact Binary Index (`pkg/cache`):** Stores `(RelPath, MtimeUnixNano, SizeBytes, SHA256)` and cached package findings in a single atomic `.syubil-cache/index.bin` file (CRC32-checked). Warm runs `os.Stat` files in parallel and skip byte reads, SHA-256 hashing, and `go/parser` whenever `(mtime, size)` and config hash match, falling back to SHA-256 verification on any mtime change.

## Benchmarks

All numbers below are live measurements on AMD Ryzen 5 7600 (Linux amd64, `CGO_ENABLED=0`, zero external dependencies, 12 workers):

| Workload | Result | Notes |
| :--- | :--- | :--- |
| Multi-repo cold scan (5 repos, `423` packages, `16,976` functions) | **1.78 s** | Single-pass `fastparse` + `ImportFlags` across 34 rules (down from `4.04 s` for 15,530 funcs in v0.6.0) |
| Multi-repo warm cache scan (5 repos, `423` packages, `16,976` functions) | **30.0 ms** | **59.3x** faster than cold (`7.5x` faster than v0.6.0's `224.6 ms`) via binary `index.bin` + parallel stat fast-path |
| Large app repo cold -> warm (`124` packages, `5,636` functions) | **913.4 ms -> 13.7 ms** | **66.7x** warm speedup |
| Syubil self-scan cold -> warm (`51` packages, `1,735` functions) | **160.6 ms -> 4.7 ms** | **34.2x** warm speedup |
| `pkg/cache` `BenchmarkWarmCacheLookup` (`40` pkgs / `160` files) | **162 us/op** | Parallel `(mtime, size)` stat fast-path |
| `pkg/fastparse` `BenchmarkFilterFilesSkip` | **1.50 ns/op** | `0 B/op`, `0 allocs/op` |
| `pkg/fastparse` `BenchmarkParseWorkspace` (`25` pkgs / `100` files) | **1.28 ms/op** | Single-pass parallel AST + `ImportFlags` |
| `pkg/complexity` (`SYUBIL021` `CheckSources`) | **90.3 us/op** | `16.0 KB/op`, `237 allocs/op` |
| `pkg/cryptocheck` (`SYUBIL014` `CheckSources`) | **155.9 us/op** | `17.4 KB/op`, `243 allocs/op` |
| `pkg/sqlcheck` (`SYUBIL027` `CheckSources`) | **111.1 us/op** | `11.4 KB/op`, `187 allocs/op` |
| `pkg/netcheck` (`SYUBIL015` `CheckSources`) | **75.4 us/op** | `11.7 KB/op`, `178 allocs/op` |

## License

Apache License 2.0. See [LICENSE](LICENSE).
