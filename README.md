<p align="center">
  <img src="assets/syubil.svg" alt="Syubil logo" width="128" height="128" />
</p>

<h1 align="center">Syubil (슈빌)</h1>

<p align="center">
  <strong>Pure-Go static contract verifier, 40-rule orthogonal bug/security/concurrency/typestate/dataflow analyzer, zero-boilerplate inline test evaluator (<code>fasteval</code>), batched cached <code>auto-test</code> v2, rich <code>syubil.toml</code> v2 &amp; <code>syubil.rules.json</code> v3 policy ecosystem, and Git hook/verify orchestrator.</strong>
</p>

<p align="center">
  Apache 2.0 &middot; Zero external dependencies &middot; <code>CGO_ENABLED=0</code> &middot; 40 Orthogonal Rules (<code>SYUBIL001</code>..<code>SYUBIL040</code>) &middot; 22 CLI Commands &middot; 9 Profiles
</p>

---

## Overview

Syubil (`슈빌`) v0.10.0 is a pure-Go (`CGO_ENABLED=0`, zero external dependencies) static verifier, zero-boilerplate inline test evaluator, and verification orchestrator for Go repositories. It combines an exact-rational (`*big.Rat` with `noscan` `int64` fast-path) octagonal/linear SMT contract checker with 40 non-overlapping static rules (`SYUBIL001`..`SYUBIL040`), zero-annotation cross-package call-graph summary inference (`pkg/infer`), Engler-style statistical deviant-behavior mining (`SYUBIL036`), structural logic &amp; enum exhaustiveness checking (`SYUBIL037`), universal resource typestate automata (`SYUBIL038`), subtle Go semantics pitfalls (`SYUBIL039`), CFG dataflow anomalies (`SYUBIL040`), zero-compiler microsecond inline test evaluation (`pkg/fasteval`), batched cached `syubil auto-test` v2, and `syubil test-audit`. Standard Go doc comments optionally declare function contracts and inline tests checked directly from source without compiling test binaries or shipping C/C++ solvers:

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
- **Intraprocedural, Bounded Loop Unrolling & Zero-Annotation Call-Graph Inference (`pkg/infer`, `pkg/prover`, `pkg/nilflow`):** Infers bottom-up Tarjan SCC 2-pass function summaries (`NonNilReturns`, `NilOnError`, `FiniteReturns`, `ReturnBounds`, `RequiresNonNilParams`, `RequiresNonZeroParams`, `SliceLenRelations`, `MayPanic`) with zero `//syubil:` comments, unrolls standard loops 2 to 4 boundary iterations, and checks `//syubil:` contracts when present.
- **Tiered `go/types` Resolver (`pkg/typecheck`, `--typed`):** Keeps the ~34 ms warm AST fast-path untouched by default, and resolves generics (`*types.TypeParam`), type aliases, interface satisfaction, embedded promotion, and local pointer alias sets via Go stdlib `go/types` when `--typed` is enabled.

### Scope & Limitations

Syubil is a practical build-time static verifier, not a mechanized theorem prover for the full Go language specification:

- **Abstract interpretation boundaries:** Complex pointer aliasing across arbitrary heap graphs, reflection (`reflect.Value`), `unsafe` pointer arithmetic, and unbounded loop invariants beyond 2 to 4 boundary unrolls are approximated conservatively rather than modeled completely.
- **Differential testing vs. formal soundness:** Randomized differential test suites verify solver and stdlib-model consistency on sampled inputs, not machine-checked mathematical soundness proofs.
- **Static heuristics:** Non-contract rules (`SYUBIL006`..`SYUBIL040`) are AST, call-graph, and optional `go/types` analyzers tuned for high signal and low false positives; pair `syubil check` with `syubil auto-test`, `go test -race`, and `syubil fuzz --run` for dynamic coverage.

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

## Full 40-Rule Orthogonal Catalog (`SYUBIL001`..`SYUBIL040`)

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
| `SYUBIL032` | Policy | `pkg/policy` | Project-wide `syubil.rules.json` v1/v2/v3 hard rules: `extends` + built-in presets, `import_rules`, `forbid_calls`, `forbid_types`, `forbid_patterns`, `require_patterns`, `required_files`, `naming_rules`, `doc_rules`, `complexity_limits`, `struct_tag_rules`, `forbid_directives`, `file_rules`, `layer_dag`, `custom_typestates`, `custom_taint`, `must_follow`, and `forbid_ast_patterns` |
| `SYUBIL033` | Nil Safety | `pkg/nilflow` | Typed-nil interface trap, dereference after `if x == nil` without exit, inferred interprocedural nil return/param hazards, write to uninitialized nil map, literal `nil` `context.Context` |
| `SYUBIL034` | Correctness | `pkg/structcheck` | Shadowed `err` hiding outer return, unkeyed external struct literals, and range-loop mutation hazards |
| `SYUBIL035` | Lifecycle | `pkg/lifecycle` | Stateful struct double-close channel panic, post-close use-after-close mutation, incomplete `Reset()` field drift, and uninitialized struct map write hazard |
| `SYUBIL036` | Statistical / Deviance | `pkg/deviance` | Engler-style outlier mining: deviant lock protection, unchecked error/nil outliers, missing paired calls/guards, and inverted parameter-name swaps |
| `SYUBIL037` | Logic &amp; Symmetry | `pkg/logiccheck` | Identical branches, duplicate conditions/cases, self-compare/assign, copy-paste symmetry bugs, impossible bitmasks/power-XOR (`2 ^ N`), non-exhaustive `iota` switches, lost value-receiver mutations, dead struct fields |
| `SYUBIL038` | Typestate / Protocol | `pkg/typestate` | Universal resource &amp; protocol automaton (auto-discovers `Close`/`Release`/`Free`/`Stop`/`Cancel`/`Unlock`/`Begin+Commit` + custom pairs): leaks, double-close, use-after-close |
| `SYUBIL039` | Go Pitfalls | `pkg/pitfall` | 15 subtle Go traps: zero-len `copy`, `TrimLeft/Right` cutset misuse, `http.Error` missing `return`, `os.Exit` with `defer`, misplaced `recover()`, `errors.As` target, `sort.Slice` `<=`, JSON tag traps, busy-spin `select`, nil channel deadlock, bad `regexp`, `fmt` verb mismatch, raw nanosecond `time.Sleep(100)`, non-deterministic map first-key return |
| `SYUBIL040` | CFG Dataflow | `pkg/stateflow` | Use-before-nil-check, overwritten unchecked `err`, single-iteration loops, truncating int-div cast to float, defer-shadowed named return `err`, loop-index slice shrink, lost outer-var shadowing, unchecked `Index() == -1` slice panic, mismatched `Lock`/`RLock` vs `Unlock`/`RUnlock` |

## CLI Command Suite (22 Commands)

Install or build with pure Go (`CGO_ENABLED=0`):

```bash
CGO_ENABLED=0 go install github.com/NullPunktsystems/syubil/cmd/syubil@latest
```

| Command | Purpose |
| :--- | :--- |
| `syubil verify [--mode pre-commit\|verify\|full\|release]` | Parallel verification orchestrator (gitguard, lineguard, secretscan, policy, archcheck, static checks, tests, binary-audit, fuzz burst, external gates) writing `.git/syubil-stamps/<HEAD>.json` on PASS. |
| `syubil hook <pre-commit\|pre-push>` | Fast Git hooks: staged secret/lineguard/policy/protected-path checks on pre-commit, branch policy + millisecond fail-closed stamp verification on pre-push. |
| `syubil config <show\|validate\|schema\|profiles\|diff>` | Inspects effective `syubil.toml` v2 config (`extends`, 9 profiles, 14 sections, `SYUBIL_*` env, `--set`), validates with Levenshtein typo hints, or exports JSON Schema Draft 2020-12. |
| `syubil policy <validate\|check\|explain\|schema\|init>` | Validates, executes, or explains `syubil.rules.json` v1/v2/v3 policies (`extends`, `custom_typestates`, `custom_taint`, `must_follow`, `forbid_ast_patterns`, presets), exports JSON Schema, or scaffolds templates. |
| `syubil binary-audit` | Builds configured `[[binary]]` targets to temp files, scans raw bytes for required/forbidden strings and home-path leaks, and cleans up temp binaries. |
| `syubil check ./...` | Run formal contract checks + 40 orthogonal static rules (`--typed`, `--set`, `--group-by`, `--max-findings`, `--show-fixes`, `--format terminal\|json\|sarif\|junit\|github`, `--baseline`, `--workers`). |
| `syubil test ./...` | 4-stage unified pipeline: Static Checks -> FastEval Inline Specs (`--inline-only`) -> Batched Cached AutoTest v2 (`--auto-test`, `--no-manual`) -> Manual `*_test.go` + `--replace-report`. |
| `syubil auto-test [--dry-run] [--race] ./...` | Single batched multi-package `go test -overlay` SMT-branch, round-trip, algebraic, zero-value, and lifecycle test synthesizer with SHA-256 incremental result cache. |
| `syubil test-audit [--emit-directives] [--migrate --verify]` | Classifies every `Test*` in `*_test.go` (`PROVED_STATIC`, `COVERED_AUTOTEST`, `CONVERTIBLE_INLINE`, `KEEP_MANUAL`) and migrates pure unit/table/scenario tests to inline `//syubil:*` directives. |
| `syubil mutate ./...` | Pure-Go AST mutation testing engine measuring real test suite kill rate. |
| `syubil diff --base origin/main [--equiv]` | Git-diff scoped verification reporting only new findings on changed lines/functions, plus `--equiv` differential behavioral equivalence checking on changed pure functions. |
| `syubil fuzz [--run --fuzztime=2s] ./...` | SMT-seeded native Go `Fuzz*` test generator and bounded parallel native fuzz burst runner (`--run`). |
| `syubil fix ./...` | Safe AST autofixer (`--dry-run` / `--write`) for NaN clamps, `%w` wrapping, and hygiene fixes. |
| `syubil watch ./...` | Incremental file-watcher daemon re-verifying changed packages in milliseconds. |
| `syubil doctor` | Environment, config, toolchain, and cache health diagnostic check. |
| `syubil lsp` | Zero-dependency JSON-RPC 2.0 LSP server (`publishDiagnostics` + live `PROVED`/`FAILED` contract hover). |
| `syubil explain [--category CAT] <RULE_ID>` | Detailed root cause, proof trace, CWE mapping, effective `[rules.<ID>]` config params, and bad/good Go snippets for `SYUBIL001`..`SYUBIL040`. |
| `syubil bench` | Deterministic benchmark regression and allocation-budget gate (Welch t-test + `max_allocs_per_op`). |
| `syubil cov` | Unified contract-check + Go `coverprofile` assurance engine with zero-dep SVG badge generation. |
| `syubil baseline` | Content-fingerprinted `.syubil-baseline.json` manager (`--update`, `--ratchet`). |
| `syubil compat <old> <new>` | Public Go API semantic-versioning breaking-change diff (`SYUBIL026`). |
| `syubil init [--profile P] [--rules-v3] [--preset P] [--zero-test]` | Scaffolds `syubil.toml` v2 (9 profiles), `syubil.rules.json` v3, and `.github/workflows/syubil.yml` SARIF CI gate. |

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
| Syubil self-scan cold -> warm (`55` pkgs, `1,908` funcs, `40` rules) | **287.2 ms -> 5.5 ms** (`--summary`) / **12.9 ms** (`json`) | **3.05x** faster cold than v0.9.0 (877.3 ms), **52x** warm speedup (3-run median) |
| Large multi-pkg repo cold -> warm (`158` pkgs, `6,421` funcs, `40` rules) | **736.0 ms -> 10.8 ms** (`--summary`) / **11.9 ms** (`json`) | **1.40x** faster cold, **2.14x** faster warm than v0.9.0 via cached baseline &amp; Cache v2 |
| Medium repo cold -> warm (`84` pkgs, `2,737` funcs, `40` rules) | **160.7 ms -> 4.7 ms** (`--summary`) / **5.9 ms** (`json`) | **1.55x** faster cold than v0.9.0 (249.3 ms) |
| `syubil verify --skip-tests --no-stamp .` | **594.4 ms** | **3.76x** faster than v0.9.0 (2,233.6 ms); `secretscan` 10.1 ms, `static-check` 101.1 ms |
| `syubil test --inline-only` (`8` directives, `57` cases) | **4.70 ms CLI** (2.65 ms internal) | Zero `go test` compilation via `pkg/fasteval` |
| `syubil auto-test` (`10` pkgs, `305` cases, `-race`) | **1.45 s cold -> 3.2 ms warm** | Batched `go test -overlay` + SHA-256 cache (**454x** CLI warm speedup) |
| `pkg/cache` `BenchmarkWarmCacheLookup` (`40` pkgs / `160` files) | **162 us/op** | Parallel `(mtime, size)` stat fast-path |
| `pkg/fastparse` `BenchmarkFilterFilesSkip` | **1.50 ns/op** | `0 B/op`, `0 allocs/op` |
| `pkg/fastparse` `BenchmarkParseWorkspace` (`25` pkgs / `100` files) | **1.28 ms/op** | Single-pass parallel AST + `ImportFlags` |
| `pkg/complexity` (`SYUBIL021` `CheckSources`) | **90.3 us/op** | `16.0 KB/op`, `237 allocs/op` |
| `pkg/cryptocheck` (`SYUBIL014` `CheckSources`) | **155.9 us/op** | `17.4 KB/op`, `243 allocs/op` |
| `pkg/sqlcheck` (`SYUBIL027` `CheckSources`) | **111.1 us/op** | `11.4 KB/op`, `187 allocs/op` |
| `pkg/netcheck` (`SYUBIL015` `CheckSources`) | **75.4 us/op** | `11.7 KB/op`, `178 allocs/op` |

## License

Apache License 2.0. See [LICENSE](LICENSE).
