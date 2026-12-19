<p align="center">
  <img src="assets/syubil.svg" alt="Syubil logo" width="128" height="128" />
</p>

<h1 align="center">Syubil (슈빌)</h1>

<p align="center">
  <strong>Ultra-fast, 100% pure-Go static formal contract verifier, security &amp; concurrency prover, and two-stage test runner.</strong>
</p>

<p align="center">
  Apache 2.0 &middot; Zero external dependencies &middot; <code>CGO_ENABLED=0</code> &middot; Millisecond build-time proofs
</p>

---

## Overview

Syubil (`슈빌`) mathematically proves Go function contracts across **all possible inputs** at build time without compiling test binaries, forking the Go compiler, or shipping C/C++ solver dependencies. It combines an IEEE-754 interval & exact-rational SMT prover, static deadlock/security/concurrency analyzers (`SYUBIL001`..`SYUBIL020`), and a two-stage `syubil test` runner with contract-guided boundary property testing and parallel `go test -race` orchestration.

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

## Contract Directives

Syubil parses standard Go comments prefixed with `//syubil:` (or the `//prove:` alias):

| Directive | Proves |
| :--- | :--- |
| `//syubil:requires <expr>` | Precondition assumed on entry and verified at inter-procedural call sites. |
| `//syubil:ensures <expr>` | Postcondition verified at every `return` statement (`result` or named returns). |
| `//syubil:no_nan` | No `NaN` or `+/-Inf` can be produced or returned (`math.Sqrt`, `math.Acos`, `math.Asin`, `math.Log`, `0/0`, `Inf-Inf`, `0*Inf`). |
| `//syubil:no_div_zero` | Every `/` and `%` denominator provably excludes `0` and `NaN`. |
| `//syubil:no_oob` | Every `s[i]` and `s[lo:hi]` satisfies `0 <= i < len(s)` and `0 <= lo <= hi <= len(s)`. |
| `//syubil:no_nil` | Every pointer dereference (`*p`, `p.Field`) is provably non-nil. |
| `//syubil:no_overflow` | Signed/unsigned integer arithmetic (`int32`/`int64`/`uint32`/`uint64` `+`, `-`, `*`, unary `-`, `++`/`--`) and narrowing casts (`int32(x)`, `uint32(x)`) cannot overflow or truncate, with exact boundary counterexamples. |
| `//syubil:no_alloc` | Function body avoids heap-escaping allocations (`SYUBIL011`). |

Supported expression primitives: `finite(x)`, `nan(x)`, `inf(x)`, `nonnil(p)`, `nil(p)`, `len(s)`, `abs(x)`, chained comparisons (`0 <= i < len(s)`), implication (`=>`), boolean operators (`&&`, `||`, `!`), and arithmetic (`+`, `-`, `*`, `/`).

## Static Rules (`SYUBIL001`..`SYUBIL022`)

| Rule ID | Category | Detects |
| :--- | :--- | :--- |
| `SYUBIL001` | Math / Safety | Division or modulo by zero without a provable non-zero guard |
| `SYUBIL002` | Math / Safety | `math.Sqrt`, `math.Log`, `math.Acos`, or `math.Asin` domain violation (`NaN`) |
| `SYUBIL003` | Math / Safety | Floating-point clamp vulnerable to IEEE-754 `NaN` bypass |
| `SYUBIL004` | Memory Safety | Slice or array indexing out of bounds without length guard |
| `SYUBIL005` | Memory Safety | Pointer dereference without nil check |
| `SYUBIL006` | Reliability | Resource, `context.WithCancel`, `time.Ticker`, or goroutine leak |
| `SYUBIL007` | Memory Safety | `unsafe.Slice` overflow or 2-index subslice backing-array aliasing on `append` |
| `SYUBIL008` | Test Hygiene | Flaky wall-clock `time.Sleep` or absolute latency assertion in non-benchmark tests |
| `SYUBIL009` | Security / DoS | Integer overflow in allocation size or unbounded `io.ReadAll` on untrusted stream |
| `SYUBIL010` | Reliability | Unchecked type assertion, nil-map write, or ignored `Close()`/`Write()` error |
| `SYUBIL011` | Performance | Heap allocation inside a function annotated with `//syubil:no_alloc` |
| `SYUBIL012` | Security | Intra- and inter-procedural path traversal (`filepath.Join` -> `os.Open`/`ReadFile` without containment) and `os.Lstat`->`Open` TOCTOU (`O_NOFOLLOW`) |
| `SYUBIL013` | Security | Intra- and inter-procedural command (`exec.Command`), SQL (`db.Query`), and `template.HTML` injection with real sanitizer recognition (`filepath.Rel`, `strconv.Atoi`/`ParseFloat`, `html.EscapeString`) |
| `SYUBIL014` | Security | Weak crypto (`math/rand` in security funcs, MD5/SHA1), `InsecureSkipVerify: true`, timing-leak `==` on secrets |
| `SYUBIL015` | Security / DoS | `http.DefaultClient` / `&http.Client{}` without `Timeout`, or `http.Server` without `ReadHeaderTimeout` |
| `SYUBIL016` | Security | Hardcoded secrets, PEM private keys, or high-entropy API keys (ignoring test placeholders) |
| `SYUBIL017` | Concurrency | Static data-race detector (unsynchronized shared field/global mutated in goroutine or across methods) |
| `SYUBIL018` | Concurrency | `wg.Add` inside `go func()`, unbuffered channel send+recv deadlock, or double `close(ch)` |
| `SYUBIL019` | Concurrency | Copy of `sync.Mutex`/`RWMutex`/`WaitGroup` by value and `defer mu.Unlock()` inside a loop |
| `SYUBIL020` | Concurrency | `time.After` inside `for { select }` loops and unclosed `sql.Rows`/`http.Response.Body`/`os.File` handles |
| `SYUBIL021` | Performance | Accidental `O(N^2)` & hot-loop traps (`s +=` string concat, `regexp.Compile`, `fmt.Sprintf`/`json.Marshal`, nested linear scan) |
| `SYUBIL022` | Hygiene | Broken `fmt.Errorf("%v", err)` wrapping (missing `%w`), dropped `context.Context`, and `defer` inside loops |

## Quick Start

Build with Go or Nix:

```bash
# Pure-Go static binary (zero CGO, zero external dependencies)
CGO_ENABLED=0 go build ./cmd/syubil

# Or via Nix devShell
nix develop --command env CGO_ENABLED=0 go build ./cmd/syubil
```

Run `syubil check` and `syubil test` on any Go project (single-module, `go.work`, or nested multi-module trees):

```bash
# Generate a starter syubil.toml (all 20 rules + [test] config)
./syubil init

# Unified parallel cached check (contracts + SMT + deadlocks + SYUBIL001..SYUBIL020)
./syubil check ./...
./syubil check --profile security --summary ./...
./syubil check --profile strict --sarif ./... > syubil.sarif
./syubil check --profile ci --junit ./... > syubil-check.xml
./syubil check --profile ci --github-actions ./...

# Two-stage test runner (Stage 1: ms static fail-fast; Stage 2: proptests + parallel go test -race)
./syubil test ./...
./syubil test --race --proptest --repeat 3 --junit-out junit.xml ./...
./syubil test --changed-only --json ./...

# Adopt incrementally on legacy repos with a deterministic baseline
./syubil baseline --out .syubil-baseline.json ./...
./syubil check --baseline .syubil-baseline.json ./...

# Auto-fix safe findings (SYUBIL003 NaN guard, SYUBIL006 defer cancel/Stop, SYUBIL009 io.LimitReader)
./syubil fix --dry-run ./...
./syubil fix --write ./...

# Low-CPU mtime watcher re-running cached checks on file save
./syubil watch --interval 250ms ./...

# Inspect any Go repo and generate/install syubil.toml + git pre-commit hook
./syubil doctor
./syubil doctor --install

# AST mutation testing (isolated temp overlay + static prover & go test kill score)
./syubil mutate ./...
./syubil mutate --static-only --min-score 80 ./pkg/prover

# Git-diff-aware PR verification gate (touched functions + transitive callers, zero legacy noise)
./syubil diff origin/main
./syubil diff --base origin/main --sarif > pr.sarif

# SMT-seeded native Go fuzz target generator and zero-dep LSP server (VS Code / Neovim / Antigravity)
./syubil fuzz --dry-run ./pkg/...
./syubil fuzz --run ./examples/aerospace
./syubil lsp

# Focused subcommands
./syubil -v ./examples/aerospace
./syubil lockcheck ./...
./syubil infer ./...
```

Example output on `examples/aerospace`:

```text
PROVED examples/aerospace/math.go:11: Clamp (8 checks)
PROVED examples/aerospace/math.go:27: SafeDiv (1 checks)
PROVED examples/aerospace/math.go:39: PrandtlGlauert (6 checks)
PROVED examples/aerospace/math.go:50: AngleFromCos (3 checks)
PROVED examples/aerospace/math.go:59: LogPressureRatio (4 checks)
PROVED examples/aerospace/math.go:65: SumStations (2 checks)
PROVED examples/aerospace/math.go:77: MeanStationRange (4 checks)
PROVED examples/aerospace/math.go:91: ReadSensor (1 checks)
PROVED 8 contracts across 1 packages in 22.05 ms
```

## Architecture

Every package is 100% pure Go with zero third-party dependencies:

- `pkg/contract`: Lexer, recursive-descent expression parser (with chained comparisons and implication), Go AST doc-comment extractor, crisp diagnostics, and `FuzzParse`.
- `pkg/domain`: Sound IEEE-754 `FloatInterval` (outward ULP rounding, `ExclZero`, `MayNaN`, `MayPosInf`, `MayNegInf`), overflow-safe `IntInterval`, arbitrary-precision signed/unsigned `BigInterval` overflow & cast checker (`int8`..`uint64`), `Nullability`, and symbolic Relational Ordering Graph (`RelGraph`).
- `pkg/smt`: Exact `Rat` + `DeltaRat` arithmetic, exact-rational Miné strong-closure Octagon DBM (`+-x +- y <= c`), and Dutertre-de Moura Dual-Simplex solver with `Push`/`Pop` scopes, model extraction, and a 2,500-system differential soundness oracle.
- `pkg/prover`: Parallel `go/parser` + `go/types` path-sensitive forward analyzer backed by `pkg/smt` for multi-variable linear invariants, IEEE-754 `NaN` branch refinement, sound loop widening, inter-procedural summaries, and concrete counterexamples.
- `pkg/lockcheck`: Static `sync.Mutex` and `sync.RWMutex` analyzer proving absence of re-entrant lock deadlocks, AB/BA cycles, conditional-defer leaks, `sync.Once.Do` lock hazards, and mismatched unlocks.
- `pkg/infer`: Parallel automatic contract inference engine (`syubil infer`) and zero-annotation hazard scanner (`SYUBIL001`..`SYUBIL005`).
- `pkg/bullshit`: High-signal static provers (`SYUBIL006`..`SYUBIL011`) catching resource/goroutine leaks, `unsafe.Slice` & 2-index subslice aliasing, flaky wall-clock test assertions, integer-overflow allocations & unbounded `io.ReadAll`, panic-prone assertions/nil maps/ignored `Close()`, and `//syubil:no_alloc` violations.
- `pkg/taint`: Fast intra-package callgraph-backed inter-procedural taint engine tracing untrusted inputs across helper calls into filesystem, command, SQL, and HTML sinks while recognizing real sanitizers (`filepath.Rel`+boundary check, `filepath.IsLocal`, `strconv.Atoi`/`ParseFloat`, `O_NOFOLLOW`, `html.EscapeString`).
- `pkg/security`: Static security provers (`SYUBIL012`..`SYUBIL016`) backed by `pkg/taint` for cross-function path traversal & injection plus weak crypto, timing leaks, HTTP DoS timeout traps, and hardcoded secrets.
- `pkg/fixer`: AST-guided safe auto-fixer generating unified diffs and `gofmt`-verified surgical edits for `SYUBIL003`, `SYUBIL006`, and `SYUBIL009`.
- `pkg/mutation`: Pure-Go AST mutation testing engine (`<`/`<=`/`>`/`>=`, `==`/`!=`, `+`/`-`, `&&`/`||`, early-return guards) running in isolated `go test -overlay` sandboxes with static contract kills and exact Mutation Kill Score %.
- `pkg/diff`: Git-diff-aware PR gate mapping changed lines to touched functions + intra-package transitive callers, filtering legacy noise, and computing touched contract coverage %.
- `pkg/stdcontracts`: 75 pre-baked sound Go stdlib mathematical contracts (`math.*`, `strings`, `bytes`, `slices`, `strconv`, `filepath`, `errors`, `fmt`, `io`, `crypto/subtle`) wired into `pkg/prover`.
- `pkg/lsp`: Zero-dependency JSON-RPC 2.0 Language Server Protocol (`syubil lsp`) publishing live diagnostics and proved contract hover cards for VS Code, Neovim, and Antigravity.
- `pkg/fuzzgen`: SMT/boundary-seeded native Go `Fuzz*(f *testing.F)` generator (`syubil fuzz`) enforcing `//syubil:requires`, `//syubil:no_nan`, `//syubil:ensures`, and panic-freedom.
- `pkg/complexity` & `pkg/hygiene`: High-signal static provers for `SYUBIL021` (accidental `O(N^2)` & hot-loop traps) and `SYUBIL022` (`%w` error wrapping, dropped `context.Context`, `defer` in loops).
- `cmd/syubil`: Standalone CLI wiring `check`, `test`, `fix`, `watch`, `doctor`, `mutate`, `diff`, `fuzz`, `lsp`, `init`, `baseline`, `prove`, `lockcheck`, and `infer`.

## Benchmarks

Measured on Linux (`amd64`, AMD Ryzen 5 7600 6-Core Processor, `GOMAXPROCS=2`):

| Benchmark | Result | Scope |
| :--- | :--- | :--- |
| `BenchmarkProveSuite` (`pkg/prover`) | **0.37 ms/op** | Full parse, type-check, and proof of 5 aerospace functions |
| `BenchmarkOctagonCheck` (`pkg/smt`) | **1.39 us/op** | Strong-closure Octagon DBM feasibility and model extraction |
| `BenchmarkSimplexCheck` (`pkg/smt`) | **3.08 us/op** | Dual-Simplex multi-variable linear inequality proof |
| `BenchmarkLockCheck` (`pkg/lockcheck`) | **0.49 ms/op** | Inter-procedural re-entrant lock, cycle, and leak analysis |
| `BenchmarkInferSample` (`pkg/infer`) | **0.15 ms/op** | Automatic contract inference and hazard detection |
| `BenchmarkBullshitCheck` (`pkg/bullshit`) | **8.99 us/op** | Static provers (`SYUBIL006`..`SYUBIL011`) |
| `BenchmarkSecurityCheck` / `ConcurrencyCheck` | **15-18 us/op** | Static security (`SYUBIL012`..`016`) and concurrency (`SYUBIL017`..`020`) provers |
| `BenchmarkGenerateBoundaryVectors` (`pkg/testengine`) | **4.80 us/op** | Contract-guided adversarial boundary vector synthesis |
| `BenchmarkCacheHit` (`pkg/cache`) | **271 ns/op** | Content-addressed incremental cache lookup (`0 B/op`, `0 allocs/op`) |
| 5-Repo Stress Test (`syubil check --workers 4`, 371 pkgs / 15,530 funcs, all 20 rules) | **4.04 s cold / 225 ms warm** | **18.0x** warm speedup across CGo, GUI, CAD, EDA, and multi-module repos with **0 crashes** |

## License

Copyright 2026 Nullpunkt Systems. Licensed under the [Apache License, Version 2.0](LICENSE).
