<p align="center">
  <img src="assets/syubil.svg" alt="Syubil logo" width="128" height="128" />
</p>

<h1 align="center">Syubil (슈빌)</h1>

<p align="center">
  <strong>Ultra-fast, 100% pure-Go static formal contract verifier, deadlock prover, and automatic contract inference engine.</strong>
</p>

<p align="center">
  Apache 2.0 &middot; Zero external dependencies &middot; <code>CGO_ENABLED=0</code> &middot; Millisecond build-time proofs
</p>

---

## Overview

Syubil (`슈빌`) mathematically proves Go function contracts across **all possible inputs** at build time without compiling test binaries, forking the Go compiler, or shipping C/C++ solver dependencies.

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

Supported expression primitives: `finite(x)`, `nan(x)`, `inf(x)`, `nonnil(p)`, `nil(p)`, `len(s)`, `abs(x)`, chained comparisons (`0 <= i < len(s)`), implication (`=>`), boolean operators (`&&`, `||`, `!`), and arithmetic (`+`, `-`, `*`, `/`).

## Quick Start

Build with Go or Nix:

```bash
# Pure-Go static binary (zero CGO, zero external dependencies)
CGO_ENABLED=0 go build ./cmd/syubil

# Or via Nix devShell
nix develop --command env CGO_ENABLED=0 go build ./cmd/syubil
```

Run Syubil on any Go project (single-module, `go.work`, or nested multi-module trees):

```bash
# Generate a starter syubil.toml configuration file
./syubil init

# Unified parallel cached check (contracts + SMT + deadlocks + hazards + leaks/overflows)
./syubil check ./...
./syubil check --profile strict --sarif ./... > syubil.sarif
./syubil check --profile ci --github-actions ./...

# Adopt incrementally on legacy repos with a deterministic baseline
./syubil baseline --out .syubil-baseline.json ./...
./syubil check --baseline .syubil-baseline.json ./...

# Focused subcommands
./syubil -v ./examples/aerospace
./syubil lockcheck ./...
./syubil infer ./...
```

Example output on `examples/aerospace`:

```text
PROVED examples/aerospace/math.go:11: Clamp (8 checks)
PROVED examples/aerospace/math.go:28: SafeDiv (3 checks)
PROVED examples/aerospace/math.go:40: PrandtlGlauert (6 checks)
PROVED examples/aerospace/math.go:51: AngleFromCos (3 checks)
PROVED examples/aerospace/math.go:60: LogPressureRatio (4 checks)
PROVED examples/aerospace/math.go:66: SumStations (1 checks)
PROVED examples/aerospace/math.go:78: MeanStationRange (3 checks)
PROVED examples/aerospace/math.go:92: ReadSensor (1 checks)
PROVED 8 contracts across 1 packages in 16.04 ms
```

## Architecture

Every package is 100% pure Go with zero third-party dependencies:

- `pkg/contract`: Lexer, recursive-descent expression parser (with chained comparisons and implication), Go AST doc-comment extractor, crisp diagnostics, and `FuzzParse`.
- `pkg/domain`: Conservative IEEE-754 `FloatInterval` (`[Min, Max]`, `ExclZero`, `MayNaN`, `MayPosInf`, `MayNegInf`), overflow-safe `IntInterval`, `Nullability`, and symbolic Relational Ordering Graph (`RelGraph`) for proving symbolic invariants like `lo <= hi => lo <= result <= hi` and `0 <= i < len(s)`.
- `pkg/prover`: Parallel `go/parser` + `go/types` path-sensitive forward analyzer backed by `pkg/smt` for multi-variable linear arithmetic (`x + y <= max`, `offset + n <= len(buf)`, `lerp in [a, b]`), IEEE-754 branch refinement, counted `for`/`range` loop-bound proofs, inter-procedural summaries, and concrete counterexample synthesis.
- `pkg/smt`: Exact rational arithmetic, Miné strong-closure Octagon DBM (`+-x +- y <= c`), and Dutertre-de Moura Dual-Simplex linear inequality solver with incremental `Push`/`Pop` scopes and concrete model extraction.
- `pkg/lockcheck`: Static `sync.Mutex` and `sync.RWMutex` analyzer proving absence of intra- and inter-procedural re-entrant lock deadlocks, AB/BA lock-order cycles, leaked locks on early returns, and mismatched unlocks.
- `pkg/infer`: Parallel automatic contract inference engine (`syubil infer`) and zero-annotation hazard scanner (`SYUBIL001`..`SYUBIL005`).
- `pkg/bullshit`: High-signal static provers (`SYUBIL006`..`SYUBIL011`) catching resource/goroutine leaks, `unsafe.Slice` & 2-index subslice aliasing, flaky wall-clock test assertions, integer-overflow allocations & unbounded `io.ReadAll`, panic-prone assertions/nil maps/ignored `Close()`, and `//syubil:no_alloc` violations.
- `pkg/config`: Zero-dependency `syubil.toml` parser with profiles (`strict`, `balanced`, `fast`, `ci`), per-rule severity, `**` glob excludes, path overrides, and deterministic config hashing.
- `pkg/cache`: Thread-safe SHA-256 content-addressed incremental disk cache (`.syubil-cache`) with atomic writes (`271 ns/op`, `0 allocs/op` on warm cache hits).
- `pkg/workspace`: Universal multi-module workspace loader (`go.work`, nested `go.mod`, build tags, vendor skip, graceful CGo AST fallback).
- `pkg/report`: Terminal proof ledger with source snippets, deterministic JSON, GitHub Code Scanning SARIF 2.1.0, GitHub Actions annotations, and incremental baseline filtering.
- `cmd/syubil`: Standalone CLI wiring `check`, `init`, `baseline`, `prove`, `lockcheck`, and `infer`.

## Benchmarks

Measured on Linux (`amd64`, AMD Ryzen 5 7600 6-Core Processor, `GOMAXPROCS=2`):

| Benchmark | Result | Scope |
| :--- | :--- | :--- |
| `BenchmarkProveSuite` (`pkg/prover`) | **0.37 ms/op** | Full parse, type-check, and proof of 5 functions (`Clamp`, `SafeDiv`, `PrandtlGlauert`, `SumSlice`, `SafeDeref`) |
| `BenchmarkOctagonCheck` (`pkg/smt`) | **1.39 us/op** | Strong-closure Octagon DBM feasibility and model extraction |
| `BenchmarkSimplexCheck` (`pkg/smt`) | **3.08 us/op** | Dual-Simplex multi-variable linear inequality proof |
| `BenchmarkLockCheck` (`pkg/lockcheck`) | **0.49 ms/op** | Inter-procedural re-entrant lock, cycle, and leak analysis |
| `BenchmarkInferSample` (`pkg/infer`) | **0.15 ms/op** | Automatic contract inference and hazard detection |
| `BenchmarkBullshitCheck` (`pkg/bullshit`) | **8.99 us/op** | Static leak, aliasing, overflow, panic, and `no_alloc` provers (`SYUBIL006`..`SYUBIL011`) |
| `BenchmarkCacheHit` (`pkg/cache`) | **271 ns/op** | Content-addressed incremental cache lookup (`0 B/op`, `0 allocs/op`) |
| 5-Repo Stress Test (`syubil check`, 371 pkgs / 15,530 funcs) | **3.70 s cold / 214 ms warm** | 17.3x warm speedup across CGo, GUI, CAD, EDA, and multi-module repos with 0 crashes |

## License

Copyright 2026 Nullpunkt Systems. Licensed under the [Apache License, Version 2.0](LICENSE).
