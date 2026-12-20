# Syubil v0.10.0 Rule Reference (`SYUBIL001`..`SYUBIL040`)

This document describes all 40 orthogonal verification and static-analysis rules built into Syubil (`CGO_ENABLED=0`, zero external dependencies). Every rule has a single authoritative package owner with zero duplicate detections. Run `syubil explain <RULE_ID>` from the CLI for interactive terminal or JSON details, including bad/good Go snippets.

## 1. Formal Math & Memory Safety (`SYUBIL001`..`SYUBIL005`)

Powered by `pkg/prover`, `pkg/smt` (exact `*big.Rat` Octagon + Dual-Simplex), `pkg/domain`, and `pkg/stdcontracts` (75 Go stdlib models).

| Rule ID | CWE | What It Checks | Fix Pattern |
| :--- | :--- | :--- | :--- |
| `SYUBIL001` | CWE-369 | Integer or float division/modulo (`/`, `%`) where the denominator may be `0` or `NaN`. | Guard `if d == 0 || math.IsNaN(d)` or declare `//syubil:requires d != 0 && finite(d)`. |
| `SYUBIL002` | CWE-682 | `math.Sqrt`, `math.Log`, `math.Acos`, `math.Asin`, or `math.Pow` called with out-of-domain arguments producing `NaN`. | Clamp/guard inputs (e.g. `x >= 0` for `Sqrt`, `-1 <= x <= 1` for `Acos`/`Asin`). |
| `SYUBIL003` | CWE-682 | Floating-point clamp (`if x < lo { x = lo }`) that silently passes `NaN` through because IEEE-754 comparisons with `NaN` are false. | Add `if math.IsNaN(x) { return lo }` before clamping. |
| `SYUBIL004` | CWE-125 | Slice or array indexing `s[i]` or slicing `s[lo:hi]` without a `0 <= i < len(s)` bound. | Check `if i < 0 || i >= len(s)` or use `for i := range s`. |
| `SYUBIL005` | CWE-476 | Pointer dereference (`*p`, `p.Field`) without a non-nil check. | Check `if p == nil { return ... }` or declare `//syubil:requires nonnil(p)`. |

## 2. Reliability, Safety & Allocation Budgets (`SYUBIL006`..`SYUBIL011`)

Powered by `pkg/safety` (`SYUBIL006`..`SYUBIL010`) and `pkg/alloccheck` (`SYUBIL011`).

| Rule ID | Package | CWE | What It Detects | Fix Pattern |
| :--- | :--- | :--- | :--- | :--- |
| `SYUBIL006` | `pkg/safety` | CWE-404 | `context.WithCancel`/`WithTimeout` without `cancel()`, `time.NewTicker` without `Stop()`, or unbounded background goroutine loop. | Always `defer cancel()` / `defer ticker.Stop()` and wire cancellation channels or `sync.WaitGroup`. |
| `SYUBIL007` | `pkg/safety` | CWE-787 | `unsafe.Slice` length overflow or 2-index subslice `s[:n]` aliasing shared backing array on `append`. | Use 3-index slice `s[:n:n]` or `slices.Clip(s)` before appending. |
| `SYUBIL008` | `pkg/safety` | CWE-362 | Flaky `time.Sleep` or wall-clock latency assertions (`< 20ms`) in regular unit tests. | Use deterministic channels/sync primitives in unit tests; put latency checks in `Benchmark*`. |
| `SYUBIL009` | `pkg/safety` | CWE-770 | Integer overflow in allocation size (`make([]T, w*h)`) or unbounded `io.ReadAll` on untrusted streams. | Check bounds before multiplying and wrap readers with `io.LimitReader`. |
| `SYUBIL010` | `pkg/safety` | CWE-252 | Unchecked type assertion `v := x.(T)` or ignored error on writable file `Write`/`Close()`. | Use comma-ok `v, ok := x.(T)` and check writable file `Write`/`Close()` errors explicitly. |
| `SYUBIL011` | `pkg/alloccheck` | CWE-400 | Hot-loop heap escapes (`fmt.Sprintf`, `string([]byte)`, un-preallocated `append`, boxing) and `//syubil:no_alloc`/`//syubil:zero_alloc` contract violations. | Pre-allocate slices (`make([]T, 0, n)`), reuse buffers, and use `strconv.Append*`. |

## 3. Core Security, Crypto, Network & Secrets (`SYUBIL012`..`SYUBIL016`)

| Rule ID | Package | CWE | What It Detects | Fix Pattern |
| :--- | :--- | :--- | :--- | :--- |
| `SYUBIL012` | `pkg/security` | CWE-22 / CWE-367 | Path traversal (`filepath.Join`/`os.Open` with untrusted input) and `os.Lstat` -> `os.Open` symlink TOCTOU races. | Validate cleaned relative path stays inside root (`filepath.IsLocal`); use `O_NOFOLLOW` + `f.Stat()`. |
| `SYUBIL013` | `pkg/security` | CWE-78 / CWE-79 | Command (`exec.Command`) and unescaped HTML/template injection via interprocedural taint flow. | Pass fixed argv directly to `exec.Command` without a shell, and rely on `html/template` auto-escaping. |
| `SYUBIL014` | `pkg/cryptocheck` | CWE-327 / CWE-330 | Weak algos (`md5`/`sha1`/`rc4`/`des`), `math/rand` for tokens/keys/nonces, non-constant-time secret comparisons, `InsecureSkipVerify: true`, `< TLS 1.2`, and zero/constant GCM nonces. | Use SHA-256+, `crypto/rand`, `crypto/subtle.ConstantTimeCompare`, TLS 1.2+, and fresh random nonces per `Seal()`. |
| `SYUBIL015` | `pkg/netcheck` | CWE-400 / CWE-404 | `http.Get`/`Post`/`DefaultClient` (no timeout), `&http.Server{}` missing `ReadHeaderTimeout`/`ReadTimeout`, `http.ListenAndServe*`, unbounded `io.ReadAll(r.Body)`/`resp.Body`, and unclosed `resp.Body`. | Configure explicit `*http.Client{Timeout: ...}` and `*http.Server{ReadHeaderTimeout: ...}`, bound reads with `MaxBytesReader`/`LimitReader`, and `defer resp.Body.Close()`. |
| `SYUBIL016` | `pkg/secretscan` | CWE-798 | Polyglot credentials and secrets across Go, config, JSON, YAML, TOML, and shell files (PEM keys, AWS `AKIA*`, GitHub `ghp_`/`github_pat_`, Bearer/JWT, 64B hex keys, custom `[[secrets.rule]]` regexes). | Revoke and rotate exposed credentials immediately, remove them from tracked files, and load secrets from environment variables or a secret manager. |

## 4. Concurrency & Deadlock Provers (`SYUBIL017`..`SYUBIL020`)

Powered by `pkg/lockcheck` (repo-relative paths) and `pkg/concurrency`.

| Rule ID | Package | CWE | What It Detects | Fix Pattern |
| :--- | :--- | :--- | :--- | :--- |
| `SYUBIL017` | `pkg/lockcheck` | CWE-833 | AB-BA lock-order inversion cycle across functions/goroutines. | Enforce a strict global lock acquisition order across all call paths. |
| `SYUBIL018` | `pkg/lockcheck` | CWE-833 | Recursive self-deadlock on non-reentrant `sync.Mutex` or `sync.RWMutex`. | Extract an unlocked internal helper (`fooLocked`) and acquire the lock once at the boundary. |
| `SYUBIL019` | `pkg/concurrency` | CWE-833 | Holding a mutex across blocking I/O, network requests, or channel operations. | Copy needed state under the lock, release the mutex, then perform I/O or channel ops. |
| `SYUBIL020` | `pkg/concurrency` | CWE-400 / CWE-662 | `time.After` inside a loop (timer leak), unbuffered `signal.Notify` channel, or copying a `sync.Mutex`/`WaitGroup`/`Once` by value. | Reuse `time.NewTimer`, use a buffered channel of size 1 for signals, and pass `sync` primitives by pointer. |

## 5. Performance, Hygiene, Dead Code, Architecture & Races (`SYUBIL021`..`SYUBIL025`)

| Rule ID | Package | CWE | What It Detects | Fix Pattern |
| :--- | :--- | :--- | :--- | :--- |
| `SYUBIL021` | `pkg/complexity` | CWE-407 | Accidental `O(N^2)` string `+=` in loop, `regexp.Compile`/`MustCompile`/`MatchString` in loop, hot-loop `fmt.Sprintf`/`json.Marshal`, and `slices.Contains` or nested linear scans over same/sibling slices. | Use `strings.Builder`, hoist compiled `*regexp.Regexp`, use `strconv.Append*`/`json.NewEncoder`, and pre-index slices into `map[T]struct{}`. |
| `SYUBIL022` | `pkg/hygiene` | CWE-404 / CWE-755 | `fmt.Errorf("... %v", err)` breaking `errors.Is`/`errors.As`, calling `context.Background()`/`TODO()` when a `ctx context.Context` param already exists, and `defer` inside a `for`/`range` loop. | Use `%w`, propagate `ctx` (or `context.WithoutCancel(ctx)`), and close explicitly or extract an IIFE/helper. |
| `SYUBIL023` | `pkg/deadcode` | CWE-561 | SMT unreachable branches, tautological/contradictory guards (`uint >= 0`, `x > 10 && x < 5`), dead overwritten stores, and unreachable code after terminators. | Remove dead code or fix the broken predicate condition. |
| `SYUBIL024` | `pkg/archcheck` | CWE-1047 | Forbidden imports, layer-direction DAG violations, GUI/headless boundary leaks, import cycles, and `go.mod` `replace` directives. | Respect declarative `[arch]` layer boundaries in `syubil.toml`. |
| `SYUBIL025` | `pkg/racecheck` | CWE-362 | Unsynchronized shared variable/map/slice capture in `go func()`, unprotected struct field mutation across goroutines, and `wg.Add(1)` called inside the spawned goroutine. | Pass values as closure params, protect shared state with `sync.Mutex`/`atomic`, and call `wg.Add(1)` before `go`. |

## 6. API Compat, SQL, Supply Chain, Line Limits, FFI, Errors, Policy, Nil-Flow, Structural & Lifecycle Safety (`SYUBIL026`..`SYUBIL035`)

| Rule ID | Package | CWE | What It Detects | Fix Pattern |
| :--- | :--- | :--- | :--- | :--- |
| `SYUBIL026` | `pkg/apiwatch` | CWE-1059 | Semantic-versioning breaking changes in exported Go APIs: `REMOVED_EXPORT`, `SIGNATURE_CHANGED`, `STRUCT_FIELD_REMOVED`, `INTERFACE_CHANGED`, and `CONST_TYPE_CHANGED`. | Keep existing exports/signatures intact (use additive APIs) or bump the major module version (`vN+1`). |
| `SYUBIL027` | `pkg/sqlcheck` | CWE-89 / CWE-404 | Dynamic string concat or `fmt.Sprintf` passed to `Query`/`Exec`/`QueryRow`/`Prepare`, unclosed `*sql.Rows`, missing `rows.Err()` after `for rows.Next()`, and `*sql.Tx` without `defer tx.Rollback()`. | Use parameterized queries (`$1`/`?`), `defer rows.Close()`, check `rows.Err()`, and `defer tx.Rollback()`. |
| `SYUBIL028` | `pkg/depcheck` | CWE-829 / CWE-1104 | Local path `replace` in `go.mod`, disallowed `import "C"` / `unsafe` / `//go:linkname`, deprecated `io/ioutil` or `math/rand.Seed`, `golang.org/x/exp` drift, and `go.sum` hash integrity issues. | Pin pushed remote versions (`0` local `replace`), restrict CGO/`unsafe` to allowlisted packages, and migrate off deprecated stdlib APIs. |
| `SYUBIL029` | `pkg/lineguard` | - | Source files exceeding configured maximum line count (default 1000 lines) across configured extensions, exclusions, and per-file overrides. | Split oversized files into focused single-responsibility files below `max_lines` or configure an explicit per-file override in `syubil.toml`. |
| `SYUBIL030` | `pkg/cgocheck` | CWE-825 | Go-pointer-to-unpinned-Go-pointer passed to `C.*` calls, `C.CString`/`C.CBytes`/`C.malloc` without matching `C.free`, `runtime.Pinner.Pin` without `defer pinner.Unpin()`, and `unsafe.Pointer(uintptr(...))` conversions. | Use `C.CString`/`C.CBytes` with `defer C.free(unsafe.Pointer(...))` or pin with `runtime.Pinner` and `defer pinner.Unpin()`. |
| `SYUBIL031` | `pkg/errcheck` | CWE-252 | Ignored `error`-returning calls (bare calls or `_ = fn()`), empty `if err != nil {}` blocks, and silent failure swallowing in error-check branches. | Check returned errors explicitly, wrap with `fmt.Errorf("...: %w", err)`, or handle the failure path. |
| `SYUBIL032` | `pkg/policy` | - | Violations of project-wide hard rules declared in `syubil.rules.json`: scoped `import_rules` (`allow_only`/`forbid`), AST `forbid_calls`, regex `forbid_patterns`, `file_rules` (line/func limits, headers, exported contracts), and `layer_dag`. | Fix the offending code/file to comply with `syubil.rules.json`, or inspect the policy with `syubil policy validate`. |
| `SYUBIL033` | `pkg/nilflow` | CWE-476 | Typed-nil interface trap (`var err *MyErr = nil; return err`), dereferencing `x.Field` after `if x == nil` without exit, writing to uninitialized `var m map[K]V`, and passing literal `nil` as `context.Context`. | Return untyped `nil`, exit after `if x == nil`, allocate maps with `make(...)`, and pass `context.Background()`/`context.TODO()`. |
| `SYUBIL034` | `pkg/structcheck` | CWE-705 | Shadowed `err` variables hiding an outer returned `err`, unkeyed external struct composite literals, and hazardous range-loop slice/map mutations. | Avoid `:=` shadowing of `err`, use keyed external struct literals, and avoid mutating ranged collections. |
| `SYUBIL035` | `pkg/lifecycle` | CWE-672 | Stateful struct lifecycle defects: unguarded double-close channel panics, post-close use-after-close mutations, incomplete `Reset()` field drift, and uninitialized struct map writes. | Guard channel closes with `sync.Once`/lock, check closed state in methods, reset all fields in `Reset()`, and initialize maps in constructors. |

## 7. Zero-Special-Code General Bug & Niche Pitfall Engines (`SYUBIL036`..`SYUBIL040`)

Added in v0.10.0 to catch deep, subtle, and project-specific bugs with **zero hardcoded project rules**.

| Rule ID | Package | CWE | What It Detects | Fix Pattern |
| :--- | :--- | :--- | :--- | :--- |
| `SYUBIL036` | `pkg/deviance` | CWE-754 | Statistical deviant-behavior outliers (unlocked struct field accesses, unchecked error/nil returns, missing paired calls, unguarded arguments) and exact parameter-name argument swaps (`resize(height, width)`). | Align outlier sites with the codebase's established lock/error/nil/pairing invariant or fix swapped arguments. |
| `SYUBIL037` | `pkg/logiccheck` | CWE-570 | Identical `if`/`else` branches, duplicate conditions/switch cases, self-comparisons/assignments, contradictory booleans, copy-paste symmetry typos, impossible range/bitmask checks, `2 ^ N`/`10 ^ N` power-XOR traps, invalid shifts (`<0`/`>=64`), non-exhaustive `iota` enum switches, lost value-receiver mutations, and dead unexported struct fields. | Fix the duplicated/inverted logic, handle all enum variants (or add `default`), use pointer receivers for mutations, and remove dead fields. |
| `SYUBIL038` | `pkg/typestate` | CWE-404 | Universal resource & protocol automaton: auto-discovers any type with cleanup/paired methods (`Close`, `Release`, `Free`, `Stop`, `Cancel`, `Shutdown`, `Unlock`, `Begin`/`Commit`/`Rollback`, or custom `[typestate]` pairs) and flags early-return leaks, double-release, use-after-release, and unbalanced pairs. | Add `defer res.Close()` immediately after checking acquisition errors, remove duplicate releases, and stop using handles after close. |
| `SYUBIL039` | `pkg/pitfall` | CWE-704 | Subtle Go runtime & stdlib pitfalls: zero-len `copy`, `TrimLeft`/`TrimRight` cutset trap, `http.Error`/`Redirect` missing `return`, `os.Exit`/`log.Fatal` with active `defer`, misplaced `recover()`, non-pointer `errors.As`/`json.Unmarshal` target, non-strict `sort.Slice` (`<=`/`>=`), JSON struct tag traps, `append` backing-array aliasing, busy-spin `select` with `default`, nil-channel deadlock, invalid constant `regexp`, `fmt` verb mismatch, eager `defer` arg capture, raw nanosecond duration literals, and non-deterministic first-key map returns. | Apply the idiomatic Go fix (non-zero `make([]T, len(src))`, `TrimPrefix`/`TrimSuffix`, `return` after `http.Error`, deferred closure for `recover()`, pointer targets, strict `<` comparator, explicit `time.Millisecond`/`Second`). |
| `SYUBIL040` | `pkg/stateflow` | CWE-476 | CFG dataflow & concurrency anomalies: pointer dereference before nil check, overwritten unchecked `err`, single-iteration loops, truncating integer division cast to float (`float64(a/b)`), defer-shadowed named return `err`, ascending loop-index skip on slice shrink, lost outer-variable shadowing (`:=`), unchecked `Index()` `-1` slice/index panic, and mismatched `Lock`/`RLock` vs `Unlock`/`RUnlock`. | Move nil checks before dereferences, check errors before overwriting, cast operands before dividing, guard `idx >= 0`, match `RLock`/`RUnlock` and `Lock`/`Unlock`, and use `=` instead of `:=` when updating outer variables. |

### `SYUBIL036` — Deviant-Behavior Outlier Miner (`pkg/deviance`)
- **CWE:** `CWE-754` (Improper Check for Unusual or Exceptional Conditions)
- **Root Cause:** When a codebase locks a struct field, checks a function's error/pointer return, pairs two lifecycle methods, or guards an argument in `>= 80%` of sites (`>= 3` samples), an isolated unguarded outlier usually indicates a forgotten lock, missed error check, or race condition. Similarly, calling `fn(width, height)` with `(height, width)` almost always indicates an argument transposition bug.
- **Bad Example:**
```go
func (c *Cache) Peek(k string) int {
	return c.items[k] // unlocked outlier: 4/5 other methods lock c.mu
}
```
- **Good Example:**
```go
func (c *Cache) Peek(k string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.items[k]
}
```
- **Config (`syubil.toml`):**
```toml
[deviance]
min_samples = 3
min_confidence = 0.80
ignore_symbols = []
```

### `SYUBIL037` — Logic, Symmetry, Copy-Paste & Enum Exhaustiveness (`pkg/logiccheck`)
- **CWE:** `CWE-570` (Expression is Always False)
- **Root Cause:** Copy-paste typos, impossible bitmasks, XOR-as-exponent literals, missing `iota` enum switch cases, and accidental value-receiver mutations compile cleanly in Go while silently corrupting state or comparisons.
- **Bad Example:**
```go
func eq(a, b Point) bool {
	return a.X == b.X && a.Y == b.X // copy-paste typo
}
func (c Counter) Inc() { c.n++ } // mutation lost on value receiver
```
- **Good Example:**
```go
func eq(a, b Point) bool {
	return a.X == b.X && a.Y == b.Y
}
func (c *Counter) Inc() { c.n++ }
```
- **Config (`syubil.toml`):** Configurable under `[rules.SYUBIL037]` (`enabled`, `severity`, `exclude_paths`, `ignore_funcs`).

### `SYUBIL038` — Universal Typestate & Protocol Automaton (`pkg/typestate`)
- **CWE:** `CWE-404` (Improper Resource Shutdown or Release)
- **Root Cause:** Acquiring any resource handle or starting a protocol without releasing it on every early return leaks descriptors, locks, or memory; calling release twice or using a handle after release causes panics or corruption.
- **Bad Example:**
```go
func load(flag bool) error {
	h, err := NewHandle()
	if err != nil {
		return err
	}
	if flag {
		return nil // leaks h on early return
	}
	h.Release()
	return nil
}
```
- **Good Example:**
```go
func load(flag bool) error {
	h, err := NewHandle()
	if err != nil {
		return err
	}
	defer h.Release()
	if flag {
		return nil
	}
	return nil
}
```
- **Config (`syubil.toml` / `syubil.rules.json` v3):**
```toml
[typestate]
custom_pairs = [{ name = "arena", acquire = "PinArena", releases = ["Unpin"] }]
```

### `SYUBIL039` — Subtle Go Semantics & Niche Pitfalls (`pkg/pitfall`)
- **CWE:** `CWE-704` (Incorrect Type Conversion or Cast)
- **Root Cause:** High-impact Go idioms (copy into zero-length slice, `TrimRight(s, ".go")` cutset stripping, `http.Error` without `return`, `defer recover()`, `time.Sleep(100)` sleeping 100ns, non-pointer `errors.As`/`json.Unmarshal`, `sort.Slice` with `<=`, busy-spin `select` with `default`) compile without warnings yet fail silently or crash at runtime.
- **Bad Example:**
```go
dst := make([]byte, 0, len(src))
copy(dst, src) // copies 0 bytes
time.Sleep(100) // sleeps 100 nanoseconds, not 100ms
```
- **Good Example:**
```go
dst := make([]byte, len(src))
copy(dst, src)
time.Sleep(100 * time.Millisecond)
```
- **Config (`syubil.toml`):** Configurable under `[rules.SYUBIL039]` (`enabled`, `severity`, `exclude_paths`, `ignore_funcs`).

### `SYUBIL040` — CFG Dataflow & Concurrency Anomalies (`pkg/stateflow`)
- **CWE:** `CWE-476` (NULL Pointer Dereference)
- **Root Cause:** Dereferencing a pointer before a nil guard panics before the guard executes; slicing with an unchecked `strings.Index` `-1` panics at runtime; pairing `RLock()` with `Unlock()` triggers a fatal runtime lock error; and shadowing an outer variable with `:=` inside a branch silently discards the update.
- **Bad Example:**
```go
func beforeColon(s string) string {
	i := strings.Index(s, ":")
	return s[:i] // panics if ":" is not present (i == -1)
}
```
- **Good Example:**
```go
func beforeColon(s string) string {
	i := strings.Index(s, ":")
	if i < 0 {
		return s
	}
	return s[:i]
}
```
- **Config (`syubil.toml`):** Configurable under `[rules.SYUBIL040]` (`enabled`, `severity`, `exclude_paths`, `ignore_funcs`).
