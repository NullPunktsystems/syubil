# Syubil v0.8.0 Rule Reference (`SYUBIL001`..`SYUBIL034`)

This document describes all 34 orthogonal verification and static-analysis rules built into Syubil (`CGO_ENABLED=0`, zero external dependencies). Every rule has a single authoritative package owner with zero duplicate detections. Run `syubil explain <RULE_ID>` from the CLI for interactive terminal or JSON details, including bad/good Go snippets.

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

## 6. API Compat, SQL, Supply Chain, Line Limits, FFI, Errors, Policy, Nil-Flow & Structural Safety (`SYUBIL026`..`SYUBIL034`)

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
