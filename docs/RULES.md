# Syubil v0.7.0 Rule Reference (`SYUBIL001`..`SYUBIL033`)

This document describes all 33 verification and static-analysis rules built into Syubil (`CGO_ENABLED=0`, zero external dependencies). Run `syubil explain <RULE_ID>` from the CLI for interactive terminal or JSON details, including bad/good Go snippets.

## 1. Formal Math & Memory Safety (`SYUBIL001`..`SYUBIL005`)

Powered by `pkg/prover`, `pkg/smt` (exact `*big.Rat` Octagon + Dual-Simplex), `pkg/domain`, and `pkg/stdcontracts` (75 audited Go stdlib contracts).

| Rule ID | CWE | What It Proves / Detects | Fix Pattern |
| :--- | :--- | :--- | :--- |
| `SYUBIL001` | CWE-369 | Integer or float division/modulo (`/`, `%`) where the denominator may be `0` or `NaN`. | Guard `if d == 0 || math.IsNaN(d)` or declare `//syubil:requires d != 0 && finite(d)`. |
| `SYUBIL002` | CWE-682 | `math.Sqrt`, `math.Log`, `math.Acos`, `math.Asin`, or `math.Pow` called with out-of-domain arguments producing `NaN`. | Clamp/guard inputs (e.g. `x >= 0` for `Sqrt`, `-1 <= x <= 1` for `Acos`/`Asin`). |
| `SYUBIL003` | CWE-682 | Floating-point clamp (`if x < lo { x = lo }`) that silently passes `NaN` through because IEEE-754 comparisons with `NaN` are false. | Add `if math.IsNaN(x) { return lo }` before clamping. |
| `SYUBIL004` | CWE-125 | Slice or array indexing `s[i]` or slicing `s[lo:hi]` without a provable `0 <= i < len(s)` bound. | Check `if i < 0 || i >= len(s)` or use `for i := range s`. |
| `SYUBIL005` | CWE-476 | Pointer dereference (`*p`, `p.Field`) without a provable non-nil check. | Check `if p == nil { return ... }` or declare `//syubil:requires nonnil(p)`. |

## 2. Reliability, Leaks & Panic Safety (`SYUBIL006`..`SYUBIL011`)

Powered by `pkg/bullshit`.

| Rule ID | CWE | What It Detects | Fix Pattern |
| :--- | :--- | :--- | :--- |
| `SYUBIL006` | CWE-404 | `context.WithCancel`/`WithTimeout` without `cancel()`, `time.NewTicker` without `Stop()`, or unbounded background goroutine loop. | Always `defer cancel()` / `defer ticker.Stop()` and wire cancellation channels or `sync.WaitGroup`. |
| `SYUBIL007` | CWE-787 | `unsafe.Slice` length overflow or 2-index subslice `s[:n]` aliasing shared backing array on `append`. | Use 3-index slice `s[:n:n]` or `slices.Clip(s)` before appending. |
| `SYUBIL008` | CWE-362 | Flaky `time.Sleep` or wall-clock latency assertions (`< 20ms`) in regular unit tests. | Use deterministic channels/sync primitives in unit tests; put latency checks in `Benchmark*`. |
| `SYUBIL009` | CWE-770 | Integer overflow in allocation size (`make([]T, w*h)`) or unbounded `io.ReadAll` on untrusted streams. | Check bounds before multiplying and wrap readers with `io.LimitReader`. |
| `SYUBIL010` | CWE-252 | Unchecked type assertion `v := x.(T)`, write to nil map, or ignored error on writable `f.Close()`. | Use comma-ok `v, ok := x.(T)`, initialize maps with `make`, and check `f.Close()` error. |
| `SYUBIL011` | CWE-400 | Heap-escaping allocation inside a function annotated with `//syubil:no_alloc`. | Reuse caller-supplied buffers, stack arrays, or `strconv.Append*`. |

## 3. Core Security & Taint Analysis (`SYUBIL012`..`SYUBIL016`)

Powered by `pkg/security` and `pkg/taint` (inter-procedural callgraph taint analysis).

| Rule ID | CWE | What It Detects | Fix Pattern |
| :--- | :--- | :--- | :--- |
| `SYUBIL012` | CWE-22 / CWE-367 | Path traversal (`filepath.Join`/`os.Open` with untrusted input) and `os.Lstat` -> `os.Open` symlink TOCTOU races. | Validate cleaned relative path stays inside root; use `O_NOFOLLOW` + `f.Stat()`. |
| `SYUBIL013` | CWE-78 / CWE-89 / CWE-79 | Command (`exec.Command`), SQL, or unescaped HTML injection from tainted inputs. | Pass fixed command args, use parameterized SQL placeholders, and use `html/template`. |
| `SYUBIL014` | CWE-327 / CWE-208 | Weak crypto (`md5`, `sha1`, `rc4`, `des`), weak TLS, or non-constant-time secret comparisons. | Use SHA-256+, AES-GCM/ChaCha20-Poly1305, TLS 1.2+, and `crypto/subtle.ConstantTimeCompare`. |
| `SYUBIL015` | CWE-400 / CWE-918 | HTTP servers without timeouts, unbounded body reads, or SSRF risks. | Configure `ReadHeaderTimeout`/`ReadTimeout` and `http.MaxBytesReader`. |
| `SYUBIL016` | CWE-798 | Hardcoded API keys, private keys, tokens, or credentials in source literals. | Load credentials from environment variables or encrypted runtime vaults. |

## 4. Concurrency & Deadlock Provers (`SYUBIL017`..`SYUBIL020`)

Powered by `pkg/lockcheck` and `pkg/concurrency`.

| Rule ID | CWE | What It Detects | Fix Pattern |
| :--- | :--- | :--- | :--- |
| `SYUBIL017` | CWE-833 | AB-BA lock-order inversion cycle across functions/goroutines. | Enforce a strict global lock acquisition order across all call paths. |
| `SYUBIL018` | CWE-833 | Recursive self-deadlock on non-reentrant `sync.Mutex` or `sync.RWMutex`. | Extract an unlocked internal helper (`fooLocked`) and acquire the lock once at the boundary. |
| `SYUBIL019` | CWE-833 | Holding a mutex across blocking I/O, network requests, or channel operations. | Copy needed state under the lock, release the mutex, then perform I/O or channel ops. |
| `SYUBIL020` | CWE-400 / CWE-662 | `time.After` inside a loop (timer leak), unbuffered `signal.Notify` channel, or copying a `sync.Mutex` by value. | Reuse `time.NewTimer`, use a buffered channel of size 1 for signals, and pass mutexes by pointer. |

## 5. Performance, Production Hygiene & Architecture (`SYUBIL021`..`SYUBIL026`)

| Rule ID | Package | CWE | What It Detects | Fix Pattern |
| :--- | :--- | :--- | :--- | :--- |
| `SYUBIL021` | `pkg/complexity` | CWE-407 | Accidental `O(N^2)` string `+=` in loop, `regexp.Compile`/`MustCompile`/`MatchString` in loop, hot-loop `fmt.Sprintf`/`json.Marshal`, and `slices.Contains` or nested linear scans over same/sibling slices. | Use `strings.Builder`, hoist compiled `*regexp.Regexp`, use `strconv.Append*`/`json.NewEncoder`, and pre-index slices into `map[T]struct{}`. |
| `SYUBIL022` | `pkg/hygiene` | CWE-404 / CWE-755 | `fmt.Errorf("... %v", err)` breaking `errors.Is`/`errors.As`, calling `context.Background()`/`TODO()` when a `ctx context.Context` param already exists, and `defer` inside a `for`/`range` loop. | Use `%w`, propagate `ctx` (or `context.WithoutCancel(ctx)`), and close explicitly or extract an IIFE/helper. |
| `SYUBIL023` | `pkg/deadcode` | CWE-561 | SMT-proved unreachable branches, tautological/contradictory guards (`uint >= 0`, `x > 10 && x < 5`), dead overwritten stores, and unreachable code after terminators. | Remove dead code or fix the broken predicate condition. |
| `SYUBIL024` | `pkg/archcheck` | CWE-1047 | Forbidden imports, layer-direction DAG violations, GUI/headless boundary leaks, import cycles, and `go.mod` `replace` directives. | Respect declarative `[arch]` layer boundaries in `syubil.toml`. |
| `SYUBIL025` | `pkg/racecheck` | CWE-362 | Unsynchronized shared variable/map/slice capture in `go func()`, unprotected struct field mutation across goroutines, and `wg.Add(1)` called inside the spawned goroutine. | Pass values as closure params, protect shared state with `sync.Mutex`/`atomic`, and call `wg.Add(1)` before `go`. |
| `SYUBIL026` | `pkg/alloccheck` | CWE-400 | Avoidable heap allocations in loops (`fmt.Sprintf`, `string([]byte)`/`[]byte(string)`, un-preallocated `make`/`append`, interface boxing) and `//syubil:zero_alloc` violations. | Preallocate slices (`make([]T, 0, n)`), use typed helpers, and avoid allocations in hot loops. |

## 6. Deep Cryptography, API Compat, SQL, Network & Supply Chain (`SYUBIL027`..`SYUBIL031`)

| Rule ID | Package | CWE | What It Detects | Fix Pattern |
| :--- | :--- | :--- | :--- | :--- |
| `SYUBIL027` | `pkg/cryptocheck` | CWE-327 / CWE-330 / CWE-798 | Weak algos (`md5`/`sha1`/`rc4`/`des`), `math/rand` for tokens/keys/nonces, non-constant-time secret comparison, hardcoded PEM/AWS/GitHub/Bearer/JWT secrets, `InsecureSkipVerify: true`, `< TLS 1.2`, and zero/constant GCM nonces. | Use `crypto/rand`, `crypto/subtle.ConstantTimeCompare`, TLS 1.2+, fresh random nonces per `Seal()`, and external secret storage. |
| `SYUBIL028` | `pkg/apiwatch` | CWE-1104 | Semantic-versioning breaking changes in exported Go APIs: `REMOVED_EXPORT`, `SIGNATURE_CHANGED`, `STRUCT_FIELD_REMOVED`, `INTERFACE_CHANGED`, and `CONST_TYPE_CHANGED`. | Keep existing exports/signatures intact (use additive APIs) or bump the major module version (`vN+1`). |
| `SYUBIL029` | `pkg/sqlcheck` | CWE-89 / CWE-404 | Dynamic string concat or `fmt.Sprintf` passed to `Query`/`Exec`/`QueryRow`/`Prepare`, unclosed `*sql.Rows`, missing `rows.Err()` after `for rows.Next()`, and `*sql.Tx` without `defer tx.Rollback()`. | Use parameterized queries (`$1`/`?`), `defer rows.Close()`, check `rows.Err()`, and `defer tx.Rollback()`. |
| `SYUBIL030` | `pkg/netcheck` | CWE-400 / CWE-404 | `http.Get`/`Post`/`DefaultClient` (infinite timeout), `&http.Server{}` missing `ReadHeaderTimeout`/`ReadTimeout`, `http.ListenAndServe*`, unbounded `io.ReadAll(r.Body)`/`resp.Body`, and missing `resp.Body.Close()`. | Configure explicit `*http.Client{Timeout: ...}` and `*http.Server{ReadHeaderTimeout: ...}`, bound reads with `MaxBytesReader`/`LimitReader`, and `defer resp.Body.Close()`. |
| `SYUBIL031` | `pkg/depcheck` | CWE-829 / CWE-1104 | Local path `replace` in `go.mod`, disallowed `import "C"` / `unsafe` / `//go:linkname`, deprecated `io/ioutil` or `math/rand.Seed`, `golang.org/x/exp` drift, and `go.sum` hash integrity issues. | Pin pushed remote versions (`0` local `replace`), restrict CGO/`unsafe` to allowlisted packages, and migrate off deprecated stdlib APIs. |
| `SYUBIL032` | `pkg/lineguard` | - | Source files exceeding configured maximum line count (default 1000 lines) across configured extensions, exclusions, and per-file overrides. | Split oversized files into focused single-responsibility files below `max_lines` or configure an explicit per-file override in `syubil.toml`. |
| `SYUBIL033` | `pkg/secretscan` | CWE-798 | Polyglot non-AST credentials and secrets across text, config, JSON, YAML, TOML, shell, and Go files (PEM keys, AWS `AKIA*`, GitHub `ghp_`/`github_pat_`, Bearer/JWT, 64B hex keys, custom `[[secrets.rule]]` regexes). | Revoke and rotate exposed credentials immediately, remove them from tracked files, and load secrets from environment variables or a secret manager. |
