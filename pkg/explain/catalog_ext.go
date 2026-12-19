package explain

func init() {
	registerExtCatalog()
}

func registerExtCatalog() {
	register(RuleDoc{
		ID:              "SYUBIL014",
		Title:           "Weak Cryptography or Timing-Attack Comparison",
		Category:        "security",
		DefaultSeverity: "error",
		CWE:             "CWE-327",
		Summary:         "Use of broken primitives (MD5, SHA-1, DES, RC4, math/rand for secrets, InsecureSkipVerify) or non-constant-time secret comparison.",
		RootCause:       "MD5/SHA-1 are collision-broken, `math/rand` is predictable, disabling TLS verification enables MITM, and `==` / `bytes.Equal` on MACs/tokens leaks bytes via timing.",
		ProofTrace:      "Security AST analyzer matched weak crypto imports/calls, `tls.Config{InsecureSkipVerify: true}`, or secret-named variables compared without `crypto/subtle.ConstantTimeCompare`.",
		BadExample: `func VerifyToken(got, want []byte) bool {
	return bytes.Equal(got, want)
}`,
		GoodExample: `func VerifyToken(got, want []byte) bool {
	return subtle.ConstantTimeCompare(got, want) == 1
}`,
		MinimalFix: "Use SHA-256/SHA-3, `crypto/rand`, verified TLS, and `subtle.ConstantTimeCompare(a, b) == 1` for secret comparisons.",
	})

	register(RuleDoc{
		ID:              "SYUBIL015",
		Title:           "Network or HTTP DoS Trap (Missing Timeouts)",
		Category:        "security",
		DefaultSeverity: "warning",
		CWE:             "CWE-400",
		Summary:         "`http.Server` or `http.Client` constructed without timeouts, or `http.ListenAndServe` used directly in production code.",
		RootCause:       "Go's default HTTP client and `http.ListenAndServe` have zero timeouts, allowing slowloris clients or stalled upstreams to exhaust goroutines and file descriptors.",
		ProofTrace:      "Security analyzer inspected `&http.Server{}` / `&http.Client{}` composite literals and `http.ListenAndServe` calls and found missing `ReadHeaderTimeout` / `Timeout` fields.",
		BadExample: `func Serve(h http.Handler) error {
	return http.ListenAndServe(":8080", h)
}`,
		GoodExample: `func Serve(h http.Handler) error {
	srv := &http.Server{
		Addr:              ":8080",
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
	}
	return srv.ListenAndServe()
}`,
		MinimalFix: "Always configure explicit `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, and `http.Client{Timeout: ...}`.",
	})

	register(RuleDoc{
		ID:              "SYUBIL016",
		Title:           "Hardcoded Secret, Private Key, or High-Entropy Credential",
		Category:        "security",
		DefaultSeverity: "error",
		CWE:             "CWE-798",
		Summary:         "Source code embeds an API key, PEM private key block, or high-entropy credential literal.",
		RootCause:       "Credentials committed to source control persist in git history and leak to anyone with repository or binary access.",
		ProofTrace:      "Secret scanner matched known provider key prefixes, PEM private key headers, or Shannon-entropy thresholds on secret-named assignments.",
		BadExample: `const apiKey = "sk-live-9f8e7d6c5b4a3210fedcba9876543210"`,
		GoodExample: `func loadAPIKey() (string, error) {
	k := os.Getenv("SERVICE_API_KEY")
	if k == "" {
		return "", errors.New("missing SERVICE_API_KEY")
	}
	return k, nil
}`,
		MinimalFix: "Load secrets from environment variables or a secret manager and rotate any exposed credential immediately.",
	})

	register(RuleDoc{
		ID:              "SYUBIL017",
		Title:           "Unsynchronized Shared-State Data Race",
		Category:        "concurrency",
		DefaultSeverity: "warning",
		CWE:             "CWE-362",
		Summary:         "Struct field or closure-captured variable is accessed concurrently across goroutines without consistent mutex or atomic protection.",
		RootCause:       "Concurrent unsynchronized read+write or write+write in Go is undefined behavior, corrupting memory, crashing maps, and producing non-deterministic bugs.",
		ProofTrace:      "Concurrency prover (`pkg/concurrency`) compared lock-sets across struct methods and goroutine closures and found conflicting read/write accesses with disjoint lock sets.",
		BadExample: `func Run(n int) int {
	total := 0
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(v int) {
			defer wg.Done()
			total += v // data race!
		}(i)
	}
	wg.Wait()
	return total
}`,
		GoodExample: `func Run(n int) int64 {
	var total atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(v int64) {
			defer wg.Done()
			total.Add(v)
		}(int64(i))
	}
	wg.Wait()
	return total.Load()
}`,
		MinimalFix: "Guard shared mutations with a `sync.Mutex`/`sync.RWMutex`, use `sync/atomic`, or pass ownership over a channel.",
	})

	register(RuleDoc{
		ID:              "SYUBIL018",
		Title:           "WaitGroup or Channel Misuse",
		Category:        "concurrency",
		DefaultSeverity: "error",
		CWE:             "CWE-362",
		Summary:         "`wg.Add(1)` called inside a spawned goroutine, mismatched `Add`/`Done`, double channel close, or unbuffered self-deadlock.",
		RootCause:       "Calling `wg.Add(1)` inside the goroutine races with `wg.Wait()` returning early before the goroutine even starts; double-closing a channel panics.",
		ProofTrace:      "AST concurrency prover detected `wg.Add` inside a `go` statement body or multiple unconditional `close(ch)` paths on the same channel.",
		BadExample: `var wg sync.WaitGroup
go func() {
	wg.Add(1)
	defer wg.Done()
	work()
}()
wg.Wait()`,
		GoodExample: `var wg sync.WaitGroup
wg.Add(1)
go func() {
	defer wg.Done()
	work()
}()
wg.Wait()`,
		MinimalFix: "Call `wg.Add(1)` in the spawning goroutine before `go func()`, and ensure only the single sender closes a channel once.",
	})

	register(RuleDoc{
		ID:              "SYUBIL019",
		Title:           "Copy of Lock by Value or Defer Unlock in Loop",
		Category:        "concurrency",
		DefaultSeverity: "error",
		CWE:             "CWE-833",
		Summary:         "Copying a `sync.Mutex`/`sync.RWMutex`/`sync.WaitGroup` by value or calling `defer mu.Unlock()` inside a loop.",
		RootCause:       "Copying a lock copies its internal state without sharing synchronization; `defer mu.Unlock()` inside a loop holds the lock across iterations and deadlocks on the next `mu.Lock()`.",
		ProofTrace:      "Concurrency prover detected value-receiver/value-parameter lock copies or a `defer *.Unlock()` nested inside a `for`/`range` statement.",
		BadExample: `for _, item := range items {
	mu.Lock()
	defer mu.Unlock() // deadlocks on iteration 2!
	process(item)
}`,
		GoodExample: `for _, item := range items {
	mu.Lock()
	process(item)
	mu.Unlock()
}`,
		MinimalFix: "Pass locks by pointer (`*sync.Mutex`) and unlock explicitly at the end of each loop iteration (or extract a helper function).",
	})

	register(RuleDoc{
		ID:              "SYUBIL020",
		Title:           "Timer or Ticker Leak in Loop",
		Category:        "concurrency",
		DefaultSeverity: "warning",
		CWE:             "CWE-404",
		Summary:         "`time.After` called inside a `for`/`select` loop or `time.NewTicker` created without `defer ticker.Stop()`.",
		RootCause:       "Each `time.After(d)` allocates a timer retained by the runtime until expiry, leaking memory in high-frequency `select` loops; unstopped tickers leak indefinitely.",
		ProofTrace:      "Concurrency prover detected `time.After(...)` inside a loop body or `time.NewTicker` without a matching `.Stop()` call.",
		BadExample: `for {
	select {
	case msg := <-ch:
		handle(msg)
	case <-time.After(time.Minute):
		return
	}
}`,
		GoodExample: `timer := time.NewTimer(time.Minute)
defer timer.Stop()
for {
	select {
	case msg := <-ch:
		handle(msg)
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(time.Minute)
	case <-timer.C:
		return
	}
}`,
		MinimalFix: "Create a single `time.NewTimer` outside the loop, `defer timer.Stop()`, and `Reset` it per iteration.",
	})

	register(RuleDoc{
		ID:              "SYUBIL021",
		Title:           "Accidental O(N^2) or Hot-Loop Performance Trap",
		Category:        "performance",
		DefaultSeverity: "warning",
		CWE:             "CWE-407",
		Summary:         "Loop contains quadratic string concatenation (`s += ...`), repeated `regexp.Compile`, `fmt.Sprintf`/`json.Marshal` formatting, or nested linear slice scan.",
		RootCause:       "Go strings are immutable so `s += chunk` copies O(N) bytes per iteration (O(N^2) total); compiling regexes or linearly scanning slices inside loops scales quadratically.",
		ProofTrace:      "Complexity prover (`pkg/complexity`) identified loop-carried string growth, loop-invariant `regexp.*Compile` calls, or nested `slices.Contains` / linear scans over sibling slices.",
		BadExample: `func JoinLines(lines []string) string {
	out := ""
	for _, l := range lines {
		out += l + "\n"
	}
	return out
}`,
		GoodExample: `func JoinLines(lines []string) string {
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(l)
		b.WriteByte('\n')
	}
	return b.String()
}`,
		MinimalFix: "Use `strings.Builder`, hoist `regexp.MustCompile` to package scope, replace nested scans with a `map` set, and use `strconv.Append*` in tight loops.",
	})

	register(RuleDoc{
		ID:              "SYUBIL022",
		Title:           "Production Go Hygiene Violation",
		Category:        "hygiene",
		DefaultSeverity: "warning",
		CWE:             "CWE-755",
		Summary:         "Broken error wrapping (`fmt.Errorf(\"... %v\", err)` instead of `%w`), dropped `context.Context`, or `defer` inside a loop.",
		RootCause:       "Using `%v` strips the error chain so `errors.Is`/`errors.As` silently fail; calling `context.Background()` when `ctx` is in scope breaks cancellation/deadlines; `defer` in loops delays cleanup until function return.",
		ProofTrace:      "Hygiene prover (`pkg/hygiene`) parsed `fmt.Errorf` verbs against error-typed arguments, checked function `context.Context` params against `Background`/`TODO` calls, and flagged loop-scoped `defer`.",
		BadExample: `func Load(ctx context.Context, path string) error {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, path, nil)
	if err != nil {
		return fmt.Errorf("build request: %v", err)
	}
	_ = req
	return nil
}`,
		GoodExample: `func Load(ctx context.Context, path string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, path, nil)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	_ = req
	return nil
}`,
		MinimalFix: "Use `%w` when wrapping errors, propagate the caller's `ctx`, and close loop resources explicitly or in a per-iteration helper.",
	})

	register(RuleDoc{
		ID:              "SYUBIL023",
		Title:           "SMT-Proved Unreachable Branch, Dead Store, or Tautological Guard",
		Category:        "hygiene",
		DefaultSeverity: "warning",
		CWE:             "CWE-561",
		Summary:         "Branch condition is mathematically always true or always false, or an assignment is overwritten before any read.",
		RootCause:       "Contradictory bounds (`x > 10 && x < 5`), unsigned `u >= 0` checks, or overwritten stores indicate logic bugs or dead defensive code.",
		ProofTrace:      "SMT feasibility solver (`pkg/smt`) and dataflow analysis (`pkg/deadcode`) proved UNSAT on one branch of the condition or proved no live read reaches the store.",
		BadExample: `func Classify(x int) string {
	if x > 10 && x < 5 {
		return "impossible"
	}
	return "ok"
}`,
		GoodExample: `func Classify(x int) string {
	if x > 10 || x < 5 {
		return "out-of-band"
	}
	return "ok"
}`,
		MinimalFix: "Fix the contradictory boolean/range condition or delete the provably unreachable branch or dead store.",
	})

	register(RuleDoc{
		ID:              "SYUBIL024",
		Title:           "Architecture DAG or Layer-Boundary Violation",
		Category:        "architecture",
		DefaultSeverity: "error",
		CWE:             "CWE-1047",
		Summary:         "Package imports a forbidden dependency, violates headless/GUI isolation, creates a layer inversion, or introduces a local `replace` directive.",
		RootCause:       "Layer inversions couple pure compute kernels to GUI/CGO dependencies, breaking headless builds and clean modular boundaries.",
		ProofTrace:      "Import-graph DAG verifier (`pkg/archcheck`) checked package imports and `go.mod` against declarative `ArchRules` in `syubil.toml`.",
		BadExample: `// In pkg/physics/lift.go (headless layer)
import "gioui.org/layout" // forbidden GUI import!`,
		GoodExample: `// In pkg/physics/lift.go (headless layer)
import "math" // pure domain computation only`,
		MinimalFix: "Move UI/framework code to the presentation layer and pass plain data structs across the layer boundary.",
	})

	register(RuleDoc{
		ID:              "SYUBIL025",
		Title:           "Static Shared-Memory Data Race or Goroutine-Capture Bug",
		Category:        "concurrency",
		DefaultSeverity: "error",
		CWE:             "CWE-362",
		Summary:         "Goroutine closure captures and mutates a shared variable, map, or slice without synchronization, or calls `wg.Add` inside the goroutine.",
		RootCause:       "Concurrent map writes crash the Go runtime fatally; unsynchronized closure captures corrupt shared state under parallel scheduling.",
		ProofTrace:      "Static race prover (`pkg/racecheck`) analyzed free variables captured by `go func()` literals and proved unsynchronized read/write conflicts across concurrent scopes.",
		BadExample: `results := map[int]int{}
for i := 0; i < 10; i++ {
	go func(k int) {
		results[k] = k * k // fatal concurrent map write!
	}(i)
}`,
		GoodExample: `results := make([]int, 10)
var wg sync.WaitGroup
for i := 0; i < 10; i++ {
	wg.Add(1)
	go func(k int) {
		defer wg.Done()
		results[k] = k * k // disjoint slice index
	}(i)
}
wg.Wait()`,
		MinimalFix: "Write to disjoint pre-allocated slice indices, protect shared maps/vars with a `sync.Mutex`, or send results over a channel.",
	})

	register(RuleDoc{
		ID:              "SYUBIL026",
		Title:           "Hot-Loop Heap Escape or Allocation-Budget Violation",
		Category:        "performance",
		DefaultSeverity: "warning",
		CWE:             "CWE-400",
		Summary:         "Avoidable heap allocation inside a loop (`fmt.Sprintf`, `string([]byte)`, un-preallocated slice growth, interface boxing) or `//syubil:zero_alloc` violation.",
		RootCause:       "Per-iteration heap allocations inside tight loops multiply GC pause pressure and break 60-240Hz real-time frame budgets.",
		ProofTrace:      "Allocation prover (`pkg/alloccheck`) detected heap-escaping conversions, un-preallocated `append`, or boxing inside loop bodies or `//syubil:zero_alloc` functions.",
		BadExample: `//syubil:zero_alloc
func SumStrings(parts [][]byte) int {
	n := 0
	for _, p := range parts {
		if string(p) == "ok" {
			n++
		}
	}
	return n
}`,
		GoodExample: `//syubil:zero_alloc
func SumStrings(parts [][]byte) int {
	okBytes := []byte("ok")
	n := 0
	for _, p := range parts {
		if bytes.Equal(p, okBytes) {
			n++
		}
	}
	return n
}`,
		MinimalFix:   "Pre-allocate slices with `make([]T, 0, n)`, use `bytes.Equal` / `strconv.Append*`, and avoid interface boxing in hot loops.",
		ContractHint: "//syubil:zero_alloc",
	})

	register(RuleDoc{
		ID:              "SYUBIL027",
		Title:           "Cryptography and Secret-Hygiene Violation",
		Category:        "security",
		DefaultSeverity: "error",
		CWE:             "CWE-327",
		Summary:         "Detects weak algorithms (MD5/SHA-1/RC4/DES), math/rand for secrets, non-constant-time secret comparisons, hardcoded PEM/API/JWT credentials, insecure TLS (<1.2 or InsecureSkipVerify), and constant GCM nonces.",
		RootCause:       "Reusing a GCM nonce breaks confidentiality and authenticity completely; math/rand is trivially predictable; non-constant-time comparison leaks MAC/token bytes via timing.",
		ProofTrace:      "Crypto hygiene prover (`pkg/cryptocheck`) scanned imports, AEAD `Seal` nonce expressions, TLS config literals, secret-named comparisons, and high-confidence credential patterns.",
		BadExample: `nonce := make([]byte, aead.NonceSize()) // constant zero nonce!
ciphertext := aead.Seal(nil, nonce, plaintext, nil)`,
		GoodExample: `nonce := make([]byte, aead.NonceSize())
if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
	return nil, err
}
ciphertext := aead.Seal(nil, nonce, plaintext, nil)`,
		MinimalFix: "Generate fresh nonces with `crypto/rand`, enforce `MinVersion: tls.VersionTLS12`, use `subtle.ConstantTimeCompare`, and load secrets from the environment.",
	})

	register(RuleDoc{
		ID:              "SYUBIL028",
		Title:           "Go Public API Breaking Change",
		Category:        "architecture",
		DefaultSeverity: "error",
		CWE:             "CWE-1059",
		Summary:         "Detects exported symbol removals, function/method signature changes, exported struct field removals, interface changes, or constant type changes between versions.",
		RootCause:       "Removing or altering exported Go APIs without a major version bump breaks downstream module builds and violates Go's module compatibility contract.",
		ProofTrace:      "Public API differ (`pkg/apiwatch`) extracted canonical exported AST symbol tables for old and new snapshots and flagged non-additive breaking deltas.",
		BadExample: `// Old v1.1: func Parse(src string) (*AST, error)
// New v1.2: func Parse(src []byte, strict bool) (*AST, error) // breaking!`,
		GoodExample: `// Keep v1.1 signature and add a new entrypoint:
func Parse(src string) (*AST, error) { return ParseBytes([]byte(src), false) }
func ParseBytes(src []byte, strict bool) (*AST, error) { ... }`,
		MinimalFix: "Preserve existing exported signatures and struct fields for minor/patch releases, or introduce additive functions/options.",
	})

	register(RuleDoc{
		ID:              "SYUBIL029",
		Title:           "SQL Injection or Database Resource Leak",
		Category:        "security",
		DefaultSeverity: "error",
		CWE:             "CWE-89",
		Summary:         "Flags dynamic string concatenation or `fmt.Sprintf` in `db.Query`/`Exec`/`QueryRow`, unclosed `*sql.Rows`, missing `rows.Err()` check, or un-rolled-back `*sql.Tx`.",
		RootCause:       "Building SQL strings with concatenation allows SQL injection; unclosed `sql.Rows` or uncommitted `sql.Tx` exhausts the database connection pool; omitting `rows.Err()` silently drops iteration errors.",
		ProofTrace:      "SQL prover (`pkg/sqlcheck`) traced non-constant query arguments into database/sql methods and verified `defer rows.Close()`, `rows.Err()`, and `defer tx.Rollback()` on all exit paths.",
		BadExample: `rows, err := db.Query(fmt.Sprintf("SELECT id FROM users WHERE email='%s'", email))
if err != nil {
	return err
}
for rows.Next() {
	// missing defer rows.Close() and rows.Err()!
}`,
		GoodExample: `rows, err := db.Query("SELECT id FROM users WHERE email=$1", email)
if err != nil {
	return err
}
defer rows.Close()
for rows.Next() {
	// scan row
}
return rows.Err()`,
		MinimalFix: "Use parameterized placeholders (`$1`/`?`), immediately `defer rows.Close()`, check `rows.Err()`, and `defer tx.Rollback()` after `db.Begin`.",
	})

	register(RuleDoc{
		ID:              "SYUBIL030",
		Title:           "HTTP or Network Hardening Violation",
		Category:        "security",
		DefaultSeverity: "warning",
		CWE:             "CWE-400",
		Summary:         "Flags timeout-less `http.Get`/`http.Post`/`http.DefaultClient`, `&http.Server{}` without `ReadHeaderTimeout`/`ReadTimeout`, unbounded `io.ReadAll(req.Body)`/`resp.Body`, and missing `resp.Body.Close()`.",
		RootCause:       "Default HTTP calls can hang forever, unbounded body reads enable OOM DoS attacks, and unclosed response bodies leak keep-alive sockets.",
		ProofTrace:      "Network prover (`pkg/netcheck`) detected default HTTP client calls, server literals missing timeout fields, `io.ReadAll` on HTTP bodies without `http.MaxBytesReader`/`io.LimitReader`, and unclosed `resp.Body`.",
		BadExample: `resp, err := http.Get(url)
if err != nil {
	return nil, err
}
return io.ReadAll(resp.Body)`,
		GoodExample: `client := &http.Client{Timeout: 10 * time.Second}
resp, err := client.Get(url)
if err != nil {
	return nil, err
}
defer resp.Body.Close()
return io.ReadAll(io.LimitReader(resp.Body, 4<<20))`,
		MinimalFix: "Use an `&http.Client{Timeout: ...}` and `&http.Server{ReadHeaderTimeout: ...}`, bound body reads with `io.LimitReader`/`http.MaxBytesReader`, and `defer resp.Body.Close()`.",
	})

	register(RuleDoc{
		ID:              "SYUBIL031",
		Title:           "Supply-Chain and Go Module Hygiene Violation",
		Category:        "security",
		DefaultSeverity: "error",
		CWE:             "CWE-1104",
		Summary:         "Flags local filesystem `replace` directives in `go.mod`, disallowed `import \"C\"`/`unsafe`/`//go:linkname`, deprecated `io/ioutil`/`math/rand.Seed`, `golang.org/x/exp` drift, or missing/malformed `go.sum` `h1:` hashes.",
		RootCause:       "Local `replace` paths break reproducible builds across machines; unchecked `unsafe`/`//go:linkname` bypasses Go memory safety; missing `go.sum` hashes weaken module supply-chain integrity.",
		ProofTrace:      "Dependency hygiene prover (`pkg/depcheck`) parsed `go.mod`, `go.sum`, and AST imports/directives against module supply-chain invariants.",
		BadExample: `// go.mod
replace github.com/acme/core => ../local-core`,
		GoodExample: `// go.mod: pin to an immutable version tag or commit SHA
require github.com/acme/core v1.4.2`,
		MinimalFix: "Remove local `replace` directives, pin dependencies to immutable versions/SHAs with verified `go.sum` `h1:` hashes, and replace deprecated stdlib imports.",
	})

	register(RuleDoc{
		ID:              "SYUBIL032",
		Title:           "File Line-Count Limit Exceeded",
		Category:        "hygiene",
		DefaultSeverity: "error",
		Summary:         "Flags source files that exceed the configured maximum line count (default 1000 lines), configurable per extension, excluded path, and per-file override.",
		RootCause:       "Oversized monolithic files degrade reviewability, obscure ownership boundaries, and accumulate tangled state and hidden coupling.",
		ProofTrace:      "Line-count guard (`pkg/lineguard`) walked configured repository files, skipped excluded paths and binary files, and counted newline-delimited lines against the configured `max_lines` threshold (or per-file override).",
		BadExample: `// huge_handler.go (1,420 lines)
// Combines HTTP routing, persistence, serialization, and background workers in one file.`,
		GoodExample: `// Split cohesive responsibilities into focused files under 1,000 lines:
// router.go, store.go, codec.go, worker.go`,
		MinimalFix: "Split the oversized file into cohesive, single-responsibility files below the configured `max_lines` limit, or add an explicit per-file override in `syubil.toml` if justified.",
	})

	register(RuleDoc{
		ID:              "SYUBIL033",
		Title:           "Polyglot Secret or Credential Leak",
		Category:        "security",
		DefaultSeverity: "error",
		CWE:             "CWE-798",
		Summary:         "Flags committed credentials and secrets across polyglot text, config, JSON, YAML, TOML, shell, and Go files (PEM private keys, AWS access keys, GitHub tokens, Bearer/JWT tokens, 64-byte hex private keys, and custom regex rules).",
		RootCause:       "Hardcoded credentials in configuration files, scripts, or source code persist in git history and grant unauthorized access to infrastructure, APIs, or signing keys.",
		ProofTrace:      "Polyglot secret scanner (`pkg/secretscan`) scanned non-binary repository files up to `max_file_size_bytes` against high-confidence built-in secret patterns and configured `[[secrets.rule]]` regexes while honoring `allowlist_paths`.",
		BadExample: `# config.toml
api_token = "ghp_exampleTokenValueCommittedInRepo"`,
		GoodExample: `# config.toml
# Read secrets from environment variables or a secret manager at runtime.
api_token_env = "SERVICE_API_TOKEN"`,
		MinimalFix: "Revoke and rotate the exposed credential immediately, remove it from tracked files, and load secrets from environment variables or a secret manager.",
	})
}
