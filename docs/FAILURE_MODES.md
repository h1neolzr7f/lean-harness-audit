# Engineering Post-Mortem: 12 Failure Modes Solved in LLM-Driven Lean 4 Verification Harnesses

> **Context**: These are real infrastructure and anti-reward-hacking bugs encountered while engineering an automated Lean 4 verification harness across **43 public Lean 4 + Mathlib repositories (69,871 LOC)** and **34 pure-core C99 equivalence proofs**. The private solver orchestrates LLM agents; this document records the **verification & systems engineering lessons** that make automated formalization reproducible and audit-safe.

---

## A. Anti-Reward-Hacking & Specification Integrity

### 1. `native_decide` Smuggling (`Lean.ofReduceBool`)
- **Failure**: LLMs under iteration pressure frequently close finite-case goals with `by native_decide`, which compiles unchecked native code and quietly injects `Lean.ofReduceBool` / `Lean.trustCompiler` into the axiom closure.
- **Fix**: Two-layer defense — 0ms static preflight rejection (`lean_audit/preflight.py`) **plus** mandatory post-build `#print axioms` whitelist (`{propext, Classical.choice, Quot.sound}`).

### 2. False Positives from Comments and Print Banners
- **Failure**: Naive regex scans (`rg 'sorry|native_decide'`) reject valid files containing comments like `-- zero sorry` or benchmark banners like `IO.println "zero sorry, zero native_decide"`.
- **Fix**: Proper state-machine lexer (`strip_lean_comments_and_strings`) handling **nested** Lean 4 `/- ... /- ... -/ ... -/` block comments, `--` line comments, and escaped string literals while preserving line numbers.

### 3. `Challenge.lean` Constant-Kind Mismatch (`axiom` vs `theorem`)
- **Failure**: Dual-kernel `comparator` + `lean4export` + Rust `nanoda_bin` rejects bundles when `Challenge.lean` declares a target statement as `axiom foo : P` while `Solution.lean` proves `theorem foo : P`, even when both types are definitionally identical.
- **Fix**: Preflight enforces `theorem foo : P := by sorry` in `Challenge.lean` before dispatching a 2–5 minute cloud dual-kernel run.

### 4. Subtle Specification Drift via Custom TCB Definitions
- **Failure**: An LLM asked to formalize a statement may quietly define a custom wrapper `def MySpace ...` with an extra hidden hypothesis or degenerate edge case, then prove the weakened theorem cleanly.
- **Fix**: For high-assurance bundles, `Challenge.lean` is locked under `--strict-tcb` (zero custom `def`/`structure`/`inductive` declarations; statement written directly in native Mathlib types) and every deviation on third-party benchmarks is explicitly logged in `DEVIATIONS.md`.

### 5. Invalid Lake Package Identifiers in `lake-manifest.json`
- **Failure**: Hyphenated `name = "foo-bar"` inside `lakefile.toml` fails `lake exe cache get` with `expected a Name` in fresh GitHub Actions runners even when local cached builds succeeded.
- **Fix**: Enforce valid Lean `Name` identifiers (CamelCase) and pin `lake-manifest.json` in every public repo so independent GitHub Actions runners reproduce from scratch.

---

## B. Build Latency, Concurrency & Cloud Cost Engineering

### 6. Eliminating Lake's 8,924-Job Graph Scan on Iterative Edits (`22.3s → 11.2s`)
- **Failure**: Invoking `lake env lean` on every LLM repair iteration rescans the full Mathlib dependency graph (`~8,924` targets), burning ~11s of pure overhead per single-file check.
- **Fix**: Cache resolved `LEAN_PATH` and `LEAN_SRC_PATH` into `.lean_env_cache.json` once per toolchain setup, then invoke the `lean` binary directly on `--fast` checks (**2.0× faster** per iteration).

### 7. Single-Pass Multi-Theorem Dual-Kernel Verification (`252.5s → 62.6s`)
- **Failure**: Running `comparator` + `lean4export` + Rust `nanoda_bin` sequentially once per theorem re-exports the entire Mathlib environment `N` times for an `N`-theorem bundle.
- **Fix**: Batch all target theorems in a single `Challenge.lean` / `Solution.lean` export pass and validate all targets in one `nanoda_bin` run (**4.0× wall-clock reduction**).

### 8. Multi-Module 8-vCPU Parallel Batch Compilation (`118.2s → 51.7s`)
- **Failure**: Uploading and compiling dependent helper modules one-by-one over remote RPC pays repeated network round-trip and sequential CPU idle time.
- **Fix**: Pack independent `.lean` modules into a single RPC payload, compile in parallel across all 8 cloud vCPUs, persist `.olean` artifacts under `Verified/`, and audit all target axioms in one final direct-`lean` invocation (**2.3× faster**).

---

## C. Resource Isolation & Failure Classification

### 9. Conflating Infrastructure Failures with Proof Rejections
- **Failure**: If a cloud timeout, HTTP 502, or OOM kill is reported to an LLM agent loop as `is_valid=False`, the agent hallucinates "proof errors" and destroys a working proof.
- **Fix**: Strict schema separation between `is_infra_failure=True` (retryable transport/timeout/RAM guard) and `is_valid=False, is_infra_failure=False` (actual Lean kernel error).

### 10. OOM Storms on 7.6 GiB Edge Hosts
- **Failure**: Two concurrent Mathlib `lean` processes easily exceed 7.6 GiB RAM and trigger kernel OOM kills on SSH/daemon processes.
- **Fix**: Serialize local Lean invocations behind a bounded semaphore (`value=1`) and inspect `/proc/meminfo` (`MemAvailable`) before spawning heavy builds; offload full Mathlib compilation to 50 GiB High-Mem cloud workers.

### 11. Orphaned Child Processes on Timeout
- **Failure**: Standard `subprocess.run(..., timeout=T)` only kills the parent wrapper shell/CLI, leaving orphaned `lean` / `lake` child processes burning 100% CPU in the background.
- **Fix**: Launch every build inside its own POSIX session (`start_new_session=True`) and send `os.killpg(proc.pid, signal.SIGKILL)` on `TimeoutExpired`.

### 12. Verbose Lean Error Truncation Hiding Root Causes
- **Failure**: Sending the last 2 KB of Lean stderr to an agent drops the *first* type mismatch at the top of the file and floods context with cascading downstream errors.
- **Fix**: Head-first diagnostic extraction prioritizing the first 3 compiler errors with exact file/line anchors.
