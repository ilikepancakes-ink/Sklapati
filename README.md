# Sklapati

> Better Android app compiler — in Rust, of course.

Sklapati is a strict, sound-by-construction **DEX compiler backend** and **parallel incremental build-task engine** written in Rust.

This initial version focuses on the part of an Android compiler where silent miscompilations become shipped app bugs: **optimizing Dalvik bytecode (DEX) and verifying the result before it reaches a device.** It sits cleanly between standard frontends and the Android packager:

```text
Java/Kotlin sources ──► javac / kotlinc / AAPT2 ──► D8 ──► Sklapati ──► zipalign / apksigner ──► APK
                                                      strict DEX verify, bytecode optimization,
                                                      provable bug rejection, checksum repair
```

## Honest scope

- **Implemented now:** a native Rust DEX parser, strict bytecode/container verifier, CFG-aware peephole & dataflow optimizer, exception/debug info remapper, and a content-addressed parallel DAG task runner.
- **Not yet implemented:** a from-scratch Java/Kotlin type checker or native APK packager. Sklapati consumes D8-produced DEX (or any compliant DEX) and integrates into existing Android build graphs via `sklapati exec-dag` or as a build step.

## Why optimize in place?

A naive DEX peephole optimizer that shrinks a `code_item` corrupts the file for the Android runtime even if every branch offset inside that method is updated:

- ART's `DexFileVerifier` walks `code_item` and `debug_info_item` sections **sequentially using `map_list`**, not just by following `class_def` pointers.
- Branch, switch, and array-data payloads use PC-relative offsets; exception tables and handlers use code-unit addresses; `debug_info_item` is an address-register state machine.

Sklapati's optimizer is **transactional and outer-footprint preserving**:

1. Compacted real instructions are packed toward the start of the method and unreachable instructions are removed from the execution path; trailing space is padded with unreachable NOPs so **`instructions_size` never changes**.
2. Branches, switch payloads, array-data payloads, try ranges, and both typed and catch-all handler addresses are re-encoded and relocated.
3. `debug_info_item` is re-encoded with compact special opcodes and semantically inert state-machine padding to its **exact original byte length**.
4. A candidate method is **fully verified before touching the output buffer** (`verify_code_item_rules`).
5. If a candidate cannot fit, would overflow a branch width, or fails local verification, **that method falls back to its original bytes**—other methods continue optimizing.
6. Checksums (SHA-1 signature and Adler-32) are recomputed and the **entire output DEX must pass full strict verification** before the CLI writes the file atomically.

## Optimizations (soundness-guarded)

- **Self-move elimination** (`move`, `move-wide`, `move-object` and `/from16` forms when destination == source). Branch targets pointing at removed self-moves remap to the next surviving instruction.
- **Literal identities**: `add #0`, `or #0`, `xor #0`, `and #-1`, `mul #1`, and `rsub #0` → `move` / `neg-int`.
- **Straight-line constant propagation** for 32-bit integer `lit8`/`lit16` arithmetic using exact Java wrapping semantics (`i32::wrapping_*`, masked shift counts). Non-throwing divisions by non-zero literals only; division or remainder by zero is **never** folded away. Preceding `const` writes are retained and branch-target entry points are protected so incoming edges observe identical registers.
- **Constant conditional branch folding** (`if-eqz`…`if-lez` and two-register `if-*`) only when the branch address has no other incoming targets; taken branches become fixed-width `goto/16`, untaken branches are removed.
- **Goto-chain threading** and **CFG unreachable block removal**, while conservatively preserving exception coverage (never empties a `try` block) and switch/array payloads.
- **Non-growing width invariant:** no peephole replacement may increase its instruction width, keeping branch offsets from expanding beyond their original encodings. If a threaded `goto` still cannot fit `i8` during layout, the method safely falls back.

## Strict verification (`sklapati verify`)

Sklapati checks far more than a DEX header before allowing optimization:

- SHA-1 signature and Adler-32 checksum, header/magic/endian/file sizes, data section range, pairwise fixed-section non-overlap, `map_list` presence/order/size consistency.
- **Sequential `map_list` continuity** for `code_item` and `debug_info_item` groups (matching ART's traversal behavior and catching footprint shrinkage).
- Canonical `uleb128`/`sleb128` encodings (verified by round-trip re-encoding), bounds-checked pools and offsets.
- Canonical **Modified UTF-8** (encoded NUL `C0 80`, supplementary surrogate pairs, rejection of overlong sequences and raw NUL bytes), exact UTF-16 declared lengths, strict UTF-16 code-unit string ordering and deduplication.
- Strictly sorted `type_ids`, `proto_ids` (by return type then parameter `type_idx` list with exact `shorty` strings), `field_ids`, and `method_ids` (including array defining types for array methods such as `clone`).
- Descriptor and member-name grammar, class flags/topology (superclasses and interfaces defined earlier when in the same file), `static_values_off` byte alignment and `annotations_off` 4-byte alignment.
- `class_data` index deltas **reset per sub-list** (static vs. instance fields, direct vs. virtual methods), field flags/visibility/static-list consistency, and per-method access flags (`<init>`, `<clinit>`, `ACC_CONSTRUCTOR`, visibility, abstract/native code rules, virtual-list restrictions).
- Complete opcode table (all valid Dalvik opcodes through `0xff`, unused opcodes rejected) with exact instruction widths, register and register-pair bounds (including wide shift operands, conversions, and correct 35c/45cc/3rc/4rcc bit layouts).
- Pool index bounds for strings, types, fields, methods, prototypes, call sites, and method handles; `ins_size` equals receiver + parameter word count; `outs_size` covers maximum invoke word count; array instruction type descriptors validated.
- Branch targets inside code and on instruction boundaries (never into payloads), switch payload type matching, strictly increasing sparse keys, referenced and 4-byte-aligned payloads, `fill-array-data` byte-packing math (`ceil(element_width_bytes * size / 2)` code units), and no reachable fall-through into a payload.
- Non-overlapping ordered non-empty `try_item` ranges aligned to instruction boundaries, valid `handler_off` references, valid catch type pools and handler targets, `move-exception` at handler entry, and `move-result*` adjacency and return-type compatibility after invokes / `filled-new-array`.
- Full `debug_info_item` state-machine validation (address/line monotonicity and range, register bounds, local indices, parameter name counts, string/type index pools).

## Bug rejection beyond D8 (`--deny-runtime-bugs`)

Standard Java compilation and D8 will happily emit bytecode that throws a predictable runtime exception on every execution. With `--deny-runtime-bugs`, Sklapati runs a **definite-only straight-line proof pass** that rejects:

| Code | Rejected provable bug | Example accepted by javac/D8 |
|---|---|---|
| `E2001` | Integer division or remainder by constant zero (register or literal) | `int d = 0; return 123 / d;` |
| `E2002` | `new-array` with a provably negative size | `return new int[-3].length;` |
| `E2003` | Array load/store with a provably constant index outside the array's known constant length | `int[] a = new int[2]; return a[5];` |

Unlike heuristic warnings, this pass only reports when facts hold along the straight-line fall-through path and resets all facts at every branch, switch, handler, and try entry—avoiding false positives that reject valid programs.

## Incremental parallel build engine (`exec-dag`)

`sklapati exec-dag` runs external Android toolchain stages (`aapt2`, `javac`/`kotlinc`, `d8`, `zipalign`, `apksigner`, or native tools) in parallel dependency waves:

- Validates unknown dependencies, self-dependencies, duplicate names, and cycles before executing anything.
- Fingerprints program, args, environment, and input file contents with SHA-1.
- Reuses a cached task **only** if the input fingerprint matches and every declared output exists and matches its recorded SHA-1 hash—tampered or deleted outputs automatically trigger rebuilds.
- Runs up to `--jobs` independent tasks concurrently per wave, captures bounded stderr on failure, and writes its cache atomically.

Example task graph JSON:

```json
[
  {
    "name": "compile_res",
    "program": "aapt2",
    "args": ["compile", "--dir", "app/src/main/res", "-o", "build/res.zip"],
    "inputs": ["app/src/main/res/values/strings.xml"],
    "outputs": ["build/res.zip"],
    "depends_on": []
  }
]
```

```bash
sklapati exec-dag tasks.json --cache-dir build/.sklapati-cache --jobs 8
```

## CLI usage

```bash
cargo build --release

# Full strict verification (~3.6 ms on 220 KB Gson DEX on a typical x86-64 Linux host).
./target/release/sklapati verify app/build/.../classes.dex

# Strict verification plus definite runtime-crash proofs.
./target/release/sklapati verify classes.dex --deny-runtime-bugs

# Optimize DEX transactionally, writing atomically only after full re-verification.
./target/release/sklapati optimize classes.dex classes.opt.dex
./target/release/sklapati optimize classes.dex classes.opt.dex --json > report.json

# Benchmark verify + optimize + strict re-verify throughput.
cargo run --release --example bench_dex -- classes.dex 50
```

## Integrating into an Android build

Run Sklapati on every generated DEX file **after D8 and before packaging/signing**:

1. D8 produces `classes.dex` (or `classes2.dex`, etc.).
2. `sklapati optimize classes.dex classes.opt.dex --deny-runtime-bugs` (omit the flag if you only want optimization plus structural verification).
3. Use the resulting DEX in the APK, then `zipalign` and `apksigner` as usual.
4. To verify a final pre-aligned DEX without mutating it: `sklapati verify path/to/classes.dex`.

## Testing and validation

Run the self-contained Rust test suite (no Android SDK required):

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo test --release --all-targets
```

Unit tests include a pure-Rust DEX builder, a Dalvik interpreter, **800 randomized methods × 80 inputs each** differentially compared before and after optimization, switch/try/fill-array/debug relocation checks, runtime-bug proofs, DAG cache invalidation, and **20,000 checksum-refreshed mutation fuzz cases** asserting zero panics and full output re-verification.

Run the full Android toolchain and differential execution suite:

```bash
bash scripts/run_android_e2e.sh
```

The script auto-downloads cached SDK build-tools 34, `android.jar`, ECJ (if `javac` is absent), and `dex-tools` into `~/.cache/sklapati-e2e` (override with `SKLAPATI_E2E_CACHE`) and verifies:

- D8-compiled Java output passes `sklapati verify` and ART's `dexdump` verifier before and after optimization (including `fill-array-data` and sparse/packed switches and try/catch/finally).
- `--deny-runtime-bugs` rejects the buggy fixture and accepts the clean fixture.
- **169,130 differential results match exactly** between direct JVM execution, original DEX executed via dex2jar, and optimized DEX executed via dex2jar.

Additional stress testing performed during development on Gson 2.10.1 compiled with D8 at API 21 and API 26 (1,577 method IDs): strict verification passed on input and ART `dexdump` verification passed on optimized output.

## Measured performance

On the sandbox's x86-64 Linux container (release profile, single-threaded DEX stage):

- Gson 2.10.1 D8 DEX (220,804 bytes): strict verification **~3.62 ms** (~58 MB/s).
- Same file full optimize pipeline (initial strict verify + optimization + per-method pre-commit verification + final strict re-verify): median **10.95 ms** (~19.2 MiB/s) over 50 runs.
- In-place outer file size is invariant: optimized DEX remains exactly 220,804 bytes, with fewer executed instruction units on optimized methods.

Run `./target/release/examples/bench_dex <dex> [iterations]` to measure on your own hardware.

## License

GPL-3.0-only. See [LICENSE](LICENSE).
