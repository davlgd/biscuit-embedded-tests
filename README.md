# biscuit-embedded-tests

Check the public authorization APIs of [biscuit-c](https://github.com/davlgd/biscuit-c)
and [biscuit-embedded](https://github.com/davlgd/biscuit-embedded) against the
same 41 public tokens and 54 validations from
[biscuit-auth 7.0.0](https://crates.io/crates/biscuit-auth/7.0.0).
This independent host suite checks every grant's policy index, expected refusals,
revocation and bounded execution. It also checks that the two implementations
explicitly reject features outside their supported subsets.

## Run locally

Use a C99 compiler, Python 3.12 or later and Rust with Cargo (tested with
1.100.1). Place trusted checkouts of all three projects side by side. The
default CI targets are biscuit-c v0.12.0 and biscuit-embedded v0.3.0.
From this directory, run the following commands.

```sh
mkdir -p build
curl -fsSL --retry 3 https://static.crates.io/crates/biscuit-auth/biscuit-auth-7.0.0.crate -o build/samples.crate
python3 -m unittest -v
python3 compare.py build/samples.crate --csv build/actual.csv
diff -u outcomes.csv build/actual.csv
CC=clang python3 compare.py build/samples.crate --sanitize
```

Use `--c /path/to/biscuit-c` and `--rust /path/to/biscuit-embedded` for other
checkout locations. The script checks the archive SHA-256, compiles in a
temporary directory, and uses the Rust checkout's dependency lock. For offline
use, supply a cached copy of the archive and set `CARGO_NET_OFFLINE=true` after
fetching the Rust dependencies. The optional sanitizer flag enables ASan and
UBSan for C. A mismatch, timeout or failing adapter stops the run with a
nonzero status. The suite takes only public fixtures as inputs. Never supply
personal tokens or keys.

## Read the results

[Recorded outcomes](outcomes.csv) from biscuit-c `eec1b2e` and
biscuit-embedded `26b3e6f` give the following baseline.

| Implementation | Matched | Unsupported language | Unsupported algorithm |
| --- | ---: | ---: | ---: |
| C | 50 | 0 | 4 |
| Rust | 42 | 8 | 4 |

The oracle is the published file `samples.json` inside the crate. Each CSV row
contains one validation, with the official result and both observed decisions.
For an expected rejection, matching the corresponding category counts as a
match. The unsupported columns count only explicitly checked exclusions.

- [C](observe.c) calls `bs_verify_and_authorize` and cross-checks
  `bs_decision_allows`. It uses the supplied authorizer text and registers the
  sample host function for case 035. It permits all three algorithms in the
  request to test the bundled implementation's actual support.
- [Rust](observe.rs) calls `Workspace::decide` and cross-checks
  `Decision::allowed_policy`. The library's fixture translator
  generates typed requests from the same archive. The harness strips the
  embedded expectations, pins the remaining requests by digest, and checks
  sample numbers. The generator substitutes an empty request for unsupported
  tokens. Those must be rejected before the policy stage.
- Both builds exclude P-256 and P-384 samples 036, 037, 040 and 041. Rust also
  excludes 017 (extended regex and sets), 032
  (closures), 033 and 034 (type operations and collections), 035 (host calls)
  and 038 (error handling). These six tokens represent eight validations. Both
  implementations check the two outcomes for the literal pattern in 014.
  Keep shared patterns and input ASCII. C matches a byte for a dot and
  character classes. Rust works on Unicode scalar values.
- The [scorer](compare.py) groups unknown symbols and malformed signatures as
  format errors. On sample 027 it checks C overflow and Rust's broader expression
  error. It checks failed authorization by category, without comparing every
  failed check's text or position.

For all 14 grants in the shared subset the runner revokes each recorded block
individually, including ancestors, for 21 revocations per verifier. It also
checks 14 unrelated identifiers, each differing from the last ID by one bit.
The original decision must survive. For sealed sample 020 each verifier must
report storage exhaustion with one byte of scratch space, and separately
report exhaustion of a one-step work budget. The units of work and storage
models differ.

The fixed sample comparison reads the published oracle and does not run the
official library live. It does not measure device performance, prove general
compatibility or certify production use.

## Verify attenuation with the official issuer

The [delegation harness](interop/README.md) runs separate C and Rust adapters
on identical disposable inputs. It uses the official biscuit-auth 7.0.0
library live to verify both sealed results, denial inheritance and the full
sequence of existing revocation IDs. This optional test needs builds that
include the attenuation extension. Install pkg-config and the libsodium
development package for the C host adapter. The default C header needs neither.

```sh
make -C ../biscuit-c delegation CC=clang
cargo build --manifest-path ../biscuit-embedded/Cargo.toml --release --locked --features attenuation --example delegate
cargo test --release --locked --manifest-path interop/Cargo.toml
cargo run --release --locked --manifest-path interop/Cargo.toml -- ../biscuit-c/build/delegate ../biscuit-embedded/target/release/examples/delegate
```

## Check the bare-metal C object

See [portability checks](PORTABILITY.md) for WASI execution and additional
cross-builds for Arm Linux and ESP32-S3.

Run `python3 cross.py` with Clang supporting Arm and RISC-V, plus `llvm-nm` and
`llvm-size` on PATH. Specify `--c`, `--clang` or `--llvm-bin` for other
locations. If the installed Clang lacks a target, use the Clang bundled with
Zig via `--zig /path/to/zig`. The latter expects Zig's adjacent `lib/include`
directory. For LLVM tools installed with Rust, use the following commands.

```sh
rustup component add llvm-tools-preview
host=$(rustc -vV | sed -n 's/^host: //p')
python3 cross.py --llvm-bin "$(rustc --print sysroot)/lib/rustlib/$host/bin"
```

[The cross-check](cross.py) copies the single generated header into an empty
directory and compiles the entire implementation as freestanding C99 with
`-Os -fno-strict-aliasing -nostdinc`. Only Clang's builtin headers and a
[declaration-only string.h](freestanding/string.h) are available. No target
SDK or system libc is used. It checks the 32-bit target macros, little-endian
relocatable ELF identity, all [62 exported functions](freestanding/exports.txt)
and the list of undefined symbols. Only basic memory operations and selected
compiler runtime helpers are permitted. Every report must contain executable
code, zero initialized data and exactly one byte of BSS for the bundled ref10
implementation. Review changes in these storage requirements explicitly.

| Target | Clang 19.1.7 text | Clang 22.1.8 text | Data | BSS |
| --- | ---: | ---: | ---: | ---: |
| Arm Cortex-M4, soft float | 94,667 | 92,365 | 0 | 1 |
| Arm Cortex-M33, soft float | 94,667 | 92,385 | 0 | 1 |
| RISC-V RV32IMAC, ILP32 | 105,031 | 106,731 | 0 | 1 |

All values are bytes from `llvm-size --format=berkeley` on unlinked objects
for biscuit-c `3601dc6`. These runs used Zig 0.14.1 and 0.17.0 with the LLVM
tools from Rust 1.100.1. Text includes read-only tables and varies by compiler.
Final linking still requires the reported memory primitives and runtime helpers.
These figures exclude caller-owned working storage and stack. They are neither
firmware sizes nor physical board measurements.

## Change the baseline

[CI](.github/workflows/compare.yml) logs both revisions and compares the new
report with the committed CSV on Linux with GCC and Clang. Use manual workflow
inputs `c_ref` and `rust_ref` for trusted revisions. Repository variables
`BISCUIT_C_REF` and `BISCUIT_EMBEDDED_REF` can override the default tags in
push and pull request runs. Review any change in scope, request translation
or outcome before updating the recorded baseline. Follow [AGENTS.md](AGENTS.md)
for independent review. AI-assisted contributions are welcome without mandatory
disclosure. Report security concerns privately to the maintainer.

Licensed under [Apache-2.0](LICENSE). The sample data underlying the report
comes from biscuit-auth 7.0.0 by Geoffroy Couprie and contributors to the
Eclipse Foundation under the Apache-2.0 license.
