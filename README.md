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
default CI targets are biscuit-c v0.11.0 and biscuit-embedded v0.1.0.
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

[Recorded outcomes](outcomes.csv) from biscuit-c `a68c831` and
biscuit-embedded `b6224e1` give the following baseline.

| Implementation | Matched | Unsupported language | Unsupported algorithm |
| --- | ---: | ---: | ---: |
| C | 50 | 0 | 4 |
| Rust | 40 | 10 | 4 |

The oracle is the published file `samples.json` inside the crate. Each CSV row
contains one validation, with the official result and both observed decisions.
For an expected rejection, matching the corresponding category counts as a
match. The unsupported columns count only explicitly checked exclusions.

- [C](observe.c) calls `bs_verify_and_authorize` and cross-checks
  `bs_decision_allows`. It uses the supplied authorizer text and registers the
  sample host function for case 035. It permits all three algorithms in the
  request to test the bundled implementation's actual support.
- [Rust](observe.rs) calls `Workspace::decide`. The library's fixture translator
  generates typed requests from the same archive. The harness strips the
  embedded expectations, pins the remaining requests by digest, and checks
  sample numbers. The generator substitutes an empty request for unsupported
  tokens. Those must be rejected before the policy stage.
- Both builds exclude P-256 and P-384 samples 036, 037, 040 and 041. Rust also
  excludes 014 and 017 (regular expressions and other expressions), 032
  (closures), 033 and 034 (type operations and collections), 035 (host calls)
  and 038 (error handling). These seven tokens represent ten validations.
- The [scorer](compare.py) groups unknown symbols and malformed signatures as
  format errors. On sample 027 it checks C overflow and Rust's broader expression
  error. It checks failed authorization by category, without comparing every
  failed check's text or position.

For all 13 grants in the shared subset the runner revokes each recorded block
individually, including ancestors, for 20 revocations per verifier. It also
checks 13 unrelated identifiers, each differing from the last ID by one bit.
The original decision must survive. For sealed sample 020 each verifier must
report storage exhaustion with one byte of scratch space, and separately
report exhaustion of a one-step work budget. The units of work and storage
models differ.

This is a fixed sample comparison. It does not execute the official library
live, measure device performance, prove general compatibility or certify
production use.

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
