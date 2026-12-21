# Sealed delegation interoperability

Use two trusted local test adapters compiled with the opt-in attenuation code.
The check generates fresh, disposable Ed25519 keys in memory. It never needs a
device, production key or existing grant. Open grants contain private material.
Do not log, persist or use these fixtures for access.

## Run

From the repository root, after building both adapters, run the following.

```sh
cargo test --release --locked --manifest-path interop/Cargo.toml
cargo run --release --locked --manifest-path interop/Cargo.toml -- \
  ../biscuit-c/build/delegate \
  ../biscuit-embedded/target/release/examples/delegate
```

The first command checks the oracle using tokens built by biscuit-auth itself,
including a different grant from the same issuer and an unrelated restriction.
The second tests both supplied executables live. For a single adapter, set
`DELEGATE_BIN` to its absolute path and run
`cargo test --release --locked --manifest-path interop/Cargo.toml -- --ignored`.

The [lock file](Cargo.lock) pins the registry checksum of biscuit-auth 7.0.0
to the same digest used by the [sample runner](../compare.py). The feature
`unsafe-protobuf-access` exposes the official schema for envelope inspection.
The harness checks signatures and proof type through the official verifier
before examining the signed prefix and block signature versions.

## Adapter protocol

Each adapter runs once per input with no arguments. Standard input contains a
32-byte raw Ed25519 public key followed by a single raw token up to 8,192
bytes, ending at EOF. Success requires exit zero and only a sealed token on
standard output, up to 8,192 bytes. Refusal requires a nonzero normal exit
with empty standard output. The harness discards standard error. Use dedicated
single-process test binaries that do not spawn descendants.

## Expected decisions

Each run tests six independently issued parents. Two contain only an authority
with signature version 0 or 1. Two add a block that prevents reading while
still permitting recording, with both signatures at version 0 or both at
version 1. The last two cases cover a mixed 0/1 chain and seven version 1
blocks. The issuer grants both rights on the sensor. Only the authorizer
supplies the operation fact. There is no root ID or third-party signature.

The adapters receive the same open parent in each case. Each must preserve
the signed prefix, keep all existing revocation identifiers in order and add
one version 1 block with a new identifier and a single restriction.

```datalog
check if operation("read");
```

The reference verifier requires a canonical envelope with a final signature.
The authorizer must deny recording because of the new block. Reading must
succeed except when already refused by the inherited check. The two outputs
are expected to differ because each adapter supplies its own fresh key.
The runner also submits sealed copies of all six parents and an open chain
already containing eight blocks. All seven must be refused.

The adapter protocol carries no revocation list. The harness verifies that
parent IDs survive unchanged. Testing refusal against a configured list
belongs to the library tests. This host comparison provides no evidence of
board timing, entropy quality or constant-time execution.
