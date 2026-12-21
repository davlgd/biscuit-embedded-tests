# Portability checks

These checks complement [cross.py](cross.py). The runs below used
biscuit-c 0.12.0, biscuit-embedded 0.3.0 and the default verifier options.
Start in biscuit-embedded-tests with the sibling checkouts from the
[README](README.md). Initialize the C repository's submodules for the
authorization example.

## Execute two WASI examples

Use Zig 0.14.1, Wasmtime 51.0.2 and Rust 1.100.1.

```sh
git -C ../biscuit-c submodule update --init --recursive
rustup target add wasm32-wasip1
make -C ../biscuit-c example-wasm
cargo build --manifest-path ../biscuit-embedded/Cargo.toml --locked --example station --release --target wasm32-wasip1
wasmtime ../biscuit-embedded/target/wasm32-wasip1/release/examples/station.wasm
```

All four C builds allowed reading and denied writing. Both ref10 arithmetic
test runs passed. Rust checked four decisions including an inherited
restriction and a policy miss. Each example uses its own fixtures. For
identical grants use the host comparison.

## Compile for Arm Linux

```sh
mkdir -p build
rustup target add aarch64-unknown-linux-gnu
zig cc -target aarch64-linux-musl -ffreestanding -std=c99 -Os -DBISCUIT_IMPLEMENTATION -I../biscuit-c -x c -c ../biscuit-c/biscuit.h -o build/arm.o
file build/arm.o
cargo build --manifest-path ../biscuit-embedded/Cargo.toml --locked --release --target aarch64-unknown-linux-gnu --lib
```

The C result was a 64-bit AArch64 ELF object. Rust produced a library.
The targets use different C runtimes. No linking, ABI comparison or execution
on Linux hardware was attempted here.

## Compile C for ESP32-S3

Use the Xtensa GCC 15.2.0 toolchain from ESP-IDF 6.1.1.

```sh
mkdir -p build
xtensa-esp32s3-elf-gcc -std=c99 -Os -fno-strict-aliasing -I../biscuit-c -DBISCUIT_IMPLEMENTATION -x c -c ../biscuit-c/biscuit.h -o build/s3.o
file build/s3.o
```

The result was a 32-bit Xtensa ELF object. Rust Xtensa was untested.
The library targets in [the Rust checks](https://github.com/davlgd/biscuit-embedded/blob/v0.3.0/tools/check.sh)
also cover Armv7E-M, Armv8-M Mainline, RV32IMC and RV32IMAC. Those checks
and the C objects do not qualify a specific RP2350 or STM32 board.
For measurements on a real ESP32-C5 see the
[Atelier trial](https://github.com/davlgd/biscuit-atelier/blob/main/C5.md).
