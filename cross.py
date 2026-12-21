"""Cross-compile the full C header without a target SDK and check ELF contracts."""

import argparse
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCES = HERE / "freestanding"
MEMORY = {"memcmp", "memcpy", "memset"}
ARM_RUNTIME = {
    "__aeabi_ldivmod",
    "__aeabi_uldivmod",
    *(
        f"__aeabi_{op}{width}"
        for op in ("memcpy", "memclr", "memset")
        for width in ("", "4", "8")
    ),
}
RISCV_RUNTIME = {"__divdi3", "__moddi3", "__udivdi3", "__umoddi3"}
TARGETS = (
    (
        "cortex-m4",
        40,
        ["--target=arm-none-eabi", "-mcpu=cortex-m4", "-mthumb", "-mfloat-abi=soft"],
        ARM_RUNTIME,
    ),
    (
        "cortex-m33",
        40,
        ["--target=arm-none-eabi", "-mcpu=cortex-m33", "-mthumb", "-mfloat-abi=soft"],
        ARM_RUNTIME,
    ),
    (
        "rv32imac",
        243,
        ["--target=riscv32-none-elf", "-march=rv32imac", "-mabi=ilp32"],
        RISCV_RUNTIME,
    ),
)


def run(*args):
    env = os.environ.copy()
    for name in ("CPATH", "C_INCLUDE_PATH"):
        env.pop(name, None)
    return subprocess.check_output(args, timeout=90, text=True, env=env)


def check_symbols(lines, runtime, expected):
    exports = set()
    imports = set()
    for line in lines.splitlines():
        # llvm-nm -P emits name/type and hexadecimal value/size.
        fields = line.split()
        name, kind = fields[:2]
        if kind == "U" and name in MEMORY | runtime:
            imports.add(name)
        elif kind == "T" and len(fields) == 4 and int(fields[3], 16) > 0:
            exports.add(name)
        else:
            raise ValueError(f"Unexpected global symbol {line}")
    if exports != expected:
        raise ValueError(f"Changed C API symbols {sorted(expected ^ exports)}")
    return sorted(imports)


def sizes(report):
    text, data, bss, total = map(int, report.splitlines()[1].split()[:4])
    if text <= 0 or data != 0 or bss != 1 or text + data + bss != total:
        raise ValueError(
            f"Recheck the C object's static storage and sections\n{report}"
        )
    return text, data, bss


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--c", type=Path, default=HERE.parent / "biscuit-c")
    compiler = parser.add_mutually_exclusive_group()
    compiler.add_argument("--clang", default="clang")
    compiler.add_argument("--zig", type=Path, help="Zig executable providing zig clang")
    parser.add_argument(
        "--llvm-bin",
        type=Path,
        default=Path(""),
        help="llvm-nm and llvm-size directory",
    )
    args = parser.parse_args()
    if args.zig:
        clang = [args.zig, "clang"]
        resource = args.zig.resolve().parent / "lib/include"
    else:
        clang = [args.clang]
        resource = Path(run(*clang, "-print-resource-dir").strip()) / "include"
    print(run(*clang, "--version").splitlines()[0])
    exports = set((SOURCES / "exports.txt").read_text().splitlines())
    flags = [
        "-std=c99",
        "-Os",
        "-ffreestanding",
        "-fno-strict-aliasing",
        "-nostdinc",
        "-I",
        SOURCES,
        "-isystem",
        resource,
        "-Wall",
        "-Wextra",
        "-Werror",
        "-pedantic",
        "-c",
        SOURCES / "unit.c",
    ]
    print("target text data bss exports imports")
    with tempfile.TemporaryDirectory() as temp:
        shutil.copyfile(args.c / "biscuit.h", Path(temp, "biscuit.h"))
        for name, machine, target, runtime in TARGETS:
            obj = Path(temp, name + ".o")
            cpu = name.upper().replace("-", "_")
            run(*clang, *target, "-I", temp, f"-DTEST_{cpu}", *flags, "-o", obj)
            header = obj.read_bytes()[:20]
            # ELF32, little endian, relocatable, expected e_machine.
            identity = b"\x01\x00" + machine.to_bytes(2, "little")
            if header[:6] != b"\x7fELF\x01\x01" or header[16:20] != identity:
                raise ValueError(f"Unexpected object architecture for {name}")
            symbols = run(args.llvm_bin / "llvm-nm", "-g", "-P", obj)
            imports = check_symbols(symbols, runtime, exports)
            report = run(args.llvm_bin / "llvm-size", "--format=berkeley", obj)
            print(name, *sizes(report), len(exports), *imports)


if __name__ == "__main__":
    main()
