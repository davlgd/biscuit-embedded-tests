"""Cross-check both one-call APIs against the pinned biscuit-auth sample oracle."""

import argparse
import csv
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
DIGEST = "b98389a2e862dbf5439960e340fe708aee319e6eacaa360b4426afb1cc859f6e"
REQUESTS = "d65ca416666042b65dfaa266d68a8a2eefabc0c860889c921cfb708f5ed9ccb5"
ECDSA = {36, 37, 40, 41}
LANGUAGE = {17, 32, 33, 34, 35, 38}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def fixtures(archive):
    require(
        hashlib.sha256(archive.read_bytes()).hexdigest() == DIGEST,
        "Expected the published biscuit-auth 7.0.0 crate",
    )
    with tarfile.open(archive) as source:

        def read(name):
            return source.extractfile("biscuit-auth-7.0.0/samples/" + name).read()

        suite = json.loads(read("samples.json"))
        root = bytes.fromhex(suite["root_public_key"])
        require(len(root) == 32 and len(suite["testcases"]) == 41, "Unexpected corpus")
        rows = []
        for n, case in enumerate(suite["testcases"], 1):
            token = read(case["filename"])
            for name, validation in case["validations"].items():
                rows.append((n, name, token, validation))
        require(len(rows) == 54, "Unexpected number of validations")
        return root, rows


def build_rust(out, rust, archive):
    # Build in a private copy using the sibling's own exact dependency lock.
    for name in ("Cargo.toml", "Cargo.lock", "README.md"):
        shutil.copyfile(rust / name, out / name)
    shutil.copytree(rust / "src", out / "src")
    if (rust / "examples/delegate.rs").is_file():
        (out / "examples").mkdir()
        shutil.copyfile(rust / "examples/delegate.rs", out / "examples/delegate.rs")
    (out / "tests").mkdir()
    subprocess.run(
        [sys.executable, rust / "tools/corpus.py", archive],
        cwd=out,
        check=True,
        timeout=30,
    )
    # Share only the fixture-specific translation to typed Request values.
    # Expectations are independently decoded from samples.json below.
    cases = (out / "tests/v7/cases.rs").read_text()
    requests, count = re.subn(
        r",Expected::\w+(?:\(\d+\))?,Request\{", ",Request{", cases
    )
    require(count == 54 and "Expected::" not in requests, "Unexpected fixture grammar")
    require(
        hashlib.sha256(requests.encode()).hexdigest() == REQUESTS,
        "Typed requests changed. Review the translation and the language exclusions.",
    )
    target = out / "src/bin"
    target.mkdir(exist_ok=True)
    (target / "requests.rs.inc").write_text(requests)
    shutil.copyfile(HERE / "observe.rs", target / "observe.rs")
    subprocess.run(
        [
            "cargo",
            "build",
            "--release",
            "--locked",
            "--bin",
            "observe",
            "--target-dir",
            out / "target",
        ],
        cwd=out,
        check=True,
        timeout=600,
    )
    return out / "target/release/observe"


def build_c(out, source, sanitize):
    flags = [
        "-O2",
        "-fno-strict-aliasing",
        "-std=c99",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wconversion",
        "-pedantic",
        "-I",
        source,
    ]
    if sanitize:
        flags += ["-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all"]
    exe = out / "observe-c"
    subprocess.run(
        [os.environ.get("CC", "cc"), *flags, HERE / "observe.c", "-o", exe],
        check=True,
        timeout=180,
    )
    return exe


def oracle(result):
    if result["type"] == "ok":
        return f"allow/{result['value']}"
    require(result["type"] == "err", "Unknown reference result")
    value = result["value"]
    return {
        ("format", "signature"): "signature",
        ("format", "block_signature_deserialization_error"): "format",
        ("format", "unknown_symbol"): "format",
        ("failed_logic", "invalid_block_rule"): "invalid_block_rule",
        ("failed_logic", "unauthorized"): "unauthorized",
        ("execution", "overflow"): "overflow",
        ("execution", "shadowed_variable"): "shadowed_variable",
        ("execution", "invalid_type"): "invalid_type",
    }[value["type"], value["value"]["type"]]


def expected(n, reference):
    if n in ECDSA:
        return ("unsupported_algorithm", "unsupported_algorithm")
    if n in LANGUAGE:
        return (reference, "unsupported_language")
    return (reference, "expression" if reference == "overflow" else reference)


def run(argv, data):
    return (
        subprocess.run(argv, input=data, stdout=subprocess.PIPE, check=True, timeout=15)
        .stdout.decode("ascii")
        .strip()
    )


def check_case(c, rust, root, index, case):
    n, name, token, v = case
    reference = oracle(v["result"])

    def probe(mode, goals, record=b""):
        require(len(record) == (64 if mode == "revoke" else 0), "Invalid ID")
        data = root + record + token
        outcomes = (
            run([c, mode, v["authorizer_code"]], data),
            run([rust, mode, str(index), str(n)], data),
        )
        require(
            outcomes == goals,
            f"sample {n} [{name}] {mode}: C/Rust {outcomes} expected {goals}",
        )
        return outcomes

    observed = probe("base", expected(n, reference))
    row = (n, name, reference, *observed)
    if not observed[1].startswith("allow/"):
        return row, 0
    ids = v["revocation_ids"]
    require(ids and len(set(ids)) == len(ids), f"Invalid ID list for {n}")
    for raw in ids:
        record = bytes.fromhex(raw)
        probe("revoke", ("revoked", "revoked"), record)
    # A nearby but unrelated identifier must not suppress the grant.
    other = record[:-1] + bytes([record[-1] ^ 1])
    require(other.hex() not in ids, "Invalid negative control")
    probe("revoke", observed, other)
    if n == 20:
        probe("scratch", ("scratch", "scratch"))
        probe("work", ("limit", "limit"))
    return row, len(ids)


def compare(c, rust, root, rows):
    report = []
    revoked = 0
    controls = 0
    for index, case in enumerate(rows):
        row, count = check_case(c, rust, root, index, case)
        report.append(row)
        revoked += count
        controls += int(count > 0)
    require(
        any(n == 20 and rust_out == "allow/0" for n, _, _, _, rust_out in report),
        "Missing resource controls",
    )
    print(
        f"Additional checks per verifier: {revoked} revocations, "
        f"{controls} unrelated IDs, 2 resource limits"
    )
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="published biscuit-auth-7.0.0.crate")
    parser.add_argument("--c", type=Path, default=HERE.parent / "biscuit-c")
    parser.add_argument("--rust", type=Path, default=HERE.parent / "biscuit-embedded")
    parser.add_argument("--csv", type=Path)
    parser.add_argument(
        "--sanitize", action="store_true", help="run C with ASan and UBSan"
    )
    args = parser.parse_args()
    archive = args.archive.resolve()
    root, rows = fixtures(archive)
    with tempfile.TemporaryDirectory() as tmp:
        c = build_c(Path(tmp), args.c.resolve(), args.sanitize)
        rust = build_rust(Path(tmp), args.rust.resolve(), archive)
        report = compare(c, rust, root, rows)
    for i, label in ((3, "C"), (4, "Rust")):
        excluded = sum(row[i].startswith("unsupported_") for row in report)
        print(
            f"{label}: {len(report) - excluded} matched, {excluded} explicitly unsupported"
        )
    if args.csv:
        with args.csv.open("w", newline="") as output:
            writer = csv.writer(output, lineterminator="\n")
            writer.writerow(("sample", "validation", "reference", "c", "rust"))
            writer.writerows(report)


if __name__ == "__main__":
    main()
