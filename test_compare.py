"""Regression tests of the scoring rules, independent of the two adapters."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import compare


def validation():
    return {
        "result": {"type": "ok", "value": 3},
        "authorizer_code": "allow if true;",
        "revocation_ids": ["12" * 64, "34" * 64],
    }


class Scoring(unittest.TestCase):
    def try_results(self, outputs, sample=26):
        case = (sample, "example", b"fixture", validation())
        with patch.object(compare, "run", side_effect=outputs):
            return compare.check_case("C", "Rust", b"root", 0, case)

    def test_equal_but_wrong(self):
        for result in ("allow/0", "unauthorized", "unsupported_language", ""):
            with self.subTest(result=result), self.assertRaises(ValueError):
                self.try_results([result, result])

    def test_no_extra_grant(self):
        case = validation()
        case["result"] = {
            "type": "err",
            "value": {"type": "failed_logic", "value": {"type": "unauthorized"}},
        }
        with (
            patch.object(compare, "run", side_effect=["unauthorized", "allow/0"]),
            self.assertRaises(ValueError),
        ):
            compare.check_case("C", "Rust", b"root", 0, (1, "", b"fixture", case))

    def test_unsupported_is_specific(self):
        with self.assertRaises(ValueError):
            self.try_results(["unsupported_algorithm", "unauthorized"], sample=36)

    def test_revoke_each_block(self):
        results = ["allow/3"] * 2 + ["revoked"] * 4 + ["allow/3"] * 2
        _, count = self.try_results(results)
        self.assertEqual(count, 2)
        results[5] = "allow/3"
        with self.assertRaises(ValueError):
            self.try_results(results)

    def test_archive_digest(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp, "fixture")
            path.write_bytes(b"placeholder")
            with self.assertRaisesRegex(ValueError, "biscuit-auth"):
                compare.fixtures(path)


if __name__ == "__main__":
    unittest.main()
