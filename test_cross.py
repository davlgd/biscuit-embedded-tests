"""Check the object-file gates without relying on a particular toolchain."""

import unittest

from cross import ARM_RUNTIME, check_symbols, sizes


class ObjectChecks(unittest.TestCase):
    def test_imports(self):
        required = {"bs_authorize"}
        valid = "bs_authorize T a 10\nmemcpy U 0 0"
        self.assertEqual(check_symbols(valid, ARM_RUNTIME, required), ["memcpy"])
        for lines in (
            "memcpy U 0 0",
            "bs_authorize T a 0",
            valid + "\nmalloc U 0 0",
            valid + "\nextra T a 10",
            valid + "\n__udivdi3 U 0 0",
        ):
            with self.subTest(lines=lines), self.assertRaises(ValueError):
                check_symbols(lines, ARM_RUNTIME, required)

    def test_storage(self):
        self.assertEqual(sizes("header\n123 0 1 124 7c unit.o"), (123, 0, 1))
        for row in ("123 1 1 125", "123 0 2 125", "0 0 1 1", "123 0 1 125"):
            with self.subTest(row=row), self.assertRaises(ValueError):
                sizes("header\n" + row)


if __name__ == "__main__":
    unittest.main()
