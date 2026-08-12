import unittest

from app import run_diagnostic


class AppTests(unittest.TestCase):
    def test_diagnostic(self) -> None:
        self.assertEqual(run_diagnostic("printf hello"), "hello")


if __name__ == "__main__":
    unittest.main()
