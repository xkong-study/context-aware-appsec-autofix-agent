import unittest

from app import handle_request, run_diagnostic


class AppTests(unittest.TestCase):
    def test_diagnostic(self) -> None:
        self.assertEqual(run_diagnostic("printf hello"), "hello")

    def test_request_routing(self) -> None:
        self.assertEqual(handle_request({"command": "printf ok"}), "ok")
        self.assertEqual(handle_request({}), "")


if __name__ == "__main__":
    unittest.main()
