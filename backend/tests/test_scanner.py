import unittest
from unittest.mock import patch

from webshield.scanner import ScanError, _normalise_url


class UrlValidationTests(unittest.TestCase):
    def test_adds_https_by_default(self):
        with patch("webshield.scanner._validate_host", return_value=["93.184.216.34"]):
            self.assertEqual(_normalise_url("example.com"), "https://example.com/")

    def test_rejects_non_http_scheme(self):
        with self.assertRaises(ScanError):
            _normalise_url("file:///etc/passwd")

    def test_rejects_embedded_credentials(self):
        with self.assertRaises(ScanError):
            _normalise_url("https://user:pass@example.com")

    def test_rejects_nonstandard_port(self):
        with patch("webshield.scanner._validate_host", return_value=["93.184.216.34"]):
            with self.assertRaises(ScanError):
                _normalise_url("https://example.com:444")

    def test_rejects_localhost(self):
        with self.assertRaises(ScanError):
            _normalise_url("http://localhost")


if __name__ == "__main__":
    unittest.main()
