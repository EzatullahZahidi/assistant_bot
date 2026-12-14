import unittest

from whale_security.scope import ScopeError, validate_target, is_in_scope_url


class ScopeTests(unittest.TestCase):
    def test_accepts_exact_https_origin(self):
        self.assertEqual(validate_target("https://nextm.me/"), "https://nextm.me/")

    def test_rejects_other_host(self):
        with self.assertRaises(ScopeError):
            validate_target("https://appnxm.com/")

    def test_rejects_subdomain(self):
        with self.assertRaises(ScopeError):
            validate_target("https://api.nextm.me/")

    def test_rejects_http(self):
        with self.assertRaises(ScopeError):
            validate_target("http://nextm.me/")

    def test_rejects_path(self):
        with self.assertRaises(ScopeError):
            validate_target("https://nextm.me/api")

    def test_url_scope(self):
        self.assertTrue(is_in_scope_url("https://nextm.me/assets/app.js"))
        self.assertFalse(is_in_scope_url("https://evil.example/"))


if __name__ == "__main__":
    unittest.main()
