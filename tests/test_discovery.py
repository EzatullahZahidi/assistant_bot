import unittest

from whale_security.discovery import extract_route_candidates


class RouteExtractionTests(unittest.TestCase):
    def test_finds_route_candidates_without_calling_them(self):
        source = 'const a="/auth/check-code"; const b="/movie/{id}/details";'
        routes = extract_route_candidates(source)
        self.assertIn("/auth/check-code", routes)
        self.assertIn("/movie/{id}/details", routes)

    def test_ignores_non_route_strings(self):
        self.assertEqual(extract_route_candidates('const a="hello";'), [])


if __name__ == "__main__":
    unittest.main()
