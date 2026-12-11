"""Fast tests that need no network. Run: python -m unittest discover tests"""
import io
import os
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import domainscope  # noqa: E402
import org  # noqa: E402
import usernames  # noqa: E402


class FakeResp:
    def __init__(self, status, body):
        self.status, self._body = status, body.encode()

    def read(self, *_):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False


class TestCli(unittest.TestCase):
    def test_version(self):
        with redirect_stdout(io.StringIO()) as out, self.assertRaises(SystemExit):
            domainscope.main(["-V"])
        self.assertIn(domainscope.__version__, out.getvalue())

    def test_unknown_module_rejected(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            domainscope.main(["example.com", "-m", "nope"])

    def test_no_target_rejected(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            domainscope.main([])

    def test_self_check_runs(self):
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(domainscope.main(["--self-check"]), 0)
        self.assertIn("Have I Been Pwned", out.getvalue())


class TestHostnameFilter(unittest.TestCase):
    def test_valid(self):
        self.assertTrue(domainscope.HOSTNAME.fullmatch("dev.example.com"))

    def test_rejects_junk(self):
        for junk in ("user@example.com", "a b.example.com", "-bad.example.com"):
            self.assertIsNone(domainscope.HOSTNAME.fullmatch(junk), junk)


class TestUsernameRules(unittest.TestCase):
    def check(self, site, status, body=""):
        def fake(*_a, **_k):
            if status >= 400:
                raise usernames.urllib.error.HTTPError("u", status, "x", {}, None)
            return FakeResp(status, body)
        with mock.patch.object(usernames.urllib.request, "urlopen", fake):
            return usernames.check_site(site, "someone")["status"]

    def test_status_rule(self):
        self.assertEqual(self.check("GitHub", 200), "found")
        self.assertEqual(self.check("GitHub", 404), "not found")
        self.assertEqual(self.check("GitHub", 429), "unknown")

    def test_status_400_rule(self):
        self.assertEqual(self.check("Bluesky", 400), "not found")

    def test_title_has(self):
        self.assertEqual(self.check("Instagram", 200, "<title>X (&#064;x) • Instagram</title>"), "found")
        self.assertEqual(self.check("Instagram", 200, "<title>Instagram</title>"), "not found")
        self.assertEqual(self.check("Instagram", 200, "<html></html>"), "unknown")

    def test_title_not(self):
        self.assertEqual(self.check("Twitch", 200, "<title>Someone - Twitch</title>"), "found")
        self.assertEqual(self.check("Twitch", 200, "<title>Twitch</title>"), "not found")

    def test_absent_null(self):
        self.assertEqual(self.check("Hacker News", 200, "null"), "not found")
        self.assertEqual(self.check("Hacker News", 200, '{"id":"pg"}'), "found")

    def test_invalid_username(self):
        with self.assertRaises(ValueError):
            usernames.username_footprint("bad name!")


class TestOrg(unittest.TestCase):
    def test_search_links_encode_domain(self):
        links = org.search_links("example.com")
        self.assertIn("site:example.com", links["Exposed documents"]["query"])
        self.assertTrue(links["Exposed documents"]["google"].startswith("https://www.google.com/search?q="))


if __name__ == "__main__":
    unittest.main()
