"""Fast tests that need no network. Run: python -m unittest discover tests"""
import io
import os
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from domainscope import cli as domainscope  # noqa: E402
from domainscope import nmapimport  # noqa: E402
from domainscope import org  # noqa: E402
from domainscope import usernames  # noqa: E402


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


SAMPLE = os.path.join(os.path.dirname(__file__), "sample_nmap.xml")


def _cve(criteria, **bounds):
    return {"configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": criteria, **bounds}]}]}]}


class TestNmapImport(unittest.TestCase):
    def test_parse_open_ports_only(self):
        hosts = nmapimport.parse_nmap_xml(SAMPLE)
        self.assertEqual(len(hosts), 1)  # down host skipped
        self.assertEqual(hosts[0]["address"], "192.0.2.10")
        self.assertEqual([p["port"] for p in hosts[0]["ports"]], [22, 80, 8080])  # closed 443 skipped

    def test_cpe_conversion(self):
        self.assertEqual(nmapimport.cpe22_to_23("cpe:/a:apache:http_server:2.4.49"),
                         "cpe:2.3:a:apache:http_server:2.4.49")
        self.assertIsNone(nmapimport.cpe22_to_23("cpe:/o:linux:linux_kernel"))  # no version

    def test_version_ranges(self):
        a = nmapimport._affects
        star = "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"
        self.assertTrue(a(_cve(star, versionEndIncluding="2.4.52"), "apache", "http_server", "2.4.49"))
        self.assertFalse(a(_cve(star, versionEndExcluding="2.4.49"), "apache", "http_server", "2.4.49"))
        self.assertTrue(a(_cve(star, versionStartIncluding="2.4.0", versionEndExcluding="2.4.56"),
                          "apache", "http_server", "2.4.49"))
        self.assertFalse(a(_cve(star), "apache", "http_server", "2.4.49"))  # unbounded wildcard: too vague
        self.assertTrue(a(_cve("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"),
                          "apache", "http_server", "2.4.49"))
        self.assertFalse(a(_cve("cpe:2.3:a:apache:http_server:2.4.50:*:*:*:*:*:*:*"),
                           "apache", "http_server", "2.4.49"))

    def test_openssh_patch_versions(self):
        a = nmapimport._affects
        star = "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"
        self.assertTrue(a(_cve(star, versionEndExcluding="9.3p2"), "openbsd", "openssh", "8.2p1"))
        self.assertFalse(a(_cve(star, versionEndExcluding="8.2p1"), "openbsd", "openssh", "8.2p1"))
        self.assertTrue(a(_cve("cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*"), "openbsd", "openssh", "8.2p1"))

    def test_import_without_cve_lookup(self):
        report = nmapimport.import_nmap(SAMPLE, cve_lookup=False)
        self.assertEqual(report["hosts"][0]["ports"][1]["product"], "Apache httpd")

    def test_rejects_non_nmap_xml(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False) as f:
            f.write("<notnmap/>")
        try:
            with self.assertRaises(ValueError):
                nmapimport.parse_nmap_xml(f.name)
        finally:
            os.unlink(f.name)


class TestOrg(unittest.TestCase):
    def test_search_links_encode_domain(self):
        links = org.search_links("example.com")
        self.assertIn("site:example.com", links["Exposed documents"]["query"])
        self.assertTrue(links["Exposed documents"]["google"].startswith("https://www.google.com/search?q="))


if __name__ == "__main__":
    unittest.main()
