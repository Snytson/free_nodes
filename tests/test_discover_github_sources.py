#!/usr/bin/env python3
"""Offline checks for the GitHub subscription discovery helpers."""
import base64
import sys
import unittest
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import discover_github_sources as discovery  # noqa: E402


class ClassifyTests(unittest.TestCase):
    def test_plain_node_list(self):
        text = "vmess://abc\nvless://u@h:443?security=tls#n\n"
        kind, payload = discovery.classify(text)
        self.assertEqual(kind, "nodes")
        self.assertEqual(len(payload), 2)

    def test_base64_node_list_is_decoded(self):
        raw = "vless://11111111-1111-1111-1111-111111111111@a.example:443#a\n"
        encoded = base64.b64encode(raw.encode()).decode()
        kind, payload = discovery.classify(encoded)
        self.assertEqual(kind, "nodes")
        self.assertTrue(payload[0].startswith("vless://"))

    def test_clash_yaml_is_flagged(self):
        text = "proxies:\n  - {name: a, type: vless, server: a.example, port: 443}\n"
        self.assertEqual(discovery.classify(text), ("clash", []))

    def test_subscription_urls_are_extracted(self):
        text = ("订阅：https://raw.githubusercontent.com/o/r/main/sub.txt\n"
                "镜像 https://raw.githubusercontent.com/a/b/main/sub.yaml\n"
                "非 raw：https://mirror.example/sub/xyz\n")
        kind, payload = discovery.classify(text)
        self.assertEqual(kind, "urls")
        self.assertEqual(payload, ["https://raw.githubusercontent.com/o/r/main/sub.txt",
                                   "https://raw.githubusercontent.com/a/b/main/sub.yaml"])

    def test_readme_noise_is_ignored(self):
        text = ("[![build](https://img.shields.io/badge/x)](https://github.com/o/r/actions)\n"
                "见 https://github.com/o/r/releases 或 https://t.me/channel\n")
        self.assertEqual(discovery.classify(text), ("none", []))

    def test_empty_body(self):
        self.assertEqual(discovery.classify("  \n"), ("none", []))


class BareEndpointTests(unittest.TestCase):
    def test_bare_ip_ports_are_detected(self):
        for url in ("http://121.43.154.123:9080", "http://121.43.154.123:9080/",
                    "https://1.2.3.4:443", "https://[2001:db8::1]:8443"):
            with self.subTest(url=url):
                self.assertTrue(discovery.is_bare_ip_endpoint(url))

    def test_paths_and_hosts_are_kept(self):
        for url in ("http://1.2.3.4:8080/sub", "https://example.com:443",
                    "https://raw.githubusercontent.com/o/r/main/sub.txt"):
            with self.subTest(url=url):
                self.assertFalse(discovery.is_bare_ip_endpoint(url))

    def test_extract_and_remote_check_drop_bare_endpoints(self):
        text = ("proxy http://121.43.154.123:9080\n"
                "feed https://raw.githubusercontent.com/o/r/main/sub.txt\n")
        self.assertEqual(discovery.extract_urls(text),
                         ["https://raw.githubusercontent.com/o/r/main/sub.txt"])
        self.assertEqual(
            discovery.extract_urls(text, raw_only=False),
            ["https://raw.githubusercontent.com/o/r/main/sub.txt"])
        self.assertEqual(discovery.remote_source_kind("http://121.43.154.123:9080"), "")


class HtmlSuffixTests(unittest.TestCase):
    def test_html_paths_are_detected(self):
        for url in ("https://example.com/index.html", "https://example.com/list.HTM",
                    "https://raw.githubusercontent.com/o/r/main/page.html"):
            with self.subTest(url=url):
                self.assertTrue(discovery.is_html_url(url))

    def test_non_html_paths_are_kept(self):
        for url in ("https://example.com/sub.txt", "https://example.com/sub",
                    "https://example.com/page?file=a.html"):
            with self.subTest(url=url):
                self.assertFalse(discovery.is_html_url(url))

    def test_extract_and_remote_check_drop_html(self):
        text = ("page https://example.com/index.html\n"
                "feed https://raw.githubusercontent.com/o/r/main/sub.txt\n")
        self.assertEqual(
            discovery.extract_urls(text, raw_only=False),
            ["https://raw.githubusercontent.com/o/r/main/sub.txt"])
        self.assertEqual(discovery.remote_source_kind("https://example.com/index.html"), "")


class ProxyPrefixTests(unittest.TestCase):
    def test_wrapped_raw_url_is_unwrapped(self):
        cases = {
            "https://ghproxy.net/https://raw.githubusercontent.com/o/r/main/sub.txt":
                "https://raw.githubusercontent.com/o/r/main/sub.txt",
            "https://gh-proxy.com/raw.githubusercontent.com/o/r/main/clash.yaml":
                "https://raw.githubusercontent.com/o/r/main/clash.yaml",
            "https://ghfast.top/https://raw.githubusercontent.com/free18/v2ray/refs/heads/main/v.txt":
                "https://raw.githubusercontent.com/free18/v2ray/refs/heads/main/v.txt",
            "https://ghproxy.net/https%3A%2F%2Fraw.githubusercontent.com%2Fo%2Fr%2Fmain%2Fsub.txt":
                "https://raw.githubusercontent.com/o/r/main/sub.txt",
        }
        for wrapped, expected in cases.items():
            with self.subTest(url=wrapped):
                result = discovery.strip_proxy_prefix(wrapped)
                self.assertEqual(result, expected)
                self.assertTrue(discovery.allowed_source_url(result))

    def test_jsdelivr_gh_url_is_restored_to_raw(self):
        cases = {
            "https://cdn.jsdelivr.net/gh/free18/v2ray@main/sub.txt":
                "https://raw.githubusercontent.com/free18/v2ray/main/sub.txt",
            "https://cdn.jsdelivr.net/gh/owner/repo/sub.yaml":
                "https://raw.githubusercontent.com/owner/repo/HEAD/sub.yaml",
            "https://fastly.jsdelivr.net/gh/o/r@v1.0.0/list.json":
                "https://raw.githubusercontent.com/o/r/v1.0.0/list.json",
        }
        for wrapped, expected in cases.items():
            with self.subTest(url=wrapped):
                result = discovery.strip_proxy_prefix(wrapped)
                self.assertEqual(result, expected)
                self.assertTrue(discovery.allowed_source_url(result))

    def test_jsdelivr_npm_url_is_left_alone(self):
        url = "https://cdn.jsdelivr.net/npm/geolite2-country/GeoLite2-Country.mmdb.gz"
        self.assertEqual(discovery.strip_proxy_prefix(url), url)

    def test_wrapped_github_url_is_unwrapped_but_not_a_source(self):
        result = discovery.strip_proxy_prefix("https://ghproxy.net/https://gitHub.com/o/r")
        self.assertEqual(result, "https://github.com/o/r")
        self.assertFalse(discovery.allowed_source_url(result))

    def test_unwrapped_urls_are_left_alone(self):
        for url in ("https://raw.githubusercontent.com/o/r/main/sub.txt",
                    "https://sub.example.test/list.txt",
                    "https://example.test/https://other.test/a.txt"):
            with self.subTest(url=url):
                self.assertEqual(discovery.strip_proxy_prefix(url), url)

    def test_extract_and_merge_unwrap(self):
        text = "镜像 https://ghproxy.net/https://raw.githubusercontent.com/o/r/main/sub.txt\n"
        self.assertEqual(discovery.extract_urls(text),
                         ["https://raw.githubusercontent.com/o/r/main/sub.txt"])
        merged, added = discovery.merge([], [
            {"name": "wrapped", "url": "https://ghproxy.net/https://raw.githubusercontent.com/a/b/main/c.yaml"},
        ], cap=5)
        self.assertEqual(added[0]["url"], "https://raw.githubusercontent.com/a/b/main/c.yaml")
        self.assertEqual(added[0]["format"], "clash_yaml")


class MergeTests(unittest.TestCase):
    def test_dedupes_existing_urls_and_caps(self):
        existing = [{"name": "known", "url": "https://raw.githubusercontent.com/o/r/main/sub.txt"}]
        discovered = [
            {"name": "gh-o-r-sub", "url": "https://raw.githubusercontent.com/o/r/main/sub.txt/"},
            {"name": "gh-a-b-sub", "url": "https://raw.githubusercontent.com/a/b/main/sub.txt"},
            {"name": "gh-a-b-sub", "url": "https://example.test/subscription"},
            {"name": "gh-c-d-sub", "url": "https://raw.githubusercontent.com/c/d/main/sub.json"},
        ]
        merged, added = discovery.merge(existing, discovered, cap=2)
        self.assertEqual(len(added), 2)
        self.assertEqual(len(merged), 3)
        names = [item["name"] for item in added]
        self.assertEqual(len(set(names)), 2)

    def test_format_is_preserved(self):
        merged, added = discovery.merge([], [
            {"name": "gh-x", "url": "https://raw.githubusercontent.com/x/y/main/c.yaml",
             "format": "clash_yaml"},
        ], cap=5)
        self.assertEqual(added[0]["format"], "clash_yaml")
        self.assertEqual(merged[0]["url"], "https://raw.githubusercontent.com/x/y/main/c.yaml")

    def test_blocked_urls_are_not_readded(self):
        url = "https://raw.githubusercontent.com/x/y/main/sub.txt"
        merged, added = discovery.merge([], [{"name": "gh-x", "url": url}], cap=5, blocked={url})
        self.assertEqual(added, [])
        self.assertEqual(merged, [])

    def test_placeholder_urls_are_rejected(self):
        merged, added = discovery.merge([], [
            {"name": "gh-a", "url": "https://raw.githubusercontent.com/YOUR_USERNAME/YOUR_REPO/main/sub.txt"},
            {"name": "gh-b", "url": "https://example.com/sub?token=x"},
            {"name": "gh-c", "url": "http://127.0.0.1:8080/sub"},
            {"name": "gh-d", "url": "https://raw.githubusercontent.com/real/user/main/sub.base64"},
            {"name": "gh-e", "url": "https://raw.githubusercontent.com/real/user/main/sub"},
        ], cap=9)
        self.assertEqual([item["name"] for item in added], ["gh-e"])

    def test_non_raw_url_needs_content_verification(self):
        url = "https://sub.example.test/list.txt"
        item = {"name": "remote", "url": url}
        merged, added = discovery.merge([], [item], cap=5)
        self.assertEqual(added, [])

        _, added = discovery.merge([], [item], cap=5,
                                    verified={discovery.normalize_url(url).lower()})
        self.assertEqual([entry["url"] for entry in added], [url])

    def test_placeholder_paths_are_not_scanned(self):
        tree = [{"type": "blob", "path": "configs.example.txt", "size": 10},
                {"type": "blob", "path": "sub.txt", "size": 10}]
        self.assertEqual(discovery.candidate_paths(tree), ["sub.txt"])

    def test_invalid_scheme_is_rejected(self):
        merged, added = discovery.merge([], [{"name": "bad", "url": "ftp://example.test/x"}], cap=5)
        self.assertEqual(added, [])
        self.assertEqual(merged, [])


class UrlRuleTests(unittest.TestCase):
    def test_no_suffix_raw_urls_are_allowed(self):
        for url in (
            "https://raw.githubusercontent.com/mfuu/FreeProxies/main/sub",
            "https://raw.githubusercontent.com/mfuu/FreeProxies/main/v2",
        ):
            self.assertTrue(discovery.allowed_source_url(url), url)
            self.assertEqual(discovery.source_format(url), "")

    def test_yaml_urls_are_clash_sources(self):
        self.assertEqual(
            discovery.source_format("https://raw.githubusercontent.com/o/r/main/clash.yaml"),
            "clash_yaml",
        )
        self.assertEqual(
            discovery.source_format("https://raw.githubusercontent.com/o/r/main/sub.yml"),
            "clash_yaml",
        )

    def test_only_raw_github_with_supported_suffix(self):
        allowed = [
            "https://raw.githubusercontent.com/o/r/main/sub.txt",
            "https://raw.githubusercontent.com/o/r/main/sub.yml",
            "https://raw.githubusercontent.com/o/r/main/sub.yaml",
            "https://raw.githubusercontent.com/o/r/main/sub.json",
            "https://raw.githubusercontent.com/o/r/main/subscription",
        ]
        rejected = [
            "https://github.com/o/r/raw/main/sub.txt",
            "https://raw.githubusercontent.com/o/r/main/sub.base64",
            "https://raw.githubusercontent.com/o/r/main/sub.md",
            "https://raw.githubusercontent.com/o/r/main/sub.html",
            "http://raw.githubusercontent.com/o/r/main/sub.txt",
        ]
        for url in allowed:
            self.assertTrue(discovery.allowed_source_url(url), url)
        for url in rejected:
            self.assertFalse(discovery.allowed_source_url(url), url)


class DiscoverTests(unittest.TestCase):
    def setUp(self):
        self._api_json = discovery.api_json
        self._fetch = discovery.fetch
        self._fetch_deadline = discovery.fetch_with_deadline

    def tearDown(self):
        discovery.api_json = self._api_json
        discovery.fetch = self._fetch
        discovery.fetch_with_deadline = self._fetch_deadline

    def test_non_raw_subscription_is_kept_only_with_proxy_body(self):
        url = "https://sub.example.test/list.txt"
        discovery.api_json = lambda url_, token, **kwargs: {
            "tree": [{"type": "blob", "path": "sub.txt", "size": 100}]
        }
        discovery.fetch = lambda url_, token, **kwargs: f"订阅 {url}\n".encode()
        discovery.fetch_with_deadline = lambda url_, **kwargs: b"<html>no proxy</html>"
        found = discovery.discover({"full_name": "o/r", "default_branch": "main"}, None)
        self.assertEqual(found, [])

        discovery.fetch_with_deadline = lambda url_, **kwargs: b"vless://a@b:443#n\n"
        found = discovery.discover({"full_name": "o/r", "default_branch": "main"}, None)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["url"], url)
        self.assertTrue(found[0]["_verified"])

    def test_extract_urls_can_include_other_domains(self):
        text = "raw https://raw.githubusercontent.com/o/r/main/sub.txt\nother https://sub.example.test/x\n"
        self.assertEqual(discovery.extract_urls(text), ["https://raw.githubusercontent.com/o/r/main/sub.txt"])
        self.assertEqual(discovery.extract_urls(text, raw_only=False),
                         ["https://raw.githubusercontent.com/o/r/main/sub.txt",
                          "https://sub.example.test/x"])

    def test_dedicated_sites_are_never_generic_sources(self):
        for url in (
            "https://vlesskey.com/",
            "https://openkeys.net/key/799/",
            "https://outlinekeys.com/",
            "https://www.v2nodes.com/servers/x",
        ):
            self.assertTrue(discovery.is_dedicated_site(url), url)
            self.assertNotIn(url, discovery.extract_urls(f"link: {url}", raw_only=False))
            self.assertEqual(discovery.remote_source_kind(url, timeout=1), "")

    def test_yaml_raw_file_is_marked_as_clash(self):
        discovery.api_json = lambda url, token, **kwargs: {
            "tree": [{"type": "blob", "path": "clash.yaml", "size": 100}]
        }
        discovery.fetch = lambda url, token, **kwargs: (
            b"proxies:\n  - {name: a, type: vless, server: a.example, port: 443}\n"
        )
        found = discovery.discover({"full_name": "o/r", "default_branch": "main"}, None)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["format"], "clash_yaml")
        self.assertTrue(found[0]["url"].startswith("https://raw.githubusercontent.com/o/r/main/"))


class PathTests(unittest.TestCase):
    def test_candidate_paths_are_bounded(self):
        tree = [{"type": "blob", "path": f"sub/list{i}.txt", "size": 100} for i in range(20)]
        tree += [{"type": "blob", "path": "logo.png", "size": 100},
                 {"type": "tree", "path": "sub", "size": 0},
                 {"type": "blob", "path": "docs/v2ray.txt", "size": 100},
                 {"type": "blob", "path": "raw/subscription", "size": 100},
                 {"type": "blob", "path": "mfuu/FreeProxies/v2", "size": 100},
                 {"type": "blob", "path": "sub/list.b64", "size": 100}]
        chosen = discovery.candidate_paths(tree, limit=30)
        self.assertNotIn("logo.png", chosen)
        self.assertNotIn("sub/list.b64", chosen)
        self.assertIn("docs/v2ray.txt", chosen)
        self.assertIn("raw/subscription", chosen)
        self.assertIn("mfuu/FreeProxies/v2", chosen)

    def test_normalize_url_ignores_case_and_trailing_slash(self):
        self.assertEqual(discovery.normalize_url("https://Example.TEST/a/"),
                         "https://example.test/a")


class RemoteValidationTests(unittest.TestCase):
    def setUp(self):
        self._fetch_deadline = discovery.fetch_with_deadline

    def tearDown(self):
        discovery.fetch_with_deadline = self._fetch_deadline

    def test_node_body_is_accepted(self):
        discovery.fetch_with_deadline = lambda url, **kw: b"vless://a@b:443#n\nvmess://abc\n"
        self.assertEqual(
            discovery.remote_source_kind("https://sub.example.test/list.txt", timeout=1),
            "nodes",
        )

    def test_base64_body_is_accepted(self):
        raw = b"trojan://pass@example.test:443#n\n"
        encoded = base64.b64encode(raw).decode().encode()
        discovery.fetch_with_deadline = lambda url, **kw: encoded
        self.assertEqual(
            discovery.remote_source_kind("https://sub.example.test/sub", timeout=1), "nodes"
        )

    def test_clash_body_is_accepted_as_clash(self):
        body = b"proxies:\n  - {name: a, type: vless, server: a.test, port: 443}\n"
        discovery.fetch_with_deadline = lambda url, **kw: body
        self.assertEqual(
            discovery.remote_source_kind("https://sub.example.test/clash.yaml", timeout=1), "clash"
        )

    def test_html_body_is_rejected(self):
        discovery.fetch_with_deadline = lambda url, **kw: b"<html><body>hello</body></html>"
        self.assertEqual(
            discovery.remote_source_kind("https://example.test/index.html", timeout=1), ""
        )

    def test_timeout_is_rejected(self):
        def slow(url, **kw):
            raise TimeoutError("over 5s")

        discovery.fetch_with_deadline = slow
        self.assertEqual(
            discovery.remote_source_kind("https://slow.example.test/sub", timeout=1), ""
        )

    def test_raw_bad_suffix_is_not_rescued_by_body(self):
        discovery.fetch_with_deadline = lambda url, **kw: b"vless://a@b:443#n"
        url = "https://raw.githubusercontent.com/o/r/main/sub.base64"
        self.assertEqual(discovery.remote_source_kind(url, timeout=1), "")
        self.assertEqual(discovery.validate_remote_sources([url], timeout=1), {})

    def test_batch_check_returns_kinds_by_normalized_url(self):
        bodies = {
            "https://sub.example.test/a.txt": b"vless://a@b:443#n",
            "https://sub.example.test/b.txt": b"not a proxy",
        }
        discovery.fetch_with_deadline = lambda url, **kw: bodies[url]
        result = discovery.validate_remote_sources(
            ["https://sub.example.test/a.txt", "https://sub.example.test/a.txt/",
             "https://sub.example.test/b.txt"],
            timeout=1, workers=2,
        )
        self.assertEqual(result, {"https://sub.example.test/a.txt": "nodes"})


class RetryTests(unittest.TestCase):
    def setUp(self):
        self._fetch = discovery.fetch

    def tearDown(self):
        discovery.fetch = self._fetch

    def test_api_json_retries_transient_failures(self):
        calls = {"count": 0}

        def flaky(url, token, **kwargs):
            calls["count"] += 1
            if calls["count"] < 3:
                raise OSError("connection reset")
            return b'{"ok": true}'

        discovery.fetch = flaky
        payload = discovery.api_json("https://api.test/x", None, attempts=3, delay=0)
        self.assertEqual(payload, {"ok": True})
        self.assertEqual(calls["count"], 3)

    def test_api_json_gives_up_after_attempts(self):
        def down(url, token, **kwargs):
            raise OSError("down")

        discovery.fetch = down
        with self.assertRaises(OSError):
            discovery.api_json("https://api.test/x", None, attempts=2, delay=0)


class SearchTests(unittest.TestCase):
    def setUp(self):
        self._api_json = discovery.api_json

    def tearDown(self):
        discovery.api_json = self._api_json

    def test_search_returns_partial_results_when_a_page_fails(self):
        pages = [{f"full_name": f"o/r{i}"} for i in range(2)]

        def fake(url, token, **kwargs):
            page = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["page"][0]
            if page == "1":
                return {"items": pages}
            raise OSError("truncated")

        discovery.api_json = fake
        repos = discovery.search_repositories("v2ray", 300, None)
        self.assertEqual([item["full_name"] for item in repos], ["o/r0", "o/r1"])


if __name__ == "__main__":
    unittest.main()
