#!/usr/bin/env python3
"""Offline checks for the vlesskey/openkeys key-index adapters."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import key_site_adapter as adapter  # noqa: E402
import outlinekeys_adapter as outlinekeys  # noqa: E402
import singbox_pipeline.collect as pipeline_collect  # noqa: E402

assert adapter.MAX_PAGES == 5, "vlesskey/openkeys must cap at 5 pages"
assert outlinekeys.MAX_PAGES == 10, "outlinekeys must cap at 10 pages"
assert pipeline_collect.collect_v2nodes.__defaults__ == (10,), "v2nodes must cap at 10 pages"


class Response:
    def __init__(self, text: str, status: int = 200):
        self.text = text
        self.status_code = status

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


class Session:
    def __init__(self, pages: dict[str, Response]):
        self.pages = pages
        self.calls: list[str] = []
        self.headers: dict[str, str] = {}

    def get(self, url: str, timeout: float):
        self.calls.append(url)
        if url not in self.pages:
            raise RuntimeError(f"unexpected URL {url}")
        return self.pages[url]


def listing(base: str, *ids: int) -> str:
    body = "\n".join(f'<a href="/key/{key_id}/">#{key_id}</a>' for key_id in ids)
    return f"<html><body>{body}</body></html>"


def detail(uri: str) -> str:
    return f"<html><body><textarea>{uri}</textarea></body></html>"


NOW = datetime(2026, 9, 15, 0, 0, tzinfo=timezone.utc)

with tempfile.TemporaryDirectory() as tmp:
    for site, base in adapter.SITES.items():
        cache = Path(tmp) / f"{site}.json"
        first = Session({
            base: Response(listing(base, 12, 11, 10)),
            f"{base}?page=2": Response(listing(base, 9, 8)),
            f"{base}key/10/": Response(detail("trojan://ten@example.com:443")),
            f"{base}key/11/": Response(detail("ss://YWVzLTI1Ni1nY206cGFzcw@example.com:443")),
            f"{base}key/12/": Response(detail("vless://twelve@example.com:443")),
            f"{base}key/8/": Response("gone", 404),
        })
        rows = adapter.collect_key_site(site, session=first, path=cache, now=NOW,
                                        max_pages=2)
        schemes = {row["url"].split("://", 1)[0] for row in rows}
        assert schemes == {"vless", "trojan", "ss"}, (site, schemes)
        assert f"{base}key/9/" not in first.calls  # already known id, not re-fetched

        cached = Session({})
        assert adapter.collect_key_site(site, session=cached, path=cache,
                                        now=NOW + timedelta(hours=12)) == rows
        assert cached.calls == []

        second = Session({
            base: Response(listing(base, 14, 13, 12)),
            f"{base}key/13/": Response(detail("vless://thirteen@example.net:443")),
            f"{base}key/14/": Response(detail("vmess://fourteen")),
        })
        rows2 = adapter.collect_key_site(site, session=second, path=cache,
                                         now=NOW + timedelta(hours=25), max_pages=2)
        schemes2 = {row["url"].split("://", 1)[0] for row in rows2}
        assert schemes2 == {"vless", "vmess"}, (site, schemes2)
        assert f"{base}key/13/" in second.calls
        assert f"{base}key/12/" not in second.calls  # old key not re-fetched

print("OK key-site adapters (vlesskey + openkeys)")
