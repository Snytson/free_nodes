#!/usr/bin/env python3
"""Adapters for key-listing sites whose index pages contain no proxy links.

``vlesskey.com`` and ``openkeys.net`` publish a paginated index of
``/key/<id>/`` pages. The real share links live in the detail pages, so they
must not be treated as ordinary subscriptions by the generic collector.

The adapter keeps a small daily cache per site: it remembers the highest key
id already fetched and only visits newer keys (plus previous failures). This
avoids re-downloading the whole archive on every catalog refresh.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import time
from urllib.parse import urljoin, urlparse

import requests
from share_link_extractor import extract_uri_records

ROOT = Path(__file__).resolve().parents[1]
SITES = {
    "vlesskey": "https://vlesskey.com/",
    "openkeys": "https://openkeys.net/",
}
CACHE_DIR = ROOT / "output" / "metadata"
WINDOW_SECONDS = 24 * 60 * 60
MAX_PAGES = 5  # never crawl more than five index pages per site
MAX_WORKERS = 8
REQUEST_TIMEOUT = 15
REQUEST_DELAY_SECONDS = 0.05

KEY_PATH = re.compile(r"/key/(\d+)/?$")
UA = "Mozilla/5.0 (compatible; VPN-Nodes/1.0)"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def cache_path(site: str) -> Path:
    return CACHE_DIR / f"{site}_daily_cache.json"


def parse_listing(html: str, base_url: str) -> list[tuple[int, str]]:
    """Return (key_id, absolute url) pairs found on one index page."""
    from bs4 import BeautifulSoup

    base_host = (urlparse(base_url).hostname or "").lower()
    soup = BeautifulSoup(html, "html.parser")
    found: dict[int, str] = {}
    for anchor in soup.find_all("a", href=True):
        absolute = urljoin(base_url, anchor.get("href", ""))
        parsed = urlparse(absolute)
        if (parsed.hostname or "").lower() != base_host:
            continue
        match = KEY_PATH.match(parsed.path)
        if not match:
            continue
        key_id = int(match.group(1))
        found.setdefault(key_id, absolute)
    return sorted(found.items())


def _load_cache(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_cache(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _discover(session: requests.Session, base_url: str, last_key_id: int | None,
              max_pages: int) -> tuple[list[tuple[int, str]], int | None]:
    selected: list[tuple[int, str]] = []
    newest_seen = last_key_id
    boundary_found = False
    first_page_min: int | None = None
    for page in range(1, max(1, max_pages) + 1):
        url = base_url if page == 1 else f"{base_url}?page={page}"
        response = session.get(url, timeout=REQUEST_TIMEOUT)
        response.raise_for_status()
        refs = parse_listing(response.text, base_url)
        if not refs:
            if page == 1:
                raise RuntimeError(f"{base_url} index contained no key links")
            boundary_found = True
            break
        page_ids = [key_id for key_id, _ in refs]
        page_min, page_max = min(page_ids), max(page_ids)
        newest_seen = page_max if newest_seen is None else max(newest_seen, page_max)
        cursor = last_key_id if last_key_id is not None else first_page_min
        selected.extend(item for item in refs if cursor is None or item[0] > cursor)
        if page == 1:
            first_page_min = page_min
        elif page_min < (first_page_min or 0):
            boundary_found = True
            break
        if last_key_id is not None and page_min <= last_key_id:
            boundary_found = True
            break
        time.sleep(REQUEST_DELAY_SECONDS)
    if not boundary_found and max_pages > 1:
        # Reaching the page cap is normal: stop cleanly instead of failing the
        # whole source. The next run resumes from the highest key id seen.
        print(f"INFO {base_url}: reached {max_pages}-page cap before id boundary")
    return sorted({key_id: url for key_id, url in selected}.items()), newest_seen


def _fetch_detail(session: requests.Session, url: str) -> list[dict]:
    response = session.get(url, timeout=REQUEST_TIMEOUT)
    response.raise_for_status()
    records = extract_uri_records(response.text, html_source=True)
    return [{"url": record.uri, **record.source_fields()} for record in records]


def collect_key_site(site: str, *, session: requests.Session | None = None,
                     path: Path | None = None, now: datetime | None = None,
                     max_pages: int = MAX_PAGES,
                     workers: int = MAX_WORKERS) -> list[dict]:
    if site not in SITES:
        raise ValueError(f"unknown key site: {site}")
    max_pages = max(1, min(MAX_PAGES, int(max_pages)))
    base_url = SITES[site]
    path = path or cache_path(site)
    now = now or _utc_now()
    cache = _load_cache(path)
    last_attempt = _parse_iso(cache.get("last_attempt_at"))
    if last_attempt is not None and 0 <= (now - last_attempt).total_seconds() < WINDOW_SECONDS:
        rows = cache.get("rows") or []
        print(f"INFO {site}: using daily cache nodes={len(rows)}")
        return rows

    last_key_id = cache.get("last_key_id") if isinstance(cache.get("last_key_id"), int) else None
    pending: dict[int, str] = {}
    for item in cache.get("pending") or []:
        if isinstance(item, dict) and isinstance(item.get("key_id"), int) and isinstance(item.get("url"), str):
            pending[item["key_id"]] = item["url"]

    own_session = session is None
    session = session or requests.Session()
    session.headers.update({"User-Agent": UA, "Accept": "text/html,application/xhtml+xml"})
    attempt_at = _iso(now)
    try:
        discovered, newest_seen = _discover(session, base_url, last_key_id, max_pages)
        refs = dict(pending)
        refs.update(dict(discovered))
        rows: list[dict] = []
        seen_uris: set[str] = set()
        failed: list[dict] = []
        with ThreadPoolExecutor(max_workers=max(1, min(workers, len(refs)))) as pool:
            futures = {pool.submit(_fetch_detail, session, url): (key_id, url)
                       for key_id, url in sorted(refs.items())}
            for future in as_completed(futures):
                key_id, url = futures[future]
                try:
                    for record in future.result():
                        uri = record["url"]
                        if uri not in seen_uris:
                            seen_uris.add(uri)
                            rows.append(record)
                except Exception as exc:  # noqa: BLE001 - one dead key page must not abort
                    failed.append({"key_id": key_id, "url": url, "error": str(exc)[:300]})
        _write_cache(path, {
            "version": 1,
            "last_attempt_at": attempt_at,
            "last_success_at": attempt_at,
            "last_key_id": newest_seen,
            "pending": failed,
            "rows": rows,
        })
        print(f"OK {site}: new_keys={len(discovered)} retried={len(pending)} "
              f"nodes={len(rows)} pending={len(failed)} cursor={newest_seen}")
        return rows
    except Exception as exc:
        fallback_rows = cache.get("rows") or []
        state = dict(cache)
        state.update({"version": 1, "last_attempt_at": attempt_at, "last_error": str(exc)[:500]})
        _write_cache(path, state)
        if fallback_rows:
            print(f"WARN {site}: refresh failed; using previous daily cache nodes={len(fallback_rows)} error={exc}")
            return fallback_rows
        raise
    finally:
        if own_session:
            session.close()


def collect_vlesskey(**kwargs) -> list[dict]:
    return collect_key_site("vlesskey", **kwargs)


def collect_openkeys(**kwargs) -> list[dict]:
    return collect_key_site("openkeys", **kwargs)
