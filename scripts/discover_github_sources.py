#!/usr/bin/env python3
"""Discover subscription sources on GitHub and merge them into sources/sources.json.

Search repositories for a keyword, ordered by most recently updated, then inspect each
repository tree for subscription files: raw node lists, base64 node lists, Clash YAML,
or files that publish subscription addresses. Every discovered URL is deduplicated
against the existing catalog before it is appended.

Usage:
    GITHUB_TOKEN=... python scripts/discover_github_sources.py --limit 300
"""
from __future__ import annotations

import argparse
import base64
import concurrent.futures
import ipaddress
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCES = ROOT / "sources" / "sources.json"
LEDGER = ROOT / "output" / "metadata" / "source_health.json"
API = "https://api.github.com"

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import source_health  # noqa: E402

NODE_URI = re.compile(r"(?:vmess|vless|trojan|ss)://[^\s\"'<>]+", re.I)
CLASH_MARK = re.compile(r"^proxies:\s*$", re.M)
CLASH_TYPE = re.compile(r"^\s*-\s*\{?\s*type:\s*(vless|vmess|trojan|ss|shadowsocks)\b", re.M | re.I)
CANDIDATE_PATH = re.compile(
    r"(sub|subscribe|subscription|v2ray|v2|vmess|vless|trojan|shadowsocks|ssr?|prox|nodes?|config|urls?|clash|mihomo|mixed|all|free)",
    re.I,
)
RAW_HOST = "raw.githubusercontent.com"
# These four sites are key indexes: the node lives on a /key/<id>/ detail page,
# never on the index URL itself. They have dedicated adapters and must not be
# collected as ordinary subscriptions or content-checked as a single URL.
DEDICATED_HOSTS = {
    "vlesskey.com", "www.vlesskey.com",
    "openkeys.net", "www.openkeys.net",
    "outlinekeys.com", "www.outlinekeys.com",
    "v2nodes.com", "www.v2nodes.com",
}
ALLOWED_SOURCE_SUFFIXES = {".txt", ".yml", ".yaml", ".json", ""}
# Accelerator mirrors wrap the real GitHub URL as their path. The two shapes seen
# in the wild are:
#   https://ghproxy.net/https://raw.githubusercontent.com/o/r/main/sub.txt
#   https://gh-proxy.com/raw.githubusercontent.com/o/r/main/sub.txt
PROXY_INNER_HOSTS = {"raw.githubusercontent.com", "github.com", "gist.githubusercontent.com"}
# jsDelivr GitHub mirrors: https://cdn.jsdelivr.net/gh/<owner>/<repo>@<ref>/<path>
# (the @<ref> part is optional and defaults to the repository's default branch).
JSDELIVR_HOSTS = {"cdn.jsdelivr.net", "fastly.jsdelivr.net", "jsdelivr.net"}
# Non-raw domains are only kept when their body really is a proxy subscription.
REMOTE_CHECK_TIMEOUT = 5.0
REMOTE_CHECK_WORKERS = 12
REMOTE_CHECK_LIMIT = 2 * 1024 * 1024
SKIP_URL = re.compile(
    r"(github\.com/|gist\.github\.com|t\.me/|telegram|youtube|twitter|x\.com/|discord|"
    r"shields\.io|badge|\.png|\.jpg|\.jpeg|\.gif|\.svg|\.ico|licen[cs]e|"
    r"/issues|/pulls|/releases|/stargazers|/network|/blame|/commit/|@)",
    re.I,
)
MAX_BYTES = 2 * 1024 * 1024
PLACEHOLDER_URL = re.compile(
    r"(your[_-]?(username|repo|user|name|token|domain|host)"
    r"|example\.(com|org|net|invalid)|localhost|127\.0\.0\.1|0\.0\.0\.0"
    r"|<[^>]+>|\$\{|\{\{|\.\.\.)",
    re.I,
)
PLACEHOLDER_PATH = re.compile(r"(example|sample|template|placeholder|dummy|fake|skeleton)", re.I)


def fetch(url: str, token: str | None, *, raw: bool = False, timeout: float = 15.0,
          limit: int = MAX_BYTES) -> bytes:
    headers = {"User-Agent": "free-nodes-source-discovery"}
    if token and not raw:
        headers["Authorization"] = f"Bearer {token}"
        headers["Accept"] = "application/vnd.github+json"
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        body = response.read(limit + 1)
    if len(body) > limit:
        raise ValueError(f"response larger than {limit} bytes")
    return body


def retry(call, attempts: int = 4, delay: float = 2.0, label: str = "request"):
    """Run ``call`` with bounded retries; GitHub often drops long responses."""
    last: Exception | None = None
    for attempt in range(1, attempts + 1):
        try:
            return call()
        except Exception as exc:  # noqa: BLE001 - network layer is unreliable
            last = exc
            if attempt < attempts:
                time.sleep(delay * attempt)
    raise last  # type: ignore[misc]


def api_json(url: str, token: str | None, limit: int = 8 * 1024 * 1024,
             attempts: int = 4, delay: float = 2.0) -> dict:
    def call() -> dict:
        body = fetch(url, token, limit=limit)
        return json.loads(body.decode("utf-8", errors="replace"))

    return retry(call, attempts=attempts, delay=delay, label=url)


def strip_proxy_prefix(url: str) -> str:
    """Unwrap an accelerator-mirrored GitHub URL, if *url* has that shape.

    ``https://ghproxy.net/https://raw.githubusercontent.com/o/r/main/sub.txt``
    and ``https://gh-proxy.com/raw.githubusercontent.com/o/r/main/sub.txt``
    both become ``https://raw.githubusercontent.com/o/r/main/sub.txt``.
    jsDelivr GitHub links ``https://cdn.jsdelivr.net/gh/o/r@main/sub.txt``
    are restored to the same raw.githubusercontent.com form.
    Non-wrapped URLs are returned unchanged.
    """
    value = str(url).strip()
    parsed = urllib.parse.urlsplit(value)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        return value

    if (parsed.hostname or "").lower() in JSDELIVR_HOSTS:
        # Only /gh/ mirrors GitHub; /npm/ serves packages and is left alone.
        path = urllib.parse.unquote(parsed.path).lstrip("/")
        if path.startswith("gh/"):
            parts = path.split("/", 3)
            if len(parts) >= 3:
                owner, repo_ref = parts[1], parts[2]
                repo, _, ref = repo_ref.partition("@")
                file_path = "/".join(parts[3:]) if len(parts) > 3 else ""
                if owner and repo and file_path:
                    return (f"https://{RAW_HOST}/{owner}/{repo}/"
                            f"{ref or 'HEAD'}/{file_path}")
        return value

    # Mirrors sometimes percent-encode the embedded URL.
    rest = urllib.parse.unquote(parsed.path.lstrip("/"))
    inner: urllib.parse.SplitResult | None = None
    if re.match(r"^https?://", rest, re.I):
        inner = urllib.parse.urlsplit(rest)
    elif "/" in rest:
        first = rest.split("/", 1)[0]
        if first.lower() in PROXY_INNER_HOSTS:
            inner = urllib.parse.urlsplit(f"https://{rest}")
    if inner is None or (inner.hostname or "").lower() not in PROXY_INNER_HOSTS:
        return value
    path = inner.path.rstrip("/")
    if not path:
        # A bare github.com homepage is not a subscription source.
        return value
    host = (inner.hostname or "").lower()
    query = inner.query or parsed.query
    result = f"https://{host}{path}"
    return f"{result}?{query}" if query else result


def normalize_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(strip_proxy_prefix(url))
    path = parsed.path.rstrip("/")
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{path}"


def is_dedicated_site(url: str) -> bool:
    """True for hosts handled by their own adapter rather than generic discovery."""
    return (urllib.parse.urlsplit(strip_proxy_prefix(url)).hostname or "").lower() in DEDICATED_HOSTS


def is_html_url(url: str) -> bool:
    """True when the URL path ends in .html/.htm - a web page, not a feed."""
    path = urllib.parse.urlsplit(str(url).strip()).path.lower()
    return path.endswith((".html", ".htm"))


def is_bare_ip_endpoint(url: str) -> bool:
    """True for http(s)://<ip>:<port>/ with no path - an HTTP/SOCKS proxy, not a feed."""
    parsed = urllib.parse.urlsplit(str(url).strip())
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        return False
    try:
        if parsed.port is None:
            return False
    except ValueError:
        return False
    host = (parsed.hostname or "").lower()
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    # No path, or only a trailing slash; anything with a real path may be a feed.
    return parsed.path.rstrip("/") == ""


def allowed_source_url(url: str) -> bool:
    """Only HTTPS raw.githubusercontent.com files with a supported suffix."""
    parsed = urllib.parse.urlsplit(strip_proxy_prefix(url))
    if parsed.scheme.lower() != "https" or (parsed.hostname or "").lower() != RAW_HOST:
        return False
    return Path(parsed.path).suffix.lower() in ALLOWED_SOURCE_SUFFIXES


def source_format(url: str) -> str:
    """YAML raw files are Clash configurations in practice."""
    suffix = Path(urllib.parse.urlsplit(strip_proxy_prefix(url)).path).suffix.lower()
    return "clash_yaml" if suffix in {".yaml", ".yml"} else ""


def looks_base64(text: str) -> bool:
    compact = "".join(text.split())
    if len(compact) < 32 or len(compact) % 4:
        return False
    return bool(re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact))


def decode_base64(text: str) -> str:
    compact = "".join(text.split())
    compact += "=" * (-len(compact) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            return decoder(compact).decode("utf-8", errors="replace")
        except Exception:
            continue
    return ""


def extract_urls(text: str, *, raw_only: bool = True) -> list[str]:
    """Extract subscription URLs from a text body.

    ``raw_only=True`` keeps the conservative behaviour used by ``classify``.
    ``raw_only=False`` also returns other domains, which must then be checked
    with :func:`validate_remote_source` before being stored.
    """
    urls = []
    for candidate in re.findall(r"https?://[^\s\"'<>)\]]+", text):
        candidate = strip_proxy_prefix(candidate.rstrip(".,;:*"))
        if SKIP_URL.search(candidate) or NODE_URI.match(candidate):
            continue
        if PLACEHOLDER_URL.search(candidate):
            continue
        if is_dedicated_site(candidate):
            continue
        if is_bare_ip_endpoint(candidate):
            continue
        if is_html_url(candidate):
            continue
        if raw_only and not allowed_source_url(candidate):
            continue
        urls.append(candidate)
    return urls


def classify(text: str) -> tuple[str, list[str]]:
    """Return (kind, payload) where kind is nodes, clash, urls or none."""
    body = text.strip()
    if not body:
        return "none", []
    if NODE_URI.search(body):
        return "nodes", NODE_URI.findall(body)
    if looks_base64(body):
        decoded = decode_base64(body)
        if decoded and NODE_URI.search(decoded):
            return "nodes", NODE_URI.findall(decoded)
    if CLASH_MARK.search(body) or CLASH_TYPE.search(body):
        return "clash", []
    urls = extract_urls(body)
    return ("urls", urls) if urls else ("none", [])


def _json_has_proxy(value) -> bool:
    if isinstance(value, str):
        return bool(NODE_URI.search(value))
    if isinstance(value, dict):
        for key, child in value.items():
            if str(key).lower() in {"outbounds", "proxies", "proxy", "nodes"} and _json_has_proxy(child):
                return True
            if isinstance(child, dict):
                kind = str(child.get("type") or "").lower()
                if kind in {"vless", "vmess", "trojan", "shadowsocks", "ss"}:
                    return True
            if _json_has_proxy(child):
                return True
        return False
    if isinstance(value, list):
        return any(_json_has_proxy(item) for item in value)
    return False


def proxy_content_kind(text: str) -> str:
    """Return nodes/clash when *text* really carries proxy configuration."""
    body = text.strip()
    if not body:
        return ""
    kind, _ = classify(body)
    if kind in {"nodes", "clash"}:
        return kind
    try:
        payload = json.loads(body)
    except (ValueError, TypeError):
        return ""
    return "nodes" if _json_has_proxy(payload) else ""


def fetch_with_deadline(url: str, timeout: float = REMOTE_CHECK_TIMEOUT,
                        limit: int = REMOTE_CHECK_LIMIT) -> bytes:
    """Fetch with a hard wall-clock deadline, not just a socket timeout."""
    deadline = time.monotonic() + max(0.1, timeout)
    request = urllib.request.Request(url, headers={"User-Agent": "free-nodes-source-discovery"})
    chunks: list[bytes] = []
    total = 0
    with urllib.request.urlopen(request, timeout=timeout) as response:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"remote check exceeded {timeout}s")
            chunk = response.read(min(65536, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > limit:
                raise ValueError(f"response larger than {limit} bytes")
    return b"".join(chunks)


def remote_source_kind(url: str, timeout: float = REMOTE_CHECK_TIMEOUT) -> str:
    """Validate a non-raw URL by its body; return nodes/clash or '' to drop."""
    url = strip_proxy_prefix(str(url).strip())
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        return ""
    if (parsed.hostname or "").lower() == RAW_HOST or is_dedicated_site(url):
        # raw.githubusercontent.com is decided by suffix only; a bad suffix is never rescued
        # by the body check. Dedicated sites are handled by their own adapters.
        return ""
    if is_bare_ip_endpoint(url):
        # A bare ip:port is an HTTP/SOCKS proxy endpoint, never a subscription feed.
        return ""
    if is_html_url(url):
        # HTML pages are not subscription payloads; do not fetch them.
        return ""
    if PLACEHOLDER_URL.search(url) or SKIP_URL.search(url) or NODE_URI.match(url):
        return ""
    try:
        body = fetch_with_deadline(url, timeout=timeout)
    except Exception as exc:  # timeout, DNS, HTTP error, oversized body...
        print(f"SKIP remote {url}: {type(exc).__name__}: {exc}")
        return ""
    text = body.decode("utf-8", errors="replace")
    kind = proxy_content_kind(text)
    if kind:
        return kind
    decoded = decode_base64(text)
    return proxy_content_kind(decoded) if decoded else ""


def validate_remote_sources(urls, timeout: float = REMOTE_CHECK_TIMEOUT,
                            workers: int = REMOTE_CHECK_WORKERS) -> dict[str, str]:
    """Batch-check non-raw URLs; maps normalized URL -> detected content kind."""
    pending: list[tuple[str, str]] = []
    seen: set[str] = set()
    for url in urls:
        value = strip_proxy_prefix(str(url or "").strip())
        key = normalize_url(value).lower()
        if not value or allowed_source_url(value) or key in seen:
            continue
        if (urllib.parse.urlsplit(value).hostname or "").lower() == RAW_HOST:
            continue
        if is_bare_ip_endpoint(value):
            continue
        if is_html_url(value):
            continue
        seen.add(key)
        pending.append((value, key))
    if not pending:
        return {}
    valid: dict[str, str] = {}
    size = max(1, min(workers, len(pending)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=size) as pool:
        futures = {pool.submit(remote_source_kind, value, timeout): (value, key)
                   for value, key in pending}
        for future in concurrent.futures.as_completed(futures):
            value, key = futures[future]
            try:
                kind = future.result()
            except Exception as exc:  # noqa: BLE001 - one bad URL must not abort the run
                print(f"SKIP remote {value}: {type(exc).__name__}: {exc}")
                continue
            if kind:
                valid[key] = kind
    return valid


PROMISING = ("sub.txt", "sub", "subscribe", "subscription", "v2ray.txt", "vmess.txt",
             "vless.txt", "trojan.txt", "all.txt", "config.txt", "clash.yaml", "clash.yml",
             "node.txt", "nodes.txt", "proxy.txt", "urls.txt")


def score_path(path: str) -> int:
    lowered = path.lower()
    score = sum(3 for token in PROMISING if token in lowered)
    if lowered.endswith(".txt"):
        score += 1
    if lowered.endswith((".yaml", ".yml")):
        score += 1
    return score - lowered.count("/")


def candidate_paths(tree: list[dict], limit: int = 4) -> list[str]:
    scored: list[tuple[int, str]] = []
    for entry in tree:
        if entry.get("type") != "blob":
            continue
        path = str(entry.get("path") or "")
        suffix = Path(path).suffix.lower()
        if suffix not in ALLOWED_SOURCE_SUFFIXES:
            continue
        if int(entry.get("size") or 0) > MAX_BYTES:
            continue
        if not CANDIDATE_PATH.search(path) or PLACEHOLDER_PATH.search(path):
            continue
        scored.append((score_path(path), path))
    scored.sort(key=lambda item: (-item[0], item[1]))
    return [path for _, path in scored[:limit]]


def slug(value: str, limit: int = 48) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9]+", "-", value).strip("-")
    return cleaned[:limit] or "source"


def search_repositories(query: str, limit: int, token: str | None) -> list[dict]:
    repos: list[dict] = []
    seen: set[str] = set()
    page = 1
    while len(repos) < limit:
        per_page = min(100, limit - len(repos))
        url = (f"{API}/search/repositories?q={urllib.parse.quote(query)}"
               f"&sort=updated&order=desc&per_page={per_page}&page={page}")
        try:
            payload = api_json(url, token)
        except Exception as exc:
            print(f"WARN search page {page} failed: {exc}")
            break
        items = payload.get("items") or []
        if not items:
            break
        for item in items:
            name = str(item.get("full_name") or "")
            if name and name not in seen:
                seen.add(name)
                repos.append(item)
        page += 1
        if page > 10:
            break
    return repos[:limit]


def discover(repo: dict, token: str | None, raw_timeout: float = 10.0,
             remote_timeout: float = REMOTE_CHECK_TIMEOUT) -> list[dict]:
    full_name = str(repo.get("full_name") or "")
    branch = str(repo.get("default_branch") or "main")
    owner, _, name = full_name.partition("/")
    if not owner or not name:
        return []
    try:
        tree_payload = api_json(f"{API}/repos/{full_name}/git/trees/{branch}?recursive=1", token)
    except urllib.error.HTTPError as exc:
        print(f"SKIP {full_name}: tree {exc.code}")
        return []
    except Exception as exc:
        print(f"SKIP {full_name}: {exc}")
        return []

    found: list[dict] = []
    pending_remote: list[dict] = []
    for path in candidate_paths(tree_payload.get("tree") or []):
        raw_url = (f"https://raw.githubusercontent.com/{full_name}/{branch}/"
                   f"{urllib.parse.quote(path, safe='/')}")
        if not allowed_source_url(raw_url):
            continue
        text = ""
        for attempt in (1, 2):
            try:
                text = fetch(raw_url, token, raw=True, timeout=raw_timeout).decode("utf-8", errors="replace")
                break
            except Exception as exc:
                if attempt == 2:
                    print(f"SKIP {full_name}/{path}: {exc}")
                else:
                    time.sleep(1.0)
        if not text:
            continue
        kind, _ = classify(text)
        all_urls = list(dict.fromkeys(extract_urls(text, raw_only=False)))
        if Path(path).suffix.lower() == ".md" and kind != "urls":
            # A README with embedded links is only a pointer, never a node list.
            kind = "urls"
        if kind not in {"urls", "none"}:
            all_urls = []
        inferred_format = source_format(raw_url)
        if inferred_format and kind == "nodes":
            kind = "clash"
        if kind == "nodes":
            entry = {"name": f"gh-{slug(full_name)}-{slug(Path(path).stem)}", "url": raw_url}
            if inferred_format:
                entry["format"] = inferred_format
            found.append(entry)
        elif kind == "clash":
            found.append({"name": f"gh-{slug(full_name)}-{slug(Path(path).stem)}",
                          "url": raw_url, "format": inferred_format or "clash_yaml"})
        elif kind in {"urls", "none"}:
            index = 0
            for url in all_urls:
                index += 1
                entry = {"name": f"gh-{slug(full_name)}-sub-{index}", "url": url}
                if allowed_source_url(url):
                    fmt = source_format(url)
                    if fmt:
                        entry["format"] = fmt
                    found.append(entry)
                else:
                    # Other domains must prove they serve proxy content first.
                    pending_remote.append(entry)

    if pending_remote:
        verified = validate_remote_sources([item["url"] for item in pending_remote],
                                           timeout=remote_timeout)
        kept = 0
        for item in pending_remote:
            kind = verified.get(normalize_url(item["url"]).lower())
            if not kind:
                continue
            item["_verified"] = True
            if kind == "clash":
                item["format"] = "clash_yaml"
            found.append(item)
            kept += 1
        print(f"OK   {full_name}: remote content verified {kept}/{len(pending_remote)}")

    if found:
        print(f"OK   {full_name}: {len(found)} candidate(s)")
    return found


def merge(existing: list[dict], discovered: list[dict], cap: int,
          blocked: set[str] | None = None,
          verified: set[str] | None = None) -> tuple[list[dict], list[dict]]:
    seen_urls = {normalize_url(str(item.get("url") or "")).lower() for item in existing}
    seen_urls |= {str(url).strip().rstrip("/").lower() for url in blocked or ()}
    seen_names = {str(item.get("name") or "") for item in existing}
    added: list[dict] = []
    for item in discovered:
        if len(added) >= cap:
            break
        url = strip_proxy_prefix(str(item.get("url") or "").strip())
        if not allowed_source_url(url) and normalize_url(url).lower() not in (verified or set()):
            continue
        if PLACEHOLDER_URL.search(url):
            continue
        key = normalize_url(url).lower()
        if key in seen_urls:
            continue
        name = str(item.get("name") or "")
        suffix = 2
        while name in seen_names:
            name = f"{item['name']}-{suffix}"
            suffix += 1
        entry = {"name": name, "url": url}
        fmt = item.get("format") or source_format(url)
        if fmt:
            entry["format"] = fmt
        seen_urls.add(key)
        seen_names.add(name)
        added.append(entry)
    return existing + added, added


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--query", default="v2ray")
    parser.add_argument("--limit", type=int, default=300)
    parser.add_argument("--cap", type=int, default=300, help="maximum new sources to add")
    parser.add_argument("--sources", type=Path, default=SOURCES)
    parser.add_argument("--health-ledger", type=Path, default=LEDGER)
    parser.add_argument("--token", default=os.environ.get("GITHUB_TOKEN", ""))
    parser.add_argument("--max-seconds", type=int, default=2700, help="wall-clock budget")
    parser.add_argument("--raw-timeout", type=float, default=10.0)
    parser.add_argument("--remote-timeout", type=float, default=REMOTE_CHECK_TIMEOUT,
                        help="hard deadline in seconds for non-raw source checks")
    parser.add_argument("--remote-workers", type=int, default=REMOTE_CHECK_WORKERS)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    started = time.monotonic()
    token = args.token.strip() or None
    if not token:
        print("WARN no GITHUB_TOKEN: unauthenticated API allows only 60 core requests/hour")

    catalog = json.loads(args.sources.read_text(encoding="utf-8"))
    all_existing = [item for item in (catalog.get("sources") or []) if isinstance(item, dict)]
    # Normalise accelerator-wrapped URLs in the catalog before filtering/dedup.
    unwrapped = 0
    for item in all_existing:
        original = str(item.get("url") or "")
        cleaned = strip_proxy_prefix(original)
        if cleaned != original:
            item["url"] = cleaned
            unwrapped += 1
            print(f"UNWRAP {original} -> {cleaned}")
    raw_existing = [item for item in all_existing
                    if allowed_source_url(str(item.get("url") or ""))]
    raw_ids = {id(item) for item in raw_existing}
    remote_existing = [item for item in all_existing if id(item) not in raw_ids]
    kept_remote = validate_remote_sources(
        [item.get("url") for item in remote_existing],
        timeout=args.remote_timeout, workers=args.remote_workers,
    )
    existing = raw_existing + [item for item in remote_existing
                               if normalize_url(str(item.get("url") or "")).lower() in kept_remote]
    dropped = len(all_existing) - len(existing)
    if dropped or remote_existing:
        print(f"DROP existing invalid sources: {dropped} "
              f"(non-raw kept {len(existing) - len(raw_existing)}/{len(remote_existing)})")
    repos = search_repositories(args.query, args.limit, token)
    print(f"repos={len(repos)} query={args.query}")

    discovered: list[dict] = []
    for index, repo in enumerate(repos, 1):
        if time.monotonic() - started > args.max_seconds:
            print(f"STOP budget exhausted after {index - 1} repositories")
            break
        discovered.extend(discover(repo, token, args.raw_timeout, args.remote_timeout))
        if index % 10 == 0:
            print(f"progress {index}/{len(repos)} candidates={len(discovered)} "
                  f"elapsed={int(time.monotonic() - started)}s")
        time.sleep(0.2)

    verified_urls = {normalize_url(str(item.get("url") or "")).lower()
                     for item in discovered if item.get("_verified")}
    merged, added = merge(existing, discovered, args.cap,
                          blocked=source_health.blocked_urls(source_health.load_ledger(args.health_ledger)),
                          verified=verified_urls)
    print(f"discovered={len(discovered)} new={len(added)} total={len(merged)}")
    for item in added[:20]:
        print(f"  + {item['name']}: {item['url']}")
    if args.dry_run:
        print("dry run: sources.json not written")
        return 0
    if not added and not dropped and not unwrapped:
        print("no change")
        return 0
    catalog["sources"] = merged
    args.sources.write_text(json.dumps(catalog, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {args.sources}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
