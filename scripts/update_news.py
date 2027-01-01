#!/usr/bin/env python3
"""Fetch and sanitize reputable cybersecurity RSS/Atom feeds into news.json.

Standard-library only (zero pip dependencies). Enforces HTTPS-only requests,
redirect validation, response size caps, XML entity/DOCTYPE rejection, HTML
and control-character stripping, deduplication, and atomic file replacement.
"""

from __future__ import annotations

import datetime as dt
import email.utils
import html
import json
import os
import re
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

MAX_BYTES = 2 * 1024 * 1024  # 2 MiB per feed
TIMEOUT_SECONDS = 12
MAX_ITEMS = 40
MAX_PER_FEED = 12
MAX_SUMMARY_LEN = 260
MAX_TITLE_LEN = 180

FEEDS = [
    ("CISA Advisories", "https://www.cisa.gov/cybersecurity-advisories/all.xml"),
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("Krebs on Security", "https://krebsonsecurity.com/feed/"),
    ("Microsoft Security", "https://www.microsoft.com/en-us/security/blog/feed/"),
    ("Unit 42", "https://unit42.paloaltonetworks.com/feed/"),
]

TAG_RE = re.compile(r"<[^>]+>")
WS_RE = re.compile(r"\s+")
CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
UNSAFE_XML_DECL_RE = re.compile(r"<!\s*(DOCTYPE|ENTITY)\b", re.IGNORECASE)


class HTTPSOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Allow redirects only to HTTPS URLs."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlparse(newurl)
        if parsed.scheme.lower() != "https" or not parsed.netloc:
            raise urllib.error.URLError(f"Blocked non-HTTPS redirect: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def safe_https_url(raw: str) -> str:
    """Return normalized HTTPS URL string, or empty string if unsafe/invalid."""
    if not raw or not isinstance(raw, str):
        return ""
    candidate = raw.strip()
    if CTRL_RE.search(candidate):
        return ""
    parsed = urllib.parse.urlparse(candidate)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        return ""
    if parsed.username or parsed.password:
        return ""
    return urllib.parse.urlunparse(parsed)


def clean_text(raw: str, max_len: int) -> str:
    """Strip HTML tags, unescape entities, remove control chars, and truncate."""
    if not raw:
        return ""
    text = html.unescape(str(raw))
    text = TAG_RE.sub(" ", text)
    text = html.unescape(text)
    text = CTRL_RE.sub("", text)
    text = WS_RE.sub(" ", text).strip()
    if len(text) > max_len:
        text = text[: max_len - 1].rstrip(" ,;:-") + "\u2026"
    return text


def parse_date_iso(raw: str) -> str:
    """Parse RFC 2822 or ISO 8601 date string into UTC ISO 8601 format."""
    if not raw:
        return ""
    s = raw.strip()
    # Try RFC 2822 (RSS pubDate)
    try:
        parsed = email.utils.parsedate_to_datetime(s)
        if parsed is not None:
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=dt.timezone.utc)
            return parsed.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError):
        pass
    # Try ISO 8601 (Atom updated/published)
    iso = s[:-1] + "+00:00" if s.endswith("Z") else s
    try:
        parsed = dt.datetime.fromisoformat(iso)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return ""


def local_tag(tag: str) -> str:
    """Strip XML namespace prefix from an element tag."""
    if "}" in tag:
        return tag.split("}", 1)[1].lower()
    return tag.lower()


def fetch_feed_bytes(url: str) -> bytes:
    """Fetch a single HTTPS feed with timeout and strict byte cap."""
    verified = safe_https_url(url)
    if not verified:
        raise ValueError(f"Refused non-HTTPS feed URL: {url}")
    opener = urllib.request.build_opener(HTTPSOnlyRedirectHandler())
    req = urllib.request.Request(
        verified,
        headers={
            "User-Agent": "CyberDefenseTracker-NewsBot/1.0 (+https://github.com/features/actions)",
            "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml;q=0.9",
        },
        method="GET",
    )
    with opener.open(req, timeout=TIMEOUT_SECONDS) as resp:
        data = resp.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise ValueError(f"Feed exceeded {MAX_BYTES} byte limit")
        return data


def parse_feed(source_name: str, xml_bytes: bytes) -> list[dict]:
    """Parse RSS 2.0 or Atom XML safely into normalized news entries."""
    text = xml_bytes.decode("utf-8", errors="replace")
    if UNSAFE_XML_DECL_RE.search(text):
        raise ValueError("Rejected XML containing DOCTYPE or ENTITY declaration")

    root = ET.fromstring(text)
    entries: list[dict] = []

    for elem in root.iter():
        tag = local_tag(elem.tag)
        if tag not in ("item", "entry"):
            continue

        title = ""
        link = ""
        summary = ""
        pub_date = ""

        for child in list(elem):
            ctag = local_tag(child.tag)
            if ctag == "title" and not title:
                title = clean_text(child.text or "", MAX_TITLE_LEN)
            elif ctag == "link" and not link:
                href = child.attrib.get("href", "")
                rel = child.attrib.get("rel", "alternate").lower()
                if href and rel in ("alternate", ""):
                    link = safe_https_url(href)
                elif not href and child.text:
                    link = safe_https_url(child.text)
            elif ctag in ("description", "summary", "content", "encoded") and not summary:
                summary = clean_text(child.text or "", MAX_SUMMARY_LEN)
            elif ctag in ("pubdate", "published", "updated", "date") and not pub_date:
                pub_date = parse_date_iso(child.text or "")

        if not title or not link:
            continue

        entries.append(
            {
                "title": title,
                "url": link,
                "source": source_name,
                "published": pub_date or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": summary,
            }
        )
        if len(entries) >= MAX_PER_FEED:
            break

    return entries


def deduplicate_and_sort(items: list[dict]) -> list[dict]:
    """Deduplicate by canonical URL and lowercase title, sort newest-first, cap."""
    seen_urls: set[str] = set()
    seen_titles: set[str] = set()
    unique: list[dict] = []

    sorted_items = sorted(items, key=lambda x: x.get("published", ""), reverse=True)
    for item in sorted_items:
        url_key = item["url"].rstrip("/").lower()
        title_key = re.sub(r"[^a-z0-9]+", " ", item["title"].lower()).strip()
        if url_key in seen_urls or title_key in seen_titles:
            continue
        seen_urls.add(url_key)
        seen_titles.add(title_key)
        unique.append(item)
        if len(unique) >= MAX_ITEMS:
            break

    return unique


def write_atomic_json(path: str, payload: dict) -> None:
    """Atomically write validated JSON to target path."""
    target_dir = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(target_dir, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".news_tmp_", suffix=".json", dir=target_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)
            f.write("\n")
        os.replace(tmp_path, path)
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise


def main() -> int:
    out_path = os.environ.get("NEWS_JSON_PATH", "news.json")
    collected: list[dict] = []
    source_status: list[dict] = []

    for name, feed_url in FEEDS:
        try:
            raw = fetch_feed_bytes(feed_url)
            parsed = parse_feed(name, raw)
            collected.extend(parsed)
            source_status.append({"source": name, "ok": True, "count": len(parsed)})
            print(f"[OK] {name}: {len(parsed)} items")
        except Exception as exc:
            source_status.append({"source": name, "ok": False, "count": 0, "error": clean_text(str(exc), 120)})
            print(f"[WARN] {name}: {exc}", file=sys.stderr)

    if not collected:
        print("ERROR: All feeds failed; leaving existing news.json untouched.", file=sys.stderr)
        return 1

    items = deduplicate_and_sort(collected)
    payload = {
        "schemaVersion": "1.0",
        "updatedAt": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "refreshIntervalMinutes": 120,
        "itemCount": len(items),
        "sources": [name for name, _ in FEEDS],
        "sourceStatus": source_status,
        "items": items,
    }
    write_atomic_json(out_path, payload)
    print(f"Wrote {len(items)} deduplicated items to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
