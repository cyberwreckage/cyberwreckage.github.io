#!/usr/bin/env python3
"""Append newly added CISA KEV vulnerabilities into data.json.

Uses Python standard library only. Never modifies, overwrites, or deletes
existing curated items. Writes atomically only when new KEV entries exist.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

KEV_FEED_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
DEFAULT_MIN_DATE = "2026-12-30"
MAX_FEED_BYTES = 15 * 1024 * 1024  # 15 MiB safety cap
REQUEST_TIMEOUT_SEC = 25
CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def clean_text(value: object, max_len: int = 800) -> str:
    """Strip control characters, collapse whitespace, and bound length."""
    if value is None:
        return ""
    text = CONTROL_CHARS_RE.sub("", str(value))
    text = " ".join(text.split())
    if len(text) > max_len:
        return text[: max_len - 1].rstrip() + "…"
    return text


def safe_https_url(value: object) -> str:
    """Allow only valid https:// or http:// URLs."""
    text = clean_text(value, 500)
    if not text:
        return ""
    parsed = urllib.parse.urlparse(text)
    if parsed.scheme in ("https", "http") and parsed.netloc:
        return text
    return ""


def parse_iso_date(value: str) -> dt.date | None:
    try:
        return dt.date.fromisoformat(value.strip()[:10])
    except ValueError:
        return None


def format_label(date_obj: dt.date) -> str:
    return date_obj.strftime("%b ") + str(date_obj.day) + date_obj.strftime(", %Y")


def fetch_kev_feed(url: str) -> dict:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https":
        raise ValueError(f"Refusing non-HTTPS feed URL: {url}")

    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "cyberwreckage-kev-updater/1.0 (+https://cyberwreckage.com)",
            "Accept": "application/json",
        },
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT_SEC) as resp:
        raw = resp.read(MAX_FEED_BYTES + 1)
    if len(raw) > MAX_FEED_BYTES:
        raise ValueError("CISA KEV feed exceeded maximum allowed size")

    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, dict) or not isinstance(
        payload.get("vulnerabilities"), list
    ):
        raise ValueError("Unexpected CISA KEV feed schema")
    if not payload["vulnerabilities"]:
        raise ValueError("CISA KEV feed returned an empty vulnerabilities list")
    return payload


def build_kev_item(entry: dict) -> dict:
    cve_id = clean_text(entry.get("cveID"), 40).upper()
    vendor = clean_text(entry.get("vendorProject"), 120) or "Unknown Vendor"
    product = clean_text(entry.get("product"), 120) or "Unknown Product"
    vuln_name = clean_text(entry.get("vulnerabilityName"), 200) or f"{vendor} {product}"
    short_desc = clean_text(entry.get("shortDescription"), 900)
    required_action = clean_text(entry.get("requiredAction"), 500)
    date_added = clean_text(entry.get("dateAdded"), 20)
    due_date = clean_text(entry.get("dueDate"), 20)
    cwes_raw = entry.get("cwes")
    if isinstance(cwes_raw, list) and cwes_raw:
        cwe_str = ", ".join(clean_text(c, 40) for c in cwes_raw[:4] if clean_text(c, 40))
    else:
        cwe_str = "See NVD / CISA KEV record"

    ransomware_note = clean_text(entry.get("knownRansomwareCampaignUse"), 40)
    is_ransomware = ransomware_note.lower() == "known"

    added_dt = parse_iso_date(date_added)
    added_label = format_label(added_dt) if added_dt else date_added
    due_dt = parse_iso_date(due_date)
    due_label = format_label(due_dt) if due_dt else due_date

    notes_url = safe_https_url(entry.get("notes", "").split(";")[0]) if isinstance(entry.get("notes"), str) else ""
    nvd_url = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
    cisa_kev_url = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"

    sources = [
        {"label": f"CISA KEV Catalog — {cve_id} (Added {added_label})", "url": cisa_kev_url},
        {"label": f"NVD — {cve_id} Detail", "url": nvd_url},
    ]
    if notes_url and notes_url not in (nvd_url, cisa_kev_url):
        sources.append({"label": f"Vendor / Reference Advisory — {cve_id}", "url": notes_url})

    slug = re.sub(r"[^a-z0-9]+", "", cve_id.lower())
    summary_parts = [
        short_desc or f"Active exploitation confirmed by CISA KEV for {vendor} {product}."
    ]
    if due_date:
        summary_parts.append(f"Added to CISA KEV on {added_label} with federal due date {due_label}.")
    if is_ransomware:
        summary_parts.append("Known ransomware campaign use reported by CISA.")

    return {
        "id": cve_id,
        "title": f"{vendor} {product} — {vuln_name}"[:160],
        "vendor": f"{vendor} / {product}" if product != vendor else vendor,
        "type": "CVE",
        "severity": "Critical" if is_ransomware else "High",
        "cvss": "KEV Active (verify NVD score)",
        "kev": True,
        "defaultStatus": "Open",
        "disclosed": f"KEV Added {added_label}",
        "fixedIn": f"Vendor patch (KEV due {due_label})" if due_date else "See vendor advisory",
        "cwe": cwe_str,
        "categories": [
            "Initial Access — Known Exploited Vulnerability",
            "Active Exploitation — CISA KEV Catalog",
        ],
        "summary": " ".join(summary_parts),
        "caveat": (
            "Auto-ingested from the official CISA KEV JSON feed. "
            "Verify CVSS score, affected/fixed versions, and vendor IOCs against primary advisories."
        ),
        "sources": sources,
        "iocs": [
            {
                "value": f"{vendor} {product} asset exposure inventory",
                "type": "Cloud",
                "provenance": "Hunting",
                "note": "Recommended check: identify internet-facing or unpatched assets matching this KEV entry",
                "sourceUrl": cisa_kev_url,
            }
        ],
        "steps": [
            {
                "id": f"{slug}-1",
                "text": f"Inventory all {vendor} {product} instances and prioritize internet-facing or critical systems.",
                "guardrail": False,
            },
            {
                "id": f"{slug}-2",
                "text": required_action or f"Apply vendor-recommended mitigations/patches for {cve_id} per CISA KEV guidance.",
                "guardrail": False,
            },
            {
                "id": f"{slug}-3",
                "text": f"Review NVD and vendor advisories to verify CVSS score, affected builds, and confirm fixed release ({cve_id}).",
                "guardrail": False,
            },
            {
                "id": f"{slug}-4",
                "text": f"Hunt logs and endpoint/network telemetry for pre-patch exploitation indicators targeting {product}.",
                "guardrail": False,
            },
            {
                "id": f"{slug}-5",
                "text": "Require explicit human approval before SOAR host isolation, firewall blocking, IAM/key revocation, or workload termination.",
                "guardrail": True,
            },
        ],
    }


def write_json_atomic(path: Path, payload: dict) -> None:
    fd, tmp_name = tempfile.mkstemp(prefix=".data_", suffix=".json", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as tmp_f:
            json.dump(payload, tmp_f, indent=2, ensure_ascii=False)
            tmp_f.write("\n")
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def main() -> int:
    data_path = Path(os.environ.get("DATA_JSON_PATH", "data.json"))
    min_date_str = os.environ.get("KEV_MIN_DATE", DEFAULT_MIN_DATE)
    min_date = parse_iso_date(min_date_str)
    if min_date is None:
        print(f"ERROR: Invalid KEV_MIN_DATE: {min_date_str}", file=sys.stderr)
        return 1

    if not data_path.is_file():
        print(f"ERROR: Missing data file: {data_path}", file=sys.stderr)
        return 1

    data = json.loads(data_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("items"), list):
        print("ERROR: data.json must contain an 'items' list", file=sys.stderr)
        return 1

    existing_ids = {
        clean_text(item.get("id"), 60).upper()
        for item in data["items"]
        if isinstance(item, dict)
    }

    try:
        kev_payload = fetch_kev_feed(KEV_FEED_URL)
    except (urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: Failed to fetch/parse CISA KEV feed: {exc}", file=sys.stderr)
        return 1

    new_items = []
    for entry in kev_payload["vulnerabilities"]:
        if not isinstance(entry, dict):
            continue
        cve_id = clean_text(entry.get("cveID"), 40).upper()
        if not CVE_ID_RE.match(cve_id) or cve_id in existing_ids:
            continue
        added_dt = parse_iso_date(str(entry.get("dateAdded", "")))
        if added_dt is None or added_dt < min_date:
            continue
        new_items.append((added_dt, build_kev_item(entry)))
        existing_ids.add(cve_id)

    if not new_items:
        print(f"No new CISA KEV entries on or after {min_date.isoformat()}. data.json unchanged.")
        return 0

    new_items.sort(key=lambda pair: (pair[0], pair[1]["id"]), reverse=True)
    to_insert = [item for _, item in new_items]
    data["items"] = to_insert + data["items"]

    today = dt.datetime.now(dt.timezone.utc).date()
    data["snapshotDate"] = today.isoformat()
    data["snapshotLabel"] = format_label(today)
    if isinstance(data.get("kevContext"), dict):
        data["kevContext"]["catalogCount"] = len(kev_payload["vulnerabilities"])
        data["kevContext"]["lastKevSync"] = dt.datetime.now(dt.timezone.utc).isoformat()

    write_json_atomic(data_path, data)
    added_ids = ", ".join(item["id"] for item in to_insert)
    print(f"Added {len(to_insert)} new CISA KEV item(s) to {data_path}: {added_ids}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
