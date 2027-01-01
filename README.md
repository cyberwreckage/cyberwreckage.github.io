# Vulnerability & OSINT Defense Tracker

Self-contained SOC dashboard backed by decoupled **`data.json`** and **`news.json`** feeds with **token-free GitHub Actions** automation for both **CISA KEV** entries and **reputable cybersecurity RSS/Atom news**.

## Package Contents (10 Files)

- `index.html` — Dashboard UI (loads `./data.json` and `./news.json` over HTTP/HTTPS with `cache: 'no-cache'`; auto-refreshes news every 5 minutes while the tab is visible; includes built-in offline fallback datasets for local `file://` use).
- `data.json` — Verified vulnerability, campaign, advisory, and IOC dataset with starter thresholds, SLA targets, and snapshot metadata.
- `news.json` — Same-origin cybersecurity news feed aggregated from 6 HTTPS RSS/Atom sources (newest-first, deduplicated, capped at 40 items).
- `favicon.ico` — Standalone 32x32 favicon.
- `CNAME` — Custom domain configuration file for GitHub Pages.
- `scripts/update_kev.py` — Stdlib-only Python script that fetches the official CISA KEV JSON feed and appends **new** entries without touching curated items.
- `scripts/update_news.py` — Stdlib-only Python script that fetches CISA Advisories, The Hacker News, BleepingComputer, Krebs on Security, Microsoft Security Blog, and Unit 42 over HTTPS with strict XML/HTML sanitization and atomic writes.
- `.github/workflows/update-kev.yml` — Least-privilege daily workflow (SHA-pinned actions, `permissions: contents: write`, built-in `GITHUB_TOKEN`, zero PATs or external secrets).
- `.github/workflows/update-news.yml` — Least-privilege 2-hour workflow (SHA-pinned actions, `permissions: contents: write`, commits only when `news.json` changes).
- `README.md` — Setup and maintenance guide.

## One-Time Setup (No Secrets or PATs Needed)

1. Unzip the package and upload/commit all 10 files to the root of your GitHub Pages repository (`main` branch), preserving folder paths:
   - `index.html`, `data.json`, `news.json`, `favicon.ico`, `CNAME`, `README.md`
   - `scripts/update_kev.py`, `scripts/update_news.py`
   - `.github/workflows/update-kev.yml`, `.github/workflows/update-news.yml`
2. In repository **Settings → Actions → General → Workflow permissions**, confirm **Read and write permissions** is enabled for the built-in `GITHUB_TOKEN`.
3. Open **Actions** and trigger both **Update CISA KEV Feed** and **Update Cybersecurity News Feed** once via **Run workflow** to confirm they pass. After that, KEV refreshes daily at `13:15 UTC` and news refreshes every 2 hours at `:25 UTC`.

## Ongoing Updates

- **New CISA KEV items:** Handled automatically by GitHub Actions updating `data.json`.
- **Cybersecurity news:** Handled automatically by GitHub Actions updating `news.json` every 2 hours; the browser auto-refreshes `./news.json` every 5 minutes (pausing when hidden).
- **Curated non-KEV intel / IOCs:** Only replace **`data.json`**. You do **not** need to re-upload `index.html` unless the UI itself changes.

## Local Validation

```bash
python3 -m json.tool data.json > /dev/null
python3 -m json.tool news.json > /dev/null
python3 -m py_compile scripts/update_kev.py scripts/update_news.py
```
