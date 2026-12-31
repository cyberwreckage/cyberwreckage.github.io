# Vulnerability & OSINT Defense Tracker

Self-contained SOC dashboard backed by a decoupled **`data.json`** feed and a **token-free GitHub Actions** workflow that appends new **CISA KEV** entries automatically.

## Package Contents

- `index.html` — Dashboard UI (loads `./data.json` over HTTP/HTTPS with `cache: 'no-cache'`; includes a built-in offline fallback dataset for local `file://` use).
- `data.json` — Verified vulnerability, campaign, advisory, and IOC dataset with starter thresholds, SLA targets, and snapshot metadata.
- `CNAME` — Custom domain configuration file for GitHub Pages.
- `scripts/update_kev.py` — Stdlib-only Python script that fetches the official CISA KEV JSON feed and appends **new** entries without touching curated items.
- `.github/workflows/update-kev.yml` — Least-privilege daily workflow (`permissions: contents: write`, built-in `GITHUB_TOKEN`, zero PATs or external secrets).
- `README.md` — Setup and maintenance guide.

## One-Time Setup (No Secrets or PATs Needed)

1. Unzip the package and upload/commit all files to the root of your GitHub Pages repository (`main` branch), preserving folder paths:
   - `index.html`, `data.json`, `CNAME`, `README.md`
   - `scripts/update_kev.py`
   - `.github/workflows/update-kev.yml`
2. In repository **Settings → Actions → General → Workflow permissions**, confirm **Read and write permissions** is enabled for the built-in `GITHUB_TOKEN`.
3. Open **Actions → Update CISA KEV Feed → Run workflow** once to confirm it passes. After that, it runs daily at `13:15 UTC` and commits only when new CISA KEV entries appear.

## Ongoing Updates

- **New CISA KEV items:** Handled automatically by GitHub Actions updating `data.json`.
- **Curated non-KEV intel / IOCs:** Only update **`data.json`** (upload/replace `data.json` or paste the new entry in the web editor). You do **not** need to re-upload `index.html` unless the UI itself changes.

## Local Validation

```bash
python3 -m json.tool data.json > /dev/null
python3 -m py_compile scripts/update_kev.py
```
