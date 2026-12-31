# Vulnerability & OSINT Defense Tracker (`cyberwreckage.com`)

Self-contained SOC dashboard backed by a decoupled **`data.json`** feed and a **token-free GitHub Actions** workflow that appends new **CISA KEV** entries automatically — so you never have to re-upload `index.html` again.

## Package Contents

- `index.html` — Dashboard UI (loads `./data.json` over HTTP/HTTPS with `cache: 'no-cache'`; includes a built-in offline fallback dataset for local `file://` use).
- `data.json` — Verified 10-item dataset, thresholds, SLA targets, and snapshot metadata.
- `CNAME` — Configured for `cyberwreckage.com`.
- `scripts/update_kev.py` — Stdlib-only Python script that fetches the official CISA KEV JSON feed and appends **new** entries (`>= 2026-12-30`) without touching curated items.
- `.github/workflows/update-kev.yml` — Least-privilege daily workflow (`permissions: contents: write`, built-in `GITHUB_TOKEN`, zero PATs or external secrets).
- `README.md` — Setup and maintenance guide.

## One-Time GitHub Upload (No Secrets or PATs Needed)

1. Unzip `cyberwreckage-gh-pages.zip` and commit/upload all files into `cyberwreckage/cyberwreckage.github.io` (`main` branch), preserving the folder paths:
   - `index.html`, `data.json`, `CNAME`, `README.md`
   - `scripts/update_kev.py`
   - `.github/workflows/update-kev.yml`
2. In GitHub, open **Settings → Actions → General → Workflow permissions** and confirm **Read and write permissions** is enabled (required for the built-in `GITHUB_TOKEN` to commit `data.json` updates).
3. Open **Actions → Update CISA KEV Feed → Run workflow** once to verify green status. After that, it runs automatically every day at `13:15 UTC` and commits only when new CISA KEV entries appear.

## Ongoing Updates (Curated Non-KEV Intel)

- **New CISA KEV items:** Handled automatically by GitHub Actions updating `data.json`.
- **Curated non-KEV advisories / campaigns / IOCs:** Only update **`data.json`** (upload/replace `data.json` or paste the new entry directly in GitHub's web editor). You do **not** need to touch `index.html` unless the UI itself changes.

## Local Validation

```bash
python3 -m json.tool data.json > /dev/null
python3 -m py_compile scripts/update_kev.py
```

## DNS Reference (`cyberwreckage.com`)

Apex `A` records: `185.199.108.153`, `185.199.109.153`, `185.199.110.153`, `185.199.111.153` (optional `www` `CNAME` → `cyberwreckage.github.io`).
