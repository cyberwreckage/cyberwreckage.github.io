# Vulnerability & OSINT Defense Tracker

Self-contained static dashboard backed by a decoupled `data.json` feed for tracking vulnerability advisories, indicators, and defensive checklists.

## Contents

- `index.html` — Dashboard UI (loads `./data.json` over HTTP/HTTPS with a built-in offline fallback dataset for local `file://` use).
- `data.json` — Structured vulnerability and indicator dataset.
- `CNAME` — Custom domain routing file managed for GitHub Pages (`<your-domain>`).
- `README.md` — Repository overview and maintenance notes.

## Deployment

- Hosted via GitHub Pages from the `main` branch (`/ (root)`).
- Custom domain and DNS records are configured separately in repository Pages settings and your DNS provider. See the official GitHub Pages documentation for current configuration guidance.

## Local Validation

```bash
python3 -m json.tool data.json > /dev/null
```
