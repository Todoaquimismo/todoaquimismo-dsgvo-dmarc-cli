# TodoAquíMismo DSGVO & DMARC CLI (Open-Core Lite)

Zero-dependency Python CLI to audit public domains for **GDPR / DSGVO privacy leaks** (external Google Fonts, US CDNs, missing HSTS/CSP/Referrer-Policy headers) and **email deliverability authentication** (MX, SPF, DMARC) with built-in anti-SSRF IP validation.

## Quick Start

```bash
python3 tqm_audit.py example.com
```

Run tests:

```bash
pytest -q
```

## Live Web Tools & Full Self-Hosted Suite

- **Live Web DSGVO Auditor ($0):** https://todoaquimismo.de/auditor-dsgvo/?utm_source=github&utm_medium=oss&utm_campaign=dsgvo_cli
- **Live Web DMARC / SPF / RBL Auditor ($0):** https://todoaquimismo.de/auditor-dmarc-smtp/?utm_source=github&utm_medium=oss&utm_campaign=dsgvo_cli
- **Full Self-Hosted B2B Suite (<1.5 GB RAM · 0 Idle AI Tokens · Standardized Software Licenses):** https://todoaquimismo.de/vendor-panel-pricing/?utm_source=github&utm_medium=oss&utm_campaign=dsgvo_cli

## License

MIT License.
