# Royal CyberTrace AI

Digital forensics and fraud-evidence workspace by Royal FinTech Company.

## Current release: safe investigation foundation

- Public domain DNS resolution and IP classification.
- Public RDAP registration metadata (when available).
- Public TLS certificate metadata.
- Case notes and evidence register stored in the user's browser.
- JSON case export and print-friendly report.
- No login credentials, payment PINs, OTPs, wallet seed phrases or bank passwords are requested.
- No exploit attempts, password attacks, vulnerability scans, hidden scraping or access to private systems.

## Important limitations

This is an evidence-organizing and passive domain-intelligence aid, not an attribution engine. A registrar record may be privacy-redacted. DNS, RDAP and TLS metadata cannot prove who operates a website or that a crime occurred. Blockchain address tracing requires a public wallet address and chain-specific explorer data; Wave account records must be requested by authorized investigators from Wave.

Case data and uploaded evidence are not sent to this server. Case records are stored in the current browser profile only. Export reports regularly and keep original receipts separately. Clearing browser data or changing devices may remove local records.

## Run locally

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open http://localhost:10000

## Deploy to Render

The included `render.yaml` describes a single free Python web service in Frankfurt. The service has no database in this first release. It does not store victim evidence server-side.

## Evidence handling

Keep originals unchanged. Record who collected each item, when it was collected, and where the original is stored. Hashes generated in the browser help detect later changes but do not independently establish authenticity or chain of custody.
