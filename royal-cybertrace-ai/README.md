# Royal CyberTrace AI

Digital forensics and fraud-evidence workspace by Royal FinTech Company.

## Current release: safe investigation foundation

- Multi-record DNS intelligence (A, AAAA, CNAME, MX, NS, TXT, CAA, SOA and DS) via two public DNS-over-HTTPS resolvers.
- IANA RDAP bootstrap to find the appropriate registry, with fallback and clearer missing-record explanations.
- Public TLS certificate metadata with readable issuer, subject and validity details.
- Public IP network RDAP registration context for resolved addresses (network holder, not personal attribution).
- Public Certificate Transparency search via crt.sh, including certificate names and validity metadata.
- Brand-impersonation triage using explainable local string-pattern signals (brand-like labels, subdomain placement, Punycode and mixed letters/digits); results are review cues only, not fraud verdicts or identity attribution.
- Public IPv4/IPv6 intelligence: globally routable address validation, RDAP network allocation and entity context, registration events and reverse-DNS hostname lookup.
- Passive web security posture review: one HTTPS HEAD response, selected security headers, visible cookie attributes, CORS and server banners. No redirects followed, no crawling, authentication, payloads or exploitation.
- Direct cross-check links to VirusTotal and AbuseIPDB public IP reputation pages; those services may require accounts for expanded reports.
- External threat-intelligence source directory: VirusTotal, urlscan.io, ICANN Lookup, Google Safe Browsing, AbuseIPDB and Shodan.
- Guided evidence workflow for payments, files, timelines and provider/police referrals.
- Local CCTV footage preview and SHA-256 hashing, optional case linking, and camera incident notes. Video files remain on the investigator's device; this is not a live camera connector.
- Authorised assessment scope register: organisation, responsible contact, approved assets, written-permission reference, expiry and explicit declaration. Scope declarations are stored locally and marked NOT INDEPENDENTLY VERIFIED.
- Authorisation declarations are included in encrypted case backups. A declaration is a recordkeeping control, not proof of legal authority.
- Security-system integration planning for customer-owned CCTV/NVR/VMS, with official APIs, customer-managed service accounts, role controls and audit trails as prerequisites.
- The supplied Royal CyberTrace AI artwork is used in the sidebar, mobile header, favicon and branded splash screen.
- Local activity timeline for case creation, payment records, evidence hashing and public lookups.
- Password-encrypted backup export and restore using browser-side AES-256-GCM with PBKDF2-SHA256 key derivation.
- Royal FinTech-branded footer linking to https://royalfintech.github.io/.
- Case notes and evidence register stored in the user's browser.
- JSON case export and print-friendly report.
- No login credentials, payment PINs, OTPs, wallet seed phrases or bank passwords are requested.
- No exploit attempts, password attacks, covert monitoring, unauthorized vulnerability scans, port scans, hidden scraping or access to private systems. No unauthorized backend or CCTV access.

## Authorised security assessments

Before any future active assessment, obtain written permission from the system owner and define exact assets, permitted methods, test window, emergency contact and stop conditions. The current scope register records the customer's declaration only; it does not verify the document or launch tests. The current release does not attempt to log in to systems, bypass controls, discover CCTV devices, scan ports, exploit vulnerabilities or retrieve private camera feeds. Future integrations should use vendor-supported APIs and scoped credentials supplied by the customer, stored server-side in a secrets manager, with least-privilege access and immutable audit events. CCTV access must be limited to approved sites/devices and retention policies. Do not store camera passwords in browser storage or case notes.

## Important limitations

This is an evidence-organizing and passive domain-intelligence aid, not an attribution engine. A registrar record may be privacy-redacted. DNS, RDAP and TLS metadata cannot prove who operates a website or that a crime occurred. Blockchain address tracing requires a public wallet address and chain-specific explorer data; Wave account records must be requested by authorized investigators from Wave.

Case data and selected evidence metadata are not sent to this server. Locally selected video files are previewed in the browser and are not uploaded. Case records are stored in the current browser profile only. The activity timeline is a convenience log, not a certified or tamper-proof chain of custody. Export backups regularly and keep original receipts separately. Clearing browser data or changing devices may remove local records. Encrypted backups protect the exported JSON with a password-derived key. If the password is lost, the backup cannot be decrypted. The original evidence files are not included. The activity timeline is not a certified or tamper-proof chain of custody.

## Run checks

Run the focused unit tests with `python -m unittest discover -s tests -v`.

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


## Expanded public-source intelligence

The Threat Intelligence workspace queries public Certificate Transparency records via crt.sh and links investigators to established public reputation and registration services. External providers have their own terms, retention policies and visibility settings. Do not submit confidential victim data or session-bearing URLs to public scanners.

## Legal access boundary

This platform does not provide covert access to third-party systems, private CCTV, private databases, email accounts, mobile-money accounts or server consoles. Authorized incident response integrations can be added only for assets owned by the customer or where written authorization and a defined scope are recorded. Provider-held subscriber, payment and network records must be preserved and disclosed through the provider's lawful process.

## Planned modules

- Public blockchain transaction tracing using chain-specific public explorer APIs.
- Phishing-domain and brand-impersonation correlation.
- Consent-based endpoint and cloud audit-log ingestion.
- Evidence chain-of-custody events, investigator roles and access audit logs.
- Structured preservation and disclosure request templates for service providers and law enforcement.


## Web posture report interpretation

The Web & API Security Posture panel currently performs a single unauthenticated HTTPS HEAD request to the supplied public hostname. It reports selected response headers and any Set-Cookie attributes visible on that response. Its percentage is only the proportion of selected headers observed; it is not a vulnerability score, penetration-test result, compliance rating or guarantee of safety. A HEAD response may differ from the pages, API routes, authenticated sessions and browser behaviour used by a real application. A full OWASP assessment requires an explicitly authorised scope, a documented test plan, safe test accounts and human review.


## OWASP ZAP passive assessment integration

Set these server-side environment variables: `ZAP_API_URL` (private/access-controlled ZAP API base URL), `ZAP_API_KEY` (server-only API key), `ZAP_OPERATOR_TOKEN` (a separate shared operator access token), and `ZAP_ALLOWED_TARGETS` (comma-separated exact approved hostnames). The adapter starts ZAP spidering and reads passive alerts only; it never invokes the active scanner. Targets must match the exact allowlist and resolve exclusively to globally routable public addresses. The UI requires the operator token plus an authorisation declaration and reference, but does not independently verify permission. Keep the operator token private; it is sent only in a request header and is not saved in browser storage. Keep ZAP on a private network, restrict its API to this application, and never expose its API publicly.

This integration is a first working foundation, not a complete penetration-testing service. It does not yet provide persistent server-side scan storage, investigator authentication/roles, immutable audit storage, automated PDF security reports, or API-definition import. Do not enable it publicly until authentication, rate limiting and durable audit storage are added. Passive alerts require human validation.


## OWASP ZAP setup and cost

ZAP itself is free and open-source under the Apache License 2.0. No ZAP account, subscription, paid licence, or purchased API credentials are required. Download the official desktop application or Docker image from https://www.zaproxy.org/download/.

The API key used by CyberTrace is created locally by the ZAP operator when configuring or starting the ZAP instance; it is not issued by an OWASP account. In the desktop app, open Tools → Options → API to set or view the API key. In daemon mode, configure it with ZAP's `api.key` setting. Keep the key private and do not disable API-key protection. The separate `ZAP_OPERATOR_TOKEN` is a CyberTrace-side access control secret, not an OWASP credential.

ZAP software has no usage fee. Hosting a continuously running ZAP service may have infrastructure costs depending on where it is hosted; free hosting limits, sleep behaviour, storage and resource constraints may affect reliability. Any third-party hosting or commercial add-on is separate and may charge. Do not purchase anything just to obtain a ZAP API key.

Official references:
- Download: https://www.zaproxy.org/download/
- API setup and API key: https://www.zaproxy.org/docs/api/
- Why an API key is required: https://www.zaproxy.org/faq/why-is-an-api-key-required-by-default/

Setup sequence for CyberTrace: install/run ZAP in a private environment, set a strong API key, restrict API access to the CyberTrace service, then configure `ZAP_API_URL`, `ZAP_API_KEY`, `ZAP_OPERATOR_TOKEN` and the exact approved hostnames in `ZAP_ALLOWED_TARGETS` as private server environment settings. Never paste secrets into GitHub source files, public issues, screenshots or chat messages. The current CyberTrace connector remains passive-only; no active scan is enabled.
