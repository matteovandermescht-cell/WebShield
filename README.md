# WebShield

WebShield is a defensive website security checker for sites you own or are explicitly authorized to assess.

## Current MVP

- URL and public-host validation
- DNS resolution overview
- HTTPS/TLS certificate and expiry checks
- HTTP security-header checks
- Cookie security-attribute checks
- Redirect and response metadata checks
- JSON scan results with severity and remediation guidance

The scanner is deliberately non-destructive. It does **not** exploit vulnerabilities, brute-force logins, bypass access controls, perform denial-of-service tests, or attempt stealth/evasion. No scan should be run against a site without permission.

## Backend (first milestone)

The initial backend uses Python's standard library only.

```bash
cd backend
python -m unittest discover -s tests -v
python -m webshield
```

The API listens on `127.0.0.1:8080` by default. Set `WEBSHIELD_HOST` and `WEBSHIELD_PORT` to change it.

POST `/api/scan` with:

```json
{"url":"https://example.com"}
```

This first milestone is a local development backend, not a public production service. Before deploying it, add authentication, rate limiting, job isolation, outbound network controls, logging, and abuse monitoring.

## Roadmap

1. Defensive scanner engine and automated tests
2. Android client with dark/green UI and scan progress
3. Authenticated scan API and deployment hardening
4. PDF report export and expanded passive checks
5. Optional AI explanations (never required for scanning)
