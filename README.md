# WebShield

WebShield is an Android website security checker for websites you own or are explicitly authorized to assess.

## Android app

The Android app performs low-impact baseline checks directly on the device. It does not need a separately hosted scan server.

Current checks:
- Public DNS destination validation (private/local destinations are rejected)
- HTTPS and TLS certificate expiry
- HTTP security headers, including CSP frame protection
- Cookie Secure, HttpOnly, and SameSite attributes
- Redirect revalidation
- Passive login-form checks: password forms using GET, explicit HTTP form actions, and visible CSRF-token indicators
- Session-cookie attribute checks
- Severity-based findings with explanations, possible impact, remediation steps, and evidence notes

The app is built as a debug APK by the **Android APK** GitHub Actions workflow. The APK is published as a workflow artifact when the build succeeds.

## Optional Python backend

A standard-library Python scanner and local development API are also included:

```bash
cd backend
python -m unittest discover -s tests -v
python -m webshield
```

The API listens on `127.0.0.1:8080` by default. Set `WEBSHIELD_HOST` and `WEBSHIELD_PORT` to change it. POST `/api/scan` with `{"url":"https://example.com"}`.

This backend is for local development, not public production deployment. Before exposing it, add authentication, rate limiting, job isolation, outbound network controls, logging, and abuse monitoring.

## Safety and scope

WebShield is deliberately non-destructive. It does not exploit vulnerabilities, brute-force logins, attempt authentication bypasses, manipulate session tokens, perform denial-of-service tests, or attempt stealth/evasion. Login-form and CSRF observations are heuristic indicators only; they cannot prove that server-side authentication or authorization logic is secure. Findings distinguish observed configuration gaps from confirmed vulnerabilities, and informational headers are not treated as vulnerabilities. Only scan systems you own or have explicit permission to assess.

Automated baseline checks are not a guarantee of security and do not replace a professional security audit.
