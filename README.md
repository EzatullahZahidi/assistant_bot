# WHALE Security

A bounded, low-impact reconnaissance toolkit for an explicitly authorized web target.

## Safety model

This first version is a **public-surface reconnaissance tool**, not an exploit framework.

- Only HTTPS requests to the exact host nextm.me are allowed.
- Only GET requests are sent.
- No login, password guessing, token acquisition, account changes, uploads, fuzzing, SQL injection tests, or media-link retrieval.
- Cross-host redirects are blocked.
- The scan checks the home page, robots.txt, sitemap.xml, /.well-known/security.txt, and a small capped number of same-origin JavaScript assets.
- API-like strings found in JavaScript are reported as unverified route candidates. The tool does not call them.
- Requests are sequential, with a minimum one-second delay, a request cap, and response-size limits.

Use only with written permission from the site owner. The configured host allowlist is intentionally narrow. Do not broaden it without written scope approval.

## Run locally

Requires Python 3.10+ and uses only the Python standard library.

    python3 -m unittest discover -s tests -v
    python3 -m whale_security.cli --target https://nextm.me/

Reports are written to reports/ as JSON and Markdown. The report avoids storing page bodies, cookies, credentials, or personal data.

## Run on GitHub Actions

Open Actions → WHALE Security Recon → Run workflow and enter:

    https://nextm.me/

The workflow is manual-only. It does not scan on every push or on a schedule. It uploads the report as a workflow artifact.

## Interpreting results

Missing security headers are reported as hardening observations, not proof of an exploitable vulnerability. Public route strings in JavaScript are not proof that the corresponding endpoint is reachable or vulnerable. Every potential issue requires independent validation within the authorized scope.

## Current limitations

This version does not test authentication or authorization, does not inspect private data, and does not attempt to access a database. Any later authenticated testing must use owner-provided test accounts and synthetic records, with a separately agreed test plan.
