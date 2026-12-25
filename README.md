# URLGuard

URLGuard is a small, dependency-free Python CLI for a **bounded, non-invasive** security posture check of a public website origin. It performs a DNS lookup, makes at most one `HEAD /` request per redirect hop (up to five redirects), checks the TLS connection and selected response headers, and can optionally look up known domain breaches through Have I Been Pwned (HIBP).

It does **not** exploit vulnerabilities, brute-force credentials, scan ports, crawl pages, inspect response bodies, or determine whether a server is actively compromised. Findings are indicators to review, not a penetration-test result or a guarantee of safety.

## Requirements

- Python 3.10 or newer
- Network access to the public host being checked
- Optional: HIBP API key and a domain verified with Have I Been Pwned for domain breach lookups

## Run

```sh
python3 urlguard.py https://example.com
```

The supplied URL's **origin only** is checked. URL paths and query values are not sent to the site; the tool requests `/`. Only HTTP(S) URLs that resolve to public IP addresses are accepted. Redirects are checked again and non-public redirect destinations are refused. The connection is pinned to the address resolved for that request to reduce DNS-rebinding risk.

For machine-readable output:

```sh
python3 urlguard.py https://example.com --json
```

By default, the HIBP check is skipped unless `HIBP_API_KEY` is set. The HIBP domain-search API requires an eligible key and a verified domain. If configured, URLGuard sends the domain name (not the URL or its path) and API key to `haveibeenpwned.com`; it reports breach names/counts, not the exposed email addresses.

```sh
HIBP_API_KEY='your-key' python3 urlguard.py https://example.com
python3 urlguard.py https://example.com --no-breach-check
```

Exit status is `1` when a high/critical finding is reported; otherwise it is `0`. A nonzero result is not a complete vulnerability verdict.

## Checks

- Public DNS resolution; private, loopback, link-local, reserved, and other non-public targets are refused
- HTTPS certificate validation, negotiated TLS protocol, and certificate expiry
- Whether HTTP redirects to HTTPS
- HSTS, CSP, content-type, referrer, permissions, and framing headers
- Cookie `Secure`, `HttpOnly`, and `SameSite` attributes
- Basic server technology/version banner disclosure
- Optional HIBP domain breach lookup

## Tests

```sh
python3 -m unittest discover -s tests -v
```

Only test domains you own or are explicitly authorized to assess.
