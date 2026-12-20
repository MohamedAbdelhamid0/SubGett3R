# Security Policy

## Authorized & Ethical Use

**SubGett3R** is built strictly for **authorized security assessments, defensive asset inventory, and educational use**.

- Only run SubGett3R against domains you own or have explicit written authorization to assess.
- Passive enumeration queries public third-party sources; active enumeration interacts with DNS/network infrastructure and must be explicitly confirmed.
- SubGett3R is strictly read-only and never performs exploitation or automated subdomain takeovers.

## Built-in Security Controls

SubGett3R is engineered with defense-in-depth practices:

- **Strict input validation:** Target domains and discovered hostnames are validated against RFC-compliant FQDN rules and strictly scoped to the target root domain.
- **No shell execution:** All operations use pure Python APIs—no `os.system` or `shell=True` subprocess invocations.
- **Secret isolation & redaction:** API keys are loaded exclusively from environment variables, wrapped in a redacting container, and scrubbed from logs.
- **Output sanitization:** Untrusted external data is stripped of terminal escape sequences and protected against CSV formula injection.
- **Resource bounds:** Timeouts, concurrency limits, rate limits, and maximum response sizes are enforced by default.

## Reporting a Vulnerability

If you discover a security vulnerability in SubGett3R itself:

1. **Do not** open a public GitHub issue with exploit details.
2. Report it privately via GitHub Security Advisories on this repository (or contact the maintainer directly).
3. Include steps to reproduce, impact assessment, and any suggested mitigation.

We aim to acknowledge reports promptly and release fixes as quickly as possible.
