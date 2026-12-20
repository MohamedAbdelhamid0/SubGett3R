# SubGett3R

A security-hardened Python CLI tool for **subdomain enumeration and defensive asset discovery**.

> **Ethical Use Only:** Only use SubGett3R on domains you own or have explicit written authorization to assess. See [SECURITY.md](SECURITY.md).

## Current Status (`v0.1.0`)

- Clean `src/` package layout (`subgett3r` CLI entry point & `python -m subgett3r`)
- Strict RFC-compliant domain validation, IDNA normalization, and scope checking
- Environment-only secret configuration with automatic log redaction
- Scriptable CLI (`argparse`) with interactive fallback and explicit active-mode safety guardrails
- Unit tests and security/static-analysis configuration (`pytest`, `ruff`, `mypy`, `bandit`, `pip-audit`)

## Installation

```bash
python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows (PowerShell):
.venv\Scripts\Activate.ps1

pip install -e ".[dev]"
```

## Usage

```bash
# Non-interactive CLI mode (passive default)
subgett3r -d example.com --mode passive

# Quiet scripting mode without ASCII banner
subgett3r -d example.com --no-banner

# Active mode requires explicit confirmation
subgett3r -d example.com --mode active --confirm-active

# Interactive guided mode
subgett3r
```

## Roadmap

- **`v0.1.0`** — Package foundation, strict domain validation, secure config/logging, CLI, tests
- **`v0.2.0`** — Async passive collectors (`crt.sh`, Wayback CDX, HackerTarget, optional API-key sources), deduplication, safe `txt`/`json`/`csv` exporters
- **`v0.3.0`** — Async active DNS resolver, wildcard DNS detection, bounded permutations, rate limiting
- **`v0.4.0`** — DNS/HTTP/TLS enrichment (with SSRF/private-IP blocking), SQLite history/caching, read-only dangling-CNAME checks
- **`v1.0.0`** — Full security audit, GitHub Actions CI, hardened Docker image, release packaging

## Development

```bash
pytest
ruff check src tests
mypy src
bandit -c pyproject.toml -r src
```

## License

MIT License — see [LICENSE](LICENSE).
