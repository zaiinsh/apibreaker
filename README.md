# APIBreaker v2.0.0: Full API Penetration Testing System

Offline, pentester-owned API security testing with a deep session engine, semantic analysis, and a web dashboard. Full OWASP API Security Top 10 (2023) coverage.

> Authorized testing only. Only scan systems you own or have written permission to test. The tool scope-locks every request to your configured target.

## Editions

APIBreaker ships as one codebase with two editions, controlled by a tier flag. There is no payment integration inside the tool.

- **CLI (free):** the complete scanning engine and all 13 check modules. Always works.
- **GUI (PRO):** the same engine plus the web dashboard (`apipentest/gui/`). Unlock it with `APIB_LICENSE=pro` or `license.tier: pro` in your config. On the free tier the GUI refuses to start with a clear upgrade message.

## Features

- **OWASP API Security Top 10 (2023) coverage:** BOLA (object harvesting plus encoded-ID mutations), broken authentication (JWT attack battery: alg:none, RS256 to HS256 confusion, kid tricks, claim tampering, weak-secret check against a bundled 480-word wordlist), BOPLA and mass assignment, resource consumption, BFLA (role by endpoint by method matrix), business-flow abuse, SSRF (local OAST plus blind confirmation), misconfiguration, inventory and shadow APIs, unsafe consumption of APIs.
- **Deep injection libraries:** error, boolean, and time-based SQLi with false-positive confirmation; NoSQLi operators; per-engine SSTI; command injection with time and marker checks; XSS with context classification; XXE via local OAST. GraphQL checks and optional Nuclei templates.
- **Session engine:** each role can use an `auth_flow` instead of a static token. The engine logs in once, attaches the token to every request for that role, re-authenticates automatically on 401/403, and harvests each role's identity from `/me`-style endpoints so BOLA checks know each role's own object IDs.
- **Discovery from many inputs:** OpenAPI/Swagger files, auto-fetched spec URLs, Postman collections, raw HTTP traffic (curl commands or HAR), and base-URL discovery with endpoint wordlists, JS-file extraction, and GraphQL detection.
- **Findings with confidence:** every finding carries `confirmed`, `likely`, or `needs-review`. Business-logic categories (API6, API10) are reported as assisted rather than fully automated. Verify every finding manually before reporting it to a client.
- **Reports:** standalone HTML report with OWASP coverage map, plus JSON and Markdown. Scan-to-scan diff (new, fixed, persistent findings), CVSS v3.1 scores, CWE IDs, per-check remediation guidance, and a repro curl per finding.
- **GUI dashboard (PRO):** severity overview, OWASP Top 10 coverage bars, New Scan with a visual auth-flow editor, Endpoint Explorer, Findings with filters and an evidence drawer, Compare view, Report Designer (branded client reports), and Settings. Scans run in background threads with live progress. Triage state (open, confirmed, dismissed) persists in a local SQLite database.

## Requirements

- Python 3.10 or higher
- pip
- git (to clone the repository)
- Optional: [Nuclei](https://github.com/projectdiscovery/nuclei) for community template checks (skipped gracefully if absent)

Check your Python version first:

```bash
python3 --version
```

## Install, step by step

### Step 1. Clone the repository

```bash
git clone https://github.com/<owner>/apibreaker.git
cd apibreaker
```

Replace `<owner>` with the GitHub account or organisation that owns the repository.

### Step 2. Create a virtual environment

```bash
python3 -m venv .venv
```

### Step 3. Install the dependencies

```bash
.venv/bin/pip install -r requirements.txt
```

This installs `requests`, `pyyaml`, `fastapi`, `uvicorn`, and `cryptography` (used for RSA/JWKS generation and signing RS256 targets in benchmark suites).

### Step 4. Verify the install

```bash
.venv/bin/python -m apipentest.cli --help
```

You should see the CLI help text with the available commands (`scan`, `discover`, `checks`, `compare`, `gui`).

## Quick start (CLI), step by step

### Step 1. Copy the example config

```bash
cp config.example.yaml config.yaml
```

Open `config.yaml` and set `target` to the API you are authorised to test, plus role tokens. Only test systems you own or have written permission to test.

### Step 2. Run a scan

```bash
.venv/bin/python -m apipentest.cli scan --config config.yaml --spec-url --discover -o out/
```

Or without a config file:

```bash
.venv/bin/python -m apipentest.cli scan --target http://127.0.0.1:8901 \
  --roles roles.yaml --spec openapi.json -o out/
```

### Step 3. Read the reports

Reports land in `out/`:

- `report.html`: client-ready report with the OWASP coverage map
- `report.json`: machine-readable findings
- `report.md`: Markdown summary

## Discovery inputs

Import is never the only way to feed the tool endpoints.

| Flag | Source |
|---|---|
| `--spec-url` | Auto-fetch `/openapi.json`, `/swagger.json`, `/v3/api-docs`, and similar paths from the target |
| `--spec file` | OpenAPI/Swagger file (JSON or YAML, v2 or v3) |
| `--postman file` | Postman Collection v2.1 JSON |
| `--traffic file` | Raw HTTP requests, `curl` commands, or HAR |
| `--discover` | Base-URL discovery: endpoint wordlist, JS-file extraction, GraphQL detection |

## Useful flags

```bash
.venv/bin/python -m apipentest.cli discover --target URL --spec-url   # list endpoints only
.venv/bin/python -m apipentest.cli checks                              # list check modules
.venv/bin/python -m apipentest.cli scan --checks bola,authn,bopla ...  # run a subset of checks
.venv/bin/python -m apipentest.cli scan --min-confidence confirmed      # filter out noise
.venv/bin/python -m apipentest.cli scan --allow-destructive             # enable DELETE and state-changing probes (OFF by default)
.venv/bin/python -m apipentest.cli scan --rate 10 --max-requests 2000   # throttle and cap
```

## Roles file format

`roles.yaml` defines one identity per role. Anonymous access is added automatically.

```yaml
roles:
  owner:  {headers: {Authorization: "Bearer <user A token>"}}
  other:  {headers: {Authorization: "Bearer <user B token>"}}
  admin:  {headers: {Authorization: "Bearer <admin token>"}}
```

Instead of static tokens, a role can use an `auth_flow` (login flow, OAuth2 password grant, client credentials, or refresh token). See `config.example.yaml` for the full reference, including all four options. Cookies ride in a per-role jar, and refreshes are safety-capped (max 1 per 5 seconds, 10 per role per scan).

## GUI dashboard (PRO), step by step

### Step 1. Set the PRO tier

```bash
export APIB_LICENSE=pro
```

Or set `license.tier: pro` in your `config.yaml`. The tier is a local flag only. There is no payment code inside the tool.

### Step 2. Start the dashboard

```bash
.venv/bin/python -m apipentest.cli gui --port 8787
```

### Step 3. Open it in your browser

Open `http://127.0.0.1:8787`.

The dashboard has 7 tabs: Dashboard, New Scan, Endpoint Explorer, Findings, Compare, Report Designer, and Settings. On the free tier the GUI refuses to start with an upgrade message. The CLI always works.

## Safety model

- **Scope lock:** any request outside the configured `host:port` is blocked.
- **Throttling:** default 5 requests per second, 5000 max requests per scan (configurable).
- **Destructive probes off by default:** DELETE and state-changing mutations need `--allow-destructive`.
- **Safe payloads:** capped bursts (no DoS), 200 KB max probe bodies, SSRF targets limited to loopback, RFC1918, and metadata addresses plus the tool's own local OAST listener (no external callbacks, no third-party hosts).

## Verification results (v2.0.0, documented by the project)

The built-in test suite plus live scans of three local targets (all on 127.0.0.1): VAmPI (erev0s/VAmPI, the intentionally vulnerable API), an expanded planted-depth target, and a hardened clean control target (verified hardened by 17 integration tests that assert every attack fails).

| Target | Findings | Confirmed |
|---|---|---|
| VAmPI (erev0s/VAmPI) | 53 | 32 confirmed, including JWT weak-secret, claim tampering, DB-reset BFLA |
| Expanded depth target | 75 (before false-positive fixes) | alg:none, RS256 to HS256 confusion, time-based SQLi, OAST blind SSRF, XXE file disclosure, encoded-ID BOLA |
| Clean control target | 0 confirmed findings | False-positive fixes applied (see below) |

False-positive control is the honest part of the benchmark: a scan of a hardened API must produce about zero confirmed findings. Bugs found on the clean target and fixed in v2.0.0 (all covered by tests):

1. Command injection echo-marker fired on stored-and-reflected input. Now the marker alone is not enough: the full payload text must be absent from the response.
2. BFLA flagged public-by-design endpoints (register, login, JWKS) as privileged functions without authentication. Now public-path hints are skipped and anonymous-reachable functions are reported once, not per role.
3. BFLA reported legitimately shared functions (same data for all authenticated roles) as confirmed. Now reported as `likely` with honest wording. Triage decides, the tool does not pretend.

Still honest gaps (documented, not claimed): GraphQL depth-limit has no live positive case in the targets. The `jku` and `kid` trickle JWT paths and RSA embedded-JWK are implemented but unverified against a live fetching verifier.

## Check modules

`bola` `authn` `bopla` `resource` `bfla` `business` `ssrf` `misconfig` `inventory` `consumption` `injection` `graphql` `nuclei`

## Project structure

```
apipentest/
  core/       models, scoped HTTP engine, diff engine, OAST listener, license tier, scan engine
  discovery/  openapi, postman, traffic (raw/curl/HAR), base-URL crawler
  checks/     13 check modules (one per concern, self-registering)
  report/     json, markdown, standalone html
  data/       bundled JWT weak-secret wordlist (offline cracking only)
  gui/        PRO web dashboard (FastAPI, SQLite project database, static frontend)
  cli.py      CLI entry point
config.example.yaml   example config (copy to config.yaml)
requirements.txt      runtime dependencies
requirements-dev.txt  test-only dependencies
tests/                test suite
docs/                 design blueprint
```

## Tests

Install the test-only dependencies first:

```bash
.venv/bin/pip install -r requirements-dev.txt
```

Then run the suite:

```bash
.venv/bin/python -m pytest tests/ -q
```

Result verified in this environment (Python 3.12, 2026-11-27): **186 passed in about 30 seconds**, including 17 benchmark-target integration tests. The suite includes the VAmPI-style, expanded-depth, and clean control targets, which run locally on 127.0.0.1.

## Contributing

Fork the repository, make a focused change, add or update a test, run `python -m pytest tests/ -q`, and open a pull request with a clear description of what changed and what you verified.

## Roadmap

OAuth2/OIDC refresh flows. Burp/Caido bridge. CI mode plus SARIF. Custom check YAML packs. Scheduled rescans.

## License

MIT. See [LICENSE](LICENSE). Copyright (c) 2026 Zain / APIBreaker.
