# APIBreaker — Full Blueprint
**The complete API penetration testing system.** Offline, pentester-owned, built for offensive security.

> Status: blueprint v1.0 → self-reviewed and hardened (see §12). Build in progress.

---

## 1. Product

**Suggested name: APIBreaker** — simple, searchable, says what it does.

**Model (locked):**
- **CLI — FREE, full check engine.** Config file + target + tokens in, findings out. Terminal report + JSON/Markdown/HTML. This builds community trust, GitHub stars, and your proof-of-work as a builder.
- **GUI — PAID (Pro).** Local web dashboard on the same engine: import wizard, endpoint explorer, visual role/token manager, live scan view, side-by-side request/response diff viewer, triage queue, saved projects and scan history, client-ready reports.
- **One engine, no rewrite.** The CLI and GUI are thin shells over a shared Python engine package. A license-tier flag (`free`/`pro`) in the config gates the GUI; no payment code inside the tool.

**Why it wins:** commercial API scanners (StackHawk, Escape, Astra) are cloud SaaS, expensive, and keep your client's data on their servers. Burp extensions (Autorize, AuthMatrix) are manual, proxy-bound, and shallow. APIBreaker is the offline, CLI-first, full-coverage alternative — it runs in your lab, nothing leaves.

## 2. Architecture

```
┌─────────────────────────────────────────────────────┐
│  CLI (free)                GUI (pro, FastAPI web)   │  ← thin shells
├─────────────────────────────────────────────────────┤
│              apipentest ENGINE (Python package)      │
│  ┌──────────┐ ┌──────────┐ ┌────────────────────┐   │
│  │Discovery │ │Core: auth│ │ Check modules      │   │
│  │(5 inputs)│ │contexts, │ │ (API1–API10 +      │   │
│  │          │ │HTTP, diff│ │  injection +       │   │
│  │          │ │engine    │ │  GraphQL)          │   │
│  └──────────┘ └──────────┘ └────────────────────┘   │
│  ┌──────────┐ ┌──────────┐                          │
│  │ Safety   │ │ Reporting│  JSON / MD / HTML        │
│  │(scope,   │ │          │                          │
│  │ throttle)│ │          │                          │
│  └──────────┘ └──────────┘                          │
└─────────────────────────────────────────────────────┘
```

**Tech stack:** Python 3.10+, `requests`, `pyyaml`, `fastapi` + `uvicorn` (GUI, serves one self-contained HTML page — no JS build chain). SQLite for GUI project history. Optional: `nuclei` binary if present (graceful skip if not).

## 3. Discovery — 5 ways in (import is never the only way)

1. **Auto-fetch spec:** give a base URL; the tool tries `/openapi.json`, `/swagger.json`, `/v3/api-docs`, `/api-docs` and parses whatever it finds.
2. **Import OpenAPI file** (JSON or YAML, v2/v3) → endpoint + parameter inventory.
3. **Import Postman Collection v2.1 JSON** → requests → normalized endpoints.
4. **Import traffic:** raw HTTP request files, `curl` commands, HAR files, or Burp-style request dumps.
5. **Base-URL discovery (no spec):** common spec-path probing, endpoint wordlist probing (safe, small), JavaScript file endpoint extraction (`/static/*.js`, fetch/axios/XHR URLs), GraphQL introspection attempt at `/graphql`.

## 4. Core engine

- **Auth contexts:** named roles — `owner`, `other`, `admin`, `anonymous` + custom. Each holds headers/cookies/tokens. Every check replays across contexts.
- **HTTP engine:** session per role, scope lock (refuses to touch any host other than the configured target), global request cap, per-second throttle, timeouts, redirect limits.
- **Diff engine:** compares responses by status, body similarity, JSON field sets, and sensitive-field presence (password, hash, ssn, token, secret, api_key, card patterns). A finding is never based on status code alone (secure APIs return 404 for unauthorized objects).
- **Findings model:** `confirmed` / `likely` / `needs-review`, severity, OWASP category mapping, full evidence (original vs mutated request/response + diff).

## 5. Check catalogue (module by module)

| Module | OWASP | What it does |
|---|---|---|
| BOLA | API1 | Swap object IDs (path/query/body; numeric, UUID, base64) across owner/other/anonymous; body-similarity + sensitive-data detection decides, not status codes |
| Broken Auth | API2 | JWT: `alg:none`, signature stripped, expired token, tampered payload, weak-secret offline brute-force (tiny built-in wordlist); login/OTP rate-limit probe; unauthenticated access to protected endpoints |
| BOPLA | API3 | Mass assignment: inject `role`, `isAdmin`, `tenantId`, `price`, `balance`… then verify persistence with follow-up GET. Excessive data: flag sensitive fields in responses; compare fields low-priv vs high-priv |
| Resource Consumption | API4 | Capped bursts (e.g. 30 reqs) looking for missing 429s; oversized JSON body; huge `page_size`/`limit`; expensive filter combos. Safe/throttled, never a real DoS |
| BFLA | API5 | Role matrix: admin-ish paths × low-priv token. Method switching: GET→POST/PUT/DELETE on same path. Guessed admin paths (admin, manage, config, debug, internal) |
| Business Flows | API6 | Detect sensitive-flow keywords (otp, verify, coupon, checkout, reset, invite); replay N× rapidly to test idempotency/rate limits; automated-abuse feasibility flagged as likely/needs-review |
| SSRF | API7 | Find URL-ish params (url, redirect, webhook, callback, image, fetch); submit loopback/RFC1918/metadata addresses + local OAST callback listener (built-in, callback hit = confirmed; error/timing heuristics = likely). Never probes external third-party hosts |
| Misconfig | API8 | CORS (origin reflection, `*` + credentials), missing security headers, verbose errors/stack traces, debug endpoints (`/debug`, `/actuator`, `/console`, `/__debug`), exposed docs (`/swagger.json`, `/openapi.json`), allowed-methods (OPTIONS/TRACE) |
| Inventory | API9 | Version probing (v1/v2/unversioned), safe undocumented-endpoint wordlist, **spec-vs-live diff** (endpoints seen in traffic but missing from imported spec), deprecated-but-live endpoints |
| Unsafe Consumption | API10 | Flag outbound-integration params (webhook URLs, third-party IDs, redirect URIs); response schema strictness probes. Honest `needs-review` status with manual guidance — this category is partly manual everywhere |
| Injection | — | SQLi (error/boolean/light time-based), NoSQLi (`$ne`, `$gt`, `$where`), reflected XSS in JSON/HTML responses, SSTI (`{{7*7}}` markers), light command injection (non-destructive, time-based) |
| GraphQL | — | Introspection enabled check, query-depth/complexity probes (light), GraphQL BOLA (query another user's id), batching/alias rate-limit bypass, mutation authorization |

**Nuclei (optional plugin):** if a `nuclei` binary exists, runs a curated tag subset (cves, exposures, misconfig) against the target and merges findings; skipped gracefully with a note if absent.

## 6. Safety model

- **Scope lock:** the engine refuses any request outside the configured `host:port`.
- **Throttling:** per-second rate limit + global max-requests cap per scan.
- **Destructive methods off by default:** DELETE and state-changing POST/PUT probes require an explicit `--allow-destructive` flag / GUI toggle.
- **Safe payloads only:** no real DoS, no data exfiltration of real PII, SSRF targets limited to loopback/RFC1918/metadata + own listener.
- **Legal note in README:** only test systems you own or are authorized to test.

## 7. Reporting

- **JSON** — machine-readable, CI-friendly.
- **Markdown** — quick human read.
- **HTML** — standalone, client-ready: summary, severity breakdown, OWASP coverage map (10 categories × status), per-finding evidence with request/response diffs.

## 8. GUI (Pro) screens

Import wizard → Endpoint explorer → Role/token manager → Live scan view (progress per module) → Findings triage queue (confirm/dismiss, case folders) → Side-by-side diff viewer → Reports (HTML/PDF-style export) → Projects & history.

## 9. Verification plan

A deliberately vulnerable local target app is built alongside (never shipped to users) covering: BOLA, BFLA, mass assignment, excessive data, JWT `alg:none` + expired + weak secret, no-rate-limit login, CORS `*`, verbose errors, exposed docs, old `/v1`, SSRF endpoint, OTP no-rate-limit, GraphQL introspection + IDOR. Both CLI and GUI backend scan it; every planted flaw must be found. Anything implemented-but-untested is marked honestly in the verification log.

## 10. Roadmap after v1

Burp/Caido extension bridge, CI mode (`--fail-on high`), SARIF output, scheduled rescans, team workspaces, custom check YAML packs.

---

## 11. Self-review changes (from the analysis pass)

1. **Detection never trusts status codes alone** — secure APIs return 404 instead of 403 for unauthorized objects; the diff engine uses body similarity + sensitive-field presence as primary signals.
2. **JWT weak-secret check runs offline** (local HMAC verification against a small wordlist) — no network brute-forcing.
3. **OAST listener is local-only** — SSRF confirmation without any external callback service or third-party host.
4. **API10 is honest, not fake** — flagged as `needs-review` with manual guidance instead of pretending full automation.
5. **GraphQL is a first-class module**, not an afterthought — introspection, BOLA-via-GraphQL, batching, depth probes.
6. **Spec-vs-live diff (API9)** added as a core discovery output — catches shadow endpoints the spec never mentions.
7. **License-tier flag** lives in config, not in code branches — CLI always works; GUI server refuses to start on `free` tier with a clear message.
8. **Destructive probes are opt-in** at both CLI and GUI, default off.

---

Built for Zain — offensive security, by an offensive security person. 🛡️
