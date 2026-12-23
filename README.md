<p align="center">
  <img src="logo.png" alt="AKCA logo" width="280">
</p>

<h1 align="center">AKCA</h1>
<p align="center"><strong>Advanced Web Security Scanner</strong></p>
<p align="center">Discover endpoints. Test with intent. Keep the proof.</p>

<p align="center">
  <a href="https://github.com/akha-security/akca/actions/workflows/ci.yml"><img src="https://github.com/akha-security/akca/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/akha-security/akca/releases/tag/v0.3.7"><img src="https://img.shields.io/badge/version-v0.3.7-8b5cf6" alt="Version v0.3.7"></a>
  <a href="https://akha-security.github.io/"><img src="https://img.shields.io/badge/docs-akha--security.github.io-0ea5e9" alt="Documentation"></a>
  <a href="https://go.dev/"><img src="https://img.shields.io/badge/Go-1.25%2B-00ADD8?logo=go&logoColor=white" alt="Go 1.25 or newer"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="Apache License 2.0"></a>
</p>

<p align="center">
  <a href="https://trendshift.io/repositories/256671?utm_source=trendshift-badge&amp;utm_medium=badge&amp;utm_campaign=badge-trendshift-256671" target="_blank" rel="noopener noreferrer"><img src="https://trendshift.io/api/badge/trendshift/repositories/256671/daily?language=Go" alt="akha-security%2Fakca | Trendshift" width="250" height="55"/></a>
</p>

<p align="center">
  <a href="https://akha-security.github.io/"><strong>Documentation (EN)</strong></a> ·
  <a href="https://akha-security.github.io/tr/"><strong>Dokümantasyon (TR)</strong></a> ·
  <a href="https://akha-security.github.io/cli/">CLI Reference</a> ·
  <a href="FEATURES.md">Features</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

---

**AKCA** is an open-source, evidence-oriented Dynamic Application Security Testing (DAST) scanner written in Go. Instead of throwing every payload at every URL, it fingerprints the target, models discovered attack surfaces (HTTP, browser/SPA, JS, OpenAPI/GraphQL/gRPC), adapts to WAFs, and replays promising signals against baselines, negative controls, or OAST callbacks before reporting them.

> **Authorized testing only.** Use AKCA only on systems you own or have explicit permission to test.

<p align="center">
  <img src="docs/assets/scanner.png" alt="AKCA scanner running against a local security testing lab" width="760">
</p>

## Quick Start

### Go install (Go 1.25+)

```bash
go install github.com/akha-security/akca/engine/cmd/akca@latest
akca --version
```

### Prebuilt binaries

Download builds for Linux (`amd64`/`arm64`), macOS (`amd64`/`arm64`), and Windows (`amd64`) with `SHA256SUMS.txt` and build-provenance attestations from [GitHub Releases](https://github.com/akha-security/akca/releases/latest).

### Docker

```bash
docker build -t akca:latest .
docker run --rm -v "$PWD:/reports" akca:latest -u https://staging.example.com -f html -o /reports/report.html
```

## Common Usage

```bash
# Full assessment with HTML report
akca -u https://staging.example.com -f html -o report.html

# Targeted profiles (full, sql, xss, rce, api, graphql, ssrf, auth, passive, fuzz, php2shell)
akca -u https://staging.example.com -m sql,xss,auth

# Authenticated session & OpenAPI import
akca -u https://api.staging.example.com --api-spec ./openapi.yaml -H "Authorization: Bearer $TOKEN"

# Scan history, diffing, and ticket/SIEM integration exports
akca history --limit 10
akca diff <prev-scan-id> <curr-scan-id>
akca report --scan-id <id> --integration jira -o jira-issues.json

# Webhook alerts on scan completion (generic, slack, discord, telegram)
akca -u https://staging.example.com --notify-webhook https://hooks.slack.com/services/... --notify-type slack

# Generate starter config or shell completion (bash, zsh, powershell)
akca init -o akca.yaml
akca completion powershell
```

## Highlights

- **Evidence-first verification:** Separates observations from confirmed findings using baselines, negative controls, deterministic replay, DOM execution, and DNS/HTTP/SMTP OAST callbacks.
- **Broad modern coverage:** SQLi, NoSQL, XSS, static DOM taint & `postMessage` (`dom_taint`), SSRF, XXE, LFI, SSTI/CSTI, RCE, IDOR/BOLA, BFLA, JWT, OAuth/OIDC, SAML 2.0 (`saml_security`), GraphQL & Federation SDL, gRPC/gRPC-Web, WebSocket/CSWSH, HTTP smuggling, AI/LLM prompt injection & MCP `tools/list`, PHP2Shell, and passive posture checks.
- **WAF-aware pacing & adaptation:** Automatically calibrates pacing and bounded vendor-aware payload variants (`--no-waf-evasion` to disable), distinguishing per-payload `403` blocks from host-level bans.
- **Actionable outputs:** Standalone HTML, JSON, Markdown, CSV, SARIF, plus redacted `--integration` exports (`jira`, `github_issues`, `defectdojo`, `slack`, `teams`, `waf`).

## Documentation

Full guides, profiles, scope controls, CI/CD pipelines, and the complete CLI reference are published at **[akha-security.github.io](https://akha-security.github.io/)** ([Türkçe](https://akha-security.github.io/tr/)):

| Guide | Link |
| --- | --- |
| Getting started & installation | [akha-security.github.io/installation/](https://akha-security.github.io/installation/) |
| How the engine works | [akha-security.github.io/engine/](https://akha-security.github.io/engine/) |
| Scan profiles & coverage | [akha-security.github.io/profiles/](https://akha-security.github.io/profiles/) |
| Reports, evidence & CI/CD | [akha-security.github.io/reports/](https://akha-security.github.io/reports/) · [CI/CD](https://akha-security.github.io/ci/) |
| Complete CLI reference | [akha-security.github.io/cli/](https://akha-security.github.io/cli/) |

## Project & Community

- **Status:** Independently maintained open-source project; does not claim parity with commercial platforms such as Acunetix, Invicti, or Burp Suite Pro.
- **Security policy:** [SECURITY.md](SECURITY.md)
- **Contributing:** [CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- **License:** [Apache-2.0](LICENSE)
