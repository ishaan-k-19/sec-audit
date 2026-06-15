# Security Audit Skill

> A Claude Code / Agent skill that runs a structured, **defensive** security audit across your full stack: secrets, dependencies/CVEs, API, database, frontend, and infrastructure. It returns a severity-ranked report with exact fixes.

[![Type: Agent Skill](https://img.shields.io/badge/type-agent%20skill-6366f1)](#)
[![Scope: Defensive only](https://img.shields.io/badge/scope-defensive%20only-16a34a)](#)
[![Output: Severity-ranked report](https://img.shields.io/badge/output-severity%20ranked-f59e0b)](#)

---

## Why this exists

"Is my app secure?" usually gets answered with a vague checklist. This skill answers it with a **repeatable, phased audit** that covers the vulnerability classes that actually ship to production: leaked secrets, unpatched CVEs, IDOR/BOLA, injection, missing rate limits, weak headers, and soft infrastructure. The result is a report you can hand to a client or act on directly.

It is **defensive by design**: it audits code and infrastructure *you own*, demonstrates issues with the minimum proof needed, never prints secrets in the clear, and never generates exploit code or attacks third-party systems.

## What it does

| Phase | Coverage |
|-------|----------|
| **1 · Recon & secrets** *(always)* | Stack detection, committed-secret scan, `.gitignore` review, git-history leaks, debug/dev leftovers |
| **2 · Dependencies & CVEs** *(always)* | `npm`/`pnpm`/`yarn audit`, `pip-audit`, framework-specific CVE web search, Docker base-image risk, upgrade plan |
| **3 · API & backend** | Auth hardening, authorization (IDOR/BOLA), rate limiting, input validation, CORS, headers, SSRF, file upload |
| **4 · Database** | SQL/NoSQL injection, least-privilege users, encryption, PII handling, serializer field leaks |
| **5 · Frontend** | XSS, CSP, CSRF, clickjacking, token storage, Next.js boundary/`NEXT_PUBLIC_` pitfalls |
| **6 · Infrastructure** | Nginx/TLS, PM2/Node, Docker hardening, VPS basics, CI/CD secrets, CMS hardening |
| **7 · Report** | Executive summary → findings by severity → ordered fix plan → "what passed" |

Every finding includes **severity · location · why it matters · the exact fix**.

## Installation

```bash
# Claude Code (personal skills)
unzip security-audit-folder.zip -d ~/.claude/skills/

# or project-scoped
unzip security-audit-folder.zip -d .claude/skills/
```

Resulting structure:

```
security-audit/
├── SKILL.md                       # operating rules + 7-phase workflow
├── references/
│   ├── dependencies-cve.md        # audit procedure per ecosystem
│   ├── api-security.md            # auth, authz, rate limiting, CORS…
│   ├── database-security.md       # injection, least privilege, PII
│   ├── frontend-security.md       # XSS, CSP, CSRF, Next.js pitfalls
│   └── infra-deployment.md        # Nginx, Docker, VPS, CI/CD
└── scripts/
    ├── secrets_scan.sh            # read-only secret pattern scan
    └── headers_check.sh           # grade security headers (URLs you own)
```

## Usage

The skill auto-triggers on requests like a security check, vulnerability scan, CVE/dependency audit, auth review, rate-limiting setup, secrets scan, or a pre-deployment checklist.

**To force it deterministically, use its unique trigger phrase:**

```
sec-audit
```

> `sec-audit` is reserved for this skill and is chosen to **not collide** with the built-in `security-review` command or other skills' triggers.

Examples:

```
sec-audit this repo before I deploy
sec-audit do a full audit and check everything
sec-audit just the auth endpoints and rate limiting
```

Run the read-only scripts directly:

```bash
bash scripts/secrets_scan.sh ./my-repo      # safe anywhere
bash scripts/headers_check.sh https://my-own-domain.com
```

## Safety guarantees

- **Defensive only:** audits assets you own, with no exploit code and no third-party attacks.
- **Never prints secrets:** values are redacted (`sk-live-***REDACTED***`) and flagged for rotation.
- **Quick-check mode:** narrow asks get a focused answer, but a Critical-class issue spotted along the way is never silently passed.

## Requirements

- An agent that supports skills (Claude Code or the Claude Agent SDK).
- Optional: `npm`/`pnpm`/`yarn`, `pip-audit`, `curl` for the relevant phases.

## License

MIT. Audit freely, ship safer.
