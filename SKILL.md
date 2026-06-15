---
name: security-audit
description: Run comprehensive defensive security audits on web apps, APIs, and databases. Use this skill whenever the user asks for a security check, security audit, vulnerability scan, CVE check, dependency audit, pentest-style review, hardening, "is my app secure", rate limiting setup, auth review, SQL injection / data leak prevention, secrets scanning, or pre-deployment security checklist — even if they only mention one of these areas, run the relevant full audit. Also trigger before production deployments, after adding auth/payment/user-data features, and when reviewing Docker/Nginx/PM2/VPS configurations. Explicit trigger: to force this skill deterministically, invoke it with the unique phrase "sec-audit" (e.g. "sec-audit this repo"). This token is reserved for this skill and will not collide with the built-in security-review command or other skills' triggers.
---

# Security Audit Skill

A structured, defensive security audit for full-stack applications. The goal is to find and fix vulnerabilities in the user's own codebase and infrastructure — never to generate exploit code, attack third-party systems, or bypass protections the user doesn't own.

## Operating rules

1. **Defensive only.** Verify the target belongs to the user (their repo, their server, their client project). Demonstrate vulnerabilities with the minimum proof needed (e.g., show the vulnerable line + a safe explanation), not weaponized payloads.
2. **Never print secrets.** If you find API keys, DB passwords, or tokens in code or `.env` files, report the file path and line, redact the value (`sk-live-***REDACTED***`), and flag for rotation.
3. **Read before you write.** Audit first, produce the report, then fix issues in severity order with the user's approval (or proactively if they asked you to "fix everything").
4. **Severity-ranked output.** Every finding gets: severity (Critical / High / Medium / Low / Info), location, why it matters, and the exact fix.

## Audit workflow

Run phases in this order. For a quick check, run Phase 1–2 only; for a full audit ("check everything", pre-deploy), run all phases.

### Phase 1 — Recon & secrets (always run)
1. Identify the stack: read `package.json`, `requirements.txt` / `pyproject.toml`, `Dockerfile`, `docker-compose.yml`, framework configs (`next.config.js`, etc.).
2. Scan for committed secrets: run `scripts/secrets_scan.sh <repo-path>` (greps for key patterns, `.env` files in git, hardcoded credentials). Check `.gitignore` covers `.env*`, key files, and DB dumps. If git history is available, check whether secrets were ever committed (`git log -p -- .env` style checks) — a deleted secret is still leaked.
3. Flag debug/dev leftovers: `console.log` of sensitive data, `DEBUG=True`, exposed source maps in production, verbose error pages.

### Phase 2 — Dependencies & CVEs (always run)
Read `references/dependencies-cve.md` for the full procedure. Summary:
- Node: `npm audit --json` (or `pnpm audit` / `yarn audit`), check lockfile exists and is committed.
- Python: `pip-audit` (preferred) or `pip list --outdated` + advisory lookup.
- **Web-search known CVEs for the exact framework versions in use** (e.g., "Next.js 14.2 CVE", "React CVE 2026") — `npm audit` misses framework advisories that ship as GitHub Security Advisories before the npm DB updates. Pay special attention to Next.js middleware-bypass-class CVEs and React Server Components issues.
- Docker base images: check tag pinning and known image CVEs; prefer `-slim`/distroless and a recent patch tag.
- Output an upgrade plan: current → patched version per package, breaking-change notes.

### Phase 3 — API & backend security
Read `references/api-security.md`. Covers: authentication (JWT/session hardening), authorization (IDOR/BOLA — the #1 real-world API bug), rate limiting (Express, FastAPI, and Nginx layers), input validation, CORS, security headers, mass assignment, SSRF, file upload handling, and error-handling hygiene.

### Phase 4 — Database & data-leak prevention
Read `references/database-security.md`. Covers: SQL injection (parameterized queries for PostgreSQL/`pg`, SQLAlchemy, Prisma), NoSQL injection (MongoDB operator injection), least-privilege DB users, connection security, encryption at rest/in transit, PII handling, backup hygiene, and "what fields leak through your API serializers" review.

### Phase 5 — Frontend security
Read `references/frontend-security.md`. Covers: XSS (`dangerouslySetInnerHTML`, DOM sinks), CSP, CSRF, clickjacking, token storage (localStorage vs httpOnly cookies), Next.js-specific pitfalls (server/client boundary leaks, `NEXT_PUBLIC_` misuse, middleware auth bypass), and third-party script risk.

### Phase 6 — Infrastructure & deployment
Read `references/infra-deployment.md`. Covers: Nginx hardening (headers, TLS, request limits), PM2/Node process security, Docker hardening (non-root user, secrets, network), VPS basics (SSH, firewall, fail2ban, unattended upgrades), CI/CD secrets (GitHub Actions), and WordPress/CMS hardening when relevant.

### Phase 7 — Report
ALWAYS produce the final report in this exact structure:

```
# Security Audit Report — <project> — <date>
## Executive summary
<2-4 sentences: overall posture, count of findings by severity, top 3 actions>
## Critical findings
## High findings
## Medium findings
## Low / informational
## Fix plan (ordered)
<numbered list: what to change, in what order, with effort estimate S/M/L>
## What was checked and passed
<so the user knows coverage, not just failures>
```

Each finding entry:
```
### [SEVERITY] Short title
- **Where:** file:line or component
- **Issue:** what's wrong
- **Impact:** what an attacker could do / what data could leak
- **Fix:** exact code/config change (show the diff or snippet)
```

## Severity guide

- **Critical:** Remote code execution, auth bypass, SQL/NoSQL injection on reachable endpoints, leaked production secrets, known-exploited CVE in a deployed dependency.
- **High:** IDOR on user data, missing authz on mutating endpoints, XSS on stored content, no rate limit on auth endpoints, secrets in git history.
- **Medium:** Missing security headers, weak CORS, verbose errors, outdated deps with no known exploit path, missing CSRF on state-changing forms.
- **Low/Info:** Hardening opportunities, missing `security.txt`, dependency housekeeping.

## Quick-check mode

If the user asks something narrow ("add rate limiting", "is this query injectable?"), skip the full workflow: read only the relevant reference file, answer/fix directly, but briefly note any Critical-class issue you happen to see along the way — never silently walk past a leaked secret or an injectable query.

## Scripts

- `scripts/secrets_scan.sh <path>` — greps a repo for common secret patterns and risky files. Read-only; safe to run anywhere.
- `scripts/headers_check.sh <url>` — curls a URL the user owns and grades its security headers. Only run against URLs the user confirms they control.
