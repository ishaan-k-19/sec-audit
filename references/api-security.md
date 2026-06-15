# API & Backend Security

Work through every section. Skipping authorization checks is the most common audit failure — IDOR is the #1 real-world API vulnerability.

## 1. Authentication

- **Password storage:** bcrypt/argon2/scrypt only. Flag MD5/SHA1/SHA256-without-salt as Critical. bcrypt cost ≥ 10.
- **JWT hygiene:**
  - Algorithm pinned server-side (`algorithms: ['HS256']` or RS256); accepting `none` or attacker-chosen alg → Critical.
  - Secret: long, random, from env — not a dictionary word or committed string.
  - Short-lived access tokens (≤1h) + refresh rotation. No sensitive data in the payload (it's only base64).
  - Verify expiry is actually checked (`jwt.verify`, not `jwt.decode`). `jwt.decode()` without verification on a trust path → Critical.
- **Sessions:** httpOnly + Secure + SameSite cookies; regenerate session ID on login; server-side invalidation on logout.
- **Brute-force defense:** rate limit + lockout/backoff on login, register, password-reset, OTP endpoints specifically. Constant-time comparison for tokens/OTPs (`crypto.timingSafeEqual`, `secrets.compare_digest`).
- **Password reset:** single-use, expiring (≤1h), random tokens; don't reveal whether an email exists (uniform response).

## 2. Authorization (IDOR / BOLA / BFLA)

For EVERY endpoint that takes an ID (`/users/:id`, `/orders/:id`, `?invoice_id=`):
- Does the handler verify the resource belongs to (or is visible to) the authenticated user? `WHERE id = $1` alone is IDOR; it needs `AND user_id = $2` (or an explicit role check).
- Check mutating endpoints (PUT/PATCH/DELETE) hardest — read-IDOR leaks data, write-IDOR corrupts it.
- Function-level: admin routes must check role server-side, not rely on the UI hiding buttons. Grep for routes mounted without auth middleware.
- Next.js API routes / server actions: each one is a public HTTP endpoint; each needs its own auth check — middleware alone is bypassable (see CVE class in dependencies-cve.md).

## 3. Rate limiting

Apply at two layers (app + edge); one is not enough.

**Express:**
```js
import rateLimit from 'express-rate-limit';
app.set('trust proxy', 1); // behind Nginx — required or limits key on the proxy IP
app.use('/api/', rateLimit({ windowMs: 15*60*1000, max: 300, standardHeaders: true }));
app.use('/api/auth/', rateLimit({ windowMs: 15*60*1000, max: 10, skipSuccessfulRequests: true }));
```
Multi-instance (PM2 cluster!) needs a shared store (`rate-limit-redis`) — in-memory limits multiply by instance count.

**FastAPI:** `slowapi` (`@limiter.limit("5/minute")` on auth routes) or Redis token bucket for distributed setups.

**Nginx (edge layer):**
```nginx
limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
limit_req_zone $binary_remote_addr zone=auth:10m rate=1r/s;
location /api/  { limit_req zone=api burst=20 nodelay; }
location /api/auth/ { limit_req zone=auth burst=5; }
limit_conn_zone $binary_remote_addr zone=conn:10m;
limit_conn conn 20;
```
Also check: expensive endpoints (search, export, AI/LLM calls, email/SMS senders) have their own tighter limits — these are cost-amplification targets. SMS endpoints without limits = toll fraud risk.

## 4. Input validation

- Validate at the boundary with a schema (zod/joi for Node, Pydantic for FastAPI). Type, length, range, format, allowlist enums.
- **Mass assignment:** never spread raw body into a model (`User.update(req.body)`, `Model(**data)`). Pick allowed fields explicitly or use a strict schema (`model_config = ConfigDict(extra='forbid')`, zod `.strict()`).
- Path traversal: any filename/path from user input must be sanitized (`path.basename`, resolve + prefix check). Grep for `req.params`/`req.query` flowing into `fs.*`, `sendFile`, `open()`.
- Command injection: user input into `exec`/`spawn(shell:true)`/`os.system`/`subprocess(shell=True)` → Critical. Use arg arrays, never string interpolation.

## 5. SSRF

Any endpoint that fetches a user-supplied URL (webhooks, importers, image proxies, "fetch this page" features):
- Allowlist schemes (https only) and, ideally, destination hosts.
- Block private ranges: 127.0.0.0/8, 10/8, 172.16/12, 192.168/16, 169.254.169.254 (cloud metadata), ::1. Resolve DNS first and check the resolved IP (DNS rebinding).
- Disable redirects or re-validate after each redirect.

## 6. File uploads

- Validate by content (magic bytes), not extension or client MIME.
- Random server-generated filenames; store outside webroot or in object storage; never under a path Nginx executes or Next serves as code.
- Size limits at app AND Nginx (`client_max_body_size`).
- Images: re-encode with sharp/Pillow (strips payloads + EXIF GPS).
- SVG uploads are XSS vectors — sanitize or serve with `Content-Disposition: attachment` + restrictive CSP.

## 7. CORS

- `Access-Control-Allow-Origin: *` with credentials, or origin reflection (echoing the request Origin) → High.
- Exact-match allowlist of known frontends. Don't regex-match origins loosely (`mysite.com.evil.com` passes naive checks).

## 8. Security headers (app or Nginx — see infra-deployment.md for Nginx versions)

Required set: `Strict-Transport-Security` (max-age ≥ 15552000), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` (or CSP frame-ancestors), `Referrer-Policy: strict-origin-when-cross-origin`, `Content-Security-Policy` (see frontend-security.md), `Permissions-Policy` trimming unused features. Express: use `helmet`. FastAPI: middleware or Nginx. Remove `X-Powered-By` / `Server` version banners.

## 9. Error handling & logging

- Production errors: generic message + request ID to the client; full stack only to server logs. Stack traces / SQL errors / file paths in API responses → Medium-High (they map your internals).
- Never log passwords, full tokens, card numbers; mask PII in logs.
- DO log: auth failures, authz denials, rate-limit trips, admin actions — with timestamp, user ID, IP. No security logging at all → Medium.

## 10. Webhooks & third-party callbacks (GHL, Stripe, etc.)

- Verify signatures (HMAC) on every inbound webhook; a signature-less webhook endpoint that mutates data → High.
- Idempotency keys to prevent replay; reject stale timestamps.
- Outbound API keys (GHL, OpenAI, etc.): least scope, stored in env/secrets manager, rotation plan.
