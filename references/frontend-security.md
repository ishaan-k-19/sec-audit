# Frontend Security (React / Next.js / general web)

## 1. XSS

- React escapes by default — the bugs hide in the escape hatches. Grep for:
  - `dangerouslySetInnerHTML` — every use needs sanitization (DOMPurify) or provably-static input.
  - `href={userInput}` — `javascript:` URLs execute; validate scheme (http/https/mailto only).
  - Direct DOM sinks: `innerHTML`, `outerHTML`, `document.write`, `insertAdjacentHTML`, jQuery `.html()`.
  - `eval`, `new Function`, string-arg `setTimeout/setInterval` with any dynamic content.
- Server-rendered templates (Jinja2, EJS, WordPress PHP): check autoescaping is on; `| safe` / `<%-` / `echo $_GET` usage → audit each.
- Stored XSS: anything users save and others view (comments, profiles, names shown in admin panels — admin panels are prime stored-XSS targets).

## 2. Content Security Policy

Minimum useful prod CSP:
```
Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none';
  base-uri 'self'; frame-ancestors 'none'; upgrade-insecure-requests
```
- Avoid `unsafe-inline`/`unsafe-eval` in script-src; Next.js: use nonces via middleware if inline scripts are unavoidable.
- Roll out with `Content-Security-Policy-Report-Only` first to avoid breaking the app.
- No CSP at all on an app handling user content → Medium.

## 3. Token & session storage

- JWTs/session tokens in `localStorage`/`sessionStorage` are readable by any XSS → prefer httpOnly + Secure + SameSite=Lax/Strict cookies.
- If localStorage is unavoidable (third-party constraints), compensate: strict CSP, short token TTL, refresh rotation.
- Check tokens aren't leaked in URLs (query params end up in logs, history, Referer headers).

## 4. CSRF

- Cookie-based auth + state-changing endpoints ⇒ need CSRF defense: SameSite=Lax/Strict cookies AND (for anything sensitive) synchronizer tokens or double-submit, plus Origin/Referer validation server-side.
- Pure Bearer-token APIs (no cookies) are not CSRF-vulnerable — don't flag them.
- Next.js Server Actions: built-in Origin checking exists, but verify custom route handlers (POST in `route.ts`) used with cookie auth.

## 5. Next.js-specific pitfalls

- **Server/client boundary leaks:** secrets imported in a file that ends up in a Client Component bundle ship to the browser. Only `NEXT_PUBLIC_*` vars are meant for the client — grep for non-public env vars referenced in `'use client'` files; and conversely, secrets accidentally named `NEXT_PUBLIC_*` → Critical.
- **Middleware is not an auth boundary by itself** (header-bypass CVE class): every Server Action, API route, and page that needs auth must verify the session itself (e.g., in a data-access layer).
- **Server Actions are public endpoints:** validate input + authorize inside each action; check `next.config` `serverActions.allowedOrigins` for proxied setups.
- `getServerSideProps`/RSC props: everything returned ships to the client in the HTML payload — don't pass full DB rows; pick fields.
- Image optimization endpoint: restrict `images.remotePatterns` (open patterns = SSRF-ish proxy + cost amplification).
- Draft Mode / preview endpoints: must require a secret.

## 6. Clickjacking & embedding

`frame-ancestors 'none'` (CSP) or `X-Frame-Options: DENY` unless embedding is a feature; if it is, allowlist specific origins.

## 7. Third-party scripts & supply chain

- Inventory every `<script src>` / tag manager. Each one runs with full DOM access (Magecart class).
- Subresource Integrity (`integrity=` + `crossorigin`) on CDN scripts where versions are pinned.
- GHL/embed widgets on client sites: load in iframes where possible rather than inline scripts.

## 8. Information exposure

- Production source maps publicly served → Medium (exposes original source incl. comments).
- Comments/TODOs with credentials or internal URLs in shipped bundles.
- `robots.txt`/sitemap revealing admin paths is fine to note as Info; security-by-obscurity isn't the defense, auth is.

## 9. Forms & client validation

Client-side validation is UX only — confirm every rule is re-checked server-side. Autocomplete off on sensitive fields (`autocomplete="new-password"`, one-time-codes). No password/secrets prefilled in HTML.
