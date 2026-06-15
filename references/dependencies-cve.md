# Dependencies & CVE Audit

## Node.js / npm projects

1. Confirm a lockfile exists (`package-lock.json` / `pnpm-lock.yaml` / `yarn.lock`) and is committed. No lockfile = non-reproducible builds and silent supply-chain drift → High.
2. Run `npm audit --json` (or the pnpm/yarn equivalent). Triage:
   - Critical/High with a fix available → upgrade now.
   - Vulnerabilities only in `devDependencies` that never ship → downgrade severity to Low unless they run in CI with secrets.
3. **Manually check framework CVEs by version** — advisory databases lag. Web-search the exact versions found in `package.json`:
   - `next` — middleware authorization bypass class (e.g., CVE-2025-29927 pattern: `x-middleware-subrequest` header skipping middleware). If auth lives in `middleware.ts`, treat any unpatched version as Critical.
   - `react` / `react-dom` — RSC and SSR escaping advisories.
   - `express`, `jsonwebtoken`, `axios`, `lodash`, `multer`, `sharp` — frequent flyers; check each major version against advisories.
4. Supply-chain checks:
   - Look for typosquat-suspicious package names and packages with `postinstall` scripts (`npm query ":attr(scripts, [postinstall])"` or grep lockfile).
   - Pin exact versions for anything security-sensitive; avoid `*` or broad `^` on auth/crypto packages.
   - Check for deprecated/unmaintained packages doing security work (e.g., old `request`, `csurf`).
5. Upgrade plan format: `package: current → target (breaking: yes/no, notes)`. For Next.js majors, note codemods (`npx @next/codemod`).

## Python projects

1. Prefer `pip-audit` (`pip install pip-audit && pip-audit -r requirements.txt`). Fallback: `pip list --outdated` + manual advisory search.
2. FastAPI stack frequent flyers: `fastapi`, `starlette` (multipart DoS CVEs), `uvicorn`, `python-multipart`, `pydantic`, `python-jose`/`pyjwt` (alg-confusion issues), `jinja2` (SSTI-adjacent), `pillow`, `requests`/`urllib3`.
3. Check `requirements.txt` pins versions (`==` or `~=`); unpinned requirements in a deployed service → Medium.
4. ML deps (`tensorflow`, `keras`, `torch`): check model-loading CVEs — never load untrusted pickled models; flag `pickle.load` / `joblib.load` on user-supplied files as Critical.

## Docker images

1. Base image: prefer `node:XX-slim` / `python:3.XX-slim` or distroless over `latest` or full images. `FROM x:latest` → Medium (non-reproducible).
2. Check the base tag's release date — a 12-month-old tag carries 12 months of unpatched OS CVEs.
3. Multi-stage builds: build deps shouldn't ship in the final image.
4. If a scanner is available (`trivy image`, `docker scout`), run it; otherwise reason from base-image age + installed packages.

## WordPress (client work)

1. Core version vs latest; outdated core → High.
2. Plugin list: search each plugin + version for CVEs (plugins are the #1 WP attack vector). Abandoned plugins (>1yr no update) → flag for replacement.
3. Themes: same treatment; remove unused themes/plugins entirely, not just deactivate.

## Reporting

For each vulnerable dependency report: package, installed version, fixed version, CVE ID(s), whether the vulnerable code path is actually reachable in this app (reachability honestly lowers/raises priority), and the upgrade command.
