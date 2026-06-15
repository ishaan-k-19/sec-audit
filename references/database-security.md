# Database Security & Data-Leak Prevention

## 1. SQL injection (PostgreSQL / MySQL)

Grep for query construction. ANY user input concatenated or template-literaled into SQL → Critical.

**Vulnerable patterns to find:**
```js
db.query(`SELECT * FROM users WHERE email = '${email}'`)        // node-postgres
db.query("... " + req.query.sort)                                // sort/order params count too
```
```python
cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")      # f-string
cursor.execute("... %s" % name)                                  # % formatting
session.execute(text(f"..."))                                    # raw SQLAlchemy text with f-string
```

**Correct:**
```js
db.query('SELECT * FROM users WHERE email = $1', [email])
```
```python
cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
session.execute(text("SELECT ... WHERE id = :id"), {"id": user_id})
```

Special cases parameterization can't cover:
- **Identifiers** (table/column names, ORDER BY columns): allowlist map only — `const col = {name:'name', date:'created_at'}[input] ?? 'created_at'`.
- **LIKE**: escape `%`/`_` in user input, still parameterize.
- ORMs (Prisma, SQLAlchemy ORM, Sequelize) are safe by default but check every `$queryRaw`, `.raw()`, `text()`, `literal()` call site.

## 2. NoSQL injection (MongoDB)

- Object injection: `db.users.findOne({ user: req.body.user, pass: req.body.pass })` — attacker sends `{"pass": {"$ne": null}}` → auth bypass. Fix: cast to string / validate types with a schema before querying; or `mongo-sanitize` / Mongoose with strict schemas.
- `$where`, `mapReduce`, aggregation stages with user input → flag; never pass user strings into JS-evaluating operators.
- Express: `express-mongo-sanitize` middleware as a backstop, but schema validation is the real fix.

## 3. Least-privilege DB access

- The app's DB user must NOT be a superuser / `root` / db owner. App user gets SELECT/INSERT/UPDATE/DELETE on its schema only; no DROP, no GRANT, no superuser.
- Separate users for: app runtime, migrations (more privileges, used only in CI/deploy), backups (read-only), analytics (read-only, ideally on a replica).
- Postgres: consider Row-Level Security for hard multi-tenant isolation.
- Check `pg_hba.conf` / Mongo `bindIp`: database must not listen on 0.0.0.0 to the public internet. Public Mongo without auth = breach, not risk. Bind to localhost or private network; firewall the port (5432/27017) regardless.

## 4. Connection security

- TLS to the DB (`sslmode=require`+ for Postgres in transit across networks; `tls=true` for Mongo Atlas-style).
- Connection strings in env vars / secrets manager only; grep the repo for `postgres://`, `mongodb+srv://` with embedded passwords → Critical if committed.
- Connection pool limits set (prevents exhaustion DoS).

## 5. What actually leaks: serialization review

This is where most real data leaks happen — not injection, but over-returning.

- For each API response, check whether the handler returns whole model objects (`res.json(user)`, `return user`). Audit which fields ride along: `password_hash`, `reset_token`, `is_admin`, internal IDs, other users' emails.
- Fix: explicit response schemas — Pydantic `response_model` with a dedicated `UserPublic` model, Prisma `select`, or DTO mapping. "Allowlist out" just like you allowlist in.
- List endpoints: check pagination limits exist (no `?limit=1000000`), and that filters can't be abused to enumerate other tenants' data.
- GraphQL (if present): depth/complexity limits, disable introspection in prod, per-field authz.

## 6. PII & sensitive data handling

- Inventory: which tables hold PII (emails, phones, addresses), credentials, payment data, health data.
- Encrypt at rest where the platform allows (disk/volume encryption, or column-level for high-sensitivity fields like government IDs).
- Don't store what you don't need: full card numbers never (use the processor's tokens), plaintext OTPs/security answers never.
- Retention: old logs, exports, and CSV dumps lying in the repo or `/tmp` or S3-public buckets are leaks waiting. Grep repo for `.sql`, `.dump`, `.csv` files with real data.
- Backups: encrypted, access-controlled, tested restore, NOT stored in the webroot or repo.

## 7. Migrations & schema hygiene

- Destructive migrations gated; migration credentials separate from runtime.
- Default values for security-relevant columns are safe (`is_admin DEFAULT false`, `email_verified DEFAULT false`).
- Unique constraints on natural keys (emails) — race-condition signups can duplicate accounts otherwise.

## 8. Audit queries to run (when DB access is available)

```sql
-- Postgres: who can do what
SELECT grantee, privilege_type, table_name FROM information_schema.role_table_grants
WHERE grantee NOT IN ('postgres') ORDER BY grantee;
-- superusers
SELECT rolname FROM pg_roles WHERE rolsuper;
```
```js
// Mongo: auth enabled?
db.adminCommand({getCmdLineOpts: 1})  // check security.authorization
```
