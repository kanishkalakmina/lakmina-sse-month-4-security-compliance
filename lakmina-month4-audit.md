# Security Audit Report — Vulnerable Shop

**Auditor:** Lakmina Egodawattha
**Date:** 2026-05-19
**Application:** Vulnerable Shop (intentionally vulnerable training e-commerce app)
**Version under test:** main @ commit `40aa42d`
**Engagement type:** Gray-box (source + running app + valid credentials)

---

## Executive Summary

### Audit scope and methodology
The audit covered the entire backend (Node.js + Express, `backend/server.js`), the React frontend (`frontend/src/App.jsx`), the database schema (`db/init.sql`), and the deployment manifest (`docker-compose.yml`). The application implements user authentication, product browsing/search, order management, and product reviews — all with JWT-based stateless auth.

Methodology: source review followed by dynamic PoC against the live application running locally in Docker.

### Critical findings summary
The application contains systemic, foundational security defects across **all four OWASP Top 10 (2021) pillars** that a serious app should defend: injection, broken access control, cryptographic failures, and security misconfiguration. The most severe issues are:

- **SQL injection on every public/protected endpoint that accepts user input** — including unauthenticated product search.
- **Stored cross-site scripting** in product reviews, rendered into other users' browsers via `dangerouslySetInnerHTML`.
- **Plaintext password storage** — credentials are stored as raw `TEXT` in PostgreSQL with no hashing.
- **Authorization checks missing entirely** on the admin endpoint and on order read/update endpoints (both broken access control and IDOR).
- **Error responses leak stack traces, SQL error text, and file paths** to any unauthenticated caller.

A single attacker with no credentials can exfiltrate all user passwords in cleartext via SQLi, then escalate to admin, then pivot to stored XSS to compromise admin sessions if any defensive header layer were ever added.

### Risk assessment matrix
See [Risk Matrix](#risk-matrix) below. **15 findings**: 5 Critical, 5 High, 4 Medium, 1 Low.

---

## Methodology

### Tools used

| Tool | Purpose |
|---|---|
| Manual source review | Inspect all routes, middleware, queries |
| PowerShell `Invoke-RestMethod` / curl | Manual API testing, PoC execution |
| Browser DevTools (Chrome) | Observe frontend rendering & storage |
| `docker logs` / `docker exec` | Verify in-container behavior |
| JWT.io (mental decode) | Inspect JWT claims |
| `npm audit` (planned) | Dependency CVE check |

### Testing approach
1. Read `backend/server.js` end to end (210 LOC, single file — every route reviewed).
2. Read `frontend/src/App.jsx` for client-side rendering sinks.
3. Read `db/init.sql` for schema, constraints, and seed data.
4. For each candidate vulnerability identified statically, construct a minimal reproducible PoC against the running app.
5. Confirm exploitation by observing the response (data leakage, unauthorized state change, or error disclosure).

### Limitations
- No automated DAST (ZAP/Burp) scan was run — all findings are from manual testing.
- `npm audit` against current dependency tree was not executed in this pass (planned for next phase).
- The frontend was only inspected for the XSS sink; client-side state issues (token handling) were noted but not exhaustively fuzzed.
- TLS/transport layer not assessed (app is HTTP-only by design for local training).

---

## Findings

### CRITICAL Vulnerabilities

#### Finding 1: SQL Injection on every endpoint accepting user input
- **Category:** A03:2021 — Injection
- **CVSS Score:** 9.8 (Critical) — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
- **Affected Component:** `backend/server.js` lines 46–50 (register), 62–66 (login), 99–105 (product search), 119–124 (order read), 150–154 (review create), 166–172 (review list), 184–189 (order update)
- **Description:** Every database query in the backend is built by concatenating user input directly into a template literal. There is not a single parameterized query in the application. Any field reachable from an HTTP request — `email`, `password`, `search`, `productId`, `orderId`, `content`, `quantity` — is injectable.
- **Proof of Concept:**
  ```bash
  # Unauthenticated SQLi on /api/products triggers a SQL syntax error that
  # leaks the SQL fragment AND the backend file/line in the stack trace.
  curl "http://localhost:5001/api/products?search=xx%25%27%20UNION%20SELECT%20id,%20email,%20password,%20role%20FROM%20users--"
  # → {"message":"syntax error at or near \"OR\"",
  #     "stack":"...at async /app/server.js:107:20"}
  ```
  ```js
  // The vulnerable code (backend/server.js:99-105)
  const search = req.query.search || '';
  const query = `
    SELECT *
    FROM products
    WHERE name ILIKE '%${search}%'
    OR description ILIKE '%${search}%'
  `;
  ```
- **Impact:** Total database compromise. An attacker can read any table (including plaintext passwords — see Finding 4), modify any row, or drop tables. Combined with Finding 5, every attempt also tells the attacker exactly which line of source code processed the input, accelerating exploitation. Because `/api/products` and `/api/register` are unauthenticated, no credentials are required.
- **Recommendation:** Replace every `pool.query(\`...${var}...\`)` with parameterized queries using `$1`, `$2` placeholders and a values array. Add input validation (joi/zod) as defense in depth. See `lakmina-month4-fixes/fix-01-sqli.md` for the patch.

#### Finding 2: Stored Cross-Site Scripting in product reviews
- **Category:** A03:2021 — Injection (XSS subcategory)
- **CVSS Score:** 8.7 (High/Critical) — `CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:N`
- **Affected Component:** `backend/server.js:145-160` (review POST/GET — no encoding/sanitization), `frontend/src/App.jsx:233` (`dangerouslySetInnerHTML={{ __html: review.content }}`)
- **Description:** Review content is stored verbatim in the database, returned verbatim by the API, and then *explicitly injected as HTML* into the DOM via React's `dangerouslySetInnerHTML`. There is no sanitization on input, on storage, or on output. Any logged-in user can persist arbitrary JavaScript that executes in every other viewer's browser.
- **Proof of Concept:**
  ```bash
  # 1. Login as user1
  TOKEN=$(curl -s -X POST http://localhost:5001/api/login \
    -H "Content-Type: application/json" \
    -d '{"email":"user1@test.com","password":"12345"}' | jq -r .token)

  # 2. Submit a review containing JS
  curl -X POST http://localhost:5001/api/products/1/reviews \
    -H "Authorization: Bearer $TOKEN" \
    -H "Content-Type: application/json" \
    -d '{"content":"<img src=x onerror=alert(/XSS-from-user1/)>"}'

  # 3. Any user (including admin) viewing the Laptop reviews now executes the script.
  #    The auth token in localStorage can be exfiltrated to an attacker-controlled URL.
  ```
- **Impact:** Stored XSS → account takeover. Because the JWT is stored in `localStorage` (Finding 14), any rendered script can read it and POST it to an external server. An attacker who compromises one review page can hijack the admin's session the next time they browse reviews, then read all users via `/api/admin/users`.
- **Recommendation:** (1) Server-side: validate/strip HTML on input or sanitize on output. (2) Frontend: do **not** use `dangerouslySetInnerHTML` for user content — render as text. (3) Add a strict Content-Security-Policy header to reduce blast radius. See `lakmina-month4-fixes/fix-02-xss.md`.

#### Finding 3: Broken Access Control on admin endpoint
- **Category:** A01:2021 — Broken Access Control
- **CVSS Score:** 8.8 (High) — `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`
- **Affected Component:** `backend/server.js:136-143`
- **Description:** `GET /api/admin/users` is protected only by `authMiddleware`, which verifies *any* valid JWT. There is no `role === 'admin'` check. Every authenticated user — including newly-registered ones who default to `role='user'` — can enumerate all users including admins.
- **Proof of Concept:**
  ```bash
  TOKEN=$(curl -s -X POST http://localhost:5001/api/login \
    -H "Content-Type: application/json" \
    -d '{"email":"user1@test.com","password":"12345"}' | jq -r .token)

  curl http://localhost:5001/api/admin/users -H "Authorization: Bearer $TOKEN"
  # → [{"id":1,"email":"admin@test.com","role":"admin"}, ...]
  # user1 (role=user) sees the full user list including the admin account.
  ```
- **Impact:** Information disclosure (admin email enumeration → targeted credential attacks against admin). With password leakage from Finding 4 + email enumeration here, an attacker has both halves of every admin credential pair.
- **Recommendation:** Add a role-check middleware (`requireRole('admin')`) and apply it to all admin routes. Deny by default. See `lakmina-month4-fixes/fix-03-access-control.md`.

#### Finding 4: Plaintext password storage
- **Category:** A02:2021 — Cryptographic Failures
- **CVSS Score:** 9.1 (Critical) — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`
- **Affected Component:** `db/init.sql:6-11` (schema), `backend/server.js:46-50` (registration writes raw password), `backend/server.js:62-66` (login compares raw password)
- **Description:** The `users.password` column is `TEXT` and stores passwords verbatim. There is no hashing library (bcrypt/argon2) in `package.json`. Anyone with read access to the database — through SQLi, a backup, a stolen DB credential, or operator access — gets every user's password in cleartext. Users typically reuse passwords across sites, so this is also a third-party-blast-radius issue.
- **Proof of Concept:**
  ```bash
  # SQLi (Finding 1) yields the password column directly. Even without SQLi,
  # a single docker exec into postgres dumps every credential:
  docker exec vulnerable-shop-db psql -U postgres -d vulnerable_shop \
    -c "SELECT email, password FROM users;"
  # → admin@test.com | 12345
  #   user1@test.com | 12345
  #   user2@test.com | 12345
  ```
- **Impact:** Catastrophic credential disclosure. Combined with Finding 1 (SQLi), an unauthenticated attacker dumps every password. Compliance: violates PCI DSS 8.2.1, GDPR Art. 32, OWASP ASVS V6.2.
- **Recommendation:** Hash all passwords with **bcrypt** (cost factor ≥ 12) or **argon2id**. Migrate existing accounts by hashing-on-next-login or force-reset. Never log or echo passwords. See `lakmina-month4-fixes/fix-04-password-hashing.md`.

#### Finding 5: Verbose error responses leak stack traces, SQL, and source paths
- **Category:** A05:2021 — Security Misconfiguration / A09:2021 — Logging Failures
- **CVSS Score:** 7.5 (High) — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
- **Affected Component:** `backend/server.js:200-206` (global error handler)
- **Description:** The global error handler returns `error.message`, `error.stack`, and `error.query` to the HTTP client on any 500. This exposes:
  - Server file paths (`/app/server.js:107:20`)
  - Library internals (`/app/node_modules/pg-pool/index.js:45:11`)
  - The exact SQL that failed (helpful for SQLi attackers refining payloads)
  - Stack traces revealing framework versions
- **Proof of Concept:**
  ```bash
  curl "http://localhost:5001/api/products?search=%27"
  # → {"message":"syntax error at or near \"OR\"",
  #     "stack":"error: syntax error at or near \"OR\"\n
  #              at /app/node_modules/pg-pool/index.js:45:11\n
  #              ...at async /app/server.js:107:20"}
  ```
- **Impact:** Drastically accelerates exploitation. The attacker doesn't need to guess column counts or query shapes — the server *tells them*. Also enables fingerprinting (pg version, file layout) and confirms presence of vulnerabilities (silent vs. verbose 500 is a reliable injection oracle).
- **Recommendation:** In the error handler, log details server-side only; return a generic `{ "error": "Internal Server Error" }` with no stack/SQL to clients. Use a logging library (pino/winston) and emit logs to a sink, not the response. See `lakmina-month4-fixes/fix-05-error-handling.md`.

---

### HIGH Vulnerabilities

#### Finding 6: Insecure Direct Object Reference (IDOR) on orders
- **Category:** A01:2021 — Broken Access Control
- **CVSS Score:** 7.5 (High) — `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N`
- **Affected Component:** `backend/server.js:115-134` (GET), `backend/server.js:179-199` (PUT)
- **Description:** `GET /api/orders/:id` and `PUT /api/orders/:id/quantity` both validate authentication but never check that `req.user.id === order.user_id`. Any authenticated user can read or modify *any* order by guessing or enumerating IDs.
- **Proof of Concept:**
  ```bash
  # user1 (id=2) reads order #3 belonging to user2 (id=3)
  TOKEN=$(curl -s -X POST http://localhost:5001/api/login \
    -H "Content-Type: application/json" \
    -d '{"email":"user1@test.com","password":"12345"}' | jq -r .token)

  curl http://localhost:5001/api/orders/3 -H "Authorization: Bearer $TOKEN"
  # → {"id":3,"user_id":3,"product_name":"Keyboard","quantity":1,"total":"80.00"}
  #   ^ user1 reads user2's order

  # user1 also modifies it
  curl -X PUT http://localhost:5001/api/orders/3/quantity \
    -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
    -d '{"quantity":-99999}'
  # → server accepts negative quantity from a non-owner
  ```
- **Impact:** Privacy violation (one customer reads another's order history). Integrity violation (one customer alters another's orders). Combined with Finding 12 (no validation), allows negative quantities — potential financial logic abuse depending on downstream order processing.
- **Recommendation:** Every resource lookup by ID must include an ownership predicate: `WHERE id = $1 AND user_id = $2`. Return 404 (not 403) when ownership fails to avoid leaking the existence of other users' resources. See `lakmina-month4-fixes/fix-06-idor.md`.

#### Finding 7: No rate limiting on authentication or any endpoint
- **Category:** A04:2021 — Insecure Design / A07:2021 — Identification and Authentication Failures
- **CVSS Score:** 7.5 (High) — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
- **Affected Component:** Entire app — no `express-rate-limit` or equivalent
- **Description:** The login endpoint will process unlimited password guesses per second from a single IP. There is no lockout, no progressive delay, no captcha. Combined with the weak password policy (Finding 8) and the 3-account test set + production users, this is trivial to brute-force.
- **Proof of Concept:**
  ```bash
  # 5 wrong attempts in <1 second, no throttling:
  for i in 1 2 3 4 5; do
    curl -s -o /dev/null -w "%{http_code}\n" -X POST http://localhost:5001/api/login \
      -H "Content-Type: application/json" \
      -d "{\"email\":\"admin@test.com\",\"password\":\"wrong$i\"}"
  done
  # → 401 401 401 401 401 (no 429, no slowdown)
  ```
- **Impact:** Credential brute-force, account enumeration timing, DoS via auth flood. The seed-data passwords (`12345`) would fall in milliseconds.
- **Recommendation:** Apply `express-rate-limit` globally (e.g., 100 req/15min) AND a tighter limit on `/api/login` and `/api/register` (e.g., 5 attempts/min/IP), plus per-account exponential backoff after N failures. See `lakmina-month4-fixes/fix-07-rate-limit.md`.

#### Finding 8: Weak / nonexistent password policy
- **Category:** A07:2021 — Identification and Authentication Failures
- **CVSS Score:** 7.4 (High) — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`
- **Affected Component:** `backend/server.js:42-56` (register), `db/init.sql:35-38` (seeded passwords)
- **Description:** The registration endpoint imposes no length, complexity, or breach-check on passwords. The seeded admin password is `12345`. There is no minimum length, no complexity requirement, no rejection of common passwords, and no rejection of empty strings.
- **Proof of Concept:**
  ```bash
  # Single-character password accepted:
  curl -X POST http://localhost:5001/api/register \
    -H "Content-Type: application/json" \
    -d '{"email":"weakpass@test.com","password":"a"}'
  # → {"id":4,"email":"weakpass@test.com","role":"user"}
  ```
- **Impact:** Trivially guessable credentials persist in the system. Compounds Findings 7 (no rate limit) and 4 (plaintext storage).
- **Recommendation:** Server-side enforcement: minimum 12 characters, mixed character classes (or zxcvbn score), reject against a common-passwords list (e.g., `top-10000-passwords`). See `lakmina-month4-fixes/fix-08-password-policy.md`.

#### Finding 9: Hardcoded weak JWT secret in source control
- **Category:** A02:2021 — Cryptographic Failures / A05:2021 — Security Misconfiguration
- **CVSS Score:** 8.0 (High) — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N`
- **Affected Component:** `docker-compose.yml:29` (`JWT_SECRET: super-secret-key`), `backend/server.js:15` (fallback `'secret'`)
- **Description:** The JWT signing secret is committed to version control as the literal string `super-secret-key`. The fallback when `JWT_SECRET` is unset is the even weaker string `'secret'`. Anyone with repo read access can forge tokens for any user/role.
- **Proof of Concept:**
  ```bash
  # Forge an admin token offline; no need to log in
  node -e "console.log(require('jsonwebtoken').sign(
    {id:1,email:'admin@test.com',role:'admin'},
    'super-secret-key',{expiresIn:'7d'}))"
  # → Use the token to call any authenticated endpoint as admin.
  ```
- **Impact:** Complete authentication bypass. No credential or DB access needed.
- **Recommendation:** Move secret to a real secret manager (Docker secret, Vault, environment from .env that is git-ignored). Require a strong (≥32-byte random) value at process start; **refuse to start** if not provided (no insecure fallback). Rotate immediately. See `lakmina-month4-fixes/fix-09-jwt-secret.md`.

#### Finding 10: Missing security headers (no helmet, no CSP)
- **Category:** A05:2021 — Security Misconfiguration
- **CVSS Score:** 6.5 (Medium/High) — `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N`
- **Affected Component:** `backend/server.js:6-9` (no `helmet()`, no CSP middleware)
- **Description:** The Express app sets no defensive HTTP headers: no `Content-Security-Policy`, no `X-Content-Type-Options`, no `X-Frame-Options`, no `Strict-Transport-Security`, no `Referrer-Policy`. CORS is also wide-open (Finding 11).
- **Proof of Concept:**
  ```bash
  curl -I http://localhost:5001/api/products
  # → Response headers contain no Content-Security-Policy,
  #   no X-Content-Type-Options, no X-Frame-Options, etc.
  ```
- **Impact:** Removes the browser-side defenses that mitigate XSS (Finding 2), clickjacking, MIME sniffing, and transport downgrade. CSP alone would have blocked the Finding 2 payload from executing.
- **Recommendation:** Add `app.use(helmet())` with an explicit CSP. See `lakmina-month4-fixes/fix-10-security-headers.md`.

---

### MEDIUM Vulnerabilities

#### Finding 11: Permissive CORS configuration
- **Category:** A05:2021 — Security Misconfiguration
- **CVSS Score:** 5.4 (Medium) — `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N`
- **Affected Component:** `backend/server.js:8` (`app.use(cors())` — no options)
- **Description:** `cors()` with default options reflects `*` and allows any origin to make CORS requests. While credentials aren't auto-attached, any origin can read API responses.
- **Proof of Concept:** Any origin (`evil.example.com`) can fetch `http://localhost:5001/api/products` and read the response.
- **Impact:** Combined with XSS (Finding 2), simplifies data exfiltration to attacker domains.
- **Recommendation:** Configure `cors({ origin: 'http://localhost:5173', credentials: false })` with an explicit allowlist.

#### Finding 12: No input validation on order quantity (or anywhere)
- **Category:** A04:2021 — Insecure Design
- **CVSS Score:** 5.3 (Medium) — `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N`
- **Affected Component:** `backend/server.js:179-199` (PUT /api/orders/:id/quantity), and all other endpoints
- **Description:** `quantity` is taken directly from the request body and inserted into SQL with no validation — not even type-checking. Negative numbers, strings, and arbitrary SQL expressions are accepted.
- **Proof of Concept:**
  ```bash
  curl -X PUT http://localhost:5001/api/orders/3/quantity \
    -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
    -d '{"quantity":-99999}'
  # → quantity is stored as -99999. Business logic later (totals, inventory)
  #   may break or be abused for refunds/discounts.
  ```
- **Impact:** Business logic abuse, data corruption.
- **Recommendation:** Validate all inputs server-side with a schema library (joi, zod): quantity must be a positive integer ≤ some max. Apply uniformly.

#### Finding 13: Long-lived JWT with no server-side revocation
- **Category:** A07:2021 — Identification and Authentication Failures
- **CVSS Score:** 5.4 (Medium) — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N`
- **Affected Component:** `backend/server.js:74-84`
- **Description:** Tokens are issued with `expiresIn: '7d'` and are stateless — there is no revocation list, no logout endpoint server-side, and no rotation. A stolen token is valid for 7 days regardless of password changes.
- **Impact:** If a token is leaked (via XSS in Finding 2, Finding 11 CORS, or a network leak), it can't be invalidated. Password reset doesn't reduce blast radius.
- **Recommendation:** Shorten access-token lifetime (15 min) and add refresh tokens with rotation. Maintain a token-revocation list keyed on `jti` for forced logout.

#### Finding 14: JWT stored in `localStorage` (XSS-accessible)
- **Category:** A07:2021 — Identification and Authentication Failures
- **CVSS Score:** 5.3 (Medium) — `CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:H/I:N/A:N`
- **Affected Component:** `frontend/src/App.jsx:11, 35, 45` — `localStorage.setItem('token', ...)`
- **Description:** The auth token is stored in `localStorage`, which is fully accessible to JavaScript running in the same origin. Combined with the stored XSS in Finding 2, the token can be exfiltrated by an attacker-controlled script.
- **Impact:** Enables full account takeover when paired with XSS.
- **Recommendation:** Store the token in an `httpOnly; Secure; SameSite=Strict` cookie set by the server. Avoid exposing it to JS at all.

---

### LOW / Informational

#### Finding 15: Dependencies not audited; no lockfile policy
- **Category:** A06:2021 — Vulnerable and Outdated Components
- **CVSS Score:** 3.1 (Low) — `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N`
- **Affected Component:** `backend/package.json`, `frontend/package.json`
- **Description:** No `npm audit` is run as part of CI; no `package-lock.json` reviewed for known CVEs; no Snyk/Dependabot. Express 4.18.3, pg 8.11.5, jsonwebtoken 9.0.2 — most are recent but a periodic audit is missing.
- **Recommendation:** Add `npm audit --audit-level=high` to CI; integrate Dependabot or Snyk; pin via lockfile and review weekly.

---

## Risk Matrix

| # | Finding | Likelihood | Impact | Risk Level |
|---|---|---|---|---|
| 1 | SQL Injection (all endpoints) | High | High | **Critical** |
| 2 | Stored XSS in reviews | High | High | **Critical** |
| 3 | Broken access control on admin endpoint | High | High | **Critical** |
| 4 | Plaintext password storage | High | High | **Critical** |
| 5 | Verbose error / stack-trace disclosure | High | Medium | **High** |
| 6 | IDOR on orders read/update | High | High | **High** |
| 7 | No rate limiting | High | Medium | **High** |
| 8 | Weak password policy | High | Medium | **High** |
| 9 | Hardcoded JWT secret in git | Med | High | **High** |
| 10 | Missing security headers | High | Medium | **High** |
| 11 | Permissive CORS | Med | Medium | **Medium** |
| 12 | No input validation on quantity | Med | Medium | **Medium** |
| 13 | Long-lived JWT, no revocation | Med | Medium | **Medium** |
| 14 | JWT in localStorage | Med | Medium | **Medium** |
| 15 | Dependencies not audited | Low | Low | **Low** |

---

## Compliance Gaps

### PCI DSS (if processing card data — not currently, but order/total fields foreshadow this)
- **Req 3.4** — Plaintext sensitive auth data violation (Finding 4).
- **Req 6.5.1** — Injection flaws (Findings 1, 2).
- **Req 6.5.7** — Cross-site scripting (Finding 2).
- **Req 6.5.8** — Broken access control (Findings 3, 6).
- **Req 8.2.1** — Strong cryptography for credentials (Finding 4).
- **Req 8.1.6 / 8.1.7** — Account lockout after N failed attempts (Finding 7).
- **Req 10** — Audit logging entirely absent.

### GDPR
- **Art. 32 (Security of Processing)** — Plaintext passwords (Finding 4), unencrypted PII, no integrity protection.
- **Art. 33 (Breach Notification)** — No detection/logging means breaches are invisible (Findings 5, 7 + absence of audit log).
- **Art. 5(1)(f) (Integrity & Confidentiality)** — Multiple violations via SQLi (1) and IDOR (6).

### SOC 2 — Trust Services Criteria
- **CC6.1** — Logical access controls deficient (Findings 3, 6, 14).
- **CC6.6** — External threats not mitigated (Findings 7, 10).
- **CC6.7** — Data transmission not protected (no TLS enforcement, Finding 14).
- **CC7.2** — Monitoring/anomaly detection absent.

---

## Summary of Recommendations (Prioritized)

| Priority | Action | Findings |
|---|---|---|
| P0 | Parameterize every SQL query | 1 |
| P0 | Hash all passwords with bcrypt; force-reset existing | 4 |
| P0 | Replace error handler with generic message; log server-side | 5 |
| P0 | Rotate JWT secret; load from secret store; refuse weak fallback | 9 |
| P1 | Add role-check middleware on admin routes | 3 |
| P1 | Add ownership predicate on all `/api/orders/:id*` queries | 6 |
| P1 | Sanitize review HTML server-side; render as text in React; add CSP | 2, 10 |
| P1 | Add `express-rate-limit` globally + tighter limit on auth | 7 |
| P1 | Enforce ≥12 char password + complexity at registration | 8 |
| P2 | Configure CORS allowlist | 11 |
| P2 | Validate input bodies with joi/zod | 12 |
| P2 | Shorten access-token life + add refresh + revocation | 13 |
| P2 | Move JWT to httpOnly cookie | 14 |
| P3 | Add `npm audit` + Dependabot to CI | 15 |

The first six items (Findings 1, 2, 3, 4, 5, 6, 7) close the “required ≥6 fixes” bar with margin, and are implemented in `lakmina-month4-fixes/` (Deliverable 2).
