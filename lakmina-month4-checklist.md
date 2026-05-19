# Application Security Checklist

**Maintainer:** Lakmina Egodawattha
**Last reviewed:** 2026-05-19
**Audience:** Development teams shipping web APIs and SPAs (Node.js / Python / .NET stacks). Use this as the gate on every feature branch and as the structure of every security review.

## Purpose

A reusable, opinionated security checklist distilled from the OWASP Top 10 (2021), OWASP ASVS Level 1–2, and incidents observed during the Vulnerable Shop audit. Each item is **actionable** — it names the practice and the verification step, not the principle. Items are grouped so a reviewer can finish each section in <10 minutes.

> Marking convention: ☐ to do · ✅ done · 🟡 partial / has a follow-up ticket · ⬛ not applicable to this service.

---

## Pre-Development

- [ ] Threat model documented (data flows + trust boundaries + STRIDE per boundary).
- [ ] Security requirements written into the user story (acceptance criteria, not afterthought).
- [ ] Secure design review held with at least one engineer outside the implementing pair.
- [ ] Third-party dependencies reviewed for license + maintenance status (last release < 12 months ago).
- [ ] PII / financial data fields enumerated; data-classification labels assigned.
- [ ] Privacy review filed if new personal data is collected.
- [ ] Abuse cases (not just user stories) considered — "what does a malicious user do here?"

---

## Authentication

- [ ] Password minimum **12 characters**.
- [ ] Password complexity enforced server-side (mixed case + digit + symbol) OR zxcvbn score ≥ 3.
- [ ] Common-password denylist (top-10k) consulted on registration and reset.
- [ ] Passwords hashed with **bcrypt cost ≥ 12** or **argon2id** (memory ≥ 19 MiB, t=2, p=1 minimum).
- [ ] Plaintext passwords never logged, never echoed in responses, never stored.
- [ ] Account lockout / progressive delay after **5–10 failed attempts** per account.
- [ ] IP-based rate limit on `/login`, `/register`, `/password-reset` (≤ 10 per 15 min).
- [ ] MFA available for admin and other privileged accounts; required for write actions on sensitive resources.
- [ ] Secure password-reset flow: single-use, time-bound (≤ 1 h), invalidates other sessions, doesn't reveal account existence.
- [ ] Generic auth-error messages — same response for "no such user" and "wrong password".
- [ ] Session timeout implemented (≤ 30 min idle for sensitive apps, ≤ 12 h absolute).
- [ ] Token / session invalidated on logout (server-side, not just client-side).
- [ ] Secure session storage: `httpOnly`, `Secure`, `SameSite=Strict` (or `Lax` if cross-site nav required).
- [ ] No session identifiers in URLs.

---

## Authorization

- [ ] **Deny by default** — every route requires an explicit allow decision.
- [ ] Role-based access control with a small, documented set of roles.
- [ ] Object-level authorization checks on every resource lookup (ownership predicate in SQL or after-fetch check).
- [ ] API endpoints individually annotated/decorated with required role/scope (not relying on URL prefix conventions).
- [ ] Sensitive operations (password change, role change, money movement) require re-authentication or MFA challenge.
- [ ] Audit every privileged operation (who/what/when, see Logging section).
- [ ] Use 404 (not 403) when revealing existence would itself be a leak (cross-tenant resources).
- [ ] Never trust client-side role claims (e.g., hidden DOM elements) for security decisions.

---

## Input Validation

- [ ] All user input validated **server-side** with a schema library (joi, zod, pydantic, FluentValidation).
- [ ] Type checking — reject strings where integers are expected, etc.
- [ ] Numeric range bounds set (positive amounts, max quantities, integer overflow guards).
- [ ] String length limits on every text field (≤ 10 KB JSON body cap as a backstop).
- [ ] Allow-list validation preferred over deny-list (e.g., email regex, enum values).
- [ ] File upload restrictions: content-type allow-list, magic-byte check, max size, virus scan in pipeline, store outside webroot.
- [ ] Filename sanitization — no path separators, no NULs.
- [ ] Reject duplicate parameters (`?a=1&a=2`) where the framework would silently pick one.
- [ ] JSON body size capped (e.g., `express.json({limit:'10kb'})`).
- [ ] URL parameter type-coercion validated (`Number.isInteger`, not `parseInt`).

---

## Output Encoding

- [ ] HTML encoding for all rendered user content (use framework auto-escaping — React `{x}`, JSX never `dangerouslySetInnerHTML` on user input).
- [ ] URL encoding for parameters embedded in href/src.
- [ ] JavaScript encoding for JS contexts (avoid embedding user data into `<script>` — pass via data attribute and read in JS).
- [ ] CSS encoding for style contexts (avoid `style="${x}"`).
- [ ] **SQL parameterization** — every query uses bind parameters; **zero** string concatenation into SQL.
- [ ] Shell command construction avoided; if unavoidable, use `execFile`/`subprocess.run(list)` not shell strings.
- [ ] LDAP/XML/XPath/JSON parsers configured to disable dangerous features (XXE off, JSON allow-comments off).

---

## Data Protection

- [ ] Sensitive data encrypted at rest (database TDE or column-level AES-256).
- [ ] TLS 1.2+ (prefer 1.3) for all transport; certificates pinned for mobile clients.
- [ ] No sensitive data in URLs (query strings get logged everywhere).
- [ ] No sensitive data in logs (use structured logging with field-level redaction).
- [ ] PII handling documented per field (purpose, retention, deletion path).
- [ ] Backups encrypted; restore path tested.
- [ ] Secrets stored in a secret manager (Vault, AWS Secrets Manager, Docker secrets) — **never** in source.
- [ ] `.env` files gitignored; `.env.example` committed with placeholder values.
- [ ] JWT/HMAC secrets ≥ 32 bytes random; rotation procedure documented.
- [ ] Cryptographic keys segregated from data (separate access policy).

---

## Security Headers

(Use a single library like `helmet` (Node) or `django-secure` (Python) — but verify the resulting headers, don't trust the lib silently.)

- [ ] `Content-Security-Policy` set with no `unsafe-inline` on `script-src`; report URL configured.
- [ ] `X-Content-Type-Options: nosniff`
- [ ] `X-Frame-Options: DENY` (or `SAMEORIGIN` if framed by self).
- [ ] `Strict-Transport-Security: max-age=15552000; includeSubDomains` (after TLS verified — `preload` only when ready).
- [ ] `Referrer-Policy: no-referrer` (or `strict-origin-when-cross-origin`).
- [ ] `Cross-Origin-Resource-Policy: same-site` for API responses.
- [ ] `Permissions-Policy` minimized — drop camera/microphone/geolocation if unused.
- [ ] CORS configured with explicit origin allow-list; `Access-Control-Allow-Credentials: true` only if cookies actually used.
- [ ] No verbose `Server:` or `X-Powered-By:` headers leaking framework versions.

---

## Error Handling

- [ ] Generic error responses to users — no stack traces, no SQL fragments, no file paths.
- [ ] Detailed errors logged **server-side** (with request ID for correlation).
- [ ] No 500-status pages exposing framework debug UI in production.
- [ ] Custom 404/500 templates without internal hints.
- [ ] Proper exception handling — every async path either handles or propagates errors; no swallowed promises.
- [ ] Distinguish *expected* validation errors (400/422) from *unexpected* failures (500) in code paths.
- [ ] Authentication/authorization failures return consistent, generic messages.

---

## Logging & Monitoring

- [ ] Authentication events logged: success, failure, lockout, password change, MFA enrollment.
- [ ] Authorization failures logged (403 events with user, resource, action).
- [ ] Input validation failures logged at debug/info (volume can be high — sample if needed).
- [ ] Privileged actions logged with full context (admin user actions, role changes, data exports).
- [ ] Log injection prevented — escape newlines in user-controlled fields before writing.
- [ ] Structured logs (JSON) shipped to a central system (Loki, Splunk, Datadog, ELK).
- [ ] PII redacted from logs at the logger level, not "we'll be careful at call sites".
- [ ] Alerts configured: spike in auth failures, sudden 4xx/5xx ratio change, new admin login from new IP.
- [ ] Log retention meets compliance (≥ 12 months for SOC 2, longer for PCI/finance).
- [ ] Logs themselves protected — write-only IAM, integrity protection where possible.

---

## API Security

- [ ] Rate limiting implemented (global + per-route + per-user tiers).
- [ ] API authentication required on every non-public endpoint (default deny via middleware).
- [ ] API versioning (`/v1`) in place; deprecation policy documented.
- [ ] Request schema validation (`OpenAPI` / `JSON Schema` enforcement at the edge).
- [ ] Response schema validation in tests (prevents accidental data exposure when a model gains a field).
- [ ] CORS as above.
- [ ] No mass-assignment — explicit whitelist of fields a client may set on each resource.
- [ ] Idempotency keys for write endpoints invoked from clients that may retry.
- [ ] Webhook signing (HMAC) on outbound webhooks; signature verification on inbound.

---

## Deployment

- [ ] Security configurations automated (IaC — Terraform / CloudFormation / Pulumi).
- [ ] Secrets managed by secret manager, injected at runtime, never baked into images.
- [ ] `.env` and `node_modules` in `.gitignore` (and `.dockerignore` for build context).
- [ ] Dependencies scanned in CI: `npm audit --audit-level=high`, `pip-audit`, `dotnet list package --vulnerable`, or Snyk/Dependabot.
- [ ] Container images scanned (Trivy, Grype) on every build; CI fails on Critical CVEs.
- [ ] Container runs as non-root user; read-only root filesystem where feasible.
- [ ] Base image pinned by SHA, not tag; refreshed monthly.
- [ ] Production hardening checklist applied per host (CIS Benchmark for the OS).
- [ ] HTTPS terminated at a managed layer; redirect HTTP → HTTPS at the edge.
- [ ] Health/readiness endpoints exist and do **not** require auth (so probes work) and do **not** leak version/secrets.
- [ ] Backups + disaster recovery drill exercised in the last quarter.

---

## Compliance

### OWASP & general
- [ ] OWASP Top 10 (current year) addressed; gap analysis on file.
- [ ] OWASP ASVS Level 2 used as the baseline for assessments.
- [ ] Security training completed annually by all engineers.

### Industry-specific (apply if relevant)
- [ ] **PCI DSS** v4 — when handling card data: encrypted PANs, no CVV storage, tokenization via PSP, network segmentation, ASV scans quarterly.
- [ ] **HIPAA** — when handling PHI: BAAs with sub-processors, encryption at rest, access audit trail with patient identifier.
- [ ] **SOC 2 Type II** — controls evidence collected continuously; annual audit scheduled.

### Privacy
- [ ] **GDPR** (EU users): lawful basis documented, DSAR pipeline functional, breach-notification runbook (72 h), DPIA for high-risk processing.
- [ ] **CCPA / CPRA** (California): "Do not sell" link, deletion requests honored within statutory window.
- [ ] Cookie consent banner where required; analytics blocked until consent.

### Process
- [ ] Regular security assessments scheduled (pentest annually, threat model per major feature).
- [ ] Incident response plan documented and dry-run exercised in the last 6 months.
- [ ] Vulnerability disclosure / bug-bounty contact (e.g., `security.txt`) published.
- [ ] Coordinated-disclosure timeline (acknowledge ≤ 5d, fix or roadmap ≤ 90d) committed in writing.

---

## Quick reviewer's rubric (use during code review)

When reviewing a PR, mentally walk through these eight questions. If any answer is "I don't know," that's a blocker comment:

1. **Where does user input enter?** List every route + body field touched.
2. **Where does that input reach an interpreter?** SQL, shell, HTML, eval, file path, regex, JSON parse, deserializer.
3. **Is the interpreter called safely?** (Parameterized, escaped, framework-encoded.)
4. **What authorization is enforced before the work happens?** (Role + ownership + tenant.)
5. **What's logged for this action?** (Including the deny path.)
6. **What error does the client get on failure?** (Generic? Or does it leak structure?)
7. **What new dependency is being introduced?** (License, maintenance, transitive bloat.)
8. **What new secret or config is needed?** (Where does it live, who can read it, is it rotatable?)

---

## Source incidents informing this checklist

This list is not abstract — it's shaped by what failed in the [Vulnerable Shop audit](lakmina-month4-audit.md):

| Checklist section | Audit finding it would have caught |
|---|---|
| Authentication → password hashing | Finding 4 (plaintext passwords) |
| Authentication → password policy | Finding 8 (no policy) |
| Authentication → rate limit | Finding 7 (no rate limit) |
| Authorization → object-level checks | Finding 6 (IDOR), Finding 3 (admin endpoint) |
| Input Validation → server-side schema | Finding 12 (negative quantity), Finding 8 (empty password) |
| Output Encoding → SQL parameterization | Finding 1 (SQL injection) |
| Output Encoding → HTML | Finding 2 (stored XSS) |
| Data Protection → secrets in source | Finding 9 (JWT secret in git) |
| Security Headers → helmet + CSP | Finding 10 (no headers), Finding 11 (CORS) |
| Error Handling → generic responses | Finding 5 (verbose errors) |
| Deployment → dependency scanning | Finding 15 (no audit in CI) |

If your project can answer "yes" to every applicable item above, you have closed the entire class of issues that brought the Vulnerable Shop down — and most of the OWASP Top 10 with it.
