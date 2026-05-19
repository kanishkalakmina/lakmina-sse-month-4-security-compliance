# Month 4 — Security & Compliance Challenge: Working Plan

**Owner:** Lakmina Egodawattha
**Project:** Vulnerable Shop (intentionally vulnerable e-commerce app)
**Track:** Senior Engineer · OWASP Top 10 · 3 hours session work
**Passing score:** 75 / 100

---

## 1. Goal

Conduct a full security audit of the Vulnerable Shop application, fix at least 6 OWASP-class vulnerabilities, document everything, and produce four submission artifacts that together demonstrate audit + remediation + pentest + checklist capabilities.

## 2. Deliverables

All filenames follow `lakmina-month4-*` convention; the fixes are a folder/repo, the rest are markdown.

| # | File | Pts | Status |
|---|---|---|---|
| 1 | `lakmina-month4-audit.md` | 25 | Not started |
| 2 | `lakmina-month4-fixes/` (folder with patched code + per-fix docs) | 25 | Not started |
| 3 | `lakmina-month4-pentest.md` | 25 | Not started |
| 4 | `lakmina-month4-checklist.md` | 25 | Not started |
| — | `lakmina-month4-plan.md` (this file) | — | Done |

### 2.1 Audit report — required sections

Executive Summary · Methodology · Findings (Critical / High / Medium / Low) · Risk Matrix · Compliance Gaps (PCI DSS, GDPR, SOC 2).

Per finding: **Category** (OWASP), **CVSS**, **Affected Component**, **Description**, **PoC** (reproducible steps), **Impact**, **Recommendation**.

Scoring: completeness (5) · CVSS accuracy (5) · PoC quality (5) · recommendation clarity (5) · professionalism (5).

### 2.2 Fixes folder — minimum 6 fixes

Each fix documented with: original vulnerable code · fixed code · test cases · verification checklist (manual passed, automated test added, no regression).

Code-level requirements to satisfy:
- Parameterized queries everywhere DB is touched
- Server-side input validation on every user input
- Output encoding for all rendered content
- Authorization checks on every sensitive endpoint
- Secure session config
- Security headers (helmet, CSP)

Scoring: # of fixes (5) · correctness (5) · test coverage (5) · no new vulns (5) · docs (5).

### 2.3 Pentest report — required sections

Test scope · Methodology (recon → scan → vuln assess → exploit → post-exploit) · Tools used · Recon findings · Vulnerability scan summary table · False-positive analysis · Manual testing tables (Auth / Authz / Input Validation) · Exploitation evidence · Risk assessment.

Required tests checklist: auth bypass · authz boundary · input validation (SQLi/XSS) · session mgmt · business logic · API security.

### 2.4 Security checklist — reusable template

Sections required: Pre-Development · Authentication · Authorization · Input Validation · Output Encoding · Data Protection · Security Headers · Error Handling · Logging & Monitoring · API Security · Deployment · Compliance.

Scoring: comprehensiveness · practicality · organization · actionable items · industry alignment (5 ea).

---

## 3. Vulnerabilities to hunt

Confirmed-by-challenge (at least these 8):

| # | Vulnerability | OWASP | Likely location |
|---|---|---|---|
| V1 | SQL injection in product search | A03 Injection | backend product search route |
| V2 | XSS in product reviews | A03 Injection | review submit + render |
| V3 | Broken access control on order endpoints | A01 Access Control | order routes |
| V4 | IDOR | A01 Access Control | resource-by-id endpoints |
| V5 | Missing rate limiting | A04 / A07 | auth + global |
| V6 | Weak password policy | A07 Auth Failures | registration/reset |
| V7 | Session fixation | A07 Auth Failures | login flow |
| V8 | Information disclosure in errors | A05 Misconfig / A09 | error handler |

Likely additional findings to look for (don't promise, but watch for):
- A02 Cryptographic Failures: plain-text passwords, weak JWT secret (`super-secret-key` is in docker-compose.yml — confirmed already)
- A05 Misconfig: missing security headers, CORS too open, default secrets, verbose mode in prod
- A06 Vulnerable Components: outdated deps (run `npm audit` in both backend and frontend containers)
- A08 Software Integrity: no SRI, no signed images, no lockfile policy
- A09 Logging Failures: no audit log of auth events
- A10 SSRF: any URL fetches based on user input

**Note already observed:** `JWT_SECRET: super-secret-key` is in `docker-compose.yml` — A02 / A05.

---

## 4. Methodology

Gray-box: have source + running app + credentials.

1. **Recon (15 min)** — map routes (frontend + backend), list endpoints, identify auth model, dependency inventory (`npm ls`, `npm audit`).
2. **Static review (45 min)** — read backend route handlers and middleware. Grep for:
   - Raw SQL string concatenation (`${`, `' + `, template literals in queries)
   - `eval`, `Function(`, `dangerouslySetInnerHTML`, `innerHTML =`
   - Missing `req.user` / role checks before `req.params.id` lookups
   - `bcrypt`, `argon2` presence (or absence)
   - `helmet`, `express-rate-limit`, `cors` config
   - JWT signing/verify options (`algorithm`, expiry, secret source)
   - Error middleware returning stack traces
3. **Dynamic testing (30 min)** — using browser DevTools + Postman/curl:
   - SQLi: `' OR 1=1 --` in search
   - XSS: `<script>alert(1)</script>` in review body
   - IDOR: log in as user1, fetch user2's order
   - Rate limit: 100 rapid login attempts
   - Session fixation: capture cookie pre-login, see if re-issued
   - Errors: trigger 500s, inspect response body
4. **Document findings (20 min)** — fill `lakmina-month4-audit.md`.
5. **Fix + test (60 min)** — apply ≥6 fixes; each as a commit with test. Document in `lakmina-month4-fixes/`.
6. **Pentest writeup (20 min)** — `lakmina-month4-pentest.md` mirrors the dynamic-testing pass with evidence.
7. **Checklist (15 min)** — `lakmina-month4-checklist.md` from challenge template, customized to lessons learned.

---

## 5. Tools

| Tool | Purpose |
|---|---|
| Browser DevTools | Frontend recon, request capture |
| Postman / curl / PowerShell `Invoke-WebRequest` | Manual API testing |
| `docker compose exec backend npm audit` | Dependency scan |
| `docker compose logs` | Watch for error disclosure |
| JWT.io | Inspect tokens |
| sqlmap (optional) | Automated SQLi confirmation |
| OWASP ZAP / Burp (optional) | Automated scan if time permits |
| `helmet`, `express-rate-limit`, `express-validator`, `dompurify`, `bcrypt`, `joi` | Likely fix-side deps |

---

## 6. Environment notes

- App running via `docker compose up --build` from project root.
- **DB host port was changed from 5433 → 5434** in `docker-compose.yml` because `bisteccare-db` (another project) holds 5433. Container-to-container is still 5432; only host mapping changed.
- Test users: `admin@test.com`, `user1@test.com`, `user2@test.com` — all password `12345` (in itself an A07 finding).
- Backend `GET /` returns 404, not the README's claimed `{"message":"Vulnerable Shop API is running"}` — investigate during recon (could be missing route, or an indicator the README is stale).

---

## 7. Order of execution (suggested)

1. Recon + dependency audit → quick wins
2. Static scan of backend routes → log candidate findings
3. Confirm each finding with a dynamic PoC
4. Write **audit report** (Deliverable 1)
5. Apply 6+ fixes with tests → fill **fixes folder** (Deliverable 2)
6. Re-run PoCs against fixed app → write **pentest report** (Deliverable 3) showing before/after
7. Write **checklist** (Deliverable 4) reflecting practices used
8. Final pass: regression test, lint, ensure app still works end-to-end

---

## 8. Risks / things to be careful of

- Don't deploy this app anywhere reachable from outside localhost.
- Don't paste real secrets while testing.
- Keep PoCs reproducible — copy exact request/response into the audit doc.
- Distinguish "I fixed it" from "the test passes and the app still works" — verify both.
- Don't introduce new vulnerabilities while fixing (e.g., regex DoS in a validator).
- CVSS scores should be defended with vector strings, not just numbers.

---

## 9. Definition of done

- [ ] All 4 deliverable files exist at the project root following the naming convention.
- [ ] Audit has ≥8 findings, each with full required fields.
- [ ] At least 6 fixes applied, each with a test that demonstrates the vulnerability is closed.
- [ ] Pentest report has before-vs-after evidence for the fixed items.
- [ ] Checklist is genuinely reusable (not project-specific).
- [ ] App still builds and the happy path (login → browse → place order) still works.
- [ ] `git status` is clean or all changes are intentional and committed.
