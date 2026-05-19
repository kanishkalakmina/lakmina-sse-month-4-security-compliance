# Vulnerable Shop — Security Fixes

**Author:** Lakmina Egodawattha
**Date:** 2026-05-19
**Companion audit report:** [`../lakmina-month4-audit.md`](../lakmina-month4-audit.md)

This folder documents the security fixes applied to the Vulnerable Shop training app. Each fix has its own markdown file showing the original vulnerable code, the patched code, an automated verification test (curl-based), and a verification checklist. The actual patched source lives in the project tree (`backend/server.js`, `frontend/src/App.jsx`, etc.) — this folder is the explanatory record.

## Fixes applied (9, exceeds the 6 minimum)

| # | File | Vulnerability | OWASP |
|---|---|---|---|
| 1 | [`fix-01-sqli.md`](fix-01-sqli.md) | SQL injection across all endpoints | A03 |
| 2 | [`fix-02-xss.md`](fix-02-xss.md) | Stored XSS in product reviews | A03 |
| 3 | [`fix-03-access-control.md`](fix-03-access-control.md) | Broken access control on admin endpoint | A01 |
| 4 | [`fix-04-password-hashing.md`](fix-04-password-hashing.md) | Plaintext password storage | A02 |
| 5 | [`fix-05-error-handling.md`](fix-05-error-handling.md) | Verbose error / stack-trace disclosure | A05 / A09 |
| 6 | [`fix-06-idor.md`](fix-06-idor.md) | IDOR on order read/update | A01 |
| 7 | [`fix-07-rate-limit.md`](fix-07-rate-limit.md) | No rate limiting on auth/global | A04 / A07 |
| 8 | [`fix-08-security-headers.md`](fix-08-security-headers.md) | No helmet / CSP / restrictive CORS | A05 |
| 9 | [`fix-09-jwt-secret.md`](fix-09-jwt-secret.md) | Hardcoded weak JWT secret in git | A02 / A05 |

Each fix also includes server-side **input validation** and a **strong password policy** (relevant to Finding 8 in the audit).

## How to verify all fixes at once

From the project root:

```powershell
# 1. Rebuild with the patched code
docker compose down -v
docker compose up --build -d

# 2. Run the verification suite (see individual fix files for details)
#    Each fix file has a "Verification" section with a copy-paste test command.
```

## Changes summary

| File | Reason |
|---|---|
| `backend/server.js` | Full rewrite: parameterized queries, bcrypt hashing, role middleware, ownership predicates, rate limiters, helmet/CSP, generic error handler, JWT secret strict-check, input validation. |
| `backend/package.json` | Added `bcrypt`, `helmet`, `express-rate-limit`. |
| `frontend/src/App.jsx` | Removed `dangerouslySetInnerHTML`; review content rendered as React text (auto-escaped). Pointed at backend `http://localhost:5001` (port-conflict-driven, see plan doc). |
| `docker-compose.yml` | JWT secret moved out of file into `.env` (gitignored). Backend host port 5000 → 5001 (BistecCare conflict). DB host port 5433 → 5434 (bisteccare-db conflict). |
| `.env` | New file — strong JWT secret + frontend origin. Not committed (gitignored). |
| `.env.example` | Template for the .env file. |
| `.gitignore` | New — excludes `.env`, `node_modules`, etc. |

## Defense-in-depth choices

The patches deliberately overlap so removing any single layer doesn't expose the app:

- **SQL injection** is blocked by parameterized queries (primary) AND by type-checking integer params before they reach SQL (defense in depth).
- **XSS** is blocked by server-side HTML escaping on insert (primary), text-only rendering in React (primary), and a strict CSP (defense in depth — would block inline scripts even if both layers failed).
- **IDOR** is blocked by ownership predicates in SQL (primary) and 404-on-not-found (avoids existence leakage).
- **Brute force** is blocked by rate limiting (primary), bcrypt cost-12 (slows offline cracking if DB leaks), and strong-password policy (raises entropy floor).

## What is intentionally NOT fixed in this pass

These were identified in the audit but deferred to keep the patch set focused:

- **JWT storage in localStorage** (Finding 14) — would require moving the auth model to httpOnly cookies, which is a larger change touching CSRF strategy. Mentioned in `fix-08-security-headers.md` notes as a follow-up.
- **JWT revocation / refresh** (Finding 13) — token lifetime reduced from 7d → 1h, but no refresh-token flow added.
- **Dependency scanning in CI** (Finding 15) — out of scope of code changes; covered in the checklist deliverable.
