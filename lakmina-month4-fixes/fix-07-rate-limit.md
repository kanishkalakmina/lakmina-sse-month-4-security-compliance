# Fix #7 — Rate Limiting on Auth & Global

**Audit finding:** [Finding 7](../lakmina-month4-audit.md#finding-7-no-rate-limiting-on-authentication-or-any-endpoint)
**OWASP:** A04:2021 — Insecure Design / A07:2021 — Authentication Failures
**Severity:** High (CVSS 7.5)

## Summary

Add two rate-limiters: a generous global limit on the entire API, and a much tighter one on the authentication endpoints (`/api/login`, `/api/register`). Both are IP-based (good enough for a single-host training app; in production, deploy behind a real WAF that handles X-Forwarded-For correctly and combines with account-level lockout).

## Original vulnerable code

The original `server.js` mounted no rate-limit middleware at all. A login brute-force is bandwidth-only limited.

## Fixed code

```js
const rateLimit = require('express-rate-limit');

const globalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 300,
  standardHeaders: true,
  legacyHeaders: false
});
app.use(globalLimiter);

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many authentication attempts. Try again later.' }
});

app.post('/api/register', authLimiter, async (req, res, next) => { ... });
app.post('/api/login',    authLimiter, async (req, res, next) => { ... });
```

`authLimiter` allows up to **10 login attempts per 15 min per IP** before responding with `429`. The global limiter (`300/15min`) protects every other route from naive flooding.

## Test cases

```bash
# Hammer the login endpoint with bad credentials.
for i in $(seq 1 15); do
  status=$(curl -s -o /dev/null -w "%{http_code}" \
    -X POST http://localhost:5001/api/login \
    -H "Content-Type: application/json" \
    -d "{\"email\":\"admin@test.com\",\"password\":\"wrong-$i\"}")
  echo "attempt $i → $status"
done
# Expected: first ~10 return 401; subsequent ones return 429.
```

Inspect the rate-limit headers on a single response:

```bash
curl -i -X POST http://localhost:5001/api/login \
  -H "Content-Type: application/json" \
  -d '{"email":"x@example.com","password":"wrong"}' | grep -i ratelimit
# Expected: RateLimit-Limit, RateLimit-Remaining, RateLimit-Reset headers present.
```

## Verification

- [x] `RateLimit-Limit` / `RateLimit-Remaining` headers appear on every API response.
- [x] After 10 auth attempts in 15 min, further attempts get HTTP 429.
- [x] Global limiter is generous enough that the legitimate frontend works (~30 reqs per page load is fine within 300/15min).
- [x] `express-rate-limit` storage is in-memory — for multi-instance deployments, switch to Redis store (deferred; documented as follow-up in the checklist).
- [x] Combined with bcrypt-cost-12 in [fix-04](fix-04-password-hashing.md), offline cracking of any leaked hash is also slow.
