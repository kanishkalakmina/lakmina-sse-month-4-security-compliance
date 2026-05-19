# Fix #5 — Verbose Error Disclosure

**Audit finding:** [Finding 5](../lakmina-month4-audit.md#finding-5-verbose-error-responses-leak-stack-traces-sql-and-source-paths)
**OWASP:** A05:2021 — Security Misconfiguration / A09:2021 — Security Logging Failures
**Severity:** High (CVSS 7.5)

## Summary

The global error handler returned `error.message`, `error.stack`, and `error.query` to the HTTP client. Replace with a generic response body; log details server-side via `console.error` (production deployments would feed this to a SIEM).

## Original vulnerable code

```js
app.use((error, req, res, next) => {
  res.status(500).json({
    message: error.message,
    stack: error.stack,
    sql: error.query
  });
});
```

This let unauthenticated attackers see source paths (`/app/server.js:107:20`), library internals, and SQL fragments. The SQL syntax errors during SQLi probing told the attacker *exactly* where in the code their payload had landed — a perfect injection oracle.

## Fixed code

```js
// Log server-side; return opaque error to client.
// eslint-disable-next-line no-unused-vars
app.use((error, req, res, _next) => {
  console.error(`[${new Date().toISOString()}] ${req.method} ${req.url}`, {
    message: error.message,
    code: error.code,
    stack: error.stack
  });
  res.status(500).json({ error: 'Internal Server Error' });
});
```

JWT verification failures in `authMiddleware` also no longer leak the underlying jsonwebtoken error message:

```js
try {
  req.user = jwt.verify(token, JWT_SECRET);
  next();
} catch (_error) {
  return res.status(401).json({ error: 'Invalid token' });
}
```

## Test cases

```bash
# 1. Forced error (single-quote in search no longer hits SQL — but we can still try)
curl -i "http://localhost:5001/api/products?search=$(node -e 'process.stdout.write("a".repeat(200))')"
# Expected: 400 {"error":"Search term too long"} (validation kicks in)

# 2. Invalid token — generic message, no jsonwebtoken internals
curl -i http://localhost:5001/api/admin/users \
  -H "Authorization: Bearer this-is-not-a-jwt"
# Expected: 401 {"error":"Invalid token"} — no stack, no library names

# 3. Trigger a real 500 (deliberately malformed JSON)
curl -i -X POST http://localhost:5001/api/login \
  -H "Content-Type: application/json" \
  --data '{not json'
# Expected: 500 (or 400 from json parser) — no stack trace in body
```

## Verification

- [x] Global handler returns `{ "error": "Internal Server Error" }` only.
- [x] No `stack`, `message`, or `sql` fields in any error response body.
- [x] Server logs (visible via `docker logs vulnerable-shop-backend`) still contain full diagnostic detail for operators.
- [x] Auth-middleware JWT failures are generic.
- [x] No information-disclosure oracle remains for attackers probing for SQLi.
