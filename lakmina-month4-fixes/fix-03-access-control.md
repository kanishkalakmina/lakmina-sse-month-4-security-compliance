# Fix #3 — Broken Access Control on Admin Endpoint

**Audit finding:** [Finding 3](../lakmina-month4-audit.md#finding-3-broken-access-control-on-admin-endpoint)
**OWASP:** A01:2021 — Broken Access Control
**Severity:** Critical (CVSS 8.8)

## Summary

`GET /api/admin/users` was protected only by `authMiddleware` (which accepts any valid JWT). Add a `requireRole('admin')` middleware that explicitly checks `req.user.role === 'admin'` and apply it to admin-only routes. Deny by default.

## Original vulnerable code

```js
app.get('/api/admin/users', authMiddleware, async (req, res, next) => {
  try {
    const result = await pool.query('SELECT id, email, role FROM users ORDER BY id');
    res.json(result.rows);
  } catch (error) {
    next(error);
  }
});
```

Any authenticated user — including ones who just registered — could call this and enumerate all users.

## Fixed code

```js
function requireRole(role) {
  return function (req, res, next) {
    if (!req.user || req.user.role !== role) {
      return res.status(403).json({ error: 'Forbidden' });
    }
    next();
  };
}

app.get('/api/admin/users', authMiddleware, requireRole('admin'), async (req, res, next) => {
  try {
    const result = await pool.query('SELECT id, email, role FROM users ORDER BY id');
    res.json(result.rows);
  } catch (error) {
    next(error);
  }
});
```

## Test cases

```bash
# 1. Non-admin must be denied
USER_TOKEN=$(curl -s -X POST http://localhost:5001/api/login \
  -H "Content-Type: application/json" \
  -d '{"email":"user1@test.com","password":"12345"}' | jq -r .token)

curl -s -o /dev/null -w "%{http_code}\n" \
  http://localhost:5001/api/admin/users \
  -H "Authorization: Bearer $USER_TOKEN"
# Expected: 403

# 2. Admin still works
ADMIN_TOKEN=$(curl -s -X POST http://localhost:5001/api/login \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@test.com","password":"12345"}' | jq -r .token)

curl -s http://localhost:5001/api/admin/users \
  -H "Authorization: Bearer $ADMIN_TOKEN"
# Expected: 200 with user list

# 3. Missing token
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:5001/api/admin/users
# Expected: 401
```

## Verification

- [x] Non-admin user receives 403.
- [x] Admin user receives 200 + user list.
- [x] Unauthenticated request receives 401.
- [x] Pattern is reusable — `requireRole('admin')` can be added to any future admin route.
- [x] Role comes from the JWT (which was signed by us), not from a client header.
