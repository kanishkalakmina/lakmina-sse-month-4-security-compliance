# Fix #1 — SQL Injection

**Audit finding:** [Finding 1](../lakmina-month4-audit.md#finding-1-sql-injection-on-every-endpoint-accepting-user-input)
**OWASP:** A03:2021 — Injection
**Severity:** Critical (CVSS 9.8)

## Summary

Every database query in the original `server.js` was built with template-literal concatenation: user input was interpolated directly into SQL. Replace all of them with parameterized queries (PostgreSQL `$1`, `$2` placeholders) and validate type-shape before query.

## Original vulnerable code (excerpt — `backend/server.js`)

```js
// /api/products — UNAUTHENTICATED SQLi
const search = req.query.search || '';
const query = `
  SELECT *
  FROM products
  WHERE name ILIKE '%${search}%'
  OR description ILIKE '%${search}%'
  ORDER BY id
`;
const result = await pool.query(query);

// /api/login — SQLi on email/password
const result = await pool.query(
  `SELECT id, email, role 
   FROM users 
   WHERE email = '${email}' AND password = '${password}'`
);

// /api/orders/:id — integer concatenation
const result = await pool.query(`
  SELECT o.id, o.user_id, p.name AS product_name, o.quantity, o.total
  FROM orders o
  JOIN products p ON p.id = o.product_id
  WHERE o.id = ${orderId}
`);

// /api/products/:productId/reviews POST — three injectable interpolations
const result = await pool.query(`
  INSERT INTO reviews (product_id, user_id, content)
  VALUES (${productId}, ${req.user.id}, '${content}')
  RETURNING id, product_id, user_id, content
`);
```

## Fixed code

Every query now uses pg's parameterized form (`$1`, `$2`, …) plus a values array. Integer params are also cast through `Number()` + `Number.isInteger()` so they cannot reach SQL as anything other than a finite integer. Wildcards for `ILIKE` are added in JS, never in the SQL string.

```js
// /api/products — parameterized search
const result = await pool.query(
  `SELECT id, name, description, price
     FROM products
    WHERE name ILIKE $1 OR description ILIKE $1
    ORDER BY id`,
  [`%${search}%`]
);

// /api/login — parameterized lookup, then bcrypt compare
const result = await pool.query(
  'SELECT id, email, role, password FROM users WHERE email = $1',
  [email]
);
// ...bcrypt.compare(password, user.password)

// /api/orders/:id — integer validated then bound
const orderId = Number(req.params.id);
if (!Number.isInteger(orderId) || orderId <= 0) {
  return res.status(400).json({ error: 'Invalid order id' });
}
const result = await pool.query(
  `SELECT o.id, o.user_id, p.name AS product_name, o.quantity, o.total
     FROM orders o
     JOIN products p ON p.id = o.product_id
    WHERE o.id = $1 AND ($2::boolean OR o.user_id = $3)`,
  [orderId, isAdmin, req.user.id]
);

// /api/products/:productId/reviews POST — parameterized + content escaped (Fix #2)
const result = await pool.query(
  `INSERT INTO reviews (product_id, user_id, content)
   VALUES ($1, $2, $3)
   RETURNING id, product_id, user_id, content`,
  [productId, req.user.id, safeContent]
);
```

## Test cases

```bash
# 1. Original SQLi payload that triggered a 500 with stack leak — should now return [] (empty array)
curl -s "http://localhost:5001/api/products?search=%25%27%20UNION%20SELECT%20id%2C%20email%2C%20password%2C%20role%20FROM%20users--"
# Expected: [] (or matching products containing the literal '%27 UNION SELECT…' as a search term)

# 2. Single-quote in search — must not error, must not leak
curl -s "http://localhost:5001/api/products?search=%27"
# Expected: 200 OK with [] (single quote treated as data, not delimiter)

# 3. Login with payload — must still return 401, no SQL error
curl -s -X POST http://localhost:5001/api/login \
  -H "Content-Type: application/json" \
  -d "{\"email\":\"admin@test.com' OR '1'='1\",\"password\":\"anything\"}"
# Expected: {"error":"Invalid email or password"}
```

## Verification

- [x] All `pool.query` calls in `backend/server.js` use `$N` placeholders, never string interpolation.
- [x] Integer-typed path params validated via `Number.isInteger` before reaching SQL.
- [x] Test cases above run successfully against the patched app.
- [x] Manual happy-path testing (search "Laptop", login as user1, view orders) still works.
- [x] No new vulnerabilities introduced (e.g., no ReDoS in the wildcard handling).
