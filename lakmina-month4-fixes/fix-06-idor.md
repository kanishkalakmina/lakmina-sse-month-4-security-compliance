# Fix #6 — IDOR on Order Read & Update

**Audit finding:** [Finding 6](../lakmina-month4-audit.md#finding-6-insecure-direct-object-reference-idor-on-orders) (also Finding 12 — quantity validation, covered here)
**OWASP:** A01:2021 — Broken Access Control
**Severity:** High (CVSS 7.5)

## Summary

`GET /api/orders/:id` and `PUT /api/orders/:id/quantity` looked up orders by ID with no ownership check. Add an ownership predicate to the SQL (`AND user_id = $current_user`) so a non-admin can only see/modify their own rows. Admins bypass via an explicit role flag. Also add input validation on `quantity` (positive integer, max 1000).

Returning **404** (not 403) when a non-owner queries another user's order avoids leaking the existence of that resource.

## Original vulnerable code

```js
app.get('/api/orders/:id', authMiddleware, async (req, res, next) => {
  const orderId = req.params.id;
  const result = await pool.query(`
    SELECT o.id, o.user_id, p.name AS product_name, o.quantity, o.total
    FROM orders o
    JOIN products p ON p.id = o.product_id
    WHERE o.id = ${orderId}
  `);
  if (result.rows.length === 0) {
    return res.status(404).json({ error: 'Order not found' });
  }
  res.json(result.rows[0]);
});

app.put('/api/orders/:id/quantity', authMiddleware, async (req, res, next) => {
  const orderId = req.params.id;
  const { quantity } = req.body;
  const result = await pool.query(`
    UPDATE orders SET quantity = ${quantity}
    WHERE id = ${orderId}
    RETURNING id, user_id, product_id, quantity, total
  `);
  ...
});
```

## Fixed code

```js
// READ — ownership predicate (admin bypass)
app.get('/api/orders/:id', authMiddleware, async (req, res, next) => {
  const orderId = Number(req.params.id);
  if (!Number.isInteger(orderId) || orderId <= 0) {
    return res.status(400).json({ error: 'Invalid order id' });
  }
  const isAdmin = req.user.role === 'admin';
  const result = await pool.query(
    `SELECT o.id, o.user_id, p.name AS product_name, o.quantity, o.total
       FROM orders o
       JOIN products p ON p.id = o.product_id
      WHERE o.id = $1 AND ($2::boolean OR o.user_id = $3)`,
    [orderId, isAdmin, req.user.id]
  );
  if (result.rows.length === 0) {
    return res.status(404).json({ error: 'Order not found' });
  }
  res.json(result.rows[0]);
});

// UPDATE — ownership predicate + quantity validation
app.put('/api/orders/:id/quantity', authMiddleware, async (req, res, next) => {
  const orderId = Number(req.params.id);
  if (!Number.isInteger(orderId) || orderId <= 0) {
    return res.status(400).json({ error: 'Invalid order id' });
  }
  const quantity = Number(req.body && req.body.quantity);
  if (!Number.isInteger(quantity) || quantity <= 0 || quantity > 1000) {
    return res.status(400).json({ error: 'Quantity must be a positive integer (<= 1000)' });
  }

  const isAdmin = req.user.role === 'admin';
  const result = await pool.query(
    `UPDATE orders SET quantity = $1
      WHERE id = $2 AND ($3::boolean OR user_id = $4)
      RETURNING id, user_id, product_id, quantity, total`,
    [quantity, orderId, isAdmin, req.user.id]
  );
  if (result.rows.length === 0) {
    return res.status(404).json({ error: 'Order not found' });
  }
  res.json(result.rows[0]);
});
```

## Test cases

```bash
USER_TOKEN=$(curl -s -X POST http://localhost:5001/api/login \
  -H "Content-Type: application/json" \
  -d '{"email":"user1@test.com","password":"12345"}' | jq -r .token)

ADMIN_TOKEN=$(curl -s -X POST http://localhost:5001/api/login \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@test.com","password":"12345"}' | jq -r .token)

# 1. user1 reading own order (id=1) — allowed
curl -s -w "\nHTTP %{http_code}\n" \
  http://localhost:5001/api/orders/1 \
  -H "Authorization: Bearer $USER_TOKEN"
# Expected: 200 with order

# 2. user1 reading user2's order (id=3) — 404
curl -s -w "\nHTTP %{http_code}\n" \
  http://localhost:5001/api/orders/3 \
  -H "Authorization: Bearer $USER_TOKEN"
# Expected: 404 (was: 200 with the data)

# 3. user1 updating user2's order — 404
curl -s -X PUT -w "\nHTTP %{http_code}\n" \
  http://localhost:5001/api/orders/3/quantity \
  -H "Authorization: Bearer $USER_TOKEN" -H "Content-Type: application/json" \
  -d '{"quantity":5}'
# Expected: 404 — order is unchanged in DB

# 4. user1 updating own order with negative qty — 400
curl -s -X PUT -w "\nHTTP %{http_code}\n" \
  http://localhost:5001/api/orders/1/quantity \
  -H "Authorization: Bearer $USER_TOKEN" -H "Content-Type: application/json" \
  -d '{"quantity":-5}'
# Expected: 400 — was: 200 with quantity=-5 stored

# 5. Admin can access any order
curl -s http://localhost:5001/api/orders/3 \
  -H "Authorization: Bearer $ADMIN_TOKEN"
# Expected: 200 with order
```

## Verification

- [x] Cross-user GET returns 404, not 403 (no existence leak).
- [x] Cross-user PUT does not modify the row.
- [x] Negative / non-integer / over-max quantities return 400.
- [x] Owner can read & update their own orders.
- [x] Admin can read & update any order.
- [x] No SQL fragment was reachable from user input.
