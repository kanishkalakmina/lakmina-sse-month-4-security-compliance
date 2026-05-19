# Fix #2 — Stored XSS in Product Reviews

**Audit finding:** [Finding 2](../lakmina-month4-audit.md#finding-2-stored-cross-site-scripting-in-product-reviews)
**OWASP:** A03:2021 — Injection (XSS subcategory)
**Severity:** Critical (CVSS 8.7)

## Summary

Review content travelled untrusted through three layers and finally landed in `dangerouslySetInnerHTML`. Fix in three places (defense in depth):

1. **Server-side input validation** — reject zero-length / oversize content.
2. **Server-side output encoding** — escape HTML special chars before storing.
3. **Frontend rendering** — replace `dangerouslySetInnerHTML` with normal React text rendering (which auto-escapes).
4. **Browser-layer** — strict CSP via helmet (see [Fix #8](fix-08-security-headers.md)) blocks inline scripts even if all the above failed.

## Original vulnerable code

**Backend** (`backend/server.js`):

```js
app.post('/api/products/:productId/reviews', authMiddleware, async (req, res, next) => {
  const { productId } = req.params;
  const { content } = req.body;
  const result = await pool.query(`
    INSERT INTO reviews (product_id, user_id, content)
    VALUES (${productId}, ${req.user.id}, '${content}')
    ...
  `);
});
```

**Frontend** (`frontend/src/App.jsx:233`):

```jsx
{reviews.map((review) => (
  <div key={review.id} className="review">
    <p><b>{review.email}</b></p>
    <div dangerouslySetInnerHTML={{ __html: review.content }} />
  </div>
))}
```

## Fixed code

**Backend** — validate, escape on insert:

```js
function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

app.post('/api/products/:productId/reviews', authMiddleware, async (req, res, next) => {
  const productId = Number(req.params.productId);
  if (!Number.isInteger(productId) || productId <= 0) {
    return res.status(400).json({ error: 'Invalid product id' });
  }
  const rawContent = (req.body && req.body.content) || '';
  if (typeof rawContent !== 'string' || rawContent.length === 0 || rawContent.length > 2000) {
    return res.status(400).json({ error: 'Review content must be 1-2000 characters' });
  }
  const safeContent = escapeHtml(rawContent);
  const result = await pool.query(
    `INSERT INTO reviews (product_id, user_id, content)
     VALUES ($1, $2, $3) RETURNING id, product_id, user_id, content`,
    [productId, req.user.id, safeContent]
  );
  res.json(result.rows[0]);
});
```

**Frontend** — render as text:

```jsx
{reviews.map((review) => (
  <div key={review.id} className="review">
    <p><b>{review.email}</b></p>
    <div className="review-content">{review.content}</div>
  </div>
))}
```

React's `{expression}` syntax escapes content automatically, so even if a future migration neglected to escape on the server, malicious HTML would still render as text.

## Test cases

```bash
TOKEN=$(curl -s -X POST http://localhost:5001/api/login \
  -H "Content-Type: application/json" \
  -d '{"email":"user1@test.com","password":"12345"}' | jq -r .token)

# 1. Inject script tag — server stores escaped, response shows entities
curl -s -X POST http://localhost:5001/api/products/1/reviews \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"content":"<img src=x onerror=alert(1)><script>alert(/XSS/)</script>"}'
# Expected response content field contains "&lt;img src=x onerror=alert(1)&gt;..."

# 2. Read the reviews back — entities are preserved
curl -s http://localhost:5001/api/products/1/reviews
# Expected: review.content is HTML-encoded; no raw "<script>"
```

In the browser at http://localhost:5173, the review now displays the literal characters `<img src=x onerror=alert(1)>` rather than executing.

## Verification

- [x] POST review with `<script>` payload — response contains escaped entities.
- [x] GET reviews — content is encoded; no executable HTML returned.
- [x] Frontend renders content as visible text, not HTML.
- [x] CSP header on responses blocks inline scripts (see fix-08).
- [x] Existing legitimate reviews (no HTML) still render correctly.
- [x] No regression in the review create → list flow.
