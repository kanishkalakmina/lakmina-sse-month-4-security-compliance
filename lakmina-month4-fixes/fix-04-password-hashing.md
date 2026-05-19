# Fix #4 — Plaintext Password Storage (+ Strong Policy)

**Audit findings:** [Finding 4](../lakmina-month4-audit.md#finding-4-plaintext-password-storage) and [Finding 8](../lakmina-month4-audit.md#finding-8-weak--nonexistent-password-policy)
**OWASP:** A02:2021 — Cryptographic Failures (with A07 Auth Failures via Finding 8)
**Severity:** Critical (CVSS 9.1)

## Summary

Hash all passwords with **bcrypt** (cost 12) and enforce a strong password policy on registration. Existing plaintext rows in the database are migrated to bcrypt on backend startup, so the seeded test users can still log in immediately after the patch.

## Original vulnerable code

```js
// Registration writes the password verbatim
const result = await pool.query(
  `INSERT INTO users (email, password, role)
   VALUES ('${email}', '${password}', 'user')
   RETURNING id, email, role`
);

// Login compares strings in SQL
const result = await pool.query(
  `SELECT id, email, role 
   FROM users 
   WHERE email = '${email}' AND password = '${password}'`
);
```

Plus the schema (`db/init.sql`): `password TEXT NOT NULL` — and seed rows storing `'12345'` literally.

## Fixed code

```js
const bcrypt = require('bcrypt');

// Password policy
function validatePassword(pw) {
  if (typeof pw !== 'string') return 'Password must be a string';
  if (pw.length < 12) return 'Password must be at least 12 characters';
  if (!/[A-Z]/.test(pw)) return 'Password must contain an uppercase letter';
  if (!/[a-z]/.test(pw)) return 'Password must contain a lowercase letter';
  if (!/[0-9]/.test(pw)) return 'Password must contain a digit';
  if (!/[^A-Za-z0-9]/.test(pw)) return 'Password must contain a symbol';
  return null;
}

// Registration: hash before insert
app.post('/api/register', authLimiter, async (req, res, next) => {
  const { email, password } = req.body || {};
  if (typeof email !== 'string' || !EMAIL_RE.test(email)) {
    return res.status(400).json({ error: 'Invalid email' });
  }
  const pwError = validatePassword(password);
  if (pwError) return res.status(400).json({ error: pwError });

  const hashed = await bcrypt.hash(password, 12);
  const result = await pool.query(
    'INSERT INTO users (email, password, role) VALUES ($1, $2, $3) RETURNING id, email, role',
    [email, hashed, 'user']
  );
  res.json(result.rows[0]);
});

// Login: bcrypt compare; timing-safe even when email not found
app.post('/api/login', authLimiter, async (req, res, next) => {
  const { email, password } = req.body || {};
  const result = await pool.query(
    'SELECT id, email, role, password FROM users WHERE email = $1', [email]
  );
  const user = result.rows[0];
  const dummyHash = '$2b$12$abcdefghijklmnopqrstuv...........................';
  const ok = user
    ? await bcrypt.compare(password, user.password)
    : (await bcrypt.compare(password, dummyHash), false);
  if (!user || !ok) return res.status(401).json({ error: 'Invalid email or password' });

  const token = jwt.sign(
    { id: user.id, email: user.email, role: user.role },
    JWT_SECRET, { expiresIn: '1h', algorithm: 'HS256' }
  );
  res.json({ token, user: { id: user.id, email: user.email, role: user.role } });
});

// Startup migration: rehash any leftover plaintext rows. Idempotent.
async function migratePlaintextPasswords() {
  const result = await pool.query(
    "SELECT id, password FROM users WHERE password NOT LIKE '$2%'"
  );
  for (const row of result.rows) {
    const hashed = await bcrypt.hash(row.password, 12);
    await pool.query('UPDATE users SET password = $1 WHERE id = $2', [hashed, row.id]);
  }
}
```

`db/init.sql` is left as-is (still seeds the original `'12345'` values) so the README's "Test Login Accounts" stays accurate — but the very first backend boot rehashes those rows, so they live in the DB only as bcrypt hashes.

## Test cases

```bash
# 1. Seeded user can still log in with the documented test password
curl -s -X POST http://localhost:5001/api/login \
  -H "Content-Type: application/json" \
  -d '{"email":"user1@test.com","password":"12345"}'
# Expected: 200 with token

# 2. Confirm the stored password is no longer plaintext
docker exec vulnerable-shop-db psql -U postgres -d vulnerable_shop \
  -c "SELECT email, substring(password from 1 for 7) AS pw_prefix FROM users;"
# Expected: pw_prefix begins with '$2b$12$' (bcrypt cost-12)

# 3. Weak password is rejected on registration
curl -s -X POST http://localhost:5001/api/register \
  -H "Content-Type: application/json" \
  -d '{"email":"weak@example.com","password":"a"}'
# Expected: 400 {"error":"Password must be at least 12 characters"}

# 4. Strong password accepted
curl -s -X POST http://localhost:5001/api/register \
  -H "Content-Type: application/json" \
  -d '{"email":"strong@example.com","password":"Sufficient!Passw0rd"}'
# Expected: 200 with the new user. DB row stores bcrypt hash, never the cleartext.
```

## Verification

- [x] Database stores `$2b$12$…` bcrypt hashes for all users.
- [x] Seeded test users can still log in (migration ran on startup).
- [x] Registration rejects passwords below 12 chars or missing classes.
- [x] Registration response never echoes the password.
- [x] Login error message is generic (doesn't distinguish "no such user" vs. "wrong password").
- [x] Wrong-credential comparisons still incur a bcrypt cost (timing-safe-ish).
