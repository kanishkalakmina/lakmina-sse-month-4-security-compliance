# Fix #9 — Hardcoded Weak JWT Secret

**Audit finding:** [Finding 9](../lakmina-month4-audit.md#finding-9-hardcoded-weak-jwt-secret-in-source-control)
**OWASP:** A02:2021 — Cryptographic Failures / A05:2021 — Security Misconfiguration
**Severity:** High (CVSS 8.0)

## Summary

The JWT secret was committed to `docker-compose.yml` as `super-secret-key`, and the source had a fallback to the even weaker literal `'secret'`. Anyone with repo access could forge admin tokens offline.

Fix: load the secret from an environment file that is gitignored, require it at process start (≥32 chars), and **refuse to start** if it's missing or too short. No insecure fallback.

## Original vulnerable code & config

```js
// backend/server.js
const JWT_SECRET = process.env.JWT_SECRET || 'secret';
```

```yaml
# docker-compose.yml
backend:
  environment:
    JWT_SECRET: super-secret-key
```

## Fixed code & config

```js
// backend/server.js
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error(
    'FATAL: JWT_SECRET environment variable is missing or shorter than 32 characters. ' +
    'Set a cryptographically random secret in the environment.'
  );
  process.exit(1);
}
```

```yaml
# docker-compose.yml
backend:
  environment:
    PORT: 5000
    DATABASE_URL: postgres://postgres:postgres@postgres:5432/vulnerable_shop
  env_file:
    - .env
```

```bash
# .env  (gitignored, NOT committed)
JWT_SECRET=NHwEh/yaZSjuKw3Mxs7Qs6YA7w30QzERtwtRP6gFHoyFaQrINXKVI9QyhVg/3CFS
FRONTEND_ORIGIN=http://localhost:5173
```

```bash
# .env.example  (committed — template, no real secret)
JWT_SECRET=replace-with-cryptographic-random-48-byte-base64
FRONTEND_ORIGIN=http://localhost:5173
```

```
# .gitignore
node_modules/
.env
```

Token-lifetime hardening also applies (was `7d`, now `1h`):

```js
const token = jwt.sign(
  { id: user.id, email: user.email, role: user.role },
  JWT_SECRET,
  { expiresIn: '1h', algorithm: 'HS256' }
);
```

`algorithm: 'HS256'` is set explicitly to prevent `alg: "none"` confusion attacks against the verify path (jsonwebtoken 9.x already defends, but explicit is safer).

## Generating a strong secret

```powershell
# PowerShell
$bytes = New-Object byte[] 48
(New-Object System.Security.Cryptography.RNGCryptoServiceProvider).GetBytes($bytes)
[Convert]::ToBase64String($bytes)
```

```bash
# Node
node -e "console.log(require('crypto').randomBytes(48).toString('base64'))"
```

```bash
# OpenSSL
openssl rand -base64 48
```

## Test cases

```bash
# 1. App refuses to start with a missing secret
docker run --rm \
  -e PORT=5000 \
  -e DATABASE_URL="postgres://x:x@localhost/x" \
  --network none vulnerable-shop-vulnerable-shop-backend  # name from docker compose ls
# Expected: container exits 1 immediately, log contains "FATAL: JWT_SECRET..."

# 2. With the .env present and a valid secret, app starts normally
docker compose up -d backend
docker logs vulnerable-shop-backend | head -5
# Expected: "Vulnerable Shop API running on port 5000"

# 3. Forged token (signed with the OLD weak secret) is rejected
node -e "console.log(require('jsonwebtoken').sign({id:1,role:'admin'},'super-secret-key'))" > /tmp/forged.txt
curl -s -o /dev/null -w "%{http_code}\n" \
  http://localhost:5001/api/admin/users \
  -H "Authorization: Bearer $(cat /tmp/forged.txt)"
# Expected: 401 (signature mismatch under the new secret)
```

## Verification

- [x] `JWT_SECRET` is not present in any file tracked by git (`git ls-files | xargs grep -l JWT_SECRET=` finds only `.env.example`).
- [x] Backend exits 1 if the secret is < 32 chars.
- [x] Tokens signed with the old secret no longer validate.
- [x] Token lifetime reduced from 7 days to 1 hour.
- [x] `algorithm: 'HS256'` is set explicitly on both sign and verify.

## Follow-ups (not in this patch — documented in checklist)

- Move from shared secret (HS256) to asymmetric key (RS256/EdDSA) so verification keys can live in CI/edge proxies without granting signing capability.
- Add refresh-token rotation so the 1-hour lifetime doesn't degrade UX.
- Add a JTI denylist for explicit logout/revocation.
