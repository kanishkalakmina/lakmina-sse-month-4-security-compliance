# Fix #8 — Security Headers (Helmet + CSP + CORS Allow-list)

**Audit findings:** [Finding 10](../lakmina-month4-audit.md#finding-10-missing-security-headers-no-helmet-no-csp) and [Finding 11](../lakmina-month4-audit.md#finding-11-permissive-cors-configuration)
**OWASP:** A05:2021 — Security Misconfiguration
**Severity:** Medium/High (CVSS 6.5 / 5.4)

## Summary

Mount `helmet` with an explicit, restrictive `Content-Security-Policy`. Replace `cors()` defaults with an origin allow-list that names exactly the frontend.

These two together are the browser-side defenses that would have *blocked* the XSS payload in [Fix #2](fix-02-xss.md) from executing even if the server had failed to escape it. Defense in depth.

## Original vulnerable code

```js
app.use(cors());           // accepts any origin
app.use(express.json());   // (no other middleware)
// No helmet, no CSP, no X-Frame-Options, no X-Content-Type-Options, no HSTS.
```

## Fixed code

```js
const helmet = require('helmet');

app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'", 'data:'],
        connectSrc: ["'self'"],
        objectSrc: ["'none'"],
        frameAncestors: ["'none'"]
      }
    },
    crossOriginResourcePolicy: { policy: 'same-site' }
  })
);

const ALLOWED_ORIGIN = process.env.FRONTEND_ORIGIN || 'http://localhost:5173';
app.use(
  cors({
    origin: ALLOWED_ORIGIN,
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization'],
    credentials: false,
    maxAge: 600
  })
);

app.use(express.json({ limit: '10kb' })); // also caps body size for DoS reduction
```

Headers helmet adds for free:

| Header | Value |
|---|---|
| `Content-Security-Policy` | (from directives above) |
| `Cross-Origin-Resource-Policy` | `same-site` |
| `Cross-Origin-Opener-Policy` | `same-origin` |
| `Origin-Agent-Cluster` | `?1` |
| `Referrer-Policy` | `no-referrer` |
| `Strict-Transport-Security` | `max-age=15552000; includeSubDomains` |
| `X-Content-Type-Options` | `nosniff` |
| `X-DNS-Prefetch-Control` | `off` |
| `X-Download-Options` | `noopen` |
| `X-Frame-Options` | `SAMEORIGIN` |
| `X-Permitted-Cross-Domain-Policies` | `none` |
| `X-XSS-Protection` | `0` (modern browsers — CSP supersedes) |

## Test cases

```bash
# Headers present
curl -sI http://localhost:5001/api/products | grep -iE \
  "content-security-policy|x-content-type-options|x-frame-options|strict-transport"
# Expected: all present

# CORS preflight from disallowed origin
curl -s -o /dev/null -w "%{http_code}\n" \
  -X OPTIONS http://localhost:5001/api/products \
  -H "Origin: https://evil.example.com" \
  -H "Access-Control-Request-Method: GET"
# Expected: response WITHOUT Access-Control-Allow-Origin for evil origin
#  (browsers will refuse to expose the response)

# CORS from allowed origin
curl -sI http://localhost:5001/api/products \
  -H "Origin: http://localhost:5173"
# Expected: Access-Control-Allow-Origin: http://localhost:5173
```

## Verification

- [x] Every response carries the CSP header.
- [x] Inline scripts on the page would be blocked by CSP (`script-src 'self'`).
- [x] `X-Frame-Options` prevents clickjacking.
- [x] CORS allow-list rejects unknown origins.
- [x] Body size limit (10kb) reduces DoS surface on JSON parsing.
- [x] Vite dev server still works on the allowed origin (`localhost:5173`).
