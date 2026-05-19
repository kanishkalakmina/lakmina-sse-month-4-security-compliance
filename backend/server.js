const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { Pool } = require('pg');

const app = express();

// --- Fix #9: Refuse to start with a weak / missing JWT secret ---
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error(
    'FATAL: JWT_SECRET environment variable is missing or shorter than 32 characters. ' +
    'Set a cryptographically random secret in the environment.'
  );
  process.exit(1);
}

// --- Fix #8: Security headers (helmet + CSP) ---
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

// --- Fix #11: Restrict CORS to the known frontend origin ---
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

app.use(express.json({ limit: '10kb' }));

// --- Fix #7: Rate limiting ---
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

const pool = new Pool({ connectionString: process.env.DATABASE_URL });

// --- Fix #4: Hash any legacy plaintext passwords at startup (idempotent migration) ---
async function migratePlaintextPasswords() {
  try {
    const result = await pool.query(
      "SELECT id, password FROM users WHERE password NOT LIKE '$2%'"
    );
    for (const row of result.rows) {
      const hashed = await bcrypt.hash(row.password, 12);
      await pool.query('UPDATE users SET password = $1 WHERE id = $2', [hashed, row.id]);
    }
    if (result.rows.length > 0) {
      console.log(`Migrated ${result.rows.length} plaintext password(s) to bcrypt.`);
    }
  } catch (error) {
    console.error('Password migration failed:', error.message);
  }
}

// --- Auth middleware (Fix #3 below adds requireRole) ---
function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Missing or malformed Authorization header' });
  }
  const token = authHeader.slice('Bearer '.length).trim();
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch (_error) {
    // Fix #5: Do not leak verification error details to the client.
    return res.status(401).json({ error: 'Invalid token' });
  }
}

// --- Fix #3: role-based access control ---
function requireRole(role) {
  return function (req, res, next) {
    if (!req.user || req.user.role !== role) {
      return res.status(403).json({ error: 'Forbidden' });
    }
    next();
  };
}

// --- Input validation helpers ---
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
function validatePassword(pw) {
  // Fix #8: Strong password policy
  if (typeof pw !== 'string') return 'Password must be a string';
  if (pw.length < 12) return 'Password must be at least 12 characters';
  if (!/[A-Z]/.test(pw)) return 'Password must contain an uppercase letter';
  if (!/[a-z]/.test(pw)) return 'Password must contain a lowercase letter';
  if (!/[0-9]/.test(pw)) return 'Password must contain a digit';
  if (!/[^A-Za-z0-9]/.test(pw)) return 'Password must contain a symbol';
  return null;
}

// Server-side escape so review content can never become executable HTML
// even if a future frontend reintroduces dangerous rendering. Defense in depth.
function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// --- Routes ---

app.get('/', (req, res) => {
  res.json({ message: 'Vulnerable Shop API is running' });
});

// Fix #1: parameterized query. Fix #4: bcrypt hash. Fix #8: password policy.
app.post('/api/register', authLimiter, async (req, res, next) => {
  try {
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
  } catch (error) {
    if (error.code === '23505') {
      return res.status(409).json({ error: 'Email already registered' });
    }
    next(error);
  }
});

// Fix #1: parameterized + bcrypt compare. Fix #5: generic error on failure. Fix #7: rate limited.
app.post('/api/login', authLimiter, async (req, res, next) => {
  try {
    const { email, password } = req.body || {};

    if (typeof email !== 'string' || typeof password !== 'string') {
      return res.status(400).json({ error: 'Invalid credentials' });
    }

    const result = await pool.query(
      'SELECT id, email, role, password FROM users WHERE email = $1',
      [email]
    );

    const user = result.rows[0];
    // Use bcrypt.compare even when user is missing to keep timing similar.
    const dummyHash = '$2b$12$abcdefghijklmnopqrstuv...........................';
    const passwordOk = user
      ? await bcrypt.compare(password, user.password)
      : (await bcrypt.compare(password, dummyHash), false);

    if (!user || !passwordOk) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    const token = jwt.sign(
      { id: user.id, email: user.email, role: user.role },
      JWT_SECRET,
      { expiresIn: '1h', algorithm: 'HS256' }
    );

    res.json({
      token,
      user: { id: user.id, email: user.email, role: user.role }
    });
  } catch (error) {
    next(error);
  }
});

// Fix #1: parameterized search with bound parameter
app.get('/api/products', async (req, res, next) => {
  try {
    const search = typeof req.query.search === 'string' ? req.query.search : '';
    if (search.length > 100) {
      return res.status(400).json({ error: 'Search term too long' });
    }

    const result = await pool.query(
      `SELECT id, name, description, price
         FROM products
        WHERE name ILIKE $1 OR description ILIKE $1
        ORDER BY id`,
      [`%${search}%`]
    );

    res.json(result.rows);
  } catch (error) {
    next(error);
  }
});

// Fix #1 + Fix #6: parameterized + ownership predicate (admins bypass)
app.get('/api/orders/:id', authMiddleware, async (req, res, next) => {
  try {
    const orderId = Number(req.params.id);
    if (!Number.isInteger(orderId) || orderId <= 0) {
      return res.status(400).json({ error: 'Invalid order id' });
    }

    const isAdmin = req.user.role === 'admin';
    const result = await pool.query(
      `SELECT o.id, o.user_id, p.name AS product_name, o.quantity, o.total
         FROM orders o
         JOIN products p ON p.id = o.product_id
        WHERE o.id = $1
          AND ($2::boolean OR o.user_id = $3)`,
      [orderId, isAdmin, req.user.id]
    );

    if (result.rows.length === 0) {
      // Return 404 (not 403) to avoid leaking the existence of other users' resources.
      return res.status(404).json({ error: 'Order not found' });
    }

    res.json(result.rows[0]);
  } catch (error) {
    next(error);
  }
});

// Fix #3: admin-only endpoint actually checks the role
app.get('/api/admin/users', authMiddleware, requireRole('admin'), async (req, res, next) => {
  try {
    const result = await pool.query('SELECT id, email, role FROM users ORDER BY id');
    res.json(result.rows);
  } catch (error) {
    next(error);
  }
});

// Fix #1 + Fix #2: parameterized + HTML-escape stored content
app.post('/api/products/:productId/reviews', authMiddleware, async (req, res, next) => {
  try {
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
       VALUES ($1, $2, $3)
       RETURNING id, product_id, user_id, content`,
      [productId, req.user.id, safeContent]
    );

    res.json(result.rows[0]);
  } catch (error) {
    next(error);
  }
});

// Fix #1: parameterized reviews list
app.get('/api/products/:productId/reviews', async (req, res, next) => {
  try {
    const productId = Number(req.params.productId);
    if (!Number.isInteger(productId) || productId <= 0) {
      return res.status(400).json({ error: 'Invalid product id' });
    }

    const result = await pool.query(
      `SELECT r.id, r.content, u.email
         FROM reviews r
         JOIN users u ON u.id = r.user_id
        WHERE r.product_id = $1
        ORDER BY r.id DESC`,
      [productId]
    );

    res.json(result.rows);
  } catch (error) {
    next(error);
  }
});

// Fix #1 + Fix #6 + Fix #12: parameterized + ownership + quantity validation
app.put('/api/orders/:id/quantity', authMiddleware, async (req, res, next) => {
  try {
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
      `UPDATE orders
          SET quantity = $1
        WHERE id = $2
          AND ($3::boolean OR user_id = $4)
        RETURNING id, user_id, product_id, quantity, total`,
      [quantity, orderId, isAdmin, req.user.id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'Order not found' });
    }

    res.json(result.rows[0]);
  } catch (error) {
    next(error);
  }
});

// --- Fix #5: Generic error handler. Log details server-side, return opaque error to client. ---
// eslint-disable-next-line no-unused-vars
app.use((error, req, res, _next) => {
  console.error(`[${new Date().toISOString()}] ${req.method} ${req.url}`, {
    message: error.message,
    code: error.code,
    stack: error.stack
  });
  res.status(500).json({ error: 'Internal Server Error' });
});

// --- Startup ---
const PORT = process.env.PORT || 5000;
app.listen(PORT, async () => {
  console.log(`Vulnerable Shop API running on port ${PORT}`);
  await migratePlaintextPasswords();
});
