import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import helmet from 'helmet';
import { rateLimit } from 'express-rate-limit';
import { analyzeUrl, validateUrl } from './analyzer.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SESSION_COOKIE = 'sid';
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const SCRYPT = { N: 16384, r: 8, p: 1, keylen: 64, maxmem: 64 * 1024 * 1024 };
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const DUMMY_HASH = `scrypt$16384$8$1$${'0'.repeat(32)}$${'0'.repeat(128)}`;

function scryptAsync(password, salt, keylen, options) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, keylen, options, (error, derivedKey) => {
      if (error) reject(error);
      else resolve(derivedKey);
    });
  });
}

async function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const key = await scryptAsync(password, salt, SCRYPT.keylen, {
    N: SCRYPT.N,
    r: SCRYPT.r,
    p: SCRYPT.p,
    maxmem: SCRYPT.maxmem,
  });
  return `scrypt$${SCRYPT.N}$${SCRYPT.r}$${SCRYPT.p}$${salt}$${key.toString('hex')}`;
}

async function verifyPassword(password, stored) {
  const parts = String(stored).split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') return false;

  const [, n, r, p, salt, expectedHex] = parts;
  const expected = Buffer.from(expectedHex, 'hex');
  if (!expected.length) return false;

  try {
    const actual = await scryptAsync(password, salt, expected.length, {
      N: Number(n),
      r: Number(r),
      p: Number(p),
      maxmem: SCRYPT.maxmem,
    });
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

function hashToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

function getCookie(req, name) {
  const header = req.headers.cookie;
  if (!header) return null;

  for (const part of header.split(';')) {
    const index = part.indexOf('=');
    if (index === -1) continue;
    if (part.slice(0, index).trim() !== name) continue;
    try {
      return decodeURIComponent(part.slice(index + 1).trim());
    } catch {
      return null;
    }
  }
  return null;
}

function cookieOptions() {
  const secure = process.env.COOKIE_SECURE
    ? process.env.COOKIE_SECURE === 'true'
    : process.env.NODE_ENV === 'production';

  return { httpOnly: true, sameSite: 'lax', secure, path: '/' };
}

async function createSession(db, res, userId) {
  const token = crypto.randomBytes(32).toString('base64url');
  const expiresAt = new Date(Date.now() + SESSION_TTL_MS).toISOString();

  await db.query(
    'INSERT INTO sessions (user_id, token_hash, expires_at) VALUES ($1, $2, $3)',
    [userId, hashToken(token), expiresAt],
  );

  res.cookie(SESSION_COOKIE, token, { ...cookieOptions(), maxAge: SESSION_TTL_MS });
}

function requireAuth(db) {
  return async (req, res, next) => {
    try {
      const token = getCookie(req, SESSION_COOKIE);
      if (!token) return res.status(401).json({ error: 'Authentication required.' });

      const { rows } = await db.query(
        `SELECT s.id AS session_id, s.expires_at, u.id, u.email
         FROM sessions s
         JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = $1`,
        [hashToken(token)],
      );
      const session = rows[0];
      if (!session) return res.status(401).json({ error: 'Authentication required.' });

      if (new Date(session.expires_at).getTime() <= Date.now()) {
        await db.query('DELETE FROM sessions WHERE id = $1', [session.session_id]);
        return res.status(401).json({ error: 'Session expired. Please sign in again.' });
      }

      req.user = { id: Number(session.id), email: session.email };
      req.sessionId = Number(session.session_id);
      return next();
    } catch (error) {
      return next(error);
    }
  };
}

function normalizeEmail(value) {
  return typeof value === 'string' ? value.trim().toLowerCase() : '';
}

function validateCredentials(email, password) {
  if (!EMAIL_PATTERN.test(email) || email.length > 254) return 'Enter a valid email address.';
  if (typeof password !== 'string' || password.length < 8) return 'Password must be at least 8 characters.';
  if (password.length > 128) return 'Password must be 128 characters or fewer.';
  return null;
}

function serializeScan(row) {
  const parseJson = (value) => {
    if (Array.isArray(value)) return value;
    try {
      return JSON.parse(value ?? '[]');
    } catch {
      return [];
    }
  };

  return {
    id: Number(row.id),
    url: row.url,
    riskScore: row.risk_score,
    riskLevel: row.risk_level,
    signals: parseJson(row.signals),
    recommendations: parseJson(row.recommendations),
    createdAt: new Date(row.created_at).toISOString(),
  };
}

function sameOrigin(req, res, next) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();

  const origin = req.headers.origin;
  if (!origin) return next();

  try {
    if (new URL(origin).host !== req.headers.host) {
      return res.status(403).json({ error: 'Cross-origin request blocked.' });
    }
  } catch {
    return res.status(403).json({ error: 'Cross-origin request blocked.' });
  }
  return next();
}

export function createApp({ db, distDir = path.resolve(__dirname, '..', 'dist') }) {
  const app = express();
  app.disable('x-powered-by');

  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: {
          ...helmet.contentSecurityPolicy.getDefaultDirectives(),
          'upgrade-insecure-requests': null,
        },
      },
    }),
  );
  app.use(express.json({ limit: '16kb' }));

  const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 30,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    message: { error: 'Too many authentication attempts. Please try again later.' },
  });

  const analyzeLimiter = rateLimit({
    windowMs: 60 * 1000,
    limit: 60,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    message: { error: 'Too many analysis requests. Please slow down.' },
  });

  app.use('/api', sameOrigin);

  app.get('/api/health', (req, res) => res.json({ status: 'ok' }));

  app.post('/api/auth/register', authLimiter, async (req, res) => {
    const email = normalizeEmail(req.body?.email);
    const password = req.body?.password;
    const validationError = validateCredentials(email, password);
    if (validationError) return res.status(400).json({ error: validationError });

    const existing = await db.query('SELECT 1 FROM users WHERE email = $1', [email]);
    if (existing.rows.length) {
      return res.status(409).json({ error: 'An account with this email already exists.' });
    }

    const passwordHash = await hashPassword(password);
    try {
      const { rows } = await db.query(
        'INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING id, email',
        [email, passwordHash],
      );
      const user = { id: Number(rows[0].id), email: rows[0].email };
      await createSession(db, res, user.id);
      return res.status(201).json({ user });
    } catch (error) {
      if (error?.code === '23505') {
        return res.status(409).json({ error: 'An account with this email already exists.' });
      }
      throw error;
    }
  });

  app.post('/api/auth/login', authLimiter, async (req, res) => {
    const email = normalizeEmail(req.body?.email);
    const password = req.body?.password;
    if (!email || typeof password !== 'string' || !password) {
      return res.status(400).json({ error: 'Email and password are required.' });
    }
    if (password.length > 128) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    const { rows } = await db.query(
      'SELECT id, email, password_hash FROM users WHERE email = $1',
      [email],
    );
    const user = rows[0];
    const valid = await verifyPassword(password, user?.password_hash ?? DUMMY_HASH);
    if (!user || !valid) return res.status(401).json({ error: 'Invalid email or password.' });

    await db.query('DELETE FROM sessions WHERE expires_at <= NOW()');
    await createSession(db, res, Number(user.id));
    return res.json({ user: { id: Number(user.id), email: user.email } });
  });

  app.post('/api/auth/logout', async (req, res) => {
    const token = getCookie(req, SESSION_COOKIE);
    if (token) await db.query('DELETE FROM sessions WHERE token_hash = $1', [hashToken(token)]);
    res.clearCookie(SESSION_COOKIE, cookieOptions());
    return res.status(204).end();
  });

  app.get('/api/auth/me', requireAuth(db), (req, res) => res.json({ user: req.user }));

  app.post('/api/analyze', analyzeLimiter, requireAuth(db), async (req, res) => {
    const validation = validateUrl(req.body?.url);
    if (validation.error) return res.status(400).json({ error: validation.error });

    const result = analyzeUrl(validation.url);
    const { rows } = await db.query(
      `INSERT INTO url_analysis (user_id, url, risk_score, risk_level, signals, recommendations)
       VALUES ($1, $2, $3, $4, $5::jsonb, $6::jsonb)
       RETURNING id, url, risk_score, risk_level, signals, recommendations, created_at`,
      [
        req.user.id,
        result.url,
        result.riskScore,
        result.riskLevel,
        JSON.stringify(result.signals),
        JSON.stringify(result.recommendations),
      ],
    );
    return res.status(201).json({ scan: serializeScan(rows[0]) });
  });

  app.get('/api/history', requireAuth(db), async (req, res) => {
    const requested = Number.parseInt(req.query.limit, 10);
    const limit = Number.isFinite(requested) ? Math.min(Math.max(requested, 1), 50) : 20;

    const { rows } = await db.query(
      `SELECT id, url, risk_score, risk_level, signals, recommendations, created_at
       FROM url_analysis
       WHERE user_id = $1
       ORDER BY created_at DESC, id DESC
       LIMIT $2`,
      [req.user.id, limit],
    );
    return res.json({ scans: rows.map(serializeScan) });
  });

  app.use('/api', (req, res) => res.status(404).json({ error: 'Not found.' }));

  if (distDir && fs.existsSync(distDir)) {
    app.use(express.static(distDir, { index: false, maxAge: '1h' }));
    app.use((req, res, next) => {
      if (req.method !== 'GET' || req.path.startsWith('/api')) return next();
      res.set('Cache-Control', 'no-cache');
      return res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.use((error, req, res, next) => {
    if (res.headersSent) return next(error);
    if (error?.type === 'entity.parse.failed') {
      return res.status(400).json({ error: 'Invalid JSON body.' });
    }
    if (error?.type === 'entity.too.large') {
      return res.status(413).json({ error: 'Request body is too large.' });
    }
    console.error(error);
    return res.status(500).json({ error: 'Something went wrong. Please try again.' });
  });

  return app;
}
