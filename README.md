# LinkGuard — URL Risk Analyzer

A minimal, responsive URL risk analyzer with secure accounts and persistent, per-user scan history.

## Features

- White-theme React dashboard with URL input, Analyze button, risk score, risk level, signals, and recommendations.
- URL validation and static phishing-pattern analysis (no link is ever opened or fetched).
- PostgreSQL schema with `users`, `sessions`, and `url_analysis` tables.
- Registration, login, protected API routes, per-user history, and server-side logout.
- Passwords hashed with scrypt; sessions stored as SHA-256 token hashes in httpOnly cookies.

## Tech stack

- **Frontend:** React 19, Vite
- **Backend:** Node.js, Express 5
- **Database:** PostgreSQL via [PGlite](https://pglite.dev/) (embedded, file-backed, zero external setup)
- **Security:** Helmet, express-rate-limit, scrypt password hashing, SameSite cookies, same-origin checks

## Quick start

Requires Node.js 22.13 or newer.

```bash
npm install
npm run build
npm start
```

Open <http://localhost:3001>, create an account, and analyze a URL. Data is stored in `data/pgdata`.

### Development

```bash
npm run dev
```

- Frontend: <http://localhost:5173>
- API: <http://localhost:3001> (Vite proxies `/api`)

### Tests

```bash
npm test
```

## Environment variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `3001` | API / production server port |
| `DATABASE_DIR` | `data/pgdata` | PGlite data directory |
| `NODE_ENV` | unset | Set to `production` behind HTTPS |
| `COOKIE_SECURE` | follows `NODE_ENV` | Force `true`/`false` for the session cookie |

## API

| Method | Route | Auth | Description |
| --- | --- | --- | --- |
| `POST` | `/api/auth/register` | No | Create an account and start a session |
| `POST` | `/api/auth/login` | No | Sign in and start a session |
| `POST` | `/api/auth/logout` | Cookie | Revoke the session and clear the cookie |
| `GET` | `/api/auth/me` | Yes | Return the signed-in user |
| `POST` | `/api/analyze` | Yes | Validate, score, store, and return a URL scan |
| `GET` | `/api/history` | Yes | Return the signed-in user's recent scans |
| `GET` | `/api/health` | No | Health check |

## Risk scoring

- **Low:** 0–29
- **Medium:** 30–59
- **High:** 60–100

Signals include unencrypted HTTP, raw IP hosts, `@` obfuscation, punycode, suspicious TLDs, link shorteners, credential/urgency keywords, deep subdomains, excessive hyphens, non-standard ports, long URLs, digit-heavy domains, encoded characters, redirect parameters, and executable file links.

## Project structure

```text
server/
  analyzer.js   URL validation, scoring, recommendations
  app.js        Express app, auth, API routes, security middleware
  db.js         PGlite connection and PostgreSQL schema
  index.js      Server entry point
src/
  App.jsx       Auth screen, dashboard, result card, history
  main.jsx      React entry point
  styles.css    Responsive white-theme styles
tests/
  api.test.js   Analyzer and API integration tests
index.html
vite.config.js
package.json
```

## Notes

- Analysis is static: the server never visits the submitted URL.
- PGlite provides PostgreSQL SQL and persistence without a separate database service. For a multi-instance production deployment, use the same schema on managed PostgreSQL/Supabase and replace the database adapter in `server/db.js`.
- Set `NODE_ENV=production` behind HTTPS so session cookies are marked `Secure`.
