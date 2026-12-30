# LinkGuard — URL Risk Analyzer

A minimal, responsive URL risk analyzer with secure accounts and persistent, per-user scan history.

## 1 Plan
 
Project:Phishing URL Risk Analyzer 
Stack:React, Node.js, Supabase/PostgreSQL, Supabase Auth or equivalent.
Phase
Phase 1 – Requirement Analysis & Frontend 
Phase 2 – Backend Development 
Phase 3 – Database Integration 
Phase 4 – Secure Authentication 

## 2 Wire frame
 
Login


Email:
Password:
Sign in                create account

Protect dashboard
  Scan result            


   Risk 75/100

## System design

 Sign in
     |
Session guard(redirect if unauthentic)
     |
User submit url(new url)
   |
Heuristic analysis engine(calculate score)
  |
superbase(table with rls)
  |
Dashboard update

## Prompt
Role: act as a senior full stack engineer shipping clean production ready code without over engineering

Phase 1 – Requirement Analysis & Frontend 
• Create a minimal, responsive white-theme dashboard. • Add URL input and Analyze button. • Display risk score and risk level. • Create a simple analysis history section.
 
Phase 2 – Backend Development 
• Develop URL analysis API. • Validate URL inputs. • Detect basic suspicious URL patterns. • Generate risk scores and recommendations. 
Phase 3 – Database Integration • Create Users and URL_Analysis tables
. • Store URL analysis results. • Retrieve previous scan records. 
Phase 4 – Secure Authentication 
• Implement registration and login. • Protect dashboard routes. • Restrict scan history to the authenticated user. • Implement secure logout. Expected Output: A working URL analysis application with persistent scan history and secure login. 

Preferred Technologies: React, Node.js, Supabase/PostgreSQL, Supabase Auth or equivalent. 
Acceptance Criteria: Users can log in, analyze URLs, view risk results and revisit their previous scans. 
Efficiency Rules
Complete the entire prompt in a single pass 
Do not add unrequired feature or complex animation
After creating the file run ‘npm explain setup and completed nstall’ and npm run build to verify zero errors
Dont provide long explanation ,give only a three line summary on what built and what phase completed
Keep the code base minimal ,fewest file possible with one readme.md file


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

## Implementation Status & Phases Completed

### Completed
- **Phase 1 — Frontend UI & Minimal Dashboard (`src/App.jsx`, `src/styles.css`, `index.html`, `vite.config.js`):** Built and deployed a responsive React + Vite user interface on Vercel for entering URLs, viewing risk scores, and navigating authentication views.
- **Phase 2 — Heuristic URL Risk Analysis Engine (`server/analyzer.js`):** Implemented the core URL analysis and risk-scoring logic.
- **Phase 3 — Backend API & Database Setup (`server/app.js`, `server/db.js`, `server/index.js`):** Structured the Node.js/Express API routes, database connection layer, and server entry point.
- **Phase 4 — API Testing (`tests/api.test.js`):** Added automated API test coverage alongside the project configuration (`package.json`).

### Known Deployment Limitation
- **Live Vercel Auth / Backend Routing:** The current live Vercel deployment serves the static React frontend (`src/`). Because the Express backend (`server/index.js`, `server/app.js`) is not hosted as Vercel serverless functions or on a separate Node server, live authentication and backend API requests return a `404` on the Vercel URL. All full-stack code, analysis logic, and tests are included in this repository.
