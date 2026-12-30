import { useCallback, useEffect, useRef, useState } from 'react';

async function api(path, options = {}) {
  const { headers, ...rest } = options;
  const response = await fetch(`/api${path}`, {
    credentials: 'same-origin',
    ...rest,
    headers: { 'Content-Type': 'application/json', ...(headers ?? {}) },
  });

  if (response.status === 204) return null;

  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(data.error || 'Something went wrong. Please try again.');
    error.status = response.status;
    throw error;
  }
  return data;
}

function riskKey(level) {
  if (level === 'High') return 'high';
  if (level === 'Medium') return 'medium';
  return 'low';
}

function formatDate(value) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return 'Unknown date';
  return new Intl.DateTimeFormat(undefined, {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
  }).format(date);
}

function ShieldIcon({ size = 20 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M12 3 5 6v5c0 4.4 2.9 8.4 7 9.5 4.1-1.1 7-5.1 7-9.5V6l-7-3Z" />
      <path d="m9 12 2 2 4-4" />
    </svg>
  );
}

function LinkIcon({ size = 18 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M10 13a5 5 0 0 0 7.1.1l2-2a5 5 0 0 0-7.1-7.1l-1.1 1.1" />
      <path d="M14 11a5 5 0 0 0-7.1-.1l-2 2A5 5 0 0 0 12 20l1.1-1.1" />
    </svg>
  );
}

function LogoutIcon({ size = 15 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" />
      <path d="m16 17 5-5-5-5" />
      <path d="M21 12H9" />
    </svg>
  );
}

function ChevronRightIcon({ size = 17 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="m9 18 6-6-6-6" />
    </svg>
  );
}

function CheckIcon({ size = 15 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="m5 12 4 4L19 6" />
    </svg>
  );
}

function AlertIcon({ size = 16 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M12 9v4" />
      <path d="M12 17h.01" />
      <path d="M10.3 3.9 2.4 17.5A2 2 0 0 0 4.1 20h15.8a2 2 0 0 0 1.7-2.5L13.7 3.9a2 2 0 0 0-3.4 0Z" />
    </svg>
  );
}

function HistoryIcon({ size = 22 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <circle cx="12" cy="12" r="9" />
      <path d="M12 7v5l3 2" />
    </svg>
  );
}

function LockIcon({ size = 14 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <rect x="4" y="11" width="16" height="10" rx="2" />
      <path d="M8 11V7a4 4 0 0 1 8 0v4" />
    </svg>
  );
}

function Brand() {
  return (
    <div className="brand">
      <span className="brand-mark"><ShieldIcon size={19} /></span>
      <span className="brand-name">LinkGuard</span>
    </div>
  );
}

function AuthScreen({ onAuthenticated }) {
  const [mode, setMode] = useState('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const isLogin = mode === 'login';

  function switchMode(nextMode) {
    setMode(nextMode);
    setError('');
    setPassword('');
  }

  async function handleSubmit(event) {
    event.preventDefault();
    setError('');

    const trimmedEmail = email.trim();
    if (!trimmedEmail || !password) {
      setError('Enter your email and password.');
      return;
    }
    if (!isLogin && password.length < 8) {
      setError('Password must be at least 8 characters.');
      return;
    }

    setBusy(true);
    try {
      const data = await api(isLogin ? '/auth/login' : '/auth/register', {
        method: 'POST',
        body: JSON.stringify({ email: trimmedEmail, password }),
      });
      onAuthenticated(data.user);
    } catch (requestError) {
      setError(requestError.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="auth-page">
      <main className="auth-card">
        <div className="auth-brand"><Brand /></div>
        <h1>{isLogin ? 'Welcome back' : 'Create your account'}</h1>
        <p className="auth-subtitle">
          {isLogin
            ? 'Sign in to analyze links and revisit your scan history.'
            : 'Start checking suspicious links in a few seconds.'}
        </p>

        <div className="auth-tabs" aria-label="Authentication mode">
          <button type="button" className={`auth-tab ${isLogin ? 'active' : ''}`} aria-pressed={isLogin} onClick={() => switchMode('login')}>
            Sign in
          </button>
          <button type="button" className={`auth-tab ${!isLogin ? 'active' : ''}`} aria-pressed={!isLogin} onClick={() => switchMode('register')}>
            Create account
          </button>
        </div>

        <form onSubmit={handleSubmit} noValidate>
          {error && (
            <div className="alert" role="alert">
              <AlertIcon size={16} />
              <span>{error}</span>
            </div>
          )}

          <div className="field">
            <label htmlFor="auth-email">Email</label>
            <input
              id="auth-email"
              type="email"
              autoComplete="email"
              placeholder="you@example.com"
              value={email}
              onChange={(event) => setEmail(event.target.value)}
              disabled={busy}
              required
            />
          </div>

          <div className="field">
            <label htmlFor="auth-password">Password</label>
            <input
              id="auth-password"
              type="password"
              autoComplete={isLogin ? 'current-password' : 'new-password'}
              placeholder={isLogin ? 'Enter your password' : 'At least 8 characters'}
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              disabled={busy}
              required
              minLength={isLogin ? undefined : 8}
            />
            {!isLogin && <span className="field-hint">Use at least 8 characters.</span>}
          </div>

          <button type="submit" className="btn btn-primary btn-block" disabled={busy}>
            {busy ? 'Please wait…' : isLogin ? 'Sign in' : 'Create account'}
          </button>
        </form>

        <p className="auth-footnote"><LockIcon size={14} /> Your scans are private to your account.</p>
      </main>
    </div>
  );
}

function ResultCard({ scan, resultRef }) {
  const key = riskKey(scan.riskLevel);

  return (
    <section ref={resultRef} className="card result-card" aria-labelledby="result-title" aria-live="polite">
      <div className="result-summary">
        <div
          className={`score-ring risk-${key}`}
          style={{ '--score': scan.riskScore }}
          role="img"
          aria-label={`Risk score ${scan.riskScore} out of 100`}
        >
          <span className="score-inner">
            <span className="score-value">{scan.riskScore}</span>
            <span className="score-max">/ 100</span>
          </span>
        </div>

        <div className="result-heading">
          <h2 id="result-title">Analysis result</h2>
          <p className="result-url">{scan.url}</p>
          <div className="result-meta">
            <span className={`badge badge-${key}`}><span className="badge-dot" />{scan.riskLevel} risk</span>
            <span className="result-time">{formatDate(scan.createdAt)}</span>
          </div>
        </div>
      </div>

      <div className="result-grid">
        <div className="result-section">
          <h3>Detected signals</h3>
          {scan.signals.length === 0 ? (
            <p className="empty-note">No suspicious URL patterns were detected.</p>
          ) : (
            <ul className="signal-list">
              {scan.signals.map((signal) => (
                <li key={signal.code} className="signal-item">
                  <span>{signal.label}</span>
                  <span className="signal-points">+{signal.points}</span>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="result-section">
          <h3>Recommended actions</h3>
          <ul className="rec-list">
            {scan.recommendations.map((recommendation, index) => (
              <li key={index} className="rec-item">
                <CheckIcon size={15} />
                <span>{recommendation}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </section>
  );
}

function Dashboard({ user, onLogout }) {
  const [url, setUrl] = useState('');
  const [analyzing, setAnalyzing] = useState(false);
  const [analyzeError, setAnalyzeError] = useState('');
  const [result, setResult] = useState(null);
  const [history, setHistory] = useState([]);
  const [historyLoading, setHistoryLoading] = useState(true);
  const [historyError, setHistoryError] = useState('');
  const [loggingOut, setLoggingOut] = useState(false);
  const resultRef = useRef(null);

  useEffect(() => {
    let cancelled = false;
    setHistoryLoading(true);

    api('/history')
      .then((data) => {
        if (cancelled) return;
        setHistory(data.scans ?? []);
        setHistoryError('');
      })
      .catch((error) => {
        if (cancelled) return;
        if (error.status === 401) onLogout();
        else setHistoryError(error.message);
      })
      .finally(() => {
        if (!cancelled) setHistoryLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [onLogout]);

  async function handleAnalyze(event) {
    event.preventDefault();
    const trimmed = url.trim();
    if (!trimmed) {
      setAnalyzeError('Enter a URL to analyze.');
      return;
    }

    setAnalyzing(true);
    setAnalyzeError('');
    try {
      const data = await api('/analyze', {
        method: 'POST',
        body: JSON.stringify({ url: trimmed }),
      });
      setResult(data.scan);
      setHistory((previous) => [data.scan, ...previous.filter((scan) => scan.id !== data.scan.id)].slice(0, 20));
    } catch (error) {
      if (error.status === 401) {
        onLogout();
        return;
      }
      setAnalyzeError(error.message);
    } finally {
      setAnalyzing(false);
    }
  }

  function openScan(scan) {
    setResult(scan);
    setAnalyzeError('');
    window.setTimeout(() => resultRef.current?.scrollIntoView({ block: 'start' }), 0);
  }

  async function handleLogoutClick() {
    setLoggingOut(true);
    await onLogout();
  }

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="topbar-inner">
          <Brand />
          <div className="user-area">
            <span className="user-email" title={user.email}>{user.email}</span>
            <button type="button" className="btn btn-secondary btn-small" onClick={handleLogoutClick} disabled={loggingOut}>
              <LogoutIcon size={15} />
              {loggingOut ? 'Signing out…' : 'Log out'}
            </button>
          </div>
        </div>
      </header>

      <main className="main">
        <section className="page-heading">
          <h1>Check a link before you click.</h1>
          <p>Paste any URL to get an instant risk score based on common phishing and suspicious-link patterns. Links are inspected as text and never opened.</p>
        </section>

        <section className="card analyzer-card" aria-labelledby="analyzer-title">
          <h2 id="analyzer-title">Analyze a URL</h2>
          <p className="card-subtitle">Enter a full web address, including http:// or https://.</p>

          <form className="analyzer-form" onSubmit={handleAnalyze} noValidate>
            <div className="input-wrap">
              <span className="input-icon"><LinkIcon size={18} /></span>
              <input
                className="url-input"
                type="text"
                inputMode="url"
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck="false"
                placeholder="https://example.com/login"
                aria-label="URL to analyze"
                value={url}
                onChange={(event) => setUrl(event.target.value)}
                disabled={analyzing}
              />
            </div>
            <button type="submit" className="btn btn-primary" disabled={analyzing}>
              {analyzing ? 'Analyzing…' : 'Analyze'}
            </button>
          </form>

          {analyzeError && (
            <div className="alert alert-inline" role="alert">
              <AlertIcon size={16} />
              <span>{analyzeError}</span>
            </div>
          )}

          <p className="form-hint">Static inspection only. We do not visit the link or send it to third parties.</p>
        </section>

        {result && <ResultCard scan={result} resultRef={resultRef} />}

        <section className="history-section" aria-labelledby="history-title">
          <div className="section-head">
            <h2 id="history-title">Recent scans</h2>
            {!historyLoading && !historyError && (
              <span className="section-count">{history.length} {history.length === 1 ? 'scan' : 'scans'}</span>
            )}
          </div>

          <div className="card history-card">
            {historyLoading ? (
              <div className="history-empty"><p>Loading your scan history…</p></div>
            ) : historyError ? (
              <div className="history-empty"><p className="error-text">{historyError}</p></div>
            ) : history.length === 0 ? (
              <div className="history-empty">
                <span className="empty-icon"><HistoryIcon size={22} /></span>
                <h3>No scans yet</h3>
                <p>Analyze a URL above and it will appear here for you to revisit.</p>
              </div>
            ) : (
              <ul className="history-list">
                {history.map((scan) => (
                  <li key={scan.id}>
                    <button
                      type="button"
                      className="history-item"
                      onClick={() => openScan(scan)}
                      aria-label={`View scan for ${scan.url}`}
                    >
                      <span className="history-main">
                        <span className="history-url">{scan.url}</span>
                        <span className="history-date">{formatDate(scan.createdAt)}</span>
                      </span>
                      <span className={`badge badge-${riskKey(scan.riskLevel)}`}>
                        <span className="badge-dot" />{scan.riskLevel}
                      </span>
                      <span className="history-score">{scan.riskScore}/100</span>
                      <span className="history-chevron"><ChevronRightIcon size={17} /></span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </section>
      </main>
    </div>
  );
}

export default function App() {
  const [user, setUser] = useState(null);
  const [checkingAuth, setCheckingAuth] = useState(true);

  useEffect(() => {
    let cancelled = false;
    api('/auth/me')
      .then((data) => {
        if (!cancelled) setUser(data.user);
      })
      .catch(() => {})
      .finally(() => {
        if (!cancelled) setCheckingAuth(false);
      });

    return () => {
      cancelled = true;
    };
  }, []);

  const handleLogout = useCallback(async () => {
    try {
      await api('/auth/logout', { method: 'POST' });
    } catch {
      // Clear local state even if the network request fails.
    }
    setUser(null);
  }, []);

  if (checkingAuth) {
    return (
      <div className="auth-page">
        <div className="session-check" role="status">Checking your session…</div>
      </div>
    );
  }

  if (!user) return <AuthScreen onAuthenticated={setUser} />;
  return <Dashboard user={user} onLogout={handleLogout} />;
}
