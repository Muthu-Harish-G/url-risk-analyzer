import { isIP } from 'node:net';

const SUSPICIOUS_TLDS = new Set([
  'zip', 'mov', 'xyz', 'top', 'club', 'work', 'click', 'link', 'gq', 'tk', 'ml', 'cf', 'ga',
  'buzz', 'cam', 'rest', 'fit', 'icu', 'cyou', 'sbs', 'lol', 'monster', 'quest', 'cfd',
]);

const SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'cutt.ly', 'shorturl.at', 'rb.gy',
  'ow.ly', 'buff.ly', 'rebrand.ly', 't.ly', 's.id', 'tiny.cc', 'lnkd.in', 'shorte.st',
  'adf.ly', 'bit.do', 'mcaf.ee', 'su.pr', 'bl.ink',
]);

const SENSITIVE_WORDS = [
  'login', 'signin', 'verify', 'secure', 'account', 'update', 'password', 'banking', 'wallet',
  'confirm', 'recover', 'unlock', 'billing', 'invoice', 'support', 'security', 'alert',
  'suspended', 'prize', 'free', 'gift', 'bonus', 'crypto', 'claim', 'winner',
];

const EXECUTABLE_EXTENSIONS = /\.(exe|scr|bat|cmd|msi|apk|jar|vbs|ps1|zip|rar|7z|iso|docm|xlsm)$/i;
const REDIRECT_PARAMS = new Set(['url', 'redirect', 'next', 'return', 'goto', 'target', 'dest', 'destination', 'continue', 'r']);

export function validateUrl(input) {
  if (typeof input !== 'string') return { error: 'Enter a URL to analyze.' };

  const raw = input.trim();
  if (!raw) return { error: 'Enter a URL to analyze.' };
  if (raw.length > 2048) return { error: 'URL must be 2,048 characters or fewer.' };

  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    return { error: 'Enter a valid URL, for example https://example.com.' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { error: 'Only http:// and https:// URLs are supported.' };
  }
  if (!parsed.hostname) return { error: 'Enter a valid URL with a hostname.' };
  if (parsed.hostname.length > 253) return { error: 'URL hostname is too long.' };

  return { url: parsed.href };
}

export function analyzeUrl(url) {
  const parsed = new URL(url);
  const hostname = parsed.hostname.toLowerCase();
  const host = hostname.replace(/^\[|\]$/g, '');
  const hostNoWww = hostname.replace(/^www\./, '');
  const pathAndQuery = `${parsed.pathname}${parsed.search}`.toLowerCase();
  const labels = hostname.split('.').filter(Boolean);
  const signals = [];
  const add = (code, label, points) => signals.push({ code, label, points });

  if (parsed.protocol === 'http:') {
    add('http', 'Uses unencrypted HTTP instead of HTTPS', 10);
  }

  if (isIP(host)) {
    add('ip-host', 'Hostname is a raw IP address', 25);
  }

  const authority = url.split('://')[1]?.split(/[/?#]/)[0] ?? '';
  if (parsed.username || parsed.password || authority.includes('@')) {
    add('at-symbol', 'URL contains an "@" that can hide the real destination', 25);
  }

  if (hostname.includes('xn--')) {
    add('punycode', 'Uses punycode, which can imitate well-known brand names', 15);
  }

  const tld = labels.at(-1) ?? '';
  if (SUSPICIOUS_TLDS.has(tld)) {
    add('suspicious-tld', `Uses a top-level domain often associated with abuse (.${tld})`, 20);
  }

  if (SHORTENERS.has(hostNoWww)) {
    add('shortener', 'Uses a link shortener that hides the final destination', 15);
  }

  const hostParts = hostname.split(/[.-]/).filter(Boolean);
  const hostKeywords = [...new Set(SENSITIVE_WORDS.filter((word) => hostParts.includes(word)))];
  const pathTokens = new Set(pathAndQuery.split(/[^a-z0-9]+/).filter(Boolean));
  const pathKeywords = [...new Set(SENSITIVE_WORDS.filter((word) => pathTokens.has(word)))];
  const allKeywords = new Set([...hostKeywords, ...pathKeywords]);

  if (hostKeywords.length) {
    add('host-keyword', `Hostname contains a sensitive keyword (${hostKeywords.join(', ')})`, 20);
  }
  if (pathKeywords.length) {
    add('path-keyword', `Path or query contains a sensitive keyword (${pathKeywords.join(', ')})`, 10);
  }
  if (allKeywords.size >= 2) {
    add('keyword-cluster', 'Combines multiple urgency or credential-related keywords', 10);
  }

  if (!isIP(host) && labels.length - 2 >= 3) {
    add('subdomains', 'Uses an unusually deep subdomain chain', 10);
  }

  if ((hostname.match(/-/g) ?? []).length >= 3) {
    add('hyphens', 'Hostname contains an unusual number of hyphens', 10);
  }

  if (parsed.port && !['80', '443'].includes(parsed.port)) {
    add('port', `Uses a non-standard network port (${parsed.port})`, 10);
  }

  if (hostname.length > 40) {
    add('long-hostname', 'Hostname is unusually long', 10);
  }

  if (url.length > 120) {
    add('long-url', 'URL is unusually long', 5);
  }

  const domainLabel = labels.length >= 2 ? labels[labels.length - 2] : labels[0] ?? '';
  if ((domainLabel.match(/\d/g) ?? []).length >= 3) {
    add('digits', 'Domain name contains an unusual number of digits', 8);
  }

  if ((url.match(/%[0-9a-f]{2}/gi) ?? []).length >= 3) {
    add('encoded', 'URL contains multiple encoded characters that obscure its destination', 5);
  }

  if ([...parsed.searchParams.keys()].length >= 5) {
    add('query-params', 'URL contains an unusually high number of query parameters', 5);
  }

  const redirectKey = [...parsed.searchParams.keys()].find((key) => REDIRECT_PARAMS.has(key.toLowerCase()));
  if (redirectKey) {
    add('redirect-param', `Contains a redirect parameter (${redirectKey}) that may lead to another site`, 10);
  }

  if (EXECUTABLE_EXTENSIONS.test(parsed.pathname)) {
    add('file-download', 'Links directly to a downloadable or executable file', 15);
  }

  signals.sort((a, b) => b.points - a.points);

  const riskScore = Math.min(100, signals.reduce((total, signal) => total + signal.points, 0));
  const riskLevel = riskScore >= 60 ? 'High' : riskScore >= 30 ? 'Medium' : 'Low';
  const codes = new Set(signals.map((signal) => signal.code));
  const recommendations = [];

  if (riskLevel === 'High') {
    recommendations.push('Do not open this link or enter any personal, login, or payment details.');
  } else if (riskLevel === 'Medium') {
    recommendations.push('Treat this link as suspicious until you verify it through an official channel.');
  } else {
    recommendations.push('No major red flags were found, but stay cautious with unexpected links.');
  }

  if (codes.has('http')) recommendations.push('Use an HTTPS link and check for the padlock before sharing sensitive information.');
  if (codes.has('shortener')) recommendations.push('Expand the shortened link and confirm the final destination before opening it.');
  if (codes.has('ip-host')) recommendations.push('Prefer a recognizable domain name over a raw IP address.');
  if (codes.has('punycode')) recommendations.push('Check the domain spelling carefully; punycode can imitate well-known brands.');
  if (codes.has('suspicious-tld')) recommendations.push('Be extra cautious with unfamiliar or low-cost top-level domains.');
  if (codes.has('host-keyword') || codes.has('path-keyword') || codes.has('keyword-cluster')) {
    recommendations.push('Verify account or payment requests by visiting the organization’s official website or app directly.');
  }
  if (codes.has('file-download')) recommendations.push('Avoid downloading or running files from links you did not expect.');
  if (codes.has('at-symbol')) recommendations.push('Ignore links that use an "@" symbol to hide the real destination.');
  if (codes.has('redirect-param')) recommendations.push('Check where the redirect parameter leads before continuing.');
  if (codes.has('port')) recommendations.push('Avoid links that use unusual network ports.');

  return {
    url: parsed.href,
    riskScore,
    riskLevel,
    signals,
    recommendations: recommendations.slice(0, 5),
  };
}
