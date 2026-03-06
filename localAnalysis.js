const MAX_URL_LENGTH = 2048;
const SUSPICIOUS_KEYWORDS = [
  'login',
  'verify',
  'bank',
  'secure',
  'update',
  'free',
  'bonus',
  'signin',
  'account',
  'confirm',
  'password',
  'billing',
  'wallet',
  'support'
];

function isIpAddress(hostname) {
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname);
}

function countSubdomains(hostname) {
  const parts = hostname.split('.').filter(Boolean);
  return Math.max(0, parts.length - 2);
}

function shannonEntropy(value) {
  if (!value) {
    return 0;
  }

  const counts = new Map();
  for (const char of value) {
    counts.set(char, (counts.get(char) || 0) + 1);
  }

  const length = value.length;
  let entropy = 0;
  for (const count of counts.values()) {
    const probability = count / length;
    entropy -= probability * Math.log2(probability);
  }

  return entropy;
}

function digitRatio(value) {
  if (!value) {
    return 0;
  }

  const digits = value.replace(/\D/g, '').length;
  return digits / value.length;
}

export function normalizeUrlInput(input) {
  if (typeof input !== 'string') {
    return { error: 'A valid URL string is required.' };
  }

  const trimmed = input.trim();
  if (!trimmed) {
    return { error: 'URL is required.' };
  }

  if (trimmed.length > MAX_URL_LENGTH) {
    return { error: 'URL is too long.' };
  }

  const withProtocol = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;

  let parsed;
  try {
    parsed = new URL(withProtocol);
  } catch (error) {
    return { error: 'Invalid URL format. Try something like example.com or https://example.com.' };
  }

  if (!['http:', 'https:'].includes(parsed.protocol)) {
    return { error: 'Only http and https URLs are supported.' };
  }

  if (!parsed.hostname || !parsed.hostname.includes('.')) {
    return { error: 'Enter a valid domain like example.com.' };
  }

  return { value: parsed };
}

function extractUrlSignals(url) {
  const hostname = url.hostname.toLowerCase();
  const path = url.pathname.toLowerCase();
  const query = url.search.toLowerCase();
  const combined = `${hostname}${path}${query}`;

  const suspiciousKeywords = SUSPICIOUS_KEYWORDS.filter((keyword) => combined.includes(keyword));

  return {
    protocol: url.protocol,
    hostname,
    length: url.href.length,
    hasIp: isIpAddress(hostname),
    subdomainCount: countSubdomains(hostname),
    hyphenCount: (hostname.match(/-/g) || []).length,
    containsAt: url.href.includes('@'),
    hasPunycode: hostname.includes('xn--'),
    suspiciousKeywords,
    digitRatio: digitRatio(hostname + path),
    entropy: shannonEntropy(hostname + path)
  };
}

function predict(url) {
  const signals = extractUrlSignals(url);
  let score = 0;

  if (signals.hasIp) {
    score += 30;
  }

  if (signals.suspiciousKeywords.length > 0) {
    score += Math.min(45, signals.suspiciousKeywords.length * 15);
  }

  if (signals.length > 85) {
    score += 12;
  }

  if (signals.subdomainCount >= 3) {
    score += 12;
  }

  if (signals.containsAt) {
    score += 35;
  }

  if (signals.hasPunycode) {
    score += 18;
  }

  if (signals.entropy > 3.6) {
    score += 12;
  }

  if (signals.digitRatio > 0.3) {
    score += 10;
  }

  if (signals.hyphenCount >= 3) {
    score += 8;
  }

  if (signals.protocol === 'http:') {
    score += 6;
  }

  if (signals.containsAt) {
    score = Math.max(score, 60);
  }

  score = Math.min(100, score);

  return {
    score,
    signals
  };
}

export function analyzeUrlLocally(url) {
  const { score, signals } = predict(url);
  const verdict = score >= 50 ? 'Malicious' : 'Safe';
  const confidence = Math.round(
    Math.min(98, Math.max(55, score + (score >= 50 ? 12 : 6)))
  );

  const reasons = [];

  if (signals.suspiciousKeywords.length > 0) {
    reasons.push(`Suspicious keywords detected: ${signals.suspiciousKeywords.join(', ')}.`);
  }

  if (signals.hasIp) {
    reasons.push('Uses an IP address instead of a domain name.');
  }

  if (signals.subdomainCount >= 3) {
    reasons.push('Unusually deep subdomain nesting.');
  }

  if (signals.length > 85) {
    reasons.push('URL length is unusually long.');
  }

  if (signals.containsAt) {
    reasons.push('Contains an @ symbol which can obscure the true destination.');
  }

  if (signals.hasPunycode) {
    reasons.push('Punycode detected which can be used for lookalike domains.');
  }

  if (signals.entropy > 3.6 || signals.digitRatio > 0.3) {
    reasons.push('High randomness in the hostname or path.');
  }

  if (signals.hyphenCount >= 3) {
    reasons.push('Excessive hyphen usage in the domain name.');
  }

  if (signals.protocol === 'http:') {
    reasons.push('Non-encrypted HTTP protocol used.');
  }

  if (reasons.length === 0) {
    reasons.push('No high-risk patterns detected.');
  }

  return {
    verdict,
    confidence,
    reason: reasons.join(' ')
  };
}
