import { useState } from 'react';
import './App.css';
import { analyzeUrlLocally, normalizeUrlInput } from './utils/localAnalysis';

const API_BASE = process.env.REACT_APP_API_BASE || '';
const ENDPOINT = API_BASE ? `${API_BASE}/check-url` : '/check-url';

const scannerTabs = [
  { id: 'email', label: 'Email Scanner' },
  { id: 'url', label: 'URL Scanner' },
  { id: 'monitor', label: 'Typosquat Monitoring' },
  { id: 'takedown', label: 'Takedown' }
];

const sampleUrls = [
  'apple.com/support',
  'github.com/login',
  'secure-verify-wallet-login.net/account/confirm'
];

const statCards = [
  { label: 'Scans Today', value: '18,420' },
  { label: 'Threat Signals', value: '42+' },
  { label: 'Brands Covered', value: '3000+' }
];

function App() {
  const [url, setUrl] = useState('');
  const [status, setStatus] = useState('idle');
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [analysisSource, setAnalysisSource] = useState('');
  const [scannedUrl, setScannedUrl] = useState('');

  const onSubmit = async (event) => {
    event.preventDefault();
    setError('');
    setResult(null);
    setAnalysisSource('');

    const normalized = normalizeUrlInput(url);

    if (normalized.error) {
      setError(normalized.error);
      setStatus('idle');
      return;
    }

    const normalizedUrl = normalized.value;
    setScannedUrl(normalizedUrl.href);
    setStatus('loading');

    try {
      const response = await fetch(ENDPOINT, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ url: normalizedUrl.href })
      });

      let payload = null;
      try {
        payload = await response.json();
      } catch (parseError) {
        payload = null;
      }

      if (!response.ok) {
        throw new Error(payload?.error || 'Unable to analyze the URL right now.');
      }

      setResult(payload);
      setAnalysisSource('api');
      setStatus('done');
    } catch (fetchError) {
      const fallback = analyzeUrlLocally(normalizedUrl);
      setResult(fallback);
      setAnalysisSource('local');
      setStatus('done');
    }
  };

  const onSample = (value) => {
    setUrl(value);
    setError('');
    setResult(null);
    setAnalysisSource('');
    setStatus('idle');
  };

  const isUnsafe = result?.verdict === 'Malicious';

  return (
    <div className="page">
      <div className="announcement">New: Live phishing intelligence and instant URL verdicts are enabled.</div>

      <header className="top-nav">
        <div className="brand-wrap">
          <div className="brand-icon">A</div>
          <div>
            <p className="brand-name">Aegis URL</p>
            <p className="brand-sub">by Sentinel Labs</p>
          </div>
        </div>

        <nav className="nav-links">
          <a href="#scanner">Products</a>
          <a href="#monitoring">Solutions</a>
          <a href="#demo">Demo</a>
          <a href="#deploy">Deploy</a>
        </nav>

        <div className="nav-cta">
          <button className="btn btn-outline" type="button">Login</button>
          <button className="btn btn-solid" type="button">Start Free</button>
        </div>
      </header>

      <main>
        <section className="hero" id="scanner">
          <h1>Detect and Monitor Phishing and Scam URLs</h1>
          <p>
            Scan suspicious links in real time, review confidence, and get clear reasons before anyone clicks.
          </p>

          <div className="tab-row" role="tablist" aria-label="Scanner tools">
            {scannerTabs.map((tab) => (
              <button
                key={tab.id}
                className={`tab-btn ${tab.id === 'url' ? 'active' : ''}`}
                type="button"
                role="tab"
                aria-selected={tab.id === 'url'}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <form className="scan-box" onSubmit={onSubmit}>
            <input
              type="text"
              value={url}
              onChange={(event) => setUrl(event.target.value)}
              placeholder="Scan a URL (example: apple.com/support)"
              aria-label="URL to scan"
              required
            />
            <button className="scan-btn" type="submit" disabled={status === 'loading'}>
              {status === 'loading' ? 'Scanning...' : 'Scan'}
            </button>
          </form>

          <div className="sample-row">
            {sampleUrls.map((sample) => (
              <button key={sample} type="button" onClick={() => onSample(sample)}>
                {sample}
              </button>
            ))}
          </div>

          {error && <p className="scan-error">{error}</p>}

          {result && (
            <article className={`result-card ${isUnsafe ? 'unsafe' : 'safe'}`}>
              <div className="result-head">
                <p className="result-pill">{isUnsafe ? 'UNSAFE' : 'SAFE'}</p>
                <p className="result-confidence">Confidence {result.confidence}%</p>
              </div>
              <h2>{result.verdict}</h2>
              <p className="result-url">{scannedUrl}</p>
              <p className="result-reason">{result.reason}</p>
              <p className="result-source">
                {analysisSource === 'api' ? 'Live API verdict' : 'Local fallback verdict (API unavailable)'}
              </p>
            </article>
          )}

          <div className="stat-grid">
            {statCards.map((stat) => (
              <div className="stat-card" key={stat.label}>
                <p>{stat.label}</p>
                <strong>{stat.value}</strong>
              </div>
            ))}
          </div>
        </section>

        <section className="monitoring" id="monitoring">
          <h3>Interactive Domain Monitoring Preview</h3>
          <p>Track lookalikes, typosquats, and risky hosts from a single dashboard view.</p>

          <div className="mock-window" id="demo">
            <div className="mock-topbar">
              <span />
              <span />
              <span />
              <div className="mock-title">Aegis Interactive Dashboard</div>
            </div>
            <div className="mock-body">
              <aside>
                <p>Dashboard</p>
                <p>Typosquat</p>
                <p>Takedown</p>
                <p>Reports</p>
              </aside>
              <div className="mock-main">
                <div className="risk-banner">
                  <strong>Critical Alerts: 2</strong>
                  <p>New phishing campaigns detected against your monitored domains.</p>
                </div>
                <div className="risk-bars">
                  <div><span className="bar red" style={{ width: '18%' }} />Risk level 5</div>
                  <div><span className="bar orange" style={{ width: '52%' }} />Risk level 4-3</div>
                  <div><span className="bar gray" style={{ width: '30%' }} />Risk level 2-1</div>
                </div>
              </div>
            </div>
          </div>
        </section>

        <section className="deploy" id="deploy">
          <h3>Deploy-Ready Build</h3>
          <p>
            This app is ready for static deployment with built-in fallback scanning, so users still get verdicts
            even if the backend API is down.
          </p>
        </section>
      </main>
    </div>
  );
}

export default App;
