import { analyzeUrl } from '../server/src/services/analyzer.js';
import { normalizeUrl } from '../server/src/utils/urlUtils.js';

export default function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');

  if (req.method === 'OPTIONS') {
    res.status(200).end();
    return;
  }

  if (req.method !== 'POST') {
    res.status(405).json({ error: 'Method not allowed.' });
    return;
  }

  const { url } = req.body || {};
  const { value, error } = normalizeUrl(url);

  if (error) {
    res.status(400).json({ error });
    return;
  }

  const analysis = analyzeUrl(value);
  res.status(200).json(analysis);
}
