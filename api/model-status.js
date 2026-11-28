// Vercel Serverless Function for /api/model-status
const { VERIFIED_MODEL, getVerifiedGroqKey } = require('../lib/groqConfig');
const TRAINED_SECURITY_DATASETS = require('../defense/trainedDatasets');

module.exports = async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET,OPTIONS');

  if (req.method === 'OPTIONS') {
    return res.status(200).end();
  }

  try {
    const upstream = await fetch('https://api.groq.com/openai/v1/models/' + VERIFIED_MODEL, {
      headers: { 'Authorization': `Bearer ${getVerifiedGroqKey()}` }
    });
    if (upstream.ok) {
      const data = await upstream.json();
      return res.status(200).json({
        status: 'connected',
        model: VERIFIED_MODEL,
        active: true,
        trainedRulesCount: TRAINED_SECURITY_DATASETS.length,
        info: data
      });
    }
    return res.status(upstream.status).json({ status: 'error', code: upstream.status });
  } catch (err) {
    return res.status(500).json({ status: 'error', message: err.message });
  }
};
