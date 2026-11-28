// Vercel Serverless Function for /api/datasets
const TRAINED_SECURITY_DATASETS = require('../defense/trainedDatasets');

module.exports = (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET,OPTIONS');

  if (req.method === 'OPTIONS') {
    return res.status(200).end();
  }

  const categories = {};
  for (const rule of TRAINED_SECURITY_DATASETS) {
    categories[rule.category] = (categories[rule.category] || 0) + 1;
  }

  return res.status(200).json({
    total: TRAINED_SECURITY_DATASETS.length,
    categories,
    rules: TRAINED_SECURITY_DATASETS
  });
};
