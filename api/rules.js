// Vercel Serverless Function for /api/rules
// Uses /tmp file storage to persist rules and whitelists across warm invocations,
// seeded from the trained security datasets on cold start.
const fs = require('fs');
const path = require('path');
const TRAINED_SECURITY_DATASETS = require('../defense/trainedDatasets');

const RULES_FILE = '/tmp/securellm_rules.json';
const SEED_FILE = path.join(__dirname, '..', 'data', 'rules.json');

function getSeedData() {
  try {
    if (fs.existsSync(SEED_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(SEED_FILE, 'utf8'));
      if (parsed && Array.isArray(parsed.rules) && parsed.rules.length > 0) {
        return { rules: parsed.rules, whitelist: parsed.whitelist || [] };
      }
    }
  } catch (e) {}
  return { rules: [...TRAINED_SECURITY_DATASETS], whitelist: [] };
}

function readData() {
  try {
    if (fs.existsSync(RULES_FILE)) {
      const data = JSON.parse(fs.readFileSync(RULES_FILE, 'utf8'));
      if (Array.isArray(data)) {
        return { rules: data, whitelist: [] };
      }
      return { rules: data.rules || [], whitelist: data.whitelist || [] };
    }
  } catch (e) {
    console.warn('Failed to read rules file:', e.message);
  }
  const seeded = getSeedData();
  writeData(seeded);
  return seeded;
}

function writeData(data) {
  try {
    fs.writeFileSync(RULES_FILE, JSON.stringify(data), 'utf8');
  } catch (e) {
    console.warn('Failed to write rules file:', e.message);
  }
}

module.exports = (req, res) => {
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET,OPTIONS,PATCH,DELETE,POST,PUT');
  res.setHeader(
    'Access-Control-Allow-Headers',
    'X-CSRF-Token, X-Requested-With, Accept, Accept-Version, Content-Length, Content-MD5, Content-Type, Date, X-Api-Version, Authorization, apikey'
  );

  if (req.method === 'OPTIONS') {
    return res.status(200).end();
  }

  if (req.method === 'PUT') {
    const payload = req.body || {};
    const updatedRules = Array.isArray(payload.rules) ? payload.rules : [];
    const updatedWhitelist = Array.isArray(payload.whitelist) ? payload.whitelist : [];

    writeData({ rules: updatedRules, whitelist: updatedWhitelist });
    return res.status(200).json({ status: 'synced', rulesCount: updatedRules.length, whitelistCount: updatedWhitelist.length });
  }

  if (req.method === 'POST') {
    const payload = req.body || {};

    if (payload.rules || payload.whitelist) {
      const current = readData();
      const newRules = Array.isArray(payload.rules) ? payload.rules : current.rules;
      const newWhitelist = Array.isArray(payload.whitelist) ? payload.whitelist : current.whitelist;
      writeData({ rules: newRules, whitelist: newWhitelist });
      return res.status(200).json({ status: 'state_updated' });
    }

    if (payload.patternText) {
      const current = readData();
      const exists = current.rules.some(r => r.id === payload.id);
      if (!exists) {
        current.rules.unshift(payload);
        writeData(current);
      }
    }
    return res.status(200).json({ status: 'rule_saved', id: payload.id || null });
  }

  if (req.method === 'DELETE') {
    writeData({ rules: [], whitelist: [] });
    return res.status(200).json({ status: 'cleared' });
  }

  const current = readData();
  return res.status(200).json(current);
};
