// Vercel Serverless Function for /api/rules
// Persists custom rules, deleted built-in rule IDs, and whitelists in /tmp
// while serving all 7,350+ trained dataset rules seamlessly.
const fs = require('fs');
const TRAINED_SECURITY_DATASETS = require('../defense/trainedDatasets');

const DELTA_FILE = '/tmp/securellm_rules_delta.json';

function readDelta() {
  try {
    if (fs.existsSync(DELTA_FILE)) {
      const data = JSON.parse(fs.readFileSync(DELTA_FILE, 'utf8'));
      return {
        customRules: Array.isArray(data && data.customRules) ? data.customRules : [],
        deletedRuleIds: Array.isArray(data && data.deletedRuleIds) ? data.deletedRuleIds : [],
        whitelist: Array.isArray(data && data.whitelist) ? data.whitelist : []
      };
    }
  } catch (e) {
    console.warn('Failed to read delta rules file:', e.message);
  }
  return { customRules: [], deletedRuleIds: [], whitelist: [] };
}

function writeDelta(data) {
  try {
    fs.writeFileSync(DELTA_FILE, JSON.stringify(data), 'utf8');
  } catch (e) {
    console.warn('Failed to write delta rules file:', e.message);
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
    const customRules = Array.isArray(payload.customRules)
      ? payload.customRules
      : (Array.isArray(payload.rules) ? payload.rules.filter(r => r && !String(r.id).startsWith('rule_trained_')) : []);
    const deletedRuleIds = Array.isArray(payload.deletedRuleIds) ? payload.deletedRuleIds : [];
    const whitelist = Array.isArray(payload.whitelist) ? payload.whitelist : [];

    writeDelta({ customRules, deletedRuleIds, whitelist });
    return res.status(200).json({
      status: 'synced',
      rulesCount: customRules.length + TRAINED_SECURITY_DATASETS.length - deletedRuleIds.length,
      customRulesCount: customRules.length,
      whitelistCount: whitelist.length
    });
  }

  if (req.method === 'POST') {
    const payload = req.body || {};

    if (payload.mode === 'delta' || payload.customRules || payload.deletedRuleIds) {
      const current = readDelta();
      const updated = {
        customRules: Array.isArray(payload.customRules) ? payload.customRules : current.customRules,
        deletedRuleIds: Array.isArray(payload.deletedRuleIds) ? payload.deletedRuleIds : current.deletedRuleIds,
        whitelist: Array.isArray(payload.whitelist) ? payload.whitelist : current.whitelist
      };
      writeDelta(updated);
      return res.status(200).json({ status: 'state_updated' });
    }

    if (payload.patternText) {
      const current = readDelta();
      const exists = current.customRules.some(r => r.id === payload.id);
      if (!exists) {
        current.customRules.unshift(payload);
        writeDelta(current);
      }
    }
    return res.status(200).json({ status: 'rule_saved', id: payload.id || null });
  }

  if (req.method === 'DELETE') {
    writeDelta({ customRules: [], deletedRuleIds: [], whitelist: [] });
    return res.status(200).json({ status: 'cleared' });
  }

  const delta = readDelta();
  if (req.query && req.query.mode === 'delta') {
    return res.status(200).json(delta);
  }

  const deletedSet = new Set(delta.deletedRuleIds);
  const activeTrained = TRAINED_SECURITY_DATASETS.filter(r => !deletedSet.has(r.id));
  return res.status(200).json({
    rules: [...delta.customRules, ...activeTrained],
    whitelist: delta.whitelist
  });
};
