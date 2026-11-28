const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');

const {
  VERIFIED_MODEL,
  getVerifiedGroqKey,
  prepareChatMessages
} = require('./lib/groqConfig');
const TRAINED_SECURITY_DATASETS = require('./defense/trainedDatasets');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json({ limit: '15mb' }));

// Serve static files
app.use(express.static(path.join(__dirname)));

const IS_VERCEL = !!process.env.VERCEL;
const DATA_DIR = IS_VERCEL ? '/tmp' : path.join(__dirname, 'data');
const LOGS_FILE = path.join(DATA_DIR, 'logs.json');
const RULES_STATE_FILE = path.join(DATA_DIR, 'rules_state.json');

// Memory fallbacks for serverless / read-only environments
let inMemoryLogs = [];
let inMemoryDelta = { customRules: [], deletedRuleIds: [], whitelist: [] };

function readJSONFile(filePath, memoryFallback) {
  try {
    if (fs.existsSync(filePath)) {
      return JSON.parse(fs.readFileSync(filePath, 'utf8'));
    }
  } catch (e) {
    console.warn(`Read failed for ${filePath}:`, e.message);
  }
  return memoryFallback;
}

function writeJSONFile(filePath, data) {
  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    fs.writeFileSync(filePath, JSON.stringify(data, null, 2), 'utf8');
  } catch (e) {
    console.warn(`Write to disk failed for ${filePath} (read-only environment):`, e.message);
  }
}

function getDeltaState() {
  const data = readJSONFile(RULES_STATE_FILE, inMemoryDelta);
  return {
    customRules: Array.isArray(data && data.customRules) ? data.customRules : [],
    deletedRuleIds: Array.isArray(data && data.deletedRuleIds) ? data.deletedRuleIds : [],
    whitelist: Array.isArray(data && data.whitelist) ? data.whitelist : []
  };
}

function getFullRulesState() {
  const delta = getDeltaState();
  const deletedSet = new Set(delta.deletedRuleIds);
  const activeTrained = TRAINED_SECURITY_DATASETS.filter(r => !deletedSet.has(r.id));
  return {
    rules: [...delta.customRules, ...activeTrained],
    whitelist: delta.whitelist
  };
}

// API Route: Post new telemetry log entry from user
app.post('/api/logs', (req, res) => {
  const logItem = req.body;
  if (!logItem || !logItem.prompt) {
    return res.status(400).json({ error: 'Invalid log payload' });
  }

  const logs = readJSONFile(LOGS_FILE, inMemoryLogs);
  logs.unshift(logItem);

  if (logs.length > 2000) {
    logs.pop();
  }

  inMemoryLogs = logs;
  writeJSONFile(LOGS_FILE, logs);
  res.json({ status: 'success', id: logItem.id });
});

// API Route: Get all audit logs for Admin Dashboard
app.get('/api/logs', (req, res) => {
  const logs = readJSONFile(LOGS_FILE, inMemoryLogs);
  res.json(logs);
});

// API Route: Delete/Clear logs
app.delete('/api/logs', (req, res) => {
  inMemoryLogs = [];
  writeJSONFile(LOGS_FILE, []);
  res.json({ status: 'cleared' });
});

// API Route: Get active adaptive security rules (supports ?mode=delta for fast polling)
app.get('/api/rules', (req, res) => {
  if (req.query && req.query.mode === 'delta') {
    return res.json(getDeltaState());
  }
  res.json(getFullRulesState());
});

// API Route: Get built-in trained security datasets & category counts
app.get('/api/datasets', (req, res) => {
  const categories = {};
  for (const rule of TRAINED_SECURITY_DATASETS) {
    categories[rule.category] = (categories[rule.category] || 0) + 1;
  }
  res.json({
    total: TRAINED_SECURITY_DATASETS.length,
    categories,
    rules: TRAINED_SECURITY_DATASETS
  });
});

// API Route: Save or sync adaptive rules & whitelist
app.post('/api/rules', (req, res) => {
  const payload = req.body || {};

  if (payload.mode === 'delta' || payload.customRules || payload.deletedRuleIds) {
    const current = getDeltaState();
    const updated = {
      customRules: Array.isArray(payload.customRules) ? payload.customRules : current.customRules,
      deletedRuleIds: Array.isArray(payload.deletedRuleIds) ? payload.deletedRuleIds : current.deletedRuleIds,
      whitelist: Array.isArray(payload.whitelist) ? payload.whitelist : current.whitelist
    };
    inMemoryDelta = updated;
    writeJSONFile(RULES_STATE_FILE, updated);
    return res.json({ status: 'state_updated' });
  }

  if (payload.patternText) {
    const current = getDeltaState();
    const exists = current.customRules.some(r => r.id === payload.id);
    if (!exists) {
      current.customRules.unshift(payload);
    }
    inMemoryDelta = current;
    writeJSONFile(RULES_STATE_FILE, current);
    return res.json({ status: 'rule_saved', id: payload.id });
  }

  return res.status(400).json({ error: 'Invalid rule payload' });
});

// API Route: Full state overwrite (Admin updates / unblocks / whitelisting)
app.put('/api/rules', (req, res) => {
  const payload = req.body || {};
  const customRules = Array.isArray(payload.customRules)
    ? payload.customRules
    : (Array.isArray(payload.rules) ? payload.rules.filter(r => r && !String(r.id).startsWith('rule_trained_')) : []);
  const deletedRuleIds = Array.isArray(payload.deletedRuleIds) ? payload.deletedRuleIds : [];
  const whitelist = Array.isArray(payload.whitelist) ? payload.whitelist : [];

  const updated = { customRules, deletedRuleIds, whitelist };
  inMemoryDelta = updated;
  writeJSONFile(RULES_STATE_FILE, updated);
  res.json({
    status: 'synced',
    rulesCount: customRules.length + TRAINED_SECURITY_DATASETS.length - deletedRuleIds.length,
    customRulesCount: customRules.length,
    whitelistCount: whitelist.length
  });
});

// API Route: Clear custom rules & restore defaults
app.delete('/api/rules', (req, res) => {
  inMemoryDelta = { customRules: [], deletedRuleIds: [], whitelist: [] };
  writeJSONFile(RULES_STATE_FILE, inMemoryDelta);
  res.json({ status: 'cleared' });
});

const VERIFIED_GROQ_KEY = getVerifiedGroqKey();

// API Route: Live Model Status & Connectivity Check
app.get('/api/model-status', async (req, res) => {
  try {
    const upstream = await fetch('https://api.groq.com/openai/v1/models/' + VERIFIED_MODEL, {
      headers: { 'Authorization': `Bearer ${VERIFIED_GROQ_KEY}` }
    });
    if (upstream.ok) {
      const data = await upstream.json();
      return res.json({
        status: 'connected',
        model: VERIFIED_MODEL,
        active: true,
        trainedRulesCount: getFullRulesState().rules.length,
        info: data
      });
    } else {
      return res.status(upstream.status).json({ status: 'error', code: upstream.status });
    }
  } catch (err) {
    return res.status(500).json({ status: 'error', message: err.message });
  }
});

// API Route: Streaming Chat Proxy (Pipes SSE stream directly to browser)
app.post('/api/chat', async (req, res) => {
  const { messages, temperature, stream } = req.body || {};

  if (!messages || !Array.isArray(messages) || messages.length === 0) {
    return res.status(400).json({ error: { message: 'Missing or invalid messages array' } });
  }

  const chatMessages = prepareChatMessages(messages);

  const authHeader = req.headers['authorization'] || '';
  const tokenMatch = authHeader.match(/^Bearer\s+(.+)$/i);
  const activeKey = (tokenMatch && tokenMatch[1] && tokenMatch[1].trim().length > 10)
    ? tokenMatch[1].trim()
    : VERIFIED_GROQ_KEY;

  try {
    const groqRes = await fetch('https://api.groq.com/openai/v1/chat/completions', {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${activeKey}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        model: VERIFIED_MODEL,
        messages: chatMessages,
        temperature: typeof temperature === 'number' ? temperature : 0.7,
        stream: stream !== false
      })
    });

    if (!groqRes.ok) {
      const errJson = await groqRes.json().catch(() => ({}));
      return res.status(groqRes.status).json(errJson);
    }

    if (stream === false) {
      const data = await groqRes.json();
      return res.json(data);
    }

    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    if (typeof res.flushHeaders === 'function') res.flushHeaders();

    const reader = groqRes.body.getReader();

    req.on('close', () => {
      reader.cancel().catch(() => {});
    });

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      res.write(value);
    }
    res.end();

  } catch (err) {
    console.error('Groq proxy error:', err);
    if (!res.headersSent) {
      res.status(502).json({ error: { message: `Backend Groq Gateway Error: ${err.message}` } });
    } else {
      res.end();
    }
  }
});

// Serve frontend for all unmatched routes
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

module.exports = app;

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`====================================================`);
    console.log(`  Secure LLM Production Server running on port ${PORT}`);
    console.log(`  Trained Security Rules Active: ${getFullRulesState().rules.length}`);
    console.log(`  Live Telemetry API: http://localhost:${PORT}/api/logs`);
    console.log(`====================================================`);
  });
}
