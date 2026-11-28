// Vercel Serverless Function for /api/chat
const {
  VERIFIED_MODEL,
  getVerifiedGroqKey,
  prepareChatMessages
} = require('../lib/groqConfig');

module.exports = async (req, res) => {
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST,OPTIONS');
  res.setHeader(
    'Access-Control-Allow-Headers',
    'X-CSRF-Token, X-Requested-With, Accept, Accept-Version, Content-Length, Content-MD5, Content-Type, Date, X-Api-Version, Authorization'
  );

  if (req.method === 'OPTIONS') {
    return res.status(200).end();
  }

  if (req.method !== 'POST') {
    return res.status(405).json({ error: { message: 'Method not allowed' } });
  }

  const { messages, temperature, stream } = req.body || {};
  if (!messages || !Array.isArray(messages) || messages.length === 0) {
    return res.status(400).json({ error: { message: 'Missing or invalid messages array' } });
  }

  const chatMessages = prepareChatMessages(messages);
  const authHeader = req.headers['authorization'] || '';
  const tokenMatch = authHeader.match(/^Bearer\s+(.+)$/i);
  const activeKey = (tokenMatch && tokenMatch[1] && tokenMatch[1].trim().length > 10)
    ? tokenMatch[1].trim()
    : getVerifiedGroqKey();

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
      return res.status(200).json(data);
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
    if (!res.headersSent) {
      return res.status(502).json({ error: { message: `Backend Groq Gateway Error: ${err.message}` } });
    }
    res.end();
  }
};
