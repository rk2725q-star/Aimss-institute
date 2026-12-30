const MAX_MESSAGES = 30;
const MAX_TOKENS_CAP = 8192;
const GEMINI_CHAT_URL = 'https://generativelanguage.googleapis.com/v1beta/openai/chat/completions';
const GEMINI_FALLBACK_MODELS = [
  'gemini-flash-lite-latest',
  'gemini-3.5-flash-lite',
  'gemini-flash-latest'
];

function cleanEnvKey(raw, varName) {
  let k = String(raw || '').trim().replace(/^["']+|["']+$/g, '').trim();
  if (varName && k.startsWith(varName + '=')) {
    k = k.slice(varName.length + 1).trim();
  }
  return k.replace(/^["']+|["']+$/g, '').replace(/\s+/g, '');
}

async function callGemini(geminiKey, reqModel, messages, maxTokens, temperature) {
  const candidates = [];
  if (reqModel && (reqModel.startsWith('gemini-') || reqModel.startsWith('gemma-'))) {
    candidates.push(reqModel);
  }
  for (const m of GEMINI_FALLBACK_MODELS) {
    if (!candidates.includes(m)) candidates.push(m);
  }

  let lastStatus = 502;
  let lastReason = '';
  for (const model of candidates) {
    const payload = { model, messages, max_tokens: maxTokens, stream: false };
    if (typeof temperature === 'number' && Number.isFinite(temperature)) {
      payload.temperature = Math.min(Math.max(temperature, 0), 2);
    }
    try {
      const response = await fetch(GEMINI_CHAT_URL, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${geminiKey}`
        },
        body: JSON.stringify(payload)
      });
      if (response.ok) {
        return { ok: true, status: 200, data: await response.json() };
      }
      lastStatus = response.status;
      try {
        const rawErr = await response.text();
        const parsedErr = JSON.parse(rawErr);
        const msg = Array.isArray(parsedErr) ? parsedErr[0]?.error?.message : parsedErr?.error?.message;
        if (msg) lastReason = String(msg).replaceAll(geminiKey, '[REDACTED]').slice(0, 180);
      } catch (_) {}
      if ([404, 429, 500, 502, 503, 504].includes(response.status)) {
        continue;
      }
      break;
    } catch (_) {
      continue;
    }
  }
  const suffix = lastReason ? ` (${lastReason})` : '';
  return { ok: false, status: 502, error: `Upstream Gemini service returned HTTP ${lastStatus}${suffix}` };
}

export default async function handler(req, res) {
  if (req.method === 'OPTIONS') {
    return res.status(204).end();
  }

  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  try {
    const authHeader = req.headers.authorization;
    const hasCustomKey =
      typeof authHeader === 'string' &&
      authHeader.startsWith('Bearer nvapi-') &&
      authHeader.length > 20 &&
      authHeader.length < 256;

    const body = req.body && typeof req.body === 'object' ? req.body : null;
    if (!body || !Array.isArray(body.messages) || body.messages.length === 0 || body.messages.length > MAX_MESSAGES) {
      return res.status(400).json({ error: 'Invalid messages payload' });
    }

    const reqModel = typeof body.model === 'string' && body.model.trim() ? body.model.trim().slice(0, 120) : '';
    const messages = body.messages.map((m) => ({
      role: m?.role === 'system' || m?.role === 'assistant' ? m.role : 'user',
      content: typeof m?.content === 'string' ? m.content.slice(0, 32000) : ''
    }));
    const maxTokens = Math.min(Math.max(Number(body.max_tokens) || 1024, 1), MAX_TOKENS_CAP);
    const temperature = typeof body.temperature === 'number' && Number.isFinite(body.temperature) ? body.temperature : undefined;

    const geminiKey = cleanEnvKey(process.env.GEMINI_API_KEY, 'GEMINI_API_KEY');
    const nvidiaKey = cleanEnvKey(process.env.NVIDIA_API_KEY, 'NVIDIA_API_KEY');
    const cfAccount = String(process.env.CLOUDFLARE_ACCOUNT_ID || process.env.R2_ACCOUNT_ID || '').trim();
    const cfAiToken = cleanEnvKey(process.env.CLOUDFLARE_AI_TOKEN, 'CLOUDFLARE_AI_TOKEN');

    if (!hasCustomKey && geminiKey) {
      const result = await callGemini(geminiKey, reqModel, messages, maxTokens, temperature);
      if (result.ok) {
        return res.status(200).json(result.data);
      }
      return res.status(result.status).json({ error: result.error });
    }

    if (!hasCustomKey && !nvidiaKey && cfAccount && cfAiToken) {
      const cfModel = reqModel.startsWith('@cf/') ? reqModel : '@cf/meta/llama-3.1-8b-instruct';
      const cfResp = await fetch(`https://api.cloudflare.com/client/v4/accounts/${cfAccount}/ai/v1/chat/completions`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${cfAiToken}` },
        body: JSON.stringify({ model: cfModel, messages, max_tokens: Math.min(maxTokens, 4096), stream: false })
      });
      if (!cfResp.ok) {
        return res.status(502).json({ error: `Upstream Cloudflare Workers AI returned HTTP ${cfResp.status}` });
      }
      return res.status(200).json(await cfResp.json());
    }

    if (!hasCustomKey && !nvidiaKey) {
      return res.status(503).json({ error: 'AI service key is not configured on the server' });
    }

    const nvidiaAuth = hasCustomKey ? authHeader : `Bearer ${nvidiaKey}`;
    const sanitizedPayload = {
      model: reqModel || 'z-ai/glm-5.1',
      messages,
      max_tokens: maxTokens,
      stream: false
    };
    if (temperature !== undefined) {
      sanitizedPayload.temperature = Math.min(Math.max(temperature, 0), 2);
    }

    const response = await fetch('https://integrate.api.nvidia.com/v1/chat/completions', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: nvidiaAuth
      },
      body: JSON.stringify(sanitizedPayload)
    });

    if (!response.ok) {
      // If a stale/revoked client custom key failed and server Gemini key is configured, auto-fallback to Gemini.
      if (hasCustomKey && geminiKey) {
        const fb = await callGemini(geminiKey, reqModel, messages, maxTokens, temperature);
        if (fb.ok) {
          return res.status(200).json(fb.data);
        }
      }
      return res.status(502).json({ error: `Upstream AI service returned HTTP ${response.status}` });
    }

    const data = await response.json();
    return res.status(200).json(data);
  } catch (err) {
    console.error('[api/ai] Error:', err?.message || err);
    return res.status(500).json({ error: 'Unexpected AI proxy error' });
  }
}
