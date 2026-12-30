/**
 * Vercel Serverless Function — Razorpay Orders & Signature Verification (/api/razorpay/*)
 */
import crypto from 'node:crypto';

function getRazorpayKeys() {
  const keyId = (process.env.RAZORPAY_KEY_ID || '').trim();
  const keySecret = (process.env.RAZORPAY_KEY_SECRET || '').trim();
  if (!keyId || !keySecret) return null;
  return { keyId, keySecret };
}

export const config = { api: { bodyParser: false } };

async function readRawBody(req) {
  if (Buffer.isBuffer(req.body)) return req.body;
  if (typeof req.body === 'string') return Buffer.from(req.body, 'utf8');
  const chunks = [];
  for await (const c of req) chunks.push(c);
  if (chunks.length > 0) return Buffer.concat(chunks);
  if (req.body && typeof req.body === 'object') return Buffer.from(JSON.stringify(req.body), 'utf8');
  return Buffer.alloc(0);
}

async function readJsonBody(req) {
  const raw = (await readRawBody(req)).toString('utf8');
  return raw ? JSON.parse(raw) : {};
}

export default async function handler(req, res) {
  const url = new URL(req.url, 'http://localhost');
  const route = '/' + (url.searchParams.get('route') || url.pathname.replace(/^\/api\/razorpay\/?/, '')).replace(/^\/+/, '');
  const keys = getRazorpayKeys();

  if (req.method === 'GET' && route === '/config') {
    return res.status(200).json({
      configured: Boolean(keys),
      keyId: keys ? keys.keyId : null,
    });
  }

  if (req.method === 'POST' && route === '/webhook') {
    const webhookSecret = (process.env.RAZORPAY_WEBHOOK_SECRET || '').trim();
    if (!webhookSecret) {
      return res.status(503).json({ error: 'RAZORPAY_WEBHOOK_SECRET is not configured.' });
    }
    try {
      const rawBuf = await readRawBody(req);
      const signature = String(req.headers['x-razorpay-signature'] || '').trim();
      if (!signature) {
        return res.status(400).json({ error: 'Missing X-Razorpay-Signature header.' });
      }
      const expected = crypto
        .createHmac('sha256', webhookSecret)
        .update(rawBuf)
        .digest('hex');
      const sigBuf = Buffer.from(signature, 'utf8');
      const expBuf = Buffer.from(expected, 'utf8');
      if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
        return res.status(400).json({ error: 'Invalid webhook signature.' });
      }
      const event = JSON.parse(rawBuf.toString('utf8') || '{}');
      const payEntity = event?.payload?.payment?.entity || {};
      return res.status(200).json({
        received: true,
        event: event?.event || 'unknown',
        paymentId: payEntity.id || null,
        orderId: payEntity.order_id || null,
      });
    } catch {
      return res.status(400).json({ error: 'Invalid webhook payload.' });
    }
  }

  if (!keys) {
    return res.status(503).json({ error: 'Razorpay keys are not configured on server.' });
  }

  if (req.method === 'POST' && route === '/create-order') {
    try {
      const body = await readJsonBody(req);
      const amountInr = Number(body.amountInr || 0);
      if (!Number.isFinite(amountInr) || amountInr <= 0 || amountInr > 500000) {
        return res.status(400).json({ error: 'Invalid payment amount.' });
      }

      const amountPaise = Math.round(amountInr * 100);
      const receipt = ('rcpt_' + Date.now().toString(36) + '_' + Math.random().toString(36).slice(2, 6)).slice(0, 40);
      const auth = Buffer.from(`${keys.keyId}:${keys.keySecret}`).toString('base64');

      const notes = {};
      if (body.metadata && typeof body.metadata === 'object') {
        for (const [k, v] of Object.entries(body.metadata).slice(0, 10)) {
          notes[String(k).slice(0, 40)] = String(v ?? '').slice(0, 200);
        }
      }

      const rzpResp = await fetch('https://api.razorpay.com/v1/orders', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Basic ${auth}`,
        },
        body: JSON.stringify({
          amount: amountPaise,
          currency: 'INR',
          receipt,
          notes,
        }),
      });

      const order = await rzpResp.json().catch(() => ({}));
      if (!rzpResp.ok || !order.id) {
        return res.status(502).json({ error: order?.error?.description || 'Failed to create Razorpay order.' });
      }

      return res.status(200).json({
        orderId: order.id,
        amount: order.amount,
        currency: order.currency || 'INR',
        keyId: keys.keyId,
      });
    } catch {
      return res.status(500).json({ error: 'Unexpected Razorpay order error.' });
    }
  }

  if (req.method === 'POST' && route === '/verify') {
    try {
      const body = await readJsonBody(req);
      const orderId = String(body.razorpay_order_id || '').trim();
      const paymentId = String(body.razorpay_payment_id || '').trim();
      const signature = String(body.razorpay_signature || '').trim();

      if (!orderId || !paymentId || !signature) {
        return res.status(400).json({ verified: false, error: 'Missing Razorpay verification fields.' });
      }

      const expected = crypto
        .createHmac('sha256', keys.keySecret)
        .update(`${orderId}|${paymentId}`)
        .digest('hex');

      const sigBuf = Buffer.from(signature, 'utf8');
      const expBuf = Buffer.from(expected, 'utf8');
      const match = sigBuf.length === expBuf.length && crypto.timingSafeEqual(sigBuf, expBuf);

      if (!match) {
        return res.status(400).json({ verified: false, error: 'Invalid payment signature.' });
      }

      return res.status(200).json({
        verified: true,
        razorpay_order_id: orderId,
        razorpay_payment_id: paymentId,
      });
    } catch {
      return res.status(500).json({ verified: false, error: 'Verification error.' });
    }
  }

  return res.status(404).json({ error: 'Not found.' });
}
