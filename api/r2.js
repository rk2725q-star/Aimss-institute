/**
 * Vercel Serverless Function — Cloudflare R2 S3-compatible proxy (/api/r2/*)
 * Uses Node.js built-in node:crypto for AWS SigV4 signing (zero npm dependencies).
 */
import crypto from 'node:crypto';
import { Readable } from 'node:stream';

const SUPABASE_URL = (process.env.SUPABASE_URL || 'https://pgrjzsqylhchmelmwhkv.supabase.co').replace(/\/+$/, '');
const SUPABASE_ANON_KEY = process.env.SUPABASE_ANON_KEY || 'sb_publishable_iw8Pmvpylj0rGyl5Bs_19w_SEdfUdYh';

function getR2Config() {
  const endpoint = (process.env.R2_ENDPOINT || '').trim().replace(/\/+$/, '');
  const bucket = (process.env.R2_BUCKET || '').trim();
  const accessKey = (process.env.R2_ACCESS_KEY_ID || '').trim();
  const secretKey = (process.env.R2_SECRET_ACCESS_KEY || '').trim();
  if (!endpoint || !bucket || !accessKey || !secretKey) return null;
  return {
    endpoint,
    host: new URL(endpoint).host,
    bucket,
    accessKey,
    secretKey,
  };
}

function rfc3986(str) {
  return encodeURIComponent(str).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
}

function hmacSha256(key, msg) {
  return crypto.createHmac('sha256', key).update(msg).digest();
}

function signR2Request(cfg, method, objectPath, queryParams = {}, extraHeaders = {}) {
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);
  const payloadHash = 'UNSIGNED-PAYLOAD';

  const encodedPath =
    '/' +
    objectPath
      .replace(/^\/+/, '')
      .split('/')
      .filter((s) => s !== '')
      .map(rfc3986)
      .join('/');

  const canonicalQs = Object.entries(queryParams)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => `${rfc3986(k)}=${rfc3986(String(v))}`)
    .join('&');

  const signedMap = {
    host: cfg.host,
    'x-amz-content-sha256': payloadHash,
    'x-amz-date': amzDate,
  };
  const signedKeys = Object.keys(signedMap).sort();
  const canonicalHeaders = signedKeys.map((k) => `${k}:${signedMap[k]}\n`).join('');
  const signedHeaders = signedKeys.join(';');

  const canonicalReq = `${method}\n${encodedPath}\n${canonicalQs}\n${canonicalHeaders}\n${signedHeaders}\n${payloadHash}`;
  const scope = `${dateStamp}/auto/s3/aws4_request`;
  const reqHash = crypto.createHash('sha256').update(canonicalReq).digest('hex');
  const stringToSign = `AWS4-HMAC-SHA256\n${amzDate}\n${scope}\n${reqHash}`;

  const kDate = hmacSha256('AWS4' + cfg.secretKey, dateStamp);
  const kRegion = hmacSha256(kDate, 'auto');
  const kService = hmacSha256(kRegion, 's3');
  const kSigning = hmacSha256(kService, 'aws4_request');
  const signature = crypto.createHmac('sha256', kSigning).update(stringToSign).digest('hex');

  const url = `${cfg.endpoint}${encodedPath}${canonicalQs ? `?${canonicalQs}` : ''}`;
  return {
    url,
    headers: {
      Host: cfg.host,
      'x-amz-date': amzDate,
      'x-amz-content-sha256': payloadHash,
      Authorization: `AWS4-HMAC-SHA256 Credential=${cfg.accessKey}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
      ...extraHeaders,
    },
  };
}

async function r2Fetch(cfg, method, key = '', queryParams = {}, body = undefined, extraHeaders = {}) {
  const objectPath = `/${cfg.bucket}${key ? `/${key.replace(/^\/+/, '')}` : ''}`;
  const { url, headers } = signR2Request(cfg, method, objectPath, queryParams, extraHeaders);
  return fetch(url, { method, headers, body });
}

function sanitizeKey(raw) {
  if (!raw) return null;
  const cleaned = String(raw).replace(/\\/g, '/').replace(/^\/+/, '').trim();
  if (!cleaned || cleaned.includes('\0')) return null;
  if (cleaned.split('/').some((p) => p === '' || p === '.' || p === '..')) return null;
  return cleaned;
}

function sanitizePrefix(raw) {
  if (!raw) return '';
  const cleaned = String(raw).replace(/\\/g, '/').replace(/^\/+|\/+$/g, '').trim();
  if (!cleaned || cleaned.includes('\0')) return '';
  if (cleaned.split('/').some((p) => p === '.' || p === '..')) return '';
  return cleaned;
}

function displayName(key) {
  const base = key.split('/').pop() || key;
  return base.replace(/^\d+_/, '');
}

function mimeFromName(name) {
  const ext = (name.split('.').pop() || '').toLowerCase();
  const map = {
    pdf: 'application/pdf',
    doc: 'application/msword',
    docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    ppt: 'application/vnd.ms-powerpoint',
    pptx: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
    xls: 'application/vnd.ms-excel',
    xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    jpg: 'image/jpeg',
    jpeg: 'image/jpeg',
    png: 'image/png',
    gif: 'image/gif',
    webp: 'image/webp',
    txt: 'text/plain',
    mp4: 'video/mp4',
    mp3: 'audio/mpeg',
  };
  return map[ext] || 'application/octet-stream';
}

function parseListXml(xml) {
  const folders = [];
  const files = [];
  for (const m of xml.matchAll(/<CommonPrefixes>\s*<Prefix>([\s\S]*?)<\/Prefix>\s*<\/CommonPrefixes>/g)) {
    const p = m[1].replace(/\/$/, '');
    if (p) folders.push({ name: p.split('/').pop(), path: p });
  }
  for (const m of xml.matchAll(/<Contents>([\s\S]*?)<\/Contents>/g)) {
    const block = m[1];
    const key = (block.match(/<Key>([\s\S]*?)<\/Key>/) || [])[1] || '';
    if (!key || key.endsWith('/.emptyFolderPlaceholder') || key === '.emptyFolderPlaceholder') continue;
    const size = Number((block.match(/<Size>([\s\S]*?)<\/Size>/) || [])[1] || 0);
    const modified = (block.match(/<LastModified>([\s\S]*?)<\/LastModified>/) || [])[1] || '';
    const name = key.split('/').pop();
    files.push({
      id: key,
      name,
      displayName: displayName(key),
      mimeType: mimeFromName(name),
      size,
      createdTime: modified,
      path: key,
      isChunked: false,
    });
  }
  const isTruncated = /<IsTruncated>true<\/IsTruncated>/i.test(xml);
  const nextToken = (xml.match(/<NextContinuationToken>([\s\S]*?)<\/NextContinuationToken>/) || [])[1] || '';
  return { folders, files, isTruncated, nextToken };
}

async function authenticate(req, requireWriter) {
  const auth = req.headers.authorization || '';
  const url = new URL(req.url, 'http://localhost');
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : (url.searchParams.get('token') || '').trim();
  if (!token) return { ok: false, status: 401, error: 'Missing authentication token.' };

  const userResp = await fetch(`${SUPABASE_URL}/auth/v1/user`, {
    headers: { apikey: SUPABASE_ANON_KEY, Authorization: `Bearer ${token}` },
  });
  if (!userResp.ok) return { ok: false, status: 401, error: 'Invalid or expired session.' };
  const user = await userResp.json();
  if (!user?.id) return { ok: false, status: 401, error: 'User not found.' };

  let role = 'student';
  const profResp = await fetch(
    `${SUPABASE_URL}/rest/v1/profiles?id=eq.${encodeURIComponent(user.id)}&select=role`,
    { headers: { apikey: SUPABASE_ANON_KEY, Authorization: `Bearer ${token}` } }
  );
  if (profResp.ok) {
    const rows = await profResp.json();
    if (rows?.[0]?.role) role = rows[0].role;
  }
  if (requireWriter && !['teacher', 'admin'].includes(role)) {
    return { ok: false, status: 403, error: 'Only teachers or admins can modify files.' };
  }
  return { ok: true, role };
}

export const config = { api: { bodyParser: false } };

async function readRawBody(req) {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  return Buffer.concat(chunks);
}

export default async function handler(req, res) {
  const cfg = getR2Config();
  if (!cfg) return res.status(503).json({ error: 'Cloudflare R2 is not configured.' });

  const url = new URL(req.url, 'http://localhost');
  const route = '/' + (url.searchParams.get('route') || url.pathname.replace(/^\/api\/r2\/?/, '')).replace(/^\/+/, '');
  const isWrite = req.method === 'POST' || req.method === 'PUT' || req.method === 'DELETE';

  const auth = await authenticate(req, isWrite);
  if (!auth.ok) return res.status(auth.status).json({ error: auth.error });

  if (req.method === 'GET' && (route === '/list' || route === '/list-all')) {
    const prefix = sanitizePrefix(url.searchParams.get('prefix'));
    const listPrefix = prefix ? `${prefix}/` : '';
    const folders = [];
    const files = [];
    let continuation = '';

    do {
      const qp = { 'list-type': '2', 'max-keys': '1000' };
      if (listPrefix) qp.prefix = listPrefix;
      if (route === '/list') qp.delimiter = '/';
      if (continuation) qp['continuation-token'] = continuation;

      const r = await r2Fetch(cfg, 'GET', '', qp);
      if (!r.ok) return res.status(502).json({ error: `R2 list error (HTTP ${r.status})` });
      const parsed = parseListXml(await r.text());
      folders.push(...parsed.folders);
      files.push(...parsed.files);
      continuation = route === '/list-all' && parsed.isTruncated ? parsed.nextToken : '';
    } while (continuation);

    folders.sort((a, b) => a.name.localeCompare(b.name));
    files.sort((a, b) => new Date(b.createdTime) - new Date(a.createdTime));
    return res.status(200).json(route === '/list' ? { folders, files, role: auth.role } : { files, role: auth.role });
  }

  if (req.method === 'GET' && route === '/file') {
    const key = sanitizeKey(url.searchParams.get('key'));
    if (!key) return res.status(400).json({ error: 'Invalid file key.' });

    const extra = req.headers.range ? { Range: req.headers.range } : {};
    const r = await r2Fetch(cfg, 'GET', key, {}, undefined, extra);
    if (r.status === 404) return res.status(404).json({ error: 'File not found.' });
    if (!r.ok && r.status !== 206) return res.status(502).json({ error: `R2 fetch error (HTTP ${r.status})` });

    res.status(r.status);
    res.setHeader('Content-Type', r.headers.get('content-type') || mimeFromName(key));
    if (r.headers.get('content-length')) res.setHeader('Content-Length', r.headers.get('content-length'));
    if (r.headers.get('content-range')) res.setHeader('Content-Range', r.headers.get('content-range'));
    res.setHeader('Accept-Ranges', 'bytes');
    res.setHeader('Cache-Control', 'private, max-age=3600');
    const dlName = (url.searchParams.get('name') || displayName(key)).replace(/"/g, '');
    const disp = url.searchParams.get('download') === '1' ? 'attachment' : 'inline';
    res.setHeader('Content-Disposition', `${disp}; filename="${dlName}"`);
    Readable.fromWeb(r.body).pipe(res);
    return;
  }

  if ((req.method === 'PUT' || req.method === 'POST') && route === '/upload') {
    const key = sanitizeKey(url.searchParams.get('key'));
    if (!key) return res.status(400).json({ error: 'Invalid upload key.' });
    const body = await readRawBody(req);
    const ctype = req.headers['content-type'] || mimeFromName(key);
    const r = await r2Fetch(cfg, 'PUT', key, {}, body, { 'Content-Type': ctype });
    if (!r.ok) return res.status(502).json({ error: `R2 upload failed (HTTP ${r.status})` });
    return res.status(200).json({
      success: true,
      file: { id: key, name: key.split('/').pop(), displayName: displayName(key), mimeType: ctype, size: body.length, path: key, isChunked: false },
    });
  }

  if (req.method === 'POST' && route === '/folder') {
    const body = JSON.parse((await readRawBody(req)).toString('utf8') || '{}');
    const norm = sanitizePrefix(body.path);
    if (!norm) return res.status(400).json({ error: 'Invalid folder path.' });
    const r = await r2Fetch(cfg, 'PUT', `${norm}/.emptyFolderPlaceholder`, {}, Buffer.alloc(0), { 'Content-Type': 'text/plain' });
    if (!r.ok) return res.status(502).json({ error: `R2 folder error (HTTP ${r.status})` });
    return res.status(200).json({ success: true, path: norm });
  }

  if (req.method === 'POST' && route === '/move') {
    const body = JSON.parse((await readRawBody(req)).toString('utf8') || '{}');
    const fromKey = sanitizeKey(body.fromPath);
    const toKey = sanitizeKey(body.toPath);
    if (!fromKey || !toKey || fromKey === toKey) return res.status(400).json({ error: 'Invalid source or destination path.' });
    const src = await r2Fetch(cfg, 'GET', fromKey);
    if (!src.ok) return res.status(404).json({ error: 'Source file not found.' });
    const buf = Buffer.from(await src.arrayBuffer());
    const ctype = src.headers.get('content-type') || mimeFromName(toKey);
    await r2Fetch(cfg, 'PUT', toKey, {}, buf, { 'Content-Type': ctype });
    await r2Fetch(cfg, 'DELETE', fromKey);
    return res.status(200).json({ success: true, newPath: toKey });
  }

  if (req.method === 'DELETE' && route === '/file') {
    const key = sanitizeKey(url.searchParams.get('key'));
    if (!key) return res.status(400).json({ error: 'Invalid file key.' });
    await r2Fetch(cfg, 'DELETE', key);
    return res.status(200).json({ success: true });
  }

  if (req.method === 'DELETE' && route === '/folder') {
    const prefix = sanitizePrefix(url.searchParams.get('prefix'));
    if (!prefix) return res.status(400).json({ error: 'Invalid folder prefix.' });
    let continuation = '';
    do {
      const qp = { 'list-type': '2', prefix: `${prefix}/`, 'max-keys': '1000' };
      if (continuation) qp['continuation-token'] = continuation;
      const r = await r2Fetch(cfg, 'GET', '', qp);
      const parsed = parseListXml(await r.text());
      for (const f of parsed.files) await r2Fetch(cfg, 'DELETE', f.path);
      continuation = parsed.isTruncated ? parsed.nextToken : '';
    } while (continuation);
    return res.status(200).json({ success: true });
  }

  return res.status(404).json({ error: 'Not found.' });
}
