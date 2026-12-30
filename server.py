import base64
import datetime
import hashlib
import hmac
import http.server
import mimetypes
import socketserver
import urllib.request
import urllib.error
import xml.etree.ElementTree as ET
import json
import os
import posixpath
import sys
from urllib.parse import parse_qs, quote, unquote, urlparse


def _load_dotenv(env_path='.env'):
    """Load simple KEY=VALUE pairs from local .env without printing secrets."""
    if not os.path.isfile(env_path):
        return
    try:
        with open(env_path, 'r', encoding='utf-8') as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith('#') or '=' not in line:
                    continue
                k, v = line.split('=', 1)
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                if k and k not in os.environ:
                    os.environ[k] = v
    except Exception:
        pass


_load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), '.env'))

PORT = int(os.environ.get('PORT', '5000'))
ROOT_DIR = os.path.realpath(os.getcwd())
MAX_POST_BYTES = 1024 * 1024  # 1 MB limit on /api/ai
MAX_UPLOAD_BYTES = 100 * 1024 * 1024  # 100 MB limit on /api/r2/upload
SUPABASE_URL = os.environ.get('SUPABASE_URL', 'https://pgrjzsqylhchmelmwhkv.supabase.co').rstrip('/')
SUPABASE_ANON_KEY = os.environ.get('SUPABASE_ANON_KEY', 'sb_publishable_iw8Pmvpylj0rGyl5Bs_19w_SEdfUdYh')
ALLOWED_LOCAL_ORIGINS = {
    f'http://localhost:{PORT}',
    f'http://127.0.0.1:{PORT}',
    'http://localhost:5000',
    'http://127.0.0.1:5000',
}
BLOCKED_EXTENSIONS = ('.sql', '.py', '.md', '.env', '.bak', '.log')
BLOCKED_PREFIXES = ('api/', 'node_modules/', '.')

GEMINI_CHAT_URL = 'https://generativelanguage.googleapis.com/v1beta/openai/chat/completions'
GEMINI_MODELS_URL = 'https://generativelanguage.googleapis.com/v1beta/models'
GEMINI_FALLBACK_MODELS = [
    'gemini-flash-lite-latest',
    'gemini-3.5-flash-lite',
    'gemini-flash-latest',
]


def _clean_env_key(raw, var_name=''):
    k = str(raw or '').strip().strip('"').strip("'").strip()
    if var_name and k.startswith(var_name + '='):
        k = k[len(var_name) + 1:].strip()
    k = k.strip('"').strip("'").strip()
    return ''.join(k.split())


def _razorpay_keys():
    key_id = os.environ.get('RAZORPAY_KEY_ID', '').strip()
    key_secret = os.environ.get('RAZORPAY_KEY_SECRET', '').strip()
    if not (key_id and key_secret):
        return None
    return key_id, key_secret


def _r2_config():
    endpoint = os.environ.get('R2_ENDPOINT', '').strip().rstrip('/')
    bucket = os.environ.get('R2_BUCKET', '').strip()
    access_key = os.environ.get('R2_ACCESS_KEY_ID', '').strip()
    secret_key = os.environ.get('R2_SECRET_ACCESS_KEY', '').strip()
    if not (endpoint and bucket and access_key and secret_key):
        return None
    return {
        'endpoint': endpoint,
        'host': urlparse(endpoint).netloc,
        'bucket': bucket,
        'access_key': access_key,
        'secret_key': secret_key,
    }


def _s3_sign_headers(cfg, method, object_path, query_params=None, extra_headers=None, payload_hash='UNSIGNED-PAYLOAD'):
    now = datetime.datetime.now(datetime.timezone.utc)
    amz_date = now.strftime('%Y%m%dT%H%M%SZ')
    date_stamp = now.strftime('%Y%m%d')

    encoded_path = '/' + '/'.join(quote(seg, safe='') for seg in object_path.lstrip('/').split('/') if seg != '')
    if not encoded_path:
        encoded_path = '/'

    qs_items = sorted((quote(str(k), safe=''), quote(str(v), safe='')) for k, v in (query_params or {}).items())
    canonical_qs = '&'.join(f'{k}={v}' for k, v in qs_items)

    headers_to_sign = {
        'host': cfg['host'],
        'x-amz-content-sha256': payload_hash,
        'x-amz-date': amz_date,
    }
    sorted_keys = sorted(headers_to_sign.keys())
    canonical_headers = ''.join(f'{k}:{headers_to_sign[k]}\n' for k in sorted_keys)
    signed_headers = ';'.join(sorted_keys)

    canonical_req = f'{method}\n{encoded_path}\n{canonical_qs}\n{canonical_headers}\n{signed_headers}\n{payload_hash}'
    scope = f'{date_stamp}/auto/s3/aws4_request'
    string_to_sign = f'AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashlib.sha256(canonical_req.encode("utf-8")).hexdigest()}'

    def _sign(key, msg):
        return hmac.new(key, msg.encode('utf-8'), hashlib.sha256).digest()

    k_date = _sign(('AWS4' + cfg['secret_key']).encode('utf-8'), date_stamp)
    k_region = _sign(k_date, 'auto')
    k_service = _sign(k_region, 's3')
    k_signing = _sign(k_service, 'aws4_request')
    signature = hmac.new(k_signing, string_to_sign.encode('utf-8'), hashlib.sha256).hexdigest()

    auth_header = (
        f'AWS4-HMAC-SHA256 Credential={cfg["access_key"]}/{scope}, '
        f'SignedHeaders={signed_headers}, Signature={signature}'
    )

    out_headers = {
        'Host': cfg['host'],
        'x-amz-date': amz_date,
        'x-amz-content-sha256': payload_hash,
        'Authorization': auth_header,
    }
    if extra_headers:
        out_headers.update(extra_headers)

    url = f'{cfg["endpoint"]}{encoded_path}'
    if canonical_qs:
        url += f'?{canonical_qs}'
    return url, out_headers


def _r2_request(cfg, method, key='', query_params=None, data=None, extra_headers=None, timeout=60):
    object_path = f'/{cfg["bucket"]}' + (f'/{key.lstrip("/")}' if key else '')
    url, headers = _s3_sign_headers(cfg, method, object_path, query_params=query_params, extra_headers=extra_headers)
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    return urllib.request.urlopen(req, timeout=timeout)


def _sanitize_r2_key(raw):
    if not raw:
        return None
    cleaned = str(raw).replace('\\', '/').lstrip('/').strip()
    if not cleaned or '\0' in cleaned:
        return None
    parts = cleaned.split('/')
    if any(p in ('', '.', '..') for p in parts):
        return None
    return cleaned


def _sanitize_r2_prefix(raw):
    if not raw:
        return ''
    cleaned = str(raw).replace('\\', '/').strip('/').strip()
    if not cleaned or '\0' in cleaned:
        return ''
    parts = cleaned.split('/')
    if any(p in ('.', '..') for p in parts):
        return ''
    return cleaned


def _mime_from_name(name):
    guessed, _ = mimetypes.guess_type(name)
    return guessed or 'application/octet-stream'


def _display_name(key):
    base = key.split('/')[-1]
    if '_' in base and base.split('_', 1)[0].isdigit():
        return base.split('_', 1)[1]
    return base


def _authenticate_supabase(headers, query_params, require_writer=False):
    auth = headers.get('Authorization', '')
    token = auth[7:].strip() if auth.startswith('Bearer ') else ''
    if not token:
        token = (query_params.get('token', [''])[0] or '').strip()
    if not token:
        return False, 401, 'Missing authentication token.', None

    try:
        user_req = urllib.request.Request(
            f'{SUPABASE_URL}/auth/v1/user',
            headers={'apikey': SUPABASE_ANON_KEY, 'Authorization': f'Bearer {token}'},
            method='GET',
        )
        with urllib.request.urlopen(user_req, timeout=10) as resp:
            user = json.loads(resp.read().decode('utf-8'))
    except Exception:
        return False, 401, 'Invalid or expired session.', None

    user_id = user.get('id')
    if not user_id:
        return False, 401, 'User not found.', None

    role = 'student'
    try:
        prof_req = urllib.request.Request(
            f'{SUPABASE_URL}/rest/v1/profiles?id=eq.{quote(user_id, safe="")}&select=role',
            headers={'apikey': SUPABASE_ANON_KEY, 'Authorization': f'Bearer {token}'},
            method='GET',
        )
        with urllib.request.urlopen(prof_req, timeout=10) as resp:
            rows = json.loads(resp.read().decode('utf-8'))
            if isinstance(rows, list) and rows and rows[0].get('role'):
                role = rows[0]['role']
    except Exception:
        pass

    if require_writer and role not in ('teacher', 'admin'):
        return False, 403, 'Only teachers or admins can modify files.', role
    return True, 200, '', role
NVIDIA_CHAT_URL = 'https://integrate.api.nvidia.com/v1/chat/completions'
NVIDIA_MODELS_URL = 'https://integrate.api.nvidia.com/v1/models'
CF_AI_FALLBACK_MODEL = '@cf/meta/llama-3.1-8b-instruct'


class AIMSSRequestHandler(http.server.SimpleHTTPRequestHandler):
    def _send_json(self, status_code, data, is_api=True):
        body = data if isinstance(data, (bytes, bytearray)) else json.dumps(data).encode('utf-8')
        self.send_response(status_code)
        self.send_header('Content-Type', 'application/json')
        self._send_security_headers(is_api=is_api)
        self.end_headers()
        self.wfile.write(body)

    def _send_security_headers(self, is_api=False, allow_frame=False):
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'SAMEORIGIN' if allow_frame else 'DENY')
        self.send_header('Referrer-Policy', 'strict-origin-when-cross-origin')
        origin = self.headers.get('Origin', '')
        if origin in ALLOWED_LOCAL_ORIGINS:
            self.send_header('Access-Control-Allow-Origin', origin)
            self.send_header('Vary', 'Origin')
        if is_api:
            self.send_header('Cache-Control', 'no-store, max-age=0')

    def _is_blocked_static_path(self, raw_path):
        clean_path = unquote(urlparse(raw_path).path).lstrip('/')
        norm_path = posixpath.normpath(clean_path).lstrip('/')
        if norm_path in ('', '.'):
            return False
        if norm_path.startswith('..'):
            return True
        segments = norm_path.split('/')
        if any(seg.startswith('.') for seg in segments):
            return True
        lower_path = norm_path.lower()
        if any(lower_path.startswith(pref) for pref in BLOCKED_PREFIXES):
            return True
        if lower_path.endswith(BLOCKED_EXTENSIONS) or lower_path in ('package.json', 'package-lock.json', 'vercel.json', 'agents.md'):
            return True
        resolved = os.path.realpath(os.path.join(ROOT_DIR, *segments))
        return not (resolved == ROOT_DIR or resolved.startswith(ROOT_DIR + os.sep))

    def list_directory(self, path):
        self.send_error(403, 'Directory listing is disabled')
        return None

    def _call_cloudflare_ai(self, account_id, cf_token, payload):
        req_model = str(payload.get('model') or '').strip()
        model_name = req_model if req_model.startswith('@cf/') else CF_AI_FALLBACK_MODEL
        messages = [
            {
                'role': m.get('role') if m.get('role') in ('system', 'assistant') else 'user',
                'content': str(m.get('content') or '')[:32000],
            }
            for m in payload.get('messages', [])[:30]
            if isinstance(m, dict)
        ]
        max_tokens = min(max(int(payload.get('max_tokens') or 1024), 1), 4096)
        body_obj = {
            'model': model_name,
            'messages': messages,
            'max_tokens': max_tokens,
            'stream': False,
        }
        if isinstance(payload.get('temperature'), (int, float)):
            body_obj['temperature'] = max(0.0, min(float(payload['temperature']), 2.0))
        try:
            req = urllib.request.Request(
                f'https://api.cloudflare.com/client/v4/accounts/{account_id}/ai/v1/chat/completions',
                data=json.dumps(body_obj).encode('utf-8'),
                headers={
                    'Content-Type': 'application/json',
                    'Authorization': f'Bearer {cf_token}',
                },
                method='POST',
            )
            with urllib.request.urlopen(req, timeout=120) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            return 502, json.dumps({'error': f'Upstream Cloudflare Workers AI returned HTTP {e.code}'}).encode('utf-8')
        except Exception as e:
            return 500, json.dumps({'error': f'Cloudflare Workers AI error: {e}'}).encode('utf-8')

    def _call_gemini_chat(self, gemini_key, payload):
        req_model = str(payload.get('model') or '').strip()
        candidates = []
        if req_model.startswith('gemini-') or req_model.startswith('gemma-'):
            candidates.append(req_model)
        for m in GEMINI_FALLBACK_MODELS:
            if m not in candidates:
                candidates.append(m)

        messages = [
            {
                'role': m.get('role') if m.get('role') in ('system', 'assistant') else 'user',
                'content': str(m.get('content') or '')[:32000],
            }
            for m in payload.get('messages', [])[:30]
            if isinstance(m, dict)
        ]
        max_tokens = min(max(int(payload.get('max_tokens') or 1024), 1), 8192)
        last_status = 502
        last_reason = ''

        for model_name in candidates:
            body_obj = {
                'model': model_name,
                'messages': messages,
                'max_tokens': max_tokens,
                'stream': False,
            }
            if isinstance(payload.get('temperature'), (int, float)):
                body_obj['temperature'] = max(0.0, min(float(payload['temperature']), 2.0))
            try:
                req = urllib.request.Request(
                    GEMINI_CHAT_URL,
                    data=json.dumps(body_obj).encode('utf-8'),
                    headers={
                        'Content-Type': 'application/json',
                        'Authorization': f'Bearer {gemini_key}',
                    },
                    method='POST',
                )
                with urllib.request.urlopen(req, timeout=120) as resp:
                    return resp.status, resp.read()
            except urllib.error.HTTPError as e:
                last_status = e.code
                try:
                    raw_err = e.read().decode('utf-8', 'replace')
                    parsed = json.loads(raw_err)
                    msg = parsed[0].get('error', {}).get('message', '') if isinstance(parsed, list) else parsed.get('error', {}).get('message', '')
                    if msg:
                        last_reason = str(msg).replace(gemini_key, '[REDACTED]')[:180]
                except Exception:
                    pass
                if e.code in (404, 429, 500, 502, 503, 504):
                    continue
                break
            except Exception:
                continue

        suffix = f' ({last_reason})' if last_reason else ''
        return 502, json.dumps({'error': f'Upstream Gemini service returned HTTP {last_status}{suffix}'}).encode('utf-8')

    def _handle_r2_get(self, subpath, query_params):
        cfg = _r2_config()
        if not cfg:
            self._send_json(503, {'error': 'Cloudflare R2 is not configured in .env'})
            return
        ok, status, err, role = _authenticate_supabase(self.headers, query_params, require_writer=False)
        if not ok:
            self._send_json(status, {'error': err})
            return

        try:
            if subpath in ('/list', '/list-all'):
                prefix = _sanitize_r2_prefix(query_params.get('prefix', [''])[0])
                list_prefix = f'{prefix}/' if prefix else ''
                folders = []
                files = []
                continuation = None
                ns = {'s3': 'http://s3.amazonaws.com/doc/2006-03-01/'}

                while True:
                    qp = {'list-type': '2', 'max-keys': '1000'}
                    if list_prefix:
                        qp['prefix'] = list_prefix
                    if subpath == '/list':
                        qp['delimiter'] = '/'
                    if continuation:
                        qp['continuation-token'] = continuation

                    with _r2_request(cfg, 'GET', query_params=qp) as resp:
                        root = ET.fromstring(resp.read())

                    for cp in root.findall('s3:CommonPrefixes', ns):
                        p = (cp.findtext('s3:Prefix', '', ns) or '').rstrip('/')
                        if p:
                            folders.append({'name': p.split('/')[-1], 'path': p})

                    for item in root.findall('s3:Contents', ns):
                        key = item.findtext('s3:Key', '', ns) or ''
                        if not key or key.endswith('/.emptyFolderPlaceholder') or key == '.emptyFolderPlaceholder':
                            continue
                        size = int(item.findtext('s3:Size', '0', ns) or 0)
                        modified = item.findtext('s3:LastModified', '', ns) or ''
                        name = key.split('/')[-1]
                        files.append({
                            'id': key,
                            'name': name,
                            'displayName': _display_name(key),
                            'mimeType': _mime_from_name(name),
                            'size': size,
                            'createdTime': modified,
                            'path': key,
                            'isChunked': False,
                        })

                    is_trunc = (root.findtext('s3:IsTruncated', 'false', ns) or '').lower() == 'true'
                    if subpath == '/list-all' and is_trunc:
                        continuation = root.findtext('s3:NextContinuationToken', '', ns)
                        if not continuation:
                            break
                    else:
                        break

                folders.sort(key=lambda x: x['name'])
                files.sort(key=lambda x: x['createdTime'], reverse=True)
                if subpath == '/list':
                    self._send_json(200, {'folders': folders, 'files': files, 'role': role})
                else:
                    self._send_json(200, {'files': files, 'role': role})
                return

            if subpath == '/file':
                key = _sanitize_r2_key(query_params.get('key', [''])[0])
                if not key:
                    self._send_json(400, {'error': 'Invalid file key.'})
                    return

                extra = {}
                if 'Range' in self.headers:
                    extra['Range'] = self.headers['Range']

                try:
                    resp = _r2_request(cfg, 'GET', key=key, extra_headers=extra, timeout=120)
                except urllib.error.HTTPError as e:
                    if e.code == 404:
                        self._send_json(404, {'error': 'File not found.'})
                        return
                    raise

                with resp:
                    self.send_response(resp.status)
                    ctype = resp.headers.get('Content-Type') or _mime_from_name(key)
                    self.send_header('Content-Type', ctype)
                    if resp.headers.get('Content-Length'):
                        self.send_header('Content-Length', resp.headers['Content-Length'])
                    if resp.headers.get('Content-Range'):
                        self.send_header('Content-Range', resp.headers['Content-Range'])
                    self.send_header('Accept-Ranges', 'bytes')
                    self.send_header('Cache-Control', 'private, max-age=3600')
                    dl_name = (query_params.get('name', [''])[0] or _display_name(key)).replace('"', '')
                    disp = 'attachment' if query_params.get('download', [''])[0] == '1' else 'inline'
                    self.send_header('Content-Disposition', f'{disp}; filename="{dl_name}"')
                    self._send_security_headers(is_api=True, allow_frame=True)
                    self.end_headers()
                    while True:
                        chunk = resp.read(65536)
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                return

            self._send_json(404, {'error': 'Not found.'})
        except urllib.error.HTTPError as e:
            self._send_json(502, {'error': f'R2 upstream error (HTTP {e.code})'})
        except Exception as e:
            self._send_json(500, {'error': f'R2 proxy error: {e}'})

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path.startswith('/api/r2/'):
            self._handle_r2_get(path[len('/api/r2'):], parse_qs(parsed.query))
            return

        if path == '/api/razorpay/config':
            keys = _razorpay_keys()
            self._send_json(200, {'configured': bool(keys), 'keyId': keys[0] if keys else None})
            return

        if path == '/api/models':
            try:
                client_auth = self.headers.get('Authorization', '').strip()
                has_custom_key = client_auth.startswith('Bearer nvapi-') and 20 < len(client_auth) < 256
                gemini_key = _clean_env_key(os.environ.get('GEMINI_API_KEY', ''), 'GEMINI_API_KEY')
                nvidia_key = _clean_env_key(os.environ.get('NVIDIA_API_KEY', ''), 'NVIDIA_API_KEY')
                cf_account = os.environ.get('CLOUDFLARE_ACCOUNT_ID', os.environ.get('R2_ACCOUNT_ID', '')).strip()
                cf_ai_token = _clean_env_key(os.environ.get('CLOUDFLARE_AI_TOKEN', ''), 'CLOUDFLARE_AI_TOKEN')

                if not has_custom_key and gemini_key:
                    req = urllib.request.Request(f'{GEMINI_MODELS_URL}?key={gemini_key}', method='GET')
                    with urllib.request.urlopen(req, timeout=15) as response:
                        raw = json.loads(response.read().decode('utf-8'))
                        models = [
                            {'id': m.get('name', '').replace('models/', ''), 'object': 'model', 'owned_by': 'google'}
                            for m in raw.get('models', [])
                            if 'generateContent' in m.get('supportedGenerationMethods', [])
                        ]
                        self._send_json(200, {'object': 'list', 'data': models})
                    return

                if has_custom_key:
                    api_key = client_auth
                elif nvidia_key:
                    api_key = f'Bearer {nvidia_key}'
                elif cf_account and cf_ai_token:
                    self._send_json(200, {
                        'object': 'list',
                        'data': [
                            {'id': '@cf/meta/llama-3.1-8b-instruct', 'object': 'model', 'owned_by': 'cloudflare'},
                            {'id': '@cf/meta/llama-3.3-70b-instruct-fp8-fast', 'object': 'model', 'owned_by': 'cloudflare'},
                        ],
                    })
                    return
                else:
                    self._send_json(503, {'error': 'AI service key not configured on server'})
                    return

                req = urllib.request.Request(
                    NVIDIA_MODELS_URL,
                    headers={'Authorization': api_key},
                    method='GET',
                )
                with urllib.request.urlopen(req, timeout=15) as response:
                    self._send_json(response.status, response.read())
            except urllib.error.HTTPError as e:
                self._send_json(502, {'error': f'Upstream models service returned HTTP {e.code}'})
            except Exception:
                self._send_json(500, {'error': 'Unexpected models proxy error'})
            return

        if self._is_blocked_static_path(self.path):
            self.send_error(403, 'Access denied')
            return
        super().do_GET()

    def end_headers(self):
        if not urlparse(self.path).path.startswith('/api/'):
            self._send_security_headers(is_api=False)
        super().end_headers()

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path.startswith('/api/r2/'):
            subpath = path[len('/api/r2'):]
            cfg = _r2_config()
            if not cfg:
                self._send_json(503, {'error': 'Cloudflare R2 is not configured in .env'})
                return
            qp = parse_qs(parsed.query)
            ok, status, err, _ = _authenticate_supabase(self.headers, qp, require_writer=True)
            if not ok:
                self._send_json(status, {'error': err})
                return

            try:
                if subpath == '/folder':
                    length = int(self.headers.get('Content-Length', 0))
                    body = json.loads(self.rfile.read(length).decode('utf-8')) if length > 0 else {}
                    norm = _sanitize_r2_prefix(body.get('path'))
                    if not norm:
                        self._send_json(400, {'error': 'Invalid folder path.'})
                        return
                    with _r2_request(cfg, 'PUT', key=f'{norm}/.emptyFolderPlaceholder', data=b'', extra_headers={'Content-Type': 'text/plain'}):
                        pass
                    self._send_json(200, {'success': True, 'path': norm})
                    return

                if subpath == '/upload':
                    self._handle_r2_upload(cfg, qp)
                    return

                if subpath == '/move':
                    length = int(self.headers.get('Content-Length', 0))
                    body = json.loads(self.rfile.read(length).decode('utf-8')) if length > 0 else {}
                    from_key = _sanitize_r2_key(body.get('fromPath'))
                    to_key = _sanitize_r2_key(body.get('toPath'))
                    if not from_key or not to_key or from_key == to_key:
                        self._send_json(400, {'error': 'Invalid source or destination path.'})
                        return
                    with _r2_request(cfg, 'GET', key=from_key, timeout=120) as src:
                        ctype = src.headers.get('Content-Type') or _mime_from_name(to_key)
                        data = src.read()
                    with _r2_request(cfg, 'PUT', key=to_key, data=data, extra_headers={'Content-Type': ctype}, timeout=120):
                        pass
                    with _r2_request(cfg, 'DELETE', key=from_key):
                        pass
                    self._send_json(200, {'success': True, 'newPath': to_key})
                    return

                self._send_json(404, {'error': 'Not found.'})
            except urllib.error.HTTPError as e:
                self._send_json(502, {'error': f'R2 upstream error (HTTP {e.code})'})
            except Exception as e:
                self._send_json(500, {'error': f'R2 error: {e}'})
            return

        if path == '/api/razorpay/create-order':
            keys = _razorpay_keys()
            if not keys:
                self._send_json(503, {'error': 'Razorpay keys are not configured in .env'})
                return
            try:
                length = int(self.headers.get('Content-Length', 0))
                body = json.loads(self.rfile.read(length).decode('utf-8')) if length > 0 else {}
                amount_inr = float(body.get('amountInr') or 0)
                if amount_inr <= 0 or amount_inr > 500000:
                    self._send_json(400, {'error': 'Invalid payment amount.'})
                    return
                amount_paise = int(round(amount_inr * 100))
                receipt = f'rcpt_{int(datetime.datetime.now().timestamp())}'[:40]
                notes = {}
                if isinstance(body.get('metadata'), dict):
                    for k, v in list(body['metadata'].items())[:10]:
                        notes[str(k)[:40]] = str(v or '')[:200]
                auth_b64 = base64.b64encode(f'{keys[0]}:{keys[1]}'.encode('utf-8')).decode('ascii')
                req = urllib.request.Request(
                    'https://api.razorpay.com/v1/orders',
                    data=json.dumps({
                        'amount': amount_paise,
                        'currency': 'INR',
                        'receipt': receipt,
                        'notes': notes,
                    }).encode('utf-8'),
                    headers={
                        'Content-Type': 'application/json',
                        'Authorization': f'Basic {auth_b64}',
                    },
                    method='POST',
                )
                with urllib.request.urlopen(req, timeout=20) as resp:
                    order = json.loads(resp.read().decode('utf-8'))
                self._send_json(200, {
                    'orderId': order['id'],
                    'amount': order['amount'],
                    'currency': order.get('currency', 'INR'),
                    'keyId': keys[0],
                })
            except urllib.error.HTTPError as e:
                self._send_json(502, {'error': f'Razorpay order error (HTTP {e.code})'})
            except Exception as e:
                self._send_json(500, {'error': f'Razorpay order error: {e}'})
            return

        if path == '/api/razorpay/webhook':
            webhook_secret = os.environ.get('RAZORPAY_WEBHOOK_SECRET', '').strip()
            if not webhook_secret:
                self._send_json(503, {'error': 'RAZORPAY_WEBHOOK_SECRET is not configured in .env'})
                return
            try:
                length = int(self.headers.get('Content-Length', 0))
                raw_bytes = self.rfile.read(length) if length > 0 else b''
                signature = str(self.headers.get('X-Razorpay-Signature') or '').strip()
                if not signature:
                    self._send_json(400, {'error': 'Missing X-Razorpay-Signature header.'})
                    return
                expected = hmac.new(
                    webhook_secret.encode('utf-8'),
                    raw_bytes,
                    hashlib.sha256,
                ).hexdigest()
                if not hmac.compare_digest(signature, expected):
                    self._send_json(400, {'error': 'Invalid webhook signature.'})
                    return
                event = json.loads(raw_bytes.decode('utf-8') or '{}')
                pay_entity = ((event.get('payload') or {}).get('payment') or {}).get('entity') or {}
                self._send_json(200, {
                    'received': True,
                    'event': event.get('event', 'unknown'),
                    'paymentId': pay_entity.get('id'),
                    'orderId': pay_entity.get('order_id'),
                })
            except Exception as e:
                self._send_json(400, {'error': f'Invalid webhook payload: {e}'})
            return

        if path == '/api/razorpay/verify':
            keys = _razorpay_keys()
            if not keys:
                self._send_json(503, {'error': 'Razorpay keys are not configured in .env'})
                return
            try:
                length = int(self.headers.get('Content-Length', 0))
                body = json.loads(self.rfile.read(length).decode('utf-8')) if length > 0 else {}
                order_id = str(body.get('razorpay_order_id') or '').strip()
                payment_id = str(body.get('razorpay_payment_id') or '').strip()
                signature = str(body.get('razorpay_signature') or '').strip()
                if not (order_id and payment_id and signature):
                    self._send_json(400, {'verified': False, 'error': 'Missing Razorpay verification fields.'})
                    return
                expected = hmac.new(
                    keys[1].encode('utf-8'),
                    f'{order_id}|{payment_id}'.encode('utf-8'),
                    hashlib.sha256,
                ).hexdigest()
                if not hmac.compare_digest(signature, expected):
                    self._send_json(400, {'verified': False, 'error': 'Invalid payment signature.'})
                    return
                self._send_json(200, {
                    'verified': True,
                    'razorpay_order_id': order_id,
                    'razorpay_payment_id': payment_id,
                })
            except Exception as e:
                self._send_json(500, {'verified': False, 'error': f'Verification error: {e}'})
            return

        if path == '/api/ai':
            try:
                content_length = int(self.headers.get('Content-Length', 0))
                if content_length <= 0 or content_length > MAX_POST_BYTES:
                    self._send_json(413 if content_length > MAX_POST_BYTES else 400, {'error': 'Invalid or oversized request payload'})
                    return

                post_data = self.rfile.read(content_length)
                payload = json.loads(post_data.decode('utf-8'))
                if not isinstance(payload, dict) or not isinstance(payload.get('messages'), list) or not payload['messages']:
                    self._send_json(400, {'error': 'Invalid messages payload'})
                    return

                client_auth = self.headers.get('Authorization', '').strip()
                has_custom_key = client_auth.startswith('Bearer nvapi-') and 20 < len(client_auth) < 256
                gemini_key = _clean_env_key(os.environ.get('GEMINI_API_KEY', ''), 'GEMINI_API_KEY')
                nvidia_key = _clean_env_key(os.environ.get('NVIDIA_API_KEY', ''), 'NVIDIA_API_KEY')
                cf_account = os.environ.get('CLOUDFLARE_ACCOUNT_ID', os.environ.get('R2_ACCOUNT_ID', '')).strip()
                cf_ai_token = _clean_env_key(os.environ.get('CLOUDFLARE_AI_TOKEN', ''), 'CLOUDFLARE_AI_TOKEN')

                if not has_custom_key and gemini_key:
                    status_code, resp_bytes = self._call_gemini_chat(gemini_key, payload)
                    self._send_json(status_code, resp_bytes)
                    return

                if not has_custom_key and not nvidia_key and cf_account and cf_ai_token:
                    status_code, resp_bytes = self._call_cloudflare_ai(cf_account, cf_ai_token, payload)
                    self._send_json(status_code, resp_bytes)
                    return

                if has_custom_key:
                    api_key = client_auth
                elif nvidia_key:
                    api_key = f'Bearer {nvidia_key}'
                else:
                    self._send_json(503, {'error': 'AI service key not configured on server'})
                    return

                req = urllib.request.Request(
                    NVIDIA_CHAT_URL,
                    data=json.dumps(payload).encode('utf-8'),
                    headers={
                        'Content-Type': 'application/json',
                        'Authorization': api_key,
                    },
                    method='POST',
                )
                with urllib.request.urlopen(req, timeout=120) as response:
                    self._send_json(response.status, response.read())
            except urllib.error.HTTPError as e:
                if has_custom_key and gemini_key:
                    status_code, resp_bytes = self._call_gemini_chat(gemini_key, payload)
                    self._send_json(status_code, resp_bytes)
                    return
                self._send_json(502, {'error': f'Upstream AI service returned HTTP {e.code}'})
            except Exception:
                self._send_json(500, {'error': 'Unexpected AI proxy error'})
            return

        self.send_error(405, 'Method not allowed')

    def _handle_r2_upload(self, cfg, qp):
        key = _sanitize_r2_key(qp.get('key', [''])[0])
        if not key:
            self._send_json(400, {'error': 'Invalid upload key.'})
            return
        length = int(self.headers.get('Content-Length', 0))
        if length <= 0 or length > MAX_UPLOAD_BYTES:
            self._send_json(413 if length > MAX_UPLOAD_BYTES else 400, {'error': 'Invalid or oversized file.'})
            return
        data = self.rfile.read(length)
        ctype = self.headers.get('Content-Type') or _mime_from_name(key)
        with _r2_request(cfg, 'PUT', key=key, data=data, extra_headers={'Content-Type': ctype}, timeout=180):
            pass
        self._send_json(200, {
            'success': True,
            'file': {
                'id': key,
                'name': key.split('/')[-1],
                'displayName': _display_name(key),
                'mimeType': ctype,
                'size': len(data),
                'path': key,
                'isChunked': False,
            },
        })

    def do_PUT(self):
        parsed = urlparse(self.path)
        if parsed.path == '/api/r2/upload':
            cfg = _r2_config()
            if not cfg:
                self._send_json(503, {'error': 'Cloudflare R2 is not configured in .env'})
                return
            qp = parse_qs(parsed.query)
            ok, status, err, _ = _authenticate_supabase(self.headers, qp, require_writer=True)
            if not ok:
                self._send_json(status, {'error': err})
                return
            try:
                self._handle_r2_upload(cfg, qp)
            except urllib.error.HTTPError as e:
                self._send_json(502, {'error': f'R2 upstream error (HTTP {e.code})'})
            except Exception as e:
                self._send_json(500, {'error': f'R2 upload error: {e}'})
            return
        self.send_error(405, 'Method not allowed')

    def do_DELETE(self):
        parsed = urlparse(self.path)
        if not parsed.path.startswith('/api/r2/'):
            self.send_error(405, 'Method not allowed')
            return
        cfg = _r2_config()
        if not cfg:
            self._send_json(503, {'error': 'Cloudflare R2 is not configured in .env'})
            return
        qp = parse_qs(parsed.query)
        ok, status, err, _ = _authenticate_supabase(self.headers, qp, require_writer=True)
        if not ok:
            self._send_json(status, {'error': err})
            return
        subpath = parsed.path[len('/api/r2'):]
        try:
            if subpath == '/file':
                key = _sanitize_r2_key(qp.get('key', [''])[0])
                if not key:
                    self._send_json(400, {'error': 'Invalid file key.'})
                    return
                with _r2_request(cfg, 'DELETE', key=key):
                    pass
                self._send_json(200, {'success': True})
                return

            if subpath == '/folder':
                prefix = _sanitize_r2_prefix(qp.get('prefix', [''])[0])
                if not prefix:
                    self._send_json(400, {'error': 'Invalid folder prefix.'})
                    return
                ns = {'s3': 'http://s3.amazonaws.com/doc/2006-03-01/'}
                continuation = None
                while True:
                    list_qp = {'list-type': '2', 'prefix': f'{prefix}/', 'max-keys': '1000'}
                    if continuation:
                        list_qp['continuation-token'] = continuation
                    with _r2_request(cfg, 'GET', query_params=list_qp) as resp:
                        root = ET.fromstring(resp.read())
                    keys = [c.findtext('s3:Key', '', ns) for c in root.findall('s3:Contents', ns)]
                    for k in keys:
                        if k:
                            with _r2_request(cfg, 'DELETE', key=k):
                                pass
                    is_trunc = (root.findtext('s3:IsTruncated', 'false', ns) or '').lower() == 'true'
                    if not is_trunc:
                        break
                    continuation = root.findtext('s3:NextContinuationToken', '', ns)
                    if not continuation:
                        break
                self._send_json(200, {'success': True})
                return

            self._send_json(404, {'error': 'Not found.'})
        except urllib.error.HTTPError as e:
            self._send_json(502, {'error': f'R2 upstream error (HTTP {e.code})'})
        except Exception as e:
            self._send_json(500, {'error': f'R2 delete error: {e}'})

    def do_OPTIONS(self):
        self.send_response(204)
        self._send_security_headers(is_api=True)
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type, Authorization, Range')
        self.end_headers()


class ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True


if __name__ == '__main__':
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8')
    Handler = AIMSSRequestHandler
    has_gemini = 'yes' if os.environ.get('GEMINI_API_KEY', '').strip() else 'no'
    has_nvidia = 'yes' if os.environ.get('NVIDIA_API_KEY', '').strip() else 'no'
    with ThreadedTCPServer(('127.0.0.1', PORT), Handler) as httpd:
        print(f'AIMSS Safe Proxy Server running at http://localhost:{PORT} (gemini={has_gemini}, nvidia={has_nvidia})', flush=True)
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print('\nShutting down server.')
