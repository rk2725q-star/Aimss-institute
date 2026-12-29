/**
 * ═══════════════════════════════════════════════════════════════════
 *  Dr.AIMSS — Cloudflare R2 Storage Module  v6.0
 *
 *  Replaces Supabase Storage with Cloudflare R2 via the AIMSS R2 Worker.
 *  - Direct streaming uploads (up to 100 MB) with XHR progress
 *  - Native HTTP Range requests for instant PDF preview & download
 *  - Supabase Auth JWT + role verification preserved
 *
 *  Exposes: window.DrDrive
 *    ── File ops ──
 *    listFolderContents(prefix)     → Promise<{folders, files, role}>
 *    listFiles(prefix)              → Promise<{files, role}>  (recursive flat)
 *    uploadFile(file,path,prog)     → Promise<{success, file}>     [teacher/admin]
 *    deleteFile(path)               → Promise<{success}>            [teacher/admin]
 *    deleteFolder(prefix)           → Promise<{success}>            [teacher/admin]
 *    moveFile(fromPath, toPath)     → Promise<{success}>            [teacher/admin]
 *    ── Folder ops ──
 *    createFolder(path)             → Promise<{success}>            [teacher/admin]
 *    ── URL helpers ──
 *    getDownloadUrl(path, name)     → String
 *    getPreviewUrl(path)            → String
 *    ── Utils ──
 *    getIcon(mimeType)              → emoji string
 *    formatSize(bytes)              → "2.4 MB" etc.
 *    formatDate(dateStr)            → "29 May 2026"
 *    CLASSES                        → ['6','7',...,'12']
 *    EXAMS                          → [{id,label,icon}, ...]
 * ═══════════════════════════════════════════════════════════════════
 */
(function () {
  'use strict';

  const SUPABASE_URL = 'https://pgrjzsqylhchmelmwhkv.supabase.co';
  const SUPABASE_KEY = 'sb_publishable_iw8Pmvpylj0rGyl5Bs_19w_SEdfUdYh';

  // Same-origin R2 proxy (/api/r2 on local server.py and Vercel).
  // Override via window.AIMSS_R2_WORKER_URL or localStorage('aimss_r2_worker_url').
  const DEFAULT_R2_WORKER_URL = '/api/r2';

  let _cachedToken = '';

  function getWorkerBaseUrl() {
    const custom =
      (typeof window !== 'undefined' && window.AIMSS_R2_WORKER_URL) ||
      (typeof localStorage !== 'undefined' && localStorage.getItem('aimss_r2_worker_url')) ||
      DEFAULT_R2_WORKER_URL;
    return String(custom).replace(/\/+$/, '');
  }

  const CLASSES = ['6', '7', '8', '9', '10', '11', '12'];

  const EXAMS = [
    // ── Medical / Engineering ──
    { id: 'neet',        label: 'NEET',        icon: '🔬', group: 'Medical & Engineering' },
    { id: 'jee',         label: 'JEE',         icon: '⚙️', group: 'Medical & Engineering' },
    { id: 'ncert',       label: 'NCERT',       icon: '📖', group: 'Medical & Engineering' },
    // ── Defence & Civil Services ──
    { id: 'upsc',        label: 'UPSC',        icon: '🏛️', group: 'Defence & Civil Services' },
    { id: 'nda',         label: 'NDA',         icon: '🎖️', group: 'Defence & Civil Services' },
    { id: 'cds',         label: 'CDS',         icon: '🪖', group: 'Defence & Civil Services' },
    { id: 'afcat',       label: 'AFCAT',       icon: '✈️', group: 'Defence & Civil Services' },
    // ── Banking & Government ──
    { id: 'ssc',         label: 'SSC',         icon: '📋', group: 'Banking & Government' },
    { id: 'banking',     label: 'Banking (IBPS/SBI)', icon: '🏦', group: 'Banking & Government' },
    { id: 'rrb',         label: 'RRB Railway', icon: '🚆', group: 'Banking & Government' },
    // ── State / Board Exams ──
    { id: 'tnpsc',       label: 'TNPSC',       icon: '🏫', group: 'State & Board Exams' },
    { id: 'tet',         label: 'TET / CTET',  icon: '👩‍🏫', group: 'State & Board Exams' },
    { id: 'ugcnet',      label: 'UGC NET',     icon: '🎓', group: 'State & Board Exams' },
    { id: 'polytechnic', label: 'Polytechnic', icon: '🔧', group: 'State & Board Exams' },
    { id: 'diploma',     label: 'Diploma Entrance', icon: '📐', group: 'State & Board Exams' },
    { id: 'stateboard',  label: 'State Board Competitive', icon: '🏆', group: 'State & Board Exams' },
    // ── Management & Aptitude ──
    { id: 'gate',        label: 'GATE',        icon: '⚡', group: 'Management & Aptitude' },
    { id: 'cat',         label: 'CAT',         icon: '📊', group: 'Management & Aptitude' },
    { id: 'clat',        label: 'CLAT',        icon: '⚖️', group: 'Management & Aptitude' },
    { id: 'gmat',        label: 'GMAT',        icon: '🎯', group: 'Management & Aptitude' },
    // ── Language & International ──
    { id: 'ielts',       label: 'IELTS',       icon: '🌍', group: 'Language & International' },
    { id: 'toefl',       label: 'TOEFL',       icon: '🗣️', group: 'Language & International' },
    { id: 'gre',         label: 'GRE',         icon: '🌐', group: 'Language & International' },
    // ── Special / Extra Activity ──
    { id: 'cute',        label: 'CUTE',        icon: '🏅', group: 'Special Exams' },
    { id: 'programming', label: 'Programming', icon: '💻', group: 'Special Exams' },
  ];

  /* ── Get Supabase client (for Auth session & role) ── */
  function getClient() {
    if (window.__supabaseClient) return window.__supabaseClient;
    if (window.supabase?.createClient) {
      window.__supabaseClient = window.supabase.createClient(SUPABASE_URL, SUPABASE_KEY, {
        auth: { persistSession: true, autoRefreshToken: true, detectSessionInUrl: false }
      });
      return window.__supabaseClient;
    }
    return null;
  }

  /* ── Get current user role + cache access token ── */
  async function _getAuthContext() {
    const client = getClient();
    if (!client) return { role: null, token: '' };

    const cachedRole =
      window.DrAuth && typeof window.DrAuth.getRole === 'function'
        ? window.DrAuth.getRole()
        : null;

    for (let attempt = 0; attempt < 10; attempt++) {
      const { data: { session } } = await client.auth.getSession();
      if (session?.access_token) {
        _cachedToken = session.access_token;
        if (cachedRole) return { role: cachedRole, token: session.access_token };

        if (window.DrAuth && typeof window.DrAuth.getRole === 'function' && window.DrAuth.getRole()) {
          return { role: window.DrAuth.getRole(), token: session.access_token };
        }
        const { data } = await client
          .from('profiles')
          .select('role')
          .eq('id', session.user.id)
          .single();
        if (data && data.role) return { role: data.role, token: session.access_token };
      }
      if (attempt < 9) await new Promise((r) => setTimeout(r, 300));
    }
    return { role: null, token: '' };
  }

  async function _workerFetch(path, options = {}) {
    const { role, token } = await _getAuthContext();
    if (!role || !token) throw new Error('Not logged in. Please sign in first.');

    const headers = new Headers(options.headers || {});
    headers.set('Authorization', `Bearer ${token}`);

    const resp = await fetch(`${getWorkerBaseUrl()}${path}`, {
      ...options,
      headers,
    });

    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || `R2 Worker error (HTTP ${resp.status})`);
    }
    return { data, role };
  }

  /* ══════════════════════════════════════════════════════════════
     LIST FOLDER CONTENTS  (one level deep at given prefix)
  ══════════════════════════════════════════════════════════════ */
  async function listFolderContents(prefix) {
    const cleanPrefix = (prefix || '').replace(/\/+$/, '');
    const qs = new URLSearchParams({ prefix: cleanPrefix });
    const { data, role } = await _workerFetch(`/list?${qs.toString()}`);
    return {
      folders: data.folders || [],
      files: data.files || [],
      role: data.role || role,
    };
  }

  /* ══════════════════════════════════════════════════════════════
     LIST ALL FILES  (recursive flat list under a prefix)
  ══════════════════════════════════════════════════════════════ */
  async function listFiles(prefix) {
    const cleanPrefix = (prefix || '').replace(/\/+$/, '');
    const qs = new URLSearchParams({ prefix: cleanPrefix });
    const { data, role } = await _workerFetch(`/list-all?${qs.toString()}`);
    return {
      files: data.files || [],
      role: data.role || role,
    };
  }

  /* ══════════════════════════════════════════════════════════════
     CREATE FOLDER  (teachers / admins only)
  ══════════════════════════════════════════════════════════════ */
  async function createFolder(folderPath) {
    const { role } = await _getAuthContext();
    if (!role) throw new Error('Not logged in.');
    if (!['teacher', 'admin'].includes(role)) {
      throw new Error('Only teachers or admins can create folders.');
    }

    const normPath = (folderPath || '').replace(/\/+$/, '');
    const { data } = await _workerFetch('/folder', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ path: normPath }),
    });
    return data;
  }

  /* ══════════════════════════════════════════════════════════════
     UPLOAD FILE  (teachers / admins only)
     Streams directly to Cloudflare R2 via XHR with real progress.
  ══════════════════════════════════════════════════════════════ */
  async function uploadFile(file, folderPath, onProgress) {
    const { role, token } = await _getAuthContext();
    if (!role || !token) throw new Error('Not logged in. Please refresh or sign in again.');
    if (!['teacher', 'admin'].includes(role)) {
      throw new Error('Only teachers or admins can upload files.');
    }

    if (window.DrAuth?.validateFile) {
      const check = DrAuth.validateFile(file);
      if (!check.ok) throw new Error(check.error);
    }

    const prefix = (folderPath || '').replace(/\/+$/, '');
    const firstBytes = await _readFirstBytes(file, 1024);
    const detected = _detectTypeFromBytes(firstBytes);
    const contentType =
      file.type && file.type !== 'application/octet-stream'
        ? file.type
        : detected
        ? detected.mime
        : _mimeFromName(file.name) || 'application/octet-stream';

    let storedName = file.name;
    if (detected && !/\.[a-zA-Z0-9]{2,5}$/.test(storedName)) {
      storedName = storedName + detected.ext;
    }

    const safeName = storedName.replace(/[^a-zA-Z0-9._\-() ]/g, '_');
    const filePath = prefix ? `${prefix}/${Date.now()}_${safeName}` : `${Date.now()}_${safeName}`;
    const payload = file.type === contentType ? file : new Blob([file], { type: contentType });

    if (onProgress) onProgress(5);

    const qs = new URLSearchParams({ key: filePath });
    const result = await new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open('PUT', `${getWorkerBaseUrl()}/upload?${qs.toString()}`);
      xhr.setRequestHeader('Authorization', `Bearer ${token}`);
      xhr.setRequestHeader('Content-Type', contentType);

      xhr.upload.onprogress = (e) => {
        if (onProgress && e.lengthComputable) {
          const pct = Math.min(99, Math.round((e.loaded / e.total) * 100));
          onProgress(pct);
        }
      };

      xhr.onload = () => {
        try {
          const json = JSON.parse(xhr.responseText || '{}');
          if (xhr.status >= 200 && xhr.status < 300) {
            resolve(json);
          } else {
            reject(new Error(json.error || `Upload failed (HTTP ${xhr.status})`));
          }
        } catch {
          reject(new Error(`Upload failed (HTTP ${xhr.status})`));
        }
      };

      xhr.onerror = () => reject(new Error('Network error while uploading to Cloudflare R2.'));
      xhr.send(payload);
    });

    if (onProgress) onProgress(100);

    return {
      success: true,
      file: {
        ...(result.file || {}),
        id: filePath,
        name: storedName,
        mimeType: contentType,
        size: file.size,
        webViewLink: getPreviewUrl(filePath),
        path: filePath,
      },
    };
  }

  function _readFirstBytes(file, n) {
    return new Promise((resolve) => {
      const reader = new FileReader();
      reader.onloadend = (e) => resolve(new Uint8Array(e.target.result || []));
      reader.onerror = () => resolve(new Uint8Array());
      reader.readAsArrayBuffer(file.slice(0, n));
    });
  }

  /* ══════════════════════════════════════════════════════════════
     DELETE FILE / FOLDER / MOVE FILE  (teachers / admins only)
  ══════════════════════════════════════════════════════════════ */
  async function deleteFile(path) {
    const { role } = await _getAuthContext();
    if (!role) throw new Error('Not logged in.');
    if (!['teacher', 'admin'].includes(role)) {
      throw new Error('Only teachers or admins can delete files.');
    }

    const qs = new URLSearchParams({ key: path });
    const { data } = await _workerFetch(`/file?${qs.toString()}`, { method: 'DELETE' });
    return data;
  }

  async function deleteFolder(prefix) {
    const { role } = await _getAuthContext();
    if (!role) throw new Error('Not logged in.');
    if (!['teacher', 'admin'].includes(role)) {
      throw new Error('Only teachers or admins can delete folders.');
    }

    const cleanPrefix = (prefix || '').replace(/\/+$/, '');
    const qs = new URLSearchParams({ prefix: cleanPrefix });
    const { data } = await _workerFetch(`/folder?${qs.toString()}`, { method: 'DELETE' });
    return data;
  }

  async function moveFile(fromPath, toFolder) {
    const { role } = await _getAuthContext();
    if (!role) throw new Error('Not logged in.');
    if (!['teacher', 'admin'].includes(role)) {
      throw new Error('Only teachers or admins can move files.');
    }

    const fileName = fromPath.split('/').pop();
    const destFolder = (toFolder || '').replace(/\/+$/, '');
    const toPath = destFolder ? `${destFolder}/${fileName}` : fileName;

    const { data } = await _workerFetch('/move', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ fromPath, toPath }),
    });
    return data;
  }

  /* ══════════════════════════════════════════════════════════════
     DOWNLOAD / PREVIEW URLS (direct R2 streaming with Range support)
  ══════════════════════════════════════════════════════════════ */
  function getDownloadUrl(path, fileName) {
    const dlName = fileName || path.split('/').pop() || 'download';
    const qs = new URLSearchParams({
      key: path,
      download: '1',
      name: dlName,
    });
    if (_cachedToken) qs.set('token', _cachedToken);
    return `${getWorkerBaseUrl()}/file?${qs.toString()}`;
  }

  function getPreviewUrl(path) {
    const qs = new URLSearchParams({ key: path });
    if (_cachedToken) qs.set('token', _cachedToken);
    return `${getWorkerBaseUrl()}/file?${qs.toString()}`;
  }

  async function downloadChunkedFile(fileObj, onProgress) {
    if (onProgress) onProgress(50);
    const url = getDownloadUrl(fileObj.path, fileObj.displayName || fileObj.name);
    const link = document.createElement('a');
    link.style.display = 'none';
    link.href = url;
    link.download = fileObj.displayName || fileObj.name || 'download';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    if (onProgress) onProgress(100);
    return { success: true, blobUrl: url, fileName: link.download };
  }

  async function getChunkedBlobUrl(fileObj, onProgress) {
    if (onProgress) onProgress(100);
    return getPreviewUrl(fileObj.path);
  }

  /* ══════════════════════════════════════════════════════════════
     HELPERS
  ══════════════════════════════════════════════════════════════ */
  function _detectTypeFromBytes(bytes) {
    if (!bytes || bytes.length < 4) return null;
    const b = bytes;

    const scanLen = Math.min(b.length - 4, 1024);
    for (let i = 0; i <= scanLen; i++) {
      if (b[i] === 0x25 && b[i + 1] === 0x50 && b[i + 2] === 0x44 && b[i + 3] === 0x46) {
        return { mime: 'application/pdf', ext: '.pdf' };
      }
    }
    if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return { mime: 'image/jpeg', ext: '.jpg' };
    if (b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) return { mime: 'image/png', ext: '.png' };
    if (b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x38) return { mime: 'image/gif', ext: '.gif' };
    if (b[0] === 0x50 && b[1] === 0x4b && b[2] === 0x03 && b[3] === 0x04) {
      return { mime: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', ext: '.docx' };
    }
    if (b[0] === 0xd0 && b[1] === 0xcf && b[2] === 0x11 && b[3] === 0xe0) {
      return { mime: 'application/msword', ext: '.doc' };
    }
    if (bytes.length >= 8 && b[4] === 0x66 && b[5] === 0x74 && b[6] === 0x79 && b[7] === 0x70) {
      return { mime: 'video/mp4', ext: '.mp4' };
    }
    return null;
  }

  function _mimeFromName(name) {
    const ext = (name.split('.').pop() || '').toLowerCase();
    const MAP = {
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
    return MAP[ext] || 'application/octet-stream';
  }

  const MIME_ICONS = {
    'application/pdf': '📄',
    'application/msword': '📝',
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document': '📝',
    'application/vnd.ms-powerpoint': '📊',
    'application/vnd.openxmlformats-officedocument.presentationml.presentation': '📊',
    'application/vnd.ms-excel': '📈',
    'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet': '📈',
    'image/jpeg': '🖼️',
    'image/png': '🖼️',
    'image/gif': '🖼️',
    'image/webp': '🖼️',
    'text/plain': '📃',
    'video/mp4': '🎬',
    'audio/mpeg': '🎵',
  };

  function getIcon(mimeType) { return MIME_ICONS[mimeType] || '📁'; }

  function formatSize(bytes) {
    if (!bytes || bytes === 0) return '—';
    const n = Number(bytes);
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
    if (n < 1073741824) return (n / 1048576).toFixed(1) + ' MB';
    return (n / 1073741824).toFixed(2) + ' GB';
  }

  function formatDate(dateStr) {
    if (!dateStr) return '—';
    return new Date(dateStr).toLocaleDateString('en-IN', {
      day: '2-digit',
      month: 'short',
      year: 'numeric',
    });
  }

  window.DrDrive = {
    CLASSES,
    EXAMS,
    listFolderContents,
    listFiles,
    createFolder,
    uploadFile,
    deleteFile,
    deleteFolder,
    moveFile,
    downloadChunkedFile,
    getChunkedBlobUrl,
    getDownloadUrl,
    getPreviewUrl,
    getIcon,
    formatSize,
    formatDate,
  };
})();
