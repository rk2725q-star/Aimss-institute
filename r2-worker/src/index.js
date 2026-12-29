/**
 * Dr.AIMSS — Cloudflare R2 Storage Worker (JavaScript)
 *
 * Replaces Supabase Storage ("material" bucket) with Cloudflare R2.
 * - Verifies Supabase JWT on every request
 * - Enforces teacher/admin role for write, move, and delete operations
 * - Streams uploads and downloads without buffering in Worker memory
 * - Supports HTTP Range requests (206 Partial Content) for instant PDF streaming
 */

const MAX_LIST_KEYS = 1000;

function getCorsHeaders(request, env) {
  const origin = request.headers.get("Origin") || "";
  const allowed = (env.ALLOWED_ORIGINS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  const allowOrigin =
    allowed.includes("*") || allowed.includes(origin)
      ? origin || "*"
      : allowed[0] || "";

  const headers = {
    "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type, Range",
    "Access-Control-Expose-Headers": "Content-Length, Content-Range, Accept-Ranges, ETag",
    "Vary": "Origin",
  };
  if (allowOrigin) headers["Access-Control-Allow-Origin"] = allowOrigin;
  return headers;
}

function jsonResponse(data, status, request, env) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      ...getCorsHeaders(request, env),
    },
  });
}

function sanitizeKey(raw) {
  if (!raw) return null;
  const cleaned = raw.replace(/\\/g, "/").replace(/^\/+/, "").trim();
  if (!cleaned || cleaned.includes("\0")) return null;
  const segments = cleaned.split("/");
  if (segments.some((s) => s === ".." || s === "." || s === "")) return null;
  return cleaned;
}

function sanitizePrefix(raw) {
  if (!raw) return "";
  const cleaned = raw.replace(/\\/g, "/").replace(/^\/+|\/+$/g, "").trim();
  if (!cleaned || cleaned.includes("\0")) return "";
  const segments = cleaned.split("/");
  if (segments.some((s) => s === ".." || s === ".")) return "";
  return cleaned;
}

function displayNameFromKey(key) {
  const base = key.split("/").pop() || key;
  return base.replace(/^\d+_/, "");
}

function mimeFromName(name) {
  const ext = (name.split(".").pop() || "").toLowerCase();
  const map = {
    pdf: "application/pdf",
    doc: "application/msword",
    docx: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ppt: "application/vnd.ms-powerpoint",
    pptx: "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    xls: "application/vnd.ms-excel",
    xlsx: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    jpg: "image/jpeg",
    jpeg: "image/jpeg",
    png: "image/png",
    gif: "image/gif",
    webp: "image/webp",
    txt: "text/plain",
    mp4: "video/mp4",
    mp3: "audio/mpeg",
  };
  return map[ext] || "application/octet-stream";
}

async function authenticateRequest(request, env, requireWriter) {
  const url = new URL(request.url);
  const authHeader = request.headers.get("Authorization") || "";
  const bearerToken = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
  const token = bearerToken || (url.searchParams.get("token") || "").trim();

  if (!token) {
    return { ok: false, status: 401, error: "Missing authentication token." };
  }

  const userResp = await fetch(`${env.SUPABASE_URL}/auth/v1/user`, {
    headers: {
      apikey: env.SUPABASE_ANON_KEY,
      Authorization: `Bearer ${token}`,
    },
  });

  if (!userResp.ok) {
    return { ok: false, status: 401, error: "Invalid or expired session." };
  }

  const user = await userResp.json();
  if (!user?.id) {
    return { ok: false, status: 401, error: "User not found." };
  }

  const profileResp = await fetch(
    `${env.SUPABASE_URL}/rest/v1/profiles?id=eq.${encodeURIComponent(user.id)}&select=role`,
    {
      headers: {
        apikey: env.SUPABASE_ANON_KEY,
        Authorization: `Bearer ${token}`,
      },
    }
  );

  let role = "student";
  if (profileResp.ok) {
    const rows = await profileResp.json();
    if (rows?.[0]?.role) role = rows[0].role;
  }

  if (requireWriter && !["teacher", "admin"].includes(role)) {
    return { ok: false, status: 403, error: "Only teachers or admins can modify files." };
  }

  return { ok: true, userId: user.id, role };
}

function toFileEntry(obj) {
  const name = obj.key.split("/").pop() || obj.key;
  return {
    id: obj.key,
    name,
    displayName: displayNameFromKey(obj.key),
    mimeType: obj.httpMetadata?.contentType || mimeFromName(name),
    size: obj.size,
    createdTime: obj.uploaded.toISOString(),
    path: obj.key,
    isChunked: false,
  };
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: getCorsHeaders(request, env) });
    }

    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    const isWriteOp =
      request.method === "POST" ||
      request.method === "PUT" ||
      request.method === "DELETE";

    const auth = await authenticateRequest(request, env, isWriteOp);
    if (!auth.ok) {
      return jsonResponse({ error: auth.error }, auth.status, request, env);
    }

    // GET /list?prefix=...
    if (request.method === "GET" && path === "/list") {
      const prefix = sanitizePrefix(url.searchParams.get("prefix"));
      const listPrefix = prefix ? `${prefix}/` : "";
      const listed = await env.MATERIAL_BUCKET.list({
        prefix: listPrefix,
        delimiter: "/",
        limit: MAX_LIST_KEYS,
      });

      const folders = (listed.delimitedPrefixes || [])
        .map((p) => p.replace(/\/$/, ""))
        .filter(Boolean)
        .map((fullPath) => ({
          name: fullPath.split("/").pop() || fullPath,
          path: fullPath,
        }))
        .sort((a, b) => a.name.localeCompare(b.name));

      const files = listed.objects
        .filter((o) => !o.key.endsWith("/.emptyFolderPlaceholder") && o.key !== ".emptyFolderPlaceholder")
        .map(toFileEntry)
        .sort((a, b) => new Date(b.createdTime).getTime() - new Date(a.createdTime).getTime());

      return jsonResponse({ folders, files, role: auth.role }, 200, request, env);
    }

    // GET /list-all?prefix=...
    if (request.method === "GET" && path === "/list-all") {
      const prefix = sanitizePrefix(url.searchParams.get("prefix"));
      const listPrefix = prefix ? `${prefix}/` : "";
      const allObjects = [];
      let cursor;

      do {
        const listed = await env.MATERIAL_BUCKET.list({
          prefix: listPrefix,
          limit: MAX_LIST_KEYS,
          cursor,
        });
        allObjects.push(...listed.objects);
        cursor = listed.truncated ? listed.cursor : undefined;
      } while (cursor);

      const files = allObjects
        .filter((o) => !o.key.endsWith("/.emptyFolderPlaceholder") && o.key !== ".emptyFolderPlaceholder")
        .map(toFileEntry)
        .sort((a, b) => new Date(b.createdTime).getTime() - new Date(a.createdTime).getTime());

      return jsonResponse({ files, role: auth.role }, 200, request, env);
    }

    // GET /file?key=...&download=1&name=...
    if (request.method === "GET" && path === "/file") {
      const key = sanitizeKey(url.searchParams.get("key"));
      if (!key) return jsonResponse({ error: "Invalid file key." }, 400, request, env);

      const hasRange = request.headers.has("range");
      const object = await env.MATERIAL_BUCKET.get(
        key,
        hasRange ? { range: request.headers } : undefined
      );

      if (!object) {
        return jsonResponse({ error: "File not found." }, 404, request, env);
      }

      const headers = new Headers(getCorsHeaders(request, env));
      object.writeHttpMetadata(headers);
      if (!headers.get("Content-Type")) {
        headers.set("Content-Type", mimeFromName(key));
      }
      headers.set("ETag", object.httpEtag);
      headers.set("Accept-Ranges", "bytes");
      headers.set("Cache-Control", "private, max-age=3600");

      const dlName = url.searchParams.get("name") || displayNameFromKey(key);
      const isDownload = url.searchParams.get("download") === "1";
      headers.set(
        "Content-Disposition",
        `${isDownload ? "attachment" : "inline"}; filename="${dlName.replace(/"/g, "")}"`
      );

      if (hasRange && object.range && "offset" in object.range && "length" in object.range) {
        const start = object.range.offset ?? 0;
        const length = object.range.length ?? (object.size - start);
        const end = start + length - 1;
        headers.set("Content-Range", `bytes ${start}-${end}/${object.size}`);
        headers.set("Content-Length", String(length));
        return new Response(object.body, { status: 206, headers });
      }

      headers.set("Content-Length", String(object.size));
      return new Response(object.body, { status: 200, headers });
    }

    // POST /folder
    if (request.method === "POST" && path === "/folder") {
      const body = await request.json().catch(() => ({}));
      const normPath = sanitizePrefix(body.path || null);
      if (!normPath) return jsonResponse({ error: "Invalid folder path." }, 400, request, env);

      await env.MATERIAL_BUCKET.put(`${normPath}/.emptyFolderPlaceholder`, new Uint8Array(0), {
        httpMetadata: { contentType: "text/plain" },
      });
      return jsonResponse({ success: true, path: normPath }, 200, request, env);
    }

    // PUT /upload?key=...
    if ((request.method === "PUT" || request.method === "POST") && path === "/upload") {
      const key = sanitizeKey(url.searchParams.get("key"));
      if (!key) return jsonResponse({ error: "Invalid upload key." }, 400, request, env);
      if (!request.body) return jsonResponse({ error: "Empty request body." }, 400, request, env);

      const contentType = request.headers.get("Content-Type") || mimeFromName(key);
      const uploaded = await env.MATERIAL_BUCKET.put(key, request.body, {
        httpMetadata: { contentType },
      });

      return jsonResponse({ success: true, file: toFileEntry(uploaded) }, 200, request, env);
    }

    // POST /move
    if (request.method === "POST" && path === "/move") {
      const body = await request.json().catch(() => ({}));
      const fromKey = sanitizeKey(body.fromPath || null);
      const toKey = sanitizeKey(body.toPath || null);
      if (!fromKey || !toKey) {
        return jsonResponse({ error: "Invalid source or destination path." }, 400, request, env);
      }
      if (fromKey === toKey) {
        return jsonResponse({ error: "Source and destination are the same." }, 400, request, env);
      }

      const src = await env.MATERIAL_BUCKET.get(fromKey);
      if (!src) return jsonResponse({ error: "Source file not found." }, 404, request, env);

      await env.MATERIAL_BUCKET.put(toKey, src.body, {
        httpMetadata: src.httpMetadata,
      });
      await env.MATERIAL_BUCKET.delete(fromKey);
      return jsonResponse({ success: true, newPath: toKey }, 200, request, env);
    }

    // DELETE /file?key=...
    if (request.method === "DELETE" && path === "/file") {
      const key = sanitizeKey(url.searchParams.get("key"));
      if (!key) return jsonResponse({ error: "Invalid file key." }, 400, request, env);

      await env.MATERIAL_BUCKET.delete(key);
      return jsonResponse({ success: true }, 200, request, env);
    }

    // DELETE /folder?prefix=...
    if (request.method === "DELETE" && path === "/folder") {
      const prefix = sanitizePrefix(url.searchParams.get("prefix"));
      if (!prefix) return jsonResponse({ error: "Invalid folder prefix." }, 400, request, env);

      const listPrefix = `${prefix}/`;
      let cursor;
      do {
        const listed = await env.MATERIAL_BUCKET.list({
          prefix: listPrefix,
          limit: MAX_LIST_KEYS,
          cursor,
        });
        const keys = listed.objects.map((o) => o.key);
        if (keys.length > 0) {
          await env.MATERIAL_BUCKET.delete(keys);
        }
        cursor = listed.truncated ? listed.cursor : undefined;
      } while (cursor);

      return jsonResponse({ success: true }, 200, request, env);
    }

    return jsonResponse({ error: "Not found." }, 404, request, env);
  },
};
