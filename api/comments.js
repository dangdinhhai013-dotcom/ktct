'use strict';

const crypto = require('crypto');

const ALLOWED_ROLES = [
  'Sinh viên nghiên cứu KTCT',
  'Giảng viên / Nghiên cứu viên',
  'Độc giả quan tâm chính sách'
];

const BLOCKED_WORDS = [
  'ngu dốt',
  'đần độn',
  'vô học',
  'chửi',
  'lừa đảo',
  'rác rưởi',
  'đồ ngu',
  'khốn nạn',
  'fuck',
  'shit',
  'đm',
  'vcl'
];

const KEY_COMMENTS_HASH = 'ttdh:v1:comments:data';
const KEY_LIKES_HASH = 'ttdh:v1:comments:likes';
const RATE_LIMIT_MAX = 5;
const RATE_LIMIT_WINDOW_SEC = 600; // 10 minutes
const DUP_WINDOW_SEC = 300; // 5 minutes

function getRedisCredentials() {
  const url = (process.env.UPSTASH_REDIS_REST_URL || process.env.KV_REST_API_URL || '').trim().replace(/\/+$/, '');
  const token = (process.env.UPSTASH_REDIS_REST_TOKEN || process.env.KV_REST_API_TOKEN || '').trim();
  if (!url || !token) {
    const err = new Error('REDIS_NOT_CONFIGURED');
    err.code = 'REDIS_NOT_CONFIGURED';
    throw err;
  }
  return { url, token };
}

let cachedSdkClient = null;
let cachedSdkUrl = '';

async function getSdkRedisOrNull(url, token) {
  if (process.env.FORCE_REST_FALLBACK === '1') return null;
  if (cachedSdkClient && cachedSdkUrl === url) return cachedSdkClient;
  try {
    const mod = require('@upstash/redis');
    if (mod && mod.Redis) {
      cachedSdkClient = new mod.Redis({ url, token });
      cachedSdkUrl = url;
      return cachedSdkClient;
    }
  } catch (_) {}
  return null;
}

async function upstashRestCommand(commandArr) {
  const { url, token } = getRedisCredentials();
  const res = await fetch(url, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify(commandArr)
  });
  if (!res.ok) {
    throw new Error(`UPSTASH_HTTP_${res.status}`);
  }
  const body = await res.json();
  if (body && body.error) {
    throw new Error('UPSTASH_CMD_ERROR');
  }
  return body ? body.result : null;
}

function arrayPairsToObject(val) {
  if (!val) return {};
  if (!Array.isArray(val) && typeof val === 'object') return val;
  const out = {};
  for (let i = 0; i < val.length; i += 2) {
    out[String(val[i])] = val[i + 1];
  }
  return out;
}

const store = {
  async hget(key, field) {
    const { url, token } = getRedisCredentials();
    const sdk = await getSdkRedisOrNull(url, token);
    if (sdk) {
      const v = await sdk.hget(key, field);
      if (v === null || v === undefined) return null;
      return typeof v === 'string' ? v : JSON.stringify(v);
    }
    return upstashRestCommand(['HGET', key, field]);
  },
  async hset(key, field, value) {
    const { url, token } = getRedisCredentials();
    const sdk = await getSdkRedisOrNull(url, token);
    if (sdk) return sdk.hset(key, { [field]: value });
    return upstashRestCommand(['HSET', key, field, value]);
  },
  async hdel(key, ...fields) {
    if (!fields.length) return 0;
    const { url, token } = getRedisCredentials();
    const sdk = await getSdkRedisOrNull(url, token);
    if (sdk) return sdk.hdel(key, ...fields);
    return upstashRestCommand(['HDEL', key, ...fields]);
  },
  async hgetall(key) {
    const { url, token } = getRedisCredentials();
    const sdk = await getSdkRedisOrNull(url, token);
    if (sdk) return (await sdk.hgetall(key)) || {};
    return arrayPairsToObject(await upstashRestCommand(['HGETALL', key]));
  },
  async hincrby(key, field, delta) {
    const { url, token } = getRedisCredentials();
    const sdk = await getSdkRedisOrNull(url, token);
    if (sdk) return sdk.hincrby(key, field, delta);
    return upstashRestCommand(['HINCRBY', key, field, String(delta)]);
  },
  async incrWithExpire(key, ttlSec) {
    const { url, token } = getRedisCredentials();
    const sdk = await getSdkRedisOrNull(url, token);
    if (sdk) {
      const count = await sdk.incr(key);
      if (count === 1) {
        await sdk.expire(key, ttlSec);
      } else {
        const ttl = await sdk.ttl(key);
        if (typeof ttl === 'number' && ttl < 0) await sdk.expire(key, ttlSec);
      }
      return count;
    }
    const count = Number(await upstashRestCommand(['INCR', key]));
    if (count === 1) {
      await upstashRestCommand(['EXPIRE', key, String(ttlSec)]);
    } else if (Number(await upstashRestCommand(['TTL', key])) < 0) {
      await upstashRestCommand(['EXPIRE', key, String(ttlSec)]);
    }
    return count;
  },
  async get(key) {
    const { url, token } = getRedisCredentials();
    const sdk = await getSdkRedisOrNull(url, token);
    if (sdk) return sdk.get(key);
    return upstashRestCommand(['GET', key]);
  },
  async setEx(key, value, ttlSec, nxOnly) {
    const { url, token } = getRedisCredentials();
    const sdk = await getSdkRedisOrNull(url, token);
    if (sdk) {
      const opts = { ex: ttlSec };
      if (nxOnly) opts.nx = true;
      return sdk.set(key, value, opts);
    }
    const cmd = ['SET', key, String(value), 'EX', String(ttlSec)];
    if (nxOnly) cmd.push('NX');
    return upstashRestCommand(cmd);
  }
};

function sanitizeString(input, allowNewlines) {
  if (typeof input !== 'string') return '';
  let s = input.normalize('NFC');
  if (allowNewlines) {
    s = s.replace(/\r\n?/g, '\n').replace(/[\x00-\x09\x0B-\x1F\x7F]/g, '').replace(/\n{3,}/g, '\n\n');
  } else {
    s = s.replace(/[\x00-\x1F\x7F]/g, ' ').replace(/\s+/g, ' ');
  }
  return s.trim();
}

function charLen(str) {
  return Array.from(str).length;
}

function findBlockedWord(nameStr, textStr) {
  const combined = `${nameStr} ${textStr}`.toLowerCase().normalize('NFC').replace(/\s+/g, ' ');
  for (const w of BLOCKED_WORDS) {
    const escaped = w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const rx = new RegExp(`(^|[^\\p{L}\\p{N}])${escaped}($|[^\\p{L}\\p{N}])`, 'iu');
    if (rx.test(combined)) return w;
  }
  return null;
}

function getClientIpHash(req) {
  const xff = req.headers['x-forwarded-for'];
  const rawIp = (
    (typeof xff === 'string' ? xff.split(',')[0] : '') ||
    req.headers['x-real-ip'] ||
    (req.socket && req.socket.remoteAddress) ||
    'unknown'
  ).trim();
  const daySalt = new Date().toISOString().slice(0, 10);
  return crypto.createHash('sha256').update(`ttdh-rl:${daySalt}:${rawIp}`).digest('hex').slice(0, 24);
}

function verifySameOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return true;
  try {
    const originHost = new URL(origin).host.toLowerCase();
    const reqHost = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim().toLowerCase();
    if (!reqHost) return true;
    return originHost === reqHost;
  } catch (_) {
    return false;
  }
}

function sendJson(res, statusCode, payload, extraHeaders) {
  res.statusCode = statusCode;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cache-Control', 'no-store, max-age=0');
  if (extraHeaders && typeof extraHeaders === 'object') {
    for (const [k, v] of Object.entries(extraHeaders)) res.setHeader(k, v);
  }
  res.end(JSON.stringify(payload));
}

async function readJsonBody(req) {
  if (req.body && typeof req.body === 'object' && !Buffer.isBuffer(req.body)) return req.body;
  if (typeof req.body === 'string') return req.body ? JSON.parse(req.body) : {};
  if (Buffer.isBuffer(req.body)) {
    const s = req.body.toString('utf8');
    return s ? JSON.parse(s) : {};
  }
  return new Promise((resolve, reject) => {
    let raw = '';
    let settled = false;
    req.on('data', (chunk) => {
      if (settled) return;
      raw += chunk.toString('utf8');
      if (raw.length > 32 * 1024) {
        settled = true;
        if (typeof req.destroy === 'function') req.destroy();
        reject(new Error('PAYLOAD_TOO_LARGE'));
      }
    });
    req.on('end', () => {
      if (settled) return;
      settled = true;
      try {
        resolve(raw ? JSON.parse(raw) : {});
      } catch (_) {
        reject(new Error('INVALID_JSON'));
      }
    });
    req.on('error', (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
  });
}

function parseStoredComment(val) {
  if (!val) return null;
  if (typeof val === 'object') return val;
  try {
    return JSON.parse(val);
  } catch (_) {
    return null;
  }
}

function verifyAdminAuth(req) {
  const configured = (process.env.ADMIN_TOKEN || '').trim();
  if (!configured) {
    return { ok: false, status: 500, error: 'Chưa cấu hình biến môi trường ADMIN_TOKEN trên máy chủ Vercel.' };
  }
  const authHeader = String(req.headers.authorization || '').trim();
  if (!authHeader.startsWith('Bearer ')) {
    return { ok: false, status: 401, error: 'Thiếu header Authorization: Bearer <ADMIN_TOKEN>.' };
  }
  const provided = authHeader.slice(7).trim();
  const bufA = Buffer.from(configured, 'utf8');
  const bufB = Buffer.from(provided, 'utf8');
  if (bufA.length !== bufB.length || !crypto.timingSafeEqual(bufA, bufB)) {
    return { ok: false, status: 403, error: 'Mã xác thực quản trị (ADMIN_TOKEN) không hợp lệ.' };
  }
  return { ok: true };
}

function parseQueryAndPath(req) {
  let pathname = '/api/comments';
  let query = (req.query && typeof req.query === 'object') ? { ...req.query } : {};
  try {
    const u = new URL(req.url || '/api/comments', 'http://localhost');
    pathname = u.pathname;
    for (const [k, v] of u.searchParams.entries()) {
      if (query[k] === undefined) query[k] = v;
    }
  } catch (_) {}
  const parts = pathname.split('/').filter(Boolean);
  const lastSeg = parts[parts.length - 1] || '';
  const isLikePath = lastSeg === 'like' || query.action === 'like';
  let decodedSeg = '';
  if (!isLikePath && lastSeg && lastSeg !== 'comments') {
    try {
      decodedSeg = decodeURIComponent(lastSeg);
    } catch (_) {
      decodedSeg = '';
    }
  }
  const pathId = decodedSeg || (query.id || '');
  return { query, isLikePath, targetId: sanitizeString(String(pathId), false) };
}

async function handleGet(query, res) {
  const offset = Math.max(0, parseInt(query.offset || '0', 10) || 0);
  const limit = Math.min(100, Math.max(1, parseInt(query.limit || '20', 10) || 20));

  const [rawCommentsMap, rawLikesMap] = await Promise.all([
    store.hgetall(KEY_COMMENTS_HASH),
    store.hgetall(KEY_LIKES_HASH)
  ]);

  const visibleById = new Map();
  for (const [, rawVal] of Object.entries(rawCommentsMap || {})) {
    const c = parseStoredComment(rawVal);
    if (!c || !c.id || c.status !== 'visible') continue;
    const atomicLikes = parseInt((rawLikesMap && rawLikesMap[c.id]) || '0', 10) || 0;
    visibleById.set(c.id, {
      id: String(c.id),
      parentId: c.parentId ? String(c.parentId) : null,
      name: String(c.name || ''),
      role: String(c.role || ''),
      text: String(c.text || ''),
      createdAt: String(c.createdAt || ''),
      likes: Math.max(Number(c.likes) || 0, atomicLikes),
      status: 'visible'
    });
  }

  const roots = [];
  const repliesByRoot = new Map();

  for (const c of visibleById.values()) {
    if (!c.parentId) {
      roots.push(c);
    } else {
      const parent = visibleById.get(c.parentId);
      if (!parent) continue;
      const rootId = parent.parentId ? parent.parentId : parent.id;
      if (!visibleById.has(rootId)) continue;
      if (!repliesByRoot.has(rootId)) repliesByRoot.set(rootId, []);
      repliesByRoot.get(rootId).push({ ...c, parentId: rootId });
    }
  }

  roots.sort((a, b) => {
    const diff = (Date.parse(b.createdAt) || 0) - (Date.parse(a.createdAt) || 0);
    return diff !== 0 ? diff : b.id.localeCompare(a.id);
  });

  for (const list of repliesByRoot.values()) {
    list.sort((a, b) => {
      const diff = (Date.parse(a.createdAt) || 0) - (Date.parse(b.createdAt) || 0);
      return diff !== 0 ? diff : a.id.localeCompare(b.id);
    });
  }

  const totalRoots = roots.length;
  const pageRoots = roots.slice(offset, offset + limit).map((r) => ({
    ...r,
    replies: repliesByRoot.get(r.id) || []
  }));

  let totalVisible = totalRoots;
  for (const r of roots) totalVisible += (repliesByRoot.get(r.id) || []).length;

  return sendJson(res, 200, {
    comments: pageRoots,
    totalRoots,
    totalVisible,
    offset,
    limit,
    hasMore: offset + limit < totalRoots,
    nextOffset: offset + pageRoots.length
  });
}

async function handleLike(req, res) {
  if (!verifySameOrigin(req)) {
    return sendJson(res, 403, { error: 'Yêu cầu khác nguồn (cross-origin) không được phép.' });
  }
  let body;
  try {
    body = await readJsonBody(req);
  } catch (_) {
    return sendJson(res, 400, { error: 'Dữ liệu JSON không hợp lệ.' });
  }
  const id = sanitizeString(String(body.id || ''), false);
  if (!id || id.length > 64) {
    return sendJson(res, 400, { error: 'Mã bình luận (id) không hợp lệ.' });
  }

  const ipHash = getClientIpHash(req);
  const rlCount = await store.incrWithExpire(`ttdh:v1:rl:like:${ipHash}`, 600);
  if (rlCount > 30) {
    return sendJson(res, 429, { error: 'Bạn thao tác quá nhanh. Vui lòng thử lại sau ít phút.' });
  }

  const comment = parseStoredComment(await store.hget(KEY_COMMENTS_HASH, id));
  if (!comment || comment.status !== 'visible') {
    return sendJson(res, 404, { error: 'Không tìm thấy bình luận.' });
  }

  const setRes = await store.setEx(`ttdh:v1:liked:${ipHash}:${id}`, '1', 86400, true);
  let totalLikes;
  if (setRes) {
    totalLikes = Number(await store.hincrby(KEY_LIKES_HASH, id, 1)) || 1;
  } else {
    const existing = await store.hget(KEY_LIKES_HASH, id);
    totalLikes = Math.max(Number(comment.likes) || 0, parseInt(existing || '0', 10) || 0);
  }
  return sendJson(res, 200, { ok: true, id, likes: totalLikes, alreadyLiked: !setRes });
}

async function handleCreate(req, res) {
  if (!verifySameOrigin(req)) {
    return sendJson(res, 403, { error: 'Yêu cầu khác nguồn (cross-origin) không được phép.' });
  }
  let body;
  try {
    body = await readJsonBody(req);
  } catch (_) {
    return sendJson(res, 400, { error: 'Dữ liệu JSON gửi lên không hợp lệ.' });
  }

  // Allow action:"like" inside POST /api/comments body as well
  if (body && body.action === 'like') {
    req.body = body;
    return handleLike(req, res);
  }

  const honeypot = typeof body.website === 'string' ? body.website.trim() : '';
  if (honeypot.length > 0) {
    return sendJson(res, 400, { error: 'Yêu cầu không hợp lệ.' });
  }

  const name = sanitizeString(body.name, false);
  const role = sanitizeString(body.role, false);
  let text = sanitizeString(body.text, true);
  const rawParentId = body.parentId === null || body.parentId === undefined ? '' : sanitizeString(String(body.parentId), false);

  const nameLen = charLen(name);
  if (nameLen < 1 || nameLen > 40) {
    return sendJson(res, 400, { error: 'Tên hoặc bút danh là bắt buộc và phải từ 1 đến 40 ký tự.' });
  }
  if (!ALLOWED_ROLES.includes(role)) {
    return sendJson(res, 400, { error: 'Vai trò độc giả không thuộc danh sách cho phép.' });
  }
  const textLen = charLen(text);
  if (textLen < 1 || textLen > 500) {
    return sendJson(res, 400, { error: 'Nội dung bình luận phải từ 1 đến 500 ký tự.' });
  }

  if (findBlockedWord(name, text)) {
    return sendJson(res, 400, {
      error: 'Bộ lọc kiểm duyệt học thuật đã từ chối bình luận do chứa từ ngữ chưa phù hợp. Vui lòng diễn đạt lại theo tinh thần trao đổi khoa học.'
    });
  }

  let effectiveParentId = null;
  if (rawParentId) {
    const parentObj = parseStoredComment(await store.hget(KEY_COMMENTS_HASH, rawParentId));
    if (!parentObj || parentObj.status !== 'visible') {
      return sendJson(res, 400, { error: 'Bình luận gốc cần trả lời không tồn tại hoặc đã bị ẩn.' });
    }
    if (parentObj.parentId) {
      const rootObj = parseStoredComment(await store.hget(KEY_COMMENTS_HASH, String(parentObj.parentId)));
      if (!rootObj || rootObj.status !== 'visible') {
        return sendJson(res, 400, { error: 'Bình luận gốc cần trả lời không tồn tại hoặc đã bị ẩn.' });
      }
      effectiveParentId = String(rootObj.id);
      if (!text.startsWith(`@${parentObj.name}`)) {
        text = `@${parentObj.name} ${text}`;
        if (charLen(text) > 500) {
          return sendJson(res, 400, { error: 'Nội dung trả lời (kèm @tên) không được vượt quá 500 ký tự.' });
        }
      }
    } else {
      effectiveParentId = String(parentObj.id);
    }
  }

  const ipHash = getClientIpHash(req);
  const reqCount = await store.incrWithExpire(`ttdh:v1:rl:cmt:${ipHash}`, RATE_LIMIT_WINDOW_SEC);
  if (reqCount > RATE_LIMIT_MAX) {
    return sendJson(
      res,
      429,
      { error: 'Bạn đã gửi tối đa 5 bình luận trong 10 phút. Vui lòng đợi ít phút trước khi gửi tiếp.' },
      { 'Retry-After': String(RATE_LIMIT_WINDOW_SEC) }
    );
  }

  const dupKey = `ttdh:v1:dup:cmt:${ipHash}`;
  const dupSig = crypto.createHash('sha256').update(`${name.toLowerCase()}|${effectiveParentId || ''}|${text.toLowerCase()}`).digest('hex');
  if (String((await store.get(dupKey)) || '') === dupSig) {
    return sendJson(res, 400, { error: 'Bình luận này trùng lặp với nội dung bạn vừa gửi.' });
  }
  await store.setEx(dupKey, dupSig, DUP_WINDOW_SEC, false);

  const comment = {
    id: `cmt_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`,
    parentId: effectiveParentId,
    name,
    role,
    text,
    createdAt: new Date().toISOString(),
    likes: 0,
    status: 'visible'
  };
  await store.hset(KEY_COMMENTS_HASH, comment.id, JSON.stringify(comment));
  return sendJson(res, 201, { ok: true, comment });
}

async function handleModerate(req, res, targetId) {
  if (!verifySameOrigin(req)) {
    return sendJson(res, 403, { error: 'Yêu cầu khác nguồn (cross-origin) không được phép.' });
  }
  const auth = verifyAdminAuth(req);
  if (!auth.ok) return sendJson(res, auth.status, { error: auth.error });

  if (!targetId || targetId.length > 64) {
    return sendJson(res, 400, { error: 'Thiếu mã bình luận (id) cần kiểm duyệt.' });
  }
  const existing = parseStoredComment(await store.hget(KEY_COMMENTS_HASH, targetId));
  if (!existing) {
    return sendJson(res, 404, { error: 'Không tìm thấy bình luận với mã đã cung cấp.' });
  }

  if (req.method === 'PATCH') {
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch (_) {
      return sendJson(res, 400, { error: 'Dữ liệu JSON không hợp lệ.' });
    }
    const nextStatus = body.status === 'visible' ? 'visible' : 'hidden';
    await store.hset(KEY_COMMENTS_HASH, targetId, JSON.stringify({ ...existing, status: nextStatus }));
    return sendJson(res, 200, { ok: true, id: targetId, status: nextStatus });
  }

  const allMap = await store.hgetall(KEY_COMMENTS_HASH);
  const idsToDelete = [targetId];
  for (const [cid, rawVal] of Object.entries(allMap || {})) {
    if (cid === targetId) continue;
    const c = parseStoredComment(rawVal);
    if (c && c.parentId === targetId) idsToDelete.push(cid);
  }
  await store.hdel(KEY_COMMENTS_HASH, ...idsToDelete);
  await store.hdel(KEY_LIKES_HASH, ...idsToDelete);
  return sendJson(res, 200, { ok: true, deletedIds: idsToDelete });
}

module.exports = async function handler(req, res) {
  try {
    const { query, isLikePath, targetId } = parseQueryAndPath(req);
    if (req.method === 'GET') return await handleGet(query, res);
    if (req.method === 'POST') return isLikePath ? await handleLike(req, res) : await handleCreate(req, res);
    if (req.method === 'PATCH' || req.method === 'DELETE') return await handleModerate(req, res, targetId);
    return sendJson(res, 405, { error: 'Phương thức HTTP không được hỗ trợ.' }, { Allow: 'GET, POST, PATCH, DELETE' });
  } catch (err) {
    if (err && err.code === 'REDIS_NOT_CONFIGURED') {
      return sendJson(res, 500, {
        error: 'Máy chủ Vercel chưa kết nối Upstash Redis (thiếu UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN hoặc KV_REST_API_URL / KV_REST_API_TOKEN trong tab Storage / Environment Variables).'
      });
    }
    return sendJson(res, 500, { error: 'Lỗi máy chủ nội bộ khi xử lý bình luận.' });
  }
};
