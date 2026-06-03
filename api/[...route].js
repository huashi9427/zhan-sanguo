// ============================================================
// 战三国攻略站 — Vercel Serverless API（统一入口）
//
// 路由：
//   POST /api/validate     — 校验邀请码
//   POST /api/admin/*      — 管理邀请码
//   POST /api/verify-token — 静默验证 token
//
// 存储：
//   优先使用 Vercel KV（需在 dashboard 创建 + 绑定）
//   开发模式下回退到内存存储（重启丢失）
// ============================================================

const STATUS = { UNUSED: "unused", ACTIVE: "active", REVOKED: "revoked" };
const MAX_DEVICES = 2;
const TOKEN_TTL = 30 * 24 * 3600; // 30天

// ---- 简易内存存储（无 KV 时的回退） ----
const memStore = new Map();

function getStore() {
  // Vercel KV
  if (typeof process !== "undefined" && process.env.KV_REST_API_URL) {
    return null; // 返回 null 表示使用 @vercel/kv
  }
  // 回退到内存
  return memStore;
}

async function kvGet(key) {
  try {
    const { kv } = await import("@vercel/kv");
    return await kv.get(key);
  } catch {
    return memStore.get(key) || null;
  }
}

async function kvSet(key, value, opts = {}) {
  try {
    const { kv } = await import("@vercel/kv");
    if (opts?.ex) {
      return await kv.set(key, value, { ex: opts.ex });
    }
    return await kv.set(key, value);
  } catch {
    memStore.set(key, value);
  }
}

async function kvList(prefix) {
  try {
    const { kv } = await import("@vercel/kv");
    const keys = await kv.keys(prefix);
    return keys.map((k) => k.replace(/^code:/, ""));
  } catch {
    return [...memStore.keys()]
      .filter((k) => k.startsWith(prefix) && !k.startsWith("token:"))
      .map((k) => k.replace(/^code:/, ""));
  }
}

// ---- 工具 ----

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
    },
  });
}

function generateToken() {
  const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  return Array.from({ length: 48 }, () => chars[Math.floor(Math.random() * chars.length)]).join("");
}

function simpleHash(str) {
  let hash = 0;
  for (let i = 0; i < str.length; i++) {
    hash = ((hash << 5) - hash) + str.charCodeAt(i);
    hash |= 0;
  }
  return Math.abs(hash).toString(36);
}

async function getCodeData(code) {
  const raw = await kvGet(`code:${code.toUpperCase().trim()}`);
  return raw ? (typeof raw === "string" ? JSON.parse(raw) : raw) : null;
}

async function setCodeData(code, data) {
  await kvSet(`code:${code.toUpperCase().trim()}`, JSON.stringify(data));
}

async function getTokenData(tokenHash) {
  const raw = await kvGet(`token:${tokenHash}`);
  return raw ? (typeof raw === "string" ? JSON.parse(raw) : raw) : null;
}

// ---- 初始化默认邀请码 ----

async function initCodes() {
  const inited = await kvGet("_initialized");
  if (inited) return;

  const defaults = [
    "SZ4S-ALPHA-0001", "SZ4S-ALPHA-0002", "SZ4S-ALPHA-0003",
    "SZ4S-ALPHA-0004", "SZ4S-ALPHA-0005", "SZ4S-ALPHA-0006",
    "SZ4S-ALPHA-0007", "SZ4S-ALPHA-0008", "SZ4S-ALPHA-0009",
    "SZ4S-ALPHA-0010",
  ];

  for (const code of defaults) {
    await setCodeData(code, {
      status: STATUS.UNUSED,
      created_at: Date.now(),
      used_by: [],
      used_at: null,
    });
  }

  await kvSet("_initialized", "true");
}

// ---- 主处理函数 ----

export default async function handler(request) {
  const url = new URL(request.url);
  const path = url.pathname;

  if (request.method === "OPTIONS") {
    return json({ ok: true });
  }

  await initCodes();

  try {
    // ======== POST /api/validate ========
    if (path === "/api/validate" && request.method === "POST") {
      const body = await request.json();
      const { code, fingerprint } = body;

      if (!code || code.length < 4) {
        return json({ ok: false, error: "请输入有效邀请码" }, 400);
      }

      const codeData = await getCodeData(code);
      if (!codeData) {
        return json({ ok: false, error: "邀请码无效" }, 401);
      }
      if (codeData.status === STATUS.REVOKED) {
        return json({ ok: false, error: "邀请码已被撤销" }, 401);
      }

      // 同一设备回来刷新 token
      if (body.token) {
        const td = await getTokenData(simpleHash(body.token));
        if (td && td.code === code.toUpperCase().trim()) {
          return json({ ok: true, token: body.token, refreshed: true });
        }
      }

      // 设备限制
      const fp = fingerprint || "unknown";
      if (codeData.status === STATUS.ACTIVE) {
        if (!codeData.used_by.includes(fp) && codeData.used_by.length >= MAX_DEVICES) {
          return json({ ok: false, error: `此邀请码已达设备上限 (${MAX_DEVICES}台)` }, 403);
        }
      }

      // 激活码
      const token = generateToken();
      const now = Date.now();
      const newUsedBy = codeData.used_by.includes(fp) ? codeData.used_by : [...codeData.used_by, fp];

      await setCodeData(code, {
        ...codeData,
        status: STATUS.ACTIVE,
        used_by: newUsedBy,
        used_at: codeData.used_at || now,
        last_used: now,
      });

      await kvSet(`token:${simpleHash(token)}`, JSON.stringify({
        code: code.toUpperCase().trim(),
        fingerprint: fp,
        created_at: now,
      }), { ex: TOKEN_TTL });

      return json({ ok: true, token });
    }

    // ======== POST /api/admin/generate ========
    if (path === "/api/admin/generate" && request.method === "POST") {
      const body = await request.json();
      if (!body.admin_key || body.admin_key !== process.env.ADMIN_KEY) {
        return json({ ok: false, error: "管理员密钥错误" }, 403);
      }

      const count = Math.min(Math.max(body.count || 1, 1), 100);
      const prefix = (body.prefix || "SZ4S").toUpperCase();
      const codes = [];

      for (let i = 0; i < count; i++) {
        const rand = Math.random().toString(36).substring(2, 8).toUpperCase();
        const cd = `${prefix}-${rand}`;
        await setCodeData(cd, {
          status: STATUS.UNUSED,
          created_at: Date.now(),
          used_by: [],
          used_at: null,
        });
        codes.push(cd);
      }

      return json({ ok: true, codes });
    }

    // ======== POST /api/admin/list ========
    if (path === "/api/admin/list" && request.method === "POST") {
      const body = await request.json();
      if (!body.admin_key || body.admin_key !== process.env.ADMIN_KEY) {
        return json({ ok: false, error: "管理员密钥错误" }, 403);
      }

      const codeKeys = await kvList("code:");
      const codes = [];
      for (const k of codeKeys) {
        const raw = await kvGet(`code:${k}`);
        if (raw) {
          const data = typeof raw === "string" ? JSON.parse(raw) : raw;
          codes.push({ code: k, ...data });
        }
      }

      return json({ ok: true, codes: codes.sort((a, b) => b.created_at - a.created_at) });
    }

    // ======== POST /api/admin/revoke ========
    if (path === "/api/admin/revoke" && request.method === "POST") {
      const body = await request.json();
      if (!body.admin_key || body.admin_key !== process.env.ADMIN_KEY) {
        return json({ ok: false, error: "管理员密钥错误" }, 403);
      }

      const codeData = await getCodeData(body.code);
      if (!codeData) {
        return json({ ok: false, error: "邀请码不存在" }, 404);
      }

      await setCodeData(body.code, { ...codeData, status: STATUS.REVOKED });
      return json({ ok: true, revoked: body.code });
    }

    // ======== POST /api/verify-token ========
    if (path === "/api/verify-token" && request.method === "POST") {
      const body = await request.json();
      if (!body.token) {
        return json({ ok: false, error: "no token" }, 401);
      }

      const td = await getTokenData(simpleHash(body.token));
      if (!td) {
        return json({ ok: false, error: "token expired" }, 401);
      }

      const codeData = await getCodeData(td.code);
      if (!codeData || codeData.status === STATUS.REVOKED) {
        return json({ ok: false, error: "code revoked" }, 401);
      }

      return json({ ok: true, code: td.code });
    }

    return json({ ok: false, error: "not found" }, 404);

  } catch (err) {
    console.error("API Error:", err);
    return json({ ok: false, error: "服务器内部错误" }, 500);
  }
}

// Vercel 需要这个配置来标记为 Edge Function / Node.js
export const config = {
  runtime: "nodejs", // 使用 Node.js runtime（支持 kv）
};
