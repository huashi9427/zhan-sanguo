// ============================================================
// 战三国攻略站 — Cloudflare Pages Functions / API
//
// 处理：
//   POST /api/validate   — 校验邀请码，返回 token
//   POST /api/admin/*    — 管理邀请码（需要 admin key）
// ============================================================

// 邀请码状态：unused → 未被使用 | active → 已被激活 | revoked → 已撤销
const STATUS = { UNUSED: "unused", ACTIVE: "active", REVOKED: "revoked" };
const MAX_DEVICES = 2; // 一个码最多绑定 2 台设备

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
    const c = str.charCodeAt(i);
    hash = ((hash << 5) - hash) + c;
    hash |= 0;
  }
  return Math.abs(hash).toString(36);
}

// ========== 邀请码管理 ==========

async function getCodeData(code, env) {
  const key = `code:${code.toUpperCase().trim()}`;
  const raw = await env.INVITE_CODES.get(key);
  return raw ? JSON.parse(raw) : null;
}

async function setCodeData(code, data, env) {
  const key = `code:${code.toUpperCase().trim()}`;
  await env.INVITE_CODES.put(key, JSON.stringify(data));
}

async function getTokenData(tokenHash, env) {
  const raw = await env.INVITE_CODES.get(`token:${tokenHash}`);
  return raw ? JSON.parse(raw) : null;
}

// ========== 初始化邀请码（首次部署时调用） ==========

async function initCodes(env) {
  const initialized = await env.INVITE_CODES.get("_initialized");
  if (initialized) return;

  // 默认邀请码 — 部署后主播可通过 admin 面板更换
  const defaultCodes = [
    "SZ4S-ALPHA-0001", "SZ4S-ALPHA-0002", "SZ4S-ALPHA-0003",
    "SZ4S-ALPHA-0004", "SZ4S-ALPHA-0005", "SZ4S-ALPHA-0006",
    "SZ4S-ALPHA-0007", "SZ4S-ALPHA-0008", "SZ4S-ALPHA-0009",
    "SZ4S-ALPHA-0010",
  ];

  for (const code of defaultCodes) {
    await setCodeData(code, {
      status: STATUS.UNUSED,
      created_at: Date.now(),
      used_by: [],
      used_at: null,
    }, env);
  }

  await env.INVITE_CODES.put("_initialized", "true");
}

// ========== API 路由 ==========

export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);
  const path = url.pathname;

  // CORS 预检
  if (request.method === "OPTIONS") {
    return json({ ok: true });
  }

  // 初始化
  await initCodes(env);

  try {
    // POST /api/validate
    if (path === "/api/validate" && request.method === "POST") {
      const body = await request.json();
      const { code, fingerprint } = body;

      if (!code || code.length < 6) {
        return json({ ok: false, error: "请输入有效邀请码" }, 400);
      }

      const codeData = await getCodeData(code, env);

      if (!codeData) {
        return json({ ok: false, error: "邀请码无效" }, 401);
      }

      if (codeData.status === STATUS.REVOKED) {
        return json({ ok: false, error: "邀请码已被撤销" }, 401);
      }

      // 检查是否已有 token（同一设备回来刷新）
      const existingToken = body.token;
      if (existingToken) {
        const tokenData = await getTokenData(simpleHash(existingToken), env);
        if (tokenData && tokenData.code === code.toUpperCase().trim()) {
          return json({ ok: true, token: existingToken, refreshed: true });
        }
      }

      // 检查设备限制
      const fp = fingerprint || "unknown";
      if (codeData.status === STATUS.ACTIVE) {
        const alreadyBound = codeData.used_by.includes(fp);
        if (!alreadyBound && codeData.used_by.length >= MAX_DEVICES) {
          return json({ ok: false, error: `邀请码已达到设备上限 (${MAX_DEVICES}台)` }, 403);
        }
      }

      // 激活码
      const token = generateToken();
      const now = Date.now();

      const newUsedBy = codeData.used_by.includes(fp)
        ? codeData.used_by
        : [...codeData.used_by, fp];

      await setCodeData(code, {
        ...codeData,
        status: STATUS.ACTIVE,
        used_by: newUsedBy,
        used_at: codeData.used_at || now,
        last_used: now,
      }, env);

      // 存储 token → code 映射
      await env.INVITE_CODES.put(`token:${simpleHash(token)}`, JSON.stringify({
        code: code.toUpperCase().trim(),
        fingerprint: fp,
        created_at: now,
      }), { expirationTtl: 30 * 24 * 3600 }); // 30天过期

      return json({ ok: true, token });
    }

    // POST /api/admin/generate  — 生成新邀请码
    if (path === "/api/admin/generate" && request.method === "POST") {
      const body = await request.json();
      const { admin_key, count = 1, prefix = "SZ4S" } = body;

      if (!admin_key || admin_key !== env.ADMIN_KEY) {
        return json({ ok: false, error: "管理员密钥错误" }, 403);
      }

      const num = Math.min(Math.max(count, 1), 100);
      const codes = [];

      for (let i = 0; i < num; i++) {
        const rand = Math.random().toString(36).substring(2, 8).toUpperCase();
        const code = `${prefix}-${rand}`;
        await setCodeData(code, {
          status: STATUS.UNUSED,
          created_at: Date.now(),
          used_by: [],
          used_at: null,
        }, env);
        codes.push(code);
      }

      return json({ ok: true, codes });
    }

    // POST /api/admin/list  — 列出所有邀请码
    if (path === "/api/admin/list" && request.method === "POST") {
      const body = await request.json();
      const { admin_key } = body;

      if (!admin_key || admin_key !== env.ADMIN_KEY) {
        return json({ ok: false, error: "管理员密钥错误" }, 403);
      }

      const list = await env.INVITE_CODES.list({ prefix: "code:" });
      const codes = [];
      for (const key of list.keys) {
        const raw = await env.INVITE_CODES.get(key.name);
        if (raw) {
          const data = JSON.parse(raw);
          codes.push({ code: key.name.replace("code:", ""), ...data });
        }
      }

      return json({ ok: true, codes: codes.sort((a, b) => b.created_at - a.created_at) });
    }

    // POST /api/admin/revoke  — 撤销邀请码
    if (path === "/api/admin/revoke" && request.method === "POST") {
      const body = await request.json();
      const { admin_key, code } = body;

      if (!admin_key || admin_key !== env.ADMIN_KEY) {
        return json({ ok: false, error: "管理员密钥错误" }, 403);
      }

      const codeData = await getCodeData(code, env);
      if (!codeData) {
        return json({ ok: false, error: "邀请码不存在" }, 404);
      }

      await setCodeData(code, { ...codeData, status: STATUS.REVOKED }, env);
      return json({ ok: true, revoked: code });
    }

    // POST /api/admin/verify-token — 验证 token 是否有效
    if (path === "/api/verify-token" && request.method === "POST") {
      const body = await request.json();
      const { token } = body;

      if (!token) {
        return json({ ok: false, error: "no token" }, 401);
      }

      const tokenData = await getTokenData(simpleHash(token), env);
      if (!tokenData) {
        return json({ ok: false, error: "token expired or invalid" }, 401);
      }

      const codeData = await getCodeData(tokenData.code, env);
      if (!codeData || codeData.status === STATUS.REVOKED) {
        return json({ ok: false, error: "code revoked" }, 401);
      }

      return json({ ok: true, code: tokenData.code });
    }

    return json({ ok: false, error: "not found" }, 404);

  } catch (err) {
    return json({ ok: false, error: "服务器内部错误" }, 500);
  }
}
