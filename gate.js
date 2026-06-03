// ============================================================
// 战三国攻略站 — 密码登录（纯前端，无需后端）
//
// 修改密码：
//   1. 打开 https://tools.superdatas.com/sha256-hash-generator
//   2. 输入你的新密码，复制 SHA-256 哈希值
//   3. 替换下面 PASSWORD_HASH 的值
//   4. 同时替换 index.html 中相同位置的值
//   5. 重新部署
// ============================================================

// 默认密码: sz4s2026
// 把下面的哈希值换成你自己的密码哈希
// 默认密码: sz4s2026  →  部署后请改成你自己的密码！
const PASSWORD_HASH = "4e8ffb6a4fe6a90be48237d18a98ed06f95637388e75a13fd424fcafcabad0b0";

(function () {
  const input = document.getElementById("codeInput");
  const btn = document.getElementById("submitBtn");
  const error = document.getElementById("errorMsg");
  const TOKEN_KEY = "sz4s_auth";
  const REDIRECT = "/index.html";

  // SHA-256 哈希（浏览器内置）
  async function sha256(text) {
    const encoder = new TextEncoder();
    const data = encoder.encode(text);
    const hashBuffer = await crypto.subtle.digest("SHA-256", data);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map((b) => b.toString(16).padStart(2, "0")).join("");
  }

  function showError(msg) {
    error.textContent = msg;
    error.classList.add("show");
    input.classList.add("error");
    setTimeout(() => {
      error.classList.remove("show");
      input.classList.remove("error");
    }, 3000);
  }

  async function submit() {
    const password = input.value.trim();
    if (!password || password.length < 3) {
      showError("请输入密码");
      return;
    }

    btn.classList.add("loading");
    btn.disabled = true;
    error.classList.remove("show");

    try {
      const hash = await sha256(password);

      if (hash === PASSWORD_HASH) {
        // 登录成功，30 天有效
        const expiry = Date.now() + 30 * 24 * 60 * 60 * 1000;
        localStorage.setItem(TOKEN_KEY, JSON.stringify({ hash, expiry }));
        window.location.href = REDIRECT;
      } else {
        showError("密码错误，请重试");
      }
    } catch (err) {
      showError("出错了，请刷新页面重试");
    } finally {
      btn.classList.remove("loading");
      btn.disabled = false;
    }
  }

  btn.addEventListener("click", submit);
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter") submit();
  });

  // 已有登录态则直接跳转
  const saved = localStorage.getItem(TOKEN_KEY);
  if (saved) {
    try {
      const data = JSON.parse(saved);
      if (data.hash === PASSWORD_HASH && data.expiry > Date.now()) {
        window.location.href = REDIRECT;
      }
    } catch (e) {}
  }
})();
