const crypto = require("node:crypto");

const COOKIE = "__Host-portfolio_admin";
const MAX_HTML_BYTES = 4 * 1024 * 1024;
const REPO = "akhilababulearning/portfolio";
const PATH = "index.html";

function reply(res, status, body) {
  res.setHeader("Cache-Control", "no-store");
  res.status(status).json(body);
}

function equal(a, b) {
  const left = crypto.createHash("sha256").update(a).digest();
  const right = crypto.createHash("sha256").update(b).digest();
  return crypto.timingSafeEqual(left, right);
}

function signature(value) {
  return crypto.createHmac("sha256", process.env.ADMIN_SESSION_SECRET).update(value).digest("base64url");
}

function authorized(req) {
  const cookie = (req.headers.cookie || "").split(";").map(item => item.trim()).find(item => item.startsWith(COOKIE + "="));
  if (!cookie) return false;
  const [expires, nonce, mac, extra] = cookie.slice(COOKIE.length + 1).split(".");
  if (extra || !/^\d+$/.test(expires || "") || !/^[A-Za-z0-9_-]+$/.test(nonce || "") || !mac) return false;
  return Number(expires) > Date.now() && equal(mac, signature(`${expires}.${nonce}`));
}

function cookie(res, value, maxAge) {
  res.setHeader("Set-Cookie", `${COOKIE}=${value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`);
}

async function github(path, options = {}) {
  const response = await fetch(`https://api.github.com/repos/${REPO}${path}`, {
    ...options,
    headers: {
      Accept: "application/vnd.github+json",
      Authorization: `Bearer ${process.env.GITHUB_PORTFOLIO_TOKEN}`,
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "Akhila-portfolio-admin",
      ...options.headers
    }
  });
  if (!response.ok) {
    const error = new Error(`GitHub returned ${response.status}`);
    error.status = response.status;
    throw error;
  }
  return response;
}

module.exports = async function handler(req, res) {
  if (req.method !== "POST") return reply(res, 405, { error: "Method not allowed." });
  if (!process.env.ADMIN_PASSWORD || !process.env.ADMIN_SESSION_SECRET || process.env.ADMIN_SESSION_SECRET.length < 32 ||
      !process.env.GITHUB_PORTFOLIO_TOKEN || process.env.ADMIN_RATE_LIMIT_CONFIGURED !== "true") {
    return reply(res, 503, { error: "Admin is not configured. Set the required environment variables and enable the login firewall rule." });
  }
  const host = req.headers.host;
  if (!host || req.headers.origin !== `https://${host}`) return reply(res, 403, { error: "Invalid request origin." });
  const body = req.body;
  if (!body || typeof body !== "object" || typeof body.action !== "string") return reply(res, 400, { error: "Invalid request." });

  if (body.action === "login") {
    if (typeof body.password !== "string" || body.password.length > 1024 || !equal(body.password, process.env.ADMIN_PASSWORD)) {
      return reply(res, 401, { error: "Incorrect password." });
    }
    const value = `${Date.now() + 8 * 60 * 60 * 1000}.${crypto.randomBytes(24).toString("base64url")}`;
    cookie(res, `${value}.${signature(value)}`, 8 * 60 * 60);
    return reply(res, 200, { ok: true });
  }
  if (!authorized(req)) return reply(res, 401, { error: "Please sign in again." });
  if (body.action === "logout") {
    cookie(res, "", 0);
    return reply(res, 200, { ok: true });
  }
  try {
    if (body.action === "state") {
      const meta = await (await github(`/contents/${PATH}?ref=main`)).json();
      const raw = await (await github(`/git/blobs/${meta.sha}`, { headers: { Accept: "application/vnd.github.raw+json" } })).text();
      const match = raw.match(/<script id="portfolio-data" type="application\/json">([\s\S]*?)<\/script>/);
      if (!match) throw new Error("The repository file is not a compatible portfolio.");
      return reply(res, 200, { sha: meta.sha, data: JSON.parse(match[1]) });
    }
    if (body.action === "save") {
      if (typeof body.html !== "string" || Buffer.byteLength(body.html) > MAX_HTML_BYTES ||
          typeof body.sha !== "string" || !/^[a-f0-9]{40}$/.test(body.sha) ||
          !body.html.includes('id="portfolio-data"') || !body.html.includes('id="editorDialog"')) {
        return reply(res, 400, { error: "Invalid or oversized portfolio. Keep the saved HTML under 4 MB." });
      }
      const response = await github(`/contents/${PATH}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          message: "Update portfolio content",
          branch: "main",
          sha: body.sha,
          content: Buffer.from(body.html).toString("base64")
        })
      });
      const result = await response.json();
      return reply(res, 200, { sha: result.content.sha });
    }
    return reply(res, 400, { error: "Unknown action." });
  } catch (error) {
    console.error("Admin operation failed:", error.message);
    if (error.status === 409 || error.status === 422) return reply(res, 409, { error: "The portfolio changed in GitHub. Reload the latest deployment before editing." });
    return reply(res, 502, { error: "Could not access GitHub. Check server logs and repository permissions." });
  }
};
