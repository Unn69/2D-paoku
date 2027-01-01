// 荒野冲刺 账户服务：仅用 Node.js 内置模块（Node 16+），无需 npm install
// 启动: node server.js  然后打开 http://localhost:3000
"use strict";
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { promisify } = require("util");
const scrypt = promisify(crypto.scrypt);

const PORT = Number(process.env.PORT) || 3000;
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, "data.json");
const SESSION_MS = 30 * 24 * 3600 * 1000;
const NAME_RE = /^[\p{Script=Han}A-Za-z0-9]{2,16}$/u;

// ---------- 存储 ----------
let raw = { users: [], sessions: [] };
try {
  raw = JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
} catch (e) {
  if (e.code !== "ENOENT") throw e; // 数据损坏时停止启动，避免覆盖
}
const users = new Map(raw.users.map(u => [u.username.toLowerCase(), u]));
const sessions = new Map(raw.sessions); // sha256(token) -> { key, expires }

function persist() {
  const now = Date.now();
  for (const [k, s] of sessions) if (s.expires < now) sessions.delete(k);
  const tmp = DATA_FILE + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify({ users: [...users.values()], sessions: [...sessions] }), { mode: 0o600 });
  fs.renameSync(tmp, DATA_FILE);
}

// ---------- 工具 ----------
class HttpError extends Error {
  constructor(status, msg) { super(msg); this.status = status; }
}
const sha256 = s => crypto.createHash("sha256").update(s).digest("hex");
const int = (v, max) => Math.min(max, Math.max(0, Math.floor(Number(v) || 0)));

const CHARS = ["fox", "rabbit", "panda", "cheetah", "shiba", "penguin", "cat", "frog", "rhino"];
const MODES = ["classic", "timed", "coins", "turbo", "moon"];
const ITEMS = ["heart", "shield", "magnet"];
const STATS = ["runs", "distance", "coins", "maxCombo", "exchanged", "spent"];
const obj = (keys, src, fn) => Object.fromEntries(keys.map(k => [k, fn((src || {})[k])]));
const ids = list => CHARS.filter(c => Array.isArray(list) && list.includes(c));

// 只保存白名单字段，并限制数值范围
function saveFields(b) {
  return {
    bestScore: int(b.bestScore, 1e9),
    bankCoins: int(b.bankCoins, 1e9),
    diamonds: int(b.diamonds, 1e8),
    charIdx: int(b.charIdx, 8),
    upgrades: obj(["magnet", "shield", "energy"], b.upgrades, v => int(v, 5)),
    owned: ids(b.owned),
    skills: ids(b.skills),
    items: obj(ITEMS, b.items, v => int(v, 9999)),
    equip: obj(ITEMS, b.equip, v => v !== false),
    bests: obj(MODES, b.bests, v => int(v, 1e9)),
    stats: obj(STATS, b.stats, v => int(v, 1e12)),
    history: (Array.isArray(b.history) ? b.history : []).slice(0, 20).map(h => ({
      time: int(h && h.time, 1e14),
      mode: MODES.includes(h && h.mode) ? h.mode : "classic",
      char: CHARS.includes(h && h.char) ? h.char : "fox",
      score: int(h && h.score, 1e9),
      coins: int(h && h.coins, 1e6)
    }))
  };
}
const publicUser = u => ({ username: u.username, ...saveFields(u) });

function newSession(key) {
  const token = crypto.randomBytes(32).toString("hex");
  sessions.set(sha256(token), { key, expires: Date.now() + SESSION_MS });
  persist();
  return token;
}

function auth(req) {
  const token = (req.headers.authorization || "").replace(/^Bearer /, "");
  const id = sha256(token);
  const s = sessions.get(id);
  if (!s || s.expires < Date.now()) throw new HttpError(401, "登录已过期，请重新登录");
  return { id, user: users.get(s.key) };
}

// 防暴力破解：每个 IP 每分钟最多 10 次登录/注册
const hits = new Map();
function rateLimit(req) {
  let ip = req.socket.remoteAddress;
  // 只有来自本机反向代理的请求，才采用代理传来的真实 IP
  const fwd = req.headers["x-forwarded-for"];
  if (fwd && /^(::1|(::ffff:)?127\.)/.test(ip)) ip = fwd.split(",").pop().trim();
  const now = Date.now();
  let h = hits.get(ip);
  if (!h || now > h.reset) hits.set(ip, (h = { n: 0, reset: now + 60000 }));
  if (++h.n > 10) throw new HttpError(429, "操作太频繁，请 1 分钟后再试");
}
setInterval(() => hits.clear(), 3600000).unref();

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = "";
    req.on("data", c => {
      data += c;
      if (data.length > 30000) { reject(new HttpError(413, "请求过大")); req.destroy(); }
    });
    req.on("end", () => {
      try {
        const body = JSON.parse(data || "{}");
        if (!body || typeof body !== "object") throw new Error();
        resolve(body);
      } catch { reject(new HttpError(400, "请求格式错误")); }
    });
    req.on("error", reject);
  });
}

function credentials(b) {
  const username = String(b.username || "").trim();
  const password = String(b.password || "");
  if (!NAME_RE.test(username)) throw new HttpError(400, "用户名须为 2-16 位中英文或数字");
  if (password.length < 4 || password.length > 64) throw new HttpError(400, "密码须为 4-64 位");
  return { username, password, key: username.toLowerCase() };
}

// ---------- 接口 ----------
const routes = {
  "POST /api/register": async req => {
    rateLimit(req);
    const body = await readBody(req);
    const { username, password, key } = credentials(body);
    const salt = crypto.randomBytes(16).toString("hex");
    const hash = (await scrypt(password, salt, 64)).toString("hex");
    if (users.has(key)) throw new HttpError(409, "用户名已被注册");
    const user = { username, salt, hash, ...saveFields(body) };
    users.set(key, user);
    return { token: newSession(key), user: publicUser(user) };
  },
  "POST /api/login": async req => {
    rateLimit(req);
    const { password, key } = credentials(await readBody(req));
    const user = users.get(key);
    const hash = await scrypt(password, user ? user.salt : "none", 64);
    if (!user || !crypto.timingSafeEqual(hash, Buffer.from(user.hash, "hex")))
      throw new HttpError(401, "用户名或密码错误");
    return { token: newSession(key), user: publicUser(user) };
  },
  "POST /api/logout": async req => {
    sessions.delete(auth(req).id);
    persist();
    return {};
  },
  "GET /api/me": async req => ({ user: publicUser(auth(req).user) }),
  "POST /api/save": async req => {
    const body = await readBody(req);
    const { user } = auth(req);
    const next = saveFields(body);
    next.bestScore = Math.max(user.bestScore, next.bestScore);
    Object.assign(user, next);
    persist();
    return { user: publicUser(user) };
  },
  "GET /api/leaderboard": async () => ({
    list: [...users.values()]
      .sort((a, b) => b.bestScore - a.bestScore)
      .slice(0, 20)
      .map(({ username, bestScore, bankCoins }) => ({ username, bestScore, bankCoins }))
  })
};

function send(res, status, type, body) {
  res.writeHead(status, { "Content-Type": type, "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" });
  res.end(body);
}
const json = (res, status, obj) => send(res, status, "application/json; charset=utf-8", JSON.stringify(obj));

http.createServer(async (req, res) => {
  const url = req.url.split("?")[0];
  try {
    // 只开放首页，避免 data.json 被下载
    if (req.method === "GET" && (url === "/" || url === "/index.html"))
      return send(res, 200, "text/html; charset=utf-8", fs.readFileSync(path.join(__dirname, "index.html")));
    const handler = routes[req.method + " " + url];
    if (!handler) throw new HttpError(404, "接口不存在");
    json(res, 200, { ok: true, ...(await handler(req)) });
  } catch (e) {
    if (!e.status) console.error(e);
    json(res, e.status || 500, { ok: false, error: e.status ? e.message : "服务器错误" });
  }
}).listen(PORT, () => console.log(`已启动: http://localhost:${PORT}`));
