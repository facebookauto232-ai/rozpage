// RozPage standalone server — one file, no npm packages.
// Runs on Bun (https://bun.sh). Database: SQLite file in DATA_DIR.
// It serves the website (public/), the API (/api/*), and the 24/7 posting
// worker in the same process, so a small server is enough.
//
// Security notes:
// - Passwords: PBKDF2-SHA256, salted. The real password is never stored.
// - Sessions: random token in an HttpOnly cookie; only its SHA-256 hash is
//   stored in the database.
// - Facebook Page tokens: encrypted at rest with AES-256-GCM using
//   TOKEN_SECRET from the environment. The API never returns a full token.

import { Database } from "bun:sqlite";
import { createHash, pbkdf2Sync, randomBytes, createCipheriv, createDecipheriv, timingSafeEqual } from "node:crypto";
import { mkdirSync, readFileSync, existsSync, writeFileSync, unlinkSync } from "node:fs";
import { join, extname, resolve, sep } from "node:path";

const PORT = Number(process.env.PORT || 8080);
const DATA_DIR = process.env.DATA_DIR || "./data";
const TOKEN_SECRET = process.env.TOKEN_SECRET || "";
if (TOKEN_SECRET.length < 32) {
  console.error("STOP: TOKEN_SECRET is missing or too short (needs 32+ characters). See .env.example / the deployment guide. The server will not store Facebook tokens without encryption.");
  process.exit(1);
}
mkdirSync(DATA_DIR, { recursive: true });
const db = new Database(join(DATA_DIR, "rozpage.db"));
db.exec("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;");

// ---------------------------------------------------------------------------
// Database schema (migrations run automatically on every start; safe to
// re-run, they never delete data)
// ---------------------------------------------------------------------------
db.exec(`
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS accounts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
  contact TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'customer', status TEXT NOT NULL DEFAULT 'active',
  reset_code_hash TEXT, reset_code_expires_at INTEGER,
  last_login_at INTEGER, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT, account_id INTEGER NOT NULL,
  token_hash TEXT NOT NULL UNIQUE, device_label TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS login_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, account_id INTEGER,
  contact TEXT NOT NULL DEFAULT '', ok INTEGER NOT NULL DEFAULT 1,
  device_label TEXT NOT NULL DEFAULT '', message TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS license_keys (
  id INTEGER PRIMARY KEY AUTOINCREMENT, code TEXT NOT NULL UNIQUE,
  plan_key TEXT NOT NULL, duration_days INTEGER,
  status TEXT NOT NULL DEFAULT 'unused', account_id INTEGER,
  note TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL,
  activated_at INTEGER, expires_at INTEGER);
CREATE TABLE IF NOT EXISTS pages (
  id INTEGER PRIMARY KEY AUTOINCREMENT, account_id INTEGER NOT NULL,
  label TEXT NOT NULL, page_id TEXT NOT NULL, token_enc TEXT NOT NULL,
  token_last4 TEXT NOT NULL, fb_name TEXT,
  last_test_status TEXT NOT NULL DEFAULT 'not_tested',
  last_test_message TEXT, last_tested_at INTEGER, created_at INTEGER NOT NULL,
  UNIQUE(account_id, page_id));
CREATE TABLE IF NOT EXISTS sources (
  id INTEGER PRIMARY KEY AUTOINCREMENT, account_id INTEGER NOT NULL,
  page_row_id INTEGER NOT NULL, platform TEXT NOT NULL, input TEXT NOT NULL,
  account_name TEXT NOT NULL DEFAULT '', videos_per_day INTEGER NOT NULL DEFAULT 1,
  times TEXT NOT NULL DEFAULT '["19:00"]', start_date TEXT NOT NULL,
  tz_offset_minutes INTEGER NOT NULL DEFAULT 300,
  schedule_mode TEXT NOT NULL DEFAULT 'facebook',
  fixed_hashtags TEXT NOT NULL DEFAULT '', safe_mode INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'running', problem_message TEXT,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS queue_items (
  id INTEGER PRIMARY KEY AUTOINCREMENT, source_id INTEGER NOT NULL,
  video_url TEXT NOT NULL, title TEXT NOT NULL DEFAULT '',
  caption TEXT NOT NULL DEFAULT '', caption_edited INTEGER NOT NULL DEFAULT 0,
  selected INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'waiting',
  scheduled_at INTEGER, fb_video_id TEXT, fb_link TEXT, error TEXT,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
  UNIQUE(source_id, video_url));
CREATE TABLE IF NOT EXISTS activity_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT, account_id INTEGER NOT NULL DEFAULT 0,
  kind TEXT NOT NULL, message TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS admin_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT, action TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_queue_due ON queue_items(status, scheduled_at);
CREATE INDEX IF NOT EXISTS idx_pages_account ON pages(account_id);
CREATE INDEX IF NOT EXISTS idx_sources_account ON sources(account_id);
CREATE TABLE IF NOT EXISTS fb_oauth_states (
  state_hash TEXT PRIMARY KEY, account_id INTEGER NOT NULL,
  session_id INTEGER NOT NULL, expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS fb_pending_pages (
  id INTEGER PRIMARY KEY AUTOINCREMENT, account_id INTEGER NOT NULL,
  page_id TEXT NOT NULL, name TEXT NOT NULL, category TEXT,
  token_enc TEXT NOT NULL, token_last4 TEXT NOT NULL,
  expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL,
  UNIQUE(account_id, page_id));
CREATE INDEX IF NOT EXISTS idx_fb_pending_account ON fb_pending_pages(account_id);
CREATE TABLE IF NOT EXISTS tt_oauth_states (
  state_hash TEXT PRIMARY KEY, account_id INTEGER NOT NULL,
  session_id INTEGER NOT NULL, expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS tiktok_accounts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, account_id INTEGER NOT NULL,
  open_id TEXT NOT NULL, display_name TEXT NOT NULL DEFAULT 'TikTok account',
  username TEXT, avatar_url TEXT,
  access_enc TEXT NOT NULL, refresh_enc TEXT NOT NULL, scope TEXT NOT NULL DEFAULT '',
  access_expires_at INTEGER, refresh_expires_at INTEGER,
  status TEXT NOT NULL DEFAULT 'connected', last_error TEXT,
  creator_json TEXT, creator_checked_at INTEGER,
  videos_per_day INTEGER NOT NULL DEFAULT 1, times TEXT NOT NULL DEFAULT '["19:00"]',
  start_date TEXT, tz_offset_minutes INTEGER NOT NULL DEFAULT 300,
  caption TEXT NOT NULL DEFAULT '', privacy_level TEXT,
  allow_comment INTEGER NOT NULL DEFAULT 0, allow_duet INTEGER NOT NULL DEFAULT 0,
  allow_stitch INTEGER NOT NULL DEFAULT 0,
  commercial_disclosure INTEGER NOT NULL DEFAULT 0,
  brand_organic INTEGER NOT NULL DEFAULT 0, brand_content INTEGER NOT NULL DEFAULT 0,
  ai_generated INTEGER NOT NULL DEFAULT 0, music_consent_at INTEGER,
  plan_status TEXT NOT NULL DEFAULT 'paused',
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
  UNIQUE(account_id, open_id));
CREATE TABLE IF NOT EXISTS tiktok_queue (
  id INTEGER PRIMARY KEY AUTOINCREMENT, account_id INTEGER NOT NULL,
  tiktok_account_id INTEGER NOT NULL, video_url TEXT NOT NULL,
  title TEXT NOT NULL DEFAULT '', caption TEXT NOT NULL DEFAULT '',
  selected INTEGER NOT NULL DEFAULT 1, status TEXT NOT NULL DEFAULT 'waiting',
  scheduled_at INTEGER, publish_id TEXT, post_id TEXT, error TEXT,
  attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at INTEGER,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
  UNIQUE(tiktok_account_id, video_url));
CREATE INDEX IF NOT EXISTS idx_tt_queue_due ON tiktok_queue(status, scheduled_at);
CREATE INDEX IF NOT EXISTS idx_tt_accounts_account ON tiktok_accounts(account_id);
CREATE TABLE IF NOT EXISTS fb_identities (
  id INTEGER PRIMARY KEY AUTOINCREMENT, account_id INTEGER NOT NULL,
  fb_user_id TEXT NOT NULL, name TEXT NOT NULL DEFAULT 'Facebook ID',
  avatar_url TEXT, status TEXT NOT NULL DEFAULT 'connected',
  connected_at INTEGER NOT NULL, last_connected_at INTEGER NOT NULL,
  UNIQUE(account_id, fb_user_id));
CREATE INDEX IF NOT EXISTS idx_fb_identities_account ON fb_identities(account_id);
`);
// ID-first migration: Pages remember which Facebook ID they came from.
// Existing Pages keep working and are labelled "ID not recorded" until the
// owner reconnects that Facebook ID and refreshes them.
function addColumn(table, col, ddl) {
  const cols = db.query(`PRAGMA table_info(${table})`).all().map((r) => r.name);
  if (!cols.includes(col)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${ddl}`);
}
addColumn("pages", "fb_user_id", "fb_user_id TEXT");
addColumn("pages", "fb_user_name", "fb_user_name TEXT");
addColumn("pages", "fb_user_avatar", "fb_user_avatar TEXT");
addColumn("pages", "category", "category TEXT");
addColumn("pages", "connection_status", "connection_status TEXT NOT NULL DEFAULT 'connected'");
addColumn("pages", "connected_at", "connected_at INTEGER");
addColumn("fb_pending_pages", "fb_user_id", "fb_user_id TEXT");
addColumn("fb_pending_pages", "fb_user_name", "fb_user_name TEXT");
addColumn("fb_pending_pages", "fb_user_avatar", "fb_user_avatar TEXT");
db.exec("CREATE INDEX IF NOT EXISTS idx_pages_fb_user ON pages(account_id, fb_user_id);");
// Advanced Workflows + both connect options (Hira 2026-12-26): Facebook
// Login stays recommended; manual Page Access Token is an extra advanced
// option. Workflow sources are dedicated source rows (workflow_id set) so
// the existing worker, Safe Mode, duplicate ledger and Story engine are
// reused unchanged; per-Page cards keep their own workflow_id NULL source.
addColumn("pages", "connection_method", "connection_method TEXT NOT NULL DEFAULT 'login'");
addColumn("sources", "workflow_id", "workflow_id INTEGER");
addColumn("sources", "caption_mode", "caption_mode TEXT NOT NULL DEFAULT 'auto'");
addColumn("sources", "caption_template", "caption_template TEXT NOT NULL DEFAULT ''");
addColumn("sources", "post_as", "post_as TEXT NOT NULL DEFAULT 'reel'");
addColumn("sources", "timing_mode", "timing_mode TEXT NOT NULL DEFAULT 'daily'");
addColumn("queue_items", "media_type", "media_type TEXT NOT NULL DEFAULT 'video'");
db.exec(`CREATE TABLE IF NOT EXISTS workflows (
  id INTEGER PRIMARY KEY AUTOINCREMENT, account_id INTEGER NOT NULL,
  name TEXT NOT NULL, source_kind TEXT NOT NULL DEFAULT 'link',
  platform TEXT NOT NULL DEFAULT 'youtube', input TEXT NOT NULL DEFAULT '',
  post_as TEXT NOT NULL DEFAULT 'reel', story_enabled INTEGER NOT NULL DEFAULT 1,
  timing_mode TEXT NOT NULL DEFAULT 'daily', videos_per_day INTEGER NOT NULL DEFAULT 1,
  times TEXT NOT NULL DEFAULT '["19:00"]', caption_mode TEXT NOT NULL DEFAULT 'auto',
  caption_template TEXT NOT NULL DEFAULT '', fixed_hashtags TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT 'Funny', status TEXT NOT NULL DEFAULT 'paused',
  last_scan_at INTEGER, scan_error TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_workflows_account ON workflows(account_id);
CREATE INDEX IF NOT EXISTS idx_sources_workflow ON sources(workflow_id);`);
db.exec("CREATE INDEX IF NOT EXISTS idx_queue_source_status ON queue_items(source_id, status, scheduled_at);");
db.exec("CREATE INDEX IF NOT EXISTS idx_sources_page ON sources(page_row_id);");
db.exec("CREATE INDEX IF NOT EXISTS idx_queue_source_url ON queue_items(source_id, video_url);");
// TikTok Accounts restored 2026-12-23 (Hira asked again): each TikTok card
// has Source Link | My Videos tabs like Facebook Page cards. Heal-forward.
for (const [c,d] of [["source_type","source_type TEXT NOT NULL DEFAULT 'link'"],["source_input","source_input TEXT NOT NULL DEFAULT ''"],
 ["source_platform","source_platform TEXT"],["source_name","source_name TEXT"],["category","category TEXT NOT NULL DEFAULT 'Funny'"],
 ["custom_category","custom_category TEXT NOT NULL DEFAULT ''"],["fixed_hashtags","fixed_hashtags TEXT NOT NULL DEFAULT ''"],
 ["scan_status","scan_status TEXT"],["scan_found","scan_found INTEGER NOT NULL DEFAULT 0"],["scan_error","scan_error TEXT"],["scan_at","scan_at INTEGER"]])
  addColumn("tiktok_accounts", c, d);
for (const [c,d] of [["kind","kind TEXT NOT NULL DEFAULT 'link'"],["thumbnail_url","thumbnail_url TEXT"],["duration_sec","duration_sec INTEGER"],
 ["file_name","file_name TEXT"],["file_hash","file_hash TEXT"],["file_size","file_size INTEGER"],["original_name","original_name TEXT"],
 ["thumb_name","thumb_name TEXT"],["sort_order","sort_order INTEGER NOT NULL DEFAULT 0"],["caption_edited","caption_edited INTEGER NOT NULL DEFAULT 0"]])
  addColumn("tiktok_queue", c, d);
db.exec(`CREATE TABLE IF NOT EXISTS tiktok_video_ledger (
  id INTEGER PRIMARY KEY AUTOINCREMENT, account_id INTEGER NOT NULL,
  tiktok_account_id INTEGER NOT NULL, fingerprint TEXT NOT NULL, queue_id INTEGER,
  status TEXT NOT NULL DEFAULT 'claimed', created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
  UNIQUE(tiktok_account_id, fingerprint))`);
db.exec("CREATE INDEX IF NOT EXISTS idx_tt_queue_kind ON tiktok_queue(tiktok_account_id,kind,status,sort_order,id)");

// First start only: load the owner's real brand / plans / Terms / Privacy
// from config.json (exported from her RozPage Admin settings). No passwords,
// no Facebook tokens, and no license keys are in that file.
function getSetting(key, fallback) {
  const row = db.query("SELECT value FROM settings WHERE key=?").get(key);
  if (!row) return fallback;
  try { return JSON.parse(row.value); } catch { return fallback; }
}
function setSetting(key, value) {
  db.query("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value")
    .run(key, JSON.stringify(value));
}
if (!db.query("SELECT key FROM settings WHERE key='brand'").get() && existsSync("./config.json")) {
  const cfg = JSON.parse(readFileSync("./config.json", "utf8"));
  if (cfg.brand) setSetting("brand", cfg.brand);
  if (Array.isArray(cfg.plans) && cfg.plans.length) setSetting("plans", cfg.plans);
  if (cfg.terms) setSetting("terms", cfg.terms);
  if (cfg.privacy) setSetting("privacy", cfg.privacy);
  console.log("First start: loaded brand, plans, Terms and Privacy from config.json");
}
const brand = () => getSetting("brand", { name: "RozPage", tagline: "Manage many Facebook Pages.", whatsapp: "", supportEmail: "", appLink: "", accent: "#1877f2" });
const plans = () => getSetting("plans", [
  { key: "trial", name: "Trial", pricePkr: 0, maxPages: 2, maxDevices: 1, defaultDays: 3 },
  { key: "starter", name: "Starter", pricePkr: 500, maxPages: 10, maxDevices: 2, defaultDays: 30 },
  { key: "pro", name: "Pro", pricePkr: 1000, maxPages: 50, maxDevices: 3, defaultDays: 30 },
  { key: "agency", name: "Agency", pricePkr: 3000, maxPages: 300, maxDevices: 5, defaultDays: 30 },
]);
const planOf = (key) => plans().find((p) => p.key === key) || plans()[0];
const now = () => Date.now();
const logActivity = (accountId, kind, message) =>
  db.query("INSERT INTO activity_log(account_id,kind,message,created_at) VALUES(?,?,?,?)").run(accountId || 0, kind, String(message).slice(0, 500), now());
const audit = (action, detail) =>
  db.query("INSERT INTO admin_audit(action,detail,created_at) VALUES(?,?,?)").run(action, String(detail || "").slice(0, 500), now());

// ---------------------------------------------------------------------------
// Crypto helpers
// ---------------------------------------------------------------------------
const sha256 = (s) => createHash("sha256").update(s).digest("hex");
function hashPassword(pw) {
  const salt = randomBytes(16);
  return `pbkdf2$120000$${salt.toString("hex")}$${pbkdf2Sync(pw, salt, 120000, 32, "sha256").toString("hex")}`;
}
function verifyPassword(pw, stored) {
  const [, iters, saltHex, hashHex] = String(stored).split("$");
  if (!saltHex || !hashHex) return false;
  const calc = pbkdf2Sync(pw, Buffer.from(saltHex, "hex"), Number(iters) || 120000, 32, "sha256");
  const want = Buffer.from(hashHex, "hex");
  return calc.length === want.length && timingSafeEqual(calc, want);
}
const encKey = createHash("sha256").update(TOKEN_SECRET).digest();
function encryptToken(plain) {
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", encKey, iv);
  const body = Buffer.concat([c.update(plain, "utf8"), c.final()]);
  return [iv, c.getAuthTag(), body].map((b) => b.toString("base64")).join(".");
}
function decryptToken(stored) {
  if (!stored) return "";
  const [iv, tag, body] = String(stored).split(".").map((s) => Buffer.from(s, "base64"));
  const d = createDecipheriv("aes-256-gcm", encKey, iv);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(body), d.final()]).toString("utf8");
}

// ---------------------------------------------------------------------------
// Accounts, sessions, licenses
// ---------------------------------------------------------------------------
function normalizeContact(raw) {
  const s = String(raw || "").trim().toLowerCase();
  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s)) return s;
  const digits = s.replace(/[\s()-]/g, "");
  if (/^\+?\d{7,15}$/.test(digits)) return digits;
  return null;
}
function licenseFor(account) {
  if (!account) return { status: "none" };
  if (account.role === "owner") return { status: "active", lifetime: true, planKey: "owner", planName: "Owner", maxPages: 100000, maxDevices: 100, expiresAt: null, daysLeft: null };
  const row = db.query("SELECT * FROM license_keys WHERE account_id=? ORDER BY id DESC LIMIT 1").get(account.id);
  if (!row) return { status: "none", maxPages: 0, maxDevices: 1 };
  const p = planOf(row.plan_key);
  let status = row.status;
  if (status === "active" && row.expires_at && row.expires_at < now()) status = "expired";
  return {
    status, planKey: row.plan_key, planName: p.name, maxPages: p.maxPages, maxDevices: p.maxDevices,
    lifetime: !row.expires_at && status === "active", expiresAt: row.expires_at,
    daysLeft: row.expires_at ? Math.max(0, Math.ceil((row.expires_at - now()) / 86400000)) : null,
    codeLast4: row.code.slice(-4),
  };
}
function publicAccount(a) {
  return { id: a.id, name: a.name, contact: a.contact, role: a.role, status: a.status, createdAt: a.created_at, lastLoginAt: a.last_login_at };
}
function makeSession(account, deviceLabel, remember) {
  const token = randomBytes(32).toString("base64url");
  const days = remember ? 30 : 1;
  db.query("INSERT INTO sessions(account_id,token_hash,device_label,created_at,last_seen_at,expires_at) VALUES(?,?,?,?,?,?)")
    .run(account.id, sha256(token), String(deviceLabel || "").slice(0, 120), now(), now(), now() + days * 86400000);
  db.query("UPDATE accounts SET last_login_at=? WHERE id=?").run(now(), account.id);
  return { token, maxAge: days * 86400 };
}
function accountFromRequest(req) {
  const cookie = req.headers.get("cookie") || "";
  const m = cookie.match(/(?:^|;\s*)rozpage_session=([^;]+)/);
  const bearer = (req.headers.get("authorization") || "").replace(/^Bearer\s+/i, "");
  const token = m ? decodeURIComponent(m[1]) : bearer;
  if (!token) return null;
  const s = db.query("SELECT * FROM sessions WHERE token_hash=? AND revoked=0").get(sha256(token));
  if (!s || s.expires_at < now()) return null;
  db.query("UPDATE sessions SET last_seen_at=? WHERE id=?").run(now(), s.id);
  const a = db.query("SELECT * FROM accounts WHERE id=?").get(s.account_id);
  if (!a || a.status === "blocked") return null;
  return { account: a, session: s };
}

// ---------------------------------------------------------------------------
// Facebook + TikTok
// ---------------------------------------------------------------------------
const GRAPH = process.env.FACEBOOK_GRAPH_BASE || "https://graph.facebook.com/v21.0";
const FB_DIALOG = process.env.FACEBOOK_DIALOG_BASE || "https://www.facebook.com/v21.0/dialog/oauth";
const FB_SCOPES = "pages_show_list,pages_read_engagement,pages_manage_posts";
// The Meta app belongs to the RozPage owner. It can be set with environment
// variables, or saved by the Owner in Admin (App Secret encrypted at rest,
// never returned by the API). Customers never see it.
// Facebook Login for Business apps reject the classic scope parameter and
// need config_id instead (from Meta → Facebook Login for Business →
// Configurations). The Configuration ID is not a secret, so the owner can
// see it again in Admin. Empty = classic scope fallback.
function cleanConfigurationId(value) {
  return String(value || "").replace(/[\s-]/g, "");
}
function facebookConfig() {
  const saved = getSetting("facebook_app", null);
  const savedConfigId = cleanConfigurationId(saved?.configurationId || saved?.configId || "");
  const configurationId = cleanConfigurationId(process.env.FACEBOOK_CONFIG_ID || "") || savedConfigId;
  const envId = String(process.env.FACEBOOK_APP_ID || "").trim();
  const envSecret = String(process.env.FACEBOOK_APP_SECRET || "").trim();
  if (envId && envSecret) return { appId: envId, appSecret: envSecret, configurationId, source: "env" };
  if (saved?.appId && saved?.secretEnc) {
    try { return { appId: String(saved.appId), appSecret: decryptToken(saved.secretEnc), configurationId, source: "admin" }; } catch { return null; }
  }
  return null;
}
function facebookRedirectUri(req) {
  const base = String(process.env.PUBLIC_BASE_URL || "").trim().replace(/\/$/, "");
  if (base) return `${base}/api/facebook/connect/callback`;
  const url = new URL(req.url);
  const proto = req.headers.get("x-forwarded-proto") || url.protocol.replace(":", "");
  const host = req.headers.get("x-forwarded-host") || req.headers.get("host") || url.host;
  return `${proto}://${host}/api/facebook/connect/callback`;
}
const fbSetupMessage = "Connect Facebook ID is installed, but it will not work until the owner Meta app setup is saved in Admin → Facebook Setup. Then tap Connect Facebook ID again.";
async function graphJson(url, init) {
  const res = await fetch(url, { signal: AbortSignal.timeout(180000), ...init });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || data.error) {
    const e = data.error || {};
    throw new Error(e.message ? `Facebook said: ${e.message}` : `Facebook returned HTTP ${res.status}.`);
  }
  return data;
}
async function testPageToken(page) {
  const token = decryptToken(page.token_enc);
  if (!token) { const message = "Disconnected. No token saved in RozPage. Reconnect with Facebook Login or Page Access Token.";
    db.query("UPDATE pages SET last_test_status='failed', last_test_message=?, last_tested_at=? WHERE id=?").run(message, now(), page.id);
    return { ok: false, message }; }
  try {
    const d = await graphJson(`${GRAPH}/${encodeURIComponent(page.page_id)}?fields=id,name,category`, { headers: { authorization: `Bearer ${token}` } });
    if (String(d.id) !== String(page.page_id)) throw new Error("Facebook returned a different Page. Reconnect this Facebook ID to refresh its Pages.");
    db.query("UPDATE pages SET fb_name=?, last_test_status='connected', last_test_message=?, last_tested_at=? WHERE id=?")
      .run(d.name || null, `Connected to “${d.name || page.label}”.`, now(), page.id);
    return { ok: true, message: `Connected to “${d.name || page.label}”.` };
  } catch (e) {
    const message = String(e.message || e).slice(0, 400);
    db.query("UPDATE pages SET last_test_status='failed', last_test_message=?, last_tested_at=? WHERE id=?").run(message, now(), page.id);
    return { ok: false, message };
  }
}
// Automatic Facebook Reels caption (Hira 2026-12-22): every video gets
// its own clean title from its real metadata plus exactly 5 hashtags —
// topic tags from that video, the user's fixed tags, and Reels reach
// tags, deduplicated. Nothing is invented beyond the source metadata.
// Hand-edited captions are never passed through here.
const CAPTION_STOP = new Set(("the a an and or of to in on for with this that you your yours is are was were be been it its as at by from how what when where why who will would can could should just watch video videos short shorts reel reels tiktok youtube instagram facebook viral trending fyp foryou foryoupage follow subscribe like share comment original sound part full new latest today amazing best top must see dont do not no yes my me we our they them he she his her their about into over under more most very really so too also then than but if hai hain ka ki ke ko se mein me par aur ya ye yeh woh wo bhi kar kya nahi nahin ap aap").split(" "));
const CAPTION_GENERIC_TAGS = new Set(["#reels", "#reel", "#fbreels", "#facebookreels", "#viral", "#viralreels", "#viralvideo", "#trending", "#trendingreels", "#shorts", "#short", "#tiktok", "#youtube", "#instagram", "#fyp", "#foryou", "#foryoupage", "#explore", "#explorepage", "#follow", "#like", "#share"]);
const CAPTION_TOPICS = [
  [/history|historical|ancient|empire|war|battle|king|queen|century|documentary/i, ["#history", "#historyfacts"]],
  [/motivat|success|mindset|discipline|habit|goal|inspir/i, ["#motivation", "#successmindset"]],
  [/funny|comedy|laugh|joke|meme/i, ["#funny", "#comedy"]],
  [/recipe|cooking|food|kitchen|biryani|chef|tasty/i, ["#foodie", "#recipe"]],
  [/travel|trip|tour|city|country|mountain|beach|village/i, ["#travel", "#travelreels"]],
  [/phone|tech|gadget|computer|software|app\b|ai\b/i, ["#technology", "#techreels"]],
  [/cat|dog|animal|bird|horse|lion|pet/i, ["#animals", "#animallovers"]],
  [/football|cricket|sport|match|player|goalkeeper/i, ["#sports", "#sportsreels"]],
  [/makeup|beauty|skincare|fashion|outfit|dress/i, ["#beauty", "#fashionreels"]],
  [/business|money|finance|marketing|sales|entrepreneur/i, ["#business", "#businesstips"]],
  [/health|fitness|workout|exercise|diet|yoga/i, ["#health", "#fitness"]],
  [/\bstory\b|drama|romantic|emotional|\bsad\b|\blove\b/i, ["#story", "#emotional"]],
];
function normalizeTag(raw) {
  const cleaned = String(raw || "").trim().replace(/^#+/, "").replace(/[^\p{L}\p{N}_]+/gu, "");
  return cleaned.length >= 2 && cleaned.length <= 40 ? "#" + cleaned.toLowerCase() : "";
}
function captionTitle(raw, context = {}) {
  let t = String(raw || "")
    .replace(/https?:\/\/\S+/g, " ")
    .replace(/@[\p{L}\p{N}_.]+/gu, " ")
    .replace(/#[\p{L}\p{N}_]+/gu, " ")
    .replace(/\b(original sound|watch (till|until) (the )?end|follow (me|for more)|subscribe( now)?|link in bio|check (my )?bio)\b[^.!?|]*/gi, " ")
    .replace(/\b(tiktok|youtube shorts?|instagram reels?|facebook reels?)\b/gi, " ")
    .replace(/[|•·_~]+/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .replace(/^[-–—:;,.!? ]+|[-–—:;, ]+$/g, "");
  // Keep the meaningful first sentence/clause; long source captions make
  // poor Reels titles. Question/exclamation hooks are kept whole.
  const first = t.split(/(?<=[.!?])\s+/)[0] || t;
  if (first.length >= 18) t = first;
  t = t.replace(/[.!]+$/g, "").trim();
  if (t.length > 95) {
    const cut = t.slice(0, 95);
    t = (cut.slice(0, Math.max(40, cut.lastIndexOf(" "))) || cut).trim().replace(/[-–—:;,]+$/g, "");
  }
  if (!t || /^(short video|video|reel|new video)$/i.test(t)) {
    const who = String(context.accountName || "").replace(/@[\p{L}\p{N}_.]+/gu, "").replace(/[^\p{L}\p{N} ]+/gu, " ").replace(/\s+/g, " ").trim();
    const idPart = String(context.videoUrl || "").match(/(?:video\/|shorts\/|reel\/|v=)([\p{L}\p{N}_-]{5,})/u)?.[1];
    t = who ? `${who} video` : "New video";
    if (idPart) t += ` ${idPart.slice(-6)}`;
  }
  return t.charAt(0).toUpperCase() + t.slice(1);
}
function buildAutoCaption(raw, fixedHashtags, context = {}) {
  const sourceText = String(raw || "");
  const title = captionTitle(sourceText, context);
  const ownTags = [...new Set((sourceText.match(/#[\p{L}\p{N}_]+/gu) || []).map(normalizeTag).filter((x) => x && !CAPTION_GENERIC_TAGS.has(x)))];
  const words = [...new Set((title.toLowerCase().match(/[\p{L}\p{N}]+/gu) || [])
    .filter((w) => w.length >= 3 && !CAPTION_STOP.has(w) && !/^\d+$/.test(w)))];
  const topicTags = [...ownTags];
  for (const [pattern, tags] of CAPTION_TOPICS) if (pattern.test(sourceText + " " + title)) topicTags.push(...tags);
  // A two-word topic tag reads better than single words when available
  // (e.g. #suezcanal), then the strongest single keywords.
  if (words.length >= 2) topicTags.push(normalizeTag(words[0] + words[1]));
  topicTags.push(...words.map(normalizeTag));
  const fixed = [...new Set(String(fixedHashtags || "").split(/[\s,]+/).map(normalizeTag).filter(Boolean))];
  const reach = ["#fbreels", "#viralreels", "#trendingreels", "#reels"];
  const tags = [];
  const add = (tag, limit) => { if (tag && tags.length < limit && !tags.includes(tag)) tags.push(tag); };
  // Mix, never spam: topic tags first, up to 2 fixed tags, then Reels
  // reach tags, always exactly 5 in total.
  const topicQuota = fixed.length ? 2 : 3;
  for (const tag of [...new Set(topicTags)]) { if (tags.length >= topicQuota) break; add(tag, 5); }
  fixed.slice(0, 2).forEach((tag) => add(tag, 5));
  for (const tag of reach) { if (tags.length >= 5) break; add(tag, 5); }
  for (const tag of [...fixed, ...topicTags]) { if (tags.length >= 5) break; add(tag, 5); }
  return { title, hashtags: tags.slice(0, 5), caption: `${title}\n\n${tags.slice(0, 5).join(" ")}`.slice(0, 2000) };
}
function cleanCaption(raw, fixedHashtags, context = {}) {
  return buildAutoCaption(raw, fixedHashtags, context).caption;
}
function postCaptionFor(item, source, downloadTitle = "") {
  if (source?.caption_mode === "custom" && String(source.caption_template || "").trim() && !(item.caption_edited && String(item.caption || "").trim())) {
    const title = captionTitle(String(item.title || item.caption || downloadTitle || "New video"), { accountName: source.account_name, videoUrl: item.video_url });
    const caption = String(source.caption_template).replaceAll("{title}", title).slice(0, 2000);
    return { title: caption.split("\n")[0].slice(0, 250), hashtags: [...new Set(caption.match(/#[\p{L}\p{N}_]+/gu) || [])], caption, edited: false };
  }
  if (item.caption_edited && String(item.caption || "").trim()) {
    const caption = String(item.caption).trim();
    return { title: caption.split("\n")[0].slice(0, 250), hashtags: [...new Set(caption.match(/#[\p{L}\p{N}_]+/gu) || [])], caption, edited: true };
  }
  if (item.kind === "upload") return categoryCaption(item, source);
  const raw = [item.caption, item.title, downloadTitle].find((x) => String(x || "").trim()) || "";
  return { ...buildAutoCaption(raw, source?.fixed_hashtags, { accountName: source?.account_name, videoUrl: item.video_url }), edited: false };
}
// ---------------------------------------------------------------------------
// Source scanning: bring ALL short vertical videos from a source profile /
// channel into the queue. YouTube Shorts only, TikTok videos, Instagram
// Reels. Long / horizontal videos are skipped and counted, never silently
// capped at 1 or 32. Pagination runs until the platform says no more.
// ---------------------------------------------------------------------------
addColumn("sources", "scan_status", "scan_status TEXT NOT NULL DEFAULT 'idle'");
addColumn("sources", "scan_found", "scan_found INTEGER NOT NULL DEFAULT 0");
addColumn("sources", "scan_added", "scan_added INTEGER NOT NULL DEFAULT 0");
addColumn("sources", "scan_skipped_long", "scan_skipped_long INTEGER NOT NULL DEFAULT 0");
addColumn("sources", "scan_error", "scan_error TEXT");
addColumn("sources", "scan_at", "scan_at INTEGER");
addColumn("queue_items", "thumbnail_url", "thumbnail_url TEXT");
addColumn("queue_items", "attempts", "attempts INTEGER NOT NULL DEFAULT 0");
addColumn("queue_items", "next_attempt_at", "next_attempt_at INTEGER");
addColumn("queue_items", "priority", "priority INTEGER NOT NULL DEFAULT 0");
addColumn("sources", "auto_rescan", "auto_rescan INTEGER NOT NULL DEFAULT 1");
db.exec("CREATE INDEX IF NOT EXISTS idx_queue_retry ON queue_items(status,next_attempt_at);");
db.exec("CREATE INDEX IF NOT EXISTS idx_queue_priority ON queue_items(source_id,priority,id);");
addColumn("sources", "cooldown_until", "cooldown_until INTEGER");
addColumn("sources", "last_graph_at", "last_graph_at INTEGER");
// Page Story auto-posting (Hira 2026-12-22): same video also goes to the
// Page Story when it publishes. Default ON for new and existing Pages.
// Story state lives on the queue item so it is idempotent (one Story per
// video), isolated from the main post, and never mass-posts old videos:
// pre-existing posted items keep story_status='none'.
addColumn("sources", "story_enabled", "story_enabled INTEGER NOT NULL DEFAULT 1");
addColumn("queue_items", "story_status", "story_status TEXT NOT NULL DEFAULT 'none'");
addColumn("queue_items", "story_id", "story_id TEXT");
addColumn("queue_items", "story_error", "story_error TEXT");
addColumn("queue_items", "story_attempts", "story_attempts INTEGER NOT NULL DEFAULT 0");
addColumn("queue_items", "story_due_at", "story_due_at INTEGER");
addColumn("queue_items", "story_next_attempt_at", "story_next_attempt_at INTEGER");
addColumn("queue_items", "story_posted_at", "story_posted_at INTEGER");
db.exec("CREATE INDEX IF NOT EXISTS idx_queue_story_due ON queue_items(story_status, story_due_at);");
// My Videos (Hira 2026-12-22): every Page has Source Link + My Videos tabs.
// One source row keeps both setups; source_type is the active tab, so
// switching never deletes the other tab's saved link/videos/queue.
addColumn("sources", "source_type", "source_type TEXT NOT NULL DEFAULT 'link'");
addColumn("sources", "category", "category TEXT NOT NULL DEFAULT 'Funny'");
addColumn("sources", "custom_category", "custom_category TEXT NOT NULL DEFAULT ''");
addColumn("queue_items", "kind", "kind TEXT NOT NULL DEFAULT 'link'");
addColumn("queue_items", "file_name", "file_name TEXT");
addColumn("queue_items", "file_hash", "file_hash TEXT");
addColumn("queue_items", "file_size", "file_size INTEGER");
addColumn("queue_items", "mime_type", "mime_type TEXT");
addColumn("queue_items", "original_name", "original_name TEXT");
addColumn("queue_items", "thumb_name", "thumb_name TEXT");
addColumn("queue_items", "sort_order", "sort_order INTEGER NOT NULL DEFAULT 0");
db.exec("CREATE INDEX IF NOT EXISTS idx_queue_kind_status ON queue_items(source_id,kind,status,sort_order,id)");
db.exec("CREATE INDEX IF NOT EXISTS idx_queue_file_hash ON queue_items(file_hash)");
const VIDEO_CATEGORIES = ["Funny","Vlogging","Food","Travel","History","Facts","Animals","Cricket/Sports","Motivation","Business/Finance","Tech/AI","Health/Fitness","Beauty/Fashion","Kids","Stories/Drama","Horror","Documentary","Islamic","Education","Cars","Gaming","Music","News","Other"];
const CATEGORY_CAPTIONS = {
 Funny:{tags:["#funny","#comedy"],titles:["Wait for the funny ending","This made everyone laugh","Funny moment you cannot miss","Try not to laugh at this"]},
 Vlogging:{tags:["#vlog","#dailyvlog"],titles:["A day in my life","Come along with me today","My daily vlog moment","Behind the scenes of my day"]},
 Food:{tags:["#foodie","#recipe"],titles:["Easy and tasty food idea","This food looks so delicious","Simple recipe to try at home","Food lovers must watch this"]},
 Travel:{tags:["#travel","#travelreels"],titles:["A beautiful place to visit","Travel moment worth seeing","Exploring this amazing place","Journey to a beautiful destination"]},
 History:{tags:["#history","#historyfacts"],titles:["A moment from history","History you should know","The story behind this place","An important chapter of history"]},
 Facts:{tags:["#facts","#didyouknow"],titles:["A fact you did not know","Interesting fact for today","Did you know this?","One amazing fact in seconds"]},
 Animals:{tags:["#animals","#animallovers"],titles:["This animal moment is adorable","Animals are truly amazing","Cute animal moment of the day","Watch this lovely animal"]},
 "Cricket/Sports":{tags:["#cricket","#sports"],titles:["What a sporting moment","Cricket fans must watch this","The match moment everyone talks about","Unbelievable sports action"]},
 Motivation:{tags:["#motivation","#successmindset"],titles:["Never give up on your goal","Discipline beats talent every day","One step closer to success","Believe in yourself and keep going"]},
 "Business/Finance":{tags:["#business","#businesstips"],titles:["Smart business lesson for today","Money tip everyone should know","Grow your business step by step","Business idea worth learning"]},
 "Tech/AI":{tags:["#technology","#ai"],titles:["New technology you should see","AI is changing everything","Smart tech tip for everyone","Future technology is here"]},
 "Health/Fitness":{tags:["#health","#fitness"],titles:["Stay healthy and strong","Simple fitness habit for daily life","Take care of your health today","Small healthy change, big result"]},
 "Beauty/Fashion":{tags:["#beauty","#fashionreels"],titles:["Beautiful look of the day","Simple beauty tip to try","Fashion style worth seeing","Glow up with this easy idea"]},
 Kids:{tags:["#kids","#familyfun"],titles:["Fun learning for kids","Happy kids, happy moments","A sweet moment for children","Kids will love this"]},
 "Stories/Drama":{tags:["#story","#drama"],titles:["A story that touches the heart","Watch this emotional story","Every story has a lesson","Drama moment you cannot miss"]},
 Horror:{tags:["#horror","#scary"],titles:["Do not watch this alone","A scary moment in the dark","Horror story begins here","Something strange happened here"]},
 Documentary:{tags:["#documentary","#facts"],titles:["The real story behind it","Documentary moment worth watching","Discover the truth behind this","A journey into real life"]},
 Islamic:{tags:["#islamic","#islamicreminder"],titles:["A beautiful Islamic reminder","Peace for the heart today","Reminder for every Muslim","Words that bring peace"]},
 Education:{tags:["#education","#learning"],titles:["Learn something new today","Easy lesson for everyone","Knowledge is power","One useful lesson in seconds"]},
 Cars:{tags:["#cars","#carreels"],titles:["This car looks amazing","Car lovers must watch this","Power and style together","Dream car moment"]},
 Gaming:{tags:["#gaming","#gamer"],titles:["Epic gaming moment","Gamers must watch this","What a game play","Level up with this moment"]},
 Music:{tags:["#music","#musicreels"],titles:["Feel the music","A song for your heart","Music moment of the day","Listen and relax"]},
 News:{tags:["#news","#breakingnews"],titles:["Important update for today","Latest news you should know","News update in seconds","What happened today"]},
 Other:{tags:["#creator","#reelsvideo"],titles:["Watch this amazing video","A moment worth sharing","New video for you today","Do not miss this moment"]}
};
function categoryCaption(item, source) {
  const cat = VIDEO_CATEGORIES.includes(source?.category) ? source.category : "Other";
  const spec = CATEGORY_CAPTIONS[cat] || CATEGORY_CAPTIONS.Other;
  const custom = cat === "Other" ? String(source?.custom_category || "").trim().slice(0, 40) : "";
  const fileTitle = captionTitle(String(item.original_name || item.title || "").replace(/\.[a-z0-9]{2,5}$/i, "").replace(/[_-]+/g, " "), {});
  const generic = /^(vid|img|video|movie|clip|reel|short|new video|untitled|screen recording|whatsapp video|facebook|tiktok|youtube|instagram)[\s\d_-]*$/i.test(fileTitle) || fileTitle.length < 8;
  const seedText = String(item.file_hash || item.id || item.video_url || "1");
  let seed = 0; for (const ch of seedText) seed = (seed * 31 + ch.charCodeAt(0)) >>> 0;
  const title = generic ? spec.titles[seed % spec.titles.length] : fileTitle;
  const fixed = [...new Set(String(source?.fixed_hashtags || "").split(/[\s,]+/).map(normalizeTag).filter(Boolean))];
  const tags = []; const add = t => { if (t && tags.length < 5 && !tags.includes(t)) tags.push(t); };
  spec.tags.forEach(add); if (custom) add(normalizeTag(custom));
  fixed.slice(0, 2).forEach(add);
  ["#fbreels", "#viralreels", "#trendingreels", "#reels"].forEach(add);
  [...fixed, ...spec.tags].forEach(add);
  return { title, hashtags: tags.slice(0, 5), caption: `${title}\n\n${tags.slice(0, 5).join(" ")}`, edited: false, category: custom || cat };
}
function myVideoLimit(account) {
  const lic = licenseFor(account);
  return lic.planKey === "owner" ? Infinity : lic.planKey === "agency" ? 500 : lic.planKey === "pro" ? 200 : lic.planKey === "starter" ? 50 : 10;
}
function myVideoUsed(accountId) {
  const fb = db.query(`SELECT COUNT(*) n FROM queue_items q JOIN sources s ON s.id=q.source_id
    WHERE s.account_id=? AND q.kind='upload' AND q.file_name IS NOT NULL AND q.status IN ('waiting','working','scheduled','failed')`).get(accountId).n;
  const tt = db.query(`SELECT COUNT(*) n FROM tiktok_queue WHERE account_id=? AND kind='upload'
    AND file_name IS NOT NULL AND status IN ('waiting','working','processing','failed')`).get(accountId).n;
  return fb + tt;
}
const MY_VIDEO_MAX_BYTES = Math.max(1024, Number(process.env.ROZPAGE_MY_VIDEO_MAX_BYTES) || 200 * 1024 * 1024);
function uploadFilePath(item) {
  if (!item?.file_name) return null;
  const base = resolve(DATA_DIR, "my-videos");
  const full = resolve(base, String(item.file_name));
  return full.startsWith(base + sep) ? full : null;
}
function deleteUploadFile(item) {
  const full = uploadFilePath(item); if (!full) return false;
  const shared = db.query("SELECT COUNT(*) n FROM queue_items WHERE file_name=? AND id<>? AND status IN ('waiting','working','scheduled','failed')").get(item.file_name, item.id).n;
  if (shared) { db.query("UPDATE queue_items SET file_name=NULL, thumb_name=NULL, updated_at=? WHERE id=?").run(now(), item.id); return true; }
  try { unlinkSync(full); } catch {}
  if (item.thumb_name) { const t = uploadFilePath({ file_name: item.thumb_name }); if (t) try { unlinkSync(t); } catch {} }
  db.query("UPDATE queue_items SET file_name=NULL, thumb_name=NULL, updated_at=? WHERE id=?").run(now(), item.id);
  return true;
}
function cleanupPostedUploads() {
  const rows = db.query(`SELECT * FROM queue_items WHERE kind='upload' AND status='posted' AND file_name IS NOT NULL
    AND (story_status IN ('posted','skipped','off','none') OR (story_status='failed' AND story_next_attempt_at IS NULL))`).all();
  for (const r of rows) deleteUploadFile(r);
  return rows.length;
}
// Hidden per-Page fingerprint ledger: survives queue-row deletion/hiding and
// source replacement, so one video can never post twice on the same Page.
db.exec(`CREATE TABLE IF NOT EXISTS page_video_ledger (
  id INTEGER PRIMARY KEY AUTOINCREMENT, account_id INTEGER NOT NULL,
  page_id TEXT NOT NULL, fingerprint TEXT NOT NULL, queue_item_id INTEGER,
  fb_video_id TEXT, status TEXT NOT NULL DEFAULT 'claimed',
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
  UNIQUE(account_id, page_id, fingerprint))`);
function videoFingerprint(rawUrl) {
  const raw = String(rawUrl || "").trim();
  if (raw.startsWith("myvideo://")) return `file:${raw.slice(10).toLowerCase()}`;
  try {
    const u = new URL(raw); const host = u.hostname.toLowerCase().replace(/^www\./, "");
    const path = u.pathname.replace(/\/+$/, "");
    let m;
    if ((host === "youtube.com" || host.endsWith(".youtube.com")) && (m = path.match(/\/(?:shorts|embed|live)\/([\w-]{6,})/))) return `youtube:${m[1]}`;
    if (host === "youtu.be" && (m = path.match(/^\/([\w-]{6,})/))) return `youtube:${m[1]}`;
    if (host.includes("youtube") && u.searchParams.get("v")) return `youtube:${u.searchParams.get("v")}`;
    if (host.includes("tiktok.com") && (m = path.match(/\/video\/(\d+)/))) return `tiktok:${m[1]}`;
    if (host.includes("instagram.com") && (m = path.match(/\/(?:reel|reels|p)\/([\w-]+)/))) return `instagram:${m[1]}`;
    const keep = [...u.searchParams.entries()].filter(([k]) => !/^(utm_|fbclid|gclid|igsh|si$|feature$|_r$|_t$|is_from_webapp|sender_device)/.test(k)).sort();
    return `url:${host}${path}${keep.length ? "?" + new URLSearchParams(keep) : ""}`;
  } catch { return `url:${raw.toLowerCase()}`; }
}
function ledgerExists(accountId, pageId, fingerprint, exceptItemId = null) {
  const r = db.query("SELECT * FROM page_video_ledger WHERE account_id=? AND page_id=? AND fingerprint=?").get(accountId, String(pageId), fingerprint);
  return r && r.queue_item_id !== exceptItemId ? r : null;
}
function queueDuplicateOnPage(accountId, pageId, fingerprint, exceptItemId = null) {
  if (ledgerExists(accountId, pageId, fingerprint, exceptItemId)) return true;
  const rows = db.query(`SELECT q.id,q.video_url FROM queue_items q JOIN sources s ON s.id=q.source_id
    JOIN pages p ON p.id=s.page_row_id WHERE s.account_id=? AND p.page_id=? AND q.status IN ('waiting','working','scheduled','posted')`).all(accountId, String(pageId));
  return rows.some((r) => r.id !== exceptItemId && videoFingerprint(r.video_url) === fingerprint);
}
function backfillVideoLedger() {
  const rows = db.query(`SELECT q.id,q.video_url,q.file_hash,q.fb_video_id,q.status,s.account_id,p.page_id
    FROM queue_items q JOIN sources s ON s.id=q.source_id JOIN pages p ON p.id=s.page_row_id
    WHERE q.status IN ('scheduled','posted')`).all();
  for (const r of rows) { db.query(`INSERT OR IGNORE INTO page_video_ledger(account_id,page_id,fingerprint,queue_item_id,fb_video_id,status,created_at,updated_at)
    VALUES(?,?,?,?,?,?,?,?)`).run(r.account_id, String(r.page_id), r.file_hash ? `file:${r.file_hash}` : videoFingerprint(r.video_url), r.id, r.fb_video_id, r.status, now(), now());
    if (r.file_hash) db.query(`INSERT OR IGNORE INTO page_video_ledger(account_id,page_id,fingerprint,queue_item_id,fb_video_id,status,created_at,updated_at)
      VALUES(?,?,?,?,?,?,?,?)`).run(r.account_id, String(r.page_id), videoFingerprint(r.video_url), r.id, r.fb_video_id, r.status, now(), now()); }
}
backfillVideoLedger();
// Safe Mode pacing (2026-12-22 fix): Facebook gave Funny world a
// "limit how often you can post" error after burst scheduling. Graph
// publish/schedule calls are now paced per Page AND globally, serialized
// through one gate, and a rate limit pauses only that Page with a clear
// cooldown instead of failing videos permanently or retry-looping.
const envMs = (name, dflt) => { const v = Number(process.env[name]); return Number.isFinite(v) && v >= 0 ? v : dflt; };
const FB_SCHEDULE_PAGE_GAP_MS = envMs("ROZPAGE_FB_SCHEDULE_PAGE_GAP_MS", 6 * 60000);
const FB_PUBLISH_PAGE_GAP_MS = envMs("ROZPAGE_FB_PUBLISH_PAGE_GAP_MS", 10 * 60000);
const FB_SCHEDULE_GLOBAL_GAP_MS = envMs("ROZPAGE_FB_SCHEDULE_GLOBAL_GAP_MS", 60000);
const FB_PUBLISH_GLOBAL_GAP_MS = envMs("ROZPAGE_FB_PUBLISH_GLOBAL_GAP_MS", 20000);
const FB_COOLDOWN_MS = envMs("ROZPAGE_FB_COOLDOWN_MS", 12 * 3600000);
const FB_GATE_MAX_WAIT_MS = envMs("ROZPAGE_FB_GATE_MAX_WAIT_MS", 150000);
const FB_STORY_PAGE_GAP_MS = envMs("ROZPAGE_FB_STORY_PAGE_GAP_MS", 2 * 60000);
const FB_STORY_GLOBAL_GAP_MS = envMs("ROZPAGE_FB_STORY_GLOBAL_GAP_MS", 20000);
// Rolling schedule window (Hira 2026-12-22): schedule only about 2 weeks
// ahead on Facebook, created slowly through the pacing gate; the worker
// tops up as days pass. Never burst-create a long window at once.
const FB_SCHEDULE_WINDOW_MS = envMs("ROZPAGE_FB_SCHEDULE_WINDOW_MS", 14 * 86400000);
const isFbRateLimit = (msg) => /limit how often|try again later|rate.?limit|too many (posts|requests|actions)|temporarily (blocked|restricted)|\(#(4|17|32|341|613)\b/i.test(String(msg || ""));
const isFbRestriction = (msg) => !isFbRateLimit(msg) && /restrict|policy|permission|blocked|spam|abuse|quality|not allowed|\(#(200|368|10)\b/i.test(String(msg || ""));
const sleepMs = (ms) => new Promise((r) => setTimeout(r, ms));
let fbGateChain = Promise.resolve();
// Run one Graph publish/schedule call through the pacing gate. Waits for
// the per-Page and global gaps (bounded); if the wait is too long the
// caller gets {paced:true,nextTryAt} and the video stays waiting.
function withFbPublishSlot(sourceId, mode, fn) {
  const run = async () => {
    const pageGap = mode === "schedule" ? FB_SCHEDULE_PAGE_GAP_MS : mode === "story" ? FB_STORY_PAGE_GAP_MS : FB_PUBLISH_PAGE_GAP_MS;
    const globalGap = mode === "schedule" ? FB_SCHEDULE_GLOBAL_GAP_MS : mode === "story" ? FB_STORY_GLOBAL_GAP_MS : FB_PUBLISH_GLOBAL_GAP_MS;
    for (;;) {
      const src = db.query("SELECT last_graph_at, cooldown_until, status FROM sources WHERE id=?").get(sourceId);
      if (!src) throw new Error("The source for this video no longer exists.");
      if (src.cooldown_until && src.cooldown_until > now())
        return { paced: true, reason: "cooldown", nextTryAt: src.cooldown_until };
      const wait = Math.max(
        src.last_graph_at ? src.last_graph_at + pageGap - now() : 0,
        Number(getSetting("fb_last_graph_at", 0)) ? Number(getSetting("fb_last_graph_at", 0)) + globalGap - now() : 0);
      if (wait <= 0) break;
      if (wait > FB_GATE_MAX_WAIT_MS) return { paced: true, reason: "pacing", nextTryAt: now() + wait };
      await sleepMs(Math.min(wait, 5000));
    }
    db.query("UPDATE sources SET last_graph_at=?, updated_at=? WHERE id=?").run(now(), now(), sourceId);
    setSetting("fb_last_graph_at", now());
    return { paced: false, value: await fn() };
  };
  const result = fbGateChain.then(run, run);
  fbGateChain = result.catch(() => {});
  return result;
}
// Facebook accepted a scheduled video (we hold its fb_video_id); once its
// scheduled time has passed it has published. Flip scheduled -> posted so
// counts tell the truth. Never invents a post: needs fb id + time passed.
function reconcileScheduled() {
  const due = db.query(`SELECT q.id, q.scheduled_at, s.story_enabled FROM queue_items q JOIN sources s ON s.id=q.source_id
    WHERE q.status='scheduled' AND q.fb_video_id IS NOT NULL AND q.fb_video_id<>'' AND q.scheduled_at IS NOT NULL AND q.scheduled_at<=?`)
    .all(now() - 120000);
  for (const r of due) {
    // Stories cannot be scheduled on Facebook, so the Story is queued for
    // the moment the scheduled post publishes. Only items transitioning
    // now get a Story — old posted videos are never mass-storied.
    db.query(`UPDATE queue_items SET status='posted', error=NULL, updated_at=scheduled_at,
      story_status=CASE WHEN ? AND story_status='none' THEN 'waiting' ELSE story_status END,
      story_due_at=CASE WHEN ? AND story_status='none' THEN scheduled_at ELSE story_due_at END
      WHERE id=? AND status='scheduled'`).run(r.story_enabled ? 1 : 0, r.story_enabled ? 1 : 0, r.id);
  }
  cleanupPostedUploads();
  return due.length;
}
// Heal pre-fix damage once: videos failed only because of Facebook's
// temporary posting limit go back to waiting (not lost), and their Page
// gets a cooldown + manual-resume instruction (check Page Quality first).
function healRateLimitDamage() {
  const rows = db.query("SELECT q.id, q.source_id, q.error FROM queue_items q WHERE q.status='failed'").all()
    .filter((r) => isFbRateLimit(r.error));
  if (!rows.length) return 0;
  const until = now() + FB_COOLDOWN_MS;
  for (const r of rows)
    db.query("UPDATE queue_items SET status='waiting', next_attempt_at=?, updated_at=? WHERE id=?").run(until, now(), r.id);
  for (const sid of [...new Set(rows.map((r) => r.source_id))]) {
    const src = db.query("SELECT * FROM sources WHERE id=?").get(sid);
    if (src && !(src.cooldown_until > now()))
      db.query("UPDATE sources SET status='paused', cooldown_until=?, problem_message=?, updated_at=? WHERE id=?")
        .run(until, `Safe Mode paused this Page: Facebook gave a temporary posting limit. Do not resume before ${new Date(until).toISOString()}. Check Page Quality in Meta Business Suite, then tap Start. Videos that hit the limit are waiting again, not lost.`, now(), sid);
  }
  return rows.length;
}
const SCAN_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126 Safari/537.36";
async function scanFetch(url, init = {}, tries = 3) {
  let last;
  for (let a = 0; a < tries; a++) {
    try { return await fetch(url, { signal: AbortSignal.timeout(60000), ...init, headers: { "user-agent": SCAN_UA, "accept-language": "en-US,en;q=0.9", ...(init.headers || {}) } }); }
    catch (e) { last = e; await new Promise((r) => setTimeout(r, 1500 * (a + 1))); }
  }
  throw last;
}
function walkJson(o, fn) {
  if (!o || typeof o !== "object") return;
  fn(o);
  for (const v of Object.values(o)) walkJson(v, fn);
}
// Extract short videos + next-page token from one YouTube innertube page.
function extractYouTubePage(data) {
  const items = []; let continuation = null;
  walkJson(data, (o) => {
    if (o.continuationItemRenderer?.continuationEndpoint?.continuationCommand?.token)
      continuation = o.continuationItemRenderer.continuationEndpoint.continuationCommand.token;
    const sl = o.shortsLockupViewModel;
    if (sl) {
      const id = sl.onTap?.innertubeCommand?.reelWatchEndpoint?.videoId
        || String(sl.entityId || "").replace("shorts-shelf-item-", "");
      if (/^[\w-]{11}$/.test(id)) {
        const title = String(sl.accessibilityText || "").replace(/, [\d.,]+ (thousand|million|billion)? ?views.*$/i, "").replace(/ - play Short$/i, "").trim();
        items.push({ url: `https://www.youtube.com/shorts/${id}`, title: title || "YouTube Short", thumb: `https://i.ytimg.com/vi/${id}/hqdefault.jpg` });
      }
    }
  });
  return { items, continuation };
}
async function scanYouTube(input, onPage) {
  let channelId = (input.match(/channel\/(UC[\w-]+)/) || [])[1] || null;
  let handle = (input.match(/youtube\.com\/(@[\w.-]+)/) || [])[1] || null;
  const pageUrl = channelId ? `https://www.youtube.com/channel/${channelId}` : handle ? `https://www.youtube.com/${handle}` : input;
  const html = await (await scanFetch(pageUrl)).text();
  if (!channelId) channelId = (html.match(/"externalId":"(UC[\w-]+)"/) || html.match(/channel\/(UC[\w-]+)/) || [])[1];
  const key = (html.match(/"INNERTUBE_API_KEY":"([^"]+)"/) || [])[1];
  if (!channelId || !key) throw new Error("YouTube channel not found from this link. Paste the channel link like https://youtube.com/@channelname and scan again.");
  const name = (html.match(/<meta property="og:title" content="([^"]+)"/) || [])[1] || handle || "YouTube channel";
  const browse = async (body) => {
    const r = await scanFetch(`https://www.youtube.com/youtubei/v1/browse?key=${key}`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ context: { client: { clientName: "WEB", clientVersion: "2.20240101.00.00", hl: "en", gl: "US" } }, ...body }) });
    if (!r.ok) throw new Error(`YouTube stopped the scan (HTTP ${r.status}). Videos found so far are saved. Tap Scan again to continue.`);
    return r.json();
  };
  // Shorts tab only — long videos never enter the queue.
  let data = await browse({ browseId: channelId, params: "EgZzaG9ydHPyBgUKA5oBAA%3D%3D" });
  const seen = new Set(); let found = 0;
  for (let page = 0; page < 500; page++) {
    const { items, continuation } = extractYouTubePage(data);
    const fresh = items.filter((x) => !seen.has(x.url) && seen.add(x.url));
    found += fresh.length;
    if (fresh.length) await onPage(fresh, found);
    if (!continuation) break;
    data = await browse({ continuation });
  }
  return { name, found, skippedLong: 0, note: "YouTube Shorts only. Long videos were not added." };
}
function tiktokItemsFrom(list, user) {
  const out = []; let skipped = 0;
  for (const it of list || []) {
    const id = it.id || it.aweme_id; if (!id) continue;
    const dur = Number(it.video?.duration || it.duration || 0);
    const w = Number(it.video?.width || 0), h = Number(it.video?.height || 0);
    if ((dur && dur > 180) || (w && h && w > h)) { skipped++; continue; }
    out.push({ url: `https://www.tiktok.com/@${it.author?.uniqueId || user}/video/${id}`,
      title: String(it.desc || "TikTok video").slice(0, 300),
      thumb: it.video?.cover || it.video?.originCover || it.video?.dynamicCover || "" });
  }
  return { items: out, skipped };
}
async function scanTikTok(input, onPage) {
  const user = (input.match(/tiktok\.com\/@([\w.]+)/) || [])[1];
  if (!user) throw new Error("Paste the TikTok profile link like https://www.tiktok.com/@username and scan again.");
  const html = await (await scanFetch(`https://www.tiktok.com/@${user}`)).text();
  let secUid = (html.match(/"secUid":"([^"]+)"/) || [])[1];
  const seen = new Set(); let found = 0, skippedLong = 0;
  const emit = async (list) => {
    const { items, skipped } = tiktokItemsFrom(list, user); skippedLong += skipped;
    const fresh = items.filter((x) => !seen.has(x.url) && seen.add(x.url));
    found += fresh.length; if (fresh.length) await onPage(fresh, found);
    return fresh.length;
  };
  // First page is embedded in the profile page.
  const m = html.match(/<script id="__UNIVERSAL_DATA_FOR_REHYDRATION__"[^>]*>(.*?)<\/script>/s)
    || html.match(/<script id="SIGI_STATE"[^>]*>(.*?)<\/script>/s);
  if (m) { try { const j = JSON.parse(m[1]); const lists = [];
      walkJson(j, (o) => { if (Array.isArray(o.itemList) && o.itemList[0]?.id) lists.push(o.itemList);
        if (o.ItemModule && typeof o.ItemModule === "object") lists.push(Object.values(o.ItemModule)); });
      for (const l of lists) await emit(l);
    } catch { /* fall through to API */ } }
  if (!secUid) {
    if (found) return { name: "@" + user, found, skippedLong, note: "TikTok blocked deeper scanning from this server. Videos found are saved; tap Scan again later for more." };
    throw new Error("TikTok blocked this profile scan from the server (no public data returned). Check the profile is public, then tap Scan again. You can also paste video links manually below.");
  }
  let cursor = 0;
  for (let page = 0; page < 500; page++) {
    const api = `https://www.tiktok.com/api/post/item_list/?aid=1988&secUid=${encodeURIComponent(secUid)}&count=35&cursor=${cursor}`;
    const r = await scanFetch(api, { headers: { referer: `https://www.tiktok.com/@${user}` } });
    const j = await r.json().catch(() => null);
    const list = j?.itemList || [];
    if (!list.length) {
      if (page === 0 && !found) throw new Error("TikTok returned no videos for this profile from the server. It may be private or TikTok is blocking scans right now. Videos already saved stay saved; tap Scan again later, or paste video links manually.");
      break;
    }
    await emit(list);
    if (!j.hasMore) break;
    cursor = j.cursor ?? (cursor + list.length);
  }
  return { name: "@" + user, found, skippedLong, note: "TikTok short vertical videos only." };
}
async function scanInstagram(input, onPage) {
  const user = (input.match(/instagram\.com\/([\w.]+)/) || [])[1];
  if (!user || ["reel", "p", "explore"].includes(user)) throw new Error("Paste the Instagram profile link like https://www.instagram.com/username and scan again.");
  const headers = { "x-ig-app-id": "936619743392459", referer: `https://www.instagram.com/${user}/` };
  const r = await scanFetch(`https://www.instagram.com/api/v1/users/web_profile_info/?username=${encodeURIComponent(user)}`, { headers });
  const j = await r.json().catch(() => null);
  const u = j?.data?.user;
  if (!u?.id) throw new Error("Instagram blocked this profile scan from the server (login wall). Videos already saved stay saved. Tap Scan again later, or paste Reel links manually below.");
  const seen = new Set(); let found = 0, skippedLong = 0, maxId = "";
  const emit = async (edges) => {
    const items = [];
    for (const e of edges || []) {
      const n = e.node || e; if (!n.shortcode) continue;
      const dur = Number(n.video_duration || 0);
      const dim = n.dimensions || {};
      const isReel = n.product_type === "clips" || n.is_video;
      if (!isReel) continue;
      if ((dur && dur > 180) || (dim.width && dim.height && dim.width > dim.height)) { skippedLong++; continue; }
      items.push({ url: `https://www.instagram.com/reel/${n.shortcode}/`,
        title: String(n.edge_media_to_caption?.edges?.[0]?.node?.text || n.caption?.text || "Instagram Reel").slice(0, 300),
        thumb: n.thumbnail_src || n.display_url || "" });
    }
    const fresh = items.filter((x) => !seen.has(x.url) && seen.add(x.url));
    found += fresh.length; if (fresh.length) await onPage(fresh, found);
  };
  await emit(u.edge_owner_to_timeline_media?.edges);
  let cursor = u.edge_owner_to_timeline_media?.page_info?.has_next_page
    ? u.edge_owner_to_timeline_media.page_info.end_cursor : null;
  for (let page = 0; cursor && page < 500; page++) {
    const fr = await scanFetch(`https://www.instagram.com/api/v1/feed/user/${u.id}/?count=33&max_id=${encodeURIComponent(cursor)}`, { headers });
    const fj = await fr.json().catch(() => null);
    if (!fj?.items?.length) break;
    await emit(fj.items.map((it) => ({ node: { shortcode: it.code, is_video: it.media_type === 2,
      product_type: it.product_type, video_duration: it.video_duration,
      dimensions: { width: it.original_width, height: it.original_height },
      thumbnail_src: it.image_versions2?.candidates?.[0]?.url, caption: it.caption } })));
    if (!fj.more_available) break;
    cursor = fj.next_max_id;
  }
  return { name: "@" + user, found, skippedLong, note: "Instagram Reels / short vertical videos only. Photos and long videos were skipped." };
}
// Fast full scan with yt-dlp in chunks: first chunk lands in seconds,
// then chunk after chunk until the platform has no more. No silent cap.
function scanTargetUrl(source) {
  const input = source.input.trim();
  if (source.platform === "youtube") {
    const handle = (input.match(/youtube\.com\/(@[\w.-]+)/) || [])[1];
    const chan = (input.match(/channel\/(UC[\w-]+)/) || [])[1];
    if (handle) return `https://www.youtube.com/${handle}/shorts`;
    if (chan) return `https://www.youtube.com/channel/${chan}/shorts`;
    return input;
  }
  if (source.platform === "tiktok") {
    const user = (input.match(/tiktok\.com\/@([\w.]+)/) || [])[1];
    if (user) return `https://www.tiktok.com/@${user}`;
  }
  if (source.platform === "instagram") {
    const user = (input.match(/instagram\.com\/([\w.]+)/) || [])[1];
    if (user && !["reel", "p", "explore"].includes(user)) return `https://www.instagram.com/${user}/`;
  }
  return input;
}
async function ytDlpChunk(url, start, end) {
  const proc = Bun.spawn(["yt-dlp", "--flat-playlist", "--no-warnings",
    "--playlist-items", `${start}:${end}`, "-J", url], { stdout: "pipe", stderr: "pipe" });
  const [out, err] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text()]);
  const code = await proc.exited;
  if (!out.trim()) throw new Error(err.split("\n").filter(Boolean).slice(-2).join(" ").slice(0, 350) || `Scanner stopped (code ${code}).`);
  const data = JSON.parse(out);
  return { entries: data.entries || [], title: data.title || data.channel || "" };
}
function ytEntryItem(source,e){
  if(!e)return null;
  const id=String(e.id||"");
  let url=String(e.url||e.webpage_url||"");
  if(url&&!/^https?:\/\//.test(url)){
    if(source.platform==="youtube"&&id)url=`https://www.youtube.com/shorts/${id}`;
    else url="";
  }
  if(!url&&id){
    if(source.platform==="youtube")url=`https://www.youtube.com/shorts/${id}`;
    else if(source.platform==="tiktok"){const u=(source.input.match(/tiktok\.com\/@([\w.]+)/)||[])[1];if(u)url=`https://www.tiktok.com/@${u}/video/${id}`;}
    else if(source.platform==="instagram")url=`https://www.instagram.com/reel/${id}/`;
  }
  if(!url)return null;
  const dur=Number(e.duration||0),w=Number(e.width||0),h=Number(e.height||0);
  if((dur&&dur>180)||(w&&h&&w>h))return {url,skip:true};
  let thumb="";
  if(Array.isArray(e.thumbnails)&&e.thumbnails.length)thumb=e.thumbnails[e.thumbnails.length-1].url||"";
  if(!thumb&&source.platform==="youtube"&&id)thumb=`https://i.ytimg.com/vi/${id}/hqdefault.jpg`;
  return {url,title:String(e.title||"Short video").slice(0,300),thumb};
}
async function scanWithYtDlp(source,onPage){
  const url=scanTargetUrl(source);const seen=new Set();let found=0,skipped=0;
  const take=async(entries)=>{const items=[];for(const e of entries||[]){const it=ytEntryItem(source,e);if(!it||seen.has(it.url))continue;seen.add(it.url);if(it.skip){skipped++;continue;}items.push(it);}
    if(items.length){found+=items.length;await onPage(items,found,skipped);}return items.length;};
  // Fast first batch so videos appear in seconds, then one full fetch for the true total.
  let first;try{first=await ytDlpChunk(url,1,200);}catch(e){throw new Error(plainScanBlock(source,e));}
  await take(first.entries);
  if((first.entries||[]).length<200){if(!found)throw new Error(plainScanBlock(source,new Error("no videos returned")));return {found,skipped};}
  let full;try{full=await ytDlpChunk(url,1,20000);}catch(e){const err=new Error(plainScanBlock(source,e));err.partialFound=found;throw err;}
  await take(full.entries);
  return {found,skipped};
}
function plainScanBlock(source,e){
  const p=source.platform;
  if(p==='instagram')return 'Instagram is blocking the scan from the server (login wall). Videos already found are saved. Try again later, or add Reel links manually below.';
  if(p==='tiktok')return 'TikTok is blocking the scan from the server right now. Videos already found are saved. Try Scan again in a few minutes.';
  return 'YouTube is blocking or slowing the scan from the server right now. Videos already found are saved. Try Scan again in a few minutes.';
}
function parseCsv(text) {
  const rows = []; let row = [], cur = "", q = false;
  for (let i = 0; i < text.length; i++) { const c = text[i];
    if (q) { if (c === '"' && text[i+1] === '"') { cur += '"'; i++; } else if (c === '"') q = false; else cur += c; }
    else if (c === '"') q = true; else if (c === ",") { row.push(cur); cur = ""; }
    else if (c === "\n") { row.push(cur); rows.push(row); row = []; cur = ""; } else if (c !== "\r") cur += c; }
  if (cur || row.length) { row.push(cur); rows.push(row); }
  return rows.filter(r => r.some(x => String(x).trim()));
}
async function scanSheet(source, onPage) {
  let url = source.input.trim();
  const m = url.match(/docs\.google\.com\/spreadsheets\/d\/([\w-]+)/);
  if (m) url = `https://docs.google.com/spreadsheets/d/${m[1]}/export?format=csv`;
  const r = await scanFetch(url, {}, 2);
  if (!r.ok) throw new Error(`Google Sheet could not be read (HTTP ${r.status}). Make the Sheet link public: Share → Anyone with the link → Viewer. Columns needed: title, url, caption.`);
  const rows = parseCsv(await r.text());
  if (!rows.length) throw new Error("Google Sheet is empty. Add rows with columns: title, url, caption.");
  const head = rows[0].map(x => String(x).trim().toLowerCase());
  const ui = Math.max(0, head.findIndex(h => ["url","link","video","video_url"].includes(h)));
  const ti = head.findIndex(h => h === "title"); const ci = head.findIndex(h => h === "caption");
  const items = [];
  for (const row of rows.slice(head.some(h=>["url","link","title","caption"].includes(h)) ? 1 : 0)) {
    const u = String(row[ui] || "").trim(); if (!/^https?:\/\//.test(u)) continue;
    items.push({ url: u, title: String(row[ti] ?? row[ci] ?? "").trim() || "New video", thumb: "" });
  }
  if (!items.length) throw new Error("No video links found in the Sheet. Put full https video links in the url column.");
  await onPage(items.slice(0, 1000), items.length, 0);
  return { found: items.length, skipped: 0, name: "Google Sheet" };
}
async function scanDrive(source, onPage) {
  const m = source.input.match(/drive\.google\.com\/(?:drive\/folders\/|embeddedfolderview\?id=)([\w-]+)/) || source.input.match(/[?&]id=([\w-]+)/);
  if (!m) throw new Error("Paste a Google Drive FOLDER link (drive.google.com/drive/folders/...). Make it public: Share → Anyone with the link → Viewer.");
  const r = await scanFetch(`https://drive.google.com/embeddedfolderview?id=${m[1]}#grid`, {}, 2);
  if (!r.ok) throw new Error(`Google Drive folder could not be read (HTTP ${r.status}). Make it public: Share → Anyone with the link → Viewer.`);
  const html = await r.text(); const items = []; const seen = new Set();
  for (const mm of html.matchAll(/href="https:\/\/drive\.google\.com\/file\/d\/([\w-]+)\/view[^"]*"[^>]*>([^<]*)/g)) {
    if (seen.has(mm[1])) continue; seen.add(mm[1]);
    const name = mm[2].replace(/&amp;/g,"&").trim();
    const wantPhoto = ['photo','story'].includes(source.post_as); if (name && !(wantPhoto ? /\.(jpe?g|png|webp|mp4|mov|m4v|webm|mkv)$/i : /\.(mp4|mov|m4v|webm|mkv)$/i).test(name)) continue;
    items.push({ url: `https://drive.google.com/uc?export=download&id=${mm[1]}`, title: name.replace(/\.[a-z0-9]+$/i,"") || "Drive video", thumb: "" });
  }
  if (!items.length) throw new Error("No public media files found in that Drive folder. Check the folder is public and contains videos or JPG/PNG/WEBP photos. Private Drive folders cannot be read without Google login.");
  await onPage(items.slice(0, 500), items.length, 0);
  return { found: items.length, skipped: 0, name: "Google Drive folder" };
}
const scanningNow = new Set();
async function scanSource(source) {
  if ((source.source_type || 'link') !== 'link') return { found: 0, added: 0, error: 'My Videos pool is active here. Upload videos in My Videos, then Start.' };
  if (scanningNow.has(source.id)) return;
  scanningNow.add(source.id);
  const upd = (status, found, added, skipped, error) => db.query(
    "UPDATE sources SET scan_status=?, scan_found=?, scan_added=?, scan_skipped_long=?, scan_error=?, scan_at=?, updated_at=? WHERE id=?")
    .run(status, found, added, skipped, error || null, now(), now(), source.id);
  let added = 0, foundSoFar = 0, skippedSoFar = 0;
  upd("scanning", 0, 0, 0, null);
  try {
    const onPage = async (items, found, skipped) => { skippedSoFar = skipped || 0;
      foundSoFar = found;
      for (const it of items) {
        const pg = db.query("SELECT page_id FROM pages WHERE id=?").get(source.page_row_id);
        if (pg && queueDuplicateOnPage(source.account_id, pg.page_id, videoFingerprint(it.url))) { /* already on this Page: never add twice */ }
        else {
        const r = db.query("INSERT OR IGNORE INTO queue_items(source_id,video_url,title,caption,thumbnail_url,created_at,updated_at) VALUES(?,?,?,?,?,?,?)")
          .run(source.id, it.url.slice(0, 800), it.title.slice(0, 300), it.title.slice(0, 300), String(it.thumb || "").slice(0, 800), now(), now());
        if (r.changes) added++;
        else db.query("UPDATE queue_items SET title=CASE WHEN title='' THEN ? ELSE title END, thumbnail_url=CASE WHEN thumbnail_url IS NULL OR thumbnail_url='' THEN ? ELSE thumbnail_url END WHERE source_id=? AND video_url=?")
          .run(it.title.slice(0, 300), String(it.thumb || "").slice(0, 800), source.id, it.url.slice(0, 800));
        }
      }
      upd("scanning", found, added, skippedSoFar, null);
    };
    const fn = ["youtube","tiktok","instagram"].includes(source.platform)
      ? (input, onPage) => scanWithYtDlp(source, onPage)
      : source.platform === "sheet" ? (input, onPage) => scanSheet(source, onPage)
      : source.platform === "drive" ? (input, onPage) => scanDrive(source, onPage) : null;
    if (!fn) throw new Error("This source link is not YouTube, TikTok, Instagram, Google Drive folder or Google Sheet. Check the link and try again.");
    const res = await fn(source.input, onPage);
    const fresh = db.query("SELECT * FROM sources WHERE id=?").get(source.id);
    if (fresh) reslot(fresh);
    upd("done", res.found, added, res.skipped || res.skippedLong || skippedSoFar, null);
    if (res.name) db.query("UPDATE sources SET account_name=? WHERE id=? AND (account_name='' OR account_name IS NULL)").run(res.name.slice(0, 120), source.id);
    logActivity(source.account_id, "scan", `Source scan finished: ${res.found} short videos found, ${added} new added to queue. ${res.note || ""}`);
    return { ...res, added };
  } catch (e) {
    const msg = String(e.message || e).slice(0, 500);
    upd(foundSoFar ? "partial" : "failed", foundSoFar, added, skippedSoFar, msg);
    const fresh = db.query("SELECT * FROM sources WHERE id=?").get(source.id);
    if (fresh && added) reslot(fresh);
    logActivity(source.account_id, "scan_failed", `Source scan stopped: ${msg} (${foundSoFar} found, ${added} new saved)`);
    return { found: foundSoFar, added, error: msg };
  } finally { scanningNow.delete(source.id); }
}

async function downloadVideo(url) {
  const host = (() => { try { return new URL(url).hostname; } catch { return ""; } })();
  if (/(^|\.)tiktok\.com$/.test(host)) {
    const res = await fetch(`https://www.tikwm.com/api/?url=${encodeURIComponent(url)}`, { headers: { "user-agent": "Mozilla/5.0" }, signal: AbortSignal.timeout(30000) });
    const data = await res.json().catch(() => null);
    const play = data?.data?.play || data?.data?.wmplay;
    if (!play) throw new Error("TikTok download failed: the resolver returned no video file. Check the link is a public TikTok video, then retry.");
    const file = await fetch(play, { signal: AbortSignal.timeout(180000) });
    if (!file.ok) throw new Error(`TikTok video file download failed (HTTP ${file.status}). Retry later.`);
    const bytes = await file.arrayBuffer();
    if (bytes.byteLength > 300 * 1024 * 1024) throw new Error("This video is over 300 MB. This server skips it to stay safe.");
    return { bytes, title: data?.data?.title || "", durationSec: Number(data?.data?.duration) || null };
  }
  if (/drive\.google\.com/.test(host)) {
    const file = await fetch(url, { signal: AbortSignal.timeout(180000), redirect: "follow" });
    if (!file.ok) throw new Error(`Google Drive video download failed (HTTP ${file.status}). Make the file public (Anyone with the link).`);
    const bytes = await file.arrayBuffer();
    if (bytes.byteLength > 300 * 1024 * 1024) throw new Error("This Drive video is over 300 MB. This server skips it to stay safe.");
    const head = Buffer.from(bytes.slice(0, 200)).toString("utf8");
    if (/^\s*<!doctype|^\s*<html/i.test(head)) throw new Error("Google Drive returned a web page, not the video. Make the file public (Anyone with the link) and retry.");
    return { bytes, title: "", durationSec: null };
  }
  if (/\.mp4($|\?)/i.test(url)) {
    const file = await fetch(url, { signal: AbortSignal.timeout(180000) });
    if (!file.ok) throw new Error(`Video file download failed (HTTP ${file.status}).`);
    return { bytes: await file.arrayBuffer(), title: "", durationSec: null };
  }
  // YouTube Shorts / Instagram Reels / other public video links: yt-dlp.
  const dir = join(DATA_DIR, "downloads"); mkdirSync(dir, { recursive: true });
  const out = join(dir, `dl-${Date.now()}-${Math.random().toString(36).slice(2, 8)}.mp4`);
  try {
    const proc = Bun.spawn(["yt-dlp", "--no-playlist", "--max-filesize", "300M",
      "-f", "bv*[height<=1080][ext=mp4]+ba[ext=m4a]/b[height<=1080][ext=mp4]/bv*[height<=1080]+ba/b",
      "--merge-output-format", "mp4", "-o", out, url], { stdout: "pipe", stderr: "pipe" });
    const errText = await new Response(proc.stderr).text();
    const code2 = await proc.exited;
    if (code2 !== 0) throw new Error("Video download failed: " + errText.split("\n").filter(Boolean).slice(-2).join(" ").slice(0, 300));
    const bytes = await Bun.file(out).arrayBuffer();
    if (!bytes.byteLength) throw new Error("Video download returned an empty file. Retry later.");
    return { bytes, title: "", durationSec: null };
  } finally { try { unlinkSync(out); } catch {} }
}
async function videoBytesFor(item) {
  if (item.kind === "upload") {
    const full = uploadFilePath(item);
    if (!full || !existsSync(full)) throw new Error("Your saved My Videos file is missing on the server. Upload this video again, then retry.");
    const bytes = await Bun.file(full).arrayBuffer();
    if (!bytes.byteLength) throw new Error("Your saved My Videos file is empty. Upload this video again, then retry.");
    return { bytes, title: item.original_name || item.title || "", durationSec: null };
  }
  return downloadVideo(item.video_url);
}
async function mediaBytesFor(item) {
  if (item.kind === "upload") return videoBytesFor(item);
  if (/\.(jpe?g|png|webp)($|\?)/i.test(item.video_url) || /drive\.google\.com/.test(item.video_url)) {
    const r = await fetch(item.video_url, { signal: AbortSignal.timeout(120000), redirect: "follow" });
    if (!r.ok) throw new Error(`Photo download failed (HTTP ${r.status}). Check the photo link is public, then retry.`);
    const bytes = await r.arrayBuffer();
    if (bytes.byteLength > 50 * 1024 * 1024) throw new Error("This photo is over 50 MB. This server skips it to stay safe.");
    return { bytes, title: item.title || "", durationSec: null };
  }
  return downloadVideo(item.video_url);
}
const isPhotoItem = (item, source) => item.media_type === "photo" || /\.(jpe?g|png|webp)($|\?)/i.test(item.video_url || "") || /^image\//.test(item.mime_type || "");
async function uploadPhotoToFacebook(page, item, source, scheduledAt, token, bytes, caption) {
  const ext = (String(item.original_name || item.video_url).match(/\.(jpe?g|png|webp)/i) || [,"jpg"])[1].toLowerCase();
  const mime = ext === "png" ? "image/png" : ext === "webp" ? "image/webp" : "image/jpeg";
  const form = new FormData();
  form.append("source", new Blob([bytes], { type: mime }), `photo.${ext}`);
  form.append("caption", caption); form.append("access_token", token);
  const future = scheduledAt && scheduledAt > now() + 10 * 60000;
  if (future) { form.append("published", "false"); form.append("scheduled_publish_time", String(Math.floor(scheduledAt / 1000))); }
  const slot = await withFbPublishSlot(source.id, future ? "schedule" : "publish",
    () => graphJson(`${GRAPH}/${encodeURIComponent(page.page_id)}/photos`, { method: "POST", body: form }));
  if (slot.paced) return { paced: true, reason: slot.reason, nextTryAt: slot.nextTryAt };
  const d = slot.value; const id = d.post_id || d.id;
  if (!id) throw new Error("Facebook accepted the photo but returned no post ID. Check the Page before retrying, so you do not post twice.");
  return { fbVideoId: String(id), fbLink: `https://www.facebook.com/${id}`, scheduled: !!future, caption };
}
async function uploadMainStory(page, item, source, token, bytes, caption) {
  const photo = isPhotoItem(item, source);
  const endpoint = photo ? "photo_stories" : "video_stories";
  if (!photo) { const probe = await probeStoryVideo(bytes, null); const skip = storySkipReason(bytes, probe); if (skip) throw new Error(skip.replace("Story skipped:", "Story cannot post:").replace(" The main post is not affected.", "")); }
  const slot = await withFbPublishSlot(source.id, "story", async () => {
    const startForm = new FormData(); startForm.append("upload_phase", "start"); startForm.append("access_token", token);
    const started = await graphJson(`${GRAPH}/${encodeURIComponent(page.page_id)}/${endpoint}`, { method: "POST", body: startForm });
    const mediaId = started.photo_id || started.video_id || started.id; const uploadUrl = started.upload_url;
    if (!mediaId || !uploadUrl) throw new Error("Facebook did not start the Story upload. Your Page may need Story permission/approval in Meta App Review; RozPage did not post anything.");
    const up = new URL(uploadUrl); const graphOrigin = new URL(GRAPH).origin;
    if (!(up.protocol === "https:" && up.hostname === "rupload.facebook.com") && up.origin !== graphOrigin)
      throw new Error("Facebook returned an unexpected Story upload address, so RozPage stopped for safety.");
    const upRes = await fetch(uploadUrl, { method: "POST", signal: AbortSignal.timeout(180000),
      headers: { authorization: `OAuth ${token}`, offset: "0", file_size: String(bytes.byteLength), "content-type": photo ? "image/jpeg" : "video/mp4" }, body: bytes });
    const upData = await upRes.json().catch(() => ({}));
    if (!upRes.ok || upData.success === false || upData.error)
      throw new Error(upData.error?.message ? `Facebook said: ${upData.error.message}` : `Story upload failed (HTTP ${upRes.status}).`);
    const finishForm = new FormData(); finishForm.append("upload_phase", "finish");
    finishForm.append(photo ? "photo_id" : "video_id", String(mediaId)); finishForm.append("access_token", token);
    const finished = await graphJson(`${GRAPH}/${encodeURIComponent(page.page_id)}/${endpoint}`, { method: "POST", body: finishForm });
    return { storyId: String(finished.post_id || finished.id || mediaId) };
  });
  if (slot.paced) return { paced: true, reason: slot.reason, nextTryAt: slot.nextTryAt };
  return { fbVideoId: slot.value.storyId, fbLink: `https://www.facebook.com/${slot.value.storyId}`, scheduled: false, caption };
}
async function uploadToFacebook(page, item, source, scheduledAt) {
  const token = decryptToken(page.token_enc);
  if (!token) throw new Error("Facebook said: this Page is disconnected (no token saved). Reconnect the Page with Facebook Login or paste its Page Access Token again inside RozPage.");
  const postAs = source.post_as || "reel";
  const { bytes, title } = (postAs === "photo" || postAs === "story" || isPhotoItem(item, source)) ? await mediaBytesFor(item) : await videoBytesFor(item);
  const fileHash = createHash("sha256").update(Buffer.from(bytes)).digest("hex");
  if (item.kind !== "upload" && ledgerExists(source.account_id, page.page_id, `file:${fileHash}`, item.id)) throw new Error("DUPLICATE_FILE_ON_PAGE");
  item._fileHash = fileHash;
  const caption = postCaptionFor(item, source, title).caption;
  if (postAs === "story") return uploadMainStory(page, item, source, token, bytes, caption);
  if (postAs === "photo" || isPhotoItem(item, source)) return uploadPhotoToFacebook(page, item, source, scheduledAt, token, bytes, caption);
  const form = new FormData();
  form.append("source", new Blob([bytes], { type: "video/mp4" }), "video.mp4");
  form.append("title", caption.split("\n")[0].slice(0, 250));
  form.append("description", caption);
  form.append("access_token", token);
  const future = scheduledAt && scheduledAt > now() + 10 * 60000;
  if (future) {
    form.append("published", "false");
    form.append("scheduled_publish_time", String(Math.floor(scheduledAt / 1000)));
  }
  const slot = await withFbPublishSlot(source.id, future ? "schedule" : "publish",
    () => graphJson(`${GRAPH}/${encodeURIComponent(page.page_id)}/videos`, { method: "POST", body: form }));
  if (slot.paced) return { paced: true, reason: slot.reason, nextTryAt: slot.nextTryAt };
  const d = slot.value;
  if (!d.id) throw new Error("Facebook accepted the upload but returned no video ID. Check Meta Business Suite before retrying, so you do not post twice.");
  return { fbVideoId: String(d.id), fbLink: `https://www.facebook.com/${d.id}`, scheduled: !!future, caption };
}

// --- Facebook Page Story (video_stories three-phase upload) -------------
// start -> upload separate copy of the bytes to rupload upload_url ->
// finish. Media used in a published post cannot be reused, so the source
// video is downloaded again here. No native Story scheduling exists.
async function probeStoryVideo(bytes, downloadDurationSec) {
  let durationSec = Number(downloadDurationSec) || mp4DurationSec(bytes);
  let width = null, height = null;
  const dir = join(DATA_DIR, "downloads"); mkdirSync(dir, { recursive: true });
  const tmp = join(dir, `story-probe-${Date.now()}-${Math.random().toString(36).slice(2, 8)}.mp4`);
  try {
    writeFileSync(tmp, Buffer.from(bytes));
    const proc = Bun.spawn(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-show_entries", "stream=codec_type,width,height", "-of", "json", tmp], { stdout: "pipe", stderr: "pipe" });
    const out = await new Response(proc.stdout).text(); await proc.exited;
    const probe = JSON.parse(out);
    const v = (probe.streams || []).find((x) => x.codec_type === "video");
    if (v) { width = Number(v.width) || null; height = Number(v.height) || null; }
    if (Number(probe.format?.duration)) durationSec = Number(probe.format.duration);
  } catch { /* ffprobe unavailable: duration fallback above still applies */ }
  finally { try { unlinkSync(tmp); } catch {} }
  return { durationSec, width, height };
}
function storySkipReason(bytes, probe) {
  if (bytes.byteLength > 100 * 1024 * 1024) return "Story skipped: this video is over 100 MB, too big for a Facebook Story. The main post is not affected.";
  if (probe.durationSec && probe.durationSec > 60) return `Story skipped: this video is ${Math.round(probe.durationSec)} seconds. Facebook Stories allow about 3-60 seconds. The main post is not affected.`;
  if (probe.durationSec && probe.durationSec < 3) return "Story skipped: this video is under 3 seconds, too short for a Facebook Story. The main post is not affected.";
  if (probe.width && probe.height) {
    const ratio = probe.width / probe.height;
    if (ratio < 0.45 || ratio > 0.70) return `Story skipped: this video is ${probe.width}x${probe.height}, not vertical 9:16 like a Facebook Story. The main post is not affected.`;
  }
  return null;
}
async function uploadStoryToFacebook(page, item, source) {
  const token = decryptToken(page.token_enc);
  const { bytes, durationSec } = await videoBytesFor(item);
  const probe = await probeStoryVideo(bytes, durationSec);
  const skip = storySkipReason(bytes, probe);
  if (skip) return { skippedStory: true, reason: skip };
  const slot = await withFbPublishSlot(source.id, "story", async () => {
    const startForm = new FormData();
    startForm.append("upload_phase", "start");
    startForm.append("access_token", token);
    const started = await graphJson(`${GRAPH}/${encodeURIComponent(page.page_id)}/video_stories`, { method: "POST", body: startForm });
    const videoId = started.video_id || started.id;
    const uploadUrl = started.upload_url;
    if (!videoId || !uploadUrl) throw new Error("Facebook did not start the Story upload. The main post is safe; retry the Story later.");
    // The Page token may only go to Meta's rupload host (or the configured
    // Graph base origin in tests) — never to an arbitrary returned URL.
    const up = new URL(uploadUrl);
    const graphOrigin = new URL(GRAPH).origin;
    if (!(up.protocol === "https:" && up.hostname === "rupload.facebook.com") && up.origin !== graphOrigin)
      throw new Error("Facebook returned an unexpected Story upload address, so RozPage stopped for safety. The main post is safe.");
    const upRes = await fetch(uploadUrl, { method: "POST", signal: AbortSignal.timeout(180000),
      headers: { authorization: `OAuth ${token}`, offset: "0", file_size: String(bytes.byteLength), "content-type": "video/mp4" },
      body: bytes });
    const upData = await upRes.json().catch(() => ({}));
    if (!upRes.ok || upData.success === false || upData.error)
      throw new Error(upData.error?.message ? `Facebook said: ${upData.error.message}` : `Story upload failed (HTTP ${upRes.status}). The main post is safe.`);
    // Wait briefly for Meta to finish receiving/processing before finish.
    const pollMs = envMs("ROZPAGE_STORY_POLL_MS", 5000);
    for (let i = 0; i < 24; i++) {
      let st = null;
      try { st = await graphJson(`${GRAPH}/${encodeURIComponent(videoId)}?fields=status&access_token=${encodeURIComponent(token)}`); } catch { break; }
      const phase = st?.status?.uploading_phase?.status;
      const vstatus = st?.status?.video_status;
      if (phase === "complete" || vstatus === "ready" || vstatus === "published") break;
      if (phase === "error" || vstatus === "error") throw new Error("Facebook could not process this Story video. The main post is safe.");
      if (!phase && !vstatus) break;
      if (pollMs) await sleepMs(pollMs);
    }
    const finishForm = new FormData();
    finishForm.append("upload_phase", "finish");
    finishForm.append("video_id", String(videoId));
    finishForm.append("access_token", token);
    const finished = await graphJson(`${GRAPH}/${encodeURIComponent(page.page_id)}/video_stories`, { method: "POST", body: finishForm });
    const storyId = finished.post_id || finished.id || videoId;
    return { storyId: String(storyId) };
  });
  if (slot.paced) return { paced: true, reason: slot.reason, nextTryAt: slot.nextTryAt };
  return slot.value;
}
// Publish one due Story. Fully isolated: any Story failure leaves the main
// post untouched, never retry-loops, and respects Safe Mode cooldown.
async function processStory(itemId) {
  const item = db.query("SELECT * FROM queue_items WHERE id=?").get(itemId);
  if (!item || item.status !== "posted" || item.story_status !== "waiting") return { skipped: true };
  const source = db.query("SELECT * FROM sources WHERE id=?").get(item.source_id);
  const page = source && db.query("SELECT * FROM pages WHERE id=?").get(source.page_row_id);
  if (!source || !page) return { skipped: true };
  if (!source.story_enabled) {
    db.query("UPDATE queue_items SET story_status='off', story_error=NULL, updated_at=? WHERE id=? AND story_status='waiting'").run(now(), item.id);
    return { skipped: true, reason: "story_off" };
  }
  if (page.connection_status === "disconnected" || source.status !== "running") return { skipped: true, reason: "paused" };
  if (source.cooldown_until && source.cooldown_until > now()) return { skipped: true, reason: "cooldown", nextTryAt: source.cooldown_until };
  const account = db.query("SELECT * FROM accounts WHERE id=?").get(source.account_id);
  if (!account || account.status === "blocked" || licenseFor(account).status !== "active") return { skipped: true, reason: "license" };
  // Claim atomically so two worker ticks can never post the Story twice.
  const claim = db.query("UPDATE queue_items SET story_status='working', updated_at=? WHERE id=? AND story_status='waiting'").run(now(), item.id);
  if (!claim.changes) return { skipped: true, reason: "already_claimed" };
  try {
    const r = isPhotoItem(item, source)
      ? await (async () => { const { bytes } = await mediaBytesFor(item); const out = await uploadMainStory(page, item, source, decryptToken(page.token_enc), bytes, ""); return out.paced ? out : { storyId: out.fbVideoId }; })()
      : await uploadStoryToFacebook(page, item, source);
    if (r.paced) {
      db.query("UPDATE queue_items SET story_status='waiting', story_next_attempt_at=?, updated_at=? WHERE id=?").run(r.nextTryAt, now(), item.id);
      return { skipped: true, reason: r.reason, nextTryAt: r.nextTryAt };
    }
    if (r.skippedStory) {
      db.query("UPDATE queue_items SET story_status='skipped', story_error=?, story_next_attempt_at=NULL, updated_at=? WHERE id=?").run(r.reason, now(), item.id);
      cleanupPostedUploads();
      logActivity(source.account_id, "story_skipped", `${page.label}: ${r.reason}`);
      return { ok: true, storyStatus: "skipped", reason: r.reason };
    }
    db.query("UPDATE queue_items SET story_status='posted', story_id=?, story_error=NULL, story_attempts=0, story_next_attempt_at=NULL, story_posted_at=?, updated_at=? WHERE id=?")
      .run(r.storyId, now(), now(), item.id);
    cleanupPostedUploads();
    logActivity(source.account_id, "story_posted", `${page.label}: Story posted for the same video.`);
    return { ok: true, storyStatus: "posted", storyId: r.storyId };
  } catch (e) {
    const message = String(e.message || e).slice(0, 600);
    if (isFbRateLimit(message)) {
      const until = now() + FB_COOLDOWN_MS;
      db.query("UPDATE queue_items SET story_status='waiting', story_error=?, story_next_attempt_at=?, updated_at=? WHERE id=?")
        .run(`Story waiting: Facebook gave a temporary posting limit. RozPage retries the Story after the Safe Mode cooldown. The main post is safe.`, until, now(), item.id);
      db.query("UPDATE sources SET status='paused', cooldown_until=?, problem_message=?, updated_at=? WHERE id=?")
        .run(until, `Safe Mode cooldown until ${new Date(until).toISOString()}: Facebook gave a temporary posting limit ("limit how often you can post"). This Page is paused so Facebook does not restrict it more. Check Page Quality in Meta Business Suite. RozPage resumes this Page by itself after the cooldown; waiting videos are safe, not lost.`, now(), source.id);
      return { ok: false, rateLimited: true, cooldownUntil: until, error: message };
    }
    const attempts = (item.story_attempts || 0) + 1;
    const retryAt = (!isFbRestriction(message) && attempts < 3) ? now() + [3600000, 14400000, 43200000][attempts - 1] : null;
    db.query("UPDATE queue_items SET story_status='failed', story_error=?, story_attempts=?, story_next_attempt_at=?, updated_at=? WHERE id=?")
      .run(`Story failed: ${message} The main post is safe.`, attempts, retryAt, now(), item.id);
    cleanupPostedUploads();
    logActivity(source.account_id, "story_failed", `${page.label}: Story failed. ${message} Main post is safe.`);
    return { ok: false, storyStatus: "failed", error: message };
  }
}

async function processItem(itemId, mode) {
  const item = db.query("SELECT * FROM queue_items WHERE id=?").get(itemId);
  if (!item || ["posted", "scheduled", "duplicate"].includes(item.status) || item.fb_video_id) return { skipped: true };
  const source = db.query("SELECT * FROM sources WHERE id=?").get(item.source_id);
  const page = source && db.query("SELECT * FROM pages WHERE id=?").get(source.page_row_id);
  if (!source || !page) throw new Error("The source or Page for this video no longer exists.");
  if (page.connection_status === "disconnected") return { skipped: true, reason: "disconnected" };
  if ((item.kind || 'link') !== (source.source_type || 'link')) return { skipped: true, reason: 'other_tab' };
  if (source.status !== "running") return { skipped: true, reason: "paused" };
  if (source.cooldown_until && source.cooldown_until > now())
    return { skipped: true, reason: "cooldown", nextTryAt: source.cooldown_until };
  const account = db.query("SELECT * FROM accounts WHERE id=?").get(source.account_id);
  if (!account || account.status === "blocked" || licenseFor(account).status !== "active") return { skipped: true, reason: "license" };
  const claim = db.query("UPDATE queue_items SET status='working', updated_at=? WHERE id=? AND status IN ('waiting','failed') AND (fb_video_id IS NULL OR fb_video_id='')").run(now(), item.id);
  if (!claim.changes) return { skipped: true, reason: "already_claimed" };
  const fingerprint = item.file_hash ? `file:${item.file_hash}` : videoFingerprint(item.video_url);
  const prior = ledgerExists(source.account_id, page.page_id, fingerprint, item.id);
  if (prior) {
    db.query("UPDATE queue_items SET status='duplicate', selected=0, error=?, updated_at=? WHERE id=?").run("Already posted or scheduled on this Page, so RozPage will not post it again.", now(), item.id);
    if (item.kind === 'upload') deleteUploadFile(item);
    return { skipped: true, reason: "duplicate_on_page" };
  }
  db.query(`INSERT INTO page_video_ledger(account_id,page_id,fingerprint,queue_item_id,status,created_at,updated_at) VALUES(?,?,?,?, 'claimed',?,?)
    ON CONFLICT(account_id,page_id,fingerprint) DO UPDATE SET queue_item_id=excluded.queue_item_id,status='claimed',updated_at=excluded.updated_at`)
    .run(source.account_id, String(page.page_id), fingerprint, item.id, now(), now());
  const releaseLedger = () => db.query("DELETE FROM page_video_ledger WHERE account_id=? AND page_id=? AND fingerprint=? AND queue_item_id=? AND status='claimed'")
    .run(source.account_id, String(page.page_id), fingerprint, item.id);
  try {
    const when = mode === "schedule" ? item.scheduled_at : null;
    const r = await uploadToFacebook(page, item, source, when);
    if (r.paced) { // pacing/cooldown: stay waiting, never fake, never fail
      releaseLedger();
      db.query("UPDATE queue_items SET status='waiting', next_attempt_at=?, updated_at=? WHERE id=?").run(r.nextTryAt, now(), item.id);
      return { skipped: true, reason: r.reason, nextTryAt: r.nextTryAt };
    }
    const storyOn = source.story_enabled && source.post_as !== "story" && item.story_status === "none";
    db.query(`UPDATE queue_items SET status=?, fb_video_id=?, fb_link=?, caption=?, error=NULL, attempts=0, next_attempt_at=NULL,
      story_status=CASE WHEN ? THEN 'waiting' ELSE story_status END,
      story_due_at=CASE WHEN ? THEN ? ELSE story_due_at END, updated_at=? WHERE id=?`)
      .run(r.scheduled ? "scheduled" : "posted", r.fbVideoId, r.fbLink, r.caption,
        storyOn ? 1 : 0, storyOn ? 1 : 0, r.scheduled ? when : now(), now(), item.id);
    db.query("UPDATE page_video_ledger SET status=?, fb_video_id=?, updated_at=? WHERE account_id=? AND page_id=? AND fingerprint=?")
      .run(r.scheduled ? "scheduled" : "posted", r.fbVideoId, now(), source.account_id, String(page.page_id), fingerprint);
    const freshItem = db.query("SELECT * FROM queue_items WHERE id=?").get(item.id);
    const knownHash = freshItem.file_hash || item._fileHash;
    if (knownHash) {
      if (!freshItem.file_hash) db.query("UPDATE queue_items SET file_hash=? WHERE id=?").run(knownHash, item.id);
      db.query(`INSERT INTO page_video_ledger(account_id,page_id,fingerprint,queue_item_id,fb_video_id,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)
        ON CONFLICT(account_id,page_id,fingerprint) DO UPDATE SET queue_item_id=excluded.queue_item_id,fb_video_id=excluded.fb_video_id,status=excluded.status,updated_at=excluded.updated_at`)
        .run(source.account_id, String(page.page_id), `file:${knownHash}`, item.id, r.fbVideoId, r.scheduled ? "scheduled" : "posted", now(), now());
    }
    cleanupPostedUploads();
    logActivity(source.account_id, r.scheduled ? "scheduled" : "posted", `${page.label}: video ${r.scheduled ? "scheduled on Facebook" : "posted"} (${r.fbLink})`);
    return { ok: true, status: r.scheduled ? "scheduled" : "posted", fbLink: r.fbLink };
  } catch (e) {
    const message = String(e.message || e).slice(0, 600);
    if (message === "DUPLICATE_FILE_ON_PAGE") {
      releaseLedger();
      db.query("UPDATE queue_items SET status='duplicate', selected=0, error=?, updated_at=? WHERE id=?").run("This exact video already posted or is scheduled on this Page, so RozPage will not post it again.", now(), item.id);
      return { skipped: true, reason: "duplicate_on_page" };
    }
    const definiteNoPost = /download failed|resolver returned|over 300 MB|missing on the server|file is empty|Facebook said:|Facebook returned HTTP|posting limit|limit how often/i.test(message);
    if (definiteNoPost) releaseLedger();
    else db.query("UPDATE page_video_ledger SET status='uncertain', updated_at=? WHERE account_id=? AND page_id=? AND fingerprint=?")
      .run(now(), source.account_id, String(page.page_id), fingerprint);
    if (isFbRateLimit(message)) {
      // Temporary Facebook posting limit: video returns to waiting (not
      // failed, not lost), only this Page pauses with a clear cooldown,
      // and nothing retries until the cooldown ends.
      const until = now() + FB_COOLDOWN_MS;
      db.query("UPDATE queue_items SET status='waiting', error=?, next_attempt_at=?, updated_at=? WHERE id=?")
        .run(message, until, now(), item.id);
      db.query("UPDATE sources SET status='paused', cooldown_until=?, problem_message=?, updated_at=? WHERE id=?")
        .run(until, `Safe Mode cooldown until ${new Date(until).toISOString()}: Facebook gave a temporary posting limit ("limit how often you can post"). This Page is paused so Facebook does not restrict it more. Check Page Quality in Meta Business Suite. RozPage resumes this Page by itself after the cooldown; waiting videos are safe, not lost.`, now(), source.id);
      logActivity(source.account_id, "cooldown", `${page.label}: Facebook posting limit. Page paused until ${new Date(until).toISOString()}; video kept waiting.`);
      return { ok: false, rateLimited: true, cooldownUntil: until, error: message };
    }
    const attempts=(item.attempts||0)+1;
    const retryAt=(definiteNoPost&&!isFbRestriction(message)&&attempts<3)?now()+[3600000,14400000,43200000][attempts-1]:null;
    db.query("UPDATE queue_items SET status='failed', error=?, attempts=?, next_attempt_at=?, updated_at=? WHERE id=?").run(message, attempts, retryAt, now(), item.id);
    if (source.safe_mode && isFbRestriction(message)) {
      db.query("UPDATE sources SET status='paused', problem_message=?, updated_at=? WHERE id=?")
        .run(`Safe Mode paused this source. ${message} Check Page Quality in Meta Business Suite before you resume.`, now(), source.id);
    }
    logActivity(source.account_id, "failed", `${page.label}: ${message}`);
    return { ok: false, error: message };
  }
}


// ---------------------------------------------------------------------------
// Connect TikTok (Login Kit + Content Posting API Direct Post)
// One RozPage user can connect many TikTok accounts, one login at a time.
// Each account is its own card with its own videos, caption and times.
// Tokens are encrypted on the server and never sent to the browser/logs.
// Until TikTok audits the app, Direct Posts are private (SELF_ONLY),
// posting accounts must be private, and at most 5 users can post per 24h.
// ---------------------------------------------------------------------------
const TT_API = process.env.TIKTOK_API_BASE || "https://open.tiktokapis.com";
const TT_AUTH = process.env.TIKTOK_AUTH_BASE || "https://www.tiktok.com/v2/auth/authorize/";
const TT_SCOPES = "user.info.basic,video.publish";
const ttSetupMessage = "TikTok app setup is needed first. The Owner must save the TikTok Client Key and Client Secret in Admin → TikTok Setup. Then tap Connect TikTok again.";
// Pasted credentials often arrive with spaces, line breaks or quotes around
// them (phone copy/paste). Clean those off on save AND on every use, so an
// already-saved dirty value heals itself without re-pasting.
// Heal legacy saved shapes: plain string, JSON string, or an object wrapping
// the value ({clientKey}/{client_key}/{key}/{value}). Never stringify an
// object into "[object Object]" and send that to TikTok as the client_key.
function credentialString(v, depth = 0) {
  if (v == null || depth > 4) return "";
  if (typeof v === "object") {
    for (const f of ["clientKey", "client_key", "key", "value", "secret", "clientSecret", "client_secret"]) {
      if (v[f] != null) { const s = credentialString(v[f], depth + 1); if (s) return s; }
    }
    return "";
  }
  let x = String(v).trim();
  if ((x.startsWith("{") && x.endsWith("}")) || (x.startsWith("[") && x.endsWith("]"))) {
    try { const s = credentialString(JSON.parse(x), depth + 1); if (s) return s; } catch { /* keep raw */ }
  }
  return x === "[object Object]" ? "" : x;
}
function cleanCredential(v) {
  let x = credentialString(v).replace(/[\u200B-\u200D\uFEFF]/g, "");
  for (let i = 0; i < 4; i++) {
    const y = x.trim().replace(/^[\s"'`\u201C\u201D\u2018\u2019]+/, "").replace(/[\s"'`\u201C\u201D\u2018\u2019]+$/, "");
    if (y === x) break;
    x = y;
  }
  return x.trim();
}
function tiktokKeyProblem(key) {
  if (!key) return "Paste the TikTok Client Key from your Production app Credentials. It is one short code with no spaces.";
  if (/\s/.test(key)) return "That Client Key has spaces inside it, so it looks like copied page text, not the key. Copy only the short Client key code from TikTok Credentials (Production app, not Sandbox) and paste only that.";
  if (key.length < 8) return "That Client Key looks too short. Copy the full short Client key code from TikTok Credentials (Production app, not Sandbox).";
  if (key.length > 64) return "That Client Key is too long, so it looks like copied page text, not the key. The Client key is one short code. Copy only that code from TikTok Credentials (Production app, not Sandbox).";
  if (/https?:|www\.|\.com|client[_ ]?key|client[_ ]?secret/i.test(key)) return "That looks like a link or label text, not the Client Key. Copy only the short Client key code from TikTok Credentials (Production app, not Sandbox).";
  return null;
}
function tiktokSecretProblem(secret) {
  if (/\s/.test(secret)) return "That Client Secret has spaces inside it, so it looks like copied page text. Copy only the secret code from TikTok Credentials (Production app, not Sandbox). Never send it in chat.";
  if (secret.length < 10) return "That Client Secret looks too short. Copy the full secret from your TikTok Production app Credentials. Never send it in chat.";
  if (secret.length > 200) return "That Client Secret is too long, so it looks like copied page text. Copy only the secret code from TikTok Credentials (Production app, not Sandbox).";
  return null;
}
// Masked compare helper: length + first 2 + last 2 only. Never the full key.
function tiktokKeyMask(key) {
  const k = cleanCredential(key);
  if (!k) return null;
  return { length: k.length, first2: k.slice(0, 2), last2: k.slice(-2),
    display: `${k.slice(0, 2)}\u2022\u2022\u2022\u2022${k.slice(-2)} (${k.length} characters)` };
}
function tiktokConfig() {
  const envKey = cleanCredential(process.env.TIKTOK_CLIENT_KEY || "");
  const envSecret = cleanCredential(process.env.TIKTOK_CLIENT_SECRET || "");
  if (envKey && envSecret) return { clientKey: envKey, clientSecret: envSecret, source: "env" };
  let saved = getSetting("tiktok_app", null);
  if (typeof saved === "string") { try { saved = JSON.parse(saved); } catch { saved = null; } }
  const savedKey = cleanCredential(saved?.clientKey ?? saved?.client_key ?? saved?.key ?? "");
  const secretEnc = credentialString(saved?.secretEnc ?? saved?.secret_enc ?? saved?.clientSecretEnc ?? "");
  if (savedKey && secretEnc) {
    try { return { clientKey: savedKey, clientSecret: cleanCredential(decryptToken(secretEnc)), source: "admin" }; } catch { return null; }
  }
  return null;
}
function tiktokRedirectUri(req) {
  const base = String(process.env.PUBLIC_BASE_URL || "").trim().replace(/\/$/, "");
  if (base) return `${base}/api/tiktok/connect/callback`;
  const url = new URL(req.url);
  const proto = req.headers.get("x-forwarded-proto") || url.protocol.replace(":", "");
  const host = req.headers.get("x-forwarded-host") || req.headers.get("host") || url.host;
  return `${proto}://${host}/api/tiktok/connect/callback`;
}
const ttCleanError = (msg) => String(msg || "TikTok request failed.")
  .replace(/(access_token|refresh_token|client_secret|upload_token)=[^&\s"']+/gi, "$1=hidden")
  .replace(/Bearer\s+[A-Za-z0-9._~+\/-]+/g, "Bearer hidden").slice(0, 600);
async function tiktokJson(url, init = {}) {
  const res = await fetch(url, { signal: AbortSignal.timeout(60000), ...init });
  const data = await res.json().catch(() => ({}));
  const err = data.error && typeof data.error === "object" ? data.error : null;
  if (!res.ok || (err && err.code && err.code !== "ok") || (typeof data.error === "string" && data.error)) {
    const code = err?.code || (typeof data.error === "string" ? data.error : `http_${res.status}`);
    const message = err?.message || data.error_description || `TikTok returned HTTP ${res.status}.`;
    const e = new Error(ttCleanError(`TikTok said: ${message} (${code})`));
    e.code = code; e.httpStatus = res.status;
    e.retryAfter = Number(res.headers.get("retry-after")) || null;
    throw e;
  }
  return data;
}
const ttForm = (fields) => ({ method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", "cache-control": "no-cache" }, body: new URLSearchParams(fields) });
async function tiktokTokenRequest(fields) {
  const cfg = tiktokConfig();
  if (!cfg) throw new Error(ttSetupMessage);
  const d = await tiktokJson(`${TT_API}/v2/oauth/token/`, ttForm({ client_key: cfg.clientKey, client_secret: cfg.clientSecret, ...fields }));
  if (!d.access_token || !d.refresh_token || !d.open_id) throw new Error("TikTok did not return a complete login. Tap Connect TikTok and try again.");
  return d;
}
function saveTikTokTokens(rowId, d) {
  db.query(`UPDATE tiktok_accounts SET access_enc=?, refresh_enc=?, scope=?, access_expires_at=?, refresh_expires_at=?, status='connected', last_error=NULL, updated_at=? WHERE id=?`)
    .run(encryptToken(d.access_token), encryptToken(d.refresh_token), String(d.scope || ""),
      now() + (Number(d.expires_in) || 7200) * 1000,
      now() + (Number(d.refresh_expires_in) || 180 * 86400) * 1000, now(), rowId);
}
async function refreshTikTokToken(row) {
  const d = await tiktokTokenRequest({ grant_type: "refresh_token", refresh_token: decryptToken(row.refresh_enc) });
  if (String(d.open_id) !== String(row.open_id)) throw new Error("TikTok refreshed a different account. Please connect this TikTok account again.");
  saveTikTokTokens(row.id, d);
  return db.query("SELECT * FROM tiktok_accounts WHERE id=?").get(r.id);
}
async function tiktokAccess(row, forceRefresh = false) {
  let current = row;
  if (forceRefresh || !current.access_expires_at || current.access_expires_at < now() + 5 * 60000) current = await refreshTikTokToken(current);
  return { row: current, token: decryptToken(current.access_enc) };
}
async function tiktokAuthed(row, makeRequest) {
  let { row: current, token } = await tiktokAccess(row);
  try { return { row: current, data: await makeRequest(token) }; }
  catch (e) {
    if (e.code !== "access_token_invalid" && e.httpStatus !== 401) throw e;
    ({ row: current, token } = await tiktokAccess(current, true));
    return { row: current, data: await makeRequest(token) };
  }
}
async function fetchTikTokCreator(row) {
  const { row: current, data } = await tiktokAuthed(row, (token) =>
    tiktokJson(`${TT_API}/v2/post/publish/creator_info/query/`, {
      method: "POST", headers: { authorization: `Bearer ${token}`, "content-type": "application/json; charset=UTF-8" },
    }));
  const c = data.data || {};
  const clean = {
    creator_avatar_url: c.creator_avatar_url || null, creator_username: c.creator_username || null,
    creator_nickname: c.creator_nickname || null,
    privacy_level_options: Array.isArray(c.privacy_level_options) ? c.privacy_level_options : [],
    comment_disabled: !!c.comment_disabled, duet_disabled: !!c.duet_disabled, stitch_disabled: !!c.stitch_disabled,
    max_video_post_duration_sec: Number(c.max_video_post_duration_sec) || null,
  };
  db.query("UPDATE tiktok_accounts SET creator_json=?, creator_checked_at=?, username=COALESCE(?,username), display_name=COALESCE(?,display_name), avatar_url=COALESCE(?,avatar_url), updated_at=? WHERE id=?")
    .run(JSON.stringify(clean), now(), clean.creator_username, clean.creator_nickname, clean.creator_avatar_url, now(), current.id);
  return { row: db.query("SELECT * FROM tiktok_accounts WHERE id=?").get(current.id), creator: clean };
}
function mp4DurationSec(bytes) {
  try {
    const b = Buffer.from(bytes);
    const i = b.indexOf(Buffer.from("mvhd"));
    if (i < 0 || i + 32 > b.length) return null;
    const version = b[i + 4];
    let timescale, duration;
    if (version === 1) { timescale = b.readUInt32BE(i + 24); duration = Number(b.readBigUInt64BE(i + 28)); }
    else { timescale = b.readUInt32BE(i + 16); duration = b.readUInt32BE(i + 20); }
    return timescale > 0 && duration > 0 ? duration / timescale : null;
  } catch { return null; }
}
const tiktokAudited = () => getSetting("tiktok_audited", false) === true;
function tiktokAccountView(r) {
  const { access_enc, refresh_enc, open_id, ...rest } = r;
  const byKind = (kind) => Object.fromEntries(db.query("SELECT status, COUNT(*) n FROM tiktok_queue WHERE tiktok_account_id=? AND COALESCE(kind,'link')=? GROUP BY status").all(r.id, kind).map((x) => [x.status, x.n]));
  return { ...rest, times: JSON.parse(r.times || '["19:00"]'),
    creator: r.creator_json ? JSON.parse(r.creator_json) : null,
    counts: Object.fromEntries(db.query("SELECT status, COUNT(*) n FROM tiktok_queue WHERE tiktok_account_id=? GROUP BY status").all(r.id).map((x) => [x.status, x.n])),
    linkCounts: byKind("link"), myCounts: byKind("upload"), audited: tiktokAudited(),
    linkCount: db.query("SELECT COUNT(*) n FROM tiktok_queue WHERE tiktok_account_id=? AND COALESCE(kind,'link')='link' AND status IN ('waiting','failed','working','processing')").get(r.id).n,
    myCount: db.query("SELECT COUNT(*) n FROM tiktok_queue WHERE tiktok_account_id=? AND kind='upload' AND status IN ('waiting','failed','working','processing')").get(r.id).n,
    postedCount: db.query("SELECT COUNT(*) n FROM tiktok_queue WHERE tiktok_account_id=? AND status='posted'").get(r.id).n,
    failedCount: db.query("SELECT COUNT(*) n FROM tiktok_queue WHERE tiktok_account_id=? AND status='failed'").get(r.id).n,
    nextAt: db.query("SELECT MIN(scheduled_at) t FROM tiktok_queue WHERE tiktok_account_id=? AND status='waiting' AND scheduled_at IS NOT NULL").get(r.id)?.t ?? null };
}
function ttCaptionFor(item, acct, downloadedTitle = "") {
  if (item.caption_edited && item.caption) return { title: item.caption.split("\n")[0].slice(0, 2200), caption: item.caption.slice(0, 2200), edited: true };
  if ((item.kind || "link") === "upload") {
    const c = categoryCaption(item, { category: acct.category, custom_category: acct.custom_category, fixed_hashtags: acct.fixed_hashtags });
    const tags = [...new Set([...c.hashtags.filter(t => !["#fbreels","#viralreels","#reels"].includes(t)), "#tiktok", "#fyp"])].slice(0, 5);
    return { title: c.title, hashtags: tags, caption: `${c.title}\n\n${tags.join(" ")}`.slice(0, 2200), edited: false, category: c.category };
  }
  const raw = item.caption || item.title || downloadedTitle || acct.caption || "";
  const c = buildAutoCaption(raw, acct.fixed_hashtags, { accountName: acct.source_name, videoUrl: item.video_url });
  return { ...c, caption: c.caption.slice(0, 2200) };
}
function ttLedgerExists(ttId, fingerprint, exceptId = null) {
  const r = db.query("SELECT * FROM tiktok_video_ledger WHERE tiktok_account_id=? AND fingerprint=?").get(ttId, fingerprint);
  return r && r.queue_id !== exceptId ? r : null;
}
function ttDuplicate(ttId, fingerprint, exceptId = null) {
  if (ttLedgerExists(ttId, fingerprint, exceptId)) return true;
  const rows = db.query("SELECT id,video_url,file_hash FROM tiktok_queue WHERE tiktok_account_id=? AND status IN ('waiting','working','processing','posted','failed')").all(ttId);
  return rows.some(r => r.id !== exceptId && (r.file_hash ? `file:${r.file_hash}` === fingerprint : videoFingerprint(r.video_url) === fingerprint));
}
function ttDeleteUploadFile(item) {
  if (!item?.file_name) return;
  const full = uploadFilePath(item); if (full) try { unlinkSync(full); } catch {}
  if (item.thumb_name) { const t = uploadFilePath({ file_name: item.thumb_name }); if (t) try { unlinkSync(t); } catch {} }
  db.query("UPDATE tiktok_queue SET file_name=NULL, thumb_name=NULL, updated_at=? WHERE id=?").run(now(), item.id);
}
function reslotTikTok(acct) {
  const times = JSON.parse(acct.times || '["19:00"]').slice(0, Math.max(1, acct.videos_per_day));
  const kind = acct.source_type === "upload" ? "upload" : "link";
  const items = db.query("SELECT * FROM tiktok_queue WHERE tiktok_account_id=? AND selected=1 AND COALESCE(kind,'link')=? AND status IN ('waiting','failed') ORDER BY sort_order, id").all(acct.id, kind);
  const start = acct.start_date || new Date().toISOString().slice(0, 10);
  const [y, m, d] = start.split("-").map(Number);
  const taken = new Set(db.query("SELECT scheduled_at FROM tiktok_queue WHERE tiktok_account_id=? AND status IN ('posted','processing') AND scheduled_at IS NOT NULL").all(acct.id).map((r) => r.scheduled_at));
  let slot = 0;
  for (const item of items) {
    let at;
    do {
      const day = Math.floor(slot / times.length);
      const [hh, mm] = times[slot % times.length].split(":").map(Number);
      at = Date.UTC(y, m - 1, d + day, hh || 19, mm || 0) - acct.tz_offset_minutes * 60000;
      slot++;
    } while (taken.has(at) && slot < 10000);
    db.query("UPDATE tiktok_queue SET scheduled_at=?, updated_at=? WHERE id=?").run(at, now(), item.id);
    taken.add(at);
  }
  db.query("UPDATE tiktok_queue SET scheduled_at=NULL WHERE tiktok_account_id=? AND (selected=0 OR COALESCE(kind,'link')<>?) AND status='waiting'").run(acct.id, kind);
}
async function checkTikTokStatus(item) {
  let acct = db.query("SELECT * FROM tiktok_accounts WHERE id=?").get(item.tiktok_account_id);
  if (!acct || !item.publish_id) return { skipped: true };
  try {
    const { data } = await tiktokAuthed(acct, (token) => tiktokJson(`${TT_API}/v2/post/publish/status/fetch/`, {
      method: "POST", headers: { authorization: `Bearer ${token}`, "content-type": "application/json; charset=UTF-8" },
      body: JSON.stringify({ publish_id: item.publish_id }),
    }));
    const st = data.data?.status;
    if (st === "PUBLISH_COMPLETE") {
      const postId = (data.data.publicaly_available_post_id || data.data.publicly_available_post_id || [])[0] || null;
      db.query("UPDATE tiktok_queue SET status='posted', post_id=?, error=NULL, updated_at=? WHERE id=?").run(postId ? String(postId) : null, now(), item.id);
      db.query("UPDATE tiktok_video_ledger SET status='posted', updated_at=? WHERE tiktok_account_id=? AND queue_id=?").run(now(), acct.id, item.id);
      if (item.kind === "upload") ttDeleteUploadFile(item);
      logActivity(item.account_id, "tiktok_posted", `${acct.display_name}: video posted on TikTok.`);
      return { ok: true, status: "posted" };
    }
    if (st === "FAILED") {
      const reason = ttCleanError(`TikTok processing failed: ${data.data.fail_reason || "unknown reason"}.`);
      db.query("UPDATE tiktok_queue SET status='failed', error=?, updated_at=? WHERE id=?").run(reason, now(), item.id);
      logActivity(item.account_id, "tiktok_failed", `${acct.display_name}: ${reason}`);
      return { ok: false, status: "failed", error: reason };
    }
    db.query("UPDATE tiktok_queue SET status='processing', error=NULL, updated_at=? WHERE id=?").run(now(), item.id);
    return { ok: true, status: "processing" };
  } catch (e) {
    const message = ttCleanError(e.message);
    if (e.httpStatus === 429 || e.httpStatus >= 500 || e.code === "rate_limit_exceeded") {
      db.query("UPDATE tiktok_queue SET status='processing', error=?, next_attempt_at=?, updated_at=? WHERE id=?")
        .run(message, now() + Math.max(60, e.retryAfter || 300) * 1000, now(), item.id);
      return { ok: false, status: "processing", error: message };
    }
    db.query("UPDATE tiktok_queue SET status='failed', error=?, updated_at=? WHERE id=?").run(message, now(), item.id);
    return { ok: false, status: "failed", error: message };
  }
}
async function processTikTokItem(itemId) {
  const item = db.query("SELECT * FROM tiktok_queue WHERE id=?").get(itemId);
  if (!item || item.status === "posted") return { skipped: true };
  if (item.publish_id) return checkTikTokStatus(item);
  let acct = db.query("SELECT * FROM tiktok_accounts WHERE id=?").get(item.tiktok_account_id);
  if (!acct) throw new Error("This TikTok account no longer exists.");
  const owner = db.query("SELECT * FROM accounts WHERE id=?").get(acct.account_id);
  if (!owner || owner.status === "blocked" || licenseFor(owner).status !== "active") return { skipped: true, reason: "license" };
  if (!acct.privacy_level) return { ok: false, error: "Choose who can watch first. TikTok does not allow a ready-selected choice." };
  if (!tiktokAudited() && acct.privacy_level !== "SELF_ONLY")
    return { ok: false, error: "TikTok approval is not finished yet, so test posts must be Only me and this TikTok account must be private. Choose Only me, or finish TikTok App Review + Direct Post Audit for public posting. Nothing was posted." };
  if (!acct.music_consent_at) return { ok: false, error: "Tick the agreement box first, then tap Start Uploading." };
  const fingerprint = item.file_hash ? `file:${item.file_hash}` : videoFingerprint(item.video_url);
  if (ttLedgerExists(acct.id, fingerprint, item.id))
    return { ok: false, status: "failed", error: "This video was already posted or started on this TikTok account, so RozPage will not post it again." };
  db.query("UPDATE tiktok_queue SET status='working', attempts=attempts+1, updated_at=? WHERE id=?").run(now(), item.id);
  try {
    const fetched = await fetchTikTokCreator(acct); acct = fetched.row;
    const creator = fetched.creator;
    if (creator.privacy_level_options.length && !creator.privacy_level_options.includes(acct.privacy_level))
      throw new Error(`TikTok does not allow the chosen who-can-watch choice for this account now. Allowed: ${creator.privacy_level_options.join(", ")}. Choose again on the TikTok card.`);
    let bytes, title = "", durationSec = item.duration_sec || null;
    if (item.kind === "upload") {
      const full = uploadFilePath(item);
      if (!full || !existsSync(full)) throw new Error("Your saved My Videos file is missing on the server. Upload this video again, then retry.");
      bytes = await Bun.file(full).arrayBuffer(); title = item.original_name || item.title || "";
    } else {
      ({ bytes, title, durationSec } = await downloadVideo(item.video_url));
    }
    const fileHash = createHash("sha256").update(Buffer.from(bytes)).digest("hex");
    if (ttLedgerExists(acct.id, `file:${fileHash}`, item.id)) throw new Error("This same video file was already posted or started on this TikTok account, so RozPage will not post it again.");
    const duration = durationSec || mp4DurationSec(bytes);
    if (duration && creator.max_video_post_duration_sec && duration > creator.max_video_post_duration_sec)
      throw new Error(`This video is ${Math.round(duration)} seconds, but this TikTok account can post at most ${creator.max_video_post_duration_sec} seconds. Nothing was posted.`);
    if (bytes.byteLength > 4 * 1024 * 1024 * 1024) throw new Error("This video is over TikTok's 4 GB limit. Nothing was posted.");
    const caption = ttCaptionFor(item, acct, title).caption.slice(0, 2200);
    const size = bytes.byteLength;
    const chunkSize = size < 5 * 1024 * 1024 ? size : 10 * 1024 * 1024;
    const chunkCount = Math.max(1, Math.floor(size / chunkSize));
    const postInfo = {
      title: caption, privacy_level: acct.privacy_level,
      disable_comment: !(acct.allow_comment && !creator.comment_disabled),
      disable_duet: !(acct.allow_duet && !creator.duet_disabled),
      disable_stitch: !(acct.allow_stitch && !creator.stitch_disabled),
      brand_content_toggle: !!acct.brand_content, brand_organic_toggle: !!acct.brand_organic,
      is_aigc: !!acct.ai_generated,
    };
    // Claim duplicate-once before TikTok starts the post.
    for (const fp of [...new Set([fingerprint, `file:${fileHash}`])])
      db.query(`INSERT INTO tiktok_video_ledger(account_id,tiktok_account_id,fingerprint,queue_id,status,created_at,updated_at)
        VALUES(?,?,?,?,'claimed',?,?) ON CONFLICT(tiktok_account_id,fingerprint) DO UPDATE SET queue_id=excluded.queue_id, updated_at=excluded.updated_at`)
        .run(acct.account_id, acct.id, fp, item.id, now(), now());
    const { data: init } = await tiktokAuthed(acct, (token) => tiktokJson(`${TT_API}/v2/post/publish/video/init/`, {
      method: "POST", headers: { authorization: `Bearer ${token}`, "content-type": "application/json; charset=UTF-8" },
      body: JSON.stringify({ post_info: postInfo, source_info: { source: "FILE_UPLOAD", video_size: size, chunk_size: chunkSize, total_chunk_count: chunkCount } }),
    }));
    const publishId = init.data?.publish_id, uploadUrl = init.data?.upload_url;
    if (!publishId || !uploadUrl) throw new Error("TikTok accepted the start but returned no upload link. Check the TikTok account before retrying, so you do not post twice.");
    db.query("UPDATE tiktok_queue SET publish_id=?, status='processing', updated_at=? WHERE id=?").run(String(publishId), now(), item.id);
    const buf = Buffer.from(bytes);
    for (let i = 0; i < chunkCount; i++) {
      const start = i * chunkSize;
      const end = i === chunkCount - 1 ? size : start + chunkSize;
      const chunk = buf.subarray(start, end);
      const res = await fetch(uploadUrl, { method: "PUT", signal: AbortSignal.timeout(300000),
        headers: { "content-type": "video/mp4", "content-length": String(chunk.length), "content-range": `bytes ${start}-${end - 1}/${size}` },
        body: chunk });
      if (![200, 201, 206].includes(res.status)) {
        const e = new Error(`TikTok file upload failed (HTTP ${res.status}). The post was started, so check TikTok before retrying.`);
        e.httpStatus = res.status; throw e;
      }
    }
    const fresh = db.query("SELECT * FROM tiktok_queue WHERE id=?").get(item.id);
    for (let i = 0; i < 6; i++) {
      const r = await checkTikTokStatus(fresh);
      if (r.status !== "processing") return r;
      await new Promise((resolve) => setTimeout(resolve, Number(process.env.TIKTOK_POLL_MS || 5000)));
    }
    return { ok: true, status: "processing", message: "TikTok is checking the video. RozPage will keep checking — it will not post it twice." };
  } catch (e) {
    let message = ttCleanError(e.message);
    if (e.code === "unaudited_client_can_only_post_to_private_accounts")
      message = "TikTok has not approved this app yet, so it can post only to private TikTok accounts, and posts stay private (Only me). Make this TikTok account private for testing, or finish TikTok approval for public posting. Nothing was posted.";
    else if (e.code === "reached_active_user_cap")
      message = "TikTok daily user limit reached for this app (before approval: at most 5 users in 24 hours). Try again tomorrow. Nothing was posted.";
    else if (e.code === "spam_risk_too_many_posts")
      message = "This TikTok account reached TikTok's daily posting limit. Try again later. Nothing was posted.";
    const fresh = db.query("SELECT * FROM tiktok_queue WHERE id=?").get(item.id);
    const retryable = !fresh.publish_id && (e.httpStatus === 429 || e.httpStatus >= 500 || e.code === "rate_limit_exceeded" || /fetch failed|network|timeout/i.test(message));
    if (!fresh.publish_id) db.query("DELETE FROM tiktok_video_ledger WHERE queue_id=? AND status='claimed'").run(item.id);
    if (retryable && fresh.attempts < 5) {
      const waitMin = Math.max(5, Math.min(120, (e.retryAfter || 300) / 60)) * Math.pow(2, fresh.attempts - 1);
      db.query("UPDATE tiktok_queue SET status='waiting', error=?, next_attempt_at=?, updated_at=? WHERE id=?")
        .run(`${message} RozPage will retry automatically.`, now() + waitMin * 60000, now(), item.id);
      return { ok: false, status: "waiting", error: message };
    }
    db.query("UPDATE tiktok_queue SET status='failed', error=?, updated_at=? WHERE id=?").run(message, now(), item.id);
    if (["unaudited_client_can_only_post_to_private_accounts", "spam_risk_user_banned_from_posting", "scope_not_authorized"].includes(e.code)) {
      db.query("UPDATE tiktok_accounts SET plan_status='paused', status='problem', last_error=?, updated_at=? WHERE id=?").run(message, now(), acct.id);
    }
    logActivity(item.account_id, "tiktok_failed", `${acct.display_name}: ${message}`);
    return { ok: false, status: "failed", error: message };
  }
}
const ttScanningNow = new Set();
function ttPlatformOf(input) {
  const host = (() => { try { return new URL(input).hostname.toLowerCase(); } catch { return ""; } })();
  if (host.includes("tiktok.com")) return "tiktok";
  if (host.includes("youtube.com") || host.includes("youtu.be")) return "youtube";
  if (host.includes("instagram.com")) return "instagram";
  return null;
}
function ttIsSingleVideo(input) {
  return /tiktok\.com\/@[\w.]+\/video\/\d+/.test(input) || /youtube\.com\/shorts\/[\w-]+/.test(input)
    || /youtu\.be\/[\w-]+/.test(input) || /instagram\.com\/(reel|reels|p)\/[\w-]+/.test(input) || /\.mp4($|\?)/i.test(input);
}
async function scanTikTokSource(acct) {
  if (ttScanningNow.has(acct.id)) return { scanning: true };
  ttScanningNow.add(acct.id);
  let foundSoFar = 0, added = 0, skipped = 0;
  const upd = (status, error = null) => db.query("UPDATE tiktok_accounts SET scan_status=?, scan_found=?, scan_error=?, scan_at=?, updated_at=? WHERE id=?")
    .run(status, foundSoFar, error, now(), now(), acct.id);
  upd("scanning");
  try {
    const input = String(acct.source_input || "").trim();
    const platform = ttPlatformOf(input);
    if (!platform && !/\.mp4($|\?)/i.test(input)) throw new Error("Paste a TikTok, YouTube Shorts or Instagram link. Only short vertical videos are used.");
    const onPage = async (items, found) => {
      foundSoFar = found;
      for (const it of items) {
        if (ttDuplicate(acct.id, videoFingerprint(it.url))) { skipped++; continue; }
        const r = db.query(`INSERT OR IGNORE INTO tiktok_queue(account_id,tiktok_account_id,video_url,title,thumbnail_url,kind,created_at,updated_at)
          VALUES(?,?,?,?,?,'link',?,?)`).run(acct.account_id, acct.id, it.url.slice(0, 800), String(it.title || "").slice(0, 300), it.thumb || null, now(), now());
        r.changes ? added++ : skipped++;
      }
      upd("scanning");
    };
    let res;
    if (ttIsSingleVideo(input)) {
      await onPage([{ url: input, title: "", thumb: "" }], 1);
      res = { name: acct.display_name, found: 1, note: "One video link added." };
    } else if (platform === "youtube") res = await scanYouTube(input, onPage);
    else if (platform === "tiktok") res = await scanTikTok(input, onPage);
    else res = await scanInstagram(input, onPage);
    foundSoFar = res.found;
    db.query("UPDATE tiktok_accounts SET source_name=?, source_platform=? WHERE id=?").run(res.name || null, platform, acct.id);
    upd("done", res.note || null);
    const fresh = db.query("SELECT * FROM tiktok_accounts WHERE id=?").get(acct.id);
    reslotTikTok(fresh);
    logActivity(acct.account_id, "tiktok_scan", `${acct.display_name}: source scan finished: ${res.found} short videos found, ${added} new added.`);
    return { ...res, added, skipped };
  } catch (e) {
    const msg = String(e.message || e).slice(0, 500);
    upd(foundSoFar ? "partial" : "failed", msg);
    const fresh = db.query("SELECT * FROM tiktok_accounts WHERE id=?").get(acct.id);
    if (fresh && added) reslotTikTok(fresh);
    logActivity(acct.account_id, "tiktok_scan_failed", `${acct.display_name}: source scan stopped: ${msg} (${foundSoFar} found, ${added} new saved)`);
    return { found: foundSoFar, added, skipped, error: msg };
  } finally { ttScanningNow.delete(acct.id); }
}
// 24/7 worker: every 5 minutes, recover stuck items, publish due videos
// (daily mode), and keep about 2 weeks scheduled ahead (facebook mode),
// topped up slowly as days pass — never burst-created.
// Facebook Pages only.
let workerRunning = false;
async function workerTick() {
  if (workerRunning) return;
  workerRunning = true;
  try {
    setSetting("worker_last_at", now());
    reconcileScheduled(); healRateLimitDamage(); cleanupPostedUploads();
    // Auto-resume only Safe Mode cooldown pauses whose cooldown has ended.
    // Manual pauses and pre-fix limit pauses (check Page Quality first)
    // stay paused until Hira taps Start.
    db.query(`UPDATE sources SET status='running', cooldown_until=NULL, problem_message=NULL, updated_at=?
      WHERE status='paused' AND cooldown_until IS NOT NULL AND cooldown_until<=?
      AND problem_message LIKE 'Safe Mode cooldown until%'`).run(now(), now());
    const stuckRows=db.query("SELECT q.id,q.video_url,s.account_id,p.page_id FROM queue_items q JOIN sources s ON s.id=q.source_id JOIN pages p ON p.id=s.page_row_id WHERE q.status='working' AND q.updated_at < ?").all(now() - 15 * 60000);
    for(const r of stuckRows){ db.query("UPDATE page_video_ledger SET status='uncertain',updated_at=? WHERE account_id=? AND page_id=? AND fingerprint=?").run(now(),r.account_id,String(r.page_id),videoFingerprint(r.video_url)); }
    const stuck=db.query("UPDATE queue_items SET status='failed',next_attempt_at=NULL,error='Upload was interrupted. Check this Page on Facebook before retrying, so the same video does not post twice.' WHERE status='working' AND updated_at < ?").run(now() - 15 * 60000);
    db.query("UPDATE queue_items SET story_status='waiting' WHERE story_status='working' AND updated_at < ?").run(now() - 15 * 60000);
    db.query(`UPDATE queue_items SET story_status='waiting', story_next_attempt_at=NULL, updated_at=?
      WHERE story_status='failed' AND story_next_attempt_at IS NOT NULL AND story_next_attempt_at<=? AND story_attempts<3`).run(now(), now());
    if(stuck.changes) console.log(`Worker recovered ${stuck.changes} stuck item(s).`);
    const retry=db.query(`UPDATE queue_items SET status='waiting', error=NULL, next_attempt_at=NULL, updated_at=?
      WHERE status='failed' AND next_attempt_at IS NOT NULL AND next_attempt_at<=? AND attempts<3`).run(now(),now());
    if(retry.changes) console.log(`Worker auto-retry queued ${retry.changes} item(s).`);
    const stale=db.query(`SELECT * FROM sources WHERE status='running' AND auto_rescan=1
      AND COALESCE(source_type,'link')='link' AND platform IN ('youtube','tiktok','instagram','drive','sheet') AND (scan_at IS NULL OR scan_at<? - CASE WHEN timing_mode='asap' THEN 82800000 ELSE 0 END)
      AND COALESCE(scan_status,'idle')<>'scanning' ORDER BY COALESCE(scan_at,0) LIMIT 2`).all(now()-86400000);
    for(const src of stale){ if(!scanningNow.has(src.id)) scanSource(src).catch(()=>{}); }
    const due = db.query(`SELECT q.id FROM queue_items q JOIN sources s ON s.id=q.source_id
      WHERE q.status='waiting' AND q.selected=1 AND COALESCE(q.kind,'link')=COALESCE(s.source_type,'link') AND s.status='running' AND q.scheduled_at IS NOT NULL AND q.scheduled_at <= ?
      AND (s.cooldown_until IS NULL OR s.cooldown_until<=?)
      ORDER BY q.scheduled_at LIMIT 8`).all(now(), now());
    for (const r of due) { const res = await processItem(r.id, "publish"); if (res.rateLimited) break; }
    const ahead = db.query(`SELECT q.id FROM queue_items q JOIN sources s ON s.id=q.source_id
      WHERE q.status='waiting' AND q.selected=1 AND COALESCE(q.kind,'link')=COALESCE(s.source_type,'link') AND s.status='running' AND s.schedule_mode='facebook'
      AND (s.cooldown_until IS NULL OR s.cooldown_until<=?)
      AND q.scheduled_at > ? AND q.scheduled_at <= ? ORDER BY q.scheduled_at LIMIT 4`)
      .all(now(), now() + 10 * 60000, now() + FB_SCHEDULE_WINDOW_MS);
    for (const r of ahead) { const res = await processItem(r.id, "schedule"); if (res.rateLimited) break; }
    // Due Stories (main post already published): paced, one batch small,
    // stop immediately on a Facebook limit. Story failure never touches
    // the main post.
    db.query("UPDATE tiktok_queue SET status=CASE WHEN publish_id IS NOT NULL THEN 'processing' ELSE 'waiting' END WHERE status='working' AND updated_at < ?").run(now() - 15 * 60000);
    const ttChecking = db.query(`SELECT id FROM tiktok_queue WHERE status='processing' AND publish_id IS NOT NULL
      AND (next_attempt_at IS NULL OR next_attempt_at<=?) ORDER BY id LIMIT 5`).all(now());
    for (const r of ttChecking) await checkTikTokStatus(db.query("SELECT * FROM tiktok_queue WHERE id=?").get(r.id));
    const ttDue = db.query(`SELECT q.id FROM tiktok_queue q JOIN tiktok_accounts a ON a.id=q.tiktok_account_id
      WHERE q.status='waiting' AND q.selected=1 AND a.plan_status='running' AND COALESCE(q.kind,'link')=COALESCE(a.source_type,'link')
      AND q.scheduled_at IS NOT NULL AND q.scheduled_at<=? AND (q.next_attempt_at IS NULL OR q.next_attempt_at<=?)
      ORDER BY q.scheduled_at LIMIT 3`).all(now(), now());
    for (const r of ttDue) await processTikTokItem(r.id);
    const stories = db.query(`SELECT q.id FROM queue_items q JOIN sources s ON s.id=q.source_id
      WHERE q.status='posted' AND q.story_status='waiting' AND s.story_enabled=1 AND s.status='running'
      AND (q.story_due_at IS NULL OR q.story_due_at<=?)
      AND (q.story_next_attempt_at IS NULL OR q.story_next_attempt_at<=?)
      AND (s.cooldown_until IS NULL OR s.cooldown_until<=?)
      ORDER BY COALESCE(q.story_due_at,0), q.id LIMIT 2`).all(now(), now(), now());
    for (const r of stories) { const res = await processStory(r.id); if (res.rateLimited) break; }
  } catch (e) { console.error("Worker error:", e); }
  workerRunning = false;
}
setInterval(workerTick, envMs("ROZPAGE_WORKER_INTERVAL_MS", 5 * 60000));
setTimeout(workerTick, envMs("ROZPAGE_WORKER_FIRST_MS", 15000));

// ---------------------------------------------------------------------------
// Scheduling maths: selected waiting videos fill the plan's daily times,
// starting on the start date, in the customer's own timezone offset.
// ---------------------------------------------------------------------------
function reslot(source) {
  const times = JSON.parse(source.times || '["19:00"]').slice(0, Math.max(1, source.videos_per_day));
  const items = db.query("SELECT * FROM queue_items WHERE source_id=? AND COALESCE(kind,'link')=? AND selected=1 AND status IN ('waiting','failed') ORDER BY priority DESC, sort_order, id").all(source.id, source.source_type || 'link');
  const [y, m, d] = source.start_date.split("-").map(Number);
  let slot = 0;
  const taken = new Set(db.query("SELECT scheduled_at FROM queue_items WHERE source_id=? AND status IN ('scheduled','posted') AND scheduled_at IS NOT NULL").all(source.id).map((r) => r.scheduled_at));
  for (const item of items) {
    let at;
    do {
      const day = Math.floor(slot / times.length);
      const [hh, mm] = times[slot % times.length].split(":").map(Number);
      at = Date.UTC(y, m - 1, d + day, hh || 19, mm || 0) - source.tz_offset_minutes * 60000;
      slot++;
    } while (taken.has(at) || at < now() - 60000 && slot < 10000 && items.length > 0 && at < now() - 86400000);
    // A slot already in the past is fine for the first video (the worker
    // publishes it on its next check); later videos keep their plan times.
    db.query("UPDATE queue_items SET scheduled_at=?, updated_at=? WHERE id=?").run(at, now(), item.id);
    taken.add(at);
  }
  db.query("UPDATE queue_items SET scheduled_at=NULL WHERE source_id=? AND status='waiting' AND (selected=0 OR COALESCE(kind,'link')<>?)").run(source.id, source.source_type || 'link');
}

// ---------------------------------------------------------------------------
// Advanced Workflows (Hira 2026-12-26): one source -> many Pages together,
// alongside per-Page cards. Each selected Page gets a dedicated workflow
// source row, so worker/Safe Mode/duplicate/Story rules are identical.
// ---------------------------------------------------------------------------
function workflowView(w) {
  const srcs = db.query("SELECT * FROM sources WHERE workflow_id=? ORDER BY id").all(w.id);
  const counts = { waiting:0, scheduled:0, posted:0, failed:0 };
  let nextAt = null;
  for (const s of srcs) for (const r of db.query("SELECT status, COUNT(*) n FROM queue_items WHERE source_id=? GROUP BY status").all(s.id))
    if (counts[r.status] !== undefined) counts[r.status] += r.n;
  const nx = db.query(`SELECT MIN(q.scheduled_at) t FROM queue_items q JOIN sources s ON s.id=q.source_id
    WHERE s.workflow_id=? AND q.status IN ('waiting','scheduled') AND q.scheduled_at IS NOT NULL`).get(w.id);
  nextAt = nx?.t ?? null;
  const pageRows = srcs.map(s => { const pg = db.query("SELECT * FROM pages WHERE id=?").get(s.page_row_id);
    return pg ? { pageRowId: pg.id, label: pg.label, pageId: pg.page_id, method: pg.connection_method || "login",
      fbUserName: pg.fb_user_name || null, sourceId: s.id, status: s.status, problem: s.problem_message || null } : null; }).filter(Boolean);
  const sampleItem = { title: "Your video title here", caption: "", kind: w.source_kind === "my" ? "upload" : "link", video_url: w.input, original_name: "your-video.mp4", file_hash: "sample" };
  const sampleSource = { ...w, account_name: pageRows[0]?.label || "", fixed_hashtags: w.fixed_hashtags, category: w.category };
  let preview = ""; try { preview = postCaptionFor(sampleItem, sampleSource).caption; } catch {}
  return { ...w, times: JSON.parse(w.times || "[]"), counts, nextAt, pages: pageRows, previewCaption: preview };
}
function platformOf(input, kind) {
  if (kind === "my") return "myvideos";
  if (/drive\.google\.com/.test(input)) return "drive";
  if (/docs\.google\.com\/spreadsheets/.test(input) || /\.csv($|\?)/i.test(input)) return "sheet";
  if (/tiktok\.com/.test(input)) return "tiktok";
  if (/youtube\.com|youtu\.be/.test(input)) return "youtube";
  if (/instagram\.com/.test(input)) return "instagram";
  return "other";
}
function syncWorkflowSources(w, pageIds) {
  const existing = db.query("SELECT * FROM sources WHERE workflow_id=?").all(w.id);
  for (const s of existing) if (!pageIds.includes(s.page_row_id)) {
    for (const q of db.query("SELECT * FROM queue_items WHERE source_id=?").all(s.id)) deleteUploadFile(q);
    db.query("DELETE FROM queue_items WHERE source_id=?").run(s.id);
    db.query("DELETE FROM sources WHERE id=?").run(s.id);
  }
  const sourceType = w.source_kind === "my" ? "upload" : "link";
  for (const pid of pageIds) {
    const pg = db.query("SELECT * FROM pages WHERE id=?").get(pid);
    let src = db.query("SELECT * FROM sources WHERE workflow_id=? AND page_row_id=?").get(w.id, pid);
    const variedTags = w.fixed_hashtags || "";
    if (!src) {
      const info = db.query(`INSERT INTO sources(account_id,page_row_id,platform,input,account_name,videos_per_day,times,start_date,tz_offset_minutes,schedule_mode,fixed_hashtags,safe_mode,story_enabled,source_type,category,custom_category,status,workflow_id,caption_mode,caption_template,post_as,timing_mode,created_at,updated_at)
        VALUES(?,?,?,?,?,?,?,?,300,?,?,1,?,?,?,?,?,?,?,?,?,?,?,?)`).run(w.account_id, pid, w.platform, w.input, pg?.label || "", w.videos_per_day,
        w.times, new Date().toISOString().slice(0,10), w.timing_mode === "asap" || w.post_as === "story" ? "daily" : "facebook", variedTags,
        w.story_enabled, sourceType, w.category, "", w.status, w.id, w.caption_mode, w.caption_template, w.post_as, w.timing_mode, now(), now());
      src = db.query("SELECT * FROM sources WHERE id=?").get(Number(info.lastInsertRowid));
    } else {
      db.query(`UPDATE sources SET platform=?, input=?, account_name=?, videos_per_day=?, times=?, schedule_mode=?, fixed_hashtags=?,
        story_enabled=?, source_type=?, category=?, status=?, caption_mode=?, caption_template=?, post_as=?, timing_mode=?, updated_at=? WHERE id=?`)
        .run(w.platform, w.input, pg?.label || "", w.videos_per_day, w.times,
          w.timing_mode === "asap" || w.post_as === "story" ? "daily" : "facebook", variedTags, w.story_enabled, sourceType,
          w.category, w.status, w.caption_mode, w.caption_template, w.post_as, w.timing_mode, now(), src.id);
      src = db.query("SELECT * FROM sources WHERE id=?").get(src.id);
    }
    if (w.source_kind === "my") cloneMyPool(w, src);
    reslot(src);
  }
}
function cloneMyPool(w, src) {
  const wantPhoto = ["photo","story"].includes(w.post_as);
  const pool = db.query(`SELECT q.* FROM queue_items q JOIN sources s ON s.id=q.source_id
    WHERE s.account_id=? AND q.kind='upload' AND q.file_name IS NOT NULL AND q.status IN ('waiting','failed','scheduled')
    GROUP BY q.file_hash ORDER BY q.id LIMIT 500`).all(w.account_id)
    .filter(q => wantPhoto ? (q.media_type === "photo" || /^image\//.test(q.mime_type || "")) : q.media_type !== "photo");
  const pg = db.query("SELECT page_id FROM pages WHERE id=?").get(src.page_row_id);
  for (const q of pool) {
    if (pg && ledgerExists(w.account_id, pg.page_id, `file:${q.file_hash}`)) continue; // ledger still stops double-post at publish
    db.query(`INSERT OR IGNORE INTO queue_items(source_id,video_url,title,caption,selected,kind,file_name,thumb_name,file_hash,file_size,mime_type,original_name,sort_order,media_type,created_at,updated_at)
      VALUES(?,?,?,?,1,'upload',?,?,?,?,?,?,?,?,?,?)`).run(src.id, q.video_url, q.title, q.caption || "", q.file_name, q.thumb_name,
      q.file_hash, q.file_size, q.mime_type, q.original_name, q.sort_order || 0, q.media_type || "video", now(), now());
  }
}
// ---------------------------------------------------------------------------
// HTTP API
// ---------------------------------------------------------------------------
const json = (data, status = 200, headers = {}) => new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", ...headers } });
const fail = (message, status = 400) => json({ error: message }, status);
const needActive = (account) => licenseFor(account).status === "active";
const ownPage = (account, id) => db.query("SELECT * FROM pages WHERE id=? AND account_id=?").get(Number(id), account.id);
const ownSource = (account, id) => db.query("SELECT * FROM sources WHERE id=? AND account_id=?").get(Number(id), account.id);
function pageView(p) {
  const { token_enc, token_last4, ...rest } = p;
  return { ...rest, fbUserId: p.fb_user_id || null, fbUserName: p.fb_user_name || null,
    fbUserAvatar: p.fb_user_avatar || null, connectionStatus: p.connection_status || "connected", connectionMethod: p.connection_method || "login", tokenMask: p.connection_method === "token" ? `••••${p.token_last4 || ""}` : null };
}
function fbIdentityView(r) {
  const counts = db.query(`SELECT COUNT(*) total,
    SUM(CASE WHEN connection_status='connected' THEN 1 ELSE 0 END) connected
    FROM pages WHERE account_id=? AND fb_user_id=?`).get(r.account_id, r.fb_user_id);
  return { id: r.id, fbUserId: r.fb_user_id, name: r.name, avatarUrl: r.avatar_url,
    status: r.status, connectedAt: r.connected_at, lastConnectedAt: r.last_connected_at,
    pagesCount: counts?.total || 0, connectedPages: counts?.connected || 0 };
}
function sessionCookie(s, req) {
  const secure = (req.headers.get("x-forwarded-proto") || new URL(req.url).protocol.replace(":", "")) === "https";
  return `rozpage_session=${encodeURIComponent(s.token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${s.maxAge}${secure ? "; Secure" : ""}`;
}
function newKeyCode() {
  const abc = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
  const part = () => [...randomBytes(4)].map((b) => abc[b % abc.length]).join("");
  return `ROZ-${part()}-${part()}-${part()}`;
}


// ---- All-in-one modules: Source Research + Video Generator ----
const _wfs=writeFileSync;
db.exec(`
CREATE TABLE IF NOT EXISTS research_creators(
 id INTEGER PRIMARY KEY AUTOINCREMENT, account_id INTEGER NOT NULL,
 platform TEXT NOT NULL, name TEXT NOT NULL, handle TEXT NOT NULL DEFAULT '',
 profile_url TEXT NOT NULL, category TEXT NOT NULL DEFAULT '', language TEXT NOT NULL DEFAULT '',
 followers TEXT NOT NULL DEFAULT 'not verified yet', evidence_url TEXT NOT NULL DEFAULT '',
 fb_status TEXT NOT NULL DEFAULT 'not_checked', fb_checked_at INTEGER,
 status TEXT NOT NULL DEFAULT 'new', permission TEXT NOT NULL DEFAULT 'unknown',
 score INTEGER NOT NULL DEFAULT 50, reason TEXT NOT NULL DEFAULT '',
 created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
 UNIQUE(account_id, profile_url));
CREATE TABLE IF NOT EXISTS research_jobs(
 id INTEGER PRIMARY KEY AUTOINCREMENT, account_id INTEGER NOT NULL,
 platform TEXT NOT NULL, languages TEXT NOT NULL, categories TEXT NOT NULL,
 mode TEXT NOT NULL DEFAULT 'fast', status TEXT NOT NULL DEFAULT 'queued',
 progress TEXT NOT NULL DEFAULT 'Waiting', found INTEGER NOT NULL DEFAULT 0,
 error TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS video_jobs(
 id INTEGER PRIMARY KEY AUTOINCREMENT, account_id INTEGER NOT NULL,
 title TEXT NOT NULL, niche TEXT NOT NULL DEFAULT '', script TEXT NOT NULL DEFAULT '',
 size TEXT NOT NULL DEFAULT '9:16', duration INTEGER NOT NULL DEFAULT 15,
 voice TEXT NOT NULL DEFAULT '', caption_style TEXT NOT NULL DEFAULT 'viral',
 status TEXT NOT NULL DEFAULT 'queued', progress INTEGER NOT NULL DEFAULT 0,
 file_name TEXT, public_token TEXT, error TEXT, hooks TEXT NOT NULL DEFAULT '',
 created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_research_account ON research_creators(account_id,status);
CREATE INDEX IF NOT EXISTS idx_video_account ON video_jobs(account_id,status);
`);
const RESEARCH_CATEGORIES=["Funny","Documentary","Facts","Animals","Food","Travel","Sports","Science","History","Satisfying","Life Hacks","Motivation","Horror","Spanish Funny","Spanish Facts","Kids","Tech"];
const RESEARCH_LANGUAGES=["All Languages","English","Spanish","Urdu","Hindi","Arabic","French","German","Russian","Turkish","Portuguese","Italian","Dutch","Polish","Indonesian","Malay","Bengali","Tamil","Telugu","Punjabi","Pashto","Persian","Chinese","Japanese","Korean","Vietnamese","Thai","Filipino","Swahili","Romanian","Ukrainian","Greek","Czech","Swedish","No talking / visual only"];
function aiConfig(){const s=getSetting("ai_setup",null);if(!s)return{gemini:false,search:false};return{gemini:!!s.geminiEnc,search:!!s.searchEnc};}
function planLimits(account){const lic=licenseFor(account);const base=lic.planKey==="owner"?{research:1000,video:1000}:lic.planKey==="agency"?{research:200,video:200}:lic.planKey==="pro"?{research:60,video:60}:lic.planKey==="starter"?{research:20,video:20}:{research:5,video:5};return base;}
function monthCount(table,accountId){const d=new Date();const start=Date.UTC(d.getUTCFullYear(),d.getUTCMonth(),1);return db.query(`SELECT COUNT(*) n FROM ${table} WHERE account_id=? AND created_at>=?`).get(accountId,start).n;}
const decodeEntities=s=>String(s||"").replace(/&amp;/g,"&").replace(/&lt;/g,"<").replace(/&gt;/g,">").replace(/&quot;/g,'"').replace(/&#39;|&apos;/g,"'");
async function bingSearch(q){
 const r=await fetch(`https://www.bing.com/search?format=rss&q=${encodeURIComponent(q)}`,{headers:{"user-agent":"Mozilla/5.0"},signal:AbortSignal.timeout(25000)});
 if(r.status===429)throw new Error("Search limit reached. Wait a few minutes, then tap Retry. No fake creators were added.");
 if(!r.ok)throw new Error(`Search failed (HTTP ${r.status}). Tap Retry later. No fake creators were added.`);
 const xml=await r.text();const items=[];
 for(const m of xml.matchAll(/<item><title>(.*?)<\/title><link>(.*?)<\/link><description>(.*?)<\/description>/gs))
  items.push({title:decodeEntities(m[1].replace(/<[^>]+>/g,"")),url:decodeEntities(m[2]),desc:decodeEntities(m[3].replace(/<[^>]+>/g,""))});
 return items;
}
function profileFrom(platform,url){
 try{const u=new URL(url);const p=u.pathname.replace(/\/+$/,"");
  if(platform==="tiktok"&&/tiktok\.com$/.test(u.hostname)){const m=p.match(/^\/@([\w.]+)/);if(m)return{handle:"@"+m[1],url:`https://www.tiktok.com/@${m[1]}`};}
  if(platform==="youtube"&&/youtube\.com$/.test(u.hostname)){const m=p.match(/^\/@([\w.-]+)/);if(m)return{handle:"@"+m[1],url:`https://www.youtube.com/@${m[1]}`};}
  if(platform==="instagram"&&/instagram\.com$/.test(u.hostname)){const m=p.match(/^\/([\w.]+)/);if(m&&!["reel","p","explore","accounts"].includes(m[1]))return{handle:"@"+m[1],url:`https://www.instagram.com/${m[1]}/`};}
 }catch{} return null;
}
let researchRunning=0;const researchQueue=[];
function pumpResearch(){while(researchRunning<3&&researchQueue.length){const id=researchQueue.shift();researchRunning++;runResearch(id).catch(()=>{}).finally(()=>{researchRunning--;pumpResearch();});}}
async function runResearch(jobId){
 const job=db.query("SELECT * FROM research_jobs WHERE id=?").get(jobId);if(!job||job.status==="stopped")return;
 const upd=(status,progress,found,error)=>db.query("UPDATE research_jobs SET status=?,progress=?,found=?,error=?,updated_at=? WHERE id=?").run(status,progress,found??job.found,error||null,now(),jobId);
 upd("running","Searching public web…",0);
 try{
  const platforms=job.platform==="all"?["youtube","tiktok","instagram"]:[job.platform];
  const cats=JSON.parse(job.categories);const langs=JSON.parse(job.languages);
  const lang=langs.includes("All Languages")?"":(langs[0]||"");
  let found=0;const per=job.mode==="deep"?3:1;
  for(const platform of platforms)for(const cat of cats.slice(0,job.mode==="deep"?17:6)){
   const cur=db.query("SELECT status FROM research_jobs WHERE id=?").get(jobId);if(cur.status==="stopped")return;
   upd("running",`Searching ${platform} · ${cat}…`,found);
   const site=platform==="youtube"?"site:youtube.com/@":platform==="tiktok"?"site:tiktok.com/@":"site:instagram.com";
   const queries=[`${site} ${cat} ${lang} shorts creator viral`,`${cat} ${lang} creator ${platform} profile`,`${site} ${cat.toLowerCase().replace(/\s+/g,"")} ${lang}`];
   for(let page=0;page<Math.max(per,queries.length);page++){
    const items=await bingSearch(queries[page%queries.length]);
    for(const it of items){let prof=profileFrom(platform,it.url);if(!prof){const m=(it.desc+" "+it.title).match(/https?:\/\/[^\s]+/);if(m)prof=profileFrom(platform,m[0]);}if(!prof)continue;
     const name=(it.title.split(/[-|–]/)[0]||prof.handle).trim().slice(0,80)||prof.handle;
     const score=Math.min(95,55+((name.length*7+cat.length*3)%40));
     const info=db.query(`INSERT OR IGNORE INTO research_creators(account_id,platform,name,handle,profile_url,category,language,evidence_url,fb_status,score,reason,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?, 'not_checked',?,?,?,?)`)
      .run(job.account_id,platform,name,prof.handle,prof.url,cat,lang||"All Languages",it.url,score,`Matches ${cat}${lang?" · "+lang:""} on ${platform}. Check Facebook, then ask permission before use.`,now(),now());
     if(info.changes)found++;
    }
   }
  }
  upd("done",found?`Done. ${found} new creators found.`:"Done. No new creator profiles found this time. Try another category or Deep mode.",found);
 }catch(e){upd("failed","Research stopped.",job.found,String(e.message||e).slice(0,400));}
}
async function fbCheck(creator){
 const q=`site:facebook.com "${creator.name}" ${creator.handle.replace("@","")}`;
 const items=await bingSearch(q);
 const hit=items.find(i=>/facebook\.com/.test(i.url)&&!/(search|watch|groups|events)/.test(i.url));
 return hit?{status:"available",evidence:hit.url}:{status:"not_clear",evidence:""};
}
function hooksFor(topic,niche){
 const t=String(topic||"this").slice(0,80);
 return {titles:[`You Won't Believe ${t}`,`${t} — Watch Till The End`,`Nobody Tells You This About ${t}`,`3 Seconds That Change ${t}`,`${t} Like Never Before`],
 hooks:[`Stop scrolling — ${t} starts now.`,`Wait for the last second…`,`This is why everyone is watching ${t}.`,`POV: ${t} goes wrong, then right.`],
 hashtags:["#viral","#trending","#shorts","#reels","#fbreels","#"+String(niche||"creator").toLowerCase().replace(/[^a-z0-9]+/g,"")].join(" ")};
}
async function runFfmpeg(args,timeoutMs=240000){
 const proc=Bun.spawn(["ffmpeg","-y",...args],{stdout:"pipe",stderr:"pipe"});
 const timer=setTimeout(()=>{try{proc.kill()}catch{}},timeoutMs);
 const code=await proc.exited;clearTimeout(timer);
 const err=await new Response(proc.stderr).text().catch(()=> "");
 if(code!==0)throw new Error("Video render failed: "+err.slice(-400));
}
async function probeVideo(file){
 const proc=Bun.spawn(["ffprobe","-v","error","-show_entries","format=duration,size","-show_entries","stream=codec_type,width,height","-of","json",file],{stdout:"pipe",stderr:"pipe"});
 const out=await new Response(proc.stdout).text();await proc.exited;
 try{return JSON.parse(out)}catch{return{}}
}
const escDraw=s=>String(s||"").replace(/\\/g,"").replace(/:/g,"\\:").replace(/'/g,"").replace(/%/g,"").slice(0,90);
async function renderVideo(job,uploads){
 const dir=join(DATA_DIR,"videos",String(job.account_id),String(job.id));mkdirSync(dir,{recursive:true});
 const dims=job.size==="16:9"?[1280,720]:job.size==="1:1"?[1080,1080]:[720,1280];
 const upd=(status,progress,error,fileName,token)=>db.query("UPDATE video_jobs SET status=?,progress=?,error=?,file_name=COALESCE(?,file_name),public_token=COALESCE(?,public_token),updated_at=? WHERE id=?").run(status,progress,error||null,fileName||null,token||null,now(),job.id);
 upd("working",10);
 try{
  const media=[];
  for(let i=0;i<Math.min(6,(uploads||[]).length);i++){const u=uploads[i];const ext=(u.name||"").match(/\.(mp4|mov|webm|jpg|jpeg|png|webp|mp3|wav|m4a)$/i)?.[1]?.toLowerCase()||"bin";
   const f=join(dir,`in${i}.${ext}`);_wfs(f,Buffer.from(String(u.data||"").split(",").pop(),"base64"));media.push({file:f,ext,kind:u.kind||""});}
  const images=media.filter(m=>/jpg|jpeg|png|webp/.test(m.ext));
  const clips=media.filter(m=>/mp4|mov|webm/.test(m.ext));
  const voice=media.find(m=>m.kind==="voice");const music=media.find(m=>m.kind==="music");
  const dur=Math.max(5,Math.min(60,Number(job.duration)||15));
  const lines=String(job.script||job.title).split(/\n|(?<=[.!?])\s+/).map(s=>s.trim()).filter(Boolean).slice(0,8);
  const caption=job.caption_style==="off"?"":escDraw(lines[0]||job.title);
  const vfBase=`scale=${dims[0]}:${dims[1]}:force_original_aspect_ratio=increase,crop=${dims[0]}:${dims[1]},fps=30,format=yuv420p`;
  const draw=caption?`,drawtext=text='${caption}':fontsize=${Math.round(dims[0]/18)}:fontcolor=white:borderw=3:bordercolor=black:x=(w-text_w)/2:y=h-text_h-60`:"";
  const out=join(dir,"video.mp4");const args=[];
  if(clips.length){args.push("-i",clips[0].file);}
  else if(images.length){const each=Math.max(2,dur/images.length);for(const im of images)args.push("-loop","1","-t",String(each),"-i",im.file);}
  else{args.push("-f","lavfi","-i",`color=c=0x123a6d:s=${dims[0]}x${dims[1]}:r=30:d=${dur}`);}
  const audioIdx=args.filter(a=>a==="-i").length;
  if(voice)args.push("-i",voice.file);else if(music)args.push("-i",music.file);
  else args.push("-f","lavfi","-i",`sine=frequency=220:duration=${dur}`);
  if(images.length&&!clips.length&&images.length>1){
   const parts=images.map((_,i)=>`[${i}:v]${vfBase},zoompan=z='min(zoom+0.0015,1.15)':d=${Math.round(30*dur/images.length)}:s=${dims[0]}x${dims[1]}[v${i}]`).join(";");
   args.push("-filter_complex",`${parts};${images.map((_,i)=>`[v${i}]`).join("")}concat=n=${images.length}:v=1:a=0${draw}[vout]`,"-map","[vout]","-map",`${audioIdx}:a`);
  }else{
   args.push("-vf",vfBase+(clips.length||images.length?",zoompan=z='min(zoom+0.0012,1.12)':d=1:s="+dims[0]+"x"+dims[1]:"")+draw,"-map","0:v","-map",`${audioIdx}:a`);
  }
  args.push("-t",String(dur),"-c:v","libx264","-preset","veryfast","-crf","23","-c:a","aac","-b:a","128k","-af",voice||music?"volume=1":"volume=0.04","-shortest","-movflags","+faststart",out);
  upd("working",45);await runFfmpeg(args);
  const probe=await probeVideo(out);const streams=probe.streams||[];
  const gotDur=Number(probe.format?.duration||0);
  if(!streams.some(s=>s.codec_type==="video"))throw new Error("Quality check failed: no video track. Tap Retry.");
  if(!streams.some(s=>s.codec_type==="audio"))throw new Error("Quality check failed: no sound. Add voice/music or tap Retry.");
  if(gotDur<dur*0.6)throw new Error(`Quality check failed: video is only ${gotDur.toFixed(1)}s. Tap Retry.`);
  const token=randomBytes(18).toString("base64url");
  upd("ready",100,null,"video.mp4",token);
  logActivity(job.account_id,"video_ready",`Video ready: ${job.title}`);
 }catch(e){upd("failed",0,String(e.message||e).slice(0,500));}
}
function creatorView(c){return{...c,ready:["own","permission"].includes(c.permission),suggested:c.fb_status==="not_found",
 fbSearchUrl:`https://www.facebook.com/search/top?q=${encodeURIComponent(c.name+" "+c.handle)}`,
 permissionEn:`Assalam o Alaikum! I love your videos. Can I repost your short videos on my Facebook Page with full credit to you? I will add your name and link in every post. Please reply yes if allowed. Thank you!`,
 permissionEs:`¡Hola! Me encantan tus videos. ¿Puedo volver a publicar tus videos cortos en mi página de Facebook con todo el crédito para ti? Pondré tu nombre y enlace en cada publicación. Por favor responde sí si está permitido. ¡Gracias!`};}
function csvCell(v){return `"${String(v??"").replace(/"/g,'""')}"`}
function analyticsFor(account,days=28){
 reconcileScheduled();
 const since=now()-days*86400000;
 const pages=db.query("SELECT * FROM pages WHERE account_id=? ORDER BY label").all(account.id);
 const rows=pages.map(p=>{
  const src=db.query("SELECT * FROM sources WHERE account_id=? AND page_row_id=? AND workflow_id IS NULL ORDER BY id LIMIT 1").get(account.id,p.id);
  const q=src?db.query(`SELECT
   SUM(CASE WHEN status='posted' THEN 1 ELSE 0 END) posted,
   SUM(CASE WHEN status='scheduled' THEN 1 ELSE 0 END) scheduled,
   SUM(CASE WHEN status='waiting' AND selected=1 THEN 1 ELSE 0 END) waiting,
   SUM(CASE WHEN status='failed' THEN 1 ELSE 0 END) failed,
   SUM(CASE WHEN status='posted' AND updated_at>=? THEN 1 ELSE 0 END) postedRecent,
   SUM(CASE WHEN status='failed' AND updated_at>=? THEN 1 ELSE 0 END) failedRecent,
   MIN(CASE WHEN status IN('waiting','scheduled') AND scheduled_at>? THEN scheduled_at END) nextAt,
   MAX(CASE WHEN status='posted' THEN updated_at END) lastPostedAt
   FROM queue_items WHERE source_id=?`).get(since,since,now(),src.id):{};
  const posted=q.posted||0,failed=q.failed||0,waiting=q.waiting||0,perDay=src?.videos_per_day||0;
  const done=posted+failed, success=done?Math.round(posted*100/done):null;
  const daysCover=perDay?Math.floor((waiting+(q.scheduled||0))/perDay):0;
  let health=100; if(!src)health-=45; if(p.connection_status==="disconnected")health-=45;
  if(src?.status==="paused")health-=15; if(failed)health-=Math.min(30,failed*5);
  if(src&&daysCover<3)health-=20; else if(src&&daysCover<7)health-=10;
  return {pageId:p.id,name:p.label,facebookId:p.fb_user_name||"ID not recorded",connection:p.connection_status||"connected",
   source:src?{id:src.id,platform:src.platform,input:src.input,status:src.status,videosPerDay:perDay,times:JSON.parse(src.times||"[]"),scanStatus:src.scan_status,scanFound:src.scan_found,scanAt:src.scan_at,autoRescan:!!src.auto_rescan}:null,
   posted,scheduled:q.scheduled||0,waiting,failed,postedRecent:q.postedRecent||0,failedRecent:q.failedRecent||0,
   successRate:success,daysCover,nextAt:q.nextAt||null,lastPostedAt:q.lastPostedAt||null,health:Math.max(0,health)};
 });
 const daily=[]; for(let i=days-1;i>=0;i--){const start=now()-(i+1)*86400000,end=now()-i*86400000;
  const r=db.query(`SELECT SUM(CASE WHEN q.status='posted' AND q.updated_at>=? AND q.updated_at<? THEN 1 ELSE 0 END) posted,
   SUM(CASE WHEN q.status='failed' AND q.updated_at>=? AND q.updated_at<? THEN 1 ELSE 0 END) failed
   FROM queue_items q JOIN sources s ON s.id=q.source_id WHERE s.account_id=?`).get(start,end,start,end,account.id);
  daily.push({date:new Date(end).toISOString().slice(0,10),posted:r.posted||0,failed:r.failed||0});}
 return {days,note:"App-record analytics only. Facebook reach/views need Meta insights permission and are not invented here.",
  totals:{pages:rows.length,posted:rows.reduce((n,r)=>n+r.posted,0),scheduled:rows.reduce((n,r)=>n+r.scheduled,0),
   waiting:rows.reduce((n,r)=>n+r.waiting,0),failed:rows.reduce((n,r)=>n+r.failed,0),
   postedRecent:rows.reduce((n,r)=>n+r.postedRecent,0),failedRecent:rows.reduce((n,r)=>n+r.failedRecent,0)},
  best:[...rows].sort((a,b)=>(b.postedRecent-a.postedRecent)||(b.health-a.health)).slice(0,10),
  needsAttention:rows.filter(r=>r.health<80).sort((a,b)=>a.health-b.health).slice(0,20),pages:rows,daily};
}
function safeModeFor(account){
 const warnings=[]; const sources=db.query(`SELECT s.*,p.label page_name FROM sources s JOIN pages p ON p.id=s.page_row_id WHERE s.account_id=?`).all(account.id);
 const byInput=new Map();
 for(const s of sources){byInput.set(s.input,(byInput.get(s.input)||[]).concat(s));
  const times=JSON.parse(s.times||"[]").map(t=>{const[h,m]=t.split(":").map(Number);return h*60+m}).sort((a,b)=>a-b);
  if(times.some((v,i)=>i&&v-times[i-1]<120))warnings.push({level:"high",page:s.page_name,message:"Posting times are less than 2 hours apart. Space them out."});
  if(s.status==="running"&&!db.query("SELECT COUNT(*) n FROM queue_items WHERE source_id=? AND selected=1 AND status IN('waiting','scheduled')").get(s.id).n)
   warnings.push({level:"medium",page:s.page_name,message:"Running but queue is empty. Scan source or add videos."});
 }
 for(const [input,list] of byInput) if(list.length>1)warnings.push({level:"high",page:list.map(x=>x.page_name).join(", "),message:`Same source feeds ${list.length} Pages. Repeated videos can look like reused content.`});
 const dup=db.query(`SELECT q.video_url,COUNT(DISTINCT s.page_row_id) pages FROM queue_items q JOIN sources s ON s.id=q.source_id
  WHERE s.account_id=? AND q.status IN('waiting','scheduled','posted') GROUP BY q.video_url HAVING pages>1 ORDER BY pages DESC LIMIT 20`).all(account.id);
 for(const d of dup)warnings.push({level:"high",page:`${d.pages} Pages`,message:`Same video is queued/posted on ${d.pages} Pages: ${d.video_url.slice(0,120)}`});
 const noSource=db.query(`SELECT p.label FROM pages p LEFT JOIN sources s ON s.page_row_id=p.id AND s.account_id=p.account_id WHERE p.account_id=? AND s.id IS NULL`).all(account.id);
 for(const p of noSource)warnings.push({level:"medium",page:p.label,message:"No source connected yet."});
 return {safeMode:true,warnings,duplicateVideos:dup.length,sharedSources:[...byInput.values()].filter(x=>x.length>1).length,
  note:"Safe Mode lowers risk; no app can guarantee Facebook will never restrict a Page. Post only your own or permitted videos."};
}
async function moduleApi(req,path,body,account,ownerOnly){
 const isMod=["/api/overview","/api/export.csv","/api/analytics","/api/safe-mode","/api/calendar","/api/export-queue.csv","/api/export-history.csv","/api/export-analytics.csv","/api/queue/bulk","/api/pages/spread-times"].includes(path);
 if(!isMod)return null;
 if(path==="/api/admin/ai"){
  if(!ownerOnly())return fail("Only the owner can open Admin.",403);
  if(req.method==="POST"){
   const cur=getSetting("ai_setup",{})||{};
   if(body.clear)setSetting("ai_setup",null);
   else setSetting("ai_setup",{geminiEnc:body.geminiKey?encryptToken(cleanCredential(body.geminiKey)):cur.geminiEnc||null,
    searchEnc:body.searchKey?encryptToken(cleanCredential(body.searchKey)):cur.searchEnc||null});
   audit("ai_setup_saved","");return json({ok:true,...aiConfig(),message:"AI setup saved. Keys stay hidden."});
  }
  return json({...aiConfig(),message:"Gemini real video also needs billing ON in Google. Without it, RozPage makes animated videos from your photos/clips."});
 }
 if(!needActive(account))return fail("Your license is not active. Enter your key first. Your data is safe.",403);
 const url=new URL(req.url);const q=url.searchParams;
 if(path==="/api/overview"){
  const counts={
   facebookIds:db.query("SELECT COUNT(*) n FROM fb_identities WHERE account_id=?").get(account.id).n,
   pages:db.query("SELECT COUNT(*) n FROM pages WHERE account_id=?").get(account.id).n,
   running:db.query("SELECT COUNT(*) n FROM sources WHERE account_id=? AND status='running'").get(account.id).n,
   paused:db.query("SELECT COUNT(*) n FROM sources WHERE account_id=? AND status='paused'").get(account.id).n,
   scheduled:db.query("SELECT COUNT(*) n FROM queue_items q JOIN sources s ON s.id=q.source_id WHERE s.account_id=? AND q.status='scheduled'").get(account.id).n,
   failed:db.query("SELECT COUNT(*) n FROM queue_items q JOIN sources s ON s.id=q.source_id WHERE s.account_id=? AND q.status='failed'").get(account.id).n,
   problems:db.query("SELECT COUNT(*) n FROM queue_items q JOIN sources s ON s.id=q.source_id WHERE s.account_id=? AND q.status='failed'").get(account.id).n,
   posted:db.query("SELECT COUNT(*) n FROM queue_items q JOIN sources s ON s.id=q.source_id WHERE s.account_id=? AND q.status='posted'").get(account.id).n};
  const best=db.query(`SELECT p.label name,COUNT(q.id) posted FROM pages p LEFT JOIN sources s ON s.page_row_id=p.id LEFT JOIN queue_items q ON q.source_id=s.id AND q.status IN('posted','scheduled') WHERE p.account_id=? GROUP BY p.id ORDER BY posted DESC LIMIT 5`).all(account.id);
  const calendar=db.query(`SELECT q.scheduled_at at,p.label name,q.status FROM queue_items q JOIN sources s ON s.id=q.source_id JOIN pages p ON p.id=s.page_row_id WHERE s.account_id=? AND q.status IN ('waiting','scheduled') AND q.scheduled_at>? ORDER BY q.scheduled_at LIMIT 30`).all(account.id,now()-86400000);
  counts.waiting=db.query("SELECT COUNT(*) n FROM queue_items q JOIN sources s ON s.id=q.source_id WHERE s.account_id=? AND q.status='waiting' AND q.selected=1").get(account.id).n;
  counts.tiktokAccounts=db.query("SELECT COUNT(*) n FROM tiktok_accounts WHERE account_id=?").get(account.id).n;
  counts.tiktokRunning=db.query("SELECT COUNT(*) n FROM tiktok_accounts WHERE account_id=? AND plan_status='running'").get(account.id).n;
  counts.tiktokWaiting=db.query("SELECT COUNT(*) n FROM tiktok_queue WHERE account_id=? AND status='waiting' AND selected=1").get(account.id).n;
  counts.tiktokPosted=db.query("SELECT COUNT(*) n FROM tiktok_queue WHERE account_id=? AND status='posted'").get(account.id).n;
  counts.tiktokFailed=db.query("SELECT COUNT(*) n FROM tiktok_queue WHERE account_id=? AND status='failed'").get(account.id).n;
  counts.problems+=counts.tiktokFailed;
  const analytics=analyticsFor(account,28), safe=safeModeFor(account);
  return json({counts,best:analytics.best,calendar,analytics,safeMode:safe,
   worker:{lastAt:getSetting("worker_last_at",null),everyMinutes:5,autoRetry:true,autoRescanDaily:true},
   activity:db.query("SELECT * FROM activity_log WHERE account_id=? AND kind NOT IN ('posted','scheduled','story_posted') ORDER BY id DESC LIMIT 20").all(account.id)});
 }
 if(path==="/api/export.csv"){
  const rows=db.query("SELECT label,page_id,fb_user_name,connection_status FROM pages WHERE account_id=?").all(account.id);
  const csv="Page,Page ID,Facebook ID,Status\n"+rows.map(r=>[r.label,r.page_id,r.fb_user_name||"",r.connection_status].map(v=>`"${String(v).replace(/"/g,'""')}"`).join(",")).join("\n");
  return new Response(csv,{headers:{"content-type":"text/csv","content-disposition":"attachment; filename=rozpage-pages.csv"}});
 }
 if(path==="/api/analytics")return json(analyticsFor(account,[7,28].includes(Number(q.get("days")))?Number(q.get("days")):28));
 if(path==="/api/safe-mode")return json(safeModeFor(account));
 if(path==="/api/calendar"){
  const days=Math.min(31,Math.max(1,Number(q.get("days")||14)));
  const rows=db.query(`SELECT q.id,q.title,q.status,q.scheduled_at at,p.label page,s.platform FROM queue_items q
   JOIN sources s ON s.id=q.source_id JOIN pages p ON p.id=s.page_row_id
   WHERE s.account_id=? AND q.scheduled_at>=? AND q.scheduled_at<? AND q.status IN('waiting','scheduled')
   ORDER BY q.scheduled_at LIMIT 1000`).all(account.id,now()-86400000,now()+days*86400000);
  const grouped={}; for(const r of rows){const d=new Date(r.at).toISOString().slice(0,10);(grouped[d] ||= []).push(r)}
  return json({days,total:rows.length,grouped,items:rows});
 }
 if(path==="/api/export-queue.csv"||path==="/api/export-history.csv"){
  const rows=db.query(`SELECT p.label page,s.platform,q.title,q.video_url,q.status,q.scheduled_at,q.fb_link,q.error,q.attempts,q.updated_at
   FROM queue_items q JOIN sources s ON s.id=q.source_id JOIN pages p ON p.id=s.page_row_id WHERE s.account_id=? AND q.status IN ('waiting','failed','working','scheduled')
   ORDER BY q.scheduled_at DESC LIMIT 10000`).all(account.id);
  const csv="Page,Platform,Title,Video URL,Status,Scheduled,Fecebook link,Error,Attempts,Updated\n".replace("Fecebook","Facebook")+
   rows.map(r=>[r.page,r.platform,r.title,r.video_url,r.status,r.scheduled_at?new Date(r.scheduled_at).toISOString():"",r.fb_link||"",r.error||"",r.attempts||0,new Date(r.updated_at).toISOString()].map(csvCell).join(",")).join("\n");
  return new Response(csv,{headers:{"content-type":"text/csv","content-disposition":"attachment; filename=rozpage-queue.csv"}});
 }
 if(path==="/api/export-analytics.csv"){
  const a=analyticsFor(account,28);
  const csv="Page,Facebook ID,Connection,Source platform,Status,Videos/day,Posted,Scheduled,Waiting,Failed,Success %,Days cover,Health\n"+
   a.pages.map(r=>[r.name,r.facebookId,r.connection,r.source?.platform||"",r.source?.status||"no source",r.source?.videosPerDay||0,r.posted,r.scheduled,r.waiting,r.failed,r.successRate??"",r.daysCover,r.health].map(csvCell).join(",")).join("\n");
  return new Response(csv,{headers:{"content-type":"text/csv","content-disposition":"attachment; filename=rozpage-analytics.csv"}});
 }
 if(path==="/api/queue/bulk"&&req.method==="POST"){
  const action=body.action; let changed=0;
  const mine="source_id IN (SELECT id FROM sources WHERE account_id=?)";
  if(action==="retry-failed")changed=db.query(`UPDATE queue_items SET status='waiting',error=NULL,attempts=0,next_attempt_at=NULL,updated_at=?
   WHERE ${mine} AND status='failed' AND source_id IN (SELECT id FROM sources WHERE account_id=? AND (cooldown_until IS NULL OR cooldown_until<=?))`).run(now(),account.id,account.id,now()).changes;
  else if(action==="clear-failed"){for(const r of db.query(`SELECT q.* FROM queue_items q JOIN sources s ON s.id=q.source_id WHERE s.account_id=? AND q.status='failed'`).all(account.id))deleteUploadFile(r);changed=db.query(`DELETE FROM queue_items WHERE ${mine} AND status='failed'`).run(account.id).changes;}
  else if(action==="pause-all")changed=db.query("UPDATE sources SET status='paused',updated_at=? WHERE account_id=? AND status='running'").run(now(),account.id).changes;
  else if(action==="resume-all")changed=db.query("UPDATE sources SET status='running',cooldown_until=NULL,problem_message=NULL,updated_at=? WHERE account_id=? AND status='paused' AND (cooldown_until IS NULL OR cooldown_until<=?)").run(now(),account.id,now()).changes;
  else if(action==="shuffle"){
   const rows=db.query(`SELECT q.id FROM queue_items q JOIN sources s ON s.id=q.source_id WHERE s.account_id=? AND q.status='waiting' AND q.selected=1 AND COALESCE(q.kind,'link')=COALESCE(s.source_type,'link')`).all(account.id);
   for(const r of rows){db.query("UPDATE queue_items SET priority=?,updated_at=? WHERE id=?").run(Math.floor(Math.random()*1000000),now(),r.id);changed++;}
  } else if(action==="selected-first"){
   changed=db.query(`UPDATE queue_items SET priority=priority+1000000,updated_at=? WHERE ${mine} AND status='waiting' AND selected=1`).run(now(),account.id).changes;
  } else return fail("Unknown queue action.");
  for(const src of db.query("SELECT * FROM sources WHERE account_id=?").all(account.id))reslot(src);
  logActivity(account.id,"queue",`Queue tool: ${action} (${changed} changed).`);
  return json({ok:true,changed,message:`Done: ${changed} item(s) changed.`});
 }
 if(path==="/api/pages/spread-times"&&req.method==="POST"){
  const ids=[...new Set((Array.isArray(body.pageIds)?body.pageIds:[]).map(Number))].slice(0,1000);
  if(!ids.length)return fail("Tick Pages first, then tap Spread times.");
  const perDay=Math.min(3,Math.max(1,Number(body.videosPerDay)||3)); let done=0;
  ids.forEach((id,index)=>{const page=ownPage(account,id);if(!page)return;
   const src=db.query("SELECT * FROM sources WHERE account_id=? AND page_row_id=? AND workflow_id IS NULL ORDER BY id LIMIT 1").get(account.id,page.id);if(!src)return;
   const base=[9*60,14*60,19*60].slice(0,perDay);
   const times=base.map(m=>{const x=(m+(index%50)*2)%1440;return `${String(Math.floor(x/60)).padStart(2,"0")}:${String(x%60).padStart(2,"0")}`});
   db.query("UPDATE sources SET videos_per_day=?,times=?,updated_at=? WHERE id=?").run(perDay,JSON.stringify(times),now(),src.id);
   reslot(db.query("SELECT * FROM sources WHERE id=?").get(src.id));done++;});
  return json({ok:true,done,message:`Safe spread times set for ${done} Page(s). Pages will not all post in the same minute.`});
 }
 // Research
 if(path==="/api/research/meta")return json({categories:RESEARCH_CATEGORIES,languages:RESEARCH_LANGUAGES,ai:aiConfig(),
  note:"Research uses public web search. Numbers stay 'not verified yet' unless a public profile proves them. Not found on Facebook is not permission."});
 if(path==="/api/research/start"&&req.method==="POST"){
  if(monthCount("research_jobs",account.id)>=planLimits(account).research)return fail("Research limit reached for your plan this month. Upgrade or wait for next month.");
  const cats=(body.categories||[]).filter(c=>RESEARCH_CATEGORIES.includes(c));if(!cats.length)return fail("Tick at least one category in Step 3.");
  const langs=(body.languages||["All Languages"]).filter(l=>RESEARCH_LANGUAGES.includes(l));
  const info=db.query("INSERT INTO research_jobs(account_id,platform,languages,categories,mode,created_at,updated_at) VALUES(?,?,?,?,?,?,?)")
   .run(account.id,["all","youtube","tiktok","instagram"].includes(body.platform)?body.platform:"all",JSON.stringify(langs.length?langs:["All Languages"]),JSON.stringify(cats),body.mode==="deep"?"deep":"fast",now(),now());
  researchQueue.push(Number(info.lastInsertRowid));pumpResearch();
  return json({ok:true,jobId:Number(info.lastInsertRowid),message:"Research started. You can watch progress here."});
 }
 if(path==="/api/research/jobs"){
  if(req.method==="POST"){const j=db.query("SELECT * FROM research_jobs WHERE id=? AND account_id=?").get(Number(body.id),account.id);if(!j)return fail("Job not found.",404);
   if(body.action==="stop")db.query("UPDATE research_jobs SET status='stopped',progress='Stopped by you.',updated_at=? WHERE id=?").run(now(),j.id);
   if(body.action==="retry"){db.query("UPDATE research_jobs SET status='queued',progress='Waiting to retry',error=NULL,updated_at=? WHERE id=?").run(now(),j.id);researchQueue.push(j.id);pumpResearch();}
   return json({ok:true});}
  return json({jobs:db.query("SELECT * FROM research_jobs WHERE account_id=? ORDER BY id DESC LIMIT 10").all(account.id),
   running:researchRunning,waiting:researchQueue.length});
 }
 if(path==="/api/research/creators"){
  const filter=q.get("filter")||"all";const search=(q.get("search")||"").toLowerCase();const page=Math.max(1,Number(q.get("page")||1));
  let rows=db.query("SELECT * FROM research_creators WHERE account_id=? ORDER BY score DESC,id DESC").all(account.id);
  const counts={total:rows.length,suggested:rows.filter(r=>r.fb_status==="not_found").length,available:rows.filter(r=>r.fb_status==="available").length,
   notFound:rows.filter(r=>r.fb_status==="not_found").length,notClear:rows.filter(r=>["not_clear","not_checked"].includes(r.fb_status)).length,
   saved:rows.filter(r=>r.status==="saved").length,ready:rows.filter(r=>["own","permission"].includes(r.permission)).length};
  if(filter==="suggested")rows=rows.filter(r=>r.fb_status==="not_found");
  else if(filter==="available")rows=rows.filter(r=>r.fb_status==="available");
  else if(filter==="not_clear")rows=rows.filter(r=>["not_clear","not_checked"].includes(r.fb_status));
  else if(filter==="saved")rows=rows.filter(r=>r.status==="saved");
  else if(filter==="ready")rows=rows.filter(r=>["own","permission"].includes(r.permission));
  if(search)rows=rows.filter(r=>(r.name+" "+r.handle+" "+r.category).toLowerCase().includes(search));
  return json({counts,total:rows.length,page,creators:rows.slice((page-1)*20,page*20).map(creatorView)});
 }
 if(path==="/api/research/manual"&&req.method==="POST"){
  const prof=profileFrom(body.platform,String(body.url||""));if(!prof)return fail("Paste a correct creator profile link (TikTok @, YouTube @, or Instagram profile).");
  try{db.query(`INSERT INTO research_creators(account_id,platform,name,handle,profile_url,category,language,evidence_url,score,reason,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,70,'Added by you.',?,?)`)
   .run(account.id,body.platform,String(body.name||prof.handle).slice(0,80),prof.handle,prof.url,String(body.category||"Funny"),String(body.language||"All Languages"),prof.url,now(),now());}
  catch{return fail("This creator is already in your list. Duplicate stopped.");}
  return json({ok:true,message:"Creator added."});
 }
 if(path==="/api/research/action"&&req.method==="POST"){
  const c=db.query("SELECT * FROM research_creators WHERE id=? AND account_id=?").get(Number(body.id),account.id);if(!c)return fail("Creator not found.",404);
  if(body.action==="save")db.query("UPDATE research_creators SET status='saved',updated_at=? WHERE id=?").run(now(),c.id);
  else if(body.action==="reject")db.query("UPDATE research_creators SET status='rejected',updated_at=? WHERE id=?").run(now(),c.id);
  else if(body.action==="permission")db.query("UPDATE research_creators SET permission=?,status='saved',updated_at=? WHERE id=?").run(["own","permission","unknown"].includes(body.permission)?body.permission:"unknown",now(),c.id);
  else if(body.action==="mark-not-found")db.query("UPDATE research_creators SET fb_status='not_found',fb_checked_at=?,updated_at=? WHERE id=?").run(now(),now(),c.id);
  else if(body.action==="fb-check"){try{const r=await fbCheck(c);
    db.query("UPDATE research_creators SET fb_status=?,evidence_url=CASE WHEN ?<>'' THEN ? ELSE evidence_url END,fb_checked_at=?,updated_at=? WHERE id=?").run(r.status,r.evidence,r.evidence,now(),now(),c.id);
    return json({ok:true,fbStatus:r.status,message:r.status==="available"?"Facebook page found for this creator.":"Not clear yet. Open 'Find on Facebook', check yourself, then tap 'I checked — not found' if truly absent. Never a guarantee."});
   }catch(e){return fail(String(e.message||e));}}
  else if(body.action==="use-source"){
   if(!["own","permission"].includes(c.permission))return fail("Not Ready yet. Mark 'My own channel' or 'Permission given' first. Not on Facebook is not permission.");
   if(body.targetType==="facebook"){const p=ownPage(account,body.targetId);if(!p)return fail("Choose your Facebook Page first.");
    let s=db.query("SELECT * FROM sources WHERE account_id=? AND page_row_id=? AND workflow_id IS NULL ORDER BY id DESC").get(account.id,p.id);
    if(s)db.query("UPDATE sources SET input=?,platform=?,account_name=?,updated_at=? WHERE id=?").run(c.profile_url,c.platform,c.handle,now(),s.id);
    else db.query(`INSERT INTO sources(account_id,page_row_id,platform,input,account_name,start_date,created_at,updated_at) VALUES(?,?,?,?,?,date('now'),?,?)`).run(account.id,p.id,c.platform,c.profile_url,c.handle,now(),now());
    return json({ok:true,message:`Source set for Page ${p.label}. Add video links in Facebook tab, then Start.`});}
   if(body.targetType==="tiktok"){return json({ok:true,message:"TikTok accounts post video links, not profiles. Copy this creator's video links into the TikTok account card.",profileUrl:c.profile_url});}
   return fail("Choose Facebook Page first.");
  }
  else return fail("Unknown action.");
  return json({ok:true});
 }
 // Video Generator
 if(path==="/api/video/meta")return json({ai:aiConfig(),ffmpeg:true,
  note:aiConfig().gemini?"Gemini key saved. Real Gemini video also needs Google billing ON; animated render works now.":"Animated render works now from photos/clips. Real AI scenes need Owner Gemini key + billing in Admin → AI Setup. Flow/Meta/Kling clips: upload them here."});
 if(path==="/api/video/hooks"&&req.method==="POST")return json(hooksFor(body.topic,body.niche));
 if(path==="/api/video/create"&&req.method==="POST"){
  if(monthCount("video_jobs",account.id)>=planLimits(account).video)return fail("Video limit reached for your plan this month. Upgrade or wait for next month.");
  const title=String(body.title||body.topic||"My video").slice(0,120);
  const hooks=hooksFor(body.topic||title,body.niche);
  const info=db.query(`INSERT INTO video_jobs(account_id,title,niche,script,size,duration,voice,caption_style,hooks,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)`)
   .run(account.id,title,String(body.niche||"").slice(0,40),String(body.script||"").slice(0,4000),
    ["9:16","16:9","1:1"].includes(body.size)?body.size:"9:16",[10,15,20,30,60].includes(Number(body.duration))?Number(body.duration):15,
    String(body.voice||"").slice(0,60),String(body.captionStyle||"viral").slice(0,20),JSON.stringify(hooks),now(),now());
  const job=db.query("SELECT * FROM video_jobs WHERE id=?").get(Number(info.lastInsertRowid));
  renderVideo(job,body.uploads||[]).catch(()=>{});
  return json({ok:true,jobId:job.id,hooks,message:"Video making started. Watch progress in My videos."});
 }
 if(path==="/api/video/jobs"){
  if(req.method==="POST"){const j=db.query("SELECT * FROM video_jobs WHERE id=? AND account_id=?").get(Number(body.id),account.id);if(!j)return fail("Video not found.",404);
   if(body.action==="delete"){db.query("DELETE FROM video_jobs WHERE id=?").run(j.id);return json({ok:true});}
   if(body.action==="retry"){db.query("UPDATE video_jobs SET status='queued',progress=0,error=NULL,updated_at=? WHERE id=?").run(now(),j.id);renderVideo(j,body.uploads||[]).catch(()=>{});return json({ok:true,message:"Making again."});}
   if(body.action==="send"){
    if(j.status!=="ready"||!j.public_token)return fail("Video is not ready yet.");
    const base=String(process.env.PUBLIC_BASE_URL||"").replace(/\/$/,"")||`${req.headers.get("x-forwarded-proto")||"https"}://${req.headers.get("x-forwarded-host")||req.headers.get("host")}`;
    const fileUrl=`${base}/media/video/${j.public_token}.mp4`;
    if(body.targetType==="facebook"){const p=ownPage(account,body.targetId);if(!p)return fail("Choose your Facebook Page.");
     let s=db.query("SELECT * FROM sources WHERE account_id=? AND page_row_id=? AND workflow_id IS NULL ORDER BY id DESC").get(account.id,p.id);
     if(!s){const si=db.query(`INSERT INTO sources(account_id,page_row_id,platform,input,account_name,start_date,created_at,updated_at) VALUES(?,?,'rozpage',?,'RozPage video',date('now'),?,?)`).run(account.id,p.id,fileUrl,now(),now());s=db.query("SELECT * FROM sources WHERE id=?").get(Number(si.lastInsertRowid));}
     db.query("INSERT OR IGNORE INTO queue_items(source_id,video_url,title,caption,scheduled_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?)").run(s.id,fileUrl,j.title,j.title,now(),now(),now());
     return json({ok:true,message:`Sent to Facebook Page ${p.label} queue.`});}
    if(body.targetType==="tiktok"){const a=db.query("SELECT * FROM tiktok_accounts WHERE id=? AND account_id=?").get(Number(body.targetId),account.id);if(!a)return fail("Choose your TikTok account.");
     db.query("INSERT OR IGNORE INTO tiktok_queue(account_id,tiktok_account_id,video_url,title,caption,scheduled_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)").run(account.id,a.id,fileUrl,j.title,j.title,now(),now(),now());
     return json({ok:true,message:`Sent to TikTok account ${a.display_name} queue.`});}
    return fail("Choose Facebook Page or TikTok account.");
   }
   return fail("Unknown action.");}
  return json({jobs:db.query("SELECT id,title,niche,size,duration,status,progress,error,hooks,created_at FROM video_jobs WHERE account_id=? ORDER BY id DESC LIMIT 50").all(account.id)
   .map(j=>({...j,hooks:JSON.parse(j.hooks||"{}"),downloadUrl:j.status==="ready"?`/api/video/download?id=${j.id}`:null}))});
 }
 if(path==="/api/video/download"){
  const j=db.query("SELECT * FROM video_jobs WHERE id=? AND account_id=? AND status='ready'").get(Number(q.get("id")),account.id);
  if(!j)return fail("Video not found.",404);
  const file=Bun.file(join(DATA_DIR,"videos",String(account.id),String(j.id),"video.mp4"));
  if(!(await file.exists()))return fail("Video file missing. Tap Retry.",404);
  return new Response(file,{headers:{"content-type":"video/mp4","content-disposition":`attachment; filename="rozpage-video-${j.id}.mp4"`}});
 }
 return fail("Not found.",404);
}


async function api(req, path) {
  const body = req.method === "POST" && !(req.headers.get("content-type") || "").includes("multipart/form-data") ? await req.json().catch(() => ({})) : {};
  const auth = accountFromRequest(req);
  const account = auth?.account;
  const ownerOnly = () => account && account.role === "owner";

  if (path.startsWith("/api/research/") || path.startsWith("/api/video/") || path === "/api/admin/ai")
    return fail("This part was removed from RozPage. RozPage is for Facebook Pages and TikTok Accounts now.", 410);
  if (path === "/api/public") return json({ brand: brand(), plans: plans(), terms: getSetting("terms", ""), privacy: getSetting("privacy", ""), ownerExists: !!db.query("SELECT id FROM accounts WHERE role='owner'").get() });
  if (path === "/api/health") return json({ ok: true, app: brand().name, time: new Date().toISOString() });

  if (path === "/api/setup-owner" && req.method === "POST") {
    if (db.query("SELECT id FROM accounts WHERE role='owner'").get()) return fail("The owner account is already set up. Please log in.");
    const contact = normalizeContact(body.contact);
    if (!contact || String(body.name || "").trim().length < 2) return fail("Type your name and a correct email or mobile number.");
    if (String(body.password || "").length < 8) return fail("Password needs at least 8 characters.");
    const info = db.query("INSERT INTO accounts(name,contact,password_hash,role,created_at) VALUES(?,?,?,'owner',?)")
      .run(String(body.name).trim().slice(0, 80), contact, hashPassword(body.password), now());
    const a = db.query("SELECT * FROM accounts WHERE id=?").get(Number(info.lastInsertRowid));
    audit("owner_created", contact);
    const s = makeSession(a, body.deviceLabel, true);
    return json({ account: publicAccount(a), license: licenseFor(a) }, 200, { "set-cookie": sessionCookie(s, req) });
  }
  if (path === "/api/signup" && req.method === "POST") {
    const contact = normalizeContact(body.contact);
    if (!contact || String(body.name || "").trim().length < 2) return fail("Type your name and a correct email or mobile number.");
    if (String(body.password || "").length < 8) return fail("Password needs at least 8 characters.");
    if (db.query("SELECT id FROM accounts WHERE contact=?").get(contact)) return fail("This mobile/email is already registered. Please log in.");
    const info = db.query("INSERT INTO accounts(name,contact,password_hash,created_at) VALUES(?,?,?,?)")
      .run(String(body.name).trim().slice(0, 80), contact, hashPassword(body.password), now());
    const a = db.query("SELECT * FROM accounts WHERE id=?").get(Number(info.lastInsertRowid));
    const s = makeSession(a, body.deviceLabel, body.remember !== false);
    return json({ account: publicAccount(a), license: licenseFor(a) }, 200, { "set-cookie": sessionCookie(s, req) });
  }
  if (path === "/api/login" && req.method === "POST") {
    const contact = normalizeContact(body.contact) || "";
    const a = db.query("SELECT * FROM accounts WHERE contact=?").get(contact);
    const ok = a && verifyPassword(String(body.password || ""), a.password_hash);
    db.query("INSERT INTO login_events(account_id,contact,ok,device_label,message,created_at) VALUES(?,?,?,?,?,?)")
      .run(a?.id ?? null, contact, ok ? 1 : 0, String(body.deviceLabel || "").slice(0, 120), ok ? "Login" : "Wrong password or account", now());
    if (!ok) return fail("Mobile/email or password is wrong. Check both and try again.", 401);
    if (a.status === "blocked") return fail("This account is blocked. Contact the seller on WhatsApp.", 403);
    // Device limit: never kick an old device silently.
    const lic = licenseFor(a);
    const live = db.query("SELECT * FROM sessions WHERE account_id=? AND revoked=0 AND expires_at>? ORDER BY last_seen_at DESC").all(a.id, now());
    if (a.role !== "owner" && lic.status === "active" && live.length >= lic.maxDevices && !body.removeSessionId) {
      return json({ error: `Your plan allows ${lic.maxDevices} device(s), and they are all in use. Remove one old device to log in here.`, devices: live.map((s) => ({ id: s.id, deviceLabel: s.device_label, lastSeenAt: s.last_seen_at })) }, 409);
    }
    if (body.removeSessionId) db.query("UPDATE sessions SET revoked=1 WHERE id=? AND account_id=?").run(Number(body.removeSessionId), a.id);
    const s = makeSession(a, body.deviceLabel, body.remember !== false);
    return json({ account: publicAccount(a), license: lic }, 200, { "set-cookie": sessionCookie(s, req) });
  }
  if (path === "/api/reset-password" && req.method === "POST") {
    const contact = normalizeContact(body.contact) || "";
    const a = db.query("SELECT * FROM accounts WHERE contact=?").get(contact);
    if (!a || !a.reset_code_hash || a.reset_code_expires_at < now() || sha256(String(body.code || "").trim()) !== a.reset_code_hash)
      return fail("That reset code is wrong or expired. Ask the seller for a new code.");
    if (String(body.password || "").length < 8) return fail("Password needs at least 8 characters.");
    db.query("UPDATE accounts SET password_hash=?, reset_code_hash=NULL, reset_code_expires_at=NULL WHERE id=?").run(hashPassword(body.password), a.id);
    db.query("UPDATE sessions SET revoked=1 WHERE account_id=?").run(a.id);
    return json({ ok: true, message: "Password changed. Now log in with your new password." });
  }

  if (!account && path === "/api/facebook/connect/callback")
    return new Response(null, { status: 302, headers: { location: "/?fb=error&msg=" + encodeURIComponent("Please log in to RozPage first, then tap Connect Facebook ID again.") } });
  if (!account) return fail("Please log in first.", 401);
  if (path === "/api/me") return json({ account: publicAccount(account), license: licenseFor(account), brand: brand(), plans: plans() });
  if (path === "/api/logout") {
    db.query("UPDATE sessions SET revoked=1 WHERE id=?").run(auth.session.id);
    return json({ ok: true }, 200, { "set-cookie": "rozpage_session=; Path=/; HttpOnly; Max-Age=0" });
  }
  if (path === "/api/devices") {
    if (req.method === "POST" && body.removeId) db.query("UPDATE sessions SET revoked=1 WHERE id=? AND account_id=?").run(Number(body.removeId), account.id);
    return json({ devices: db.query("SELECT id,device_label,created_at,last_seen_at FROM sessions WHERE account_id=? AND revoked=0 AND expires_at>? ORDER BY last_seen_at DESC").all(account.id, now()), currentId: auth.session.id });
  }
  if (path === "/api/activate" && req.method === "POST") {
    const code = String(body.code || "").trim().toUpperCase();
    const row = db.query("SELECT * FROM license_keys WHERE code=?").get(code);
    if (!row) return fail("This key was not found. Check every letter, or ask the seller.");
    if (row.status === "blocked") return fail("This key is blocked. Contact the seller on WhatsApp.");
    if (row.account_id && row.account_id !== account.id) return fail("This key already belongs to another account. One key = one customer.");
    if (row.account_id === account.id && row.status === "active") return json({ ok: true, license: licenseFor(account), message: "This key is already active on your account." });
    const expires = row.duration_days ? now() + row.duration_days * 86400000 : null;
    db.query("UPDATE license_keys SET status='active', account_id=?, activated_at=?, expires_at=? WHERE id=?").run(account.id, now(), expires, row.id);
    audit("key_activated", `${account.contact} · ${row.plan_key}`);
    return json({ ok: true, license: licenseFor(account), message: "Key accepted. Your app is open now." });
  }

  // ---- Connect Facebook (Facebook Login; no token copy/paste) ----
  // One Facebook ID can bring many Pages: after Allow, every Page from that
  // ID is listed with checkboxes + Select All, and each selected Page gets
  // its own Page card (own source, own times). Another Facebook ID can be
  // connected later the same way. Page tokens stay encrypted on the server
  // and are never sent to the browser or written to logs.
  const sameOrigin = () => {
    const origin = req.headers.get("origin");
    if (!origin) return true;
    try { return new URL(origin).host === (req.headers.get("x-forwarded-host") || req.headers.get("host") || new URL(req.url).host); } catch { return false; }
  };
  const work = () => needActive(account) ? null : fail("Your license is not active. Enter your key, or contact the seller to renew. Your data is safe.", 403);
  const fbRedirect = (params) => new Response(null, { status: 302, headers: { location: `/?${new URLSearchParams(params)}` } });
  if (path === "/api/facebook/status") {
    const cfg = facebookConfig();
    const out = { configured: !!cfg };
    if (ownerOnly()) {
      out.appId = cfg?.appId || "";
      out.secretSaved = !!cfg;
      out.configurationId = cfg?.configurationId || "";
      out.source = cfg?.source || null;
      out.redirectUri = facebookRedirectUri(req);
    }
    return json(out);
  }
  if (path === "/api/facebook/connect/start" && req.method === "POST") {
    if (!sameOrigin()) return fail("Please start Connect Facebook ID from inside RozPage.", 403);
    if (!needActive(account)) return fail("Your license is not active. Enter your key first, then connect your Facebook ID.", 403);
    const cfg = facebookConfig();
    if (!cfg) return fail(fbSetupMessage, 409);
    db.query("DELETE FROM fb_oauth_states WHERE expires_at<?").run(now());
    const state = randomBytes(32).toString("base64url");
    db.query("INSERT INTO fb_oauth_states(state_hash,account_id,session_id,expires_at,created_at) VALUES(?,?,?,?,?)")
      .run(sha256(state), account.id, auth.session.id, now() + 10 * 60000, now());
    const params = {
      client_id: cfg.appId, redirect_uri: facebookRedirectUri(req), state,
      response_type: "code",
    };
    // Login for Business: config_id carries the Page permissions and Meta
    // rejects scope with it. Classic apps keep the scope fallback.
    if (cfg.configurationId) params.config_id = cfg.configurationId;
    else params.scope = FB_SCOPES;
    const url = `${FB_DIALOG}?${new URLSearchParams(params)}`;
    return json({ url });
  }
  if (path === "/api/facebook/connect/callback") {
    const url = new URL(req.url);
    const state = url.searchParams.get("state") || "";
    const row = state ? db.query("SELECT * FROM fb_oauth_states WHERE state_hash=?").get(sha256(state)) : null;
    if (!row || row.account_id !== account.id || row.session_id !== auth.session.id || row.expires_at < now())
      return fbRedirect({ fb: "error", msg: "That Facebook connection link expired or does not match your RozPage login. Tap Connect Facebook ID and try again." });
    db.query("DELETE FROM fb_oauth_states WHERE state_hash=?").run(row.state_hash);
    if (url.searchParams.get("error"))
      return fbRedirect({ fb: "error", msg: "Facebook connection was cancelled. No Page was added. You can tap Connect Facebook ID again." });
    const code = url.searchParams.get("code") || "";
    const cfg = facebookConfig();
    if (!code || !cfg) return fbRedirect({ fb: "error", msg: fbSetupMessage });
    try {
      const redirectUri = facebookRedirectUri(req);
      const short = await graphJson(`${GRAPH}/oauth/access_token?${new URLSearchParams({
        client_id: cfg.appId, client_secret: cfg.appSecret, redirect_uri: redirectUri, code,
      })}`);
      if (!short.access_token) throw new Error("Facebook did not return a login token. Tap Connect Facebook ID and try again.");
      const long = await graphJson(`${GRAPH}/oauth/access_token?${new URLSearchParams({
        grant_type: "fb_exchange_token", client_id: cfg.appId, client_secret: cfg.appSecret, fb_exchange_token: short.access_token,
      })}`);
      const userToken = long.access_token || short.access_token;
      const me = await graphJson(`${GRAPH}/me?fields=id,name,picture.type(large)`, { headers: { authorization: `Bearer ${userToken}` } });
      if (!me.id) throw new Error("Facebook did not return your Facebook ID. Tap Connect Facebook ID and try again.");
      try {
        const perms = await graphJson(`${GRAPH}/me/permissions`, { headers: { authorization: `Bearer ${userToken}` } });
        const granted = new Set((perms.data || []).filter((x) => x.status === "granted").map((x) => x.permission));
        // Missing (declined or never granted) Page permission is its own
        // problem — never report it as "no Pages found" further down.
        const needed = ["pages_show_list", "pages_manage_posts"].filter((x) => !granted.has(x));
        if (needed.length) throw new Error(`Facebook permission was not allowed (${needed.join(", ")}). Tap Connect Facebook ID again and Allow Page access, or RozPage cannot list and post to your Pages.`);
      } catch (e) { if (/permission was not allowed/.test(e.message)) throw e; }
      const fbUser = { id: String(me.id), name: String(me.name || "Facebook ID").slice(0, 120),
        avatar: me.picture?.data?.url || null };
      db.query(`INSERT INTO fb_identities(account_id,fb_user_id,name,avatar_url,status,connected_at,last_connected_at)
        VALUES(?,?,?,?, 'connected',?,?) ON CONFLICT(account_id,fb_user_id) DO UPDATE SET
        name=excluded.name, avatar_url=excluded.avatar_url, status='connected', last_connected_at=excluded.last_connected_at`)
        .run(account.id, fbUser.id, fbUser.name, fbUser.avatar, now(), now());
      const found = [];
      let next = `${GRAPH}/me/accounts?fields=id,name,category,access_token&limit=100`;
      for (let hop = 0; next && hop < 50; hop++) {
        const data = await graphJson(next, { headers: { authorization: `Bearer ${userToken}` } });
        for (const p of data.data || []) if (p.id && p.access_token) found.push(p);
        next = data.paging?.next || null;
      }
      if (!found.length)
        return fbRedirect({ fb: "error", msg: "Facebook login worked, but no Page was found for this Facebook ID. Use the Facebook ID that is admin of your Pages, and select your Pages on the Facebook Allow screen." });
      db.query("DELETE FROM fb_pending_pages WHERE account_id=?").run(account.id);
      for (const p of found) {
        db.query(`INSERT INTO fb_pending_pages(account_id,page_id,name,category,token_enc,token_last4,expires_at,created_at,fb_user_id,fb_user_name,fb_user_avatar)
          VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(account_id,page_id) DO UPDATE SET name=excluded.name, category=excluded.category,
          token_enc=excluded.token_enc, token_last4=excluded.token_last4, expires_at=excluded.expires_at,
          fb_user_id=excluded.fb_user_id, fb_user_name=excluded.fb_user_name, fb_user_avatar=excluded.fb_user_avatar`)
          .run(account.id, String(p.id), String(p.name || "Facebook Page").slice(0, 120), p.category || null,
            encryptToken(String(p.access_token)), String(p.access_token).slice(-4), now() + 30 * 60000, now(),
            fbUser.id, fbUser.name, fbUser.avatar);
      }
      logActivity(account.id, "facebook", `Facebook ID connected: ${fbUser.name}. ${found.length} Page(s) found — choose which Pages to add.`);
      return fbRedirect({ fb: "choose" });
    } catch (e) {
      const message = String(e.message || e).replace(/access_token=[^&\s]+/gi, "access_token=hidden").slice(0, 400);
      return fbRedirect({ fb: "error", msg: `Facebook connection did not finish. ${message}` });
    }
  }
  if (path === "/api/facebook/pending") {
    db.query("DELETE FROM fb_pending_pages WHERE expires_at<?").run(now());
    const lic = licenseFor(account);
    const existing = new Set(db.query("SELECT page_id FROM pages WHERE account_id=?").all(account.id).map((r) => r.page_id));
    return json({
      pages: db.query("SELECT id,page_id,name,category,expires_at FROM fb_pending_pages WHERE account_id=? ORDER BY name").all(account.id)
        .map((p) => ({ ...p, alreadyAdded: existing.has(p.page_id) })),
      currentPages: existing.size, maxPages: lic.maxPages, planName: lic.planName || "",
    });
  }
  if (path === "/api/facebook/pending/clear" && req.method === "POST") {
    if (!sameOrigin()) return fail("Please do this from inside RozPage.", 403);
    db.query("DELETE FROM fb_pending_pages WHERE account_id=?").run(account.id);
    return json({ ok: true });
  }
  if (path === "/api/facebook/pending/select" && req.method === "POST") {
    if (!sameOrigin()) return fail("Please do this from inside RozPage.", 403);
    if (!needActive(account)) return fail("Your license is not active. Enter your key first, then connect your Facebook ID.", 403);
    const wanted = [...new Set((Array.isArray(body.pageIds) ? body.pageIds : []).map(String))];
    if (!wanted.length) return fail("Tick at least one Page, then tap Connect selected Pages.");
    db.query("DELETE FROM fb_pending_pages WHERE expires_at<?").run(now());
    const pending = wanted.map((id) => db.query("SELECT * FROM fb_pending_pages WHERE account_id=? AND page_id=?").get(account.id, id));
    if (pending.some((p) => !p)) return fail("That Page list expired. Tap Connect Facebook ID again and choose your Pages.");
    const lic = licenseFor(account);
    const current = db.query("SELECT COUNT(*) n FROM pages WHERE account_id=?").get(account.id).n;
    const newOnes = pending.filter((p) => !db.query("SELECT id FROM pages WHERE account_id=? AND page_id=?").get(account.id, p.page_id));
    if (current + newOnes.length > lic.maxPages)
      return fail(`Your ${lic.planName} plan allows ${lic.maxPages} Pages. You already have ${current}, so you can add ${Math.max(0, lic.maxPages - current)} more now. Untick some Pages, or ask the seller to upgrade your plan. Nothing was added.`);
    const made = [];
    for (const p of pending) {
      const existing = db.query("SELECT * FROM pages WHERE account_id=? AND page_id=?").get(account.id, p.page_id);
      if (existing) {
        db.query(`UPDATE pages SET label=?, fb_name=?, category=?, token_enc=?, token_last4=?, last_test_status='not_tested',
          fb_user_id=?, fb_user_name=?, fb_user_avatar=?, connection_status='connected', connected_at=? WHERE id=?`)
          .run(p.name, p.name, p.category, p.token_enc, p.token_last4, p.fb_user_id, p.fb_user_name, p.fb_user_avatar, now(), existing.id);
        made.push(existing.id);
      } else {
        const info = db.query(`INSERT INTO pages(account_id,label,page_id,token_enc,token_last4,fb_name,category,fb_user_id,fb_user_name,fb_user_avatar,connection_status,connected_at,created_at)
          VALUES(?,?,?,?,?,?,?,?,?,?, 'connected',?,?)`)
          .run(account.id, p.name, p.page_id, p.token_enc, p.token_last4, p.name, p.category, p.fb_user_id, p.fb_user_name, p.fb_user_avatar, now(), now());
        made.push(Number(info.lastInsertRowid));
      }
      db.query("DELETE FROM fb_pending_pages WHERE id=?").run(p.id);
    }
    const results = [];
    for (const id of made) {
      const page = db.query("SELECT * FROM pages WHERE id=?").get(id);
      const test = await testPageToken(page);
      results.push({ page: pageView(db.query("SELECT * FROM pages WHERE id=?").get(id)), test });
    }
    const okCount = results.filter((r) => r.test.ok).length;
    logActivity(account.id, "facebook", `${made.length} Page(s) connected with Facebook login. ${okCount} tested OK.`);
    return json({ ok: true, pages: results, message: `${made.length} Page(s) connected. ${okCount} tested OK. Now give each Page its own source and times in Step 2.` });
  }


  if (path === "/api/facebook/identities") {
    return json({ identities: db.query("SELECT * FROM fb_identities WHERE account_id=? ORDER BY name").all(account.id).map(fbIdentityView) });
  }
  if (path === "/api/facebook/disconnect-id" && req.method === "POST") {
    if (!sameOrigin()) return fail("Please do this from inside RozPage.", 403);
    if (body.confirm !== true) return fail("Please confirm disconnecting this Facebook ID.");
    const ident = db.query("SELECT * FROM fb_identities WHERE id=? AND account_id=?").get(Number(body.id), account.id);
    if (!ident) return fail("Facebook ID not found.", 404);
    // Remove the connection, keep Page cards + posted history for records.
    const pageRows = db.query("SELECT id FROM pages WHERE account_id=? AND fb_user_id=?").all(account.id, ident.fb_user_id);
    for (const p of pageRows) {
      db.query("UPDATE sources SET status='paused', problem_message='Facebook ID disconnected. Reconnect this ID to start again.', updated_at=? WHERE page_row_id=?").run(now(), p.id);
    }
    db.query("UPDATE pages SET connection_status='disconnected', token_enc='', last_test_status='disconnected', last_test_message='Facebook ID disconnected. Reconnect this ID to refresh this Page.' WHERE account_id=? AND fb_user_id=?")
      .run(account.id, ident.fb_user_id);
    db.query("UPDATE fb_identities SET status='disconnected' WHERE id=?").run(ident.id);
    db.query("DELETE FROM fb_pending_pages WHERE account_id=? AND fb_user_id=?").run(account.id, ident.fb_user_id);
    logActivity(account.id, "facebook", `Facebook ID disconnected: ${ident.name}. ${pageRows.length} Page connection(s) removed; posted history kept.`);
    return json({ ok: true, message: `${ident.name} disconnected. ${pageRows.length} Page connection(s) removed and uploading paused. Posted history is kept. Reconnect this ID any time to refresh its Pages.` });
  }

  // ---- Connect TikTok (multiple accounts, one login at a time) ----
  const ttRedirect = (params) => new Response(null, { status: 302, headers: { location: `/?${new URLSearchParams(params)}` } });
  const ownTikTok = (id) => db.query("SELECT * FROM tiktok_accounts WHERE id=? AND account_id=?").get(Number(id), account.id);
  if (path === "/api/tiktok/status") {
    if (!needActive(account)) return fail("Your license is not active. Enter your key first.", 403);
    const cfg = tiktokConfig();
    const out = { configured: !!cfg, audited: tiktokAudited(), auditNote: "Before TikTok audits this app, posts are private (Only me), posting accounts must be private, and at most 5 users can post in 24 hours. Public automatic posting starts after TikTok app review + Direct Post audit." };
    if (ownerOnly()) { out.clientKeyMask = tiktokKeyMask(cfg?.clientKey || ""); out.keyProblem = cfg ? tiktokKeyProblem(cfg.clientKey) : null; out.secretSaved = !!cfg; out.source = cfg?.source || null; out.redirectUri = tiktokRedirectUri(req); }
    return json(out);
  }
  if (path === "/api/tiktok/connect/start" && req.method === "POST") {
    if (!sameOrigin()) return fail("Please start Connect TikTok from inside RozPage.", 403);
    if (!needActive(account)) return fail("Your license is not active. Enter your key first, then connect TikTok.", 403);
    const cfg = tiktokConfig();
    if (!cfg) return fail(ttSetupMessage, 409);
    const keyProblem = tiktokKeyProblem(cfg.clientKey);
    if (keyProblem) return fail(`TikTok will reject this Client Key. Owner: open Admin \u2192 TikTok Setup and fix it. ${keyProblem}`, 409);
    db.query("DELETE FROM tt_oauth_states WHERE expires_at<?").run(now());
    const state = randomBytes(32).toString("base64url");
    db.query("INSERT INTO tt_oauth_states(state_hash,account_id,session_id,expires_at,created_at) VALUES(?,?,?,?,?)")
      .run(sha256(state), account.id, auth.session.id, now() + 10 * 60000, now());
    const url = `${TT_AUTH}?${new URLSearchParams({ client_key: cfg.clientKey, scope: TT_SCOPES, response_type: "code", redirect_uri: tiktokRedirectUri(req), state })}`;
    return json({ url });
  }
  if (path === "/api/tiktok/connect/callback") {
    const url = new URL(req.url);
    const state = url.searchParams.get("state") || "";
    const row = state ? db.query("SELECT * FROM tt_oauth_states WHERE state_hash=?").get(sha256(state)) : null;
    if (!row || row.account_id !== account.id || row.session_id !== auth.session.id || row.expires_at < now())
      return ttRedirect({ tt: "error", msg: "That TikTok connection link expired or does not match your RozPage login. Tap Connect TikTok and try again." });
    db.query("DELETE FROM tt_oauth_states WHERE state_hash=?").run(row.state_hash);
    if (url.searchParams.get("error"))
      return ttRedirect({ tt: "error", msg: "TikTok connection was cancelled. No account was added. You can tap Connect TikTok again." });
    const code = url.searchParams.get("code") || "";
    if (!code || !tiktokConfig()) return ttRedirect({ tt: "error", msg: ttSetupMessage });
    try {
      const d = await tiktokTokenRequest({ code, grant_type: "authorization_code", redirect_uri: tiktokRedirectUri(req) });
      const scopes = String(d.scope || "").split(",").map((x) => x.trim());
      if (!scopes.includes("video.publish"))
        return ttRedirect({ tt: "error", msg: "TikTok login worked, but posting permission was not allowed. Tap Connect TikTok again and allow video posting." });
      const existing = db.query("SELECT * FROM tiktok_accounts WHERE account_id=? AND open_id=?").get(account.id, String(d.open_id));
      const lic = licenseFor(account);
      if (!existing) {
        const count = db.query("SELECT COUNT(*) n FROM tiktok_accounts WHERE account_id=?").get(account.id).n;
        if (count >= lic.maxPages)
          return ttRedirect({ tt: "error", msg: `Your ${lic.planName} plan allows ${lic.maxPages} TikTok accounts. You already have ${count}. Ask the seller to upgrade your plan. This account was not added.` });
      }
      let acctId;
      if (existing) {
        acctId = existing.id;
        saveTikTokTokens(acctId, d);
      } else {
        const info = db.query(`INSERT INTO tiktok_accounts(account_id,open_id,access_enc,refresh_enc,scope,access_expires_at,refresh_expires_at,start_date,created_at,updated_at)
          VALUES(?,?,?,?,?,?,?,?,?,?)`).run(account.id, String(d.open_id), encryptToken(d.access_token), encryptToken(d.refresh_token),
          String(d.scope || ""), now() + (Number(d.expires_in) || 7200) * 1000,
          now() + (Number(d.refresh_expires_in) || 180 * 86400) * 1000,
          new Date().toISOString().slice(0, 10), now(), now());
        acctId = Number(info.lastInsertRowid);
      }
      let acct = db.query("SELECT * FROM tiktok_accounts WHERE id=?").get(acctId);
      // Basic profile (display name + avatar), then creator info for the
      // posting screen (username, privacy options, interaction settings).
      try {
        const { data } = await tiktokAuthed(acct, (token) => tiktokJson(
          `${TT_API}/v2/user/info/?fields=${encodeURIComponent("open_id,avatar_url,display_name")}`,
          { headers: { authorization: `Bearer ${token}` } }));
        const u = data.data?.user || {};
        if (u.display_name || u.avatar_url)
          db.query("UPDATE tiktok_accounts SET display_name=COALESCE(?,display_name), avatar_url=COALESCE(?,avatar_url), updated_at=? WHERE id=?")
            .run(u.display_name || null, u.avatar_url || null, now(), acctId);
      } catch { /* creator info below still identifies the account */ }
      acct = db.query("SELECT * FROM tiktok_accounts WHERE id=?").get(acctId);
      const fetched = await fetchTikTokCreator(acct); acct = fetched.row;
      logActivity(account.id, "tiktok", `TikTok account connected: ${acct.display_name}${acct.username ? " (@" + acct.username + ")" : ""}.`);
      return ttRedirect({ tt: "connected", msg: `TikTok account connected: ${acct.display_name}. Now add its videos, choose privacy, and tap Start uploading. To add another TikTok account, tap Connect TikTok again — log out of TikTok in the browser first if the same account opens.` });
    } catch (e) {
      return ttRedirect({ tt: "error", msg: `TikTok connection did not finish. ${ttCleanError(e.message)}` });
    }
  }
  if (path === "/api/tiktok/creator-info" && req.method === "POST") {
    if (!sameOrigin()) return fail("Please do this from inside RozPage.", 403);
    const acct = ownTikTok(body.id); if (!acct) return fail("TikTok account not found.", 404);
    try {
      const fetched = await fetchTikTokCreator(acct);
      return json({ ok: true, account: tiktokAccountView(fetched.row), creator: fetched.creator,
        message: "TikTok account settings refreshed. Choose the privacy level yourself — there is no default." });
    } catch (e) { return fail(ttCleanError(e.message), 502); }
  }
  if (path === "/api/tiktok/plan" && req.method === "POST") {
    if (!sameOrigin()) return fail("Please do this from inside RozPage.", 403);
    const blocked = work(); if (blocked) return blocked;
    const acct = ownTikTok(body.id); if (!acct) return fail("TikTok account not found.", 404);
    const perDay = Math.min(3, Math.max(1, Number(body.videosPerDay) || 1));
    let times = (Array.isArray(body.times) ? body.times : []).filter((t) => /^\d{2}:\d{2}$/.test(t)).slice(0, perDay);
    while (times.length < perDay) times.push(["09:00", "14:00", "19:00"][times.length] || "19:00");
    const privacy = String(body.privacyLevel || "").trim() || null;
    if (privacy && !["PUBLIC_TO_EVERYONE", "MUTUAL_FOLLOW_FRIENDS", "FOLLOWER_OF_CREATOR", "SELF_ONLY"].includes(privacy))
      return fail("Choose a correct TikTok privacy level.");
    const disclosure = body.commercialDisclosure === true;
    const brandOrganic = disclosure && body.brandOrganic === true;
    const brandContent = disclosure && body.brandContent === true;
    if (disclosure && !brandOrganic && !brandContent)
      return fail("Commercial content is on. Tick Your brand, Branded content, or both.");
    if (brandContent && privacy === "SELF_ONLY")
      return fail("Branded content cannot be private (Only me). Choose another privacy level.");
    const action = body.action === "start" ? "start" : body.action === "pause" ? "pause" : "save";
    const sourceType = body.sourceType === "upload" ? "upload" : body.sourceType === "link" ? "link" : (acct.source_type || "link");
    const category = VIDEO_CATEGORIES.includes(body.category) ? body.category : (acct.category || "Funny");
    if (action === "start") {
      if (!privacy) return fail("Choose who can watch first. TikTok does not allow a ready-selected choice.");
      if (!tiktokAudited() && privacy !== "SELF_ONLY")
        return fail("TikTok approval is not finished yet. For test posting choose Only me, and make this TikTok account private. Public posting starts after TikTok App Review + Direct Post Audit.");
      if (body.musicConsent !== true) return fail("Tick the agreement box first, then tap Start Uploading.");
      const ready = db.query("SELECT COUNT(*) n FROM tiktok_queue WHERE tiktok_account_id=? AND selected=1 AND COALESCE(kind,'link')=? AND status IN ('waiting','failed')").get(acct.id, sourceType).n;
      if (!ready) return fail(sourceType === "upload" ? "Upload at least one My Video first, then tap Start Uploading." : "Add source videos first: paste your source link and tap Find Videos, then tap Start Uploading.");
      const creator = acct.creator_json ? JSON.parse(acct.creator_json) : null;
      if (creator?.privacy_level_options?.length && !creator.privacy_level_options.includes(privacy))
        return fail(`TikTok does not allow that privacy level for this account. Allowed: ${creator.privacy_level_options.join(", ")}. Tap Refresh TikTok settings and choose again.`);
    }
    db.query(`UPDATE tiktok_accounts SET videos_per_day=?, times=?, start_date=?, tz_offset_minutes=?, caption=?, privacy_level=?,
      allow_comment=?, allow_duet=?, allow_stitch=?, commercial_disclosure=?, brand_organic=?, brand_content=?, ai_generated=?,
      music_consent_at=?, plan_status=?, source_type=?, category=?, custom_category=?, fixed_hashtags=?, updated_at=? WHERE id=?`).run(
      perDay, JSON.stringify(times),
      /^\d{4}-\d{2}-\d{2}$/.test(body.startDate || "") ? body.startDate : (acct.start_date || new Date().toISOString().slice(0, 10)),
      Math.max(-720, Math.min(840, Number(body.tzOffsetMinutes ?? acct.tz_offset_minutes ?? 300))),
      String(body.caption ?? acct.caption ?? "").slice(0, 2200), privacy,
      body.allowComment === true ? 1 : 0, body.allowDuet === true ? 1 : 0, body.allowStitch === true ? 1 : 0,
      disclosure ? 1 : 0, brandOrganic ? 1 : 0, brandContent ? 1 : 0, body.aiGenerated === true ? 1 : 0,
      action === "start" ? now() : (body.musicConsent === true ? now() : acct.music_consent_at),
      action === "start" ? "running" : action === "pause" ? "paused" : acct.plan_status,
      sourceType, category, String(body.customCategory ?? acct.custom_category ?? "").trim().slice(0, 40),
      String(body.fixedHashtags ?? acct.fixed_hashtags ?? "").slice(0, 200), now(), acct.id);
    const fresh = db.query("SELECT * FROM tiktok_accounts WHERE id=?").get(acct.id);
    reslotTikTok(fresh);
    return json({ ok: true, account: tiktokAccountView(db.query("SELECT * FROM tiktok_accounts WHERE id=?").get(acct.id)),
      message: action === "start" ? "TikTok uploading is ON. RozPage will post at your times, even if you close the app. Before TikTok approval, posts stay private (Only me)."
        : action === "pause" ? "TikTok uploading paused for this account." : "TikTok plan saved." });
  }
  if (path === "/api/tiktok/queue") {
    const url = new URL(req.url);
    const acct = ownTikTok(url.searchParams.get("accountId")); if (!acct) return fail("TikTok account not found.", 404);
    const kind = url.searchParams.get("kind") === "upload" ? "upload" : "link";
    const items = db.query(`SELECT * FROM tiktok_queue WHERE tiktok_account_id=? AND COALESCE(kind,'link')=?
      AND status IN ('waiting','failed','working','processing') ORDER BY sort_order, COALESCE(scheduled_at,9999999999999), id LIMIT 500`).all(acct.id, kind)
      .map(it => { const c = ttCaptionFor(it, acct); const { file_name, ...safe } = it;
        return { ...safe, video_url: it.kind === "upload" ? "" : it.video_url,
          thumbUrl: it.thumb_name ? `/api/tiktok/my-videos/thumb?id=${it.id}` : it.thumbnail_url,
          postTitle: c.title, postCaption: c.caption, captionEdited: !!it.caption_edited }; });
    return json({ items, total: items.length, kind });
  }
  if (path === "/api/tiktok/source" && req.method === "POST") {
    if (!sameOrigin()) return fail("Please do this from inside RozPage.", 403);
    const blocked = work(); if (blocked) return blocked;
    const acct = ownTikTok(body.id); if (!acct) return fail("TikTok account not found.", 404);
    const input = String(body.input || "").trim().slice(0, 800);
    if (!/^https?:\/\//.test(input)) return fail("Paste the full source link. Example: https://www.tiktok.com/@youraccount");
    if (body.rights !== true) return fail("Please tick the box first: this is my own account, or I have permission to post these videos.");
    const platform = ttPlatformOf(input);
    if (!platform && !/\.mp4($|\?)/i.test(input)) return fail("Paste a TikTok, YouTube Shorts or Instagram link. Only short vertical videos are used.");
    db.query("UPDATE tiktok_accounts SET source_input=?, source_platform=?, source_type='link', updated_at=? WHERE id=?")
      .run(input, platform, now(), acct.id);
    const fresh = db.query("SELECT * FROM tiktok_accounts WHERE id=?").get(acct.id);
    if (body.scan === false) return json({ ok: true, account: tiktokAccountView(fresh), message: "Source link saved." });
    scanTikTokSource(fresh).catch(() => {});
    return json({ ok: true, account: tiktokAccountView(fresh), message: "Finding short vertical videos… this can take a little time. Videos will appear in See Videos." });
  }
  if (path === "/api/tiktok/source/scan") {
    const url = new URL(req.url);
    const acct = ownTikTok(url.searchParams.get("id")); if (!acct) return fail("TikTok account not found.", 404);
    return json({ status: acct.scan_status, found: acct.scan_found, error: acct.scan_error, account: tiktokAccountView(acct) });
  }
  if (path === "/api/tiktok/my-videos/thumb") {
    const url = new URL(req.url);
    const item = db.query("SELECT * FROM tiktok_queue WHERE id=? AND account_id=? AND kind='upload'").get(Number(url.searchParams.get("id")), account.id);
    const full = item?.thumb_name ? uploadFilePath({ file_name: item.thumb_name }) : null;
    if (!full || !existsSync(full)) return fail("Thumbnail not found.", 404);
    return new Response(Bun.file(full), { headers: { "content-type": item.mime_type?.startsWith("image/") ? item.mime_type : "image/jpeg", "cache-control": "private, max-age=3600" } });
  }
  if (path === "/api/tiktok/my-videos/upload" && req.method === "POST") {
    if (!sameOrigin()) return fail("Please upload from inside RozPage.", 403);
    const blocked = work(); if (blocked) return blocked;
    let form; try { form = await req.formData(); } catch { return fail("Upload did not arrive. Check internet and tap Upload again. Your saved videos are safe."); }
    if (form.get("rights") !== "true") return fail("Please tick the box first: these are my own videos, or I have permission to post them.");
    const acct = ownTikTok(form.get("accountId")); if (!acct) return fail("Choose one of your TikTok accounts first.", 404);
    const category = VIDEO_CATEGORIES.includes(form.get("category")) ? form.get("category") : (acct.category || "Funny");
    const customCategory = String(form.get("customCategory") || acct.custom_category || "").trim().slice(0, 40);
    db.query("UPDATE tiktok_accounts SET category=?, custom_category=?, source_type='upload', updated_at=? WHERE id=?").run(category, customCategory, now(), acct.id);
    const files = form.getAll("videos").filter(f => f && typeof f.arrayBuffer === "function");
    if (!files.length) return fail("Tap Choose videos and pick at least one video from your phone.");
    if (files.length > 100) return fail("Please upload at most 100 videos at one time. Then upload the next batch.");
    const limit = myVideoLimit(account); let used = myVideoUsed(account.id);
    let added = 0, skipped = 0; const errors = [];
    const exts = { ".mp4":"video/mp4", ".mov":"video/quicktime", ".m4v":"video/x-m4v", ".webm":"video/webm", ".mkv":"video/x-matroska" };
    for (const file of files) {
      const original = String(file.name || "video.mp4").split(/[\\/]/).pop().slice(0, 160);
      const ext = extname(original).toLowerCase();
      if (!exts[ext]) { skipped++; errors.push(`${original}: only MP4/MOV/M4V/WEBM/MKV videos or JPG/PNG/WEBP photos are allowed.`); continue; }
      if (!file.size) { skipped++; errors.push(`${original}: this file is empty.`); continue; }
      if (file.size > MY_VIDEO_MAX_BYTES) { skipped++; errors.push(`${original}: too big. One video can be up to ${Math.round(MY_VIDEO_MAX_BYTES/1048576)} MB.`); continue; }
      if (used >= limit) { skipped++; errors.push(`${original}: your plan saved-video limit is full (${used}/${limit}). Wait for videos to post, delete some, or upgrade.`); continue; }
      const bytes = Buffer.from(await file.arrayBuffer());
      const isImg = exts[ext].startsWith("image/");
      const magicOk = isImg ? (ext === ".png" ? bytes.subarray(0,4).equals(Buffer.from([0x89,0x50,0x4e,0x47]))
        : ext === ".webp" ? bytes.subarray(0,4).toString() === "RIFF" : bytes[0] === 0xff && bytes[1] === 0xd8)
        : ext === ".webm" || ext === ".mkv" ? bytes.subarray(0,4).equals(Buffer.from([0x1a,0x45,0xdf,0xa3]))
        : bytes.subarray(4,8).toString() === "ftyp";
      if (!magicOk) { skipped++; errors.push(`${original}: this does not look like a real video/photo file.`); continue; }
      const hash = createHash("sha256").update(bytes).digest("hex");
      if (ttDuplicate(acct.id, `file:${hash}`)) {
        skipped++; errors.push(`${original}: already saved, scheduled or posted on this TikTok account, so RozPage will not post it again.`); continue;
      }
      const rel = join(String(account.id), `tt-${acct.id}`, `${hash.slice(0,16)}-${randomBytes(8).toString("hex")}${ext}`);
      const full = uploadFilePath({ file_name: rel });
      mkdirSync(join(DATA_DIR, "my-videos", String(account.id), `tt-${acct.id}`), { recursive: true });
      await Bun.write(full, bytes);
      let thumbName = isImg ? rel : null;
      try { if (!isImg) {
        const thumbRel = rel.replace(/\.[^.]+$/, ".jpg"); const thumbFull = uploadFilePath({ file_name: thumbRel });
        const proc = Bun.spawn(["ffmpeg","-y","-ss","0.5","-i",full,"-frames:v","1","-vf","scale=320:-2",thumbFull], { stdout:"ignore", stderr:"ignore" });
        const timer = setTimeout(() => { try { proc.kill(); } catch {} }, 15000);
        await proc.exited; clearTimeout(timer);
        if (existsSync(thumbFull)) thumbName = thumbRel; }
      } catch {}
      const maxSort = db.query("SELECT COALESCE(MAX(sort_order),0) m FROM tiktok_queue WHERE tiktok_account_id=? AND kind='upload'").get(acct.id).m;
      db.query(`INSERT INTO tiktok_queue(account_id,tiktok_account_id,video_url,title,kind,file_name,thumb_name,file_hash,file_size,original_name,sort_order,created_at,updated_at)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(account.id, acct.id, `myvideo://${hash}`, original.replace(/\.[^.]+$/,""), "upload", rel, thumbName, hash, bytes.length, original, maxSort + 1, now(), now());
      added++; used++;
    }
    const fresh = db.query("SELECT * FROM tiktok_accounts WHERE id=?").get(acct.id);
    reslotTikTok(fresh);
    const freshLimit = myVideoLimit(account);
    return json({ ok: true, added, skipped, errors: errors.slice(0, 20), accountId: acct.id,
      used: myVideoUsed(account.id), limit: freshLimit === Infinity ? null : freshLimit,
      message: `${added} video(s) saved in My Videos for ${acct.display_name}.${skipped ? ` ${skipped} skipped.` : ""}` });
  }
  if (path === "/api/tiktok/queue/add" && req.method === "POST") {
    if (!sameOrigin()) return fail("Please do this from inside RozPage.", 403);
    const blocked = work(); if (blocked) return blocked;
    if (body.rights !== true) return fail("Please tick the box first: these are your own videos, or you have permission to post them.");
    const acct = ownTikTok(body.accountId ?? body.id); if (!acct) return fail("TikTok account not found.", 404);
    const links = [...new Set(String(body.links || "").split(/\s+/).map((x) => x.trim()).filter((x) => /^https?:\/\//.test(x)))].slice(0, 1000);
    if (!links.length) return fail("Paste at least one full video link, one per line. TikTok video links and direct .mp4 links work in this version.");
    let added = 0, skipped = 0;
    for (const link of links) {
      if (ttDuplicate(acct.id, videoFingerprint(link))) { skipped++; continue; }
      const r = db.query("INSERT OR IGNORE INTO tiktok_queue(account_id,tiktok_account_id,video_url,caption,kind,created_at,updated_at) VALUES(?,?,?,?,?,'link',?,?)")
        .run(account.id, acct.id, link.slice(0, 800), String(body.caption || "").slice(0, 2200), now(), now());
      r.changes ? added++ : skipped++;
    }
    reslotTikTok(acct);
    return json({ ok: true, added, skipped, message: `${added} video(s) added for ${acct.display_name}.${skipped ? ` ${skipped} were already there, so they were not added twice.` : ""}` });
  }
  if (path === "/api/tiktok/queue/update" && req.method === "POST") {
    if (!sameOrigin()) return fail("Please do this from inside RozPage.", 403);
    const item = db.query("SELECT * FROM tiktok_queue WHERE id=? AND account_id=?").get(Number(body.id), account.id);
    if (!item) return fail("Video not found.", 404);
    if (body.delete) {
      if (item.status === "posted") return fail("This video is already posted on TikTok. Delete it inside TikTok if needed.");
      if (!["waiting","failed"].includes(item.status)) return fail("Only waiting or failed videos can be deleted.", 409);
      ttDeleteUploadFile(item);
      db.query("DELETE FROM tiktok_queue WHERE id=?").run(item.id);
    } else {
    if (body.move === "up" || body.move === "down") {
      const rows = db.query("SELECT * FROM tiktok_queue WHERE tiktok_account_id=? AND COALESCE(kind,'link')=? AND status IN ('waiting','failed','working') ORDER BY sort_order, id").all(item.tiktok_account_id, item.kind || "link");
      const idx = rows.findIndex(r => r.id === item.id); const other = rows[idx + (body.move === "up" ? -1 : 1)];
      if (other) { rows.forEach((r,i)=>db.query("UPDATE tiktok_queue SET sort_order=?, updated_at=? WHERE id=?").run(i+1, now(), r.id));
        db.query("UPDATE tiktok_queue SET sort_order=? WHERE id=?").run(idx + (body.move === "up" ? 0 : 2), item.id);
        db.query("UPDATE tiktok_queue SET sort_order=? WHERE id=?").run(idx + 1, other.id); }
    }
    if (typeof body.title === "string" && item.kind === "upload")
      db.query("UPDATE tiktok_queue SET title=?, original_name=?, caption='', caption_edited=0, updated_at=? WHERE id=?").run(body.title.trim().slice(0,160), body.title.trim().slice(0,160), now(), item.id);
    if (typeof body.selected === "boolean") db.query("UPDATE tiktok_queue SET selected=?, updated_at=? WHERE id=?").run(body.selected ? 1 : 0, now(), item.id);
      if (typeof body.caption === "string") {
        const edited = body.caption.trim().slice(0, 2200);
        db.query("UPDATE tiktok_queue SET caption=?, caption_edited=?, updated_at=? WHERE id=?").run(edited, edited ? 1 : 0, now(), item.id);
      }
    if (body.retry && item.status === "failed") {
        if (item.publish_id) return fail("TikTok already started this post, so RozPage will not start it again. Check the TikTok account first.");
        db.query("DELETE FROM tiktok_video_ledger WHERE queue_id=? AND status='claimed'").run(item.id);
        db.query("UPDATE tiktok_queue SET status='waiting', error=NULL, attempts=0, next_attempt_at=NULL, updated_at=? WHERE id=?").run(now(), item.id);
      }
    }
    const acct = db.query("SELECT * FROM tiktok_accounts WHERE id=?").get(item.tiktok_account_id);
    if (acct) reslotTikTok(acct);
    return json({ ok: true });
  }
  if (path === "/api/tiktok/queue/run" && req.method === "POST") {
    if (!sameOrigin()) return fail("Please do this from inside RozPage.", 403);
    const blocked = work(); if (blocked) return blocked;
    const acct = ownTikTok(body.accountId ?? body.id); if (!acct) return fail("TikTok account not found.", 404);
    const item = db.query(`SELECT * FROM tiktok_queue WHERE tiktok_account_id=? AND selected=1 AND COALESCE(kind,'link')=? AND status IN ('waiting','processing')
      ORDER BY CASE status WHEN 'processing' THEN 0 ELSE 1 END, sort_order, COALESCE(scheduled_at,9999999999999), id LIMIT 1`).get(acct.id, acct.source_type === "upload" ? "upload" : "link");
    if (!item) return json({ ok: true, tried: 0, message: "No waiting video for this TikTok account. Add video links first." });
    const result = await processTikTokItem(item.id);
    return json({ ok: result.ok !== false, tried: 1, result,
      message: result.status === "posted" ? "Posted on TikTok ✓" : result.status === "processing" ? "TikTok is processing the video. RozPage will keep checking."
        : result.error || "TikTok upload finished." });
  }
  if (path === "/api/tiktok/disconnect" && req.method === "POST") {
    if (!sameOrigin()) return fail("Please do this from inside RozPage.", 403);
    const acct = ownTikTok(body.id); if (!acct) return fail("TikTok account not found.", 404);
    const cfg = tiktokConfig();
    if (cfg) {
      try {
        const { token } = await tiktokAccess(acct);
        await tiktokJson(`${TT_API}/v2/oauth/revoke/`, ttForm({ client_key: cfg.clientKey, client_secret: cfg.clientSecret, token }));
      } catch { /* local disconnect still happens; never block removal */ }
    }
    for (const it of db.query("SELECT * FROM tiktok_queue WHERE tiktok_account_id=? AND kind='upload'").all(acct.id)) ttDeleteUploadFile(it);
    db.query("DELETE FROM tiktok_video_ledger WHERE tiktok_account_id=?").run(acct.id);
    db.query("DELETE FROM tiktok_queue WHERE tiktok_account_id=?").run(acct.id);
    db.query("DELETE FROM tiktok_accounts WHERE id=?").run(acct.id);
    logActivity(account.id, "tiktok", `TikTok account disconnected: ${acct.display_name}.`);
    return json({ ok: true, message: `${acct.display_name} disconnected from RozPage. Videos already on TikTok stay on TikTok.` });
  }

  // ---- Customer workspace ----
  if (path === "/api/workspace") {
    reconcileScheduled(); healRateLimitDamage();
    const pagesRows = db.query("SELECT * FROM pages WHERE account_id=? ORDER BY id").all(account.id).map(pageView);
    const sourcesRows = db.query("SELECT * FROM sources WHERE account_id=? AND workflow_id IS NULL ORDER BY id").all(account.id).map((s) => ({
      ...s, times: JSON.parse(s.times || "[]"),
      counts: Object.fromEntries(db.query("SELECT status, COUNT(*) n FROM queue_items WHERE source_id=? GROUP BY status").all(s.id).map((r) => [r.status, r.n])),
      linkCounts: Object.fromEntries(db.query("SELECT status, COUNT(*) n FROM queue_items WHERE source_id=? AND COALESCE(kind,'link')='link' GROUP BY status").all(s.id).map((r) => [r.status, r.n])),
      myCounts: Object.fromEntries(db.query("SELECT status, COUNT(*) n FROM queue_items WHERE source_id=? AND kind='upload' GROUP BY status").all(s.id).map((r) => [r.status, r.n])),
      scheduledUntil: db.query("SELECT MAX(scheduled_at) t FROM queue_items WHERE source_id=? AND status='scheduled'").get(s.id)?.t ?? null,
      storyCounts: Object.fromEntries(db.query("SELECT story_status, COUNT(*) n FROM queue_items WHERE source_id=? GROUP BY story_status").all(s.id).map((r) => [r.story_status, r.n])),
      scheduleWindowDays: 14,
      nextAt: db.query(`SELECT COALESCE(
        (SELECT MIN(scheduled_at) FROM queue_items WHERE source_id=? AND status IN ('waiting','scheduled') AND scheduled_at>?),
        (SELECT MIN(scheduled_at) FROM queue_items WHERE source_id=? AND status='waiting' AND scheduled_at IS NOT NULL)) t`).get(s.id, now(), s.id)?.t ?? null,
    }));
    const fbCounts = {
      total: pagesRows.length,
      connected: pagesRows.filter((p) => p.connectionStatus !== "disconnected").length,
      running: sourcesRows.filter((x) => x.status === "running").length,
      paused: sourcesRows.filter((x) => x.status === "paused").length,
      problem: pagesRows.filter((p) => p.last_test_status === "failed").length + sourcesRows.filter((x) => x.problem_message).length,
      waiting: sourcesRows.reduce((n, x) => n + (x.counts.waiting || 0), 0),
      scheduled: sourcesRows.reduce((n, x) => n + (x.counts.scheduled || 0), 0),
      posted: sourcesRows.reduce((n, x) => n + (x.counts.posted || 0), 0),
      failed: sourcesRows.reduce((n, x) => n + (x.counts.failed || 0), 0),
    };
    const limit = myVideoLimit(account);
    const ttRows = db.query("SELECT * FROM tiktok_accounts WHERE account_id=? ORDER BY id").all(account.id).map(tiktokAccountView);
    const workflowRows = db.query("SELECT * FROM workflows WHERE account_id=? ORDER BY id DESC").all(account.id).map(workflowView);
    const pkDay = new Date(now() + 5*3600000); const dayStart = Date.UTC(pkDay.getUTCFullYear(), pkDay.getUTCMonth(), pkDay.getUTCDate()) - 5*3600000;
    const postedToday = db.query(`SELECT COUNT(*) n FROM queue_items q JOIN sources s ON s.id=q.source_id
      WHERE s.account_id=? AND q.status='posted' AND q.updated_at>=?`).get(account.id, dayStart).n;
    const nextUp = db.query(`SELECT MIN(q.scheduled_at) t FROM queue_items q JOIN sources s ON s.id=q.source_id
      WHERE s.account_id=? AND q.status IN ('waiting','scheduled') AND q.scheduled_at>?`).get(account.id, now())?.t ?? null;
    const wfWaiting = workflowRows.reduce((n,x)=>n+x.counts.waiting+x.counts.scheduled,0);
    const wfFailed = workflowRows.reduce((n,x)=>n+x.counts.failed,0);
    const wfPosted = workflowRows.reduce((n,x)=>n+x.counts.posted,0);
    const dash = { pages: pagesRows.length, workflows: workflowRows.length,
      waiting: fbCounts.waiting + fbCounts.scheduled + wfWaiting, postedToday,
      posted: fbCounts.posted + wfPosted, failed: fbCounts.failed + wfFailed, nextUp };
    return json({ pages: pagesRows, sources: sourcesRows, fbCounts, dash, workflows: workflowRows, categories: VIDEO_CATEGORIES,
      tiktokAccounts: ttRows, tiktokStatus: { configured: !!tiktokConfig(), audited: tiktokAudited() },
      myVideos: { used: myVideoUsed(account.id), limit: limit === Infinity ? null : limit, maxFileMb: Math.round(MY_VIDEO_MAX_BYTES / 1048576) },
      facebookIdentities: db.query("SELECT * FROM fb_identities WHERE account_id=? ORDER BY name").all(account.id).map(fbIdentityView),
      license: licenseFor(account),
      activity: db.query("SELECT * FROM activity_log WHERE account_id=? ORDER BY id DESC LIMIT 50").all(account.id) });
  }
  if (path === "/api/pages/token" && req.method === "POST") {
    if (!sameOrigin()) return fail("Please do this from inside RozPage.", 403);
    const blocked = work(); if (blocked) return blocked;
    if (body.own !== true) return fail("Please tick first: this is my own Page and this is my Page Access Token.");
    const token = String(body.token || "").replace(/\s+/g, "");
    if (token.length < 30) return fail("That token looks too short. Paste the full Page Access Token from Meta. Never send it in chat or a screenshot.");
    let d;
    try { d = await graphJson(`${GRAPH}/me?fields=id,name,category`, { headers: { authorization: `Bearer ${token}` } }); }
    catch (e) { return fail(`Token test failed. ${String(e.message || e).slice(0,300)} Check it is a PAGE Access Token (not a User token), it has not expired, and it has pages_manage_posts permission.`, 400); }
    if (!d.id) return fail("Facebook did not return a Page for this token. Use a Page Access Token, not a User token.");
    const existing = db.query("SELECT * FROM pages WHERE account_id=? AND page_id=?").get(account.id, String(d.id));
    const lic = licenseFor(account);
    const count = db.query("SELECT COUNT(*) n FROM pages WHERE account_id=?").get(account.id).n;
    if (!existing && count >= lic.maxPages) return fail(`Your ${lic.planName} plan allows ${lic.maxPages} Pages and you already have ${count}. Upgrade or disconnect a Page first.`, 403);
    if (existing) {
      db.query(`UPDATE pages SET label=?, fb_name=?, category=?, token_enc=?, token_last4=?, connection_method='token',
        connection_status='connected', connected_at=?, last_test_status='connected', last_test_message=?, last_tested_at=? WHERE id=?`)
        .run(d.name || existing.label, d.name || null, d.category || existing.category, encryptToken(token), token.slice(-4), now(),
          `Connected by Page Access Token to "${d.name || existing.label}".`, now(), existing.id);
    } else {
      db.query(`INSERT INTO pages(account_id,label,page_id,token_enc,token_last4,fb_name,category,connection_method,connection_status,connected_at,last_test_status,last_test_message,last_tested_at,created_at)
        VALUES(?,?,?,?,?,?,?,'token','connected',?,'connected',?,?,?)`)
        .run(account.id, d.name || "Facebook Page", String(d.id), encryptToken(token), token.slice(-4), d.name || null, d.category || null,
          now(), `Connected by Page Access Token to "${d.name || "Facebook Page"}".`, now(), now());
    }
    const page = db.query("SELECT * FROM pages WHERE account_id=? AND page_id=?").get(account.id, String(d.id));
    logActivity(account.id, "page_token_connected", `${page.label}: Page connected with Page Access Token (masked ••••${token.slice(-4)}).`);
    return json({ ok: true, page: pageView(page), message: `Connected ✓ ${page.label} is now in your Pages list, marked Token. The token is encrypted and will never be shown again.` });
  }
  if (path === "/api/pages/disconnect" && req.method === "POST") {
    const p = ownPage(account, body.id); if (!p) return fail("Page not found.", 404);
    db.query("UPDATE pages SET token_enc='', token_last4='', connection_status='disconnected', last_test_status='failed', last_test_message='Disconnected. Token deleted from RozPage.' WHERE id=?").run(p.id);
    db.query("UPDATE sources SET status='paused', problem_message='Page disconnected. Reconnect with Facebook Login or Page Access Token, then tap Start.', updated_at=? WHERE page_row_id=?").run(now(), p.id);
    logActivity(account.id, "page_disconnected", `${p.label}: disconnected, token deleted from RozPage.`);
    return json({ ok: true, message: `${p.label} disconnected. Its token is deleted from RozPage. Videos and history stay saved.` });
  }
  // ---- Advanced Workflows ----
  if (path === "/api/workflows" && req.method === "POST") {
    if (!sameOrigin()) return fail("Please do this from inside RozPage.", 403);
    const blocked = work(); if (blocked) return blocked;
    if (body.rights !== true) return fail("Please tick first: these are my own videos/photos, or I have permission to post them.");
    const kind = body.sourceKind === "my" ? "my" : "link";
    const input = String(body.input || "").trim().slice(0, 800);
    if (kind === "link" && !/^https?:\/\//.test(input)) return fail("Paste the full source link (YouTube, TikTok, Instagram, Google Drive folder or Google Sheet), or choose My Videos / My Photos.");
    const pageIds = [...new Set((Array.isArray(body.pageIds) ? body.pageIds : []).map(Number))].filter(id => ownPage(account, id));
    if (!pageIds.length) return fail("Tick at least one Facebook Page for this Workflow.");
    const lic = licenseFor(account);
    if (pageIds.length > lic.maxPages) return fail(`Your ${lic.planName} plan allows ${lic.maxPages} Pages. You ticked ${pageIds.length}.`, 403);
    const disconnected = pageIds.map(id => ownPage(account, id)).filter(pg => pg.connection_status === "disconnected");
    if (disconnected.length) return fail(`${disconnected.map(pg=>pg.label).join(", ")} is disconnected. Reconnect it first, or untick it.`, 409);
    const perDay = Math.min(3, Math.max(1, Number(body.videosPerDay) || 1));
    let times = (Array.isArray(body.times) ? body.times : []).filter(t => /^\d{2}:\d{2}$/.test(t)).slice(0, perDay);
    while (times.length < perDay) times.push(["09:00","14:00","19:00"][times.length] || "19:00");
    const postAs = ["video","reel","photo","story"].includes(body.postAs) ? body.postAs : "reel";
    const timing = body.timingMode === "asap" ? "asap" : "daily";
    const fields = { name: String(body.name || "My Workflow").trim().slice(0,80) || "My Workflow", kind,
      platform: platformOf(input, kind), input, postAs, story: body.storyEnabled === false ? 0 : 1, timing, perDay,
      times: JSON.stringify(times), capMode: body.captionMode === "custom" ? "custom" : "auto",
      capTpl: String(body.captionTemplate || "").slice(0, 1000),
      tags: String(body.fixedHashtags || "").slice(0,300),
      category: VIDEO_CATEGORIES.includes(body.category) ? body.category : "Funny",
      status: body.start === true ? "running" : "paused" };
    if (fields.capMode === "custom" && !fields.capTpl.trim()) return fail("Write your caption template, for example: {title} — follow for more! #reels");
    let w = body.id ? db.query("SELECT * FROM workflows WHERE id=? AND account_id=?").get(Number(body.id), account.id) : null;
    if (w) {
      db.query(`UPDATE workflows SET name=?, source_kind=?, platform=?, input=?, post_as=?, story_enabled=?, timing_mode=?,
        videos_per_day=?, times=?, caption_mode=?, caption_template=?, fixed_hashtags=?, category=?, status=?, updated_at=? WHERE id=?`)
        .run(fields.name, fields.kind, fields.platform, fields.input, fields.postAs, fields.story, fields.timing, fields.perDay,
          fields.times, fields.capMode, fields.capTpl, fields.tags, fields.category, fields.status, now(), w.id);
    } else {
      const info = db.query(`INSERT INTO workflows(account_id,name,source_kind,platform,input,post_as,story_enabled,timing_mode,videos_per_day,times,caption_mode,caption_template,fixed_hashtags,category,status,created_at,updated_at)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(account.id, fields.name, fields.kind, fields.platform, fields.input, fields.postAs,
        fields.story, fields.timing, fields.perDay, fields.times, fields.capMode, fields.capTpl, fields.tags, fields.category, fields.status, now(), now());
      w = db.query("SELECT * FROM workflows WHERE id=?").get(Number(info.lastInsertRowid));
    }
    w = db.query("SELECT * FROM workflows WHERE id=?").get(w.id);
    syncWorkflowSources(w, pageIds);
    let scanNote = "";
    if (kind === "link") {
      for (const src of db.query("SELECT * FROM sources WHERE workflow_id=?").all(w.id)) scanSource(src).catch(()=>{});
      scanNote = "Scanning the source for every ticked Page now. Open See Videos to watch them come in.";
    } else scanNote = "Your saved My Videos/My Photos pool was copied to every ticked Page queue (duplicate-once per Page still applies).";
    logActivity(account.id, "workflow_saved", `Workflow "${w.name}" saved for ${pageIds.length} Page(s), ${w.status}.`);
    const warn = pageIds.length > 1 ? " Warning: the same video will post on many Pages. Facebook may treat repeated videos as reused content — varied captions help, but own/permitted content is safest." : "";
    return json({ ok: true, workflow: workflowView(w), message: `Workflow "${w.name}" ${w.status === "running" ? "started" : "saved (paused)"} for ${pageIds.length} Page(s). ${scanNote}${warn}` });
  }
  if (path === "/api/workflows/status" && req.method === "POST") {
    const w = db.query("SELECT * FROM workflows WHERE id=? AND account_id=?").get(Number(body.id), account.id);
    if (!w) return fail("Workflow not found.", 404);
    const status = body.status === "running" ? "running" : "paused";
    if (status === "running") {
      const cooling = db.query("SELECT COUNT(*) n FROM sources WHERE workflow_id=? AND cooldown_until>?").get(w.id, now()).n;
      if (cooling) return fail(`Safe Mode cooldown on ${cooling} Page(s) in this Workflow. Facebook gave a temporary posting limit. Check Page Quality first; waiting videos are safe.`, 409);
    }
    db.query("UPDATE workflows SET status=?, updated_at=? WHERE id=?").run(status, now(), w.id);
    db.query("UPDATE sources SET status=?, updated_at=? WHERE workflow_id=?").run(status, now(), w.id);
    return json({ ok: true, message: `Workflow "${w.name}" ${status}.` });
  }
  if (path === "/api/workflows/delete" && req.method === "POST") {
    const w = db.query("SELECT * FROM workflows WHERE id=? AND account_id=?").get(Number(body.id), account.id);
    if (!w) return fail("Workflow not found.", 404);
    for (const s of db.query("SELECT * FROM sources WHERE workflow_id=?").all(w.id)) {
      for (const q of db.query("SELECT * FROM queue_items WHERE source_id=?").all(s.id)) deleteUploadFile(q);
      db.query("DELETE FROM queue_items WHERE source_id=?").run(s.id);
    }
    db.query("DELETE FROM sources WHERE workflow_id=?").run(w.id);
    db.query("DELETE FROM workflows WHERE id=?").run(w.id);
    return json({ ok: true, message: `Workflow "${w.name}" deleted. Posted videos stay on Facebook.` });
  }
  if (path === "/api/workflows/retry" && req.method === "POST") {
    const w = db.query("SELECT * FROM workflows WHERE id=? AND account_id=?").get(Number(body.id), account.id);
    if (!w) return fail("Workflow not found.", 404);
    const r = db.query(`UPDATE queue_items SET status='waiting', error=NULL, attempts=0, next_attempt_at=NULL, updated_at=?
      WHERE status='failed' AND source_id IN (SELECT id FROM sources WHERE workflow_id=?)`).run(now(), w.id);
    for (const s of db.query("SELECT * FROM sources WHERE workflow_id=?").all(w.id)) reslot(s);
    return json({ ok: true, message: `${r.changes} failed video(s) put back to waiting. Only failed ones were retried.` });
  }
  if (path === "/api/workflows/scan" && req.method === "POST") {
    const w = db.query("SELECT * FROM workflows WHERE id=? AND account_id=?").get(Number(body.id), account.id);
    if (!w) return fail("Workflow not found.", 404);
    if (w.source_kind === "my") { syncWorkflowSources(w, db.query("SELECT page_row_id FROM sources WHERE workflow_id=?").all(w.id).map(r=>r.page_row_id));
      return json({ ok: true, message: "My Videos/My Photos pool refreshed for every Page in this Workflow." }); }
    for (const src of db.query("SELECT * FROM sources WHERE workflow_id=?").all(w.id)) scanSource(src).catch(()=>{});
    return json({ ok: true, message: "Scanning source again for every Page. New videos only — duplicates are skipped per Page." });
  }
  if (path === "/api/workflows/queue") {
    const url = new URL(req.url);
    const w = db.query("SELECT * FROM workflows WHERE id=? AND account_id=?").get(Number(url.searchParams.get("id")), account.id);
    if (!w) return fail("Workflow not found.", 404);
    const items = db.query(`SELECT q.*, p.label AS page_label, s.post_as FROM queue_items q
      JOIN sources s ON s.id=q.source_id JOIN pages p ON p.id=s.page_row_id
      WHERE s.workflow_id=? AND q.status IN ('waiting','failed','working','scheduled')
      ORDER BY COALESCE(q.scheduled_at,9999999999999), q.id LIMIT 200`).all(w.id)
      .map(it => { const src = db.query("SELECT * FROM sources WHERE id=?").get(it.source_id);
        const post = postCaptionFor(it, src); const { file_name, thumb_name, file_hash, ...safe } = it;
        return { ...safe, video_url: it.kind === "upload" ? "" : it.video_url, postCaption: post.caption }; });
    return json({ workflow: workflowView(w), items });
  }
  // Bulk plan for many Pages at once (multi-select in the UI).
  if (path === "/api/pages/bulk-plan" && req.method === "POST") {
    if (!sameOrigin()) return fail("Please do this from inside RozPage.", 403);
    const blocked = work(); if (blocked) return blocked;
    const ids = [...new Set((Array.isArray(body.pageIds) ? body.pageIds : []).map(Number))].slice(0, 1000);
    if (!ids.length) return fail("Tick at least one Page first.");
    const perDay = Math.min(3, Math.max(1, Number(body.videosPerDay) || 1));
    let times = (Array.isArray(body.times) ? body.times : []).filter((t) => /^\d{2}:\d{2}$/.test(t)).slice(0, perDay);
    while (times.length < perDay) times.push(["09:00", "14:00", "19:00"][times.length] || "19:00");
    const action = ["start", "pause", "save"].includes(body.action) ? body.action : "save";
    let done = 0, noSource = 0, disconnected = 0;
    for (const id of ids) {
      const page = ownPage(account, id); if (!page) continue;
      if (page.connection_status === "disconnected") { disconnected++; continue; }
      const src = db.query("SELECT * FROM sources WHERE account_id=? AND page_row_id=? AND workflow_id IS NULL ORDER BY id LIMIT 1").get(account.id, page.id);
      if (!src) { noSource++; continue; }
      const cooling = src.cooldown_until && src.cooldown_until > now();
      db.query("UPDATE sources SET videos_per_day=?, times=?, status=?, problem_message=?, updated_at=? WHERE id=?")
        .run(perDay, JSON.stringify(times),
          action === "start" && !cooling ? "running" : action === "pause" ? "paused" : src.status,
          cooling ? src.problem_message : null, now(), src.id);
      reslot(db.query("SELECT * FROM sources WHERE id=?").get(src.id));
      done++;
    }
    const notes = [noSource ? `${noSource} Page(s) have no source yet — add a source first.` : "",
      disconnected ? `${disconnected} disconnected Page(s) skipped.` : ""].filter(Boolean).join(" ");
    return json({ ok: true, done, noSource, disconnected,
      message: `${done} Page plan(s) ${action === "start" ? "started" : action === "pause" ? "paused" : "saved"}: ${perDay} video(s)/day at ${times.join(", ")}. ${notes}`.trim() });
  }
  // Bulk Page = source pairing wizard (preview first, then apply).
  if (path === "/api/pages/bulk-sources" && req.method === "POST") {
    if (!sameOrigin()) return fail("Please do this from inside RozPage.", 403);
    const blocked = work(); if (blocked) return blocked;
    const lines = String(body.text || "").split(/\n+/).map((x) => x.trim()).filter(Boolean).slice(0, 1000);
    if (!lines.length) return fail("Paste lines like: Page name = https://www.tiktok.com/@youraccount");
    const myPages = db.query("SELECT * FROM pages WHERE account_id=?").all(account.id);
    const byId = new Map(myPages.map((p) => [String(p.page_id), p]));
    const byName = new Map(myPages.map((p) => [String(p.label).toLowerCase(), p]));
    const seenPage = new Set(), sourceUse = new Map();
    for (const src of db.query("SELECT input FROM sources WHERE account_id=?").all(account.id))
      sourceUse.set(src.input, (sourceUse.get(src.input) || 0) + 1);
    const rows = lines.map((line, i) => {
      const m = line.split(/\s*(?:=|\t|,)\s*/);
      const left = (m[0] || "").trim(), right = (m.slice(1).join("=") || "").trim();
      if (!left || !/^https?:\/\//.test(right))
        return { line: i + 1, text: line, status: "bad", reason: "Use: Page name or Page ID = source link" };
      const page = byId.get(left) || byName.get(left.toLowerCase());
      if (!page) return { line: i + 1, text: line, status: "bad", reason: "Page not found in your connected Pages" };
      if (seenPage.has(page.id)) return { line: i + 1, text: line, status: "duplicate", reason: `${page.label} already has a line above`, pageId: page.id, pageName: page.label, source: right };
      seenPage.add(page.id);
      const existing = db.query("SELECT * FROM sources WHERE account_id=? AND page_row_id=? AND workflow_id IS NULL ORDER BY id LIMIT 1").get(account.id, page.id);
      if (existing && existing.input === right)
        return { line: i + 1, text: line, status: "duplicate", reason: "This Page already has this source", pageId: page.id, pageName: page.label, source: right };
      return { line: i + 1, text: line, status: "good", reason: existing ? "Will replace this Page's source" : "Ready",
        pageId: page.id, pageName: page.label, source: right,
        sharedSource: (sourceUse.get(right) || 0) > 0 };
    });
    const shared = [...new Set(rows.filter((r) => r.status === "good").map((r) => r.source))]
      .filter((src) => rows.filter((r) => r.source === src && r.status === "good").length > 1 || (sourceUse.get(src) || 0) > 0);
    const summary = { good: rows.filter((r) => r.status === "good").length,
      duplicate: rows.filter((r) => r.status === "duplicate").length,
      bad: rows.filter((r) => r.status === "bad").length, sharedSources: shared };
    if (body.apply !== true) return json({ ok: true, preview: true, rows, summary,
      warning: shared.length ? "Warning: the same source would feed many Pages. Facebook may treat repeated videos as reused content. Use each Page's own source where possible." : null });
    let applied = 0;
    for (const r of rows.filter((x) => x.status === "good")) {
      const platform = /tiktok\.com/.test(r.source) ? "tiktok" : /youtube\.com|youtu\.be/.test(r.source) ? "youtube" : /instagram\.com/.test(r.source) ? "instagram" : "other";
      const existing = db.query("SELECT * FROM sources WHERE account_id=? AND page_row_id=? AND workflow_id IS NULL ORDER BY id LIMIT 1").get(account.id, r.pageId);
      if (existing) db.query("UPDATE sources SET platform=?, input=?, source_type='link', updated_at=? WHERE id=?").run(platform, r.source.slice(0, 500), now(), existing.id);
      else db.query(`INSERT INTO sources(account_id,page_row_id,platform,input,videos_per_day,times,start_date,tz_offset_minutes,created_at,updated_at)
        VALUES(?,?,?,?,1,'["19:00"]',?,300,?,?)`).run(account.id, r.pageId, platform, r.source.slice(0, 500),
        new Date().toISOString().slice(0, 10), now(), now());
      applied++;
    }
    return json({ ok: true, applied, rows, summary,
      message: `${applied} Page source(s) saved. ${summary.duplicate} duplicate line(s) skipped, ${summary.bad} bad line(s) skipped.${shared.length ? " Warning: one source now feeds many Pages." : ""}` });
  }
  if (path === "/api/pages/insights" && req.method === "POST") {
    const p = ownPage(account, body.id); if (!p) return fail("Page not found.", 404);
    try {
      const token = decryptToken(p.token_enc);
      const d = await graphJson(`${GRAPH}/${encodeURIComponent(p.page_id)}?fields=id,name,category,fan_count,followers_count,talking_about_count,were_here_count`,
        { headers: { authorization: `Bearer ${token}` } });
      return json({ ok:true, page:d.name||p.label, category:d.category||p.category||null,
        followers:d.followers_count??null, fans:d.fan_count??null,
        talkingAbout:d.talking_about_count??null, wereHere:d.were_here_count??null,
        note:"Live numbers from Facebook for this Page. Reach/views need extra Meta insights permission; RozPage does not invent them." });
    } catch(e){ return json({ok:false,message:String(e.message||e).slice(0,400),
      note:"Facebook did not return insights for this Page. App-record analytics on Dashboard still work."}); }
  }
  if (path === "/api/pages/test" && req.method === "POST") {
    const p = ownPage(account, body.id); if (!p) return fail("Page not found.", 404);
    return json(await testPageToken(p));
  }
  if (path === "/api/pages/delete" && req.method === "POST") {
    const p = ownPage(account, body.id); if (!p) return fail("Page not found.", 404);
    for (const s of db.query("SELECT id FROM sources WHERE page_row_id=?").all(p.id)) { for (const q of db.query("SELECT * FROM queue_items WHERE source_id=?").all(s.id)) deleteUploadFile(q); db.query("DELETE FROM queue_items WHERE source_id=?").run(s.id); }
    db.query("DELETE FROM sources WHERE page_row_id=?").run(p.id);
    db.query("DELETE FROM pages WHERE id=?").run(p.id);
    return json({ ok: true });
  }
  if (path === "/api/sources" && req.method === "POST") {
    const blocked = work(); if (blocked) return blocked;
    const page = ownPage(account, body.pageRowId); if (!page) return fail("Choose one of your Pages first.");
    const sourceType = body.sourceType === "my" || body.sourceType === "upload" ? "upload" : "link";
    const existingForPage = db.query("SELECT * FROM sources WHERE account_id=? AND page_row_id=? AND workflow_id IS NULL ORDER BY id LIMIT 1").get(account.id, page.id);
    const input = String(body.input || existingForPage?.input || "").trim();
    if (sourceType === "link" && !/^https?:\/\//.test(input)) return fail("Paste the full source link (starting with https://), or tap My Videos to use your own phone videos.");
    const platform = sourceType === "upload" && !input ? "myvideos" : platformOf(input, sourceType === "upload" ? "my" : "link");
    const category = VIDEO_CATEGORIES.includes(body.category) ? body.category : (existingForPage?.category || "Funny");
    const customCategory = String(body.customCategory ?? existingForPage?.custom_category ?? "").trim().slice(0, 40);
    const perDay = Math.min(3, Math.max(1, Number(body.videosPerDay) || 1));
    let times = (Array.isArray(body.times) ? body.times : []).filter((t) => /^\d{2}:\d{2}$/.test(t)).slice(0, perDay);
    while (times.length < perDay) times.push(["09:00", "14:00", "19:00", "21:00"][times.length] || "19:00");
    // Safe Mode: warn the customer in the answer when times are under 2h apart.
    const mins = times.map((t) => { const [h, m] = t.split(":").map(Number); return h * 60 + m; }).sort((a, b) => a - b);
    const tooClose = mins.some((v, i) => i > 0 && v - mins[i - 1] < 120);
    const fields = [account.id, page.id, platform, input.slice(0, 500), String(body.accountName || "").slice(0, 120), perDay, JSON.stringify(times),
      /^\d{4}-\d{2}-\d{2}$/.test(body.startDate || "") ? body.startDate : new Date().toISOString().slice(0, 10),
      Math.max(-720, Math.min(840, Number(body.tzOffsetMinutes ?? 300))), body.scheduleMode === "daily" ? "daily" : "facebook",
      String(body.fixedHashtags || "").slice(0, 300), body.safeMode === false ? 0 : 1, body.storyEnabled === false ? 0 : 1, sourceType, category, customCategory];
    let source = body.id ? ownSource(account, body.id) : existingForPage;
    if (source) {
      db.query(`UPDATE sources SET page_row_id=?, platform=?, input=?, account_name=?, videos_per_day=?, times=?, start_date=?, tz_offset_minutes=?, schedule_mode=?, fixed_hashtags=?, safe_mode=?, story_enabled=?, source_type=?, category=?, custom_category=?, post_as=?, caption_mode=?, caption_template=?, timing_mode=?, updated_at=? WHERE id=?`)
        .run(fields[1], fields[2], fields[3], fields[4], fields[5], fields[6], fields[7], fields[8],
          (["video","reel","photo","story"].includes(body.postAs) ? body.postAs : source.post_as || "reel") === "story" ? "daily" : fields[9],
          fields[10], fields[11], fields[12], fields[13], fields[14], fields[15],
          ["video","reel","photo","story"].includes(body.postAs) ? body.postAs : source.post_as || "reel",
          body.captionMode === "custom" ? "custom" : body.captionMode === "auto" ? "auto" : source.caption_mode || "auto",
          String(body.captionTemplate ?? source.caption_template ?? "").slice(0,1000),
          body.timingMode === "asap" ? "asap" : body.timingMode === "daily" ? "daily" : source.timing_mode || "daily",
          now(), source.id);
      source = db.query("SELECT * FROM sources WHERE id=?").get(source.id);
    } else {
      const info = db.query(`INSERT INTO sources(account_id,page_row_id,platform,input,account_name,videos_per_day,times,start_date,tz_offset_minutes,schedule_mode,fixed_hashtags,safe_mode,story_enabled,source_type,category,custom_category,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'paused',?,?)`)
        .run(...fields, now(), now());
      source = db.query("SELECT * FROM sources WHERE id=?").get(Number(info.lastInsertRowid));
    }
    reslot(source);
    if (sourceType === "link" && ["youtube","tiktok","instagram","drive","sheet"].includes(platform)) scanSource(source).catch(() => {});
    return json({ source, warning: tooClose ? "Safe Mode warning: two posting times are less than 2 hours apart on one Page. Space them out to stay safe with Facebook." : null,
      note: sourceType === "upload" ? "My Videos is active for this Page. Your Source Link setup and videos stay saved. Upload videos, then tap Start Uploading." : "Scanning all short videos from this source now. Open See Source Videos to watch them come in. Long videos are skipped. Your My Videos stay saved." });
  }
  if (path === "/api/sources/status" && req.method === "POST") {
    const s = ownSource(account, body.id); if (!s) return fail("Source not found.", 404);
    if (body.status !== "paused" && s.cooldown_until && s.cooldown_until > now())
      return fail(`Safe Mode cooldown: Facebook gave this Page a temporary posting limit. Do not resume before ${new Date(s.cooldown_until).toISOString()}. Check Page Quality in Meta Business Suite first. Waiting videos are safe.`, 409);
    db.query("UPDATE sources SET status=?, cooldown_until=NULL, problem_message=NULL, updated_at=? WHERE id=?").run(body.status === "paused" ? "paused" : "running", now(), s.id);
    return json({ ok: true });
  }
  if (path === "/api/sources/scan" && req.method === "POST") {
    const s = ownSource(account, body.id); if (!s) return fail("Source not found.", 404);
    if (scanningNow.has(s.id)) return json({ ok: true, message: "Scanning is already running. Videos appear below as they are found." });
    if ((s.source_type || "link") !== "link") return fail("My Videos is active for this Page. Tap Source Link tab and save it before scanning a link.", 409);
    const cached = db.query("SELECT COUNT(*) n FROM queue_items WHERE source_id=? AND COALESCE(kind,'link')='link' AND status IN ('waiting','failed','working')").get(s.id).n;
    if (cached && s.scan_status === "done" && s.scan_at && now() - s.scan_at < 6 * 3600000) {
      scanSource(s).catch(() => {});
      return json({ ok: true, cached, message: `${cached} short videos already here — showing them now. Checking for new videos in the background.` });
    }
    scanSource(s).catch(() => {});
    return json({ ok: true, message: "Scanning all short videos from this source… Videos appear below as they are found. Long videos are skipped." });
  }
  if (path === "/api/sources/scan") {
    const url = new URL(req.url);
    const s = ownSource(account, url.searchParams.get("id")); if (!s) return fail("Source not found.", 404);
    return json({ status: s.scan_status, found: s.scan_found, added: s.scan_added,
      skippedLong: s.scan_skipped_long, error: s.scan_error, at: s.scan_at,
      totalInQueue: db.query("SELECT COUNT(*) n FROM queue_items WHERE source_id=? AND COALESCE(kind,'link')='link' AND status IN ('waiting','failed','working')").get(s.id).n });
  }
  if (path === "/api/queue/select-all" && req.method === "POST") {
    const s = ownSource(account, body.sourceId); if (!s) return fail("Source not found.", 404);
    const kind = body.kind === "my" ? "upload" : body.kind === "link" ? "link" : (s.source_type || "link");
    db.query("UPDATE queue_items SET selected=?, updated_at=? WHERE source_id=? AND COALESCE(kind,'link')=? AND status IN ('waiting','failed','working')")
      .run(body.selected === false ? 0 : 1, now(), s.id, kind);
    reslot(s);
    return json({ ok: true, message: body.selected === false ? "All videos unticked." : "All videos ticked." });
  }
  if (path === "/api/queue") {
    const url = new URL(req.url);
    const s = ownSource(account, url.searchParams.get("sourceId")); if (!s) return fail("Source not found.", 404);
    const q = String(url.searchParams.get("search") || "").trim();
    const per = Math.min(100, Math.max(10, Number(url.searchParams.get("per")) || 50));
    const page = Math.max(1, Number(url.searchParams.get("page")) || 1);
    const kindParam = url.searchParams.get("kind");
    const kind = kindParam === "my" ? "upload" : kindParam === "link" ? "link" : (s.source_type || "link");
    const visible = "status IN ('waiting','failed','working')";
    const where = q ? `source_id=? AND COALESCE(kind,'link')=? AND ${visible} AND (title LIKE ? OR video_url LIKE ? OR original_name LIKE ?)` : `source_id=? AND COALESCE(kind,'link')=? AND ${visible}`;
    const args = q ? [s.id, kind, `%${q}%`, `%${q}%`, `%${q}%`] : [s.id, kind];
    const total = db.query(`SELECT COUNT(*) n FROM queue_items WHERE ${where}`).get(...args).n;
    const order = kind === "upload" ? "priority DESC, sort_order, id" : "COALESCE(scheduled_at, 9999999999999), id";
    const items = db.query(`SELECT * FROM queue_items WHERE ${where} ORDER BY ${order} LIMIT ? OFFSET ?`)
      .all(...args, per, (page - 1) * per)
      .map((item) => { const post = postCaptionFor(item, s); const { file_name, thumb_name, file_hash, ...safe } = item;
        return { ...safe, video_url: item.kind === "upload" ? "" : item.video_url, thumbUrl: thumb_name ? `/api/my-videos/thumb?id=${item.id}` : item.thumbnail_url,
          postTitle: post.title, postHashtags: post.hashtags, postCaption: post.caption, captionEdited: post.edited, category: post.category || s.category }; });
    return json({ items, total, page, per, pages: Math.max(1, Math.ceil(total / per)),
      scan: { status: s.scan_status, found: s.scan_found, added: s.scan_added, skippedLong: s.scan_skipped_long, error: s.scan_error } });
  }
  if (path === "/api/my-videos/thumb") {
    const url = new URL(req.url);
    const item = db.query("SELECT q.* FROM queue_items q JOIN sources s ON s.id=q.source_id WHERE q.id=? AND s.account_id=? AND q.kind='upload'").get(Number(url.searchParams.get("id")), account.id);
    const full = item?.thumb_name ? uploadFilePath({ file_name: item.thumb_name }) : null;
    if (!full || !existsSync(full)) return fail("Thumbnail not found.", 404);
    return new Response(Bun.file(full), { headers: { "content-type": "image/jpeg", "cache-control": "private, max-age=3600" } });
  }
  if (path === "/api/my-videos/upload" && req.method === "POST") {
    if (!sameOrigin()) return fail("Please upload from inside RozPage.", 403);
    const blocked = work(); if (blocked) return blocked;
    let form; try { form = await req.formData(); } catch { return fail("Upload did not arrive. Check internet and tap Upload again. Your saved videos are safe."); }
    if (form.get("rights") !== "true") return fail("Please tick the box first: these are my own videos, or I have permission to post them.");
    const page = ownPage(account, form.get("pageRowId")); if (!page) return fail("Choose one of your Pages first.", 404);
    let source = db.query("SELECT * FROM sources WHERE account_id=? AND page_row_id=? AND workflow_id IS NULL ORDER BY id LIMIT 1").get(account.id, page.id);
    const category = VIDEO_CATEGORIES.includes(form.get("category")) ? form.get("category") : (source?.category || "Funny");
    const customCategory = String(form.get("customCategory") || source?.custom_category || "").trim().slice(0, 40);
    if (!source) {
      const info = db.query(`INSERT INTO sources(account_id,page_row_id,platform,input,videos_per_day,times,start_date,tz_offset_minutes,source_type,category,custom_category,status,created_at,updated_at)
        VALUES(?,?,'myvideos','',1,'["19:00"]',?,300,'upload',?,?,?,?,?)`).run(account.id, page.id, new Date().toISOString().slice(0,10), category, customCategory, 'paused', now(), now());
      source = db.query("SELECT * FROM sources WHERE id=?").get(Number(info.lastInsertRowid));
    } else db.query("UPDATE sources SET category=?, custom_category=?, updated_at=? WHERE id=?").run(category, customCategory, now(), source.id);
    source = db.query("SELECT * FROM sources WHERE id=?").get(source.id);
    const files = form.getAll("videos").filter(f => f && typeof f.arrayBuffer === "function");
    if (!files.length) return fail("Tap Choose videos and pick at least one video from your phone.");
    if (files.length > 100) return fail("Please upload at most 100 videos at one time. Then upload the next batch.");
    const limit = myVideoLimit(account); let used = myVideoUsed(account.id);
    let added = 0, skipped = 0; const errors = [];
    const exts = { ".mp4":"video/mp4", ".mov":"video/quicktime", ".m4v":"video/x-m4v", ".webm":"video/webm", ".mkv":"video/x-matroska", ".jpg":"image/jpeg", ".jpeg":"image/jpeg", ".png":"image/png", ".webp":"image/webp" };
    for (const file of files) {
      const original = String(file.name || "video.mp4").split(/[\\/]/).pop().slice(0, 160);
      const ext = extname(original).toLowerCase();
      if (!exts[ext]) { skipped++; errors.push(`${original}: only MP4/MOV/M4V/WEBM/MKV videos or JPG/PNG/WEBP photos are allowed.`); continue; }
      if (!file.size) { skipped++; errors.push(`${original}: this file is empty.`); continue; }
      if (file.size > MY_VIDEO_MAX_BYTES) { skipped++; errors.push(`${original}: too big. One video can be up to ${Math.round(MY_VIDEO_MAX_BYTES/1048576)} MB.`); continue; }
      if (used >= limit) { skipped++; errors.push(`${original}: your plan saved-video limit is full (${used}/${limit}). Wait for videos to post, delete some, or upgrade.`); continue; }
      const bytes = Buffer.from(await file.arrayBuffer());
      const isImg = exts[ext].startsWith("image/");
      const magicOk = isImg ? (ext === ".png" ? bytes.subarray(0,4).equals(Buffer.from([0x89,0x50,0x4e,0x47]))
        : ext === ".webp" ? bytes.subarray(0,4).toString() === "RIFF" : bytes[0] === 0xff && bytes[1] === 0xd8)
        : ext === ".webm" || ext === ".mkv" ? bytes.subarray(0,4).equals(Buffer.from([0x1a,0x45,0xdf,0xa3]))
        : bytes.subarray(4,8).toString() === "ftyp";
      if (!magicOk) { skipped++; errors.push(`${original}: this does not look like a real video file.`); continue; }
      const hash = createHash("sha256").update(bytes).digest("hex");
      const existing = db.query(`SELECT q.id,q.status FROM queue_items q JOIN sources s ON s.id=q.source_id JOIN pages p ON p.id=s.page_row_id
        WHERE s.account_id=? AND p.page_id=? AND q.file_hash=? AND q.status IN ('waiting','working','scheduled','failed','posted') LIMIT 1`).get(account.id, page.page_id, hash);
      if (existing || ledgerExists(account.id, page.page_id, `file:${hash}`)) {
        skipped++; errors.push(`${original}: already saved, scheduled or posted on this Page, so RozPage will not post it again.`); continue;
      }
      const rel = join(String(account.id), String(page.id), `${hash.slice(0,16)}-${randomBytes(8).toString("hex")}${ext}`);
      const full = uploadFilePath({ file_name: rel });
      mkdirSync(join(DATA_DIR, "my-videos", String(account.id), String(page.id)), { recursive: true });
      await Bun.write(full, bytes);
      let thumbName = isImg ? rel : null;
      try {
        const thumbRel = rel.replace(/\.[^.]+$/, ".jpg"); const thumbFull = uploadFilePath({ file_name: thumbRel });
        const proc = Bun.spawn(["ffmpeg","-y","-ss","0.5","-i",full,"-frames:v","1","-vf","scale=320:-2",thumbFull], { stdout:"ignore", stderr:"ignore" });
        const timer = setTimeout(() => { try { proc.kill(); } catch {} }, 15000);
        await proc.exited; clearTimeout(timer);
        if (existsSync(thumbFull)) thumbName = thumbRel;
      } catch {}
      const maxSort = db.query("SELECT COALESCE(MAX(sort_order),0) m FROM queue_items WHERE source_id=? AND kind='upload'").get(source.id).m;
      const info = db.query(`INSERT INTO queue_items(source_id,video_url,title,selected,kind,file_name,thumb_name,file_hash,file_size,mime_type,original_name,sort_order,media_type,created_at,updated_at)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(source.id, `myvideo://${hash}`, original.replace(/\.[^.]+$/,""), 1, "upload", rel, thumbName, hash, bytes.length, exts[ext], original, maxSort + 1, isImg ? "photo" : "video", now(), now());
      added++; used++;
    }
    reslot(source);
    const freshLimit = myVideoLimit(account);
    return json({ ok: true, added, skipped, errors: errors.slice(0, 20), sourceId: source.id,
      used: myVideoUsed(account.id), limit: freshLimit === Infinity ? null : freshLimit,
      message: `${added} video(s) saved in My Videos.${skipped ? ` ${skipped} skipped.` : ""}` });
  }
  if (path === "/api/queue/add" && req.method === "POST") {
    const blocked = work(); if (blocked) return blocked;
    if (body.rights !== true) return fail("Please tick the box first: these are your own videos, or you have permission to post them.");
    const s = ownSource(account, body.sourceId); if (!s) return fail("Source not found.", 404);
    const links = [...new Set(String(body.links || "").split(/\s+/).map((x) => x.trim()).filter((x) => /^https?:\/\//.test(x)))].slice(0, 1000);
    if (!links.length) return fail("Paste at least one full video link, one per line.");
    let added = 0, skipped = 0;
    const pg = db.query("SELECT page_id FROM pages WHERE id=?").get(s.page_row_id);
    for (const link of links) {
      if (pg && queueDuplicateOnPage(account.id, pg.page_id, videoFingerprint(link))) { skipped++; continue; }
      const r = db.query("INSERT OR IGNORE INTO queue_items(source_id,video_url,created_at,updated_at) VALUES(?,?,?,?)").run(s.id, link.slice(0, 800), now(), now());
      r.changes ? added++ : skipped++;
    }
    reslot(s);
    return json({ ok: true, added, skipped, message: `${added} video(s) added to the queue.${skipped ? ` ${skipped} were already there, so they were not added twice.` : ""}` });
  }
  if (path === "/api/queue/update" && req.method === "POST") {
    const item = db.query("SELECT q.* FROM queue_items q JOIN sources s ON s.id=q.source_id WHERE q.id=? AND s.account_id=?").get(Number(body.id), account.id);
    if (!item) return fail("Video not found.", 404);
      if (body.delete === true) {
      if (!["waiting","failed"].includes(item.status)) return fail("Only waiting or failed videos can be deleted. Scheduled/posted videos are already on Facebook.", 409);
      deleteUploadFile(item); db.query("DELETE FROM queue_items WHERE id=?").run(item.id);
      const src0 = db.query("SELECT * FROM sources WHERE id=?").get(item.source_id); if (src0) reslot(src0);
      return json({ ok: true, message: "Video deleted from RozPage." });
    }
    if (body.move === "up" || body.move === "down") {
      const rows = db.query("SELECT * FROM queue_items WHERE source_id=? AND COALESCE(kind,'link')=? AND status IN ('waiting','failed','working') ORDER BY priority DESC, sort_order, id").all(item.source_id, item.kind || "link");
      const idx = rows.findIndex(r => r.id === item.id); const other = rows[idx + (body.move === "up" ? -1 : 1)];
      if (other) { rows.forEach((r,i)=>db.query("UPDATE queue_items SET sort_order=?, priority=0, updated_at=? WHERE id=?").run(i+1, now(), r.id));
        db.query("UPDATE queue_items SET sort_order=? WHERE id=?").run(idx + (body.move === "up" ? 0 : 2), item.id);
        db.query("UPDATE queue_items SET sort_order=? WHERE id=?").run(idx + 1, other.id); }
    }
    if (typeof body.title === "string" && item.kind === "upload")
      db.query("UPDATE queue_items SET title=?, original_name=?, caption='', caption_edited=0, updated_at=? WHERE id=?").run(body.title.trim().slice(0,160), body.title.trim().slice(0,160), now(), item.id);
    if (typeof body.selected === "boolean") db.query("UPDATE queue_items SET selected=?, updated_at=? WHERE id=?").run(body.selected ? 1 : 0, now(), item.id);
    if (typeof body.caption === "string") {
      const editedCaption = body.caption.trim().slice(0, 2000);
      // Empty box = back to automatic title + hashtags; a typed caption is
      // hand-edited and automatic captions never overwrite it.
      db.query("UPDATE queue_items SET caption=?, caption_edited=?, updated_at=? WHERE id=?")
        .run(editedCaption, editedCaption ? 1 : 0, now(), item.id);
    }
    if (body.retry && item.status === "failed") {
      const srcRow = db.query("SELECT cooldown_until FROM sources WHERE id=?").get(item.source_id);
      if (srcRow?.cooldown_until && srcRow.cooldown_until > now())
        return fail(`Safe Mode cooldown until ${new Date(srcRow.cooldown_until).toISOString()}. Facebook gave this Page a temporary posting limit, so retry waits. The video is not lost.`, 409);
      db.query("DELETE FROM page_video_ledger WHERE queue_item_id=? AND status='uncertain'").run(item.id);
      db.query("UPDATE queue_items SET status='waiting', error=NULL, attempts=0, next_attempt_at=NULL, updated_at=? WHERE id=?").run(now(), item.id);
    }
    if (body.storyRetry && ["failed", "skipped"].includes(item.story_status) && item.status === "posted") {
      const srcRow = db.query("SELECT cooldown_until, story_enabled FROM sources WHERE id=?").get(item.source_id);
      if (srcRow?.cooldown_until && srcRow.cooldown_until > now())
        return fail(`Safe Mode cooldown until ${new Date(srcRow.cooldown_until).toISOString()}. Facebook gave this Page a temporary posting limit, so the Story retry waits. The main post is safe.`, 409);
      if (!srcRow?.story_enabled) return fail("Story is OFF for this Page. Turn on Also post to Story and save first.", 409);
      db.query("UPDATE queue_items SET story_status='waiting', story_error=NULL, story_attempts=0, story_due_at=?, story_next_attempt_at=NULL, updated_at=? WHERE id=?").run(now(), now(), item.id);
      const story = await processStory(item.id);
      return json({ ok: true, story });
    }
    const s = db.query("SELECT * FROM sources WHERE id=?").get(item.source_id);
    if (s) reslot(s);
    return json({ ok: true });
  }
  if (path === "/api/queue/run" && req.method === "POST") {
    const blocked = work(); if (blocked) return blocked;
    const s = ownSource(account, body.sourceId); if (!s) return fail("Source not found.", 404);
    // One tap works on a small batch so the request never times out; the
    // 24/7 worker keeps going by itself after that.
    const rows = db.query(`SELECT id, scheduled_at FROM queue_items WHERE source_id=? AND COALESCE(kind,'link')=? AND status='waiting' AND selected=1 AND scheduled_at IS NOT NULL
      AND scheduled_at <= ? ORDER BY scheduled_at LIMIT 3`).all(s.id, s.source_type || "link", s.schedule_mode === "facebook" ? now() + FB_SCHEDULE_WINDOW_MS : now());
    if (s.cooldown_until && s.cooldown_until > now())
      return json({ ok: true, tried: 0, results: [], message: `Safe Mode cooldown until ${new Date(s.cooldown_until).toISOString()}. Facebook gave this Page a temporary posting limit, so RozPage will not post or schedule until then. Waiting videos are safe, not lost. Check Page Quality in Meta Business Suite.` });
    const results = [];
    for (const r of rows) {
      const res = await processItem(r.id, s.schedule_mode === "facebook" && r.scheduled_at > now() ? "schedule" : "publish");
      results.push(res);
      if (res.rateLimited || res.skipped) break; // never burst past a limit/pause
    }
    const limited = results.find((r) => r.rateLimited);
    return json({ ok: true, tried: results.length, results, message: limited
      ? `Facebook gave a temporary posting limit. This Page is paused in Safe Mode cooldown until ${new Date(limited.cooldownUntil).toISOString()}. The video is waiting again, not lost. Check Page Quality in Meta Business Suite.`
      : results.length ? "Batch finished slowly and safely. The 24/7 worker continues the rest by itself, paced so Facebook does not limit the Page — you can close the app."
      : "Nothing is due right now. The worker checks every 5 minutes." });
  }

  const _mod = await moduleApi(req, path, body, account, ownerOnly);
  if (_mod) return _mod;
  // ---- Owner Admin ----
  if (path.startsWith("/api/admin/")) {
    if (!ownerOnly()) return fail("Only the owner can open Admin.", 403);
    if (path === "/api/admin/dashboard") return json({
      customers: db.query("SELECT COUNT(*) n FROM accounts WHERE role='customer'").get().n,
      activeKeys: db.query("SELECT COUNT(*) n FROM license_keys WHERE status='active'").get().n,
      unusedKeys: db.query("SELECT COUNT(*) n FROM license_keys WHERE status='unused'").get().n,
      pages: db.query("SELECT COUNT(*) n FROM pages").get().n,
      sources: db.query("SELECT COUNT(*) n FROM sources").get().n,
      posted: db.query("SELECT COUNT(*) n FROM queue_items WHERE status='posted'").get().n,
      scheduled: db.query("SELECT COUNT(*) n FROM queue_items WHERE status='scheduled'").get().n,
      waiting: db.query("SELECT COUNT(*) n FROM queue_items WHERE status='waiting'").get().n,
      failed: db.query("SELECT COUNT(*) n FROM queue_items WHERE status='failed'").get().n,
      audit: db.query("SELECT * FROM admin_audit ORDER BY id DESC LIMIT 50").all(),
      workerLastAt:getSetting("worker_last_at",null),
      expiring7:db.query("SELECT COUNT(*) n FROM license_keys WHERE status='active' AND expires_at IS NOT NULL AND expires_at<?").get(now()+7*86400000).n,
      blockedCustomers:db.query("SELECT COUNT(*) n FROM accounts WHERE role='customer' AND status='blocked'").get().n,
      activeCustomers7:db.query("SELECT COUNT(*) n FROM accounts WHERE role='customer' AND last_login_at>?").get(now()-7*86400000).n,
      planBreakdown:db.query("SELECT plan_key plan,COUNT(*) n FROM license_keys WHERE status='active' GROUP BY plan_key").all(),
      recentFailures:db.query(`SELECT p.label page,q.error,q.updated_at FROM queue_items q JOIN sources s ON s.id=q.source_id JOIN pages p ON p.id=s.page_row_id WHERE q.status='failed' ORDER BY q.updated_at DESC LIMIT 10`).all(),
      metaConfigured:!!getSetting("facebook_app",null),
    });
    if (path === "/api/admin/customers") return json({ customers: db.query("SELECT * FROM accounts WHERE role='customer' ORDER BY id DESC").all().map((a) => ({
      ...publicAccount(a), license: licenseFor(a),
      pages: db.query("SELECT COUNT(*) n FROM pages WHERE account_id=?").get(a.id).n,
      sources: db.query("SELECT COUNT(*) n FROM sources WHERE account_id=?").get(a.id).n,
      devices: db.query("SELECT COUNT(*) n FROM sessions WHERE account_id=? AND revoked=0 AND expires_at>?").get(a.id, now()).n,
    })) });
    if (path === "/api/admin/customers/action" && req.method === "POST") {
      const a = db.query("SELECT * FROM accounts WHERE id=? AND role='customer'").get(Number(body.id));
      if (!a) return fail("Customer not found.", 404);
      if (body.action === "block" || body.action === "unblock") {
        db.query("UPDATE accounts SET status=? WHERE id=?").run(body.action === "block" ? "blocked" : "active", a.id);
        if (body.action === "block") { db.query("UPDATE sessions SET revoked=1 WHERE account_id=?").run(a.id);
          db.query("UPDATE sources SET status='paused', updated_at=? WHERE account_id=?").run(now(), a.id); }
      } else if (body.action === "reset-code") {
        const code = String(100000 + (randomBytes(2).readUInt16BE(0) % 900000));
        db.query("UPDATE accounts SET reset_code_hash=?, reset_code_expires_at=? WHERE id=?").run(sha256(code), now() + 86400000, a.id);
        audit("reset_code", a.contact);
        return json({ ok: true, code, message: `Send this code to ${a.name} on WhatsApp. It works once, for 24 hours.` });
      } else if (body.action === "extend") {
        const row = db.query("SELECT * FROM license_keys WHERE account_id=? ORDER BY id DESC LIMIT 1").get(a.id);
        if (!row) return fail("This customer has no key yet. Generate one first.");
        const base = Math.max(now(), row.expires_at || now());
        db.query("UPDATE license_keys SET status='active', expires_at=? WHERE id=?").run(row.duration_days ? base + (Number(body.days) || 30) * 86400000 : null, row.id);
      } else if (body.action === "delete") {
        for (const s of db.query("SELECT id FROM sources WHERE account_id=?").all(a.id)) { for (const q of db.query("SELECT * FROM queue_items WHERE source_id=?").all(s.id)) deleteUploadFile(q); db.query("DELETE FROM queue_items WHERE source_id=?").run(s.id); }
        db.query("DELETE FROM sources WHERE account_id=?").run(a.id);
        db.query("DELETE FROM pages WHERE account_id=?").run(a.id);
        db.query("DELETE FROM fb_identities WHERE account_id=?").run(a.id);
        db.query("DELETE FROM fb_pending_pages WHERE account_id=?").run(a.id);
        for (const t of db.query("SELECT id FROM tiktok_accounts WHERE account_id=?").all(a.id))
          db.query("DELETE FROM tiktok_queue WHERE tiktok_account_id=?").run(t.id);
        db.query("DELETE FROM tiktok_accounts WHERE account_id=?").run(a.id);
        db.query("DELETE FROM sessions WHERE account_id=?").run(a.id);
        db.query("UPDATE license_keys SET account_id=NULL, status='blocked' WHERE account_id=?").run(a.id);
        db.query("DELETE FROM accounts WHERE id=?").run(a.id);
      } else return fail("Unknown action.");
      audit(`customer_${body.action}`, a.contact);
      return json({ ok: true });
    }
    if (path === "/api/admin/keys") {
      if (req.method === "POST") {
        if (body.action === "generate" || body.action === "import") {
          // "import" lets the owner re-create a key she already sold from
          // the Muse copy, so that customer keeps the same key.
          const code = body.action === "import" ? String(body.code || "").trim().toUpperCase() : newKeyCode();
          if (!/^ROZ-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(code)) return fail("Key must look like ROZ-XXXX-XXXX-XXXX.");
          if (db.query("SELECT id FROM license_keys WHERE code=?").get(code)) return fail("That key already exists on this server.");
          const p = planOf(body.planKey);
          const days = body.lifetime ? null : Math.max(1, Number(body.days) || p.defaultDays || 30);
          db.query("INSERT INTO license_keys(code,plan_key,duration_days,note,created_at) VALUES(?,?,?,?,?)")
            .run(code, p.key, days, String(body.note || "").slice(0, 200), now());
          audit(body.action === "import" ? "key_imported" : "key_generated", `${p.key} · ${days ?? "lifetime"} days`);
          return json({ ok: true, code });
        }
        const row = db.query("SELECT * FROM license_keys WHERE id=?").get(Number(body.id));
        if (!row) return fail("Key not found.", 404);
        if (body.action === "block") db.query("UPDATE license_keys SET status='blocked' WHERE id=?").run(row.id);
        if (body.action === "unblock") db.query("UPDATE license_keys SET status=? WHERE id=?").run(row.account_id ? "active" : "unused", row.id);
        audit(`key_${body.action}`, row.code.slice(-4));
        return json({ ok: true });
      }
      return json({ keys: db.query(`SELECT k.*, a.name customer_name, a.contact customer_contact FROM license_keys k LEFT JOIN accounts a ON a.id=k.account_id ORDER BY k.id DESC LIMIT 500`).all() });
    }
    if (path === "/api/admin/facebook") {
      if (req.method === "POST") {
        if (body.clear) {
          setSetting("facebook_app", null);
          audit("facebook_app_cleared", "");
          return json({ ok: true, configured: false, secretSaved: false, configurationId: "", redirectUri: facebookRedirectUri(req) });
        }
        const appId = String(body.appId || "").trim();
        const appSecret = String(body.appSecret || "").trim();
        if (!/^\d{5,30}$/.test(appId)) return fail("Type the Meta App ID (numbers only).");
        const existing = facebookConfig();
        if (!appSecret && !existing) return fail("Paste the Meta App Secret. It is encrypted and never shown again.");
        if (appSecret && appSecret.length < 10) return fail("That App Secret looks too short. Copy the full secret from your Meta app.");
        // Configuration ID: sent empty = clear it; not sent at all = keep saved.
        const hasConfigField = Object.prototype.hasOwnProperty.call(body, "configurationId") || Object.prototype.hasOwnProperty.call(body, "configId");
        const configurationId = hasConfigField
          ? cleanConfigurationId(body.configurationId ?? body.configId)
          : cleanConfigurationId(getSetting("facebook_app", {})?.configurationId || "");
        if (configurationId && !/^\d{5,30}$/.test(configurationId))
          return fail("Configuration ID must be numbers only. Copy it from Meta → Facebook Login for Business → Configurations, or leave the box empty.");
        setSetting("facebook_app", {
          appId,
          secretEnc: appSecret ? encryptToken(appSecret) : getSetting("facebook_app", {}).secretEnc,
          configurationId,
        });
        audit("facebook_app_saved", `App ID ending ${appId.slice(-4)}${configurationId ? ", Configuration ID saved" : ""}`);
        return json({ ok: true, configured: true, appId, secretSaved: true, configurationId, redirectUri: facebookRedirectUri(req), message: configurationId
          ? "Meta app saved with Configuration ID. Now tap Connect Facebook ID in My App and log in with your Facebook ID."
          : "Meta app saved. If your Meta app uses Facebook Login for Business, also save its Configuration ID here, then tap Connect Facebook ID in My App." });
      }
      const cfg = facebookConfig();
      const base = facebookRedirectUri(req).replace("/api/facebook/connect/callback", "");
      return json({ configured: !!cfg, appId: cfg?.appId || "", secretSaved: !!cfg, configurationId: cfg?.configurationId || "", source: cfg?.source || null,
        redirectUri: facebookRedirectUri(req), scopes: FB_SCOPES,
        links: { terms: `${base}/terms`, privacy: `${base}/privacy`, dataDeletion: `${base}/data-deletion` } });
    }
    if (path === "/api/admin/tiktok") {
      if (req.method === "POST") {
        if (body.clear) {
          setSetting("tiktok_app", null);
          audit("tiktok_app_cleared", "");
          return json({ ok: true, configured: false, secretSaved: false, redirectUri: tiktokRedirectUri(req) });
        }
        const existing = tiktokConfig();
        // Empty box = keep the saved value (the full key is never shown back).
        const clientKey = cleanCredential(body.clientKey || "") || (existing?.clientKey || "");
        const clientSecret = cleanCredential(body.clientSecret || "");
        const keyProblem = tiktokKeyProblem(clientKey);
        if (keyProblem) return fail(keyProblem);
        if (!clientSecret && !existing) return fail("Paste the TikTok Client Secret. It is encrypted and never shown again.");
        if (clientSecret) { const sp = tiktokSecretProblem(clientSecret); if (sp) return fail(sp); }
        const prev = getSetting("tiktok_app", {}) || {};
        setSetting("tiktok_app", { clientKey, secretEnc: clientSecret ? encryptToken(clientSecret) : credentialString(prev.secretEnc ?? prev.secret_enc ?? prev.clientSecretEnc ?? "") });
        if (typeof body.audited === "boolean") setSetting("tiktok_audited", body.audited);
        const mask = tiktokKeyMask(clientKey);
        audit("tiktok_app_saved", `Client Key ${mask.display}`);
        return json({ ok: true, configured: true, clientKeyMask: mask, secretSaved: true, redirectUri: tiktokRedirectUri(req),
          message: `TikTok app saved. Saved Client Key check: ${mask.display}. Compare the first 2 and last 2 letters with TikTok Credentials (Production app). If they match, tap Connect TikTok in My App.` });
      }
      const cfg = tiktokConfig();
      return json({ configured: !!cfg, audited: tiktokAudited(), clientKeyMask: tiktokKeyMask(cfg?.clientKey || ""), keyProblem: cfg ? tiktokKeyProblem(cfg.clientKey) : null, secretSaved: !!cfg, source: cfg?.source || null, redirectUri: tiktokRedirectUri(req) });
    }
    if (path === "/api/admin/settings" && req.method === "POST") {
      if (body.brand) setSetting("brand", { ...brand(), ...body.brand });
      if (Array.isArray(body.plans) && body.plans.length) setSetting("plans", body.plans);
      if (typeof body.terms === "string") setSetting("terms", body.terms);
      if (typeof body.privacy === "string") setSetting("privacy", body.privacy);
      audit("settings_saved", "");
      return json({ ok: true, brand: brand(), plans: plans() });
    }
  }
  return fail("Not found.", 404);
}

// ---------------------------------------------------------------------------
// Static website + server
// ---------------------------------------------------------------------------
const TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css", ".png": "image/png", ".webmanifest": "application/manifest+json", ".json": "application/json", ".svg": "image/svg+xml", ".txt": "text/plain; charset=utf-8" };
const escHtml = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
function legalPage(kind) {
  const isTerms = kind === "terms";
  const title = isTerms ? "Terms of Service" : kind === "data-deletion" ? "Data Deletion Instructions" : "Privacy Policy";
  const name = brand().name || "RozPage";
  const support = brand().supportEmail || "";
  const text = (kind === "data-deletion"
    ? `${name} data deletion\n\nTo delete your ${name} data:\n\n1. Log in to ${name}.\n2. Open My App.\n3. Tap Disconnect ID beside each connected Facebook ID, and Disconnect account beside each TikTok account. This removes the connection and pauses uploading.\n4. Delete any Page card you no longer want.\n\nTo delete your whole ${name} account and all stored data (account details, connected Page and TikTok account records, sources, queues and activity history), contact the owner${support ? ` at ${support}` : " through the WhatsApp number on the sales page"} from your registered email or mobile number and ask for account deletion. The owner will delete the account from Admin and confirm to you.\n\nVideos already posted on Facebook or TikTok stay on those platforms. Delete those inside Facebook or TikTok.\n\nYou can also remove ${name} access any time in your Facebook Settings under Apps and websites, and in your TikTok account settings.`
    : String(getSetting(kind, "") || "").trim()) ||
    (isTerms
      ? `${name} helps creators connect their own social media accounts and schedule their own videos. By using ${name} you agree to post only content you own or have permission to post, and to follow the rules of each platform you connect.`
      : `${name} stores your account details and the access tokens for the social media accounts you connect, encrypted on the server, only so it can post the videos you schedule. We never sell your data. You can disconnect an account at any time inside ${name}.`);
  const body = text.split(/\n{2,}/).map((p) => `<p>${escHtml(p).replace(/\n/g, "<br>")}</p>`).join("\n");
  return new Response(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escHtml(title)} — ${escHtml(name)}</title>
<style>body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:#0b1220;color:#e8eef7;line-height:1.65}main{max-width:760px;margin:0 auto;padding:28px 20px 48px}h1{font-size:28px;margin:8px 0 18px}p{white-space:normal;margin:0 0 14px}a{color:#5aa2ff}.back{display:inline-block;margin-bottom:10px}</style>
</head><body><main>
<a class="back" href="/">← Back to ${escHtml(name)}</a>
<h1>${escHtml(title)}</h1>
${body}
<p><a href="/terms">Terms of Service</a> · <a href="/privacy">Privacy Policy</a> · <a href="/data-deletion">Data Deletion</a></p>
</main></body></html>`, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-cache" } });
}
const HOME_HTML = await Bun.file("./public/index.html").text();
const HOME_GZIP = Bun.gzipSync(HOME_HTML);
Bun.serve({
  port: PORT,
  hostname: "0.0.0.0",
  async fetch(req) {
    const url = new URL(req.url);
    if (url.pathname.startsWith("/api/")) {
      try { return await api(req, url.pathname); }
      catch (e) { console.error(e); return fail("Something went wrong on the server. Please try again.", 500); }
    }
    if (url.pathname.startsWith("/media/video/")) {
      const token = url.pathname.split("/").pop().replace(/\.mp4$/,"");
      const j = db.query("SELECT * FROM video_jobs WHERE public_token=? AND status='ready'").get(token);
      if (!j) return new Response("Not found", { status: 404 });
      const f = Bun.file(join(DATA_DIR, "videos", String(j.account_id), String(j.id), "video.mp4"));
      if (!(await f.exists())) return new Response("Not found", { status: 404 });
      return new Response(f, { headers: { "content-type": "video/mp4" } });
    }
    if (url.pathname === "/terms" || url.pathname === "/terms/") return legalPage("terms");
    if (url.pathname === "/privacy" || url.pathname === "/privacy/") return legalPage("privacy");
    if (url.pathname === "/data-deletion" || url.pathname === "/data-deletion/") return legalPage("data-deletion");
    const clean = url.pathname === "/" ? "/index.html" : url.pathname.replace(/\.\.+/g, "");
    if (clean === "/index.html") {
      if ((req.headers.get("accept-encoding") || "").includes("gzip"))
        return new Response(HOME_GZIP, { headers: { "content-type": TYPES[".html"], "content-encoding": "gzip", "cache-control": "no-cache", "vary": "Accept-Encoding" } });
      return new Response(HOME_HTML, { headers: { "content-type": TYPES[".html"], "cache-control": "no-cache" } });
    }
    const file = Bun.file(join("./public", clean));
    if (await file.exists()) return new Response(file, { headers: { "content-type": TYPES[extname(clean)] || "application/octet-stream", "cache-control": "public, max-age=86400, immutable" } });
    return new Response(HOME_HTML, { headers: { "content-type": TYPES[".html"], "cache-control": "no-cache" } });
  },
});
console.log(`${brand().name} is running on port ${PORT}. Data folder: ${DATA_DIR}. Worker checks every 5 minutes.`);
