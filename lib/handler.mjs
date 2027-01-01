import pg from "pg";
import crypto from "node:crypto";

// ---------- database (Postgres via Neon / any DATABASE_URL) ----------
const CONN = process.env.DATABASE_URL || process.env.POSTGRES_URL || process.env.TEST_DB_URL;
let _pool;
function getPool() {
  if (!_pool) {
    if (!CONN) throw new Error("NO_DATABASE");
    const local = /localhost|127\.0\.0\.1/.test(CONN);
    _pool = new pg.Pool({ connectionString: CONN, ssl: local ? false : { rejectUnauthorized: false }, max: 5 });
    _pool.on("error", (e) => console.error("pg pool error", e.message));
  }
  return _pool;
}
function sqlTag(strings, ...vals) {
  let text = strings[0];
  vals.forEach((v, i) => { text += "$" + (i + 1) + strings[i + 1]; });
  return getPool().query(text, vals).then((r) => r.rows);
}
const DB = { sql: sqlTag, get pool() { return getPool(); } };

const SCHEMA = `
CREATE TABLE IF NOT EXISTS teams (
  id SERIAL PRIMARY KEY, name TEXT NOT NULL, code TEXT NOT NULL UNIQUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
CREATE UNIQUE INDEX IF NOT EXISTS teams_name_lower_idx ON teams (LOWER(name));
CREATE TABLE IF NOT EXISTS users (
  id SERIAL PRIMARY KEY, username TEXT NOT NULL, pass_hash TEXT NOT NULL, salt TEXT NOT NULL,
  team_id INTEGER REFERENCES teams(id) ON DELETE SET NULL,
  is_admin BOOLEAN NOT NULL DEFAULT FALSE, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
CREATE UNIQUE INDEX IF NOT EXISTS users_username_lower_idx ON users (LOWER(username));
CREATE INDEX IF NOT EXISTS users_team_idx ON users (team_id);
CREATE TABLE IF NOT EXISTS readings (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  day INTEGER NOT NULL CHECK (day >= 1 AND day <= 366),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  edited_by_admin BOOLEAN NOT NULL DEFAULT FALSE, PRIMARY KEY (user_id, day));
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value JSONB NOT NULL);
INSERT INTO settings (key, value) VALUES
  ('start_date', '"2026-12-21"'), ('end_date', '"2027-01-29"'),
  ('registration_open', 'true'), ('allow_makeup', 'false'), ('max_team_size', '10')
ON CONFLICT (key) DO NOTHING;
`;
let _ready;
function ensureSchema() {
  if (!_ready) {
    _ready = (async () => {
      const c = await getPool().connect();
      try {
        await c.query("SELECT pg_advisory_lock(424242)");
        await c.query(SCHEMA);
        const secret = crypto.randomBytes(48).toString("base64url");
        await c.query("INSERT INTO settings (key, value) VALUES ('session_secret', to_jsonb($1::text)) ON CONFLICT (key) DO NOTHING", [secret]);
        const r = await c.query("SELECT value #>> '{}' AS v FROM settings WHERE key = 'session_secret'");
        _secret = r.rows[0].v;
      } finally {
        await c.query("SELECT pg_advisory_unlock(424242)").catch(() => {});
        c.release();
      }
    })().catch((e) => { _ready = null; throw e; });
  }
  return _ready;
}
let _secret = null;
function db() { return DB; }

const SECRET = () => process.env.SESSION_SECRET || _secret;
const ADMIN_USERNAMES = () =>
  (process.env.ADMIN_USERNAMES || "yumna.admin").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
const TZ_OFFSET_MS = 4 * 3600 * 1000; // Asia/Muscat
const DAY_MS = 86400000;

// ---------- helpers ----------
const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
const fail = (msg, status = 400) => json({ error: msg }, status);

function todayStr() {
  return new Date(Date.now() + TZ_OFFSET_MS).toISOString().slice(0, 10);
}
function dateToNum(s) {
  return Date.parse(s + "T00:00:00Z");
}
function addDays(s, n) {
  return new Date(dateToNum(s) + n * DAY_MS).toISOString().slice(0, 10);
}

async function getSettings() {
  const rows = await db().sql`SELECT key, value::text AS value FROM settings WHERE key <> 'session_secret'`;
  const s = {};
  for (const r of rows) s[r.key] = JSON.parse(r.value);
  const totalDays = Math.max(1, Math.round((dateToNum(s.end_date) - dateToNum(s.start_date)) / DAY_MS) + 1);
  const today = todayStr();
  const dayIndex = Math.floor((dateToNum(today) - dateToNum(s.start_date)) / DAY_MS) + 1;
  let phase = "running";
  if (dayIndex < 1) phase = "before";
  else if (dayIndex > totalDays) phase = "after";
  return {
    startDate: s.start_date,
    endDate: s.end_date,
    registrationOpen: !!s.registration_open,
    allowMakeup: !!s.allow_makeup,
    totalDays,
    maxTeamSize: Math.max(2, parseInt(s.max_team_size ?? 10, 10) || 10),
    memberTarget: totalDays,
    today,
    dayIndex: phase === "running" ? dayIndex : null,
    rawDayIndex: dayIndex,
    phase,
    daysLeft: phase === "before" ? totalDays : phase === "after" ? 0 : totalDays - dayIndex,
  };
}

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString("hex");
}
function sign(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const sig = crypto.createHmac("sha256", SECRET()).update(body).digest("base64url");
  return `${body}.${sig}`;
}
function verify(token) {
  if (!token || !token.includes(".")) return null;
  const [body, sig] = token.split(".");
  const expected = crypto.createHmac("sha256", SECRET()).update(body).digest("base64url");
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const p = JSON.parse(Buffer.from(body, "base64url").toString());
    if (p.exp && p.exp < Date.now()) return null;
    return p;
  } catch {
    return null;
  }
}
async function currentUser(req) {
  const h = req.headers.get("authorization") || "";
  const p = verify(h.replace(/^Bearer\s+/i, ""));
  if (!p) return null;
  const rows = await db().sql`SELECT id, username, team_id, is_admin FROM users WHERE id = ${p.uid}`;
  const u = rows[0];
  if (!u) return null;
  u.is_admin = u.is_admin || ADMIN_USERNAMES().includes(u.username.toLowerCase());
  return u;
}
function issueToken(u) {
  return sign({ uid: u.id, exp: Date.now() + 180 * DAY_MS });
}
function genCode() {
  const alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
  let s = "";
  const bytes = crypto.randomBytes(6);
  for (const b of bytes) s += alphabet[b % alphabet.length];
  return s;
}
async function body(req) {
  try {
    return await req.json();
  } catch {
    return {};
  }
}
const cleanName = (s) => String(s || "").replace(/\s+/g, " ").trim();

// ---------- handlers ----------
async function register(req) {
  const { username, password } = await body(req);
  const name = cleanName(username);
  if (name.length < 3 || name.length > 30) return fail("اسم المستخدم يجب أن يكون بين 3 و30 حرفًا");
  if (!/^[\p{L}\p{N}_.\-]+$/u.test(name)) return fail("اسم المستخدم يقبل الحروف والأرقام و _ . - فقط وبدون مسافات");
  if (!password || String(password).length < 6) return fail("كلمة المرور يجب ألا تقل عن 6 أحرف");
  const exists = await db().sql`SELECT 1 FROM users WHERE LOWER(username) = LOWER(${name})`;
  if (exists.length) return fail("اسم المستخدم محجوز، اختر اسمًا آخر", 409);
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = hashPassword(String(password), salt);
  try {
    const [u] = await db().sql`
      INSERT INTO users (username, pass_hash, salt) VALUES (${name}, ${hash}, ${salt})
      RETURNING id, username`;
    return json({ token: issueToken(u), username: u.username });
  } catch (e) {
    return fail("اسم المستخدم محجوز، اختر اسمًا آخر", 409);
  }
}

async function login(req) {
  const { username, password } = await body(req);
  const name = cleanName(username);
  const rows = await db().sql`SELECT id, username, pass_hash, salt FROM users WHERE LOWER(username) = LOWER(${name})`;
  const u = rows[0];
  if (!u) {
    hashPassword(String(password || "x"), "00000000000000000000000000000000");
    return fail("اسم المستخدم أو كلمة المرور غير صحيحة", 401);
  }
  const h = hashPassword(String(password || ""), u.salt);
  if (!crypto.timingSafeEqual(Buffer.from(h, "hex"), Buffer.from(u.pass_hash, "hex")))
    return fail("اسم المستخدم أو كلمة المرور غير صحيحة", 401);
  return json({ token: issueToken(u), username: u.username });
}

async function teamTotal(teamId) {
  const [r] = await db().sql`
    SELECT COUNT(r.*)::int AS total FROM readings r JOIN users u ON u.id = r.user_id WHERE u.team_id = ${teamId}`;
  return r.total;
}

async function me(user) {
  const settings = await getSettings();
  const days = (await db().sql`SELECT day FROM readings WHERE user_id = ${user.id} ORDER BY day`).map((r) => r.day);
  let team = null;
  if (user.team_id) {
    const [t] = await db().sql`SELECT id, name, code FROM teams WHERE id = ${user.team_id}`;
    if (t) {
      const [m] = await db().sql`SELECT COUNT(*)::int AS n FROM users WHERE team_id = ${t.id}`;
      const total = await teamTotal(t.id);
      const names = (await db().sql`SELECT username FROM users WHERE team_id = ${t.id} ORDER BY created_at`).map((x) => x.username);
      const ranks = await leaderboardRows(settings.dayIndex);
      const mine = ranks.find((x) => x.id === t.id);
      team = { name: t.name, code: t.code, members: m.n, memberNames: names, today: mine ? mine.today : 0, todayRank: mine ? mine.todayRank : null, target: Math.max(1, m.n) * settings.totalDays, total, rank: mine ? mine.rank : null, teamsCount: ranks.length };
    }
  }
  return json({
    user: { username: user.username, isAdmin: user.is_admin },
    team,
    myDays: days,
    myTotal: days.length,
    doneToday: settings.dayIndex ? days.includes(settings.dayIndex) : false,
    settings,
  });
}

// Removes the user from their current team; deletes the team if nobody is left.
async function leaveInTx(client, userId) {
  const u = await client.query("SELECT team_id FROM users WHERE id = $1 FOR UPDATE", [userId]);
  const old = u.rows[0] && u.rows[0].team_id;
  if (!old) return null;
  await client.query("SELECT id FROM teams WHERE id = $1 FOR UPDATE", [old]);
  await client.query("UPDATE users SET team_id = NULL WHERE id = $1", [userId]);
  const m = await client.query("SELECT COUNT(*)::int AS n FROM users WHERE team_id = $1", [old]);
  if (m.rows[0].n === 0) await client.query("DELETE FROM teams WHERE id = $1", [old]);
  return { teamId: old, deleted: m.rows[0].n === 0 };
}

async function leaveTeam(user) {
  if (!user.team_id) return fail("لست عضوًا في أي فريق");
  const client = await db().pool.connect();
  try {
    await client.query("BEGIN");
    const r = await leaveInTx(client, user.id);
    await client.query("COMMIT");
    return json({ ok: true, teamDeleted: !!(r && r.deleted) });
  } catch (e) {
    await client.query("ROLLBACK").catch(() => {});
    throw e;
  } finally {
    client.release();
  }
}

const IN_TEAM_MSG = "أنت عضو في فريق بالفعل. يمكنك مغادرته والانتقال إلى فريق آخر.";

async function createTeam(req, user) {
  const settings = await getSettings();
  if (!settings.registrationOpen) return fail("التسجيل مغلق حاليًا من قِبل المشرفة");
  const b = await body(req);
  if (user.team_id && !b.switch) return json({ error: IN_TEAM_MSG, inTeam: true }, 409);
  const name = cleanName(b.name);
  if (name.length < 2 || name.length > 40) return fail("اسم الفريق يجب أن يكون بين 2 و40 حرفًا");
  const client = await db().pool.connect();
  try {
    await client.query("BEGIN");
    const dup = await client.query("SELECT 1 FROM teams WHERE LOWER(name) = LOWER($1)", [name]);
    if (dup.rows.length) {
      await client.query("ROLLBACK");
      return fail("اسم الفريق مستخدم، اختر اسمًا مميزًا آخر", 409);
    }
    await leaveInTx(client, user.id);
    let code, t;
    for (let i = 0; i < 5; i++) {
      code = genCode();
      try {
        await client.query("SAVEPOINT sp");
        t = await client.query("INSERT INTO teams (name, code) VALUES ($1, $2) RETURNING id, name, code", [name, code]);
        break;
      } catch (e) {
        await client.query("ROLLBACK TO SAVEPOINT sp");
        if (i === 4) throw e;
      }
    }
    await client.query("UPDATE users SET team_id = $1 WHERE id = $2", [t.rows[0].id, user.id]);
    await client.query("COMMIT");
    return json({ name: t.rows[0].name, code: t.rows[0].code });
  } catch (e) {
    await client.query("ROLLBACK").catch(() => {});
    if (String(e.message).includes("teams_name_lower_idx")) return fail("اسم الفريق مستخدم، اختر اسمًا آخر", 409);
    throw e;
  } finally {
    client.release();
  }
}

async function teamInfo(code) {
  const rows = await db().sql`SELECT id, name FROM teams WHERE code = ${String(code).toUpperCase()}`;
  if (!rows.length) return fail("لم يتم العثور على فريق بهذا الرمز", 404);
  const [m] = await db().sql`SELECT COUNT(*)::int AS n FROM users WHERE team_id = ${rows[0].id}`;
  const st = await getSettings();
  return json({ name: rows[0].name, members: m.n, max: st.maxTeamSize, full: m.n >= st.maxTeamSize });
}

async function joinTeam(code, user, req) {
  const settings = await getSettings();
  if (!settings.registrationOpen) return fail("التسجيل مغلق حاليًا من قِبل المشرفة");
  const b = await body(req);
  if (user.team_id && !b.switch) return json({ error: IN_TEAM_MSG, inTeam: true }, 409);
  const client = await db().pool.connect();
  try {
    await client.query("BEGIN");
    const t = await client.query("SELECT id, name FROM teams WHERE code = $1 FOR UPDATE", [String(code).toUpperCase()]);
    if (!t.rows.length) {
      await client.query("ROLLBACK");
      return fail("لم يتم العثور على فريق بهذا الرمز", 404);
    }
    if (user.team_id === t.rows[0].id) {
      await client.query("ROLLBACK");
      return fail("أنت عضو في هذا الفريق بالفعل");
    }
    const m = await client.query("SELECT COUNT(*)::int AS n FROM users WHERE team_id = $1", [t.rows[0].id]);
    if (m.rows[0].n >= settings.maxTeamSize) {
      await client.query("ROLLBACK");
      return fail(`هذا الفريق مكتمل (${settings.maxTeamSize} أعضاء)، لا يمكن الانضمام إليه`);
    }
    await leaveInTx(client, user.id);
    await client.query("UPDATE users SET team_id = $1 WHERE id = $2", [t.rows[0].id, user.id]);
    await client.query("COMMIT");
    return json({ name: t.rows[0].name, members: m.rows[0].n + 1, members: m.rows[0].n + 1, max: settings.maxTeamSize, full: m.rows[0].n + 1 >= settings.maxTeamSize });
  } catch (e) {
    await client.query("ROLLBACK").catch(() => {});
    throw e;
  } finally {
    client.release();
  }
}

async function checkin(req, user) {
  const settings = await getSettings();
  if (!user.team_id) return fail("انضم إلى فريق أولًا");
  if (settings.phase === "before") return fail(`لم يبدأ التحدي بعد، يبدأ في ${settings.startDate}`);
  if (settings.phase === "after") return fail("انتهى التحدي، بارك الله في جهودكم");
  let { day } = await body(req);
  day = day ? parseInt(day, 10) : settings.dayIndex;
  if (!Number.isInteger(day) || day < 1 || day > settings.dayIndex) return fail("يوم غير صالح");
  if (day !== settings.dayIndex && !settings.allowMakeup) return fail("التعويض عن الأيام السابقة غير مفعّل حاليًا");
  const res = await db().sql`
    INSERT INTO readings (user_id, day) VALUES (${user.id}, ${day}) ON CONFLICT DO NOTHING RETURNING day`;
  if (!res.length) return fail("سُجّل إنجاز هذا اليوم مسبقًا ✓", 409);
  return json({ ok: true, day });
}

async function undoCheckin(req, user) {
  const settings = await getSettings();
  const { day } = await body(req);
  const d = parseInt(day, 10);
  if (!settings.dayIndex || d !== settings.dayIndex)
    return fail("يمكن التراجع عن تسجيل اليوم الحالي فقط، وللتصحيح الأقدم تواصل مع المشرفة");
  await db().sql`DELETE FROM readings WHERE user_id = ${user.id} AND day = ${d}`;
  return json({ ok: true });
}

async function leaderboardRows(dayIndex) {
  if (dayIndex === undefined) dayIndex = (await getSettings()).dayIndex;
  const day = dayIndex || 0;
  const rows = await db().sql`
    SELECT t.id, t.name,
      COALESCE((SELECT COUNT(*) FROM readings r JOIN users u ON u.id = r.user_id WHERE u.team_id = t.id), 0)::int AS total,
      COALESCE((SELECT COUNT(*) FROM readings r JOIN users u ON u.id = r.user_id WHERE u.team_id = t.id AND r.day = ${day}), 0)::int AS today,
      (SELECT COUNT(*) FROM users u2 WHERE u2.team_id = t.id)::int AS members,
      t.created_at
    FROM teams t`;
  const assign = (key, field) => {
    const sorted = [...rows].sort((a, b) => b[key] - a[key] || (key === "today" ? b.total - a.total : 0) || new Date(a.created_at) - new Date(b.created_at));
    let rank = 0, prev = null;
    sorted.forEach((r, i) => { if (r[key] !== prev) rank = i + 1; prev = r[key]; r[field] = rank; });
  };
  assign("today", "todayRank");
  assign("total", "rank");
  rows.sort((a, b) => a.rank - b.rank || new Date(a.created_at) - new Date(b.created_at));
  return rows;
}

async function leaderboard() {
  const settings = await getSettings();
  const rows = await leaderboardRows(settings.dayIndex);
  const [p] = await db().sql`SELECT COUNT(*)::int AS n FROM users WHERE team_id IS NOT NULL`;
  return json({
    teams: rows.map((r) => ({ rank: r.rank, todayRank: r.todayRank, name: r.name, total: r.total, today: r.today, members: Math.max(1, r.members), target: Math.max(1, r.members) * settings.totalDays })),
    stats: { teams: rows.length, pages: rows.reduce((a, r) => a + r.total, 0), today: rows.reduce((a, r) => a + r.today, 0), participants: p.n },
    settings: {
      startDate: settings.startDate, endDate: settings.endDate, totalDays: settings.totalDays,
      memberTarget: settings.memberTarget, maxTeamSize: settings.maxTeamSize, dayIndex: settings.dayIndex, phase: settings.phase,
      daysLeft: settings.daysLeft, registrationOpen: settings.registrationOpen,
    },
  });
}

// ---------- admin ----------
async function adminOverview() {
  const settings = await getSettings();
  const teams = await db().sql`SELECT id, name, code, created_at FROM teams ORDER BY created_at`;
  const users = await db().sql`SELECT id, username, team_id, created_at FROM users ORDER BY created_at`;
  const readings = await db().sql`SELECT user_id, day FROM readings ORDER BY day`;
  const byUser = {};
  for (const r of readings) (byUser[r.user_id] ||= []).push(r.day);
  const members = users.map((u) => ({ id: u.id, username: u.username, teamId: u.team_id, days: byUser[u.id] || [] }));
  return json({
    settings,
    teams: teams.map((t) => {
      const ms = members.filter((m) => m.teamId === t.id);
      return { id: t.id, name: t.name, code: t.code, members: ms, total: ms.reduce((a, m) => a + m.days.length, 0) };
    }),
    loneUsers: members.filter((m) => !m.teamId && !ADMIN_USERNAMES().includes(m.username.toLowerCase())),
    stats: { teams: teams.length, users: users.length, participants: members.filter((m) => m.teamId).length, pages: readings.length },
  });
}

async function adminSettings(req) {
  const b = await body(req);
  const isDate = (s) => /^\d{4}-\d{2}-\d{2}$/.test(s || "");
  const cur = await getSettings();
  const start = b.startDate ?? cur.startDate;
  const end = b.endDate ?? cur.endDate;
  if (!isDate(start) || !isDate(end)) return fail("صيغة التاريخ غير صحيحة");
  if (dateToNum(end) < dateToNum(start)) return fail("تاريخ النهاية يجب أن يكون بعد البداية");
  if ((dateToNum(end) - dateToNum(start)) / DAY_MS > 365) return fail("المدة طويلة جدًا");
  const updates = { start_date: start, end_date: end };
  if (typeof b.registrationOpen === "boolean") updates.registration_open = b.registrationOpen;
  if (typeof b.allowMakeup === "boolean") updates.allow_makeup = b.allowMakeup;
  if (b.maxTeamSize !== undefined) {
    const n = parseInt(b.maxTeamSize, 10);
    if (!Number.isInteger(n) || n < 2 || n > 50) return fail("عدد أعضاء الفريق يجب أن يكون بين 2 و50");
    updates.max_team_size = n;
  }
  for (const [k, v] of Object.entries(updates)) {
    await db().sql`INSERT INTO settings (key, value) VALUES (${k}, ${JSON.stringify(v)}::jsonb)
      ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`;
  }
  return json({ ok: true, settings: await getSettings() });
}

async function adminReading(req) {
  const { userId, day, action } = await body(req);
  const settings = await getSettings();
  const d = parseInt(day, 10);
  if (!Number.isInteger(d) || d < 1 || d > settings.totalDays) return fail("يوم غير صالح");
  if (action === "add") {
    await db().sql`INSERT INTO readings (user_id, day, edited_by_admin) VALUES (${userId}, ${d}, TRUE) ON CONFLICT DO NOTHING`;
  } else if (action === "remove") {
    await db().sql`DELETE FROM readings WHERE user_id = ${userId} AND day = ${d}`;
  } else return fail("إجراء غير معروف");
  return json({ ok: true });
}

async function adminMember(req) {
  const { userId, action, teamId } = await body(req);
  const uid = parseInt(userId, 10);
  if (!Number.isInteger(uid)) return fail("مستخدم غير صالح");
  const client = await db().pool.connect();
  try {
    await client.query("BEGIN");
    const u = await client.query("SELECT id, team_id FROM users WHERE id = $1 FOR UPDATE", [uid]);
    if (!u.rows.length) { await client.query("ROLLBACK"); return fail("المستخدم غير موجود", 404); }
    let info = {};
    if (action === "remove") {
      const r = await leaveInTx(client, uid);
      info.oldTeamDeleted = !!(r && r.deleted);
    } else if (action === "move") {
      const tid = parseInt(teamId, 10);
      const t = await client.query("SELECT id FROM teams WHERE id = $1 FOR UPDATE", [tid]);
      if (!t.rows.length) { await client.query("ROLLBACK"); return fail("الفريق غير موجود", 404); }
      if (u.rows[0].team_id === tid) { await client.query("ROLLBACK"); return fail("العضو في هذا الفريق بالفعل"); }
      const r = await leaveInTx(client, uid);
      info.oldTeamDeleted = !!(r && r.deleted);
      await client.query("UPDATE users SET team_id = $1 WHERE id = $2", [tid, uid]);
      const m = await client.query("SELECT COUNT(*)::int AS n FROM users WHERE team_id = $1", [tid]);
      info.members = m.rows[0].n;
    } else { await client.query("ROLLBACK"); return fail("إجراء غير معروف"); }
    await client.query("COMMIT");
    return json({ ok: true, ...info });
  } catch (e) {
    await client.query("ROLLBACK").catch(() => {});
    throw e;
  } finally {
    client.release();
  }
}

async function adminDeleteTeam(id) {
  const client = await db().pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("DELETE FROM readings WHERE user_id IN (SELECT id FROM users WHERE team_id = $1)", [id]);
    await client.query("UPDATE users SET team_id = NULL WHERE team_id = $1", [id]);
    await client.query("DELETE FROM teams WHERE id = $1", [id]);
    await client.query("COMMIT");
  } catch (e) {
    await client.query("ROLLBACK").catch(() => {});
    throw e;
  } finally {
    client.release();
  }
  return json({ ok: true });
}

// ---------- router ----------
export async function handle(req) {
  try {
    await ensureSchema();
    const url = new URL(req.url);
    const raw = url.searchParams.get("__path");
    const path = (raw != null ? "/" + raw : url.pathname.replace(/^\/api/, "")).replace(/\/+$/, "") || "/";
    const m = req.method;
    const parts = path.split("/").filter(Boolean);

    if (m === "POST" && path === "/register") return await register(req);
    if (m === "POST" && path === "/login") return await login(req);
    if (m === "GET" && path === "/leaderboard") return await leaderboard();
    if (m === "GET" && parts[0] === "teams" && parts[1] && parts.length === 2) return await teamInfo(parts[1]);

    const user = await currentUser(req);
    if (!user) return fail("يرجى تسجيل الدخول", 401);

    if (m === "GET" && path === "/me") return await me(user);
    if (m === "POST" && path === "/teams") return await createTeam(req, user);
    if (m === "POST" && path === "/teams/leave") return await leaveTeam(user);
    if (m === "POST" && parts[0] === "teams" && parts[2] === "join") return await joinTeam(parts[1], user, req);
    if (m === "POST" && path === "/checkin") return await checkin(req, user);
    if (m === "DELETE" && path === "/checkin") return await undoCheckin(req, user);

    if (parts[0] === "admin") {
      if (!user.is_admin) return fail("هذه الصفحة للمشرفة فقط", 403);
      if (m === "GET" && path === "/admin/overview") return await adminOverview();
      if (m === "POST" && path === "/admin/settings") return await adminSettings(req);
      if (m === "POST" && path === "/admin/reading") return await adminReading(req);
      if (m === "POST" && path === "/admin/member") return await adminMember(req);
      if (m === "DELETE" && parts[1] === "teams" && parts[2]) return await adminDeleteTeam(parseInt(parts[2], 10));
    }
    return fail("غير موجود", 404);
  } catch (e) {
    console.error(e);
    if (String(e && e.message) === "NO_DATABASE")
      return fail("لم تُربط قاعدة البيانات بعد: أضيفي قاعدة Neon من تبويب Storage في Vercel ثم أعيدي النشر", 503);
    return fail("حدث خطأ في الخادم، حاول مرة أخرى", 500);
  }
}
