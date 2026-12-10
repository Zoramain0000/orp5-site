require("dotenv").config();
const express = require("express");
const session = require("express-session");
const PgSession = require("connect-pg-simple")(session);
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const rateLimit = require("express-rate-limit");
const helmet = require("helmet");
const nodemailer = require("nodemailer");
const path = require("path");

const app = express();
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === "production" ? { rejectUnauthorized: false } : false,
  max: 5, idleTimeoutMillis: 10000, connectionTimeoutMillis: 10000
});
const PORT = Number(process.env.PORT || 3000);

if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
  throw new Error("SESSION_SECRET must be set to a random value of at least 32 characters.");
}

app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: false, limit: "1mb" }));
app.use(session({
  store: new PgSession({ pool, tableName: "user_sessions", createTableIfMissing: true }),
  name: "ok.sid",
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true, sameSite: "lax",
    secure: process.env.COOKIE_SECURE === "true",
    maxAge: 1000 * 60 * 60 * 24 * 14
  }
}));
app.use(express.static(path.join(__dirname, "public")));

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false });
const postLimiter = rateLimit({ windowMs: 60 * 1000, limit: 20, standardHeaders: true, legacyHeaders: false });
const clean = (v, max=5000) => String(v ?? "").trim().slice(0, max);
const publicUser = u => ({ id:u.id, username:u.username, displayName:u.display_name, bio:u.bio, avatarUrl:u.avatar_url, bannerUrl:u.banner_url, role:u.role, createdAt:u.created_at });

async function requireAuth(req, res, next) {
  if (!req.session.userId || !req.session.loginId) return res.status(401).json({ error:"Sign in required." });
  try {
    const q = await pool.query("SELECT id, active_login_id, role FROM users WHERE id=$1", [req.session.userId]);
    if (!q.rowCount || q.rows[0].active_login_id !== req.session.loginId) {
      req.session.destroy(() => {});
      return res.status(401).json({ error:"This account is active in another session. Sign in again." });
    }
    req.user = q.rows[0];
    next();
  } catch (e) { next(e); }
}
const requireStaff = (req,res,next) => {
  if (!["moderator","admin","owner"].includes(req.user.role)) return res.status(403).json({error:"Staff access required."});
  next();
};

app.get("/api/health", async (req,res) => {
  try { await pool.query("SELECT 1"); res.json({ status:"ok", service:"ORPHAN KNOWLEDGE", database:"connected" }); }
  catch { res.status(503).json({ status:"degraded", database:"unavailable" }); }
});

app.post("/api/auth/register", authLimiter, async (req,res,next) => {
  try {
    const username = clean(req.body.username,30).toLowerCase();
    const email = clean(req.body.email,254).toLowerCase();
    const displayName = clean(req.body.displayName,80);
    const password = String(req.body.password || "");
    if (!/^[a-z0-9_]{3,30}$/.test(username)) return res.status(400).json({error:"Username must be 3–30 characters using letters, numbers or underscores."});
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({error:"Enter a valid email address."});
    if (password.length < 12) return res.status(400).json({error:"Use a password with at least 12 characters."});
    if (!displayName) return res.status(400).json({error:"Display name is required."});
    const hash = await bcrypt.hash(password, 12);
    const result = await pool.query(
      "INSERT INTO users(username,email,display_name,password_hash) VALUES($1,$2,$3,$4) RETURNING *",
      [username,email,displayName,hash]
    );
    const u = result.rows[0], loginId = crypto.randomUUID();
    await pool.query("UPDATE users SET active_login_id=$1 WHERE id=$2",[loginId,u.id]);
    req.session.userId = u.id; req.session.loginId = loginId;
    res.status(201).json({user:publicUser(u)});
  } catch(e) {
    if (e.code === "23505") return res.status(409).json({error:"That username or email is already registered."});
    next(e);
  }
});

app.post("/api/auth/login", authLimiter, async (req,res,next) => {
  try {
    const identity = clean(req.body.identity,254).toLowerCase();
    const password = String(req.body.password || "");
    const q = await pool.query("SELECT * FROM users WHERE lower(username)=lower($1) OR lower(email)=lower($1) LIMIT 1",[identity]);
    if (!q.rowCount || !(await bcrypt.compare(password,q.rows[0].password_hash))) return res.status(401).json({error:"Incorrect username/email or password."});
    const u = q.rows[0], loginId = crypto.randomUUID();
    // One-device enforcement: only the newest loginId remains valid.
    await pool.query("UPDATE users SET active_login_id=$1 WHERE id=$2",[loginId,u.id]);
    req.session.regenerate(err => {
      if (err) return next(err);
      req.session.userId=u.id; req.session.loginId=loginId;
      req.session.save(err2 => err2 ? next(err2) : res.json({user:publicUser(u)}));
    });
  } catch(e) { next(e); }
});

app.post("/api/auth/logout", requireAuth, async (req,res) => {
  await pool.query("UPDATE users SET active_login_id=NULL WHERE id=$1 AND active_login_id=$2",[req.user.id,req.session.loginId]);
  req.session.destroy(() => res.json({ok:true}));
});

app.get("/api/me", requireAuth, async (req,res,next) => {
  try {
    const q = await pool.query("SELECT * FROM users WHERE id=$1",[req.user.id]);
    res.json({user:publicUser(q.rows[0])});
  } catch(e) { next(e); }
});

app.patch("/api/me", requireAuth, async (req,res,next) => {
  try {
    const displayName=clean(req.body.displayName,80), bio=clean(req.body.bio,500);
    if (!displayName) return res.status(400).json({error:"Display name cannot be empty."});
    const q=await pool.query("UPDATE users SET display_name=$1,bio=$2 WHERE id=$3 RETURNING *",[displayName,bio,req.user.id]);
    res.json({user:publicUser(q.rows[0])});
  } catch(e) { next(e); }
});

app.get("/api/users", async (req,res,next) => {
  try {
    const term=clean(req.query.q,60);
    if (term.length < 2) return res.json({users:[]});
    const q=await pool.query(
      "SELECT id,username,display_name,bio,avatar_url,role,created_at FROM users WHERE username ILIKE $1 OR display_name ILIKE $1 ORDER BY username LIMIT 30",
      [`%${term.replace(/[%_]/g,"\\$&")}%`]
    );
    res.json({users:q.rows.map(publicUser)});
  } catch(e) { next(e); }
});

app.post("/api/users/:id/follow", requireAuth, async (req,res,next) => {
  try {
    if (req.params.id===req.user.id) return res.status(400).json({error:"You cannot follow yourself."});
    const target=await pool.query("SELECT id FROM users WHERE id=$1",[req.params.id]);
    if (!target.rowCount) return res.status(404).json({error:"Account not found."});
    const inserted=await pool.query("INSERT INTO follows(follower_id,followed_id) VALUES($1,$2) ON CONFLICT DO NOTHING RETURNING followed_id",[req.user.id,req.params.id]);
    if (inserted.rowCount) await pool.query("INSERT INTO notifications(user_id,actor_id,kind,entity_id,message) VALUES($1,$2,'follow',$2,'started following you')",[req.params.id,req.user.id]);
    res.json({following:true});
  } catch(e) { next(e); }
});
app.delete("/api/users/:id/follow", requireAuth, async (req,res,next) => {
  try { await pool.query("DELETE FROM follows WHERE follower_id=$1 AND followed_id=$2",[req.user.id,req.params.id]); res.json({following:false}); }
  catch(e) { next(e); }
});

app.get("/api/posts", async (req,res,next) => {
  try {
    let viewer = null;
    if (req.session.userId && req.session.loginId) {
      const active = await pool.query("SELECT id FROM users WHERE id=$1 AND active_login_id=$2",[req.session.userId,req.session.loginId]);
      if (active.rowCount) viewer = req.session.userId;
    }
    const limit = Math.min(50, Math.max(1, Number.parseInt(req.query.limit,10) || 20));
    const offset = Math.max(0, Math.min(1000, Number.parseInt(req.query.offset,10) || 0));
    const q=await pool.query(`
      SELECT p.id,p.body,p.visibility,p.created_at,p.updated_at,
        u.id AS author_id,u.username,u.display_name,u.avatar_url,
        (SELECT COUNT(*)::int FROM post_likes l WHERE l.post_id=p.id) AS like_count,
        (SELECT COUNT(*)::int FROM comments c WHERE c.post_id=p.id) AS comment_count,
        CASE WHEN $1::uuid IS NULL THEN false ELSE EXISTS(
          SELECT 1 FROM post_likes l WHERE l.post_id=p.id AND l.user_id=$1
        ) END AS liked_by_me
      FROM posts p JOIN users u ON u.id=p.user_id
      WHERE p.visibility='public'
        OR ($1::uuid IS NOT NULL AND p.user_id=$1)
        OR ($1::uuid IS NOT NULL AND p.visibility='followers' AND EXISTS(
          SELECT 1 FROM follows f WHERE f.follower_id=$1 AND f.followed_id=p.user_id))
        OR ($1::uuid IS NOT NULL AND p.visibility='friends' AND EXISTS(
          SELECT 1 FROM follows a WHERE a.follower_id=$1 AND a.followed_id=p.user_id)
          AND EXISTS(SELECT 1 FROM follows b WHERE b.follower_id=p.user_id AND b.followed_id=$1))
      ORDER BY p.created_at DESC LIMIT $2 OFFSET $3`,[viewer,limit,offset]);
    res.json({posts:q.rows,limit,offset,hasMore:q.rowCount===limit});
  } catch(e) { next(e); }
});

app.post("/api/posts", requireAuth, postLimiter, async (req,res,next) => {
  try {
    const body=clean(req.body.body,50000);
    const visibility=["public","followers","friends","private"].includes(req.body.visibility) ? req.body.visibility : "public";
    if (!body) return res.status(400).json({error:"Write something before publishing."});
    const q=await pool.query("INSERT INTO posts(user_id,body,visibility) VALUES($1,$2,$3) RETURNING *",[req.user.id,body,visibility]);
    res.status(201).json({post:q.rows[0]});
  } catch(e) { next(e); }
});

// Toggle a reaction. The insert/delete is idempotent and never trusts client counts.
app.post("/api/posts/:id/like", requireAuth, async (req,res,next) => {
  try {
    const post=await pool.query(`SELECT p.id,p.user_id FROM posts p WHERE p.id=$1 AND (p.visibility='public' OR p.user_id=$2 OR (p.visibility='followers' AND EXISTS(SELECT 1 FROM follows f WHERE f.follower_id=$2 AND f.followed_id=p.user_id)) OR (p.visibility='friends' AND EXISTS(SELECT 1 FROM follows f WHERE f.follower_id=$2 AND f.followed_id=p.user_id) AND EXISTS(SELECT 1 FROM follows f WHERE f.follower_id=p.user_id AND f.followed_id=$2)))`,[req.params.id,req.user.id]);
    if (!post.rowCount) return res.status(404).json({error:"Post not found or not available."});
    const existing=await pool.query("DELETE FROM post_likes WHERE post_id=$1 AND user_id=$2 RETURNING post_id",[req.params.id,req.user.id]);
    let liked=false;
    if (!existing.rowCount) { await pool.query("INSERT INTO post_likes(post_id,user_id) VALUES($1,$2) ON CONFLICT DO NOTHING",[req.params.id,req.user.id]); liked=true;
      if (post.rows[0].user_id !== req.user.id) await pool.query("INSERT INTO notifications(user_id,actor_id,kind,entity_id,message) VALUES($1,$2,'like',$3,'liked your post')",[post.rows[0].user_id,req.user.id,req.params.id]);
    }
    const count=await pool.query("SELECT COUNT(*)::int AS count FROM post_likes WHERE post_id=$1",[req.params.id]);
    res.json({liked,likeCount:count.rows[0].count});
  } catch(e) { next(e); }
});

app.get("/api/posts/:id/comments", async (req,res,next) => {
  try {
    let viewer = null;
    if (req.session.userId && req.session.loginId) {
      const active = await pool.query("SELECT id FROM users WHERE id=$1 AND active_login_id=$2",[req.session.userId,req.session.loginId]);
      if (active.rowCount) viewer = req.session.userId;
    }
    const post=await pool.query(`SELECT p.id FROM posts p WHERE p.id=$1 AND (p.visibility='public' OR ($2::uuid IS NOT NULL AND p.user_id=$2) OR ($2::uuid IS NOT NULL AND p.visibility='followers' AND EXISTS(SELECT 1 FROM follows f WHERE f.follower_id=$2 AND f.followed_id=p.user_id)) OR ($2::uuid IS NOT NULL AND p.visibility='friends' AND EXISTS(SELECT 1 FROM follows f WHERE f.follower_id=$2 AND f.followed_id=p.user_id) AND EXISTS(SELECT 1 FROM follows f WHERE f.follower_id=p.user_id AND f.followed_id=$2)))`,[req.params.id,viewer]);
    if (!post.rowCount) return res.status(404).json({error:"Post not found or not available."});
    const q=await pool.query(`SELECT c.id,c.body,c.created_at,u.id AS user_id,u.username,u.display_name,u.avatar_url FROM comments c JOIN users u ON u.id=c.user_id WHERE c.post_id=$1 ORDER BY c.created_at ASC LIMIT 100`,[req.params.id]);
    res.json({comments:q.rows});
  } catch(e) { next(e); }
});

app.post("/api/posts/:id/comments", requireAuth, postLimiter, async (req,res,next) => {
  try {
    const body=clean(req.body.body,4000);
    if (!body) return res.status(400).json({error:"Comment cannot be empty."});
    const post=await pool.query(`SELECT p.id,p.user_id FROM posts p WHERE p.id=$1 AND (p.visibility='public' OR p.user_id=$2 OR (p.visibility='followers' AND EXISTS(SELECT 1 FROM follows f WHERE f.follower_id=$2 AND f.followed_id=p.user_id)) OR (p.visibility='friends' AND EXISTS(SELECT 1 FROM follows f WHERE f.follower_id=$2 AND f.followed_id=p.user_id) AND EXISTS(SELECT 1 FROM follows f WHERE f.follower_id=p.user_id AND f.followed_id=$2)))`,[req.params.id,req.user.id]);
    if (!post.rowCount) return res.status(404).json({error:"Post not found or not available."});
    const q=await pool.query("INSERT INTO comments(post_id,user_id,body) VALUES($1,$2,$3) RETURNING id,body,created_at",[req.params.id,req.user.id,body]);
    if (post.rows[0].user_id!==req.user.id) await pool.query("INSERT INTO notifications(user_id,actor_id,kind,entity_id,message) VALUES($1,$2,'comment',$3,'commented on your post')",[post.rows[0].user_id,req.user.id,req.params.id]);
    res.status(201).json({comment:q.rows[0]});
  } catch(e) { next(e); }
});

app.get("/api/notifications", requireAuth, async (req,res,next) => {
  try {
    const q=await pool.query(`SELECT n.id,n.kind,n.entity_id,n.message,n.read_at,n.created_at,u.username,u.display_name FROM notifications n LEFT JOIN users u ON u.id=n.actor_id WHERE n.user_id=$1 ORDER BY n.created_at DESC LIMIT 50`,[req.user.id]);
    res.json({notifications:q.rows,unread:q.rows.filter(n=>!n.read_at).length});
  } catch(e) { next(e); }
});
app.post("/api/notifications/read", requireAuth, async (req,res,next) => {
  try { await pool.query("UPDATE notifications SET read_at=NOW() WHERE user_id=$1 AND read_at IS NULL",[req.user.id]); res.json({ok:true}); }
  catch(e) { next(e); }
});

app.get("/api/messages/:userId", requireAuth, async (req,res,next) => {
  try {
    if (!/^[0-9a-f-]{36}$/i.test(req.params.userId)) return res.status(400).json({error:"Invalid account ID."});
    const exists=await pool.query("SELECT id FROM users WHERE id=$1",[req.params.userId]);
    if (!exists.rowCount) return res.status(404).json({error:"Account not found."});
    const q=await pool.query(
      `SELECT id,sender_id,recipient_id,body,created_at FROM messages
       WHERE (sender_id=$1 AND recipient_id=$2) OR (sender_id=$2 AND recipient_id=$1)
       ORDER BY created_at ASC LIMIT 200`,[req.user.id,req.params.userId]);
    res.json({messages:q.rows});
  } catch(e) { next(e); }
});

app.post("/api/messages/:userId", requireAuth, postLimiter, async (req,res,next) => {
  try {
    if (!/^[0-9a-f-]{36}$/i.test(req.params.userId)) return res.status(400).json({error:"Invalid account ID."});
    if (req.params.userId===req.user.id) return res.status(400).json({error:"You cannot message yourself."});
    const body=clean(req.body.body,10000);
    if (!body) return res.status(400).json({error:"Message cannot be empty."});
    const q=await pool.query("INSERT INTO messages(sender_id,recipient_id,body) VALUES($1,$2,$3) RETURNING *",[req.user.id,req.params.userId,body]);
    res.status(201).json({message:q.rows[0]});
  } catch(e) { next(e); }
});

app.post("/api/reports", requireAuth, async (req,res,next) => {
  try {
    const type=["post","user","message"].includes(req.body.targetType) ? req.body.targetType : null;
    const reason=clean(req.body.reason,1000);
    if (!type || !req.body.targetId || !reason) return res.status(400).json({error:"Target type, target ID and reason are required."});
    await pool.query("INSERT INTO reports(reporter_id,target_type,target_id,reason) VALUES($1,$2,$3,$4)",[req.user.id,type,req.body.targetId,reason]);
    res.status(201).json({ok:true});
  } catch(e) { next(e); }
});

app.get("/api/admin/reports", requireAuth, requireStaff, async (req,res,next) => {
  try {
    const q=await pool.query("SELECT r.*,u.username AS reporter FROM reports r JOIN users u ON u.id=r.reporter_id ORDER BY r.created_at DESC LIMIT 200");
    res.json({reports:q.rows});
  } catch(e) { next(e); }
});

app.post("/api/auth/forgot", authLimiter, async (req,res,next) => {
  try {
    const email=clean(req.body.email,254).toLowerCase();
    const q=await pool.query("SELECT id,email FROM users WHERE email=$1",[email]);
    // Always return the same response to prevent account enumeration.
    if (q.rowCount && process.env.SMTP_HOST) {
      const token=crypto.randomBytes(32).toString("hex");
      const tokenHash=crypto.createHash("sha256").update(token).digest("hex");
      await pool.query("INSERT INTO password_resets(user_id,token_hash,expires_at) VALUES($1,$2,NOW()+INTERVAL '30 minutes')",[q.rows[0].id,tokenHash]);
      const transporter=nodemailer.createTransport({host:process.env.SMTP_HOST,port:Number(process.env.SMTP_PORT||587),secure:Number(process.env.SMTP_PORT)===465,auth:{user:process.env.SMTP_USER,pass:process.env.SMTP_PASS}});
      const link=`${process.env.APP_ORIGIN}/reset-password.html?token=${token}`;
      await transporter.sendMail({from:process.env.MAIL_FROM,to:email,subject:"ORPHAN KNOWLEDGE password reset",text:`Use this one-time link within 30 minutes: ${link}`});
    }
    res.json({message:"If the address is registered and email delivery is configured, recovery instructions will be sent."});
  } catch(e) { next(e); }
});

app.post("/api/auth/reset", authLimiter, async (req,res,next) => {
  try {
    const token=clean(req.body.token,128), password=String(req.body.password||"");
    if (password.length<12) return res.status(400).json({error:"Use a password with at least 12 characters."});
    const hash=crypto.createHash("sha256").update(token).digest("hex");
    const q=await pool.query("SELECT * FROM password_resets WHERE token_hash=$1 AND used_at IS NULL AND expires_at>NOW() LIMIT 1",[hash]);
    if (!q.rowCount) return res.status(400).json({error:"Recovery link is invalid or expired."});
    const passwordHash=await bcrypt.hash(password,12);
    await pool.query("BEGIN");
    try {
      await pool.query("UPDATE users SET password_hash=$1,active_login_id=NULL WHERE id=$2",[passwordHash,q.rows[0].user_id]);
      await pool.query("UPDATE password_resets SET used_at=NOW() WHERE id=$1",[q.rows[0].id]);
      await pool.query("COMMIT");
    } catch(err) { await pool.query("ROLLBACK"); throw err; }
    res.json({ok:true,message:"Password changed. Please sign in again."});
  } catch(e) { next(e); }
});

app.use("/api", (req,res) => res.status(404).json({error:"API route not found."}));
app.use((err,req,res,next) => {
  console.error(err);
  res.status(500).json({error:"Unexpected server error. Check server logs for details."});
});

if (require.main === module) {
  app.listen(PORT, () => console.log(`ORPHAN KNOWLEDGE running on port ${PORT}`));
}

module.exports = app;
