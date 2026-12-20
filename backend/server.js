import express from "express";
import helmet from "helmet";
import cors from "cors";
import cookieParser from "cookie-parser";
import rateLimit from "express-rate-limit";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import pg from "pg";
import crypto from "node:crypto";

const app = express();
const { Pool } = pg;
const PORT = process.env.PORT || 10000;
const DATABASE_URL = process.env.DATABASE_URL;
const JWT_SECRET = process.env.JWT_SECRET;
const APP_ORIGIN = process.env.APP_ORIGIN || "https://pata-mpenzi-legit.onrender.com";
if (!DATABASE_URL || !JWT_SECRET || JWT_SECRET.length < 32) {
  console.error("DATABASE_URL and a JWT_SECRET of at least 32 characters are required.");
  process.exit(1);
}
const pool = new Pool({ connectionString: DATABASE_URL, ssl: process.env.NODE_ENV === "production" ? { rejectUnauthorized: false } : false, max: 10 });
app.set("trust proxy", 1);
app.use(helmet({ crossOriginResourcePolicy: { policy: "cross-origin" } }));
const allowedOrigins = new Set([APP_ORIGIN, ...(process.env.APP_ORIGINS || "").split(",").map(value => value.trim()).filter(Boolean)]);
function isAllowedOrigin(origin) {
  if (!origin) return false;
  if (allowedOrigins.has(origin)) return true;
  try {
    const url = new URL(origin);
    return url.protocol === "https:" && /^[a-z0-9-]+\\.vercel\\.app$/i.test(url.hostname);
  } catch { return false; }
}
app.use(cors({ origin(origin, callback) {
  if (!origin || isAllowedOrigin(origin)) return callback(null, true);
  return callback(new Error("Origin not allowed."));
}, credentials: true, methods: ["GET","POST","PUT","OPTIONS"], allowedHeaders: ["Content-Type"], optionsSuccessStatus: 204 }));
app.use(express.json({ limit: "20kb" }));
app.use((req,res,next)=>{
  if (["POST","PUT","PATCH","DELETE"].includes(req.method)) {
    if (!isAllowedOrigin(req.get("origin"))) return res.status(403).json({error:"Request origin not allowed."});
  }
  next();
});
app.use(cookieParser());
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: "draft-7", legacyHeaders: false, message: { error: "Too many attempts. Try again later." } });
const cookieOptions = { httpOnly: true, secure: true, sameSite: "none", path: "/", maxAge: 7 * 24 * 60 * 60 * 1000 };
await pool.query(`
  CREATE TABLE IF NOT EXISTS members (
    id UUID PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    age_confirmed BOOLEAN NOT NULL DEFAULT FALSE,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended','closed')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_login_at TIMESTAMPTZ
  );
  CREATE INDEX IF NOT EXISTS members_created_at_idx ON members(created_at DESC);
  CREATE TABLE IF NOT EXISTS member_profiles (
    member_id UUID PRIMARY KEY REFERENCES members(id) ON DELETE CASCADE,
    display_name VARCHAR(40) NOT NULL DEFAULT '',
    age SMALLINT,
    city VARCHAR(40) NOT NULL DEFAULT '',
    about VARCHAR(240) NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (age IS NULL OR age BETWEEN 18 AND 99)
  );
  CREATE TABLE IF NOT EXISTS member_likes (
    id BIGSERIAL PRIMARY KEY,
    from_member UUID NOT NULL REFERENCES members(id) ON DELETE CASCADE,
    to_member UUID NOT NULL REFERENCES members(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE(from_member,to_member),
    CHECK(from_member <> to_member)
  );
  CREATE INDEX IF NOT EXISTS member_likes_to_idx ON member_likes(to_member);
  CREATE TABLE IF NOT EXISTS messages (
    id BIGSERIAL PRIMARY KEY,
    sender_id UUID NOT NULL REFERENCES members(id) ON DELETE CASCADE,
    recipient_id UUID NOT NULL REFERENCES members(id) ON DELETE CASCADE,
    body VARCHAR(105) NOT NULL CHECK (char_length(body) BETWEEN 1 AND 105),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK(sender_id <> recipient_id)
  );
  CREATE INDEX IF NOT EXISTS messages_pair_idx ON messages(sender_id,recipient_id,created_at DESC);
  CREATE TABLE IF NOT EXISTS member_blocks (
    blocker_id UUID NOT NULL REFERENCES members(id) ON DELETE CASCADE,
    blocked_id UUID NOT NULL REFERENCES members(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY(blocker_id,blocked_id),
    CHECK(blocker_id <> blocked_id)
  );
  CREATE TABLE IF NOT EXISTS member_reports (
    id BIGSERIAL PRIMARY KEY,
    reporter_id UUID NOT NULL REFERENCES members(id) ON DELETE CASCADE,
    reported_id UUID NOT NULL REFERENCES members(id) ON DELETE CASCADE,
    reason VARCHAR(40) NOT NULL,
    details VARCHAR(500) NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','reviewing','resolved','dismissed')),
    CHECK(reporter_id <> reported_id)
  );
  CREATE INDEX IF NOT EXISTS member_reports_status_idx ON member_reports(status,created_at DESC);
`);
function issueSession(res, member) {
  const token = jwt.sign({ sub: member.id, email: member.email }, JWT_SECRET, { expiresIn: "7d", issuer: "pata-mpenzi-api", audience: "pata-mpenzi-app" });
  res.cookie("pata_session", token, cookieOptions);
}
async function requireAuth(req, res, next) {
  try {
    const token = req.cookies.pata_session;
    if (!token) return res.status(401).json({ error: "Please sign in." });
    const claims = jwt.verify(token, JWT_SECRET, { issuer: "pata-mpenzi-api", audience: "pata-mpenzi-app" });
    const result = await pool.query("SELECT id,email,status,created_at FROM members WHERE id=$1", [claims.sub]);
    if (!result.rowCount || result.rows[0].status !== "active") return res.status(401).json({ error: "Account unavailable." });
    req.member = result.rows[0]; next();
  } catch { return res.status(401).json({ error: "Your session expired. Please sign in again." }); }
}
app.get("/healthz", async (_req,res) => {
  try { await pool.query("SELECT 1"); res.json({ ok:true, database:"connected" }); }
  catch { res.status(503).json({ ok:false, database:"unavailable" }); }
});
app.post("/api/auth/register", authLimiter, async (req,res) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  const password = String(req.body?.password || "");
  const adult = req.body?.adult === true;
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) return res.status(400).json({ error:"Enter a valid email address." });
  if (password.length < 10 || password.length > 128) return res.status(400).json({ error:"Use a password between 10 and 128 characters." });
  if (!adult) return res.status(400).json({ error:"You must confirm you are 18 or older." });
  try {
    const hash = await bcrypt.hash(password, 12);
    const id = crypto.randomUUID();
    const result = await pool.query("INSERT INTO members(id,email,password_hash,age_confirmed) VALUES($1,$2,$3,true) RETURNING id,email,created_at", [id,email,hash]);
    issueSession(res,result.rows[0]);
    res.status(201).json({ member:result.rows[0], message:"Account created." });
  } catch (e) {
    if (e.code === "23505") return res.status(409).json({ error:"An account with this email already exists. Please sign in." });
    console.error("register failed",e.message); res.status(500).json({ error:"Could not create account right now." });
  }
});
app.post("/api/auth/login", authLimiter, async (req,res) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  const password = String(req.body?.password || "");
  try {
    const result = await pool.query("SELECT id,email,password_hash,status,created_at FROM members WHERE email=$1", [email]);
    const member = result.rows[0];
    if (!member || !(await bcrypt.compare(password,member.password_hash))) return res.status(401).json({ error:"Email or password is incorrect." });
    if (member.status !== "active") return res.status(403).json({ error:"This account is not active. Contact support." });
    await pool.query("UPDATE members SET last_login_at=NOW() WHERE id=$1",[member.id]);
    issueSession(res,member);
    res.json({ member:{id:member.id,email:member.email,created_at:member.created_at}, message:"Signed in." });
  } catch(e) { console.error("login failed",e.message); res.status(500).json({ error:"Could not sign in right now." }); }
});
app.get("/api/auth/me", requireAuth, (req,res) => res.json({ member:req.member }));
app.get("/api/profile", requireAuth, async (req,res) => {
  try {
    const result=await pool.query("SELECT display_name,age,city,about,updated_at FROM member_profiles WHERE member_id=$1",[req.member.id]);
    res.json({profile:result.rows[0] || {display_name:"",age:null,city:"",about:""}});
  } catch(e) { console.error("profile read failed",e.message); res.status(500).json({error:"Could not load your profile."}); }
});
app.put("/api/profile", requireAuth, async (req,res) => {
  const displayName=String(req.body?.displayName||"").trim();
  const city=String(req.body?.city||"").trim();
  const about=String(req.body?.about||"").trim();
  const age=req.body?.age==="" || req.body?.age==null ? null : Number(req.body.age);
  if(displayName.length>40 || city.length>40 || about.length>240) return res.status(400).json({error:"Please shorten one of the profile fields."});
  if(age!==null && (!Number.isInteger(age) || age<18 || age>99)) return res.status(400).json({error:"Profile age must be between 18 and 99."});
  try {
    const result=await pool.query(
      "INSERT INTO member_profiles(member_id,display_name,age,city,about) VALUES($1,$2,$3,$4,$5) ON CONFLICT(member_id) DO UPDATE SET display_name=EXCLUDED.display_name,age=EXCLUDED.age,city=EXCLUDED.city,about=EXCLUDED.about,updated_at=NOW() RETURNING display_name,age,city,about,updated_at",
      [req.member.id,displayName,age,city,about]
    );
    res.json({profile:result.rows[0],message:"Profile saved online."});
  } catch(e) { console.error("profile save failed",e.message); res.status(500).json({error:"Could not save your profile."}); }
});
app.get("/api/discovery", requireAuth, async (req,res) => {
  try {
    const result = await pool.query(`
      SELECT p.member_id AS id,p.display_name,p.age,p.city,p.about,
        EXISTS(SELECT 1 FROM member_likes back WHERE back.from_member=p.member_id AND back.to_member=$1) AS liked_you
      FROM member_profiles p
      JOIN members m ON m.id=p.member_id
      WHERE m.status='active' AND m.age_confirmed=TRUE AND p.member_id<>$1
        AND p.display_name<>'' AND p.age>=18
        AND NOT EXISTS(SELECT 1 FROM member_likes mine WHERE mine.from_member=$1 AND mine.to_member=p.member_id)
        AND NOT EXISTS(SELECT 1 FROM member_blocks bl WHERE (bl.blocker_id=$1 AND bl.blocked_id=p.member_id) OR (bl.blocker_id=p.member_id AND bl.blocked_id=$1))
      ORDER BY p.updated_at DESC
      LIMIT 50
    `,[req.member.id]);
    res.json({profiles:result.rows});
  } catch(e) { console.error("discovery read failed",e.message); res.status(500).json({error:"Could not load people right now."}); }
});
app.post("/api/likes", requireAuth, async (req,res) => {
  const target=String(req.body?.memberId||"");
  if(!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(target) || target===req.member.id)
    return res.status(400).json({error:"Choose a valid member."});
  try {
    const eligible=await pool.query("SELECT 1 FROM members m JOIN member_profiles p ON p.member_id=m.id WHERE m.id=$1 AND m.status='active' AND m.age_confirmed=TRUE AND p.display_name<>'' AND p.age>=18 AND NOT EXISTS(SELECT 1 FROM member_blocks bl WHERE (bl.blocker_id=$2 AND bl.blocked_id=m.id) OR (bl.blocker_id=m.id AND bl.blocked_id=$2))",[target,req.member.id]);
    if(!eligible.rowCount) return res.status(404).json({error:"This profile is no longer available."});
    await pool.query("INSERT INTO member_likes(from_member,to_member) VALUES($1,$2) ON CONFLICT(from_member,to_member) DO NOTHING",[req.member.id,target]);
    const mutual=await pool.query("SELECT EXISTS(SELECT 1 FROM member_likes WHERE from_member=$1 AND to_member=$2) AS matched",[target,req.member.id]);
    res.json({liked:true,matched:mutual.rows[0].matched,message:mutual.rows[0].matched?"It's a match! You both liked each other.":"Like saved."});
  } catch(e) { console.error("like failed",e.message); res.status(500).json({error:"Could not save that like."}); }
});
function isMutualMatchSql(){
 return "EXISTS(SELECT 1 FROM member_likes a JOIN member_likes b ON b.from_member=a.to_member AND b.to_member=a.from_member WHERE a.from_member=$1 AND a.to_member=$2)";
}
app.post("/api/blocks", requireAuth, async (req,res) => {
 const target=String(req.body?.memberId||"");
 if(!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(target)||target===req.member.id)return res.status(400).json({error:"Choose a valid member."});
 try{
  await pool.query("INSERT INTO member_blocks(blocker_id,blocked_id) VALUES($1,$2) ON CONFLICT DO NOTHING",[req.member.id,target]);
  res.json({blocked:true,message:"Member blocked. Their profile and chat are hidden from you."});
 }catch(e){console.error("block failed",e.message);res.status(500).json({error:"Could not block this member."})}
});
app.post("/api/blocks/remove", requireAuth, async (req,res) => {
 const target=String(req.body?.memberId||"");
 try{await pool.query("DELETE FROM member_blocks WHERE blocker_id=$1 AND blocked_id=$2",[req.member.id,target]);res.json({blocked:false,message:"Member unblocked."})}
 catch(e){console.error("unblock failed",e.message);res.status(500).json({error:"Could not unblock this member."})}
});
app.post("/api/reports", requireAuth, async (req,res) => {
 const target=String(req.body?.memberId||"");
 const reason=String(req.body?.reason||"").trim();
 const details=String(req.body?.details||"").trim();
 const allowedReasons=["fake_profile","harassment","scam_or_money","underage_concern","inappropriate_content","other"];
 if(!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(target)||target===req.member.id)return res.status(400).json({error:"Choose a valid member."});
 if(!allowedReasons.includes(reason)||details.length>500)return res.status(400).json({error:"Choose a report reason and keep details under 500 characters."});
 try{
  const exists=await pool.query("SELECT 1 FROM members WHERE id=$1 AND status='active'",[target]);
  if(!exists.rowCount)return res.status(404).json({error:"This member is no longer available."});
  await pool.query("INSERT INTO member_reports(reporter_id,reported_id,reason,details) VALUES($1,$2,$3,$4)",[req.member.id,target,reason,details]);
  res.status(201).json({reported:true,message:"Report submitted for safety review."});
 }catch(e){console.error("report failed",e.message);res.status(500).json({error:"Could not submit this report."})}
});
app.get("/api/messages/:memberId", requireAuth, async (req,res) => {
 const other=String(req.params.memberId||"");
 try{
  const allowed=await pool.query("SELECT EXISTS(SELECT 1 FROM member_likes a JOIN member_likes b ON b.from_member=a.to_member AND b.to_member=a.from_member WHERE a.from_member=$1 AND a.to_member=$2) AND NOT EXISTS(SELECT 1 FROM member_blocks bl WHERE (bl.blocker_id=$1 AND bl.blocked_id=$2) OR (bl.blocker_id=$2 AND bl.blocked_id=$1)) AS ok",[req.member.id,other]);
  if(!allowed.rows[0]?.ok) return res.status(403).json({error:"Messaging is available only after a mutual match."});
  const result=await pool.query(`
   SELECT id,sender_id,recipient_id,body,created_at FROM messages
   WHERE (sender_id=$1 AND recipient_id=$2) OR (sender_id=$2 AND recipient_id=$1)
   ORDER BY created_at ASC LIMIT 200
  `,[req.member.id,other]);
  res.json({messages:result.rows});
 }catch(e){console.error("messages read failed",e.message);res.status(500).json({error:"Could not load this conversation."})}
});
app.post("/api/messages", requireAuth, async (req,res) => {
 const recipient=String(req.body?.recipientId||"");
 const body=String(req.body?.body||"").trim();
 if(!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(recipient)||recipient===req.member.id)
  return res.status(400).json({error:"Choose a valid match."});
 if(!body||body.length>105) return res.status(400).json({error:"Messages must contain 1–105 characters."});
 try{
  const allowed=await pool.query("SELECT EXISTS(SELECT 1 FROM member_likes a JOIN member_likes b ON b.from_member=a.to_member AND b.to_member=a.from_member WHERE a.from_member=$1 AND a.to_member=$2) AND NOT EXISTS(SELECT 1 FROM member_blocks bl WHERE (bl.blocker_id=$1 AND bl.blocked_id=$2) OR (bl.blocker_id=$2 AND bl.blocked_id=$1)) AS ok",[req.member.id,recipient]);
  if(!allowed.rows[0]?.ok) return res.status(403).json({error:"You can message only a mutual match."});
  const result=await pool.query("INSERT INTO messages(sender_id,recipient_id,body) VALUES($1,$2,$3) RETURNING id,sender_id,recipient_id,body,created_at",[req.member.id,recipient,body]);
  res.status(201).json({message:result.rows[0]});
 }catch(e){console.error("message send failed",e.message);res.status(500).json({error:"Could not send this message."})}
});
app.get("/api/matches", requireAuth, async (req,res) => {
  try {
    const result=await pool.query(`
      SELECT p.member_id AS id,p.display_name,p.age,p.city,p.about
      FROM member_likes mine
      JOIN member_likes theirs ON theirs.from_member=mine.to_member AND theirs.to_member=mine.from_member
      JOIN member_profiles p ON p.member_id=mine.to_member
      WHERE mine.from_member=$1
        AND NOT EXISTS(SELECT 1 FROM member_blocks bl WHERE (bl.blocker_id=$1 AND bl.blocked_id=mine.to_member) OR (bl.blocker_id=mine.to_member AND bl.blocked_id=$1))
      ORDER BY theirs.created_at DESC
      LIMIT 100
    `,[req.member.id]);
    res.json({matches:result.rows});
  } catch(e) { console.error("matches read failed",e.message); res.status(500).json({error:"Could not load matches."}); }
});
app.post("/api/auth/logout", (_req,res) => { res.clearCookie("pata_session",{...cookieOptions,maxAge:undefined}); res.json({ message:"Signed out." }); });
app.use((_req,res)=>res.status(404).json({error:"Not found"}));
app.listen(PORT,"0.0.0.0",()=>console.log("Pata Mpenzi API listening on "+PORT));
