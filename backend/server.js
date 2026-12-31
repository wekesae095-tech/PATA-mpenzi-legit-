import express from "express";
import helmet from "helmet";
import cors from "cors";
import cookieParser from "cookie-parser";
import rateLimit from "express-rate-limit";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import pg from "pg";
import crypto from "node:crypto";
import { base32Encode, verifyTotp } from "./security.js";
import { CALL_MAX_SECONDS, callRoomName, callSecondsRemaining } from "./call-policy.js";
import { isValidRecipientId, normalizeMessageBody } from "./message-policy.js";
import { AccessToken, RoomServiceClient } from "livekit-server-sdk";
import { liveKitHttpUrl } from "./livekit-url.js";
import { normalizeMpesaPhone, isMatchingMpesaStkSuccess, isMatchingMpesaStkQuery } from "./mpesa.js";
import { buildMpesaStkPushPayload } from "./mpesa-stk-payload.js";
import { supportRisk } from "./support-policy.js";
import { supportAssistantReply, isSupportAIConfigured } from "./support-assistant.js";
import { isMemberVerificationApproved, canApproveVerification, areProviderFaceMatchesApproved, canAcceptDiditDecision } from "./verification-policy.js";
import { verifyDiditWebhook } from "./didit-webhook.js";
import { fetchDiditDecision } from "./didit-decision-client.js";
import { getIntegrationStatus } from "./integration-status.js";
import { checkProviderConnections } from "./integration-probes.js";
import { buildCombinedIntegrationReport } from "./integration-orchestrator.js";
import { isAllowedAppOrigin } from "./origin-policy.js";
import { SESSION_TTL_SECONDS, SESSION_COOKIE_MAX_AGE_MS } from "./session-policy.js";
import { createPasswordResetToken, hashPasswordResetToken } from "./password-reset.js";
import { RekognitionClient } from "@aws-sdk/client-rekognition";
import { compareFaceWithRekognition } from "./rekognition-face-match.js";
import { allFiveFaceMatches, hasPassedLiveFaceCheck } from "./face-match-policy.js";
const rekognitionClient = process.env.AWS_REKOGNITION_ENABLED === "true" ? new RekognitionClient({ region: process.env.AWS_REGION || "ap-south-1" }) : null;

const app = express();
const { Pool } = pg;
const PORT = process.env.PORT || 10000;
// Start the HTTP listener before loading middleware and running database migrations.
// Render uses /healthz as its deploy health check, so do not report healthy until
// every schema migration has completed successfully.
let databaseSchemaReady = false;
app.get("/healthz", (_req,res) => {
  res.set("Cache-Control","no-store");
  if (!databaseSchemaReady) return res.status(503).json({ ok:false, status:"initializing", database:"migrations_pending", version:process.env.RENDER_GIT_COMMIT||"unknown" });
  return res.json({ ok:true, status:"alive", database:"ready", version:process.env.RENDER_GIT_COMMIT||"unknown" });
});
app.listen(PORT,"0.0.0.0",()=>console.log("Pata Mpenzi API listening on "+PORT));
const DATABASE_URL = process.env.DATABASE_URL;
const JWT_SECRET = process.env.JWT_SECRET;
const APP_ORIGIN = process.env.APP_ORIGIN || "https://pata-mpenzi-legit.onrender.com";
const API_ORIGIN = process.env.API_ORIGIN || "https://pata-mpenzi-api.onrender.com";
if (!DATABASE_URL || !JWT_SECRET || JWT_SECRET.length < 32) {
  console.error("DATABASE_URL and a JWT_SECRET of at least 32 characters are required.");
  process.exit(1);
}
const pool = new Pool({ connectionString: DATABASE_URL, ssl: process.env.NODE_ENV === "production" ? { rejectUnauthorized: false } : false, max: 10, connectionTimeoutMillis: 5000, idleTimeoutMillis: 30000, query_timeout: 8000, statement_timeout: 7000 });
app.set("trust proxy", 1);
app.use(helmet({ crossOriginResourcePolicy: { policy: "cross-origin" } }));
const allowedOrigins = new Set([APP_ORIGIN, "https://pata-mpenzi-legit.onrender.com", "https://localhost", "capacitor://localhost", ...(process.env.APP_ORIGINS || "").split(",").map(value => value.trim()).filter(Boolean)]);
function isAllowedOrigin(origin) { return isAllowedAppOrigin(origin, { appOrigin: APP_ORIGIN, extraOrigins: [...allowedOrigins] }); }

app.use(cors({ origin(origin, callback) {
  if (!origin || isAllowedOrigin(origin)) return callback(null, true);
  return callback(new Error("Origin not allowed."));
}, credentials: true, methods: ["GET","POST","PUT","DELETE","OPTIONS"], allowedHeaders: ["Content-Type","Authorization","X-Biometric-Consent","X-Liveness-Challenge","X-Liveness-Duration","X-Audio-Duration-Ms"], optionsSuccessStatus: 204 }));
app.use(express.json({ limit: "20kb" }));
app.use((req,res,next)=>{
  if (["POST","PUT","PATCH","DELETE"].includes(req.method)) {
    const providerCallback=!req.get("origin")&&(["/api/webhooks/didit","/api/webhooks/mpesa/stk"].includes(req.path)||req.path.startsWith("/api/webhooks/c2b/confirm/")||req.path.startsWith("/api/webhooks/c2b/validate/"));
    if (!providerCallback&&!isAllowedOrigin(req.get("origin"))) return res.status(403).json({error:"Request origin not allowed."});
  }
  next();
});
app.use(cookieParser());
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: "draft-7", legacyHeaders: false, keyGenerator: req => { const identifier=String(req.body?.identifier||req.body?.email||"").trim().toLowerCase(); return identifier ? "account:"+crypto.createHash("sha256").update(identifier).digest("hex") : req.ip; }, message: { error: "Too many sign-in attempts for this account. Wait a few minutes, then try again or use Forgot password if your password is not accepted." } });
const manualReceiptLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: "draft-7", legacyHeaders: false, keyGenerator: req => "member:"+crypto.createHash("sha256").update(String(req.member?.id||"anonymous")).digest("hex"), message: { error: "Too many receipt submissions. Wait 15 minutes or contact support if you need help." } });
const cookieOptions = { httpOnly: true, secure: true, sameSite: "none", path: "/", maxAge: SESSION_COOKIE_MAX_AGE_MS };

app.get("/readyz", async (_req,res) => {
  if (!databaseSchemaReady) {
    res.set("Cache-Control","no-store");
    return res.status(503).json({ ok:false, database:"initializing", version:process.env.RENDER_GIT_COMMIT||"unknown" });
  }
  try {
    const schemaCheck = await pool.query(
      "SELECT name FROM unnest($1::text[]) AS required(name) WHERE to_regclass('public.' || name) IS NULL",
      [["members","member_profiles","member_likes","messages","wallet_transactions","subscriptions","verification_requests","call_sessions","support_tickets","support_messages"]]
    );
    if (schemaCheck.rowCount) {
      res.set("Cache-Control","no-store");
      return res.status(503).json({ ok:false, database:"schema_incomplete", missingTables:schemaCheck.rows.map(row => row.name), version:process.env.RENDER_GIT_COMMIT||"unknown" });
    }
    res.set("Cache-Control","no-store");
    return res.json({
      ok:true,
      database:"connected",
      version:process.env.RENDER_GIT_COMMIT||"unknown",
      integrations:{
        didit:!!(process.env.DIDIT_API_KEY?.trim()&&process.env.DIDIT_WORKFLOW_ID?.trim()&&process.env.DIDIT_WEBHOOK_SECRET?.trim()),
        diditConfig:{apiKey:!!process.env.DIDIT_API_KEY?.trim(),workflowId:!!process.env.DIDIT_WORKFLOW_ID?.trim(),webhookSecret:!!process.env.DIDIT_WEBHOOK_SECRET?.trim()},
        livekit:!!(process.env.LIVEKIT_URL&&process.env.LIVEKIT_API_KEY&&process.env.LIVEKIT_API_SECRET),
        mpesaStkPush:!!(process.env.MPESA_CONSUMER_KEY&&process.env.MPESA_CONSUMER_SECRET&&process.env.MPESA_PASSKEY&&process.env.MPESA_STORE_NUMBER&&process.env.MPESA_CALLBACK_URL),
        paymentConfirmation:!!(String(process.env.MPESA_ENVIRONMENT||"sandbox").toLowerCase()==="production"&&process.env.MPESA_CONSUMER_KEY&&process.env.MPESA_CONSUMER_SECRET&&process.env.MPESA_PASSKEY&&process.env.MPESA_STORE_NUMBER&&process.env.MPESA_CALLBACK_URL),
        mpesaEnvironment:String(process.env.MPESA_ENVIRONMENT||"sandbox").toLowerCase(),
        aiSupport:isSupportAIConfigured()
      }
    });
  } catch (error) {
    console.error("readiness check failed", error?.code || "database_error");
    res.set("Cache-Control","no-store");
    return res.status(503).json({ ok:false, database:"unavailable", version:process.env.RENDER_GIT_COMMIT||"unknown" });
  }
});
// Public, non-secret integration readiness for the member app and dedicated call/live pages.
// This endpoint reports configuration presence only; provider decisions still happen in their own authenticated flows.
app.get("/api/integrations/status", (_req,res) => {
  res.set("Cache-Control","no-store");
  res.json(getIntegrationStatus());
});

app.use((req,res,next) => {
  if (!databaseSchemaReady && req.path !== "/healthz" && req.path !== "/readyz") {
    return res.status(503).json({ error:"Service is starting; retry shortly.", code:"SERVICE_INITIALIZING" });
  }
  next();
});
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
  ALTER TABLE members ALTER COLUMN email DROP NOT NULL;
  ALTER TABLE members ADD COLUMN IF NOT EXISTS phone_e164 TEXT;
  CREATE UNIQUE INDEX IF NOT EXISTS members_phone_e164_unique ON members(phone_e164) WHERE phone_e164 IS NOT NULL;
  CREATE TABLE IF NOT EXISTS member_profiles (
    member_id UUID PRIMARY KEY REFERENCES members(id) ON DELETE CASCADE,
    display_name VARCHAR(40) NOT NULL DEFAULT '',
    age SMALLINT,
    city VARCHAR(40) NOT NULL DEFAULT '',
    about VARCHAR(240) NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (age IS NULL OR age BETWEEN 18 AND 99)
  );
  CREATE TABLE IF NOT EXISTS member_profile_views (
    viewer_id UUID NOT NULL REFERENCES members(id) ON DELETE CASCADE,
    profile_id UUID NOT NULL REFERENCES members(id) ON DELETE CASCADE,
    viewed_on DATE NOT NULL DEFAULT CURRENT_DATE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY(viewer_id,profile_id,viewed_on),
    CHECK(viewer_id<>profile_id)
  );
  CREATE INDEX IF NOT EXISTS member_profile_views_profile_idx ON member_profile_views(profile_id,viewed_on DESC);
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
   ALTER TABLE messages ADD COLUMN IF NOT EXISTS read_at TIMESTAMPTZ;
   CREATE INDEX IF NOT EXISTS messages_unread_idx ON messages(recipient_id,read_at,created_at DESC);
   CREATE TABLE IF NOT EXISTS voice_messages (
     id BIGSERIAL PRIMARY KEY, sender_id UUID NOT NULL REFERENCES members(id) ON DELETE CASCADE,
     recipient_id UUID NOT NULL REFERENCES members(id) ON DELETE CASCADE,
     content_type TEXT NOT NULL CHECK(content_type IN ('audio/webm','audio/mp4','audio/ogg')),
     audio_data BYTEA NOT NULL, duration_ms INTEGER NOT NULL CHECK(duration_ms BETWEEN 1000 AND 45000),
     created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), CHECK(sender_id <> recipient_id)
   );
   CREATE INDEX IF NOT EXISTS voice_messages_pair_idx ON voice_messages(sender_id,recipient_id,created_at DESC);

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


await pool.query(`
 CREATE TABLE IF NOT EXISTS member_profile_photos (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  member_id UUID NOT NULL REFERENCES members(id) ON DELETE CASCADE,
  content_type TEXT NOT NULL CHECK(content_type IN ('image/jpeg','image/png','image/webp')),
  image_data BYTEA NOT NULL,
  sort_order SMALLINT NOT NULL DEFAULT 0 CHECK(sort_order BETWEEN 0 AND 5),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
 );
 CREATE INDEX IF NOT EXISTS member_profile_photos_member_idx ON member_profile_photos(member_id,sort_order,created_at);
 CREATE TABLE IF NOT EXISTS verification_selfies (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  member_id UUID NOT NULL REFERENCES members(id) ON DELETE CASCADE,
  content_type TEXT NOT NULL CHECK(content_type IN ('image/jpeg','image/png','image/webp')),
  image_data BYTEA NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
 );
 CREATE INDEX IF NOT EXISTS verification_selfies_member_idx ON verification_selfies(member_id,created_at DESC);
`);

await pool.query("CREATE TABLE IF NOT EXISTS didit_webhook_events (event_id TEXT PRIMARY KEY, session_id TEXT NOT NULL, status TEXT NOT NULL, received_at TIMESTAMPTZ NOT NULL DEFAULT NOW())");

await pool.query("ALTER TABLE members ADD COLUMN IF NOT EXISTS token_version INTEGER NOT NULL DEFAULT 0");
await pool.query("ALTER TABLE member_profiles ADD COLUMN IF NOT EXISTS looking_for VARCHAR(240) NOT NULL DEFAULT ''");
await pool.query("ALTER TABLE member_profiles ADD COLUMN IF NOT EXISTS gender VARCHAR(40) NOT NULL DEFAULT ''");
await pool.query("ALTER TABLE member_profiles ADD COLUMN IF NOT EXISTS country VARCHAR(60) NOT NULL DEFAULT ''");
await pool.query("ALTER TABLE member_profiles ADD COLUMN IF NOT EXISTS region VARCHAR(60) NOT NULL DEFAULT ''");
await pool.query("ALTER TABLE member_profiles ADD COLUMN IF NOT EXISTS relationship_intent VARCHAR(60) NOT NULL DEFAULT ''");
await pool.query("ALTER TABLE member_profiles ADD COLUMN IF NOT EXISTS education VARCHAR(60) NOT NULL DEFAULT ''");
await pool.query("ALTER TABLE member_profiles ADD COLUMN IF NOT EXISTS occupation VARCHAR(80) NOT NULL DEFAULT ''");
await pool.query("ALTER TABLE member_profiles ADD COLUMN IF NOT EXISTS smoking VARCHAR(30) NOT NULL DEFAULT ''");
await pool.query("ALTER TABLE member_profiles ADD COLUMN IF NOT EXISTS drinking VARCHAR(30) NOT NULL DEFAULT ''");
await pool.query("ALTER TABLE member_profiles ADD COLUMN IF NOT EXISTS children VARCHAR(40) NOT NULL DEFAULT ''");
await pool.query("ALTER TABLE member_profiles ADD COLUMN IF NOT EXISTS partner_age_min SMALLINT");
await pool.query("ALTER TABLE member_profiles ADD COLUMN IF NOT EXISTS partner_age_max SMALLINT");
await pool.query("ALTER TABLE member_profiles ADD COLUMN IF NOT EXISTS partner_location VARCHAR(100) NOT NULL DEFAULT ''");
await pool.query("ALTER TABLE member_profiles ADD COLUMN IF NOT EXISTS partner_intent VARCHAR(60) NOT NULL DEFAULT ''");
await pool.query("ALTER TABLE member_profiles ADD COLUMN IF NOT EXISTS public_consent BOOLEAN NOT NULL DEFAULT FALSE");
await pool.query("ALTER TABLE member_profiles ADD COLUMN IF NOT EXISTS rules_consent BOOLEAN NOT NULL DEFAULT FALSE");
await pool.query("ALTER TABLE members ADD COLUMN IF NOT EXISTS admin_totp_secret_enc TEXT");
await pool.query("ALTER TABLE members ADD COLUMN IF NOT EXISTS admin_totp_enabled BOOLEAN NOT NULL DEFAULT FALSE");
await pool.query(`CREATE TABLE IF NOT EXISTS auth_sessions (id UUID PRIMARY KEY, member_id UUID NOT NULL REFERENCES members(id) ON DELETE CASCADE, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), revoked_at TIMESTAMPTZ)`);
await pool.query("CREATE INDEX IF NOT EXISTS auth_sessions_member_idx ON auth_sessions(member_id,created_at DESC)");
await pool.query("ALTER TABLE auth_sessions ADD COLUMN IF NOT EXISTS face_verified_at TIMESTAMPTZ");
await pool.query(`CREATE TABLE IF NOT EXISTS password_reset_tokens (id UUID PRIMARY KEY, member_id UUID NOT NULL REFERENCES members(id) ON DELETE CASCADE, token_hash TEXT NOT NULL UNIQUE, expires_at TIMESTAMPTZ NOT NULL, used_at TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
await pool.query("CREATE INDEX IF NOT EXISTS password_reset_tokens_member_idx ON password_reset_tokens(member_id,created_at DESC)");

await pool.query(`
  CREATE TABLE IF NOT EXISTS audit_events (
    id BIGSERIAL PRIMARY KEY, actor_id UUID REFERENCES members(id), action TEXT NOT NULL,
    target_id TEXT, details JSONB NOT NULL DEFAULT '{}'::jsonb, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );
  CREATE TABLE IF NOT EXISTS security_notifications (
    id BIGSERIAL PRIMARY KEY, member_id UUID NOT NULL REFERENCES members(id), event_type TEXT NOT NULL,
    details JSONB NOT NULL DEFAULT '{}'::jsonb, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), read_at TIMESTAMPTZ
  );
  CREATE INDEX IF NOT EXISTS security_notifications_member_idx ON security_notifications(member_id,created_at DESC);

  CREATE INDEX IF NOT EXISTS audit_events_created_idx ON audit_events(created_at DESC);
  CREATE TABLE IF NOT EXISTS wallet_accounts (
    member_id UUID PRIMARY KEY REFERENCES members(id) ON DELETE CASCADE,
    balance_kes BIGINT NOT NULL DEFAULT 0 CHECK(balance_kes >= 0), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );
  CREATE TABLE IF NOT EXISTS wallet_transactions (
    id BIGSERIAL PRIMARY KEY, member_id UUID NOT NULL REFERENCES members(id), kind TEXT NOT NULL CHECK(kind IN ('deposit','gift','withdrawal','subscription','adjustment')),
    amount_kes BIGINT NOT NULL CHECK(amount_kes > 0), status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','confirmed','failed','reversed')),
    provider TEXT, provider_reference TEXT UNIQUE, description TEXT NOT NULL DEFAULT '', metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), confirmed_at TIMESTAMPTZ
  );
  CREATE INDEX IF NOT EXISTS wallet_transactions_member_idx ON wallet_transactions(member_id,created_at DESC);
  CREATE UNIQUE INDEX IF NOT EXISTS wallet_transactions_manual_receipt_unique_idx ON wallet_transactions ((UPPER(metadata->'manualReceipt'->>'receiptNumber'))) WHERE metadata->'manualReceipt'->>'receiptNumber' IS NOT NULL;
  CREATE TABLE IF NOT EXISTS subscriptions (
    id BIGSERIAL PRIMARY KEY, member_id UUID NOT NULL REFERENCES members(id), plan_key TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','active','expired','cancelled','failed')),
    starts_at TIMESTAMPTZ, ends_at TIMESTAMPTZ, message_limit INTEGER NOT NULL DEFAULT 0,
    messages_used INTEGER NOT NULL DEFAULT 0, voice_minutes INTEGER NOT NULL DEFAULT 0, video_minutes INTEGER NOT NULL DEFAULT 0,
    payment_transaction_id BIGINT UNIQUE REFERENCES wallet_transactions(id), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );
  CREATE INDEX IF NOT EXISTS subscriptions_member_idx ON subscriptions(member_id,status,ends_at DESC);
  CREATE TABLE IF NOT EXISTS verification_requests (
    id BIGSERIAL PRIMARY KEY, member_id UUID NOT NULL REFERENCES members(id), status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','reviewing','approved','rejected')),
    selfie_storage_key TEXT, face_match_passed BOOLEAN NOT NULL DEFAULT FALSE, liveness_passed BOOLEAN NOT NULL DEFAULT FALSE,
    reviewer_id UUID REFERENCES members(id), reviewer_note VARCHAR(500) NOT NULL DEFAULT '', review_method TEXT NOT NULL DEFAULT 'didit' CHECK(review_method IN ('didit','manual')), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), reviewed_at TIMESTAMPTZ
  );
  CREATE INDEX IF NOT EXISTS verification_queue_idx ON verification_requests(status,created_at);
  CREATE TABLE IF NOT EXISTS verification_evidence_photos (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    verification_request_id BIGINT NOT NULL REFERENCES verification_requests(id) ON DELETE CASCADE,
    content_type TEXT NOT NULL CHECK(content_type IN ('image/jpeg','image/png','image/webp')),
    image_data BYTEA NOT NULL,
    sort_order SMALLINT NOT NULL CHECK(sort_order BETWEEN 0 AND 4),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE(verification_request_id,sort_order)
  );
  -- Upgrade existing databases: new verification submissions store five matched photos (indexes 0–4).
  ALTER TABLE verification_evidence_photos DROP CONSTRAINT IF EXISTS verification_evidence_photos_sort_order_check;
  ALTER TABLE verification_evidence_photos ADD CONSTRAINT verification_evidence_photos_sort_order_check CHECK(sort_order BETWEEN 0 AND 4);
  CREATE INDEX IF NOT EXISTS verification_evidence_photos_request_idx ON verification_evidence_photos(verification_request_id,sort_order);
  CREATE TABLE IF NOT EXISTS verification_liveness_evidence (
    id BIGSERIAL PRIMARY KEY,
    verification_request_id BIGINT NOT NULL UNIQUE REFERENCES verification_requests(id) ON DELETE CASCADE,
    member_id UUID NOT NULL REFERENCES members(id) ON DELETE CASCADE,
    content_type TEXT NOT NULL CHECK(content_type IN ('video/webm','video/mp4')),
    video_data BYTEA NOT NULL,
    challenge TEXT NOT NULL,
    duration_ms INTEGER NOT NULL CHECK(duration_ms BETWEEN 3000 AND 60000),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );
  CREATE INDEX IF NOT EXISTS verification_liveness_member_idx ON verification_liveness_evidence(member_id,created_at DESC);
  CREATE TABLE IF NOT EXISTS didit_verification_jobs (
    id BIGSERIAL PRIMARY KEY,
    verification_request_id BIGINT NOT NULL REFERENCES verification_requests(id) ON DELETE CASCADE,
    photo_id UUID NOT NULL REFERENCES member_profile_photos(id) ON DELETE CASCADE,
    reference_key UUID NOT NULL UNIQUE,
    provider_request_id TEXT UNIQUE,
    status TEXT NOT NULL DEFAULT 'submitted',
    result JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ,
    UNIQUE(verification_request_id,photo_id)
  );
  CREATE TABLE IF NOT EXISTS call_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(), caller_id UUID NOT NULL REFERENCES members(id), recipient_id UUID NOT NULL REFERENCES members(id),
    mode TEXT NOT NULL CHECK(mode IN ('voice','video')), status TEXT NOT NULL DEFAULT 'requested' CHECK(status IN ('requested','accepted','ended','declined','expired')),
    requested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), started_at TIMESTAMPTZ, ended_at TIMESTAMPTZ,
    CHECK(caller_id <> recipient_id), CHECK(ended_at IS NULL OR started_at IS NULL OR ended_at <= started_at + INTERVAL '45 seconds')
  );
  CREATE TABLE IF NOT EXISTS safety_acknowledgements (
    member_id UUID NOT NULL REFERENCES members(id), reminder_due_at TIMESTAMPTZ NOT NULL, acknowledged_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY(member_id,reminder_due_at)
  );
  CREATE TABLE IF NOT EXISTS admin_roles (
    member_id UUID PRIMARY KEY REFERENCES members(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK(role IN ('owner','safety','support','finance')), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );
  CREATE TABLE IF NOT EXISTS live_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(), creator_id UUID NOT NULL REFERENCES members(id), room_type TEXT NOT NULL CHECK(room_type IN ('live','night')),
    status TEXT NOT NULL DEFAULT 'scheduled' CHECK(status IN ('scheduled','live','ended','cancelled')), starts_at TIMESTAMPTZ, ends_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );
  CREATE TABLE IF NOT EXISTS live_stage_invites (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    live_session_id UUID NOT NULL REFERENCES live_sessions(id) ON DELETE CASCADE,
    creator_id UUID NOT NULL REFERENCES members(id),
    member_id UUID NOT NULL REFERENCES members(id),
    status TEXT NOT NULL DEFAULT 'invited' CHECK(status IN ('invited','accepted','declined','removed')),
    invited_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    responded_at TIMESTAMPTZ,
    UNIQUE(live_session_id,member_id),
    CHECK(creator_id<>member_id)
  );
  CREATE INDEX IF NOT EXISTS live_stage_invites_member_idx ON live_stage_invites(member_id,status,invited_at DESC);
   CREATE TABLE IF NOT EXISTS live_stage_voice_notes (
     id BIGSERIAL PRIMARY KEY,
     live_session_id UUID NOT NULL REFERENCES live_sessions(id) ON DELETE CASCADE,
     sender_id UUID NOT NULL REFERENCES members(id) ON DELETE CASCADE,
     content_type TEXT NOT NULL CHECK(content_type IN ('audio/webm','audio/mp4','audio/ogg')),
     audio_data BYTEA NOT NULL,
     duration_ms INTEGER NOT NULL CHECK(duration_ms BETWEEN 1000 AND 45000),
     created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
   );
   CREATE INDEX IF NOT EXISTS live_stage_voice_notes_room_idx ON live_stage_voice_notes(live_session_id,created_at DESC);

  CREATE TABLE IF NOT EXISTS gift_catalog (
    gift_key TEXT PRIMARY KEY, name TEXT NOT NULL, price_kes INTEGER NOT NULL CHECK(price_kes > 0), creator_share_kes INTEGER NOT NULL CHECK(creator_share_kes >= 0),
    night_only BOOLEAN NOT NULL DEFAULT FALSE, enabled BOOLEAN NOT NULL DEFAULT TRUE
  );
  CREATE TABLE IF NOT EXISTS creator_balances (
    member_id UUID PRIMARY KEY REFERENCES members(id) ON DELETE CASCADE,
    available_kes BIGINT NOT NULL DEFAULT 0 CHECK(available_kes>=0), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );
  CREATE TABLE IF NOT EXISTS creator_withdrawal_requests (
    id BIGSERIAL PRIMARY KEY, member_id UUID NOT NULL REFERENCES members(id), amount_kes BIGINT NOT NULL CHECK(amount_kes>=100),
    payout_phone VARCHAR(24) NOT NULL, status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','paid','rejected')),
    wallet_transaction_id BIGINT NOT NULL UNIQUE REFERENCES wallet_transactions(id), payout_reference TEXT UNIQUE,
    finance_note VARCHAR(500) NOT NULL DEFAULT '', requested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    reviewed_at TIMESTAMPTZ, reviewed_by UUID REFERENCES members(id)
  );
  CREATE INDEX IF NOT EXISTS creator_withdrawal_queue_idx ON creator_withdrawal_requests(status,requested_at DESC);
  CREATE TABLE IF NOT EXISTS gift_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(), request_key UUID NOT NULL UNIQUE,
    sender_id UUID NOT NULL REFERENCES members(id), creator_id UUID NOT NULL REFERENCES members(id),
    live_session_id UUID NOT NULL REFERENCES live_sessions(id), gift_key TEXT NOT NULL REFERENCES gift_catalog(gift_key),
    price_kes INTEGER NOT NULL CHECK(price_kes>0), creator_share_kes INTEGER NOT NULL CHECK(creator_share_kes>=0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), CHECK(sender_id<>creator_id)
  );
  ALTER TABLE wallet_transactions DROP CONSTRAINT IF EXISTS wallet_transactions_kind_check;
  ALTER TABLE wallet_transactions ADD CONSTRAINT wallet_transactions_kind_check CHECK(kind IN ('deposit','gift','withdrawal','subscription','adjustment','live_pass'));
  CREATE TABLE IF NOT EXISTS live_pass_orders (
    id BIGSERIAL PRIMARY KEY, member_id UUID NOT NULL REFERENCES members(id), room_type TEXT NOT NULL CHECK(room_type IN ('live','night')),
    pass_role TEXT NOT NULL CHECK(pass_role IN ('creator','viewer')), package_key TEXT NOT NULL,
    duration_seconds INTEGER NOT NULL CHECK(duration_seconds>0), amount_kes INTEGER NOT NULL CHECK(amount_kes>0),
    transaction_id BIGINT NOT NULL UNIQUE REFERENCES wallet_transactions(id), status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','active','expired','failed')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );
  CREATE TABLE IF NOT EXISTS member_live_passes (
    id BIGSERIAL PRIMARY KEY, member_id UUID NOT NULL REFERENCES members(id), room_type TEXT NOT NULL CHECK(room_type IN ('live','night')),
    pass_role TEXT NOT NULL CHECK(pass_role IN ('creator','viewer')), starts_at TIMESTAMPTZ NOT NULL, ends_at TIMESTAMPTZ NOT NULL,
    transaction_id BIGINT NOT NULL UNIQUE REFERENCES wallet_transactions(id), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK(ends_at>starts_at)
  );
  CREATE INDEX IF NOT EXISTS member_live_passes_member_idx ON member_live_passes(member_id,ends_at DESC);
  CREATE INDEX IF NOT EXISTS gift_events_creator_idx ON gift_events(creator_id,created_at DESC);
  CREATE TABLE IF NOT EXISTS creator_ledger (
    id BIGSERIAL PRIMARY KEY, member_id UUID NOT NULL REFERENCES members(id), gift_event_id UUID NOT NULL REFERENCES gift_events(id),
    amount_kes INTEGER NOT NULL CHECK(amount_kes>0), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), UNIQUE(gift_event_id)
  );
  INSERT INTO gift_catalog(gift_key,name,price_kes,creator_share_kes,night_only) VALUES
    ('universe','Universe',2000,1800,TRUE),('sun','Sun',1800,1600,TRUE),('starship','Starship',1500,1300,FALSE),
    ('lion','Lion',1200,1000,FALSE),('tiger','Tiger',1000,800,FALSE),('elephant','Elephant',800,600,FALSE),
    ('leopard','Leopard',600,400,FALSE),('gun','Gun',400,200,FALSE),('flower','Flower',200,90,FALSE)
    ON CONFLICT(gift_key) DO NOTHING;
`);

await pool.query(`
 CREATE TABLE IF NOT EXISTS support_tickets (
  id UUID PRIMARY KEY, member_id UUID NOT NULL REFERENCES members(id), subject VARCHAR(160) NOT NULL DEFAULT 'Member support',
  category VARCHAR(40) NOT NULL DEFAULT 'general', priority VARCHAR(20) NOT NULL DEFAULT 'normal' CHECK(priority IN ('normal','high','urgent')),
  status VARCHAR(24) NOT NULL DEFAULT 'open' CHECK(status IN ('open','awaiting_member','escalated','resolved')),
  escalation_reason VARCHAR(240) NOT NULL DEFAULT '', assigned_to UUID REFERENCES members(id), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
 );
 CREATE INDEX IF NOT EXISTS support_tickets_member_idx ON support_tickets(member_id,updated_at DESC);
 CREATE INDEX IF NOT EXISTS support_tickets_queue_idx ON support_tickets(status,priority,updated_at DESC);
 CREATE TABLE IF NOT EXISTS support_messages (
  id BIGSERIAL PRIMARY KEY, ticket_id UUID NOT NULL REFERENCES support_tickets(id), sender_type VARCHAR(16) NOT NULL CHECK(sender_type IN ('member','assistant','owner')),
  sender_id UUID REFERENCES members(id), body TEXT NOT NULL CHECK(char_length(body) BETWEEN 1 AND 4000), metadata JSONB NOT NULL DEFAULT '{}'::jsonb, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
 );
 CREATE INDEX IF NOT EXISTS support_messages_ticket_idx ON support_messages(ticket_id,created_at);
`);

// Apply upgrades only after every base table exists (safe on a new database).
await pool.query("ALTER TABLE gift_events ALTER COLUMN live_session_id DROP NOT NULL");

await pool.query("ALTER TABLE verification_requests ADD COLUMN IF NOT EXISTS review_method TEXT NOT NULL DEFAULT 'didit'");
await pool.query("ALTER TABLE wallet_transactions ADD COLUMN IF NOT EXISTS mpesa_checkout_request_id TEXT");
await pool.query("ALTER TABLE wallet_transactions ADD COLUMN IF NOT EXISTS mpesa_merchant_request_id TEXT");
await pool.query("ALTER TABLE wallet_transactions ADD COLUMN IF NOT EXISTS mpesa_phone_number TEXT");
await pool.query("CREATE UNIQUE INDEX IF NOT EXISTS wallet_transactions_mpesa_checkout_idx ON wallet_transactions(mpesa_checkout_request_id) WHERE mpesa_checkout_request_id IS NOT NULL");
await pool.query(`CREATE TABLE IF NOT EXISTS mpesa_c2b_receipts (receipt_number TEXT PRIMARY KEY, amount_kes BIGINT NOT NULL, business_shortcode TEXT NOT NULL, bill_reference TEXT, payer_msisdn TEXT, payload JSONB NOT NULL DEFAULT '{}'::jsonb, transaction_id BIGINT REFERENCES wallet_transactions(id), status TEXT NOT NULL DEFAULT 'received' CHECK(status IN ('received','unmatched','confirmed')), received_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), matched_at TIMESTAMPTZ)`);

await pool.query("ALTER TABLE verification_requests ADD COLUMN IF NOT EXISTS didit_session_id TEXT");
await pool.query("CREATE UNIQUE INDEX IF NOT EXISTS verification_requests_didit_session_idx ON verification_requests(didit_session_id) WHERE didit_session_id IS NOT NULL");
// Upgrade the call duration constraint on databases created by earlier releases.
await pool.query(`DO $migration$
DECLARE old_constraint TEXT;
BEGIN
  FOR old_constraint IN
    SELECT conname FROM pg_constraint
    WHERE conrelid = 'call_sessions'::regclass
      AND contype = 'c'
      AND pg_get_constraintdef(oid) ILIKE '%ended_at%'
      AND pg_get_constraintdef(oid) ILIKE '%started_at%'
  LOOP
    EXECUTE format('ALTER TABLE call_sessions DROP CONSTRAINT %I', old_constraint);
  END LOOP;
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'call_sessions'::regclass
      AND conname = 'call_sessions_duration_limit'
  ) THEN
    ALTER TABLE call_sessions ADD CONSTRAINT call_sessions_duration_limit
      CHECK (ended_at IS NULL OR started_at IS NULL OR ended_at <= started_at + INTERVAL '45 seconds');
  END IF;
END
$migration$`);


databaseSchemaReady = true;

function totpEncryptionKey(){return crypto.createHash("sha256").update(JWT_SECRET+"|pata-admin-totp-v1").digest()}
function encryptTotpSecret(secret){
 const iv=crypto.randomBytes(12),cipher=crypto.createCipheriv("aes-256-gcm",totpEncryptionKey(),iv),encrypted=Buffer.concat([cipher.update(secret,"utf8"),cipher.final()]);
 return [iv.toString("base64"),cipher.getAuthTag().toString("base64"),encrypted.toString("base64")].join(".");
}
function decryptTotpSecret(value){
 const [iv,tag,body]=String(value||"").split("."),decipher=crypto.createDecipheriv("aes-256-gcm",totpEncryptionKey(),Buffer.from(iv,"base64"));
 decipher.setAuthTag(Buffer.from(tag,"base64"));return Buffer.concat([decipher.update(Buffer.from(body,"base64")),decipher.final()]).toString("utf8");
}
async function issueSession(res, member) {
  const sessionId = crypto.randomUUID();
  await pool.query("INSERT INTO auth_sessions(id,member_id) VALUES($1,$2)", [sessionId, member.id]);
  const token = jwt.sign({ sub: member.id, email: member.email, ver: Number(member.token_version || 0), jti: sessionId }, JWT_SECRET, { expiresIn: SESSION_TTL_SECONDS, issuer: "pata-mpenzi-api", audience: "pata-mpenzi-app" });
  res.cookie("pata_session", token, cookieOptions);
  return token;
}
async function requireAuth(req, res, next) {
  try {
    const bearer = String(req.get("authorization") || "").match(/^Bearer\s+(.+)$/i)?.[1];
    const token = req.cookies?.pata_session || bearer;
    if (!token) return res.status(401).json({ error: "Please sign in." });
    const claims = jwt.verify(token, JWT_SECRET, { issuer: "pata-mpenzi-api", audience: "pata-mpenzi-app" });
    const result = await pool.query("SELECT m.id,m.email,m.status,m.created_at,m.token_version,(SELECT role FROM admin_roles WHERE member_id=m.id LIMIT 1) AS admin_role,((SELECT COUNT(*) FROM admin_roles WHERE member_id=m.id)>0 OR lower(m.email)=lower($2)) AS is_admin FROM members m JOIN auth_sessions s ON s.member_id=m.id AND s.id=$3 AND s.revoked_at IS NULL WHERE m.id=$1", [claims.sub, process.env.OWNER_EMAIL || "", claims.jti || ""]);
    if (!result.rowCount || result.rows[0].status !== "active" || Number(result.rows[0].token_version) !== Number(claims.ver || 0)) return res.status(401).json({ error: "Account unavailable or session revoked. Please sign in again." });
    req.member = result.rows[0]; req.authSessionId = claims.jti; next();
  } catch { return res.status(401).json({ error: "Your session expired. Please sign in again." }); }
}

async function requireMemberVerified(req,res,next){
 if(req.member?.is_admin)return next();
 try{
  const result=await pool.query("SELECT COUNT(*)::int AS photo_count FROM member_profile_photos WHERE member_id=$1",[req.member.id]);
  const photoCount=Number(result.rows[0]?.photo_count||0);
  if(photoCount!==5)return res.status(403).json({error:"Keep exactly five permanent profile pictures on your account before using member sections.",code:"FIVE_PROFILE_PHOTOS_REQUIRED",requiredPhotos:5,uploadedPhotos:photoCount});
  const session=await pool.query("SELECT face_verified_at FROM auth_sessions WHERE id=$1 AND member_id=$2 AND revoked_at IS NULL",[req.authSessionId,req.member.id]);
  if(!hasPassedLiveFaceCheck(session))return res.status(403).json({error:"Complete the live face scan against all five saved pictures before entering Discovery.",code:"FACE_VERIFICATION_REQUIRED",requiredPhotos:5});
  return next();
 }catch(e){console.error("member verification gate failed",e.message);return res.status(503).json({error:"Your profile and live verification status could not be checked. Please try again."})}
}
app.post("/api/auth/register", authLimiter, async (req,res) => {
  const identifier = String(req.body?.identifier || req.body?.email || "").trim();
  const email = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(identifier) && identifier.length <= 254 ? identifier.toLowerCase() : null;
  const phone = email ? null : normalizeMpesaPhone(identifier);
  const password = String(req.body?.password || "");
  const adult = req.body?.adult === true;
  if (!email && !phone) return res.status(400).json({ error:"Enter a valid email address or Kenyan mobile number." });
  if (password.length < 10 || password.length > 128) return res.status(400).json({ error:"Use a password between 10 and 128 characters." });
  if (!adult) return res.status(400).json({ error:"You must confirm you are 18 or older." });
  try {
    const hash = await bcrypt.hash(password, 12);
    const id = crypto.randomUUID();
    const result = await pool.query("INSERT INTO members(id,email,phone_e164,password_hash,age_confirmed) VALUES($1,$2,$3,$4,true) RETURNING id,email,phone_e164,created_at,token_version", [id,email,phone,hash]);
    const sessionToken = await issueSession(res,result.rows[0]);
    res.status(201).json({ member:result.rows[0], sessionToken, message:"Account created." });
  } catch (e) {
    if (e.code === "23505") return res.status(409).json({ error:"An account with this email or mobile number already exists. Please sign in." });
    console.error("register failed",e.message); res.status(500).json({ error:"Could not create account right now." });
  }
});
app.post("/api/auth/login", authLimiter, async (req,res) => {
  const identifier = String(req.body?.identifier || req.body?.email || "").trim();
  const email = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(identifier) && identifier.length <= 254 ? identifier.toLowerCase() : null;
  const phone = email ? null : normalizeMpesaPhone(identifier);
  const password = String(req.body?.password || "");
  if (!email && !phone) return res.status(400).json({ error:"Enter your registered email or Kenyan mobile number." });
  try {
    const result = await pool.query("SELECT id,email,phone_e164,password_hash,status,created_at,token_version,admin_totp_secret_enc,admin_totp_enabled FROM members WHERE ($1::text IS NOT NULL AND email=$1) OR ($2::text IS NOT NULL AND phone_e164=$2) LIMIT 1", [email,phone]);
    const member = result.rows[0];
    if (!member || !(await bcrypt.compare(password,member.password_hash))) return res.status(401).json({ error:"Email or password is incorrect." });
    if (member.status !== "active") return res.status(403).json({ error:"This account is not active. Contact support." });
    const configuredOwner=(process.env.OWNER_EMAIL||"").trim().toLowerCase();
    if(configuredOwner && configuredOwner===String(member.email||"").toLowerCase()){
      await pool.query("INSERT INTO admin_roles(member_id,role) VALUES($1,'owner') ON CONFLICT(member_id) DO UPDATE SET role='owner'",[member.id]);
      await pool.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES($1,'admin.owner.provisioned',$2,$3)",[member.id,member.id,JSON.stringify({source:"verified_owner_email_login"})]);
    }
    const roleCheck=await pool.query("SELECT role FROM admin_roles WHERE member_id=$1",[member.id]);
    const isAdmin=roleCheck.rowCount>0||(process.env.OWNER_EMAIL||"").toLowerCase()===String(member.email||"").toLowerCase();
    if(isAdmin&&member.admin_totp_enabled){let secret;try{secret=decryptTotpSecret(member.admin_totp_secret_enc)}catch{return res.status(503).json({error:"Administrator 2FA secret could not be opened. Contact the owner."})}if(!verifyTotp(secret,req.body?.totpCode))return res.status(401).json({error:"Enter the current six-digit administrator authenticator code."})}
    await pool.query("UPDATE members SET last_login_at=NOW() WHERE id=$1",[member.id]);
    await pool.query("INSERT INTO security_notifications(member_id,event_type,details) VALUES($1,$2,$3)",[member.id,"account.login",JSON.stringify({administrator:isAdmin,method:"password"+(isAdmin&&member.admin_totp_enabled?"+totp":"")})]);
    const sessionToken = await issueSession(res,member);
    res.json({ member:{id:member.id,email:member.email,phone_e164:member.phone_e164,created_at:member.created_at,is_admin:isAdmin,admin_role:isAdmin?(roleCheck.rows[0]?.role||"owner"):null}, sessionToken, message:"Signed in." });
  } catch(e) { console.error("login failed",e.message); res.status(500).json({ error:"Could not sign in right now." }); }
});
app.post("/api/auth/forgot-password", authLimiter, async (req,res) => {
  const email=String(req.body?.email||"").trim().toLowerCase();
  if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||email.length>254)return res.status(400).json({error:"Enter a valid email address."});
  const apiKey=process.env.RESEND_API_KEY,from=process.env.RESEND_FROM_EMAIL;
  if(!apiKey||!from)return res.status(503).json({error:"Password recovery email is not configured yet. The owner must connect a verified email sender before recovery can be used."});
  try{
    const found=await pool.query("SELECT id,email FROM members WHERE email=$1 AND status='active'",[email]);
    if(found.rowCount){
      const member=found.rows[0],rawToken=createPasswordResetToken(),tokenHash=hashPasswordResetToken(rawToken);
      await pool.query("UPDATE password_reset_tokens SET used_at=NOW() WHERE member_id=$1 AND used_at IS NULL",[member.id]);
      await pool.query("INSERT INTO password_reset_tokens(id,member_id,token_hash,expires_at) VALUES($1,$2,$3,NOW()+INTERVAL '30 minutes')",[crypto.randomUUID(),member.id,tokenHash]);
      const origin=(process.env.APP_ORIGIN||"https://pata-mpenzi-legit.onrender.com").replace(/\/$/,"");
      const resetUrl=origin+"/?resetToken="+encodeURIComponent(rawToken);
      const mail=await fetch("https://api.resend.com/emails",{method:"POST",headers:{"Authorization":"Bearer "+apiKey,"Content-Type":"application/json"},body:JSON.stringify({from,to:[member.email],subject:"Reset your Pata Mpenzi password",html:"<p>We received a request to reset your Pata Mpenzi password.</p><p><a href='"+resetUrl+"'>Reset password</a></p><p>This link expires in 30 minutes. If you did not request this, ignore this email.</p>"})});
      if(!mail.ok){const detail=await mail.text();console.error("password reset email failed",mail.status,detail.slice(0,300));return res.status(502).json({error:"We could not send the recovery email. Please try again later."});}
    }
    return res.json({message:"If an active account matches that email, a password-reset link has been sent."});
  }catch(e){console.error("forgot password failed",e.message);return res.status(500).json({error:"Could not start password recovery right now."});}
});
app.post("/api/auth/reset-password", authLimiter, async (req,res) => {
  const token=String(req.body?.token||""),newPassword=String(req.body?.newPassword||"");
  if(!token||token.length>200)return res.status(400).json({error:"This password-reset link is invalid or expired."});
  if(newPassword.length<10||newPassword.length>128)return res.status(400).json({error:"Use a new password between 10 and 128 characters."});
  const client=await pool.connect();
  try{
    await client.query("BEGIN");
    const found=await client.query("SELECT id,member_id FROM password_reset_tokens WHERE token_hash=$1 AND used_at IS NULL AND expires_at>NOW() FOR UPDATE",[hashPasswordResetToken(token)]);
    if(!found.rowCount){await client.query("ROLLBACK");return res.status(400).json({error:"This password-reset link is invalid or expired. Request a new one."});}
    const passwordHash=await bcrypt.hash(newPassword,12),row=found.rows[0];
    await client.query("UPDATE members SET password_hash=$1,token_version=token_version+1 WHERE id=$2",[passwordHash,row.member_id]);
    await client.query("UPDATE auth_sessions SET revoked_at=NOW() WHERE member_id=$1 AND revoked_at IS NULL",[row.member_id]);
    await client.query("UPDATE password_reset_tokens SET used_at=NOW() WHERE member_id=$1 AND used_at IS NULL",[row.member_id]);
    await client.query("COMMIT");
    res.clearCookie("pata_session",{...cookieOptions,maxAge:undefined});
    return res.json({message:"Password changed. Sign in again with your new password."});
  }catch(e){await client.query("ROLLBACK").catch(()=>{});console.error("password reset failed",e.message);return res.status(500).json({error:"Could not reset your password right now."});}
  finally{client.release();}
});
app.get("/api/auth/me", requireAuth, (req,res) => res.json({ member:req.member }));
app.post("/api/auth/refresh", requireAuth, async (req,res) => {
  try {
    await pool.query("UPDATE auth_sessions SET created_at=NOW() WHERE id=$1 AND member_id=$2 AND revoked_at IS NULL",[req.authSessionId,req.member.id]);
    const sessionToken=jwt.sign({sub:req.member.id,email:req.member.email,ver:Number(req.member.token_version||0),jti:req.authSessionId},JWT_SECRET,{expiresIn:SESSION_TTL_SECONDS,issuer:"pata-mpenzi-api",audience:"pata-mpenzi-app"});
    res.cookie("pata_session",sessionToken,cookieOptions);
    return res.json({member:req.member,sessionToken,message:"Session renewed on this device."});
  } catch(e) { console.error("session refresh failed",e.message); return res.status(500).json({error:"Could not renew your session. Please sign in again."}); }
});

app.post("/api/auth/change-password", requireAuth, authLimiter, async (req,res) => {
  const currentPassword=String(req.body?.currentPassword||"");
  const newPassword=String(req.body?.newPassword||"");
  if(newPassword.length<10||newPassword.length>128)return res.status(400).json({error:"Use a new password between 10 and 128 characters."});
  if(currentPassword===newPassword)return res.status(400).json({error:"Choose a password different from your current password."});
  try{
    const found=await pool.query("SELECT password_hash FROM members WHERE id=$1 AND status='active'",[req.member.id]);
    if(!found.rowCount||!(await bcrypt.compare(currentPassword,found.rows[0].password_hash)))return res.status(401).json({error:"Your current password is incorrect."});
    const hash=await bcrypt.hash(newPassword,12);
    const updated=await pool.query("UPDATE members SET password_hash=$1,token_version=token_version+1 WHERE id=$2 RETURNING id,email,created_at,token_version",[hash,req.member.id]);
    await audit(req.member.id,"account.password.changed",req.member.id,{otherSessionsRevoked:true});
    await pool.query("INSERT INTO security_notifications(member_id,event_type,details) VALUES($1,'account.password.changed',$2)",[req.member.id,JSON.stringify({otherSessionsRevoked:true})]);
    await issueSession(res,updated.rows[0]);
    res.json({changed:true,otherSessionsRevoked:true,message:"Password changed. Other signed-in sessions have been revoked."});
  }catch(e){console.error("password change failed",e.message);res.status(500).json({error:"Could not change password right now."});}
});
app.post("/api/auth/revoke-sessions", requireAuth, authLimiter, async (req,res) => {
  try{
    await pool.query("UPDATE members SET token_version=token_version+1 WHERE id=$1",[req.member.id]);
    await audit(req.member.id,"account.sessions.revoked",req.member.id,{});
    await pool.query("INSERT INTO security_notifications(member_id,event_type,details) VALUES($1,'account.sessions.revoked',$2)",[req.member.id,JSON.stringify({allSessions:true})]);
    res.clearCookie("pata_session",{...cookieOptions,maxAge:undefined});
    res.json({revoked:true,message:"All sessions have been revoked. Sign in again on this device."});
  }catch(e){res.status(500).json({error:"Could not revoke sessions."});}
});
app.get("/api/account/export",requireAuth,async(req,res)=>{
 try{
  const id=req.member.id;
  const [profile,messages,likes,blocks,reportsSubmitted,reportsReceived,transactions,subscriptions,calls,verification,wallet,creatorEarnings,livePasses,alerts]=await Promise.all([
   pool.query("SELECT display_name,age,city,about,updated_at FROM member_profiles WHERE member_id=$1",[id]),
   pool.query("SELECT sender_id,recipient_id,body,created_at FROM messages WHERE sender_id=$1 OR recipient_id=$1 ORDER BY created_at",[id]),
   pool.query("SELECT from_member,to_member,created_at FROM member_likes WHERE from_member=$1 OR to_member=$1",[id]),
   pool.query("SELECT blocker_id,blocked_id,created_at FROM member_blocks WHERE blocker_id=$1 OR blocked_id=$1",[id]),
   pool.query("SELECT id,reported_id,reason,details,status,created_at FROM member_reports WHERE reporter_id=$1 ORDER BY created_at",[id]),
   pool.query("SELECT id,reporter_id,reason,details,status,created_at FROM member_reports WHERE reported_id=$1 ORDER BY created_at",[id]),
   pool.query("SELECT id,kind,amount_kes,status,provider,provider_reference,description,created_at,confirmed_at FROM wallet_transactions WHERE member_id=$1 ORDER BY created_at",[id]),
   pool.query("SELECT plan_key,status,starts_at,ends_at,message_limit,messages_used,voice_minutes,video_minutes,created_at FROM subscriptions WHERE member_id=$1 ORDER BY created_at",[id]),
   pool.query("SELECT id,caller_id,recipient_id,mode,status,requested_at,started_at,ended_at FROM call_sessions WHERE caller_id=$1 OR recipient_id=$1 ORDER BY requested_at",[id]),
   pool.query("SELECT status,face_match_passed,liveness_passed,reviewer_note,created_at,reviewed_at FROM verification_requests WHERE member_id=$1 ORDER BY created_at",[id]),
   pool.query("SELECT balance_kes,updated_at FROM wallet_accounts WHERE member_id=$1",[id]),
   pool.query("SELECT id,amount_kes,created_at,gift_event_id FROM creator_ledger WHERE member_id=$1 ORDER BY created_at",[id]),
   pool.query("SELECT room_type,pass_role,status,starts_at,ends_at,created_at FROM member_live_passes WHERE member_id=$1 ORDER BY created_at",[id]),
   pool.query("SELECT event_type,details,created_at,read_at FROM security_notifications WHERE member_id=$1 ORDER BY created_at",[id])
  ]);
  const payload={exportedAt:new Date().toISOString(),account:{id,email:req.member.email,createdAt:req.member.created_at},profile:profile.rows[0]||null,messages:messages.rows,likes:likes.rows,blocks:blocks.rows,reportsSubmitted:reportsSubmitted.rows,reportsReceived:reportsReceived.rows,transactions:transactions.rows,subscriptions:subscriptions.rows,calls:calls.rows,verification:verification.rows,wallet:wallet.rows[0]||{balance_kes:0},creatorEarnings:creatorEarnings.rows,livePasses:livePasses.rows,securityAlerts:alerts.rows};
  res.setHeader("Content-Disposition",'attachment; filename="pata-mpenzi-account-export.json"');res.json(payload);
 }catch(e){console.error("account export failed",e.message);res.status(500).json({error:"Could not export account data."})}
});
app.post("/api/account/close",requireAuth,authLimiter,async(req,res)=>{
 const password=String(req.body?.password||"");
 if(!password)return res.status(400).json({error:"Enter your current password to close this account."});
 const client=await pool.connect();
 try{
  const current=await client.query("SELECT password_hash FROM members WHERE id=$1 AND status='active'",[req.member.id]);
  if(!current.rowCount||!(await bcrypt.compare(password,current.rows[0].password_hash)))return res.status(401).json({error:"Current password is incorrect."});
  await client.query("BEGIN");
  const tombstone="closed+"+req.member.id+"@deleted.invalid";
  const randomHash=await bcrypt.hash(crypto.randomBytes(32).toString("hex"),12);
  await client.query("UPDATE members SET email=$1,password_hash=$2,status='closed',age_confirmed=FALSE,token_version=token_version+1 WHERE id=$3",[tombstone,randomHash,req.member.id]);
  await client.query("DELETE FROM member_profiles WHERE member_id=$1",[req.member.id]);
  await client.query("DELETE FROM member_likes WHERE from_member=$1 OR to_member=$1",[req.member.id]);
  await client.query("DELETE FROM member_blocks WHERE blocker_id=$1 OR blocked_id=$1",[req.member.id]);
  await client.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES($1,'account.closed',$2,$3)",[req.member.id,req.member.id,JSON.stringify({financialAndSafetyEvidenceRetained:true,profileAndSocialGraphRemoved:true})]);
  await client.query("COMMIT");
  res.clearCookie("pata_session",{...cookieOptions,maxAge:undefined});
  res.json({closed:true,message:"Account closed. Financial, safety and moderation records are retained where required; public profile and social connections have been removed."});
 }catch(e){await client.query("ROLLBACK").catch(()=>{});console.error("account close failed",e.message);res.status(500).json({error:"Could not close account."})}
 finally{client.release()}
});
app.get("/api/security/alerts",requireAuth,async(req,res)=>{
 try{const r=await pool.query("SELECT id,event_type,details,created_at,read_at FROM security_notifications WHERE member_id=$1 ORDER BY created_at DESC LIMIT 30",[req.member.id]);res.json({alerts:r.rows})}
 catch(e){res.status(500).json({error:"Could not load security alerts."})}
});
app.post("/api/security/alerts/read",requireAuth,async(req,res)=>{
 try{await pool.query("UPDATE security_notifications SET read_at=NOW() WHERE member_id=$1 AND read_at IS NULL",[req.member.id]);res.json({read:true})}
 catch(e){res.status(500).json({error:"Could not mark alerts as read."})}
});

app.get("/api/profile/photos",requireAuth,async(req,res)=>{
 try{const r=await pool.query("SELECT id,sort_order,created_at FROM member_profile_photos WHERE member_id=$1 ORDER BY sort_order,created_at",[req.member.id]);res.json({photos:r.rows})}
 catch(e){console.error("profile photos read failed",e.message);res.status(500).json({error:"Could not load profile photos."})}
});
app.post("/api/profile/photos/batch",requireAuth,express.raw({type:["application/x-pata-photo-batch"],limit:"40mb"}),async(req,res)=>{
 const body=req.body;
 if(!Buffer.isBuffer(body)||body.length<20)return res.status(400).json({error:"Upload all five pictures together. The photo batch is incomplete."});
 const photos=[];let offset=20;
 try{
  for(let i=0;i<5;i++){
   const length=body.readUInt32BE(i*4);
   if(length<4||length>8*1024*1024||offset+length>body.length)return res.status(400).json({error:"One of the five pictures is incomplete or larger than 8 MB."});
   const photo=body.subarray(offset,offset+length);offset+=length;
   if(photo[0]!==0xff||photo[1]!==0xd8||photo[2]!==0xff)return res.status(415).json({error:"All five pictures must be valid JPEG images."});
   photos.push(photo);
  }
  if(offset!==body.length)return res.status(400).json({error:"The five-picture upload contains unexpected data."});
 }catch{return res.status(400).json({error:"Could not read the five-picture upload. Please choose the pictures again."});}
 if(new Set(photos.map(p=>p.toString("base64"))).size!==5)return res.status(400).json({error:"Choose five different pictures. Duplicate pictures cannot be saved."});
 const client=await pool.connect();
 try{
  await client.query("BEGIN");
  await client.query("SELECT pg_advisory_xact_lock(hashtext($1))",[req.member.id]);
  const existing=await client.query("SELECT id,image_data FROM member_profile_photos WHERE member_id=$1 ORDER BY sort_order,created_at FOR UPDATE",[req.member.id]);
  const chosen=[];
  for(const photo of photos){
   const duplicate=existing.rows.find(row=>Buffer.from(row.image_data).equals(photo));
   if(duplicate){chosen.push(duplicate);continue;}
   const count=await client.query("SELECT COUNT(*)::int AS total FROM member_profile_photos WHERE member_id=$1",[req.member.id]);
   if(count.rows[0].total>=5){await client.query("ROLLBACK");return res.status(409).json({error:"Your account already has five different saved pictures. Replace the pictures you want to change, then run the live face scan."});}
   const inserted=await client.query("INSERT INTO member_profile_photos(member_id,content_type,image_data,sort_order) VALUES($1,'image/jpeg',$2,$3) RETURNING id,image_data",[req.member.id,photo,count.rows[0].total]);
   chosen.push(inserted.rows[0]);
  }
  if(chosen.length!==5||new Set(chosen.map(row=>row.id)).size!==5){await client.query("ROLLBACK");return res.status(409).json({error:"Five different pictures could not be saved. Check your selections and retry."});}
  for(let i=0;i<chosen.length;i++)await client.query("UPDATE member_profile_photos SET sort_order=$1 WHERE id=$2 AND member_id=$3",[i,chosen[i].id,req.member.id]);
  await client.query("UPDATE auth_sessions SET face_verified_at=NULL WHERE member_id=$1 AND revoked_at IS NULL",[req.member.id]);
  await client.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES($1,'member.profile.photos.batch_saved',$2,$3)",[req.member.id,req.member.id,JSON.stringify({count:5,bytes:body.length,atomic:true})]);
  await client.query("COMMIT");
  res.status(200).json({photos:chosen.map((row,index)=>({id:row.id,sort_order:index})),savedCount:5,atomic:true,message:"All five pictures saved together. Starting your live camera scan."});
 }catch(e){await client.query("ROLLBACK").catch(()=>{});console.error("profile photo batch upload failed",e.message);res.status(500).json({error:"The five-picture save failed. No partial batch was committed; retry once."});}
 finally{client.release();}
});

app.post("/api/profile/photos",requireAuth,express.raw({type:["image/jpeg"],limit:"8mb"}),async(req,res)=>{
 const contentType=String(req.get("content-type")||"").split(";")[0].toLowerCase();
 if(contentType!=="image/jpeg"||!Buffer.isBuffer(req.body)||!req.body.length)return res.status(415).json({error:"Profile photos must be converted to JPEG before upload so all five can be checked by the biometric provider."});
 const validSignature=req.body[0]===0xff&&req.body[1]===0xd8&&req.body[2]===0xff;
 if(!validSignature)return res.status(415).json({error:"The uploaded file does not match its image type."});
 if(req.body.length>8*1024*1024)return res.status(413).json({error:"Each photo must be 8 MB or smaller."});
 const client=await pool.connect();
 try{
  await client.query("BEGIN");
  await client.query("SELECT pg_advisory_xact_lock(hashtext($1))",[req.member.id]);
  const duplicate=await client.query("SELECT id,sort_order,created_at FROM member_profile_photos WHERE member_id=$1 AND image_data=$2 LIMIT 1",[req.member.id,req.body]);
  if(duplicate.rowCount){await client.query("COMMIT");return res.status(200).json({photo:duplicate.rows[0],alreadySaved:true,message:"This photo was already saved securely to your account."});}
  const count=await client.query("SELECT COUNT(*)::int AS total FROM member_profile_photos WHERE member_id=$1",[req.member.id]);
  if(count.rows[0].total>=5){await client.query("ROLLBACK");return res.status(409).json({error:"Your account must keep exactly five pictures. Use Replace picture to change a saved picture."})}
  const row=await client.query("INSERT INTO member_profile_photos(member_id,content_type,image_data,sort_order) VALUES($1,$2,$3,$4) RETURNING id,sort_order,created_at",[req.member.id,contentType,req.body,count.rows[0].total]);
  await client.query("UPDATE auth_sessions SET face_verified_at=NULL WHERE member_id=$1 AND revoked_at IS NULL",[req.member.id]);
  await client.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES($1,'member.profile.photo.uploaded',$2,$3)",[req.member.id,row.rows[0].id,JSON.stringify({sortOrder:row.rows[0].sort_order,bytes:req.body.length})]);
  await client.query("COMMIT");res.status(201).json({photo:row.rows[0],message:"Photo saved securely to your account."});
 }catch(e){await client.query("ROLLBACK").catch(()=>{});console.error("profile photo upload failed",e.message);res.status(500).json({error:"Could not save this photo."})}
 finally{client.release()}
});
app.put("/api/profile/photos/:id",requireAuth,express.raw({type:["image/jpeg"],limit:"8mb"}),async(req,res)=>{
 const image=req.body;
 if(!Buffer.isBuffer(image)||image.length<4||image.length>8*1024*1024||image[0]!==255||image[1]!==216||image[2]!==255)return res.status(415).json({error:"Choose a valid JPEG picture no larger than 8 MB."});
 const client=await pool.connect();
 try{await client.query("BEGIN");const r=await client.query("UPDATE member_profile_photos SET image_data=$1,content_type='image/jpeg',created_at=NOW() WHERE id=$2 AND member_id=$3 RETURNING id,sort_order,created_at",[image,req.params.id,req.member.id]);if(!r.rowCount){await client.query("ROLLBACK");return res.status(404).json({error:"That saved picture was not found."});}await client.query("UPDATE auth_sessions SET face_verified_at=NULL WHERE member_id=$1 AND revoked_at IS NULL",[req.member.id]);await client.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES($1,'member.profile.photo.replaced',$2,$3)",[req.member.id,String(req.params.id),JSON.stringify({bytes:image.length,faceVerificationReset:true})]);await client.query("COMMIT");res.json({photo:r.rows[0],message:"Picture replaced. Please complete the live face scan again before Discovery."})}catch(e){await client.query("ROLLBACK").catch(()=>{});console.error("profile photo replace failed",e.message);res.status(500).json({error:"Could not replace this picture."})}finally{client.release()}
});
app.get("/api/profile/photos/:id",requireAuth,async(req,res)=>{
 try{
  const r=await pool.query(`SELECT ph.content_type,ph.image_data,ph.member_id
   FROM member_profile_photos ph JOIN member_profiles p ON p.member_id=ph.member_id
   JOIN members m ON m.id=ph.member_id
   WHERE ph.id=$1 AND m.status='active' AND m.age_confirmed=TRUE AND p.age>=18
   AND (ph.member_id=$2 OR (p.public_consent=TRUE AND p.rules_consent=TRUE
    AND NOT EXISTS(SELECT 1 FROM member_blocks b WHERE (b.blocker_id=$2 AND b.blocked_id=ph.member_id) OR (b.blocker_id=ph.member_id AND b.blocked_id=$2))))`,[req.params.id,req.member.id]);
  if(!r.rowCount)return res.status(404).json({error:"Photo not found or not available."});
  res.set("Content-Type",r.rows[0].content_type).set("Cache-Control","private, no-store").set("X-Content-Type-Options","nosniff").send(r.rows[0].image_data);
 }catch(e){console.error("profile photo fetch failed",e.message);res.status(500).json({error:"Could not load this photo."})}
});
app.put("/api/profile/photos/:id/main",requireAuth,async(req,res)=>{
 const client=await pool.connect();
 try{
  await client.query("BEGIN");
  const chosen=await client.query("SELECT id,sort_order FROM member_profile_photos WHERE id=$1 AND member_id=$2 FOR UPDATE",[req.params.id,req.member.id]);
  if(!chosen.rowCount){await client.query("ROLLBACK");return res.status(404).json({error:"That photo is not in your profile."});}
  const selectedOrder=Number(chosen.rows[0].sort_order);
  await client.query("UPDATE member_profile_photos SET sort_order=CASE WHEN id=$1 THEN 0 WHEN sort_order<$2 THEN sort_order+1 ELSE sort_order END WHERE member_id=$3",[req.params.id,selectedOrder,req.member.id]);
  await client.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES($1,'member.profile.main_photo_changed',$2,$3)",[req.member.id,req.params.id,JSON.stringify({previousOrder:selectedOrder})]);
  await client.query("COMMIT");
  res.json({selected:true,mainPhotoId:req.params.id,message:"Your Discovery picture has been updated."});
 }catch(e){await client.query("ROLLBACK").catch(()=>{});console.error("main profile photo update failed",e.message);res.status(500).json({error:"Could not update your Discovery picture."});}
 finally{client.release()}
});
app.delete("/api/profile/photos/:id",requireAuth,async(req,res)=>{
 const client=await pool.connect();
 try{
  await client.query("BEGIN");
  const count=await client.query("SELECT COUNT(*)::int AS total FROM member_profile_photos WHERE member_id=$1",[req.member.id]);
  if(Number(count.rows[0]?.total||0)<=5){await client.query("ROLLBACK");return res.status(409).json({error:"Your account must always keep five pictures. Use Replace picture instead of deleting one."})}
  const removed=await client.query("DELETE FROM member_profile_photos WHERE id=$1 AND member_id=$2 RETURNING id",[req.params.id,req.member.id]);
  if(!removed.rowCount){await client.query("ROLLBACK");return res.status(404).json({error:"Photo not found."})}
  await client.query("UPDATE auth_sessions SET face_verified_at=NULL WHERE member_id=$1 AND revoked_at IS NULL",[req.member.id]);
  const rows=await client.query("SELECT id FROM member_profile_photos WHERE member_id=$1 ORDER BY sort_order,created_at",[req.member.id]);
  for(let i=0;i<rows.rows.length;i++)await client.query("UPDATE member_profile_photos SET sort_order=$1 WHERE id=$2",[i,rows.rows[i].id]);
  await client.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES($1,'member.profile.photo.deleted',$2,'{}')",[req.member.id,removed.rows[0].id]);
  await client.query("COMMIT");res.json({deleted:true,remaining:rows.rowCount,mainPhotoId:rows.rows[0]?.id||null});
 }catch(e){await client.query("ROLLBACK").catch(()=>{});console.error("profile photo delete failed",e.message);res.status(500).json({error:"Could not remove this photo."})}
 finally{client.release()}
});

app.get("/api/profile", requireAuth, async (req,res) => {
 try{const result=await pool.query("SELECT display_name,age,city,about,looking_for,gender,country,region,relationship_intent,education,occupation,smoking,drinking,children,partner_age_min,partner_age_max,partner_location,partner_intent,public_consent,rules_consent,updated_at FROM member_profiles WHERE member_id=$1",[req.member.id]);res.json({profile:result.rows[0]||{display_name:"",age:null,city:"",about:"",looking_for:""}});}
 catch(e){console.error("profile read failed",e.message);res.status(500).json({error:"Could not load your profile."});}
});
app.put("/api/profile", requireAuth, async (req,res) => {
 const b=req.body||{};
 const fields={display_name:String(b.displayName||"").trim(),city:String(b.city||"").trim(),about:String(b.about||"").trim(),looking_for:String(b.lookingFor||"").trim(),gender:String(b.gender||"").trim(),country:String(b.country||"").trim(),region:String(b.region||"").trim(),relationship_intent:String(b.relationshipIntent||"").trim(),education:String(b.education||"").trim(),occupation:String(b.occupation||"").trim(),smoking:String(b.smoking||"").trim(),drinking:String(b.drinking||"").trim(),children:String(b.children||"").trim(),partner_location:String(b.partnerLocation||"").trim(),partner_intent:String(b.partnerIntent||"").trim()};
 const age=Number(b.age),min=Number(b.partnerAgeMin),max=Number(b.partnerAgeMax);
 const limits={display_name:40,city:60,about:240,looking_for:240,gender:40,country:60,region:60,relationship_intent:60,education:60,occupation:80,smoking:30,drinking:30,children:40,partner_location:100,partner_intent:60};
 if(Object.entries(fields).some(([k,v])=>v.length>limits[k]))return res.status(400).json({error:"Please shorten one of the profile fields."});
 if(!Number.isInteger(age)||age<18||age>99)return res.status(400).json({error:"Member age must be between 18 and 99."});
 if(!Number.isInteger(min)||!Number.isInteger(max)||min<18||max>99||max<min)return res.status(400).json({error:"Choose a valid partner age range between 18 and 99."});
 if(!b.publicConsent||!b.rulesConsent)return res.status(400).json({error:"Both profile visibility and community rules consent are required."});
 try{
  const names=Object.keys(fields),values=[req.member.id,...names.map(k=>fields[k]),age,min,max,!!b.publicConsent,!!b.rulesConsent];
  const insertCols=["member_id",...names,"age","partner_age_min","partner_age_max","public_consent","rules_consent"];
  const placeholders=values.map((_,i)=>"$"+(i+1)).join(",");
  const updates=[...names.map(k=>k+"=EXCLUDED."+k),"age=EXCLUDED.age","partner_age_min=EXCLUDED.partner_age_min","partner_age_max=EXCLUDED.partner_age_max","public_consent=EXCLUDED.public_consent","rules_consent=EXCLUDED.rules_consent","updated_at=NOW()"].join(",");
  const result=await pool.query("INSERT INTO member_profiles("+insertCols.join(",")+") VALUES("+placeholders+") ON CONFLICT(member_id) DO UPDATE SET "+updates+" RETURNING *",values);
  await pool.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES($1,'member.profile.updated',$2,$3)",[req.member.id,String(req.member.id),JSON.stringify({profileFields:names.length+6,consentsAccepted:true})]);
  res.json({profile:result.rows[0],message:"Profile saved online."});
 }catch(e){console.error("profile save failed",e.message);res.status(500).json({error:"Could not save your profile."});}
});
app.get("/api/discovery", requireAuth,requireMemberVerified, async (req,res) => {
   const q=String(req.query.q||"").trim().slice(0,80);
   if(q && q.length<2)return res.json({profiles:[]});
   try {
     const result = await pool.query(`
       SELECT p.member_id AS id,p.display_name,p.age,p.city,p.about,p.looking_for,p.relationship_intent,p.gender,p.region,p.country,
         ARRAY(SELECT ph.id FROM member_profile_photos ph WHERE ph.member_id=p.member_id ORDER BY ph.sort_order,ph.created_at LIMIT 6) AS photo_ids,
         EXISTS(SELECT 1 FROM member_likes back WHERE back.from_member=p.member_id AND back.to_member=$1) AS liked_you
       FROM member_profiles p JOIN members m ON m.id=p.member_id
       JOIN LATERAL (SELECT vr.id,vr.status,vr.face_match_passed,vr.liveness_passed,vr.selfie_storage_key
         FROM verification_requests vr WHERE vr.member_id=p.member_id ORDER BY vr.created_at DESC,vr.id DESC LIMIT 1) verified ON TRUE
       WHERE m.status='active' AND m.age_confirmed=TRUE AND p.member_id<>$1
         AND p.display_name<>'' AND p.age>=18 AND p.public_consent=TRUE AND p.rules_consent=TRUE
         AND verified.status='approved' AND verified.face_match_passed=TRUE AND verified.liveness_passed=TRUE
         AND (SELECT COUNT(*) FROM member_profile_photos ph WHERE ph.member_id=p.member_id)=5
         AND EXISTS(SELECT 1 FROM verification_selfies vs WHERE vs.member_id=p.member_id AND verified.selfie_storage_key='db-selfie:'||vs.id::text)
         AND ($2='' OR p.display_name ILIKE $3 OR p.city ILIKE $3 OR p.region ILIKE $3 OR p.country ILIKE $3 OR p.looking_for ILIKE $3 OR p.relationship_intent ILIKE $3)
         AND NOT EXISTS(SELECT 1 FROM member_likes mine WHERE mine.from_member=$1 AND mine.to_member=p.member_id)
         AND NOT EXISTS(SELECT 1 FROM member_blocks bl WHERE (bl.blocker_id=$1 AND bl.blocked_id=p.member_id) OR (bl.blocker_id=p.member_id AND bl.blocked_id=$1))
       ORDER BY CASE WHEN $2<>'' AND p.display_name ILIKE $3 THEN 0 WHEN $2<>'' AND p.city ILIKE $3 THEN 1 ELSE 2 END,p.updated_at DESC
       LIMIT 50
     `,[req.member.id,q,"%"+q+"%"]);
     res.json({profiles:result.rows});
   } catch(e) { console.error("discovery read failed",e.message); res.status(500).json({error:"Could not load people right now."}); }
 });
app.post("/api/discovery/:id/view",requireAuth,requireMemberVerified,async(req,res)=>{
 const target=String(req.params.id||"");
 if(!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(target)||target===req.member.id)return res.status(400).json({error:"Choose a valid profile."});
 try{
  const eligible=await pool.query("SELECT 1 FROM members m JOIN member_profiles p ON p.member_id=m.id JOIN LATERAL(SELECT status,face_match_passed,liveness_passed,selfie_storage_key FROM verification_requests WHERE member_id=m.id ORDER BY created_at DESC,id DESC LIMIT 1) v ON TRUE WHERE m.id=$1 AND m.status='active' AND m.age_confirmed=TRUE AND p.display_name<>'' AND p.age>=18 AND p.public_consent=TRUE AND p.rules_consent=TRUE AND v.status='approved' AND v.face_match_passed=TRUE AND v.liveness_passed=TRUE AND (SELECT COUNT(*) FROM member_profile_photos ph WHERE ph.member_id=m.id)=5 AND EXISTS(SELECT 1 FROM verification_selfies vs WHERE vs.member_id=m.id AND v.selfie_storage_key='db-selfie:'||vs.id::text) AND NOT EXISTS(SELECT 1 FROM member_blocks bl WHERE (bl.blocker_id=$2 AND bl.blocked_id=m.id) OR (bl.blocker_id=m.id AND bl.blocked_id=$2))",[target,req.member.id]);
  if(!eligible.rowCount)return res.status(404).json({error:"This profile is not available."});
  await pool.query("INSERT INTO member_profile_views(viewer_id,profile_id) VALUES($1,$2) ON CONFLICT(viewer_id,profile_id,viewed_on) DO NOTHING",[req.member.id,target]);
  res.status(201).json({recorded:true});
 }catch(e){console.error("profile view tracking failed",e.message);res.status(500).json({error:"Could not record this profile view."})}
});
app.get("/api/leaderboards",requireAuth,requireMemberVerified,async(req,res)=>{
 const scope=["all","live","night"].includes(String(req.query.scope||"all"))?String(req.query.scope||"all"):"all";
 const days=String(req.query.period||"7d")==="30d"?30:7;
 try{
  const [people,gifts]=await Promise.all([
   pool.query(`SELECT p.member_id AS id,p.display_name,p.city,p.country,
      COALESCE(v.views,0)::int AS profile_views,COALESCE(g.gifts,0)::int AS gifts_received,COALESCE(g.value_kes,0)::bigint AS gift_value_kes,
      ARRAY(SELECT ph.id FROM member_profile_photos ph WHERE ph.member_id=p.member_id ORDER BY ph.sort_order,ph.created_at LIMIT 1) AS photo_ids
     FROM member_profiles p JOIN members m ON m.id=p.member_id
     JOIN LATERAL(SELECT status,face_match_passed,liveness_passed,selfie_storage_key FROM verification_requests WHERE member_id=p.member_id ORDER BY created_at DESC,id DESC LIMIT 1) vr ON TRUE
     LEFT JOIN LATERAL(SELECT COUNT(*)::int AS views FROM member_profile_views pv WHERE pv.profile_id=p.member_id AND pv.viewed_on>=CURRENT_DATE-($2::int-1)) v ON TRUE
     LEFT JOIN LATERAL(SELECT COUNT(*)::int AS gifts,COALESCE(SUM(ge.price_kes),0)::bigint AS value_kes FROM gift_events ge LEFT JOIN live_sessions ls ON ls.id=ge.live_session_id WHERE ge.creator_id=p.member_id AND ge.created_at>=NOW()-($2::int*INTERVAL '1 day') AND ($1='all' OR ls.room_type=$1)) g ON TRUE
     WHERE m.status='active' AND m.age_confirmed=TRUE AND p.display_name<>'' AND p.age>=18 AND p.public_consent=TRUE AND p.rules_consent=TRUE
      AND vr.status='approved' AND vr.face_match_passed=TRUE AND vr.liveness_passed=TRUE
      AND (SELECT COUNT(*) FROM member_profile_photos ph WHERE ph.member_id=p.member_id)=5
      AND EXISTS(SELECT 1 FROM verification_selfies vs WHERE vs.member_id=p.member_id AND vr.selfie_storage_key='db-selfie:'||vs.id::text)
      AND NOT EXISTS(SELECT 1 FROM member_blocks bl WHERE (bl.blocker_id=$3 AND bl.blocked_id=p.member_id) OR (bl.blocker_id=p.member_id AND bl.blocked_id=$3))
     ORDER BY profile_views DESC,gifts_received DESC,gift_value_kes DESC,p.updated_at DESC LIMIT 10`,[scope,days,req.member.id]),
   pool.query(`SELECT gc.gift_key,gc.name,gc.price_kes,gc.night_only,COUNT(ge.id)::int AS quantity,COALESCE(SUM(ge.price_kes),0)::bigint AS total_value_kes
     FROM gift_catalog gc LEFT JOIN gift_events ge ON ge.gift_key=gc.gift_key AND ge.created_at>=NOW()-($2::int*INTERVAL '1 day')
     LEFT JOIN live_sessions ls ON ls.id=ge.live_session_id AND ($1='all' OR ls.room_type=$1)
     WHERE gc.enabled=TRUE AND ($1='all' OR ($1='night' AND gc.night_only=TRUE) OR ($1='live' AND gc.night_only=FALSE))
       AND ($1='all' OR ge.id IS NULL OR ls.room_type=$1)
     GROUP BY gc.gift_key,gc.name,gc.price_kes,gc.night_only
     HAVING COUNT(ge.id)>0
     ORDER BY quantity DESC,total_value_kes DESC,gc.price_kes DESC LIMIT 10`,[scope,days])
  ]);
  res.json({scope,period:days+"d",people:people.rows,gifts:gifts.rows,updatedAt:new Date().toISOString()});
 }catch(e){console.error("leaderboard read failed",e.message);res.status(500).json({error:"Could not load rankings right now."})}
});
app.post("/api/likes", requireAuth,requireMemberVerified, async (req,res) => {
  const target=String(req.body?.memberId||"");
  if(!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(target) || target===req.member.id)
    return res.status(400).json({error:"Choose a valid member."});
  try {
    const eligible=await pool.query("SELECT 1 FROM members m JOIN member_profiles p ON p.member_id=m.id WHERE m.id=$1 AND m.status='active' AND m.age_confirmed=TRUE AND p.display_name<>'' AND p.age>=18 AND p.public_consent=TRUE AND p.rules_consent=TRUE AND NOT EXISTS(SELECT 1 FROM member_blocks bl WHERE (bl.blocker_id=$2 AND bl.blocked_id=m.id) OR (bl.blocker_id=m.id AND bl.blocked_id=$2))",[target,req.member.id]);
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
  const saved=await pool.query("INSERT INTO member_reports(reporter_id,reported_id,reason,details) VALUES($1,$2,$3,$4) RETURNING id",[req.member.id,target,reason,details]);
  await pool.query("INSERT INTO security_notifications(member_id,event_type,details) VALUES($1,'safety.report.received',$2)",[target,JSON.stringify({reportId:saved.rows[0].id})]);
  await audit(req.member.id,"safety.report.submitted",String(saved.rows[0].id),{reportedMemberId:target,reason});
  res.status(201).json({reported:true,message:"Report submitted for safety review."});
 }catch(e){console.error("report failed",e.message);res.status(500).json({error:"Could not submit this report."})}
});
app.get("/api/voice-messages/:recipientId",requireAuth,requireMemberVerified,async(req,res)=>{const recipient=String(req.params.recipientId||"");if(!isValidRecipientId(recipient)||recipient===req.member.id)return res.status(400).json({error:"Choose a valid chat member."});try{const allowed=await pool.query("SELECT EXISTS(SELECT 1 FROM member_likes a JOIN member_likes b ON b.from_member=a.to_member AND b.to_member=a.from_member WHERE a.from_member=$1 AND a.to_member=$2) AND NOT EXISTS(SELECT 1 FROM member_blocks bl WHERE (bl.blocker_id=$1 AND bl.blocked_id=$2) OR (bl.blocker_id=$2 AND bl.blocked_id=$1)) AS ok",[req.member.id,recipient]);if(!allowed.rows[0]?.ok)return res.status(403).json({error:"Voice notes are available only between mutual matches."});const r=await pool.query("SELECT id,sender_id,recipient_id,duration_ms,created_at FROM voice_messages WHERE (sender_id=$1 AND recipient_id=$2) OR (sender_id=$2 AND recipient_id=$1) ORDER BY created_at DESC LIMIT 30",[req.member.id,recipient]);res.set("Cache-Control","private, no-store");res.json({voiceMessages:r.rows.reverse()})}catch(e){res.status(500).json({error:"Could not load voice notes."})}});
app.post("/api/voice-messages/:recipientId",requireAuth,requireMemberVerified,express.raw({type:["audio/webm","audio/mp4","audio/ogg"],limit:"5mb"}),async(req,res)=>{const recipient=String(req.params.recipientId||""),duration=Number(req.get("X-Audio-Duration-Ms")||0),ct=String(req.get("content-type")||"").split(";")[0].toLowerCase();if(!isValidRecipientId(recipient)||recipient===req.member.id||!Buffer.isBuffer(req.body)||!req.body.length||req.body.length>5*1024*1024||!["audio/webm","audio/mp4","audio/ogg"].includes(ct)||!Number.isInteger(duration)||duration<1000||duration>45000)return res.status(400).json({error:"Record a supported 1–45 second voice note under 5 MB."});const client=await pool.connect();try{await client.query("BEGIN");const ok=await client.query("SELECT EXISTS(SELECT 1 FROM member_likes a JOIN member_likes b ON b.from_member=a.to_member AND b.to_member=a.from_member WHERE a.from_member=$1 AND a.to_member=$2) AND NOT EXISTS(SELECT 1 FROM member_blocks bl WHERE (bl.blocker_id=$1 AND bl.blocked_id=$2) OR (bl.blocker_id=$2 AND bl.blocked_id=$1)) AS ok",[req.member.id,recipient]);if(!ok.rows[0]?.ok){await client.query("ROLLBACK");return res.status(403).json({error:"Voice notes are available only between mutual matches."});}const allowance=await client.query("UPDATE subscriptions SET messages_used=messages_used+1 WHERE id=(SELECT id FROM subscriptions WHERE member_id=$1 AND status='active' AND starts_at<=NOW() AND ends_at>NOW() AND messages_used<message_limit ORDER BY ends_at DESC LIMIT 1 FOR UPDATE) RETURNING id",[req.member.id]);if(!allowance.rowCount){await client.query("ROLLBACK");return res.status(402).json({error:"An active paid message allowance is required to send a voice note."});}const saved=await client.query("INSERT INTO voice_messages(sender_id,recipient_id,content_type,audio_data,duration_ms) VALUES($1,$2,$3,$4,$5) RETURNING id,created_at,duration_ms",[req.member.id,recipient,ct,req.body,duration]);await client.query("INSERT INTO security_notifications(member_id,event_type,details) VALUES($1,'message.voice.received',$2)",[recipient,JSON.stringify({voiceMessageId:saved.rows[0].id,fromMemberId:req.member.id})]);await client.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES($1,'message.voice.sent',$2,$3)",[req.member.id,String(saved.rows[0].id),JSON.stringify({recipient,durationMs:duration,bytes:req.body.length})]);await client.query("COMMIT");res.status(201).json({voiceMessage:saved.rows[0],message:"Voice note sent."});}catch(e){await client.query("ROLLBACK").catch(()=>{});console.error("voice message send failed",e.message);res.status(500).json({error:"Could not send voice note."});}finally{client.release()}});
app.get("/api/voice-messages/:id/audio",requireAuth,requireMemberVerified,async(req,res)=>{try{const r=await pool.query("SELECT content_type,audio_data FROM voice_messages v WHERE v.id=$1 AND (v.sender_id=$2 OR v.recipient_id=$2) AND EXISTS(SELECT 1 FROM member_likes a JOIN member_likes b ON b.from_member=a.to_member AND b.to_member=a.from_member WHERE a.from_member=v.sender_id AND a.to_member=v.recipient_id) AND NOT EXISTS(SELECT 1 FROM member_blocks bl WHERE (bl.blocker_id=v.sender_id AND bl.blocked_id=v.recipient_id) OR (bl.blocker_id=v.recipient_id AND bl.blocked_id=v.sender_id))",[req.params.id,req.member.id]);if(!r.rowCount)return res.status(404).json({error:"Voice note not found."});res.set("Content-Type",r.rows[0].content_type);res.set("Cache-Control","private, no-store");res.set("X-Content-Type-Options","nosniff");res.send(r.rows[0].audio_data);}catch(e){res.status(500).json({error:"Could not load voice note."})}});
app.get("/api/inbox",requireAuth,requireMemberVerified,async(req,res)=>{try{const r=await pool.query("SELECT m.other_id,MAX(m.created_at) AS last_message_at,COUNT(*) FILTER(WHERE m.recipient_id=$1 AND m.read_at IS NULL)::int AS unread_count,COALESCE(MAX(p.display_name),'Member') AS display_name FROM (SELECT CASE WHEN sender_id=$1 THEN recipient_id ELSE sender_id END AS other_id,recipient_id,created_at,read_at FROM messages WHERE sender_id=$1 OR recipient_id=$1) m LEFT JOIN member_profiles p ON p.member_id=m.other_id WHERE NOT EXISTS(SELECT 1 FROM member_blocks b WHERE (b.blocker_id=$1 AND b.blocked_id=m.other_id) OR (b.blocker_id=m.other_id AND b.blocked_id=$1)) GROUP BY m.other_id ORDER BY MAX(m.created_at) DESC LIMIT 100",[req.member.id]);res.set("Cache-Control","no-store");res.json({conversations:r.rows,unreadCount:r.rows.reduce((n,x)=>n+Number(x.unread_count||0),0)});}catch(e){res.status(500).json({error:"Could not load your private inbox."})}});
app.get("/api/messages/:memberId", requireAuth,requireMemberVerified, async (req,res) => {
 const other=String(req.params.memberId||"");
 try{
  const allowed=await pool.query("SELECT EXISTS(SELECT 1 FROM member_likes a JOIN member_likes b ON b.from_member=a.to_member AND b.to_member=a.from_member WHERE a.from_member=$1 AND a.to_member=$2) AND NOT EXISTS(SELECT 1 FROM member_blocks bl WHERE (bl.blocker_id=$1 AND bl.blocked_id=$2) OR (bl.blocker_id=$2 AND bl.blocked_id=$1)) AS ok",[req.member.id,other]);
  if(!allowed.rows[0]?.ok) return res.status(403).json({error:"Messaging is available only after a mutual match."});
  await pool.query("UPDATE messages SET read_at=NOW() WHERE sender_id=$2 AND recipient_id=$1 AND read_at IS NULL",[req.member.id,other]);
   const result=await pool.query(`
   SELECT id,sender_id,recipient_id,body,created_at,read_at FROM messages
   WHERE (sender_id=$1 AND recipient_id=$2) OR (sender_id=$2 AND recipient_id=$1)
   ORDER BY created_at ASC LIMIT 200
  `,[req.member.id,other]);
  const voice=await pool.query("SELECT id,sender_id,recipient_id,duration_ms,created_at FROM voice_messages WHERE (sender_id=$1 AND recipient_id=$2) OR (sender_id=$2 AND recipient_id=$1) ORDER BY created_at ASC LIMIT 100",[req.member.id,other]);res.json({messages:result.rows,voiceMessages:voice.rows});
 }catch(e){console.error("messages read failed",e.message);res.status(500).json({error:"Could not load this conversation."})}
});
app.post("/api/messages", requireAuth,requireMemberVerified, async (req,res) => {
 const recipient=String(req.body?.recipientId||"");
 const body=normalizeMessageBody(req.body?.body);
 if(!isValidRecipientId(recipient)||recipient===req.member.id)
  return res.status(400).json({error:"Choose a valid match."});
 if(!body)return res.status(400).json({error:"Messages must contain 1–105 characters."});
 const client=await pool.connect();
 try{
  await client.query("BEGIN");
  const allowed=await client.query("SELECT EXISTS(SELECT 1 FROM member_likes a JOIN member_likes b ON b.from_member=a.to_member AND b.to_member=a.from_member WHERE a.from_member=$1 AND a.to_member=$2) AND NOT EXISTS(SELECT 1 FROM member_blocks bl WHERE (bl.blocker_id=$1 AND bl.blocked_id=$2) OR (bl.blocker_id=$2 AND bl.blocked_id=$1)) AS ok",[req.member.id,recipient]);
  if(!allowed.rows[0]?.ok){await client.query("ROLLBACK");return res.status(403).json({error:"You can message only a mutual match."});}
  const allowance=await client.query("UPDATE subscriptions SET messages_used=messages_used+1 WHERE id=(SELECT id FROM subscriptions WHERE member_id=$1 AND status='active' AND starts_at<=NOW() AND ends_at>NOW() AND messages_used<message_limit ORDER BY ends_at DESC LIMIT 1 FOR UPDATE) RETURNING id",[req.member.id]);
  if(!allowance.rowCount){await client.query("ROLLBACK");return res.status(402).json({error:"An active paid message allowance is required. Free messages are not available."});}
  const result=await client.query("INSERT INTO messages(sender_id,recipient_id,body) VALUES($1,$2,$3) RETURNING id,sender_id,recipient_id,body,created_at",[req.member.id,recipient,body]);
  await client.query("COMMIT");
  res.status(201).json({message:result.rows[0]});
 }catch(e){await client.query("ROLLBACK").catch(()=>{});console.error("message send failed",e.message);res.status(500).json({error:"Could not send this message."});}
 finally{client.release();}
});
app.get("/api/matches", requireAuth,requireMemberVerified, async (req,res) => {
  try {
    const result=await pool.query(`
      SELECT p.member_id AS id,p.display_name,p.age,p.city,p.about,
        ARRAY(SELECT ph.id FROM member_profile_photos ph WHERE ph.member_id=p.member_id ORDER BY ph.sort_order,ph.created_at LIMIT 6) AS photo_ids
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
app.post("/api/auth/logout", async (req,res) => {
  try {
    const bearer = String(req.get("authorization") || "").match(/^Bearer\s+(.+)$/i)?.[1];
    const token = req.cookies?.pata_session || bearer;
    if (token) {
      const claims = jwt.verify(token, JWT_SECRET, { issuer: "pata-mpenzi-api", audience: "pata-mpenzi-app" });
      if (claims.jti) await pool.query("UPDATE auth_sessions SET revoked_at=NOW() WHERE id=$1 AND member_id=$2 AND revoked_at IS NULL", [claims.jti, claims.sub]);
    }
  } catch { /* Clear the local cookie even if its token is already invalid. */ }
  res.clearCookie("pata_session",{...cookieOptions,maxAge:undefined});
  res.json({ message:"Signed out. This device session has been revoked." });
});

async function audit(actorId, action, targetId=null, details={}) {
  await pool.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES($1,$2,$3,$4)",[actorId,action,targetId,JSON.stringify(details)]);
}
app.post("/api/admin/2fa/setup",requireAuth,authLimiter,async(req,res)=>{
 try{
  const role=await pool.query("SELECT role FROM admin_roles WHERE member_id=$1",[req.member.id]);
  const isOwner=(process.env.OWNER_EMAIL||"").toLowerCase()===String(req.member.email||"").toLowerCase();
  if(!isOwner&&!role.rowCount)return res.status(403).json({error:"Administrator access required."});
  // Keep one pending secret stable across retries. Regenerating it on every
  // button press invalidates the key already entered into the authenticator app.
  const current=await pool.query("SELECT admin_totp_secret_enc,admin_totp_enabled FROM members WHERE id=$1",[req.member.id]);
  let secret="";
  if(current.rows[0]?.admin_totp_secret_enc&&!current.rows[0]?.admin_totp_enabled){
   try{secret=decryptTotpSecret(current.rows[0].admin_totp_secret_enc)}catch{}
  }
  if(!secret){
   secret=base32Encode(crypto.randomBytes(20));
   await pool.query("UPDATE members SET admin_totp_secret_enc=$1,admin_totp_enabled=FALSE WHERE id=$2",[encryptTotpSecret(secret),req.member.id]);
  }
  const issuer="Pata Mpenzi Legit",label=encodeURIComponent(issuer+":"+req.member.email);
  const uri="otpauth://totp/"+label+"?secret="+secret+"&issuer="+encodeURIComponent(issuer)+"&algorithm=SHA1&digits=6&period=30";
  await audit(req.member.id,"admin.2fa.setup.started",req.member.id,{});
  res.json({secret,otpauthUri:uri,message:"Add this secret to an authenticator app, then verify the current six-digit code. This secret is shown only now."});
 }catch(e){console.error("admin 2fa setup failed",e.message);res.status(500).json({error:"Could not start administrator 2FA setup."})}
});
app.post("/api/admin/2fa/verify",requireAuth,authLimiter,async(req,res)=>{
 try{
  const role=await pool.query("SELECT role FROM admin_roles WHERE member_id=$1",[req.member.id]),isOwner=(process.env.OWNER_EMAIL||"").toLowerCase()===String(req.member.email||"").toLowerCase();
  if(!isOwner&&!role.rowCount)return res.status(403).json({error:"Administrator access required."});
  const row=await pool.query("SELECT admin_totp_secret_enc FROM members WHERE id=$1",[req.member.id]);
  if(!row.rows[0]?.admin_totp_secret_enc)return res.status(409).json({error:"Start 2FA setup first."});
  if(!verifyTotp(decryptTotpSecret(row.rows[0].admin_totp_secret_enc),req.body?.code))return res.status(400).json({error:"Authenticator code is incorrect or expired."});
  await pool.query("UPDATE members SET admin_totp_enabled=TRUE,token_version=token_version+1 WHERE id=$1",[req.member.id]);
  await audit(req.member.id,"admin.2fa.enabled",req.member.id,{allPreviousSessionsRevoked:true});
  res.clearCookie("pata_session",{...cookieOptions,maxAge:undefined});
  res.json({enabled:true,message:"Administrator two-factor authentication is enabled. All previous sessions were revoked; sign in again with your authenticator code."});
 }catch(e){console.error("admin 2fa verify failed",e.message);res.status(500).json({error:"Could not verify administrator 2FA."})}
});
async function requireAdmin(req,res,next) {
  try {
    const role=await pool.query("SELECT role FROM admin_roles WHERE member_id=$1",[req.member.id]);
    const configuredOwner=(process.env.OWNER_EMAIL||"").trim().toLowerCase();
    const isOwner=!!configuredOwner&&String(req.member.email||"").trim().toLowerCase()===configuredOwner;
    // Check the actual administrator allow-list BEFORE showing the 2FA setup gate.
    // Ordinary members must never be offered an administrator setup path.
    if(!isOwner&&!role.rowCount)return res.status(403).json({error:"Administrator access required. This account is not authorized for the admin dashboard."});
    const twofa=await pool.query("SELECT admin_totp_enabled FROM members WHERE id=$1",[req.member.id]);
    if(!twofa.rows[0]?.admin_totp_enabled)return res.status(403).json({error:"Administrator access is locked until you enable authenticator two-factor authentication in the dashboard."});
    if(isOwner){req.adminRole="owner";return next();}
    req.adminRole=role.rows[0].role; next();
  } catch { return res.status(500).json({error:"Could not verify administrator access."}); }
}
function requireAdminRoles(...roles){
 return (req,res,next)=>{
  if(req.adminRole==="owner"||roles.includes(req.adminRole))return next();
  return res.status(403).json({error:"Your administrator role does not have permission for this section."});
 };
}
app.post("/api/admin/integrations/check",requireAuth,requireAdmin,requireAdminRoles("owner"),async(_req,res)=>{
 try {
  const report=await checkProviderConnections({
   env:process.env,
   liveKitClientFactory:(host,key,secret)=>new RoomServiceClient(host,key,secret)
  });
  res.set("Cache-Control","no-store");
  res.json({
   ...report,
   combined:buildCombinedIntegrationReport({checks:report.checks,checkedAt:report.checkedAt})
  });
 } catch(error) {
  console.error("integration diagnostics failed",error?.message||"unknown");
  res.status(500).json({error:"Could not complete provider diagnostics."});
 }
});
const AFRICAN_COUNTRY_NAMES=new Set(["algeria","angola","benin","botswana","burkina faso","burundi","cabo verde","cape verde","cameroon","central african republic","chad","comoros","democratic republic of the congo","dr congo","republic of the congo","cote d'ivoire","côte d’ivoire","ivory coast","djibouti","egypt","equatorial guinea","eritrea","eswatini","swaziland","ethiopia","gabon","gambia","ghana","guinea","guinea-bissau","kenya","lesotho","liberia","libya","madagascar","malawi","mali","mauritania","mauritius","morocco","mozambique","namibia","niger","nigeria","rwanda","sao tome and principe","senegal","seychelles","sierra leone","somalia","south africa","south sudan","sudan","tanzania","togo","tunisia","uganda","zambia","zimbabwe","western sahara","ke","ng","za","ug","tz","rw","et","gh","eg","sn","cm","zm","zw","mw","mz","bw","na","ls","sz","mg","mu","sc","so","ss","sd","ly","tn","ma","dz","ao","cd","cg","ci","bf","bj","tg","sl","lr","gn","gw","gm","cv","st","km","dj","er","cf","td","ga","gq","ne","ml","mr"]);
function isAfricanCountryName(country){const normalized=String(country||"").trim().toLowerCase().replace(/\s+/g," ");return !normalized||AFRICAN_COUNTRY_NAMES.has(normalized)}
const PLAN_RULES={
  africa_6h:{price:359,hours:6,messages:15,voice:7,video:5},
  africa_24h:{price:679,hours:24,messages:25,voice:10,video:5},
  africa_weekly:{price:1549,hours:168,messages:35,voice:17,video:7},
  africa_vip_weekly:{price:3429,hours:168,messages:50,voice:25,video:10},
  africa_monthly:{price:5369,hours:720,messages:100,voice:70,video:20},
  international_6h:{price:539,hours:6,messages:15,voice:7,video:5},
  international_24h:{price:739,hours:24,messages:25,voice:10,video:5},
  international_weekly:{price:1989,hours:168,messages:35,voice:17,video:7},
  international_vip_weekly:{price:4049,hours:168,messages:50,voice:25,video:10},
  international_monthly:{price:7327,hours:720,messages:100,voice:70,video:20}
};
app.get("/api/wallet",requireAuth,requireMemberVerified,async(req,res)=>{
  try {
    await pool.query("INSERT INTO wallet_accounts(member_id) VALUES($1) ON CONFLICT DO NOTHING",[req.member.id]);
    const [account,transactions]=await Promise.all([
      pool.query("SELECT balance_kes FROM wallet_accounts WHERE member_id=$1",[req.member.id]),
      pool.query("SELECT id,kind,amount_kes,status,provider,provider_reference,description,metadata,created_at FROM wallet_transactions WHERE member_id=$1 ORDER BY created_at DESC LIMIT 50",[req.member.id])
    ]);
    res.json({balanceKes:account.rows[0].balance_kes,transactions:transactions.rows});
  } catch(e){console.error("wallet read failed",e.message);res.status(500).json({error:"Could not load wallet."})}
});
app.post("/api/wallet/deposit/intent",requireAuth,requireMemberVerified,async(req,res)=>{
 const amount=Number(req.body?.amountKes),paymentMethod=String(req.body?.paymentMethod||"");
 const payment={till:{provider:"mpesa_till",destination:"1951587"},pochi:{provider:"mpesa_pochi",destination:"0743188689"}}[paymentMethod];
 if(!Number.isSafeInteger(amount)||amount<100||amount>50000)return res.status(400).json({error:"Choose a whole-number deposit between KSh 100 and KSh 50,000."});
 if(!payment)return res.status(400).json({error:"Choose M-Pesa Buy Goods Till or Pochi la Biashara."});
 const client=await pool.connect();
 try{
  await client.query("BEGIN");
  await client.query("SELECT id FROM members WHERE id=$1 FOR UPDATE",[req.member.id]);
  const recent=await client.query("SELECT id FROM wallet_transactions WHERE member_id=$1 AND kind='deposit' AND status IN ('pending','confirmed') AND created_at>NOW()-INTERVAL '20 minutes' ORDER BY created_at DESC LIMIT 1",[req.member.id]);
  if(recent.rowCount){await client.query("ROLLBACK");return res.status(429).json({error:"Please wait 20 minutes between wallet deposit attempts. If you already paid, submit the receipt for your existing request."});}
  const metadata={paymentMethod,destination:payment.destination,referencePrefix:"PATA-"};
  const tx=await client.query("INSERT INTO wallet_transactions(member_id,kind,amount_kes,status,provider,description,metadata) VALUES($1,'deposit',$2,'pending',$3,$4,$5) RETURNING id,amount_kes,status,created_at,provider",[req.member.id,amount,payment.provider,"Wallet deposit via "+paymentMethod,JSON.stringify(metadata)]);
  await client.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES($1,'wallet.deposit.intent.created',$2,$3)",[req.member.id,String(tx.rows[0].id),JSON.stringify({amountKes:amount,paymentMethod,provider:payment.provider})]);
  await client.query("COMMIT");
  return res.status(201).json({transaction:tx.rows[0],payment:{method:paymentMethod,destination:payment.destination,reference:"PATA-"+tx.rows[0].id},message:"Deposit request created. Submit your M-Pesa receipt; wallet funds are credited only after Finance matches the receipt against the official statement."});
 }catch(e){await client.query("ROLLBACK").catch(()=>{});console.error("wallet deposit intent failed",e.message);return res.status(500).json({error:"Could not create wallet deposit request."});}
 finally{client.release();}
});
app.get("/api/subscriptions",requireAuth,requireMemberVerified,async(req,res)=>{
  try{
    await pool.query("UPDATE subscriptions SET status='expired' WHERE member_id=$1 AND status='active' AND ends_at<=NOW()",[req.member.id]);
    const r=await pool.query("SELECT id,plan_key,status,starts_at,ends_at,message_limit,messages_used,voice_minutes,video_minutes FROM subscriptions WHERE member_id=$1 ORDER BY created_at DESC LIMIT 20",[req.member.id]);
    res.json({subscriptions:r.rows,plans:PLAN_RULES});
  }catch(e){console.error("subscription read failed",e.message);res.status(500).json({error:"Could not load subscriptions."})}
});
app.post("/api/subscriptions/intent",requireAuth,requireMemberVerified,async(req,res)=>{
  const planKey=String(req.body?.planKey||"");const plan=PLAN_RULES[planKey];
  const paymentMethod=String(req.body?.paymentMethod||"");
  const manualPaymentMethods={till:{provider:"mpesa_till",destination:"1951587"},pochi:{provider:"mpesa_pochi",destination:"0743188689"}};
  const payment=manualPaymentMethods[paymentMethod];
  if(!plan)return res.status(400).json({error:"Choose a valid subscription plan."});
  if(planKey.startsWith("international_")){
    try{const region=await pool.query("SELECT country FROM member_profiles WHERE member_id=$1",[req.member.id]);const country=region.rows[0]?.country||"";if(isAfricanCountryName(country))return res.status(403).json({error:"International subscriptions are not available to members whose profile country is in Africa. Choose an Africa package."});}
    catch(e){console.error("subscription region check failed",e.message);return res.status(503).json({error:"Could not verify your account region. Please try again."});}
  }
  if(!payment)return res.status(400).json({error:"Choose Buy Goods Till or Pochi la Biashara."});
  const client=await pool.connect();
  try{
    await client.query("BEGIN");
    await client.query("SELECT id FROM members WHERE id=$1 FOR UPDATE",[req.member.id]);
    const recent=await client.query("SELECT id FROM wallet_transactions WHERE member_id=$1 AND kind='subscription' AND status IN ('pending','confirmed') AND created_at>NOW()-INTERVAL '20 minutes' ORDER BY created_at DESC LIMIT 1",[req.member.id]);
    if(recent.rowCount){await client.query("ROLLBACK");return res.status(429).json({error:"Please wait 20 minutes between subscription purchase attempts. If you already paid, contact support with your payment reference."});}
    const metadata={planKey,paymentMethod,provider:payment.provider,destination:payment.destination,referencePrefix:"PATA-"};
    const tx=await client.query("INSERT INTO wallet_transactions(member_id,kind,amount_kes,status,provider,description,metadata) VALUES($1,'subscription',$2,'pending',$3,$4,$5) RETURNING id,amount_kes,status,created_at,provider",[req.member.id,plan.price,payment.provider,"Subscription: "+planKey+" via "+paymentMethod,JSON.stringify(metadata)]);
    await client.query("INSERT INTO subscriptions(member_id,plan_key,status,message_limit,voice_minutes,video_minutes,payment_transaction_id) VALUES($1,$2,'pending',$3,$4,$5,$6)",[req.member.id,planKey,plan.messages,plan.voice,plan.video,tx.rows[0].id]);
    await client.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES($1,'subscription.intent.created',$2,$3)",[req.member.id,String(tx.rows[0].id),JSON.stringify({planKey,amountKes:plan.price,paymentMethod,provider:payment.provider})]);
    await client.query("COMMIT");
    res.status(201).json({transaction:tx.rows[0],payment:{method:paymentMethod,provider:payment.provider,destination:payment.destination,reference:"PATA-"+tx.rows[0].id},plan:{planKey,priceKes:plan.price,hours:plan.hours,messageLimit:plan.messages,voiceMinutes:plan.voice,videoMinutes:plan.video},message:"Payment intent created. Your subscription remains locked until Finance independently matches the M-Pesa receipt against the official statement."});
  }catch(e){await client.query("ROLLBACK").catch(()=>{});console.error("subscription intent failed",e.message);res.status(500).json({error:"Could not start subscription purchase."})}
  finally{client.release()}
});
app.post("/api/payments/manual/receipt",requireAuth,requireMemberVerified,manualReceiptLimiter,async(req,res)=>{
 const transactionId=Number(req.body?.transactionId),receiptNumber=String(req.body?.receiptNumber||"").trim().toUpperCase(),payerPhone=String(req.body?.payerPhone||"").trim();
 if(!Number.isSafeInteger(transactionId)||transactionId<1)return res.status(400).json({error:"Enter the payment request number shown in the app."});
 if(!/^[A-Z0-9]{8,12}$/.test(receiptNumber))return res.status(400).json({error:"Enter the M-Pesa receipt code from your confirmation message."});
 const normalizedPhone=normalizeMpesaPhone(payerPhone);
 if(!normalizedPhone)return res.status(400).json({error:"Enter the M-Pesa number that paid."});
 const client=await pool.connect();
 try{
  await client.query("BEGIN");
  const tx=await client.query("SELECT id,kind,status,provider,amount_kes,metadata FROM wallet_transactions WHERE id=$1 AND member_id=$2 FOR UPDATE",[transactionId,req.member.id]);
  if(!tx.rowCount){await client.query("ROLLBACK");return res.status(404).json({error:"Payment request not found on your account."});}
  const row=tx.rows[0],meta=row.metadata||{};
  if(!["subscription","live_pass","deposit"].includes(row.kind)||!["mpesa_till","mpesa_pochi"].includes(row.provider)){await client.query("ROLLBACK");return res.status(400).json({error:"This receipt form is only for a Till or Pochi membership, wallet deposit or Live/Night pass request."});}
  if(row.status!=="pending"){await client.query("ROLLBACK");return res.status(409).json({error:"This payment request is no longer pending."});}
  if(row.kind==="live_pass"){const order=await client.query("SELECT id FROM live_pass_orders WHERE transaction_id=$1 AND status='pending' FOR UPDATE",[transactionId]);if(!order.rowCount){await client.query("ROLLBACK");return res.status(409).json({error:"No pending Live/Night pass is attached to this payment."});}}
  if(meta.manualReceipt?.receiptNumber){await client.query("ROLLBACK");return res.status(409).json({error:"A receipt has already been submitted for this request. Contact support if it is incorrect."});}
  await client.query("SELECT pg_advisory_xact_lock(hashtext($1))",["mpesa-receipt:"+receiptNumber]);
  const duplicate=await client.query("SELECT id FROM wallet_transactions WHERE UPPER(metadata->'manualReceipt'->>'receiptNumber')=$1 LIMIT 1",[receiptNumber]);
  if(duplicate.rowCount){await client.query("ROLLBACK");return res.status(409).json({error:"That M-Pesa receipt has already been submitted. Contact support if you believe this is an error."});}
  const next={...meta,manualReceipt:{receiptNumber,payerPhone:normalizedPhone,submittedAt:new Date().toISOString(),reviewStatus:"awaiting_independent_verification"}};
  await client.query("UPDATE wallet_transactions SET metadata=$1 WHERE id=$2",[JSON.stringify(next),transactionId]);
  // Match only an authenticated Safaricom C2B receipt with exact payer, amount and shortcode.
  let automaticallyCredited=false;
  if(row.kind==="deposit"&&row.provider==="mpesa_till"&&normalizedPhone){
   const c2b=await client.query("SELECT receipt_number,amount_kes,business_shortcode,payer_msisdn,status FROM mpesa_c2b_receipts WHERE receipt_number=$1 FOR UPDATE",[receiptNumber]);
   if(c2b.rowCount){
    const paidBy=normalizeMpesaPhone(c2b.rows[0].payer_msisdn);
    const valid=Number(c2b.rows[0].amount_kes)===Number(row.amount_kes)
      &&String(c2b.rows[0].business_shortcode)===String(process.env.MPESA_STORE_NUMBER||"")
      &&paidBy===normalizedPhone
      &&["received","unmatched"].includes(c2b.rows[0].status);
    if(valid){
     await client.query("INSERT INTO wallet_accounts(member_id,balance_kes) VALUES($1,$2) ON CONFLICT(member_id) DO UPDATE SET balance_kes=wallet_accounts.balance_kes+EXCLUDED.balance_kes,updated_at=NOW()",[req.member.id,Number(row.amount_kes)]);
     await client.query("UPDATE wallet_transactions SET status='confirmed',provider='Safaricom C2B Till',provider_reference=$1,confirmed_at=NOW() WHERE id=$2 AND status='pending'",[receiptNumber,transactionId]);
     await client.query("UPDATE mpesa_c2b_receipts SET transaction_id=$1,status='confirmed',matched_at=NOW() WHERE receipt_number=$2",[transactionId,receiptNumber]);
     await client.query("INSERT INTO security_notifications(member_id,event_type,details) VALUES($1,'wallet.deposit.confirmed',$2)",[req.member.id,JSON.stringify({transactionId,receipt:receiptNumber,amountKes:Number(row.amount_kes),provider:"Safaricom C2B Till"})]);
     automaticallyCredited=true;
    }
   }
  }
  await client.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES($1,'payment.manual.receipt.submitted',$2,$3)",[req.member.id,String(transactionId),JSON.stringify({receiptNumber,payerPhoneLast4:normalizedPhone?normalizedPhone.slice(-4):null,provider:row.provider,automaticallyCredited})]);
  await client.query("COMMIT");
  res.status(201).json({message:automaticallyCredited?"Safaricom confirmed this receipt. Your wallet has been credited automatically.":"Receipt recorded. Wallet credit will happen automatically when Safaricom confirms the matching payment; otherwise Finance must verify it.",transactionId,receiptNumber,automaticallyCredited});
 }catch(e){await client.query("ROLLBACK").catch(()=>{});if(e.code==="23505")return res.status(409).json({error:"That M-Pesa receipt has already been submitted. Contact support if you believe this is an error."});console.error("manual payment receipt recording failed",e.message);res.status(500).json({error:"Could not record the M-Pesa receipt."})}
 finally{client.release()}
});
async function mpesaAccessToken(){
 const key=process.env.MPESA_CONSUMER_KEY,secret=process.env.MPESA_CONSUMER_SECRET;
 if(!key||!secret)throw Error("Safaricom Daraja credentials are not configured.");
 const base=String(process.env.MPESA_ENVIRONMENT||"sandbox").toLowerCase()==="production"?"https://api.safaricom.co.ke":"https://sandbox.safaricom.co.ke";
 const response=await fetch(base+"/oauth/v1/generate?grant_type=client_credentials",{headers:{Authorization:"Basic "+Buffer.from(key+":"+secret).toString("base64")},signal:AbortSignal.timeout(10000)});
 const data=await response.json().catch(()=>({}));
 if(!response.ok||!data.access_token)throw Error("Could not authenticate with Safaricom Daraja.");
 return {token:data.access_token,base};
}
function mpesaTimestamp(){
 const parts=new Intl.DateTimeFormat("en-GB",{timeZone:"Africa/Nairobi",year:"numeric",month:"2-digit",day:"2-digit",hour:"2-digit",minute:"2-digit",second:"2-digit",hourCycle:"h23"}).formatToParts(new Date());
 const v=Object.fromEntries(parts.map(x=>[x.type,x.value]));
 return v.year+v.month+v.day+v.hour+v.minute+v.second;
}

app.post("/api/payments/mpesa/stk-push",requireAuth,requireMemberVerified,async(req,res)=>{
 const phone=normalizeMpesaPhone(req.body?.phoneNumber),planKey=String(req.body?.planKey||""),plan=PLAN_RULES[planKey];
 if(!phone)return res.status(400).json({error:"Enter a valid Kenyan Safaricom number, for example 0712345678."});
 if(!plan)return res.status(400).json({error:"Choose a valid subscription plan."});
 const shortcode=String(process.env.MPESA_STORE_NUMBER||"").trim(),tillNumber=String(process.env.MPESA_SHORTCODE||"1951587").trim(),passkey=process.env.MPESA_PASSKEY,callback=process.env.MPESA_CALLBACK_URL||API_ORIGIN+"/api/webhooks/mpesa/stk";
 const productionReady=String(process.env.MPESA_ENVIRONMENT||"sandbox").toLowerCase()==="production"&&!!process.env.MPESA_CONSUMER_KEY&&!!process.env.MPESA_CONSUMER_SECRET&&!!passkey&&!!shortcode&&!!process.env.MPESA_CALLBACK_URL;
 if(!productionReady)return res.status(503).json({error:"Automatic M-Pesa payments are not enabled yet. Safaricom Daraja production approval, credentials, Till number, Safaricom Store number and callback URL must all be configured. No payment request was created."});
 const db=await pool.connect();let tx;
 try{
  await db.query("BEGIN");
  await db.query("SELECT id FROM members WHERE id=$1 FOR UPDATE",[req.member.id]);
  const recent=await db.query("SELECT id FROM wallet_transactions WHERE member_id=$1 AND kind='subscription' AND status IN ('pending','confirmed') AND created_at>NOW()-INTERVAL '20 minutes' ORDER BY created_at DESC LIMIT 1",[req.member.id]);
  if(recent.rowCount){await db.query("ROLLBACK");return res.status(429).json({error:"Please wait 20 minutes between subscription purchase attempts."});}
  tx=await db.query("INSERT INTO wallet_transactions(member_id,kind,amount_kes,status,description,metadata,mpesa_phone_number) VALUES($1,'subscription',$2,'pending',$3,$4,$5) RETURNING id,amount_kes,status,created_at",[req.member.id,plan.price,"Subscription: "+planKey,JSON.stringify({planKey,provider:"safaricom_stk"}),phone]);
  await db.query("INSERT INTO subscriptions(member_id,plan_key,status,message_limit,voice_minutes,video_minutes,payment_transaction_id) VALUES($1,$2,'pending',$3,$4,$5,$6)",[req.member.id,planKey,plan.messages,plan.voice,plan.video,tx.rows[0].id]);
  await db.query("COMMIT");
 }catch(e){await db.query("ROLLBACK").catch(()=>{});console.error("M-Pesa payment intent failed",e.message);return res.status(500).json({error:"Could not create M-Pesa payment request."});}finally{db.release();}
 try{
  const {token,base}=await mpesaAccessToken(),timestamp=mpesaTimestamp();
  const payload=buildMpesaStkPushPayload({storeNumber:shortcode,tillNumber,passkey,timestamp,phoneNumber:phone,amountKes:tx.rows[0].amount_kes,callbackUrl:callback,transactionId:tx.rows[0].id,description:"Pata payment"});
  const response=await fetch(base+"/mpesa/stkpush/v1/processrequest",{method:"POST",headers:{Authorization:"Bearer "+token,"Content-Type":"application/json"},body:JSON.stringify(payload),signal:AbortSignal.timeout(15000)});
  const data=await response.json().catch(()=>({}));
  if(!response.ok||data.ResponseCode!=="0"||!data.CheckoutRequestID)throw Error(data.errorMessage||data.ResponseDescription||"Safaricom did not accept the STK Push request.");
  await pool.query("UPDATE wallet_transactions SET mpesa_checkout_request_id=$1,mpesa_merchant_request_id=$2 WHERE id=$3",[data.CheckoutRequestID,data.MerchantRequestID,tx.rows[0].id]);
  await audit(req.member.id,"payment.mpesa.stk_requested",String(tx.rows[0].id),{checkoutRequestId:data.CheckoutRequestID,phoneLast4:phone.slice(-4)});
  return res.status(201).json({transactionId:tx.rows[0].id,checkoutRequestId:data.CheckoutRequestID,message:"M-Pesa STK Push sent. Enter your M-Pesa PIN on your phone. Your plan activates only after Safaricom confirms payment."});
 }catch(e){
  await pool.query("UPDATE wallet_transactions SET status='failed',description=description||' · STK initiation failed' WHERE id=$1 AND status='pending'",[tx.rows[0].id]).catch(()=>{});
  await pool.query("UPDATE subscriptions SET status='failed' WHERE payment_transaction_id=$1 AND status='pending'",[tx.rows[0].id]).catch(()=>{});
  console.error("M-Pesa STK initiation failed",e.message);
  return res.status(502).json({error:"Safaricom could not start the payment request. No subscription was activated."});
 }
});

app.post("/api/payments/mpesa/stk-push-transaction",requireAuth,requireMemberVerified,async(req,res)=>{
 const transactionId=Number(req.body?.transactionId),phone=normalizeMpesaPhone(req.body?.phoneNumber);
 if(!Number.isSafeInteger(transactionId)||transactionId<1)return res.status(400).json({error:"Choose a valid pending payment request."});
 if(!phone)return res.status(400).json({error:"Enter a valid Kenyan Safaricom number, for example 0712345678."});
 const shortcode=String(process.env.MPESA_STORE_NUMBER||"").trim(),tillNumber=String(process.env.MPESA_SHORTCODE||"1951587").trim(),passkey=process.env.MPESA_PASSKEY,callback=process.env.MPESA_CALLBACK_URL||API_ORIGIN+"/api/webhooks/mpesa/stk";
 const productionReady=String(process.env.MPESA_ENVIRONMENT||"sandbox").toLowerCase()==="production"&&!!process.env.MPESA_CONSUMER_KEY&&!!process.env.MPESA_CONSUMER_SECRET&&!!passkey&&!!shortcode&&!!process.env.MPESA_CALLBACK_URL;
 if(!productionReady)return res.status(503).json({error:"Automatic M-Pesa payments require Safaricom Daraja production approval, credentials, Till number and Safaricom Store number are required. No payment request was sent."});
 const tx=await pool.query("SELECT id,kind,amount_kes,status,mpesa_checkout_request_id FROM wallet_transactions WHERE id=$1 AND member_id=$2",[transactionId,req.member.id]);
 if(!tx.rowCount||!["deposit","live_pass"].includes(tx.rows[0].kind)||tx.rows[0].status!=="pending")return res.status(404).json({error:"Pending wallet deposit or Live/Night pass payment not found."});
 if(tx.rows[0].mpesa_checkout_request_id)return res.status(409).json({error:"An STK payment request already exists for this transaction. Check your M-Pesa messages before retrying."});
 if(tx.rows[0].kind==="live_pass"){
  const order=await pool.query("SELECT id FROM live_pass_orders WHERE transaction_id=$1 AND member_id=$2 AND status='pending'",[transactionId,req.member.id]);
  if(!order.rowCount)return res.status(409).json({error:"No pending Live/Night pass is attached to this payment."});
 }
 try{
  const {token,base}=await mpesaAccessToken(),timestamp=mpesaTimestamp();
  const payload=buildMpesaStkPushPayload({storeNumber:shortcode,tillNumber,passkey,timestamp,phoneNumber:phone,amountKes:tx.rows[0].amount_kes,callbackUrl:callback,transactionId,description:tx.rows[0].kind==="deposit"?"Pata wallet":"Pata live"});
  const response=await fetch(base+"/mpesa/stkpush/v1/processrequest",{method:"POST",headers:{Authorization:"Bearer "+token,"Content-Type":"application/json"},body:JSON.stringify(payload),signal:AbortSignal.timeout(15000)});
  const data=await response.json().catch(()=>({}));
  if(!response.ok||data.ResponseCode!=="0"||!data.CheckoutRequestID)throw Error(data.errorMessage||data.ResponseDescription||"Safaricom did not accept the STK Push request.");
  const updated=await pool.query("UPDATE wallet_transactions SET mpesa_checkout_request_id=$1,mpesa_merchant_request_id=$2,mpesa_phone_number=$3 WHERE id=$4 AND member_id=$5 AND status='pending' AND mpesa_checkout_request_id IS NULL RETURNING id",[data.CheckoutRequestID,data.MerchantRequestID,phone,transactionId,req.member.id]);
  if(!updated.rowCount)return res.status(409).json({error:"This payment request changed while Safaricom was processing it. Contact support before paying again."});
  await audit(req.member.id,"payment.mpesa.stk_requested",String(transactionId),{checkoutRequestId:data.CheckoutRequestID,kind:tx.rows[0].kind,phoneLast4:phone.slice(-4)});
  return res.status(201).json({transactionId,checkoutRequestId:data.CheckoutRequestID,message:"Safaricom STK Push sent. Enter your M-Pesa PIN. Wallet funds or pass access activate only after Safaricom confirms the exact payment."});
 }catch(e){console.error("M-Pesa transaction STK initiation failed",e.message);return res.status(502).json({error:"Safaricom could not start the payment request. No wallet funds or pass access were activated."});}
});


// Safaricom C2B callbacks: direct Buy Goods Till payments can be reconciled without member-entered receipt codes.
app.post("/api/webhooks/c2b/validate/:token",async(req,res)=>{
 const expected=String(process.env.PAYMENT_WEBHOOK_SECRET||""),supplied=String(req.params.token||"");
 if(!expected||Buffer.byteLength(expected)!==Buffer.byteLength(supplied)||!crypto.timingSafeEqual(Buffer.from(expected),Buffer.from(supplied)))return res.status(401).json({ResultCode:1,ResultDesc:"Callback authentication failed."});
 const p=req.body||{};
 const valid=String(p.BusinessShortCode||"")===String(process.env.MPESA_STORE_NUMBER||"")&&Number(p.TransAmount)>0;
 return res.status(200).json({ResultCode:valid?0:1,ResultDesc:valid?"Accepted":"Invalid merchant or amount"});
});
app.post("/api/webhooks/c2b/confirm/:token",async(req,res)=>{
 const expected=String(process.env.PAYMENT_WEBHOOK_SECRET||""),supplied=String(req.params.token||"");
 if(!expected||Buffer.byteLength(expected)!==Buffer.byteLength(supplied)||!crypto.timingSafeEqual(Buffer.from(expected),Buffer.from(supplied)))return res.status(401).json({ResultCode:1,ResultDesc:"Callback authentication failed."});
 const p=req.body||{},receipt=String(p.TransID||"").trim().toUpperCase(),shortcode=String(p.BusinessShortCode||""),amount=Number(p.TransAmount),billRef=String(p.BillRefNumber||"").trim();
 if(!/^[A-Z0-9]{8,12}$/.test(receipt)||shortcode!==String(process.env.MPESA_STORE_NUMBER||"")||!Number.isSafeInteger(amount)||amount<1)return res.status(200).json({ResultCode:0,ResultDesc:"Invalid or unsupported payment notification."});
 const client=await pool.connect();
 try{
  await client.query("BEGIN");
  await client.query("INSERT INTO mpesa_c2b_receipts(receipt_number,amount_kes,business_shortcode,bill_reference,payer_msisdn,payload,status) VALUES($1,$2,$3,$4,$5,$6,'received') ON CONFLICT(receipt_number) DO NOTHING",[receipt,amount,shortcode,billRef||null,String(p.MSISDN||""),JSON.stringify(p)]);
  const prior=await client.query("SELECT transaction_id,status FROM mpesa_c2b_receipts WHERE receipt_number=$1 FOR UPDATE",[receipt]);
  if(prior.rows[0]?.status==="confirmed"){await client.query("COMMIT");return res.status(200).json({ResultCode:0,ResultDesc:"Payment already processed."});}
  let candidate=null;
  const refId=billRef.match(/^PATA-?(\d+)$/i)?.[1];
  const payerPhone=normalizeMpesaPhone(p.MSISDN);
  // Match a receipt submitted before the Safaricom callback arrives.
  if(payerPhone){
   const byReceipt=await client.query("SELECT t.id,t.member_id,t.kind,t.amount_kes,t.status,t.provider FROM wallet_transactions t WHERE t.provider='mpesa_till' AND t.status='pending' AND t.amount_kes=$1 AND UPPER(t.metadata->'manualReceipt'->>'receiptNumber')=$2 AND t.metadata->'manualReceipt'->>'payerPhone'=$3 FOR UPDATE",[amount,receipt,payerPhone]);
   if(byReceipt.rowCount===1)candidate=byReceipt.rows[0];
  }
  if(!candidate&&refId){
   const q=await client.query("SELECT t.id,t.member_id,t.kind,t.amount_kes,t.status,t.provider FROM wallet_transactions t JOIN members m ON m.id=t.member_id WHERE t.id=$1 AND t.provider='mpesa_till' AND t.status='pending' AND ($2::text IS NULL OR m.phone_e164=$2) FOR UPDATE OF t",[Number(refId),payerPhone]);
   if(q.rowCount&&Number(q.rows[0].amount_kes)===amount)candidate=q.rows[0];
  }else if(!candidate&&payerPhone){
   // Till callbacks often omit BillRefNumber. A verified payer phone plus exact amount
   // can identify the pending purchase without asking the member to type a receipt.
   const q=await client.query("SELECT t.id,t.member_id,t.kind,t.amount_kes,t.status,t.provider FROM wallet_transactions t JOIN members m ON m.id=t.member_id WHERE t.provider='mpesa_till' AND t.status='pending' AND t.amount_kes=$1 AND m.phone_e164=$2 AND t.created_at>NOW()-INTERVAL '30 minutes' ORDER BY t.created_at FOR UPDATE OF t",[amount,payerPhone]);
   if(q.rowCount===1)candidate=q.rows[0];
  }else if(!candidate){
   // Only use amount-only matching when Safaricom omitted the payer number too,
   // and only when exactly one pending Till purchase has that amount.
   const q=await client.query("SELECT id,member_id,kind,amount_kes,status,provider FROM wallet_transactions WHERE provider='mpesa_till' AND status='pending' AND amount_kes=$1 AND created_at>NOW()-INTERVAL '30 minutes' ORDER BY created_at FOR UPDATE",[amount]);
   if(q.rowCount===1)candidate=q.rows[0];
  }
  if(!candidate){
   await client.query("UPDATE mpesa_c2b_receipts SET status='unmatched' WHERE receipt_number=$1",[receipt]);
   await client.query("COMMIT");
   return res.status(200).json({ResultCode:0,ResultDesc:"Payment safely received; automatic matching is pending reconciliation."});
  }
  if(candidate.kind==="deposit"){
   await client.query("INSERT INTO wallet_accounts(member_id,balance_kes) VALUES($1,$2) ON CONFLICT(member_id) DO UPDATE SET balance_kes=wallet_accounts.balance_kes+EXCLUDED.balance_kes,updated_at=NOW()",[candidate.member_id,amount]);
   await client.query("UPDATE wallet_transactions SET status='confirmed',provider='Safaricom C2B Till',provider_reference=$1,confirmed_at=NOW() WHERE id=$2 AND status='pending'",[receipt,candidate.id]);
  }else if(candidate.kind==="subscription"){
   const sub=await client.query("SELECT id,member_id,plan_key FROM subscriptions WHERE payment_transaction_id=$1 AND status='pending' FOR UPDATE",[candidate.id]);
   if(!sub.rowCount){await client.query("UPDATE mpesa_c2b_receipts SET status='unmatched' WHERE receipt_number=$1",[receipt]);await client.query("COMMIT");return res.status(200).json({ResultCode:0,ResultDesc:"No pending subscription matched this payment."});}
   await client.query("UPDATE wallet_transactions SET status='confirmed',provider='Safaricom C2B Till',provider_reference=$1,confirmed_at=NOW() WHERE id=$2 AND status='pending'",[receipt,candidate.id]);
   const active=await client.query("UPDATE subscriptions AS target SET status='active',starts_at=GREATEST(NOW(),COALESCE((SELECT MAX(s.ends_at) FROM subscriptions s WHERE s.member_id=target.member_id AND s.status='active' AND s.ends_at>NOW()),NOW())),ends_at=GREATEST(NOW(),COALESCE((SELECT MAX(s.ends_at) FROM subscriptions s WHERE s.member_id=target.member_id AND s.status='active' AND s.ends_at>NOW()),NOW()))+(CASE target.plan_key WHEN 'africa_6h' THEN 6 WHEN 'africa_24h' THEN 24 WHEN 'africa_weekly' THEN 168 WHEN 'africa_vip_weekly' THEN 168 WHEN 'africa_monthly' THEN 720 WHEN 'international_6h' THEN 6 WHEN 'international_24h' THEN 24 WHEN 'international_weekly' THEN 168 WHEN 'international_vip_weekly' THEN 168 WHEN 'international_monthly' THEN 720 ELSE 0 END)*INTERVAL '1 hour' WHERE target.payment_transaction_id=$1 AND target.status='pending' RETURNING id",[candidate.id]);
   if(!active.rowCount)throw Error("Subscription activation did not update.");
  }else if(candidate.kind==="live_pass"){
   const order=await client.query("SELECT * FROM live_pass_orders WHERE transaction_id=$1 AND status='pending' FOR UPDATE",[candidate.id]);
   if(!order.rowCount){await client.query("UPDATE mpesa_c2b_receipts SET status='unmatched' WHERE receipt_number=$1",[receipt]);await client.query("COMMIT");return res.status(200).json({ResultCode:0,ResultDesc:"No pending Live/Night pass matched this payment."});}
   const pass=order.rows[0];
   await client.query("UPDATE wallet_transactions SET status='confirmed',provider='Safaricom C2B Till',provider_reference=$1,confirmed_at=NOW() WHERE id=$2 AND status='pending'",[receipt,candidate.id]);
   await client.query("INSERT INTO member_live_passes(member_id,room_type,pass_role,starts_at,ends_at,transaction_id) VALUES($1,$2,$3,NOW(),NOW()+($4::int*INTERVAL '1 second'),$5)",[pass.member_id,pass.room_type,pass.pass_role,pass.duration_seconds,candidate.id]);
   await client.query("UPDATE live_pass_orders SET status='active' WHERE id=$1 AND status='pending'",[pass.id]);
  }else{
   await client.query("UPDATE mpesa_c2b_receipts SET status='unmatched' WHERE receipt_number=$1",[receipt]);await client.query("COMMIT");return res.status(200).json({ResultCode:0,ResultDesc:"Payment type requires reconciliation."});
  }
  await client.query("UPDATE mpesa_c2b_receipts SET transaction_id=$1,status='confirmed',matched_at=NOW() WHERE receipt_number=$2",[candidate.id,receipt]);
  await client.query("INSERT INTO security_notifications(member_id,event_type,details) VALUES($1,'payment.c2b.confirmed',$2)",[candidate.member_id,JSON.stringify({transactionId:candidate.id,receipt,amountKes:amount})]);
  await client.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES(NULL,'payment.mpesa.c2b.confirmed',$1,$2)",[String(candidate.id),JSON.stringify({receipt,amountKes:amount,shortcode})]);
  await client.query("COMMIT");
  return res.status(200).json({ResultCode:0,ResultDesc:"Payment confirmed and account updated."});
 }catch(e){await client.query("ROLLBACK").catch(()=>{});console.error("C2B confirmation processing failed",e.message);return res.status(500).json({ResultCode:1,ResultDesc:"Temporary processing failure; please retry."});}
 finally{client.release();}
});
app.post("/api/admin/payments/register-c2b",requireAuth,requireAdmin,requireAdminRoles("owner"),async(req,res)=>{
 if(String(process.env.MPESA_ENVIRONMENT||"").toLowerCase()!=="production"||!process.env.MPESA_SHORTCODE||!process.env.MPESA_CONSUMER_KEY||!process.env.MPESA_CONSUMER_SECRET||!process.env.PAYMENT_WEBHOOK_SECRET)return res.status(503).json({error:"Daraja production approval, shortcode, production credentials and the payment webhook secret are required before registering protected C2B URLs."});
 try{
  const {token,base}=await mpesaAccessToken();
  const response=await fetch(base+"/mpesa/c2b/v2/registerurl",{method:"POST",headers:{Authorization:"Bearer "+token,"Content-Type":"application/json"},body:JSON.stringify({ShortCode:String(process.env.MPESA_STORE_NUMBER),ResponseType:"Completed",ConfirmationURL:API_ORIGIN+"/api/webhooks/c2b/confirm/"+encodeURIComponent(process.env.PAYMENT_WEBHOOK_SECRET),ValidationURL:API_ORIGIN+"/api/webhooks/c2b/validate/"+encodeURIComponent(process.env.PAYMENT_WEBHOOK_SECRET)})});
  const data=await response.json().catch(()=>({}));
  if(!response.ok||String(data.ResponseCode)!=="0")return res.status(502).json({error:"Safaricom did not confirm C2B URL registration.",providerResponse:data});
  await audit(req.member.id,"payment.mpesa.c2b.urls_registered",String(process.env.MPESA_SHORTCODE),{confirmationUrl:API_ORIGIN+"/api/webhooks/c2b/confirm/[protected]"});
  return res.json({registered:true,message:"Safaricom accepted C2B callback URL registration.",responseCode:data.ResponseCode});
 }catch(e){console.error("C2B URL registration failed",e.message);return res.status(502).json({error:"Could not register C2B URLs with Safaricom."});}
});
app.post("/api/webhooks/mpesa/stk",async(req,res)=>{
 const callback=req.body?.Body?.stkCallback;
 if(!callback?.CheckoutRequestID)return res.status(400).json({error:"Invalid Safaricom callback."});
 try{
  const tx=await pool.query("SELECT * FROM wallet_transactions WHERE mpesa_checkout_request_id=$1",[String(callback.CheckoutRequestID)]);
  if(!tx.rowCount)return res.status(200).json({ResultCode:0,ResultDesc:"Unknown or already processed checkout."});
  if(Number(callback.ResultCode)!==0){
   const client=await pool.connect();
   try{
    await client.query("BEGIN");
    const locked=await client.query("SELECT status FROM wallet_transactions WHERE id=$1 FOR UPDATE",[tx.rows[0].id]);
    if(locked.rowCount&&locked.rows[0].status==="pending"){
     await client.query("UPDATE wallet_transactions SET status='failed' WHERE id=$1 AND status='pending'",[tx.rows[0].id]);
     await client.query("UPDATE subscriptions SET status='failed' WHERE payment_transaction_id=$1 AND status='pending'",[tx.rows[0].id]);
     await client.query("UPDATE live_pass_orders SET status='failed' WHERE transaction_id=$1 AND status='pending'",[tx.rows[0].id]);
     await client.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES(NULL,'payment.mpesa.stk.failed',$1,$2)",[String(tx.rows[0].id),JSON.stringify({checkoutRequestId:callback.CheckoutRequestID,resultCode:Number(callback.ResultCode)})]);
    }
    await client.query("COMMIT");
   }catch(e){await client.query("ROLLBACK");throw e;}finally{client.release();}
   return res.status(200).json({ResultCode:0,ResultDesc:"Payment not completed."});
  }
  if(!isMatchingMpesaStkSuccess({callback,transaction:tx.rows[0]}))return res.status(400).json({error:"Safaricom callback does not match the original checkout, phone number, amount and receipt."});
  const metadata=callback.CallbackMetadata?.Item||[];
  const item=name=>metadata.find(x=>x.Name===name)?.Value;
  const amount=Number(item("Amount")),receipt=String(item("MpesaReceiptNumber")||"").trim().toUpperCase();
  const {token,base}=await mpesaAccessToken(),timestamp=mpesaTimestamp(),shortcode=String(process.env.MPESA_STORE_NUMBER||"").trim(),passkey=process.env.MPESA_PASSKEY;
  const password=Buffer.from(shortcode+passkey+timestamp).toString("base64");
  const query=await fetch(base+"/mpesa/stkpushquery/v1/query",{method:"POST",headers:{Authorization:"Bearer "+token,"Content-Type":"application/json"},body:JSON.stringify({BusinessShortCode:String(process.env.MPESA_STORE_NUMBER||"").trim(),Password:password,Timestamp:timestamp,CheckoutRequestID:String(callback.CheckoutRequestID)})});
  const verified=await query.json().catch(()=>({}));
  if(!query.ok||!isMatchingMpesaStkQuery({response:verified,checkoutRequestId:callback.CheckoutRequestID}))throw Error("Safaricom transaction status query did not confirm this exact checkout.");
  const client=await pool.connect();
  try{
   await client.query("BEGIN");
   const locked=await client.query("SELECT * FROM wallet_transactions WHERE id=$1 FOR UPDATE",[tx.rows[0].id]);
   if(locked.rows[0].status==="confirmed"){await client.query("COMMIT");return res.status(200).json({ResultCode:0,ResultDesc:"Already confirmed."});}
   if(locked.rows[0].status!=="pending"){await client.query("ROLLBACK");return res.status(200).json({ResultCode:0,ResultDesc:"Payment is no longer pending."});}

   if(locked.rows[0].kind==="deposit"){
    await client.query("INSERT INTO wallet_accounts(member_id,balance_kes) VALUES($1,$2) ON CONFLICT(member_id) DO UPDATE SET balance_kes=wallet_accounts.balance_kes+EXCLUDED.balance_kes,updated_at=NOW()",[locked.rows[0].member_id,Number(locked.rows[0].amount_kes)]);
    await client.query("UPDATE wallet_transactions SET status='confirmed',provider='Safaricom Daraja STK Push',provider_reference=$1,confirmed_at=NOW() WHERE id=$2 AND status='pending'",[receipt,tx.rows[0].id]);
    await client.query("INSERT INTO security_notifications(member_id,event_type,details) VALUES($1,'wallet.deposit.confirmed',$2)",[locked.rows[0].member_id,JSON.stringify({transactionId:tx.rows[0].id,receipt,amountKes:amount,provider:"Safaricom Daraja STK Push"})]);
    await client.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES(NULL,'wallet.deposit.mpesa.confirmed',$1,$2)",[String(tx.rows[0].id),JSON.stringify({receipt,amountKes:amount,checkoutRequestId:callback.CheckoutRequestID})]);
    await client.query("COMMIT");
    return res.status(200).json({ResultCode:0,ResultDesc:"Payment confirmed and wallet credited."});
   }
   const liveOrder=await client.query("SELECT * FROM live_pass_orders WHERE transaction_id=$1 AND status='pending' FOR UPDATE",[tx.rows[0].id]);
   if(liveOrder.rowCount){
    const pass=liveOrder.rows[0];
    await client.query("UPDATE wallet_transactions SET status='confirmed',provider='Safaricom Daraja STK Push',provider_reference=$1,confirmed_at=NOW() WHERE id=$2",[receipt,tx.rows[0].id]);
    const activatedPass=await client.query("INSERT INTO member_live_passes(member_id,room_type,pass_role,starts_at,ends_at,transaction_id) VALUES($1,$2,$3,NOW(),NOW()+($4::int*INTERVAL '1 second'),$5) RETURNING id,room_type,pass_role,starts_at,ends_at",[pass.member_id,pass.room_type,pass.pass_role,pass.duration_seconds,tx.rows[0].id]);
    await client.query("UPDATE live_pass_orders SET status='active' WHERE id=$1 AND status='pending'",[pass.id]);
    await client.query("INSERT INTO security_notifications(member_id,event_type,details) VALUES($1,'payment.live_pass.confirmed',$2)",[pass.member_id,JSON.stringify({roomType:pass.room_type,role:pass.pass_role,packageKey:pass.package_key,receipt})]);
    await client.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES(NULL,'payment.mpesa.live_pass.confirmed',$1,$2)",[String(tx.rows[0].id),JSON.stringify({receipt,amountKes:amount,checkoutRequestId:callback.CheckoutRequestID})]);
    await client.query("COMMIT");
    return res.status(200).json({ResultCode:0,ResultDesc:"Payment confirmed and Live/Night pass activated."});
   }
   const sub=await client.query("SELECT id,member_id,plan_key FROM subscriptions WHERE payment_transaction_id=$1 AND status='pending' FOR UPDATE",[tx.rows[0].id]);
   if(!sub.rowCount){await client.query("ROLLBACK");return res.status(200).json({ResultCode:0,ResultDesc:"No pending subscription or Live/Night pass found."});}
   await client.query("UPDATE wallet_transactions SET status='confirmed',provider='Safaricom Daraja STK Push',provider_reference=$1,confirmed_at=NOW() WHERE id=$2",[receipt,tx.rows[0].id]);
   const activated=await client.query("UPDATE subscriptions AS target SET status='active',starts_at=GREATEST(NOW(),COALESCE((SELECT MAX(s.ends_at) FROM subscriptions s WHERE s.member_id=target.member_id AND s.status='active' AND s.ends_at>NOW()),NOW())),ends_at=GREATEST(NOW(),COALESCE((SELECT MAX(s.ends_at) FROM subscriptions s WHERE s.member_id=target.member_id AND s.status='active' AND s.ends_at>NOW()),NOW()))+(CASE target.plan_key WHEN 'africa_6h' THEN 6 WHEN 'africa_24h' THEN 24 WHEN 'africa_weekly' THEN 168 WHEN 'africa_vip_weekly' THEN 168 WHEN 'africa_monthly' THEN 720 WHEN 'international_6h' THEN 6 WHEN 'international_24h' THEN 24 WHEN 'international_weekly' THEN 168 WHEN 'international_vip_weekly' THEN 168 WHEN 'international_monthly' THEN 720 ELSE 0 END)*INTERVAL '1 hour' WHERE target.payment_transaction_id=$1 AND target.status='pending' RETURNING id",[tx.rows[0].id]);
   if(!activated.rowCount){await client.query("ROLLBACK");return res.status(200).json({ResultCode:0,ResultDesc:"Subscription activation was not applicable."});}
   await client.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES(NULL,'payment.mpesa.stk.confirmed',$1,$2)",[String(tx.rows[0].id),JSON.stringify({receipt,amountKes:amount,checkoutRequestId:callback.CheckoutRequestID})]);
   await client.query("INSERT INTO security_notifications(member_id,event_type,details) VALUES($1,'subscription.activated',$2)",[sub.rows[0].member_id,JSON.stringify({planKey:sub.rows[0].plan_key,receipt})]);
   await client.query("COMMIT");
  }catch(e){await client.query("ROLLBACK");throw e;}finally{client.release();}
  return res.status(200).json({ResultCode:0,ResultDesc:"Payment confirmed and subscription activated."});
 }catch(e){console.error("Safaricom STK callback processing failed",e.message);return res.status(500).json({error:"Could not verify the Safaricom payment yet."});}
});
const LIVE_PASS_RULES={
 live_creator_50m:{room:"live",role:"creator",seconds:3000,price:169},live_creator_90m:{room:"live",role:"creator",seconds:5400,price:349},
 live_creator_2h:{room:"live",role:"creator",seconds:7200,price:579},live_creator_3h:{room:"live",role:"creator",seconds:10800,price:739},
 live_creator_5h:{room:"live",role:"creator",seconds:18000,price:969},live_creator_12h:{room:"live",role:"creator",seconds:43200,price:1519},
 live_creator_24h:{room:"live",role:"creator",seconds:86400,price:3129},live_viewer_45m:{room:"live",role:"viewer",seconds:2700,price:149},
 live_viewer_1h:{room:"live",role:"viewer",seconds:3600,price:337},live_viewer_115m:{room:"live",role:"viewer",seconds:6900,price:549},
 live_viewer_3h:{room:"live",role:"viewer",seconds:10800,price:719},live_viewer_24h:{room:"live",role:"viewer",seconds:86400,price:3029},
 night_creator_1h:{room:"night",role:"creator",seconds:3600,price:200},night_creator_2h:{room:"night",role:"creator",seconds:7200,price:450},
 night_creator_full:{room:"night",role:"creator",seconds:14400,price:800},night_viewer_50m:{room:"night",role:"viewer",seconds:3000,price:150},
 night_viewer_3h:{room:"night",role:"viewer",seconds:10800,price:400},night_viewer_full:{room:"night",role:"viewer",seconds:14400,price:700}
};
app.post("/api/live/passes/intent",requireAuth,requireMemberVerified,async(req,res)=>{
 const key=String(req.body?.packageKey||""),region=String(req.body?.region||"africa").toLowerCase(),rule=LIVE_PASS_RULES[key];
 const paymentMethod=String(req.body?.paymentMethod||"till");
 const payment={till:{provider:"mpesa_till",destination:"1951587"},pochi:{provider:"mpesa_pochi",destination:"0743188689"}}[paymentMethod];
 if(!rule||!["africa","international"].includes(region))return res.status(400).json({error:"Choose a valid Live or Night Session pass and region."});
 if(!payment)return res.status(400).json({error:"Choose M-Pesa Buy Goods Till or Pochi la Biashara."});
 let durationSeconds=rule.seconds;
 if(rule.room==="night"){
   const parts=new Intl.DateTimeFormat("en-GB",{timeZone:"Africa/Nairobi",hour:"2-digit",minute:"2-digit",hourCycle:"h23"}).formatToParts(new Date());
   const clock=Object.fromEntries(parts.map(p=>[p.type,p.value]));
   const minutes=Number(clock.hour)*60+Number(clock.minute);
   if(!(minutes>=23*60+55||minutes<3*60+55))return res.status(400).json({error:"Night Session purchases are available only before the 03:55 East Africa Time session close."});
   const secondsUntilClose=minutes>=23*60+55?((24*60+3*60+55)-minutes)*60:((3*60+55)-minutes)*60;
   durationSeconds=Math.min(rule.seconds,secondsUntilClose);
 }
 const price=rule.price+(region==="international"&&rule.room==="night"?150:0),client=await pool.connect();
 try{
  await client.query("BEGIN");
  await client.query("SELECT id FROM members WHERE id=$1 FOR UPDATE",[req.member.id]);
  const recent=await client.query("SELECT id FROM wallet_transactions WHERE member_id=$1 AND kind='live_pass' AND created_at>NOW()-INTERVAL '20 minutes' ORDER BY created_at DESC LIMIT 1",[req.member.id]);
  if(recent.rowCount){await client.query("ROLLBACK");return res.status(429).json({error:"Please wait 20 minutes between Live/Night pass purchase attempts."});}
  const tx=await client.query("INSERT INTO wallet_transactions(member_id,kind,amount_kes,status,provider,description,metadata) VALUES($1,'live_pass',$2,'pending',$3,$4,$5) RETURNING id,amount_kes,status,created_at,provider",[req.member.id,price,payment.provider,"Live pass: "+key,JSON.stringify({packageKey:key,region,paymentMethod,destination:payment.destination,referencePrefix:"PATA-"})]);
  await client.query("INSERT INTO live_pass_orders(member_id,room_type,pass_role,package_key,duration_seconds,amount_kes,transaction_id) VALUES($1,$2,$3,$4,$5,$6,$7)",[req.member.id,rule.room,rule.role,key,durationSeconds,price,tx.rows[0].id]);
  await audit(req.member.id,"live.pass.intent.created",String(tx.rows[0].id),{packageKey:key,region,amountKes:price});
  await client.query("COMMIT");
  res.status(201).json({transaction:tx.rows[0],payment:{method:paymentMethod,provider:payment.provider,destination:payment.destination,reference:"PATA-"+tx.rows[0].id},package:{packageKey:key,roomType:rule.room,role:rule.role,durationSeconds,priceKes:price},message:"Pass payment intent created. Pay using the selected M-Pesa channel; access remains locked until finance independently confirms the receipt."});
 }catch(e){await client.query("ROLLBACK").catch(()=>{});console.error("live pass intent failed",e.message);res.status(500).json({error:"Could not create Live/Night pass payment intent."})}
 finally{client.release()}
});
app.get("/api/live/passes",requireAuth,requireMemberVerified,async(req,res)=>{
 try{const r=await pool.query("SELECT room_type,pass_role,starts_at,ends_at FROM member_live_passes WHERE member_id=$1 AND ends_at>NOW() ORDER BY ends_at",[req.member.id]);res.json({passes:r.rows})}
 catch(e){res.status(500).json({error:"Could not load Live/Night passes."})}
});
// LiveKit-backed broadcast room lifecycle. No media token is issued unless the provider is configured.
app.get("/api/live/rooms",requireAuth,requireMemberVerified,async(_req,res)=>{
 try{
  await pool.query("UPDATE live_sessions s SET status='ended',ends_at=NOW() WHERE s.status='live' AND NOT EXISTS(SELECT 1 FROM member_live_passes p WHERE p.member_id=s.creator_id AND p.room_type=s.room_type AND p.pass_role='creator' AND p.ends_at>NOW())");
  const r=await pool.query("SELECT s.id,s.creator_id,s.room_type,s.status,s.created_at,COALESCE(NULLIF(p.display_name,''),'Creator') AS creator_name FROM live_sessions s LEFT JOIN member_profiles p ON p.member_id=s.creator_id WHERE s.status='live' AND (s.room_type='live' OR (NOW() AT TIME ZONE 'Africa/Nairobi')::time >= TIME '23:55' OR (NOW() AT TIME ZONE 'Africa/Nairobi')::time < TIME '03:55') ORDER BY s.created_at DESC LIMIT 50");
  res.json({rooms:r.rows,mediaConfigured:!!(process.env.LIVEKIT_URL&&process.env.LIVEKIT_API_KEY&&process.env.LIVEKIT_API_SECRET)});
 }catch(e){console.error("live rooms list failed",e.message);res.status(500).json({error:"Could not load live rooms."})}
});
app.post("/api/live/rooms",requireAuth,requireMemberVerified,async(req,res)=>{
 const roomType=String(req.body?.roomType||"live");
 if(!["live","night"].includes(roomType))return res.status(400).json({error:"Choose Live Streaming or Night Session."});
 if(!process.env.LIVEKIT_URL||!process.env.LIVEKIT_API_KEY||!process.env.LIVEKIT_API_SECRET)return res.status(503).json({error:"Live broadcast media is not configured yet. Creator rooms cannot start until the LiveKit provider credentials are securely added."});
 if(roomType==="night"){
  const parts=new Intl.DateTimeFormat("en-GB",{timeZone:"Africa/Nairobi",hour:"2-digit",minute:"2-digit",hourCycle:"h23"}).formatToParts(new Date());
  const c=Object.fromEntries(parts.map(p=>[p.type,p.value])),m=Number(c.hour)*60+Number(c.minute);
  if(!(m>=1435||m<235))return res.status(403).json({error:"Night Session is available only from 23:55 to 03:55 East Africa Time."});
 }
 const client=await pool.connect();
 try{
  await client.query("BEGIN");
  const verified=await client.query("SELECT 1 FROM verification_requests WHERE member_id=$1 AND status='approved' AND (review_method='manual' OR (face_match_passed=TRUE AND liveness_passed=TRUE)) ORDER BY reviewed_at DESC NULLS LAST LIMIT 1",[req.member.id]);
  if(!verified.rowCount){await client.query("ROLLBACK");return res.status(403).json({error:"An approved camera verification review is required before broadcasting."})}
  const pass=await client.query("SELECT id FROM member_live_passes WHERE member_id=$1 AND room_type=$2 AND pass_role='creator' AND ends_at>NOW() ORDER BY ends_at DESC LIMIT 1 FOR UPDATE",[req.member.id,roomType]);
  if(!pass.rowCount){await client.query("ROLLBACK");return res.status(403).json({error:"An active creator pass for this room is required before broadcasting."})}
  const existing=await client.query("SELECT id FROM live_sessions WHERE creator_id=$1 AND status='live' FOR UPDATE",[req.member.id]);
  if(existing.rowCount){await client.query("ROLLBACK");return res.status(409).json({error:"You already have a live room. End it before starting another."})}
  const created=await client.query("INSERT INTO live_sessions(creator_id,room_type,status,starts_at) VALUES($1,$2,'live',NOW()) RETURNING id,room_type,status,starts_at",[req.member.id,roomType]);
  await audit(req.member.id,"live.room.started",created.rows[0].id,{roomType});
  await client.query("COMMIT");res.status(201).json({room:created.rows[0],message:"Live room created. Connect your camera in the broadcast panel."});
 }catch(e){await client.query("ROLLBACK").catch(()=>{});console.error("live room create failed",e.message);res.status(500).json({error:"Could not start the live room."})}
 finally{client.release()}
});

app.get("/api/live/members/search",requireAuth,requireMemberVerified,async(req,res)=>{
  const q=String(req.query.q||"").trim().slice(0,80);
  if(q.length<2)return res.json({members:[]});
  try{
   const found=await pool.query(`
    SELECT p.member_id AS id,p.display_name,p.city,p.region,p.country
    FROM member_profiles p JOIN members m ON m.id=p.member_id
    JOIN LATERAL (SELECT vr.id,vr.status,vr.face_match_passed,vr.liveness_passed,vr.selfie_storage_key
      FROM verification_requests vr WHERE vr.member_id=p.member_id ORDER BY vr.created_at DESC,vr.id DESC LIMIT 1) verified ON TRUE
    WHERE p.member_id<>$1 AND m.status='active' AND m.age_confirmed=TRUE
      AND p.display_name<>'' AND p.age>=18 AND p.public_consent=TRUE AND p.rules_consent=TRUE
      AND verified.status='approved' AND verified.face_match_passed=TRUE AND verified.liveness_passed=TRUE
      AND (SELECT COUNT(*) FROM member_profile_photos ph WHERE ph.member_id=p.member_id)=5
      AND EXISTS(SELECT 1 FROM verification_selfies vs WHERE vs.member_id=p.member_id AND verified.selfie_storage_key='db-selfie:'||vs.id::text)
      AND (p.display_name ILIKE $2 OR p.city ILIKE $2 OR p.region ILIKE $2 OR p.country ILIKE $2)
      AND NOT EXISTS(SELECT 1 FROM member_blocks bl WHERE (bl.blocker_id=$1 AND bl.blocked_id=p.member_id) OR (bl.blocker_id=p.member_id AND bl.blocked_id=$1))
    ORDER BY CASE WHEN p.display_name ILIKE $2 THEN 0 ELSE 1 END,p.display_name LIMIT 12
   `,[req.member.id,"%"+q+"%"]);
   res.json({members:found.rows});
  }catch(e){console.error("live member search failed",e.message);res.status(500).json({error:"Could not search members."})}
 });
app.get("/api/live/invites/me",requireAuth,requireMemberVerified,async(req,res)=>{
 try{
  const rows=await pool.query("SELECT i.id AS invite_id,i.live_session_id AS room_id,s.room_type,COALESCE(NULLIF(p.display_name,''),'Creator') AS creator_name,i.invited_at FROM live_stage_invites i JOIN live_sessions s ON s.id=i.live_session_id JOIN member_profiles p ON p.member_id=i.creator_id WHERE i.member_id=$1 AND i.status='invited' AND s.status='live' ORDER BY i.invited_at DESC LIMIT 20",[req.member.id]);
  res.json({invites:rows.rows});
 }catch(e){console.error("my live invites failed",e.message);res.status(500).json({error:"Could not load stage invitations."})}
});
app.get("/api/live/rooms/:id/stage",requireAuth,requireMemberVerified,async(req,res)=>{
 try{
  const room=await pool.query("SELECT id,creator_id,status FROM live_sessions WHERE id=$1 AND status='live'",[req.params.id]);
  if(!room.rowCount)return res.status(404).json({error:"This live room has ended."});
  const isHost=room.rows[0].creator_id===req.member.id;
  const rows=await pool.query("SELECT i.id,i.member_id,i.status,COALESCE(NULLIF(p.display_name,''),'Member') AS display_name FROM live_stage_invites i JOIN member_profiles p ON p.member_id=i.member_id WHERE i.live_session_id=$1 AND (i.status='accepted' OR i.status='invited' AND (i.member_id=$2 OR $3)) ORDER BY i.invited_at",[req.params.id,req.member.id,isHost]);
  let audioByIdentity=new Map();
  if(process.env.LIVEKIT_URL&&process.env.LIVEKIT_API_KEY&&process.env.LIVEKIT_API_SECRET){
   try{
    const roomService=new RoomServiceClient(liveKitHttpUrl(process.env.LIVEKIT_URL),process.env.LIVEKIT_API_KEY,process.env.LIVEKIT_API_SECRET);
    const participants=await roomService.listParticipants("pata-"+req.params.id);
    for(const participant of participants){
     const audioTracks=(participant.tracks||[]).filter(track=>track.type===0);
     audioByIdentity.set(participant.identity,{audioAvailable:audioTracks.length>0,audioMuted:audioTracks.length>0&&audioTracks.every(track=>track.muted)});
    }
   }catch(error){console.error("live stage audio state unavailable",error.message)}
  }
  const guests=rows.rows.map(guest=>({...guest,...(guest.status==="accepted"?(audioByIdentity.get(guest.member_id)||{audioAvailable:false,audioMuted:false}):{audioAvailable:false,audioMuted:false})}));
  res.json({isHost,limit:5,guests});
 }catch(e){console.error("live stage fetch failed",e.message);res.status(500).json({error:"Could not load the conference stage."})}
});
app.post("/api/live/rooms/:id/invites",requireAuth,requireMemberVerified,async(req,res)=>{
 const memberId=String(req.body?.memberId||"");
 if(!/^[0-9a-f-]{36}$/i.test(memberId)||memberId===req.member.id)return res.status(400).json({error:"Choose a valid member to invite."});
 const client=await pool.connect();
 try{
  await client.query("BEGIN");
  const room=await client.query("SELECT id,creator_id,status FROM live_sessions WHERE id=$1 FOR UPDATE",[req.params.id]);
  if(!room.rowCount||room.rows[0].status!=="live"||room.rows[0].creator_id!==req.member.id){await client.query("ROLLBACK");return res.status(403).json({error:"Only the room creator can invite guests."})}
  const count=await client.query("SELECT COUNT(*)::int AS n FROM live_stage_invites WHERE live_session_id=$1 AND status='accepted'",[req.params.id]);
  const prior=await client.query("SELECT id,status FROM live_stage_invites WHERE live_session_id=$1 AND member_id=$2 FOR UPDATE",[req.params.id,memberId]);
  if(prior.rowCount&&prior.rows[0].status==="accepted"){await client.query("ROLLBACK");return res.status(409).json({error:"This member is already on stage."})}
  if(count.rows[0].n>=5){await client.query("ROLLBACK");return res.status(409).json({error:"The stage is full. A creator plus five guests is the maximum."})}
  const target=await client.query("SELECT 1 FROM members WHERE id=$1 AND status='active'",[memberId]);
  if(!target.rowCount){await client.query("ROLLBACK");return res.status(404).json({error:"Member not found or inactive."})}
  const invite=await client.query("INSERT INTO live_stage_invites(live_session_id,creator_id,member_id,status,invited_at,responded_at) VALUES($1,$2,$3,'invited',NOW(),NULL) ON CONFLICT(live_session_id,member_id) DO UPDATE SET status='invited',invited_at=NOW(),responded_at=NULL RETURNING id,status",[req.params.id,req.member.id,memberId]);
  await client.query("COMMIT");res.status(201).json({invite:invite.rows[0],message:"Stage invitation sent."});
 }catch(e){await client.query("ROLLBACK").catch(()=>{});console.error("live stage invite failed",e.message);res.status(500).json({error:"Could not send the stage invitation."})}finally{client.release()}
});
app.post("/api/live/rooms/:id/invites/:inviteId/respond",requireAuth,requireMemberVerified,async(req,res)=>{
 const decision=String(req.body?.decision||"");
 if(!["accept","decline"].includes(decision))return res.status(400).json({error:"Choose accept or decline."});
 const client=await pool.connect();
 try{
  await client.query("BEGIN");
  const invite=await client.query("SELECT i.id,i.member_id,i.status,s.room_type,s.status AS room_status FROM live_stage_invites i JOIN live_sessions s ON s.id=i.live_session_id WHERE i.id=$1 AND i.live_session_id=$2 FOR UPDATE OF i,s",[req.params.inviteId,req.params.id]);
  if(!invite.rowCount||invite.rows[0].member_id!==req.member.id||invite.rows[0].status!=="invited"||invite.rows[0].room_status!=="live"){await client.query("ROLLBACK");return res.status(404).json({error:"This invitation is no longer available."})}
  if(decision==="accept"){
   const roomType=invite.rows[0].room_type;
   if(roomType==="night"){
    const parts=new Intl.DateTimeFormat("en-GB",{timeZone:"Africa/Nairobi",hour:"2-digit",minute:"2-digit",hourCycle:"h23"}).formatToParts(new Date()),clock=Object.fromEntries(parts.map(p=>[p.type,p.value])),mins=Number(clock.hour)*60+Number(clock.minute);
    if(!(mins>=1435||mins<235)){await client.query("ROLLBACK");return res.status(403).json({error:"Night Session is available only from 23:55 to 03:55 EAT."})}
   }
   const pass=await client.query("SELECT 1 FROM member_live_passes WHERE member_id=$1 AND room_type=$2 AND pass_role='viewer' AND ends_at>NOW() LIMIT 1",[req.member.id,roomType]);
   if(!pass.rowCount){await client.query("ROLLBACK");return res.status(403).json({error:"An active viewer pass for this room is required to join the stage."})}
   await client.query("SELECT id FROM live_sessions WHERE id=$1 FOR UPDATE",[req.params.id]);
  const count=await client.query("SELECT COUNT(*)::int AS n FROM live_stage_invites WHERE live_session_id=$1 AND status='accepted'",[req.params.id]);
   if(count.rows[0].n>=5){await client.query("ROLLBACK");return res.status(409).json({error:"The five guest seats are already full."})}
  }
  const updated=await client.query("UPDATE live_stage_invites SET status=$2,responded_at=NOW() WHERE id=$1 RETURNING status",[req.params.inviteId,decision==="accept"?"accepted":"declined"]);
  await client.query("COMMIT");res.json({status:updated.rows[0].status,message:decision==="accept"?"You joined the stage.":"Invitation declined."});
 }catch(e){await client.query("ROLLBACK").catch(()=>{});console.error("live stage response failed",e.message);res.status(500).json({error:"Could not respond to the invitation."})}finally{client.release()}
});
app.post("/api/live/rooms/:id/stage/:memberId/mute",requireAuth,requireMemberVerified,async(req,res)=>{
 const muted=req.body?.muted;
 if(typeof muted!=="boolean")return res.status(400).json({error:"Choose whether the microphone should be muted."});
 if(!/^[0-9a-f-]{36}$/i.test(String(req.params.memberId||"")))return res.status(400).json({error:"Invalid stage member."});
 if(!process.env.LIVEKIT_URL||!process.env.LIVEKIT_API_KEY||!process.env.LIVEKIT_API_SECRET)return res.status(503).json({error:"LiveKit moderation is not configured."});
 try{
  const room=await pool.query("SELECT creator_id,status FROM live_sessions WHERE id=$1",[req.params.id]);
  if(!room.rowCount||room.rows[0].status!=="live"||room.rows[0].creator_id!==req.member.id)return res.status(403).json({error:"Only the live room creator can mute stage guests."});
  const stage=await pool.query("SELECT 1 FROM live_stage_invites WHERE live_session_id=$1 AND member_id=$2 AND status='accepted'",[req.params.id,req.params.memberId]);
  if(!stage.rowCount)return res.status(404).json({error:"That member is not an accepted stage guest."});
  const roomName="pata-"+req.params.id,roomService=new RoomServiceClient(liveKitHttpUrl(process.env.LIVEKIT_URL),process.env.LIVEKIT_API_KEY,process.env.LIVEKIT_API_SECRET);
  const participant=await roomService.getParticipant(roomName,req.params.memberId);
  const audioTracks=(participant.tracks||[]).filter(track=>track.type===0);
  if(!audioTracks.length)return res.status(409).json({error:"This guest has not connected a microphone track yet."});
  for(const track of audioTracks){
   if(Boolean(track.muted)!==muted)await roomService.mutePublishedTrack(roomName,req.params.memberId,track.sid,muted);
  }
  await audit(req.member.id,muted?"live.stage.member_muted":"live.stage.member_unmuted",req.params.id,{memberId:req.params.memberId,trackCount:audioTracks.length});
  res.json({muted,tracks:audioTracks.length,message:muted?"Guest microphone muted by the host.":"Guest microphone unmuted by the host."});
 }catch(error){
  const detail=String(error.message||"");
  if(/remote unmute|unmute.*disabled|not allowed.*unmute/i.test(detail))return res.status(409).json({error:"LiveKit currently blocks remote unmuting. Enable remote unmute in the LiveKit project settings before using Unmute."});
  console.error("live stage mute failed",detail);
  res.status(500).json({error:"Could not change this guest's microphone state."});
 }
});

app.post("/api/live/rooms/:id/stage/:memberId/remove",requireAuth,requireMemberVerified,async(req,res)=>{
 if(!/^[0-9a-f-]{36}$/i.test(String(req.params.memberId||"")))return res.status(400).json({error:"Invalid stage member."});
 try{
  const room=await pool.query("SELECT creator_id,status FROM live_sessions WHERE id=$1",[req.params.id]);
  if(!room.rowCount||room.rows[0].status!=="live"||room.rows[0].creator_id!==req.member.id)return res.status(403).json({error:"Only the creator can remove stage participants."});
  const removed=await pool.query("UPDATE live_stage_invites SET status='removed',responded_at=NOW() WHERE live_session_id=$1 AND member_id=$2 AND status='accepted' RETURNING member_id",[req.params.id,req.params.memberId]);
  if(!removed.rowCount)return res.status(404).json({error:"That member is not on the stage."});
  if(process.env.LIVEKIT_URL&&process.env.LIVEKIT_API_KEY&&process.env.LIVEKIT_API_SECRET){
   const roomService=new RoomServiceClient(liveKitHttpUrl(process.env.LIVEKIT_URL),process.env.LIVEKIT_API_KEY,process.env.LIVEKIT_API_SECRET);
   await roomService.removeParticipant("pata-"+req.params.id,req.params.memberId).catch(e=>{if(!/not found|participant/i.test(e.message))throw e;});
  }
  await audit(req.member.id,"live.stage.member_removed",req.params.id,{memberId:req.params.memberId});
  res.json({removed:true,message:"Participant removed from the stage."});
 }catch(e){console.error("live stage remove failed",e.message);res.status(500).json({error:"Could not remove that participant from the stage."})}
});

app.get("/api/live/rooms/:id/voice-notes",requireAuth,requireMemberVerified,async(req,res)=>{const roomId=String(req.params.id||"");if(!/^[0-9a-f-]{36}$/i.test(roomId))return res.status(400).json({error:"Invalid live room."});try{const access=await pool.query("SELECT (creator_id=$2 OR EXISTS(SELECT 1 FROM live_stage_invites WHERE live_session_id=$1 AND member_id=$2 AND status='accepted')) AS allowed FROM live_sessions WHERE id=$1",[roomId,req.member.id]);if(!access.rowCount||!access.rows[0].allowed)return res.status(403).json({error:"Only the creator and accepted stage guests can access these voice clips."});const r=await pool.query("SELECT id,sender_id,duration_ms,created_at FROM live_stage_voice_notes WHERE live_session_id=$1 ORDER BY created_at DESC LIMIT 30",[roomId]);res.set("Cache-Control","private, no-store");res.json({voiceNotes:r.rows.reverse()})}catch(e){res.status(500).json({error:"Could not load stage voice clips."})}});
app.post("/api/live/rooms/:id/voice-notes",requireAuth,requireMemberVerified,express.raw({type:["audio/webm","audio/mp4","audio/ogg"],limit:"5mb"}),async(req,res)=>{const roomId=String(req.params.id||""),duration=Number(req.get("X-Audio-Duration-Ms")||0),ct=String(req.get("content-type")||"").split(";")[0].toLowerCase();if(!/^[0-9a-f-]{36}$/i.test(roomId)||!Buffer.isBuffer(req.body)||!req.body.length||req.body.length>5*1024*1024||!["audio/webm","audio/mp4","audio/ogg"].includes(ct)||!Number.isInteger(duration)||duration<1000||duration>45000)return res.status(400).json({error:"Record a supported 1–45 second stage voice clip under 5 MB."});try{const access=await pool.query("SELECT (creator_id=$2 OR EXISTS(SELECT 1 FROM live_stage_invites WHERE live_session_id=$1 AND member_id=$2 AND status='accepted')) AS allowed FROM live_sessions WHERE id=$1 AND status='live'",[roomId,req.member.id]);if(!access.rowCount||!access.rows[0].allowed)return res.status(403).json({error:"Only the creator and accepted stage guests can share a voice clip while the room is live."});const saved=await pool.query("INSERT INTO live_stage_voice_notes(live_session_id,sender_id,content_type,audio_data,duration_ms) VALUES($1,$2,$3,$4,$5) RETURNING id,duration_ms,created_at",[roomId,req.member.id,ct,req.body,duration]);await audit(req.member.id,"live.stage.voice_clip.shared",String(saved.rows[0].id),{roomId,durationMs:duration,bytes:req.body.length,recordsOwnMicrophoneOnly:true});res.status(201).json({voiceNote:saved.rows[0],message:"Your voice clip was shared with the creator and accepted stage guests."})}catch(e){console.error("stage voice clip save failed",e.message);res.status(500).json({error:"Could not save stage voice clip."})}});
app.get("/api/live/rooms/:id/voice-notes/:noteId/audio",requireAuth,requireMemberVerified,async(req,res)=>{const roomId=String(req.params.id||""),noteId=Number(req.params.noteId);if(!/^[0-9a-f-]{36}$/i.test(roomId)||!Number.isSafeInteger(noteId)||noteId<1)return res.status(400).json({error:"Invalid stage voice clip."});try{const r=await pool.query("SELECT n.content_type,n.audio_data FROM live_stage_voice_notes n JOIN live_sessions s ON s.id=n.live_session_id WHERE n.id=$1 AND n.live_session_id=$2 AND (s.creator_id=$3 OR EXISTS(SELECT 1 FROM live_stage_invites i WHERE i.live_session_id=s.id AND i.member_id=$3 AND i.status='accepted'))",[noteId,roomId,req.member.id]);if(!r.rowCount)return res.status(404).json({error:"Stage voice clip not found or access is restricted."});res.set("Content-Type",r.rows[0].content_type).set("Cache-Control","private, no-store").set("X-Content-Type-Options","nosniff").send(r.rows[0].audio_data)}catch(e){res.status(500).json({error:"Could not load stage voice clip."})}});
app.post("/api/live/rooms/:id/token",requireAuth,requireMemberVerified,async(req,res)=>{
 const roomId=String(req.params.id||"");
 if(!/^[0-9a-f-]{36}$/i.test(roomId))return res.status(400).json({error:"Invalid live room."});
 const {LIVEKIT_URL,LIVEKIT_API_KEY,LIVEKIT_API_SECRET}=process.env;
 if(!LIVEKIT_URL||!LIVEKIT_API_KEY||!LIVEKIT_API_SECRET)return res.status(503).json({error:"Live broadcast media provider is not configured."});
 try{
  const room=await pool.query("SELECT id,creator_id,room_type,status FROM live_sessions WHERE id=$1 AND status='live'",[roomId]);
  if(!room.rowCount)return res.status(404).json({error:"This live room has ended or does not exist."});
  const r=room.rows[0],creator=r.creator_id===req.member.id;
  let stageGuest=false;
  if(!creator){
   const pass=await pool.query("SELECT 1 FROM member_live_passes WHERE member_id=$1 AND room_type=$2 AND pass_role='viewer' AND ends_at>NOW() LIMIT 1",[req.member.id,r.room_type]);
   if(!pass.rowCount)return res.status(403).json({error:"An active viewer pass is required to join this room."});
   const stage=await pool.query("SELECT 1 FROM live_stage_invites WHERE live_session_id=$1 AND member_id=$2 AND status='accepted'",[r.id,req.member.id]);
   stageGuest=!!stage.rowCount;
  }else{
   const pass=await pool.query("SELECT 1 FROM member_live_passes WHERE member_id=$1 AND room_type=$2 AND pass_role='creator' AND ends_at>NOW() LIMIT 1",[req.member.id,r.room_type]);
   if(!pass.rowCount)return res.status(403).json({error:"Your creator pass has expired."});
  }
  const token=new AccessToken(LIVEKIT_API_KEY,LIVEKIT_API_SECRET,{identity:req.member.id,ttl:"15m"});
  token.addGrant({roomJoin:true,room:"pata-"+r.id,canPublish:creator||stageGuest,canPublishData:true,canSubscribe:true});
  res.json({url:LIVEKIT_URL,token:await token.toJwt(),role:creator?"creator":stageGuest?"guest":"viewer",roomId:r.id});
 }catch(e){console.error("live room token failed",e.message);res.status(500).json({error:"Could not authorize this live room."})}
});
app.post("/api/live/rooms/:id/end",requireAuth,requireMemberVerified,async(req,res)=>{
 try{
  const ended=await pool.query("UPDATE live_sessions SET status='ended',ends_at=NOW() WHERE id=$1 AND creator_id=$2 AND status='live' RETURNING id",[req.params.id,req.member.id]);
  if(!ended.rowCount)return res.status(404).json({error:"Your active live room was not found."});
  await pool.query("UPDATE live_stage_invites SET status='removed',responded_at=NOW() WHERE live_session_id=$1 AND status IN ('invited','accepted')",[ended.rows[0].id]);
  if(process.env.LIVEKIT_URL&&process.env.LIVEKIT_API_KEY&&process.env.LIVEKIT_API_SECRET){
   const roomService=new RoomServiceClient(liveKitHttpUrl(process.env.LIVEKIT_URL),process.env.LIVEKIT_API_KEY,process.env.LIVEKIT_API_SECRET);
   await roomService.deleteRoom("pata-"+ended.rows[0].id).catch(()=>{});
  }
  await audit(req.member.id,"live.room.ended",ended.rows[0].id,{});
  res.json({ended:true,roomId:ended.rows[0].id});
 }catch(e){console.error("live room end failed",e.message);res.status(500).json({error:"Could not end the live room."})}
});

async function diditPost(path,parts,apiKey){
 const form=new FormData();
 for(const part of parts){
  if(Buffer.isBuffer(part.value))form.append(part.name,new Blob([part.value],{type:part.type||"image/jpeg"}),part.filename||"capture.jpg");
  else form.append(part.name,String(part.value));
 }
 const response=await fetch("https://verification.didit.me/v3/"+path+"/",{method:"POST",headers:{"x-api-key":apiKey},body:form,signal:AbortSignal.timeout(20000)});
 const data=await response.json().catch(()=>({}));
 if(!response.ok)throw Error(data.detail||data.message||("Didit "+path+" request failed ("+response.status+")"));
 return data;
}
app.post("/api/verification/photo-check",requireAuth,express.raw({type:["application/octet-stream"],limit:"16mb"}),async(req,res)=>{
 const packed=req.body;
 if(!Buffer.isBuffer(packed)||packed.length<12)return res.status(400).json({error:"Send the live selfie and one profile photo for comparison."});
 const selfieLength=packed.readUInt32BE(0);
 if(selfieLength<100||selfieLength>5*1024*1024||selfieLength>=packed.length-4)return res.status(400).json({error:"The reference selfie is invalid."});
 const selfie=packed.subarray(4,4+selfieLength),photo=packed.subarray(4+selfieLength);
 const isJpeg=b=>b.length>=3&&b[0]===255&&b[1]===216&&b[2]===255;
 if(!isJpeg(selfie)||!isJpeg(photo)||photo.length>5*1024*1024)return res.status(415).json({error:"Both images must be valid JPEG files smaller than 5 MB."});
 try{
  if(process.env.AWS_REKOGNITION_ENABLED==="true"){
   if(!rekognitionClient)return res.status(503).json({error:"Face matching is enabled but the provider is unavailable."});
   const result=await compareFaceWithRekognition({client:rekognitionClient,sourceBytes:selfie,targetBytes:photo,threshold:Number(process.env.AWS_FACE_MATCH_THRESHOLD||90)});
   if(!result.passed)return res.status(422).json({matched:false,message:"This photo does not match your live selfie. Please retake this photo.",similarity:result.similarity});
   return res.json({matched:true,message:"Face match passed."});
  }
  if(!process.env.DIDIT_API_KEY)return res.status(503).json({error:"Automatic face matching is not configured yet. This photo cannot be automatically approved."});
  const match=await diditPost("face-match",[
   {name:"user_image",value:selfie,type:"image/jpeg",filename:"live-selfie.jpg"},
   {name:"ref_image",value:photo,type:"image/jpeg",filename:"profile-photo.jpg"},
   {name:"save_api_request",value:"false"},
   {name:"face_match_score_decline_threshold",value:String(Math.max(0,Math.min(100,Number(process.env.DIDIT_FACE_MATCH_THRESHOLD||70))))},
   {name:"vendor_data",value:req.member.id}
  ],process.env.DIDIT_API_KEY);
  const result=match.face_match||match,status=String(result.status||"").toLowerCase();
  if(status!=="approved")return res.status(422).json({matched:false,message:"This photo did not pass the face-match check. Please retake this photo.",status});
  return res.json({matched:true,message:"Face match passed."});
 }catch(error){console.error("single profile photo face check failed",error.message);return res.status(502).json({error:"The face-match provider could not check this photo. Please retry; it has not been approved."});}
});
app.post("/api/auth/face-verify",requireAuth,authLimiter,express.raw({type:["image/jpeg"],limit:"5mb"}),async(req,res)=>{
 const selfie=req.body;
 const isJpeg=Buffer.isBuffer(selfie)&&selfie.length>=100&&selfie.length<=5*1024*1024&&selfie[0]===255&&selfie[1]===216&&selfie[2]===255;
 if(!isJpeg)return res.status(415).json({error:"Capture a valid JPEG face image smaller than 5 MB."});
 try{
  const photos=await pool.query("SELECT content_type,image_data FROM member_profile_photos WHERE member_id=$1 ORDER BY sort_order,created_at LIMIT 5",[req.member.id]);
  if(photos.rowCount!==5)return res.status(409).json({error:"Face Verify needs the five existing registration photos. No new profile photo was added."});
  if(photos.rows.some(photo=>photo.content_type!=="image/jpeg"||!Buffer.isBuffer(photo.image_data)||photo.image_data.length<3||photo.image_data[0]!==255||photo.image_data[1]!==216||photo.image_data[2]!==255))return res.status(409).json({error:"Your saved registration photos are not ready for face matching. Please contact support."});
  if(process.env.AWS_REKOGNITION_ENABLED==="true"){
   if(!rekognitionClient)return res.status(503).json({error:"Face matching provider is unavailable. Discovery remains locked; retry when the service is restored."});
   const matches=await Promise.all(photos.rows.map(async(photo,photoIndex)=>({photoIndex,match:await compareFaceWithRekognition({client:rekognitionClient,sourceBytes:selfie,targetBytes:photo.image_data,threshold:Number(process.env.AWS_FACE_MATCH_THRESHOLD||90)})})));
   const passed=allFiveFaceMatches(matches.map(item=>({passed:item.match.passed})));
   if(passed){await pool.query("UPDATE auth_sessions SET face_verified_at=NOW() WHERE id=$1 AND member_id=$2 AND revoked_at IS NULL",[req.authSessionId,req.member.id]);await audit(req.member.id,"account.face_verify.passed",req.member.id,{method:"aws_rekognition",checkedPhotoCount:5,matchedPhotoCount:5,profilePhotoCount:5});return res.json({matched:true,checkedPhotoCount:5,message:"Face Verify passed against all five saved pictures."});}
   const failedPhotoIndexes=matches.filter(item=>!item.match.passed).map(item=>item.photoIndex+1);
   await audit(req.member.id,"account.face_verify.failed",req.member.id,{method:"aws_rekognition",checkedPhotoCount:5,failedPhotoIndexes,profilePhotoCount:5});return res.status(422).json({matched:false,checkedPhotoCount:5,failedPhotoIndexes,error:"NOT VALID — your live face did not match all five saved registration pictures."});
  }
  if(!process.env.DIDIT_API_KEY)return res.status(503).json({error:"Automatic face matching is not configured. Discovery remains locked until the provider is configured."});
  const matches=await Promise.all(photos.rows.map(async(photo,photoIndex)=>{const match=await diditPost("face-match",[{name:"user_image",value:selfie,type:"image/jpeg",filename:"optional-face-check.jpg"},{name:"ref_image",value:photo.image_data,type:"image/jpeg",filename:"saved-registration-photo.jpg"},{name:"save_api_request",value:"false"},{name:"face_match_score_decline_threshold",value:String(Math.max(0,Math.min(100,Number(process.env.DIDIT_FACE_MATCH_THRESHOLD||70))))},{name:"vendor_data",value:req.member.id}],process.env.DIDIT_API_KEY);const decision=match.face_match||match;return {photoIndex,approved:String(decision.status||"").toLowerCase()==="approved"};}));
  const passed=allFiveFaceMatches(matches.map(item=>({passed:item.approved})));
  if(passed){await pool.query("UPDATE auth_sessions SET face_verified_at=NOW() WHERE id=$1 AND member_id=$2 AND revoked_at IS NULL",[req.authSessionId,req.member.id]);await audit(req.member.id,"account.face_verify.passed",req.member.id,{method:"didit",checkedPhotoCount:5,matchedPhotoCount:5,profilePhotoCount:5});return res.json({matched:true,checkedPhotoCount:5,message:"Face Verify passed against all five saved pictures."});}
  const failedPhotoIndexes=matches.filter(item=>!item.approved).map(item=>item.photoIndex+1);
  await audit(req.member.id,"account.face_verify.failed",req.member.id,{method:"didit",checkedPhotoCount:5,failedPhotoIndexes,profilePhotoCount:5});return res.status(422).json({matched:false,checkedPhotoCount:5,failedPhotoIndexes,error:"NOT VALID — your live face did not match all five saved registration pictures."});
 }catch(error){console.error("mandatory account face verification failed",error.message);return res.status(502).json({error:"Face scan unavailable. Discovery remains locked; please retry."});}
});
app.post("/api/verification/selfie",requireAuth,express.raw({type:["image/jpeg","image/png","image/webp"],limit:"8mb"}),async(req,res)=>{
 if(req.get("X-Biometric-Consent")!=="granted")return res.status(400).json({error:"Please consent to private camera evidence review"});
 const selfie=req.body,ct=String(req.get("content-type")||"").split(";")[0].toLowerCase();
 if(ct!=="image/jpeg"||!Buffer.isBuffer(selfie)||selfie.length>5*1024*1024||selfie[0]!==255||selfie[1]!==216||selfie[2]!==255)return res.status(415).json({error:"Capture a JPEG selfie smaller than 5 MB"});
 const apiKey=process.env.DIDIT_API_KEY,workflowId=process.env.DIDIT_WORKFLOW_ID;
 // Missing provider credentials are handled by the private manual-review fallback below.
 const db=await pool.connect();
 try{
  await db.query("BEGIN");
  const photos=await db.query("SELECT id,content_type,image_data FROM member_profile_photos WHERE member_id=$1 ORDER BY sort_order,created_at LIMIT 5 FOR UPDATE",[req.member.id]);
  if(photos.rowCount!==5){await db.query("ROLLBACK");return res.status(403).json({error:"Exactly five profile photos are required",uploadedPhotos:photos.rowCount});}
  if(photos.rows.some(x=>x.content_type!=="image/jpeg"||x.image_data[0]!==255||x.image_data[1]!==216||x.image_data[2]!==255||x.image_data.length>5*1024*1024)){await db.query("ROLLBACK");return res.status(415).json({error:"All five profile photos must be valid JPEG images under 5 MB."});}
  const duplicate=await db.query("SELECT id FROM verification_requests WHERE member_id=$1 AND status IN ('pending','reviewing') ORDER BY created_at DESC LIMIT 1 FOR UPDATE",[req.member.id]);
  if(duplicate.rowCount){
   const priorEvidence=await db.query("SELECT COUNT(*)::int AS count FROM verification_evidence_photos WHERE verification_request_id=$1",[duplicate.rows[0].id]);
   if(Number(priorEvidence.rows[0]?.count||0)>=5){await db.query("ROLLBACK");return res.status(409).json({error:"Your five-photo verification is already in progress."});}
   await db.query("UPDATE verification_requests SET status='rejected',reviewed_at=NOW(),reviewer_note='Superseded by updated five-photo verification submission.' WHERE id=$1",[duplicate.rows[0].id]);
   await audit(req.member.id,"verification.request.superseded",String(duplicate.rows[0].id),{reason:"five_photo_requirement"});
  }
  // Provider-independent fallback: queue private camera evidence for authorised human safety review.
  // A reviewer must compare all five photos and observe a live liveness challenge before approval.
  if(!process.env.DIDIT_API_KEY||!process.env.DIDIT_WORKFLOW_ID||!process.env.DIDIT_WEBHOOK_SECRET){
   const saved=await db.query("INSERT INTO verification_selfies(member_id,content_type,image_data) VALUES($1,'image/jpeg',$2) RETURNING id",[req.member.id,selfie]);
   const vr=await db.query("INSERT INTO verification_requests(member_id,selfie_storage_key,review_method,status) VALUES($1,$2,'manual','pending') RETURNING id,status",[req.member.id,"db-selfie:"+saved.rows[0].id]);
   for(let index=0;index<photos.rows.length;index++){
    const photo=photos.rows[index];
    await db.query("INSERT INTO verification_evidence_photos(verification_request_id,content_type,image_data,sort_order) VALUES($1,$2,$3,$4)",[vr.rows[0].id,photo.content_type,photo.image_data,index]);
   }
   await audit(req.member.id,"verification.manual_review.submitted",String(vr.rows[0].id),{profilePhotoCount:5,method:"manual"});
   await db.query("COMMIT");
   return res.status(202).json({verification:{id:vr.rows[0].id,status:"pending",method:"manual"},verified:false,verifiedBadge:false,message:"Your camera selfie and five profile photos were securely submitted for human safety review. An authorised reviewer must compare the photos and observe a live liveness challenge before approval."});
  }
  if(process.env.AWS_REKOGNITION_ENABLED==="true"&&!rekognitionClient){
   await db.query("ROLLBACK");
   return res.status(503).json({error:"Amazon Rekognition is enabled but its client is unavailable. Your account remains unverified."});
  }
  // Compare all five registration photos concurrently so provider latency is bounded by
  // the slowest comparison rather than the sum of five separate provider round trips.
  const photoMatches=await Promise.all(photos.rows.map(async(photo,index)=>{
   if(process.env.AWS_REKOGNITION_ENABLED==="true"){
    const result=await compareFaceWithRekognition({client:rekognitionClient,sourceBytes:selfie,targetBytes:photo.image_data,threshold:Number(process.env.AWS_FACE_MATCH_THRESHOLD||90)});
    return {photoId:photo.id,requestId:null,status:result.passed?"approved":"rejected",score:result.similarity,warnings:result.faceDetected?[]:["No matching face detected"]};
   }
   const match=await diditPost("face-match",[
    {name:"user_image",value:selfie,type:"image/jpeg",filename:"live-selfie.jpg"},
    {name:"ref_image",value:photo.image_data,type:"image/jpeg",filename:"profile-photo-"+(index+1)+".jpg"},
    {name:"save_api_request",value:"false"},
    {name:"face_match_score_decline_threshold",value:String(Math.max(0,Math.min(100,Number(process.env.DIDIT_FACE_MATCH_THRESHOLD||70))))},
    {name:"vendor_data",value:req.member.id}
   ],apiKey);
   const result=match.face_match||match;
   return {photoId:photo.id,requestId:match.request_id||null,status:String(result.status||"").toLowerCase(),score:result.score??null,warnings:result.warnings||[]};
  }));
  if(photoMatches.some(x=>x.status!=="approved")){
   await db.query("ROLLBACK");
   return res.status(422).json({error:"One or more profile photos did not pass the automatic face-match check. Upload five clear photos showing only you, then retry.",photoChecks:photoMatches.map(x=>({status:x.status,score:x.score,warnings:x.warnings}))});
  }
  const providerResponse=await fetch("https://verification.didit.me/v3/session/",{method:"POST",headers:{"x-api-key":apiKey,"Content-Type":"application/json"},body:JSON.stringify({workflow_id:workflowId,vendor_data:req.member.id,callback:APP_ORIGIN+"/?verification=complete",callback_method:"both",language:"en",metadata:{product:"Pata Mpenzi Legit",member_id:req.member.id}}),signal:AbortSignal.timeout(15000)});
  const providerData=await providerResponse.json().catch(()=>({}));
  if(!providerResponse.ok||!providerData.session_id||!providerData.url)throw Error(providerData.detail||providerData.message||"Didit could not create a verification session.");
  const saved=await db.query("INSERT INTO verification_selfies(member_id,content_type,image_data) VALUES($1,'image/jpeg',$2) RETURNING id",[req.member.id,selfie]);
  const vr=await db.query("INSERT INTO verification_requests(member_id,selfie_storage_key,review_method,didit_session_id) VALUES($1,$2,'didit',$3) RETURNING id,status",[req.member.id,"db-selfie:"+saved.rows[0].id,String(providerData.session_id)]);
  for(let index=0;index<photos.rows.length;index++){
   const photo=photos.rows[index];
   await db.query("INSERT INTO verification_evidence_photos(verification_request_id,content_type,image_data,sort_order) VALUES($1,$2,$3,$4)",[vr.rows[0].id,photo.content_type,photo.image_data,index]);
  }
  for(const match of photoMatches){
   await db.query("INSERT INTO didit_verification_jobs(verification_request_id,photo_id,reference_key,provider_request_id,status,result,completed_at) VALUES($1,$2,gen_random_uuid(),$3,'approved',$4,NOW())",[vr.rows[0].id,match.photoId,match.requestId,JSON.stringify({status:match.status,score:match.score,warnings:match.warnings})]);
  }
  await audit(req.member.id,"verification.didit.session_created",String(vr.rows[0].id),{provider:"Didit",sessionId:providerData.session_id,profilePhotoCount:5});
  await db.query("COMMIT");
  return res.status(202).json({verification:{id:vr.rows[0].id,status:"pending",method:"didit"},verificationUrl:providerData.url,verified:false,verifiedBadge:false,message:"Complete the secure Didit live liveness and face-match check. Your badge stays locked until the verified provider decision arrives."});
 }catch(e){
  await db.query("ROLLBACK").catch(()=>{});
  console.error("automatic verification session failed",e.message);
  return res.status(502).json({error:"Could not start automatic identity verification. Your account remains unverified."});
 }finally{db.release();}
});

app.post("/api/verification/liveness",requireAuth,express.raw({type:["video/webm","video/mp4"],limit:"24mb"}),async(req,res)=>{
 const video=req.body,contentType=String(req.get("content-type")||"").split(";")[0].toLowerCase();
 const challenge=String(req.get("X-Liveness-Challenge")||"").slice(0,160),duration=Number(req.get("X-Liveness-Duration"));
 if(!Buffer.isBuffer(video)||video.length<20000||video.length>24*1024*1024||!["video/webm","video/mp4"].includes(contentType))return res.status(415).json({error:"Record a 3–60 second camera liveness video (maximum 24 MB)."});
 if(!challenge||!Number.isInteger(duration)||duration<3000||duration>60000)return res.status(400).json({error:"A valid live challenge and recording duration are required."});
 try{
  const request=await pool.query("SELECT id,review_method FROM verification_requests WHERE member_id=$1 AND status IN ('pending','reviewing') ORDER BY created_at DESC LIMIT 1",[req.member.id]);
  if(!request.rowCount)return res.status(409).json({error:"Submit your selfie and five profile photos before sending liveness evidence."});
  if(request.rows[0].review_method!=="manual")return res.status(409).json({error:"Liveness is handled by your configured verification provider."});
  await pool.query(`INSERT INTO verification_liveness_evidence(verification_request_id,member_id,content_type,video_data,challenge,duration_ms)
   VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(verification_request_id) DO UPDATE SET content_type=EXCLUDED.content_type,video_data=EXCLUDED.video_data,challenge=EXCLUDED.challenge,duration_ms=EXCLUDED.duration_ms,created_at=NOW()`,
   [request.rows[0].id,req.member.id,contentType,video,challenge,duration]);
  await audit(req.member.id,"verification.liveness_video.submitted",String(request.rows[0].id),{contentType,durationMs:duration,bytes:video.length});
  res.status(202).json({saved:true,reviewRequired:true,message:"Live camera recording saved privately. A safety reviewer must watch it and compare your face before approval."});
 }catch(e){console.error("liveness evidence save failed",e.message);res.status(500).json({error:"Could not save private liveness evidence."})}
});
app.get("/api/admin/verification/:id/liveness",requireAuth,requireAdmin,requireAdminRoles("safety"),async(req,res)=>{
 try{
  const r=await pool.query("SELECT content_type,video_data FROM verification_liveness_evidence WHERE verification_request_id=$1",[req.params.id]);
  if(!r.rowCount)return res.status(404).json({error:"Live liveness recording not found."});
  await audit(req.member.id,"verification.evidence.viewed",String(req.params.id),{kind:"liveness_video"});
  res.set("Content-Type",r.rows[0].content_type).set("Cache-Control","private, no-store").set("X-Content-Type-Options","nosniff").send(r.rows[0].video_data);
 }catch(e){res.status(500).json({error:"Could not load private liveness recording."})}
});
app.post("/api/webhooks/didit",async(req,res)=>{
 const secret=process.env.DIDIT_WEBHOOK_SECRET;
 if(!secret)return res.status(503).json({error:"Verification webhook is not configured."});
 const signature=String(req.get("X-Signature-V2")||""),previousSignature=String(req.get("X-Signature-V2-Previous")||"");
 const verification=verifyDiditWebhook({body:req.body,timestamp:req.get("X-Timestamp"),signature,previousSignature,secret,previousSecret:process.env.DIDIT_WEBHOOK_SECRET_PREVIOUS});
 if(!verification.valid)return res.status(401).json({error:verification.reason==="stale"||verification.reason==="timestamp"?"Stale or invalid Didit webhook timestamp.":"Invalid Didit webhook signature."});
 const event=req.body||{};
 if(event.webhook_type!=="status.updated"||!event.event_id||!event.session_id)return res.status(200).json({received:true,ignored:true});
 const apiKey=process.env.DIDIT_API_KEY;
 if(!apiKey)return res.status(503).json({error:"Didit API is not configured."});
 try{
  const lookup=await pool.query("SELECT id,member_id FROM verification_requests WHERE didit_session_id=$1",[String(event.session_id)]);
  if(!lookup.rowCount)return res.status(200).json({received:true,ignored:true});
  if(String(event.vendor_data||"")!==String(lookup.rows[0].member_id))return res.status(401).json({error:"Verification session owner mismatch."});
  const decision=await fetchDiditDecision(event.session_id,apiKey);
  const status=String(decision.status||event.status||"");
  const normalizedStatus=status.toLowerCase();
  const liveness=Array.isArray(decision.liveness_checks)?decision.liveness_checks:[];
  const matches=Array.isArray(decision.face_matches)?decision.face_matches:[];
  const livenessPassed=liveness.length>0&&liveness.every(x=>String(x.status||"").toLowerCase()==="approved");
  const providerFaceMatchPassed=areProviderFaceMatchesApproved(matches);
  const evidence=await pool.query("SELECT (SELECT COUNT(*) FROM verification_evidence_photos WHERE verification_request_id=$1)::int AS photos,(SELECT COUNT(*) FROM didit_verification_jobs WHERE verification_request_id=$1 AND status='approved')::int AS photo_matches,EXISTS(SELECT 1 FROM verification_selfies s JOIN verification_requests v ON v.selfie_storage_key='db-selfie:'||s.id::text WHERE v.id=$1) AS selfie",[lookup.rows[0].id]);
  const faceMatchPassed=providerFaceMatchPassed&&evidence.rows[0].photo_matches===5;
  const approvalPassed=canAcceptDiditDecision({status,sessionKind:decision.session_kind,decisionBy:decision.decision_trace?.decided_by,statusOverride:decision.status_override,checksNotPassed:decision.decision_trace?.checks_not_passed,livenessChecks:liveness,faceMatches:matches,evidencePhotoCount:evidence.rows[0].photos,approvedPhotoMatches:evidence.rows[0].photo_matches,hasSelfie:evidence.rows[0].selfie});
  let nextStatus="pending";
  if(approvalPassed)nextStatus="approved";
  else if(["declined","abandoned","expired","kyc expired"].includes(normalizedStatus))nextStatus="rejected";
  else if(normalizedStatus==="in review"||normalizedStatus==="awaiting user")nextStatus="reviewing";
  const client=await pool.connect();
  try{
   await client.query("BEGIN");
   const inserted=await client.query("INSERT INTO didit_webhook_events(event_id,session_id,status) VALUES($1,$2,$3) ON CONFLICT(event_id) DO NOTHING RETURNING event_id",[String(event.event_id),String(event.session_id),status]);
   if(!inserted.rowCount){await client.query("COMMIT");return res.status(200).json({received:true,duplicate:true});}
   await client.query("UPDATE verification_requests SET status=$1,face_match_passed=$2,liveness_passed=$3,review_method='didit',reviewed_at=CASE WHEN $1 IN ('approved','rejected') THEN NOW() ELSE reviewed_at END WHERE id=$4 AND didit_session_id=$5",[nextStatus,faceMatchPassed,livenessPassed,lookup.rows[0].id,String(event.session_id)]);
   if(nextStatus==="approved")await client.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES(NULL,'verification.didit.approved',$1,$2)",[String(lookup.rows[0].id),JSON.stringify({sessionId:event.session_id,faceMatchPassed,livenessPassed,profilePhotos:evidence.rows[0].photos,profilePhotoMatches:evidence.rows[0].photo_matches})]);
   await client.query("COMMIT");
  }catch(e){await client.query("ROLLBACK");throw e;}finally{client.release();}
  return res.status(200).json({received:true,status:nextStatus});
 }catch(e){console.error("Didit webhook processing failed",e.message);return res.status(500).json({error:"Could not process verification decision."});}
});
app.get("/api/verification",requireAuth,async(req,res)=>{
 try{const r=await pool.query("SELECT v.id,v.status,v.review_method,v.face_match_passed,v.liveness_passed,v.created_at,v.reviewed_at,(SELECT COUNT(*)::int FROM member_profile_photos p WHERE p.member_id=v.member_id) AS photo_count,(SELECT MAX(created_at) FROM member_profile_photos p WHERE p.member_id=v.member_id) AS latest_photo_at,(CASE WHEN v.review_method='manual' THEN (SELECT COUNT(*)::int FROM verification_evidence_photos p WHERE p.verification_request_id=v.id) ELSE (SELECT COUNT(*)::int FROM didit_verification_jobs j WHERE j.verification_request_id=v.id AND j.status='approved') END) AS matched_photo_count,EXISTS(SELECT 1 FROM verification_selfies s WHERE v.selfie_storage_key='db-selfie:'||s.id::text AND s.member_id=v.member_id) AS has_selfie FROM verification_requests v WHERE v.member_id=$1 ORDER BY v.created_at DESC,v.id DESC LIMIT 1",[req.member.id]);const v=r.rows[0]||null;const verified=!!(v?.status==="approved"&&isMemberVerificationApproved({status:v.status,faceMatchPassed:v.face_match_passed,livenessPassed:v.liveness_passed,photoCount:v.photo_count,verificationAt:v.reviewed_at||v.created_at,latestPhotoAt:v.latest_photo_at})&&Number(v.matched_photo_count)===5&&v.has_selfie===true);res.set("Cache-Control","private, no-store");res.set("Pragma","no-cache");res.json({verification:v,verified})}
 catch(e){res.status(500).json({error:"Could not load verification status."})}
});
app.post("/api/verification",requireAuth,async(req,res)=>{
 const storageKey=String(req.body?.selfieStorageKey||"").trim();
 if(!storageKey||storageKey.length>500)return res.status(400).json({error:"Upload a selfie through the approved private verification storage first."});
 try{
  const r=await pool.query("INSERT INTO verification_requests(member_id,selfie_storage_key) VALUES($1,$2) RETURNING id,status,created_at",[req.member.id,storageKey]);
  await audit(req.member.id,"verification.submitted",String(r.rows[0].id));
  res.status(201).json({verification:r.rows[0],message:"Selfie submitted for trusted face-match, liveness and human review. No badge is active yet."});
 }catch(e){res.status(500).json({error:"Could not submit verification."})}
});
app.get("/api/safety/reminder",requireAuth,async(req,res)=>{
 try{
  const login=await pool.query("SELECT last_login_at FROM members WHERE id=$1",[req.member.id]);
  const since=login.rows[0]?.last_login_at;
  const due=since?new Date(new Date(since).getTime()+7*60*60*1000):null;
  const ack=await pool.query("SELECT MAX(acknowledged_at) AS acknowledged_at FROM safety_acknowledgements WHERE member_id=$1",[req.member.id]);
  const next=ack.rows[0]?.acknowledged_at?new Date(new Date(ack.rows[0].acknowledged_at).getTime()+24*60*60*1000):due;
  res.json({due:!!next&&Date.now()>=new Date(next).getTime(),nextReminderAt:next});
 }catch(e){res.status(500).json({error:"Could not load safety reminder."})}
});
app.post("/api/safety/acknowledge",requireAuth,async(req,res)=>{
 try{const now=new Date();await pool.query("INSERT INTO safety_acknowledgements(member_id,reminder_due_at) VALUES($1,$2) ON CONFLICT DO NOTHING",[req.member.id,now]);await audit(req.member.id,"safety.reminder.acknowledged");res.json({acknowledged:true,nextReminderAt:new Date(now.getTime()+24*60*60*1000)})}
 catch(e){res.status(500).json({error:"Could not save safety acknowledgement."})}
});
function liveCallRoom(id){return callRoomName(id);}
function liveCallService(){
 const {LIVEKIT_URL,LIVEKIT_API_KEY,LIVEKIT_API_SECRET}=process.env;
 if(!LIVEKIT_URL||!LIVEKIT_API_KEY||!LIVEKIT_API_SECRET)return null;
 const serviceUrl=liveKitHttpUrl(LIVEKIT_URL);
 return new RoomServiceClient(serviceUrl,LIVEKIT_API_KEY,LIVEKIT_API_SECRET);
}
async function closeLiveCall(id){
 const service=liveCallService();if(!service)return;
 try{await service.deleteRoom(liveCallRoom(id));}catch(e){if(!/not found|does not exist/i.test(String(e.message||e)))console.error("LiveKit call cleanup failed",e.message);}
}
async function expireLiveCall(id){
 try{
  const ended=await pool.query("UPDATE call_sessions SET status='ended',ended_at=LEAST(NOW(),started_at+INTERVAL '45 seconds') WHERE id=$1 AND status='accepted' AND started_at<=NOW()-INTERVAL '45 seconds' RETURNING id",[id]);
  if(ended.rowCount)await closeLiveCall(id);
 }catch(e){console.error("45-second call expiry failed",e.message);}
}
app.get("/api/calls",requireAuth,requireMemberVerified,async(req,res)=>{
 try{
  const r=await pool.query(`
   SELECT c.id,c.caller_id,c.recipient_id,c.mode,c.status,c.requested_at,c.started_at,
    COALESCE(cp.display_name,'Member') AS caller_name,
    COALESCE(rp.display_name,'Member') AS recipient_name
   FROM call_sessions c
   LEFT JOIN member_profiles cp ON cp.member_id=c.caller_id
   LEFT JOIN member_profiles rp ON rp.member_id=c.recipient_id
   WHERE (c.caller_id=$1 OR c.recipient_id=$1)
    AND c.status IN ('requested','accepted')
    AND c.requested_at>NOW()-INTERVAL '3 minutes'
   ORDER BY c.requested_at DESC LIMIT 20
  `,[req.member.id]);
  res.set("Cache-Control","no-store");res.json({calls:r.rows});
 }catch(e){res.status(500).json({error:"Could not load call requests."});}
});
app.post("/api/calls",requireAuth,requireMemberVerified,async(req,res)=>{
 const recipient=String(req.body?.recipientId||"");const mode=String(req.body?.mode||"");
 if(!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(recipient)||recipient===req.member.id||!["voice","video"].includes(mode))return res.status(400).json({error:"Choose a valid match and either voice or video."});
 if(!liveCallService())return res.status(503).json({error:"Secure calling media is not configured. No call request or paid allowance was created."});
 const client=await pool.connect();
 try{
  const allowed=await client.query("SELECT EXISTS(SELECT 1 FROM member_likes a JOIN member_likes b ON b.from_member=a.to_member AND b.to_member=a.from_member WHERE a.from_member=$1 AND a.to_member=$2) AND NOT EXISTS(SELECT 1 FROM member_blocks bl WHERE (bl.blocker_id=$1 AND bl.blocked_id=$2) OR (bl.blocker_id=$2 AND bl.blocked_id=$1)) AS ok",[req.member.id,recipient]);
  if(!allowed.rows[0]?.ok)return res.status(403).json({error:"Calls are available only between mutual matches."});
  const available=await client.query("SELECT id FROM subscriptions WHERE member_id=$1 AND status='active' AND starts_at<=NOW() AND ends_at>NOW() AND CASE WHEN $2='voice' THEN voice_minutes>0 ELSE video_minutes>0 END ORDER BY ends_at DESC LIMIT 1",[req.member.id,mode]);
  if(!available.rowCount)return res.status(402).json({error:"Your active paid subscription has no remaining allowance for this call type. One accepted voice or video call uses one allowance and lasts at most 45 seconds."});
  const r=await client.query("INSERT INTO call_sessions(caller_id,recipient_id,mode) VALUES($1,$2,$3) RETURNING id,mode,status,requested_at",[req.member.id,recipient,mode]);
  await audit(req.member.id,"call.requested",r.rows[0].id,{mode,maxSeconds:CALL_MAX_SECONDS,allowanceConsumed:false});
  res.status(201).json({call:r.rows[0],maxDurationSeconds:CALL_MAX_SECONDS,message:"Call request created. Allowance is deducted only if accepted. Real-time media still requires a connected calling provider."});
 }catch(e){await client.query("ROLLBACK").catch(()=>{});console.error("call request failed",e.message);res.status(500).json({error:"Could not create call request."})}
 finally{client.release()}
});

app.post("/api/calls/:id/accept",requireAuth,requireMemberVerified,async(req,res)=>{
 if(!liveCallService())return res.status(503).json({error:"Calling media is not configured. No call allowance has been consumed."});
 const client=await pool.connect();
 try{
  await client.query("BEGIN");
  const call=await client.query("SELECT id,caller_id,recipient_id,mode FROM call_sessions WHERE id=$1 AND recipient_id=$2 AND status='requested' AND requested_at>NOW()-INTERVAL '2 minutes' FOR UPDATE",[req.params.id,req.member.id]);
  if(!call.rowCount){await client.query("ROLLBACK");return res.status(404).json({error:"Call request is unavailable or expired."});}
  const c=call.rows[0];
  const allowance=await client.query("UPDATE subscriptions SET voice_minutes=voice_minutes-CASE WHEN $2='voice' THEN 1 ELSE 0 END,video_minutes=video_minutes-CASE WHEN $2='video' THEN 1 ELSE 0 END WHERE id=(SELECT id FROM subscriptions WHERE member_id=$1 AND status='active' AND starts_at<=NOW() AND ends_at>NOW() AND CASE WHEN $2='voice' THEN voice_minutes>0 ELSE video_minutes>0 END ORDER BY ends_at DESC LIMIT 1 FOR UPDATE) AND CASE WHEN $2='voice' THEN voice_minutes>0 ELSE video_minutes>0 END RETURNING id",[c.caller_id,c.mode]);
  if(!allowance.rowCount){await client.query("UPDATE call_sessions SET status='expired' WHERE id=$1",[c.id]);await client.query("COMMIT");return res.status(402).json({error:"The caller no longer has a paid call allowance. This call was not connected."});}
  const r=await client.query("UPDATE call_sessions SET status='accepted',started_at=NOW() WHERE id=$1 RETURNING id,mode,started_at",[c.id]);
  await client.query("COMMIT");
  await audit(req.member.id,"call.accepted",req.params.id,{maxSeconds:CALL_MAX_SECONDS,callerAllowanceConsumed:1});
  const timer=setTimeout(()=>{expireLiveCall(req.params.id);},CALL_MAX_SECONDS*1000);timer.unref?.();
  res.json({call:r.rows[0],maxDurationSeconds:CALL_MAX_SECONDS,roomName:liveCallRoom(req.params.id),message:"Call connected securely. The server will end the media room after 45 seconds."});
 }catch(e){await client.query("ROLLBACK").catch(()=>{});res.status(500).json({error:"Could not accept call."})}
 finally{client.release()}
});
app.get("/api/calls/:id/token",requireAuth,requireMemberVerified,async(req,res)=>{
 try{
  const r=await pool.query("SELECT id,caller_id,recipient_id,mode,status,started_at FROM call_sessions WHERE id=$1 AND (caller_id=$2 OR recipient_id=$2) AND status='accepted'",[req.params.id,req.member.id]);
  if(!r.rowCount)return res.status(404).json({error:"This call is not accepted or is no longer available."});
  const call=r.rows[0],remaining=callSecondsRemaining(call.started_at);
  if(remaining<=0){await expireLiveCall(call.id);return res.status(410).json({error:"The 45-second call has ended."});}
  const {LIVEKIT_URL,LIVEKIT_API_KEY,LIVEKIT_API_SECRET}=process.env;
  if(!LIVEKIT_URL||!LIVEKIT_API_KEY||!LIVEKIT_API_SECRET)return res.status(503).json({error:"Calling media is not configured."});
  const roomName=liveCallRoom(call.id),token=new AccessToken(LIVEKIT_API_KEY,LIVEKIT_API_SECRET,{identity:req.member.id,ttl:"60s"});
  token.addGrant({roomJoin:true,room:roomName,canPublish:true,canSubscribe:true});
  res.set("Cache-Control","no-store");
  res.json({url:LIVEKIT_URL,token:await token.toJwt(),roomName,mode:call.mode,secondsRemaining:remaining});
 }catch(e){console.error("call token failed",e.message);res.status(500).json({error:"Could not authorize this call."});}
});
app.post("/api/calls/:id/end",requireAuth,requireMemberVerified,async(req,res)=>{
 try{
  const r=await pool.query("UPDATE call_sessions SET status='ended',ended_at=CASE WHEN started_at IS NULL THEN NOW() ELSE LEAST(NOW(),started_at+INTERVAL '45 seconds') END WHERE id=$1 AND (caller_id=$2 OR recipient_id=$2) AND status IN ('requested','accepted') RETURNING id,status,started_at,ended_at",[req.params.id,req.member.id]);
  if(!r.rowCount)return res.status(404).json({error:"Call session not found."});
  await closeLiveCall(req.params.id);await audit(req.member.id,"call.ended",req.params.id,{hardLimitSeconds:CALL_MAX_SECONDS});res.json({call:r.rows[0],maxDurationSeconds:CALL_MAX_SECONDS});
 }catch(e){res.status(500).json({error:"Could not end call."})}
});
app.post("/api/gifts/chat",requireAuth,requireMemberVerified,async(req,res)=>{
 const recipientId=String(req.body?.recipientId||""),giftKey=String(req.body?.giftKey||""),requestKey=String(req.body?.requestKey||"");
 if(!isValidRecipientId(recipientId)||recipientId===req.member.id||!giftKey||!/^[0-9a-f-]{36}$/i.test(requestKey))return res.status(400).json({error:"Choose a valid chat recipient and gift."});
 const client=await pool.connect();
 try{
  await client.query("BEGIN");await client.query("SELECT pg_advisory_xact_lock(hashtext($1))",[requestKey]);
  const prior=await client.query("SELECT id,sender_id,creator_id,gift_key,price_kes FROM gift_events WHERE request_key=$1 FOR UPDATE",[requestKey]);
  if(prior.rowCount){const e=prior.rows[0];if(e.sender_id!==req.member.id||e.creator_id!==recipientId||e.gift_key!==giftKey){await client.query("ROLLBACK");return res.status(409).json({error:"This gift request key was already used."})}const bal=await client.query("SELECT balance_kes FROM wallet_accounts WHERE member_id=$1",[req.member.id]);await client.query("COMMIT");return res.json({gift:e,duplicate:true,walletBalanceKes:Number(bal.rows[0]?.balance_kes||0),message:"Gift already sent; no extra charge."})}
  const match=await client.query("SELECT EXISTS(SELECT 1 FROM member_likes a JOIN member_likes b ON b.from_member=a.to_member AND b.to_member=a.from_member WHERE a.from_member=$1 AND a.to_member=$2) AND NOT EXISTS(SELECT 1 FROM member_blocks bl WHERE (bl.blocker_id=$1 AND bl.blocked_id=$2) OR (bl.blocker_id=$2 AND bl.blocked_id=$1)) AS ok",[req.member.id,recipientId]);
  if(!match.rows[0]?.ok){await client.query("ROLLBACK");return res.status(403).json({error:"Chat gifts are available only between mutual matches."})}
  const cat=await client.query("SELECT gift_key,name,price_kes,creator_share_kes FROM gift_catalog WHERE gift_key=$1 AND enabled=TRUE AND night_only=FALSE",[giftKey]);
  if(!cat.rowCount){await client.query("ROLLBACK");return res.status(404).json({error:"This gift is unavailable in private chat."})}
  const gift=cat.rows[0],debit=await client.query("UPDATE wallet_accounts SET balance_kes=balance_kes-$1,updated_at=NOW() WHERE member_id=$2 AND balance_kes>=$1 RETURNING balance_kes",[gift.price_kes,req.member.id]);
  if(!debit.rowCount){await client.query("ROLLBACK");return res.status(402).json({error:"Insufficient confirmed wallet balance."})}
  const event=await client.query("INSERT INTO gift_events(request_key,sender_id,creator_id,live_session_id,gift_key,price_kes,creator_share_kes) VALUES($1,$2,$3,NULL,$4,$5,$6) RETURNING id,creator_id,gift_key,price_kes,creator_share_kes,created_at",[requestKey,req.member.id,recipientId,gift.gift_key,gift.price_kes,gift.creator_share_kes]);
  await client.query("INSERT INTO creator_balances(member_id,available_kes) VALUES($1,$2) ON CONFLICT(member_id) DO UPDATE SET available_kes=creator_balances.available_kes+EXCLUDED.available_kes,updated_at=NOW()",[recipientId,gift.creator_share_kes]);
  await client.query("INSERT INTO creator_ledger(member_id,gift_event_id,amount_kes) VALUES($1,$2,$3)",[recipientId,event.rows[0].id,gift.creator_share_kes]);
  await client.query("INSERT INTO security_notifications(member_id,event_type,details) VALUES($1,'gift.received',$2)",[recipientId,JSON.stringify({giftKey,amountKes:gift.creator_share_kes,fromMemberId:req.member.id,channel:"private_chat"})]);
  await client.query("INSERT INTO wallet_transactions(member_id,kind,amount_kes,status,provider,provider_reference,description,metadata,confirmed_at) VALUES($1,'gift',$2,'confirmed','internal',$3,$4,$5,NOW())",[req.member.id,gift.price_kes,"gift:"+requestKey,"Private chat gift: "+gift.name,JSON.stringify({recipientId,giftKey,channel:"private_chat"})]);
  await client.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES($1,'gift.sent.chat',$2,$3)",[req.member.id,event.rows[0].id,JSON.stringify({recipientId,giftKey,priceKes:gift.price_kes,creatorShareKes:gift.creator_share_kes})]);
  await client.query("COMMIT");res.status(201).json({gift:event.rows[0],walletBalanceKes:Number(debit.rows[0].balance_kes),message:"Gift sent in chat; recipient earnings credited."});
 }catch(e){await client.query("ROLLBACK").catch(()=>{});console.error("chat gift failed",e.message);res.status(500).json({error:"Could not send chat gift."})}finally{client.release()}
});
app.get("/api/gifts",requireAuth,requireMemberVerified,async(_req,res)=>{
 try{const r=await pool.query("SELECT gift_key,name,price_kes,creator_share_kes,night_only FROM gift_catalog WHERE enabled=TRUE ORDER BY price_kes DESC");res.json({gifts:r.rows})}
 catch(e){res.status(500).json({error:"Could not load gifts."})}
});
app.post("/api/gifts/send",requireAuth,requireMemberVerified,async(req,res)=>{
 const creatorId=String(req.body.creatorId||""),sessionId=String(req.body.liveSessionId||""),giftKey=String(req.body.giftKey||""),requestKey=String(req.body.requestKey||"");
 if(!creatorId||!sessionId||!giftKey||!/^[0-9a-f-]{36}$/i.test(requestKey))return res.status(400).json({error:"Creator, live session, gift and unique request key are required."});
 if(creatorId===req.member.id)return res.status(400).json({error:"You cannot send a gift to yourself."});
 const client=await pool.connect();
 try{
  await client.query("BEGIN");
  // Serialize retries using the same idempotency key before checking or charging.
  await client.query("SELECT pg_advisory_xact_lock(hashtext($1))",[requestKey]);
  const prior=await client.query("SELECT id,sender_id,creator_id,gift_key,price_kes,creator_share_kes FROM gift_events WHERE request_key=$1 FOR UPDATE",[requestKey]);
  if(prior.rowCount){const e=prior.rows[0];if(e.sender_id!==req.member.id||e.creator_id!==creatorId||e.gift_key!==giftKey){await client.query("ROLLBACK");return res.status(409).json({error:"Request key was already used for a different gift."})}const balance=await client.query("SELECT balance_kes FROM wallet_accounts WHERE member_id=$1",[req.member.id]);await client.query("COMMIT");return res.json({gift:e,duplicate:true,walletBalanceKes:Number(balance.rows[0]?.balance_kes||0),message:"This gift was already processed; no additional charge was made."})}
  const session=await client.query("SELECT id,creator_id,room_type,status FROM live_sessions WHERE id=$1 AND creator_id=$2 AND status='live' FOR UPDATE",[sessionId,creatorId]);
  if(!session.rowCount){await client.query("ROLLBACK");return res.status(404).json({error:"That creator is not currently live in this room."})}
  const catalog=await client.query("SELECT gift_key,name,price_kes,creator_share_kes,night_only FROM gift_catalog WHERE gift_key=$1 AND enabled=TRUE",[giftKey]);
  if(!catalog.rowCount){await client.query("ROLLBACK");return res.status(404).json({error:"Gift is unavailable."})}
  const gift=catalog.rows[0];if(gift.night_only&&session.rows[0].room_type!=="night"){await client.query("ROLLBACK");return res.status(400).json({error:"This gift is available only during Night Session."})}
  const debit=await client.query("UPDATE wallet_accounts SET balance_kes=balance_kes-$1,updated_at=NOW() WHERE member_id=$2 AND balance_kes>=$1 RETURNING balance_kes",[gift.price_kes,req.member.id]);
  if(!debit.rowCount){await client.query("ROLLBACK");return res.status(402).json({error:"Insufficient confirmed wallet balance."})}
  const event=await client.query("INSERT INTO gift_events(request_key,sender_id,creator_id,live_session_id,gift_key,price_kes,creator_share_kes) VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id,creator_id,gift_key,price_kes,creator_share_kes,created_at",[requestKey,req.member.id,creatorId,sessionId,gift.gift_key,gift.price_kes,gift.creator_share_kes]);
  await client.query("INSERT INTO creator_balances(member_id,available_kes) VALUES($1,$2) ON CONFLICT(member_id) DO UPDATE SET available_kes=creator_balances.available_kes+EXCLUDED.available_kes,updated_at=NOW()",[creatorId,gift.creator_share_kes]);
  await client.query("INSERT INTO creator_ledger(member_id,gift_event_id,amount_kes) VALUES($1,$2,$3)",[creatorId,event.rows[0].id,gift.creator_share_kes]);
  await client.query("INSERT INTO security_notifications(member_id,event_type,details) VALUES($1,'gift.received',$2)",[creatorId,JSON.stringify({giftKey,amountKes:gift.creator_share_kes,fromMemberId:req.member.id})]);
  await client.query("INSERT INTO wallet_transactions(member_id,kind,amount_kes,status,provider,provider_reference,description,metadata,confirmed_at) VALUES($1,'gift',$2,'confirmed','internal',$3,$4,$5,NOW())",[req.member.id,gift.price_kes,"gift:"+requestKey,"Gift sent: "+gift.name,JSON.stringify({creatorId,liveSessionId:sessionId,giftKey})]);
  await client.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES($1,'gift.sent',$2,$3)",[req.member.id,event.rows[0].id,JSON.stringify({creatorId,giftKey,priceKes:gift.price_kes,creatorShareKes:gift.creator_share_kes})]);
  await client.query("COMMIT");res.status(201).json({gift:event.rows[0],walletBalanceKes:Number(debit.rows[0].balance_kes),message:"Gift sent and creator earnings credited."});
 }catch(e){await client.query("ROLLBACK").catch(()=>{});if(e.code==="23505")return res.status(409).json({error:"This gift request has already been processed."});console.error("gift send failed",e.message);res.status(500).json({error:"Could not send gift."})}
 finally{client.release()}
});
app.get("/api/creator/earnings",requireAuth,requireMemberVerified,async(req,res)=>{
 try{const [balance,ledger]=await Promise.all([pool.query("SELECT available_kes FROM creator_balances WHERE member_id=$1",[req.member.id]),pool.query("SELECT e.id,e.amount_kes,e.created_at,g.gift_key,g.name FROM creator_ledger e JOIN gift_events v ON v.id=e.gift_event_id JOIN gift_catalog g ON g.gift_key=v.gift_key WHERE e.member_id=$1 ORDER BY e.created_at DESC LIMIT 50",[req.member.id])]);res.json({availableKes:Number(balance.rows[0]?.available_kes||0),entries:ledger.rows})}
 catch(e){res.status(500).json({error:"Could not load creator earnings."})}
});

app.get("/api/creator/withdrawals",requireAuth,requireMemberVerified,async(req,res)=>{try{const r=await pool.query("SELECT id,amount_kes,payout_phone,status,payout_reference,finance_note,requested_at,reviewed_at FROM creator_withdrawal_requests WHERE member_id=$1 ORDER BY requested_at DESC LIMIT 30",[req.member.id]);res.json({withdrawals:r.rows});}catch(e){res.status(500).json({error:"Could not load withdrawal requests."})}});
app.post("/api/creator/withdrawals",requireAuth,requireMemberVerified,async(req,res)=>{
 const amount=Number(req.body?.amountKes),phone=String(req.body?.phoneNumber||"").replace(/[\s()-]/g,"");
 if(!Number.isSafeInteger(amount)||amount<100)return res.status(400).json({error:"Enter a whole-number withdrawal of at least KSh 100."});
 if(!/^(?:\+?254|0)?[17]\d{8}$/.test(phone))return res.status(400).json({error:"Enter a valid Kenyan M-Pesa number."});
 const client=await pool.connect();try{await client.query("BEGIN");const bal=await client.query("SELECT available_kes FROM creator_balances WHERE member_id=$1 FOR UPDATE",[req.member.id]);const available=Number(bal.rows[0]?.available_kes||0);if(amount>available){await client.query("ROLLBACK");return res.status(409).json({error:"Requested amount exceeds your available creator earnings."});}
 await client.query("UPDATE creator_balances SET available_kes=available_kes-$1,updated_at=NOW() WHERE member_id=$2",[amount,req.member.id]);
 const tx=await client.query("INSERT INTO wallet_transactions(member_id,kind,amount_kes,status,provider,description,metadata) VALUES($1,'withdrawal',$2,'pending','manual_payout','Creator earnings withdrawal request',$3) RETURNING id",[req.member.id,amount,JSON.stringify({payoutPhone:phone})]);
 const saved=await client.query("INSERT INTO creator_withdrawal_requests(member_id,amount_kes,payout_phone,wallet_transaction_id) VALUES($1,$2,$3,$4) RETURNING id,amount_kes,status,requested_at",[req.member.id,amount,phone,tx.rows[0].id]);
 await client.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES($1,'creator.withdrawal.requested',$2,$3)",[req.member.id,String(saved.rows[0].id),JSON.stringify({amountKes:amount,payoutPhone:phone})]);await client.query("COMMIT");res.status(201).json({withdrawal:saved.rows[0],message:"Withdrawal request submitted. The amount is reserved; Finance must send the payout and record its reference before this request is marked paid."});
 }catch(e){await client.query("ROLLBACK").catch(()=>{});console.error("creator withdrawal request failed",e.message);res.status(500).json({error:"Could not submit withdrawal request."});}finally{client.release()}
});
app.get("/api/admin/withdrawals",requireAuth,requireAdmin,requireAdminRoles("finance"),async(_req,res)=>{try{const r=await pool.query("SELECT w.id,w.member_id,m.email,w.amount_kes,w.payout_phone,w.status,w.payout_reference,w.finance_note,w.requested_at FROM creator_withdrawal_requests w JOIN members m ON m.id=w.member_id ORDER BY w.requested_at DESC LIMIT 200");res.json({withdrawals:r.rows});}catch(e){res.status(500).json({error:"Could not load creator withdrawal queue."})}});
app.post("/api/admin/withdrawals/:id/review",requireAuth,requireAdmin,requireAdminRoles("finance"),async(req,res)=>{
 const id=Number(req.params.id),decision=String(req.body?.decision||""),note=String(req.body?.note||"").trim().slice(0,500),reference=String(req.body?.payoutReference||"").trim().toUpperCase();
 if(!Number.isSafeInteger(id)||id<1||!["paid","reject"].includes(decision)||note.length<8)return res.status(400).json({error:"Choose paid or reject and provide a Finance note of at least 8 characters."});
 if(decision==="paid"&&!/^[A-Z0-9]{8,12}$/.test(reference))return res.status(400).json({error:"Enter the 8–12 character M-Pesa payout reference after sending the money."});
 const client=await pool.connect();try{await client.query("BEGIN");const q=await client.query("SELECT * FROM creator_withdrawal_requests WHERE id=$1 FOR UPDATE",[id]);if(!q.rowCount){await client.query("ROLLBACK");return res.status(404).json({error:"Withdrawal request not found."});}const w=q.rows[0];if(w.status!=="pending"){await client.query("ROLLBACK");return res.status(409).json({error:"This withdrawal request has already been reviewed."});}
 if(decision==="reject"){await client.query("UPDATE creator_balances SET available_kes=available_kes+$1,updated_at=NOW() WHERE member_id=$2",[w.amount_kes,w.member_id]);await client.query("UPDATE creator_withdrawal_requests SET status='rejected',finance_note=$1,reviewed_at=NOW(),reviewed_by=$2 WHERE id=$3",[note,req.member.id,id]);await client.query("UPDATE wallet_transactions SET status='failed',metadata=metadata||$1::jsonb WHERE id=$2",[JSON.stringify({financeNote:note}),w.wallet_transaction_id]);await client.query("INSERT INTO security_notifications(member_id,event_type,details) VALUES($1,'creator.withdrawal.rejected',$2)",[w.member_id,JSON.stringify({withdrawalId:id,amountKes:Number(w.amount_kes),note})]);}
 else{await client.query("SELECT pg_advisory_xact_lock(hashtext($1))",["payout-reference:"+reference]);const duplicate=await client.query("SELECT id FROM wallet_transactions WHERE UPPER(COALESCE(provider_reference,''))=$1 OR UPPER(COALESCE(metadata->'manualReceipt'->>'receiptNumber',''))=$1 LIMIT 1",[reference]);if(duplicate.rowCount){await client.query("ROLLBACK");return res.status(409).json({error:"That M-Pesa reference has already been used. Check the statement and enter the correct payout reference."});}await client.query("UPDATE creator_withdrawal_requests SET status='paid',payout_reference=$1,finance_note=$2,reviewed_at=NOW(),reviewed_by=$3 WHERE id=$4",[reference,note,req.member.id,id]);await client.query("UPDATE wallet_transactions SET status='confirmed',provider_reference=$1,confirmed_at=NOW(),metadata=metadata||$2::jsonb WHERE id=$3",[reference,JSON.stringify({financeNote:note}),w.wallet_transaction_id]);await client.query("INSERT INTO security_notifications(member_id,event_type,details) VALUES($1,'creator.withdrawal.paid',$2)",[w.member_id,JSON.stringify({withdrawalId:id,amountKes:Number(w.amount_kes),payoutReference:reference})]);}
 await client.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES($1,$2,$3,$4)",[req.member.id,decision==="paid"?"creator.withdrawal.paid":"creator.withdrawal.rejected",String(id),JSON.stringify({amountKes:Number(w.amount_kes),reference,note})]);await client.query("COMMIT");res.json({reviewed:true,status:decision==="paid"?"paid":"rejected",message:decision==="paid"?"Payout recorded as sent.":"Withdrawal rejected and reserved earnings returned."});
 }catch(e){await client.query("ROLLBACK").catch(()=>{});if(e.code==="23505")return res.status(409).json({error:"That M-Pesa payout reference has already been used. Check the statement and enter the correct reference."});console.error("creator withdrawal review failed",e.message);res.status(500).json({error:"Could not review withdrawal request."});}finally{client.release()}
});
app.get("/api/admin/staff",requireAuth,requireAdmin,requireAdminRoles(),async(_req,res)=>{
 try{const r=await pool.query("SELECT a.member_id,m.email,a.role,a.created_at FROM admin_roles a JOIN members m ON m.id=a.member_id WHERE a.role<>'owner' ORDER BY a.created_at DESC");res.json({staff:r.rows})}
 catch(e){res.status(500).json({error:"Could not load staff roles."})}
});
app.post("/api/admin/staff",requireAuth,requireAdmin,requireAdminRoles(),async(req,res)=>{
 const email=String(req.body?.email||"").trim().toLowerCase(),role=String(req.body?.role||"");
 if(!email.includes("@")||email.length>254||!["safety","support","finance"].includes(role))return res.status(400).json({error:"Enter a valid member email and a permitted staff role."});
 if(email===(process.env.OWNER_EMAIL||"").toLowerCase())return res.status(400).json({error:"The owner account cannot be assigned as staff."});
 try{
  const member=await pool.query("SELECT id,email FROM members WHERE email=$1 AND status='active'",[email]);
  if(!member.rowCount)return res.status(404).json({error:"No active member account exists for that email."});
  const saved=await pool.query("INSERT INTO admin_roles(member_id,role) VALUES($1,$2) ON CONFLICT(member_id) DO UPDATE SET role=EXCLUDED.role RETURNING member_id,role,created_at",[member.rows[0].id,role]);
  await audit(req.member.id,"admin.staff.role.set",member.rows[0].id,{role,email});
  await pool.query("INSERT INTO security_notifications(member_id,event_type,details) VALUES($1,$2,$3)",[member.rows[0].id,"admin.role.updated",JSON.stringify({role})]);
  res.json({staff:{...saved.rows[0],email},message:"Staff role saved."});
 }catch(e){res.status(500).json({error:"Could not update staff role."})}
});
app.post("/api/admin/staff/remove",requireAuth,requireAdmin,requireAdminRoles(),async(req,res)=>{
 const memberId=String(req.body?.memberId||"");
 if(!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(memberId)||memberId===req.member.id)return res.status(400).json({error:"Choose a valid staff account."});
 try{
  const removed=await pool.query("DELETE FROM admin_roles WHERE member_id=$1 AND role<>'owner' RETURNING member_id,role",[memberId]);
  if(!removed.rowCount)return res.status(404).json({error:"Staff role not found."});
  await audit(req.member.id,"admin.staff.role.removed",memberId,{role:removed.rows[0].role});
  await pool.query("INSERT INTO security_notifications(member_id,event_type,details) VALUES($1,$2,$3)",[memberId,"admin.role.revoked",JSON.stringify({role:removed.rows[0].role})]);
  res.json({removed:true,message:"Staff permissions revoked."});
 }catch(e){res.status(500).json({error:"Could not revoke staff role."})}
});
app.get("/api/admin/overview",requireAuth,requireAdmin,async(req,res)=>{
 try{
  const [members,reports,verifications,payments,subs]=await Promise.all([
   pool.query("SELECT COUNT(*)::int AS count FROM members"),pool.query("SELECT COUNT(*)::int AS count FROM member_reports WHERE status IN ('open','reviewing')"),
   pool.query("SELECT COUNT(*)::int AS count FROM verification_requests WHERE status IN ('pending','reviewing')"),
   pool.query("SELECT COUNT(*)::int AS count FROM wallet_transactions WHERE status='pending'"),
   pool.query("SELECT COUNT(*)::int AS count FROM subscriptions WHERE status='active' AND starts_at<=NOW() AND ends_at>NOW()")
  ]);
  res.json({role:req.adminRole,members:members.rows[0].count,openReports:reports.rows[0].count,pendingVerifications:verifications.rows[0].count,pendingPayments:payments.rows[0].count,activeSubscriptions:subs.rows[0].count});
 }catch(e){res.status(500).json({error:"Could not load admin overview."})}
});
app.get("/api/admin/live",requireAuth,requireAdmin,requireAdminRoles("finance"),async(_req,res)=>{
 try{
  const [rooms,gifts,earnings,passes]=await Promise.all([
   pool.query("SELECT s.id,s.creator_id,m.email,s.room_type,s.status,s.created_at,s.ends_at FROM live_sessions s JOIN members m ON m.id=s.creator_id ORDER BY s.created_at DESC LIMIT 100"),
   pool.query("SELECT COUNT(*)::int AS count,COALESCE(SUM(price_kes),0)::bigint AS gross_kes,COALESCE(SUM(creator_share_kes),0)::bigint AS creator_share_kes FROM gift_events"),
   pool.query("SELECT COALESCE(SUM(available_kes),0)::bigint AS outstanding_kes,COUNT(*)::int AS creators FROM creator_balances WHERE available_kes>0"),
   pool.query("SELECT COUNT(*)::int AS active FROM member_live_passes WHERE ends_at>NOW()")
  ]);
  res.json({rooms:rooms.rows,gifts:gifts.rows[0],creatorEarnings:earnings.rows[0],activePasses:passes.rows[0].active,integrations:{livekit:!!(process.env.LIVEKIT_URL&&process.env.LIVEKIT_API_KEY&&process.env.LIVEKIT_API_SECRET),paymentWebhook:!!(process.env.MPESA_CONSUMER_KEY&&process.env.MPESA_CONSUMER_SECRET&&process.env.MPESA_PASSKEY&&process.env.MPESA_SHORTCODE)}});
 }catch(e){console.error("admin live overview failed",e.message);res.status(500).json({error:"Could not load Live/Night Session overview."})}
});
app.get("/api/admin/reports",requireAuth,requireAdmin,requireAdminRoles("safety"),async(req,res)=>{
 const r=await pool.query("SELECT id,reporter_id,reported_id,reason,details,status,created_at FROM member_reports ORDER BY created_at DESC LIMIT 200");res.json({reports:r.rows});
});
app.get("/api/admin/verifications",requireAuth,requireAdmin,requireAdminRoles("safety"),async(req,res)=>{
 try{
  const r=await pool.query("SELECT v.id,v.member_id,v.status,v.review_method,v.face_match_passed,v.liveness_passed,v.selfie_storage_key,v.reviewer_note,v.created_at,m.email,(SELECT COUNT(*)::int FROM verification_evidence_photos p WHERE p.verification_request_id=v.id) AS photo_count,CASE WHEN v.review_method='manual' THEN (SELECT COUNT(*)::int FROM verification_evidence_photos p WHERE p.verification_request_id=v.id) ELSE (SELECT COUNT(*)::int FROM didit_verification_jobs j WHERE j.verification_request_id=v.id AND j.status='approved') END AS matched_photo_count,EXISTS(SELECT 1 FROM verification_selfies s WHERE v.selfie_storage_key='db-selfie:'||s.id::text AND s.member_id=v.member_id) AS has_selfie FROM verification_requests v JOIN members m ON m.id=v.member_id ORDER BY v.created_at DESC LIMIT 200");
  res.json({verifications:r.rows});
 }catch(e){res.status(500).json({error:"Could not load verification queue."})}
});
app.get("/api/admin/payments",requireAuth,requireAdmin,requireAdminRoles("finance"),async(req,res)=>{
 try{
  const r=await pool.query("SELECT t.id,t.member_id,m.email,t.kind,t.amount_kes,t.status,t.provider,t.provider_reference,t.description,t.metadata,t.created_at,t.confirmed_at FROM wallet_transactions t JOIN members m ON m.id=t.member_id ORDER BY t.created_at DESC LIMIT 200");
  res.json({payments:r.rows});
 }catch(e){res.status(500).json({error:"Could not load payment records."})}
});
app.post("/api/admin/payments/:id/manual-review",requireAuth,requireAdmin,requireAdminRoles("finance"),async(req,res)=>{
 const decision=String(req.body?.decision||"");
 const note=String(req.body?.note||"").trim().slice(0,500);
 const transactionId=Number(req.params.id);
 if(!Number.isSafeInteger(transactionId)||transactionId<1)return res.status(400).json({error:"Invalid payment request."});
 if(!["confirm","reject"].includes(decision))return res.status(400).json({error:"Choose confirm or reject."});
 if(note.length<8)return res.status(400).json({error:"Add a finance review note of at least 8 characters."});
 if(decision==="confirm"&&req.body?.confirmedAgainstStatement!==true)return res.status(400).json({error:"Confirm only after matching the receipt in the official M-Pesa statement."});
 const client=await pool.connect();
 try{
  await client.query("BEGIN");
  const tx=await client.query("SELECT id,member_id,kind,amount_kes,status,provider,metadata FROM wallet_transactions WHERE id=$1 FOR UPDATE",[transactionId]);
  if(!tx.rowCount){await client.query("ROLLBACK");return res.status(404).json({error:"Payment request not found."});}
  const row=tx.rows[0],meta=row.metadata||{},receipt=String(meta.manualReceipt?.receiptNumber||"").trim().toUpperCase();
  if(decision==="confirm"){
   const statementReceipt=String(req.body?.statementReceiptNumber||"").trim().toUpperCase();
   const statementAmount=Number(req.body?.statementAmountKes);
   if(!/^[A-Z0-9]{8,12}$/.test(statementReceipt)||!Number.isSafeInteger(statementAmount)||statementAmount<1){await client.query("ROLLBACK");return res.status(400).json({error:"Enter the exact receipt code and whole-number amount shown on the official M-Pesa statement."});}
   if(statementReceipt!==receipt||statementAmount!==Number(row.amount_kes)){await client.query("ROLLBACK");return res.status(409).json({error:"Statement receipt code or amount does not exactly match this payment request. No funds or access were activated."});}
  }
  if(!["subscription","live_pass","deposit"].includes(row.kind)||!["mpesa_till","mpesa_pochi"].includes(row.provider)||!receipt){await client.query("ROLLBACK");return res.status(409).json({error:"This is not a pending Till/Pochi membership, wallet deposit or Live/Night pass receipt."});}
  if(row.status!=="pending"||meta.manualReceipt?.reviewStatus!=="awaiting_independent_verification"){await client.query("ROLLBACK");return res.status(409).json({error:"This receipt has already been reviewed or is no longer pending."});}
  if(row.kind==="deposit"){
   await client.query("SELECT member_id FROM wallet_accounts WHERE member_id=$1 FOR UPDATE",[row.member_id]);
   if(decision==="reject"){
    const nextMeta={...meta,manualReceipt:{...meta.manualReceipt,reviewStatus:"rejected",reviewedAt:new Date().toISOString(),reviewedBy:req.member.id,reviewNote:note}};
    await client.query("UPDATE wallet_transactions SET status='failed',metadata=$1,description=description||' · receipt rejected by finance' WHERE id=$2",[JSON.stringify(nextMeta),transactionId]);
    await client.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES($1,'wallet.deposit.receipt.rejected',$2,$3)",[req.member.id,String(transactionId),JSON.stringify({receipt,amountKes:Number(row.amount_kes),note})]);
    await client.query("INSERT INTO security_notifications(member_id,event_type,details) VALUES($1,'payment.receipt.rejected',$2)",[row.member_id,JSON.stringify({transactionId,receipt,note})]);
    await client.query("COMMIT");
    return res.json({reviewed:true,decision,message:"Receipt rejected. No wallet funds were credited."});
   }
   const nextMeta={...meta,manualReceipt:{...meta.manualReceipt,reviewStatus:"confirmed_by_finance",reviewedAt:new Date().toISOString(),reviewedBy:req.member.id,reviewNote:note}};
   await client.query("UPDATE wallet_transactions SET status='confirmed',provider_reference=$1,metadata=$2,confirmed_at=NOW() WHERE id=$3",[receipt,JSON.stringify(nextMeta),transactionId]);
   const credited=await client.query("INSERT INTO wallet_accounts(member_id,balance_kes) VALUES($1,$2) ON CONFLICT(member_id) DO UPDATE SET balance_kes=wallet_accounts.balance_kes+EXCLUDED.balance_kes,updated_at=NOW() RETURNING balance_kes",[row.member_id,Number(row.amount_kes)]);
   await client.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES($1,'wallet.deposit.receipt.confirmed',$2,$3)",[req.member.id,String(transactionId),JSON.stringify({receipt,amountKes:Number(row.amount_kes),note})]);
   await client.query("INSERT INTO security_notifications(member_id,event_type,details) VALUES($1,'wallet.deposit.confirmed',$2)",[row.member_id,JSON.stringify({transactionId,receipt,amountKes:Number(row.amount_kes),balanceKes:Number(credited.rows[0].balance_kes)})]);
   await client.query("COMMIT");
   return res.json({reviewed:true,decision,balanceKes:Number(credited.rows[0].balance_kes),message:"Receipt verified and wallet credited."});
  }
  if(row.kind==="live_pass"){
   const order=await client.query("SELECT * FROM live_pass_orders WHERE transaction_id=$1 AND status='pending' FOR UPDATE",[transactionId]);
   if(!order.rowCount){await client.query("ROLLBACK");return res.status(409).json({error:"No pending Live/Night pass is attached to this payment."});}
   const pass=order.rows[0];
   if(Number(row.amount_kes)!==Number(pass.amount_kes)){await client.query("ROLLBACK");return res.status(409).json({error:"Payment amount does not match the selected Live/Night pass."});}
   await client.query("SELECT id FROM members WHERE id=$1 FOR UPDATE",[row.member_id]);
   if(decision==="reject"){
    const nextMeta={...meta,manualReceipt:{...meta.manualReceipt,reviewStatus:"rejected",reviewedAt:new Date().toISOString(),reviewedBy:req.member.id,reviewNote:note}};
    await client.query("UPDATE wallet_transactions SET status='failed',metadata=$1,description=description||' · receipt rejected by finance' WHERE id=$2",[JSON.stringify(nextMeta),transactionId]);
    await client.query("UPDATE live_pass_orders SET status='failed' WHERE transaction_id=$1 AND status='pending'",[transactionId]);
    await client.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES($1,'payment.manual.live_pass.rejected',$2,$3)",[req.member.id,String(transactionId),JSON.stringify({receipt,amountKes:Number(row.amount_kes),note})]);
    await client.query("INSERT INTO security_notifications(member_id,event_type,details) VALUES($1,'payment.receipt.rejected',$2)",[row.member_id,JSON.stringify({transactionId,receipt,note})]);
    await client.query("COMMIT");
    return res.json({reviewed:true,decision,message:"Receipt rejected. The Live/Night pass remains inactive."});
   }
   const nextMeta={...meta,manualReceipt:{...meta.manualReceipt,reviewStatus:"confirmed_by_finance",reviewedAt:new Date().toISOString(),reviewedBy:req.member.id,reviewNote:note}};
   await client.query("UPDATE wallet_transactions SET status='confirmed',provider_reference=$1,metadata=$2,confirmed_at=NOW() WHERE id=$3",[receipt,JSON.stringify(nextMeta),transactionId]);
   const activated=await client.query("INSERT INTO member_live_passes(member_id,room_type,pass_role,starts_at,ends_at,transaction_id) VALUES($1,$2,$3,NOW(),NOW()+($4::int*INTERVAL '1 second'),$5) RETURNING id,room_type,pass_role,starts_at,ends_at",[pass.member_id,pass.room_type,pass.pass_role,pass.duration_seconds,transactionId]);
   await client.query("UPDATE live_pass_orders SET status='active' WHERE id=$1 AND status='pending'",[pass.id]);
   await client.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES($1,'payment.manual.live_pass.confirmed',$2,$3)",[req.member.id,String(transactionId),JSON.stringify({receipt,amountKes:Number(row.amount_kes),note,packageKey:pass.package_key})]);
   await client.query("INSERT INTO security_notifications(member_id,event_type,details) VALUES($1,'payment.live_pass.confirmed',$2)",[row.member_id,JSON.stringify({transactionId,receipt,packageKey:pass.package_key,manualFinanceReview:true})]);
   await client.query("COMMIT");
   return res.json({reviewed:true,decision,livePass:activated.rows[0],message:"Receipt matched and Live/Night pass activated."});
  }
  const sub=await client.query("SELECT id,member_id,plan_key FROM subscriptions WHERE payment_transaction_id=$1 AND status='pending' FOR UPDATE",[transactionId]);
  if(!sub.rowCount){await client.query("ROLLBACK");return res.status(409).json({error:"No pending subscription is attached to this payment."});}
  const plan=PLAN_RULES[sub.rows[0].plan_key];
  if(!plan||Number(row.amount_kes)!==plan.price){await client.query("ROLLBACK");return res.status(409).json({error:"Payment amount does not match the selected subscription plan."});}
  await client.query("SELECT id FROM members WHERE id=$1 FOR UPDATE",[row.member_id]);
  if(decision==="reject"){
   const nextMeta={...meta,manualReceipt:{...meta.manualReceipt,reviewStatus:"rejected",reviewedAt:new Date().toISOString(),reviewedBy:req.member.id,reviewNote:note}};
   await client.query("UPDATE wallet_transactions SET status='failed',metadata=$1,description=description||' · receipt rejected by finance' WHERE id=$2",[JSON.stringify(nextMeta),transactionId]);
   await client.query("UPDATE subscriptions SET status='failed' WHERE payment_transaction_id=$1 AND status='pending'",[transactionId]);
   await client.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES($1,'payment.manual.receipt.rejected',$2,$3)",[req.member.id,String(transactionId),JSON.stringify({receipt,amountKes:Number(row.amount_kes),note})]);
   await client.query("INSERT INTO security_notifications(member_id,event_type,details) VALUES($1,'payment.receipt.rejected',$2)",[row.member_id,JSON.stringify({transactionId,receipt,note})]);
   await client.query("COMMIT");
   return res.json({reviewed:true,decision,message:"Receipt rejected. The subscription remains inactive."});
  }
  const nextMeta={...meta,manualReceipt:{...meta.manualReceipt,reviewStatus:"confirmed_by_finance",reviewedAt:new Date().toISOString(),reviewedBy:req.member.id,reviewNote:note}};
  await client.query("UPDATE wallet_transactions SET status='confirmed',provider_reference=$1,metadata=$2,confirmed_at=NOW() WHERE id=$3",[receipt,JSON.stringify(nextMeta),transactionId]);
  const activated=await client.query("UPDATE subscriptions AS target SET status='active',starts_at=GREATEST(NOW(),COALESCE((SELECT MAX(s.ends_at) FROM subscriptions s WHERE s.member_id=target.member_id AND s.status='active' AND s.ends_at>NOW()),NOW())),ends_at=GREATEST(NOW(),COALESCE((SELECT MAX(s.ends_at) FROM subscriptions s WHERE s.member_id=target.member_id AND s.status='active' AND s.ends_at>NOW()),NOW()))+($2::int*INTERVAL '1 hour') WHERE target.payment_transaction_id=$1 AND target.status='pending' RETURNING id,plan_key,starts_at,ends_at",[transactionId,plan.hours]);
  if(!activated.rowCount){await client.query("ROLLBACK");return res.status(409).json({error:"Payment was not activated because the subscription is no longer pending."});}
  await client.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES($1,'payment.manual.receipt.confirmed',$2,$3)",[req.member.id,String(transactionId),JSON.stringify({receipt,amountKes:Number(row.amount_kes),planKey:plan.planKey||sub.rows[0].plan_key,note})]);
  await client.query("INSERT INTO security_notifications(member_id,event_type,details) VALUES($1,'subscription.activated',$2)",[row.member_id,JSON.stringify({transactionId,receipt,planKey:sub.rows[0].plan_key,manualFinanceReview:true})]);
  await client.query("COMMIT");
  return res.json({reviewed:true,decision,subscription:activated.rows[0],message:"Receipt matched and subscription activated."});
 }catch(e){
  await client.query("ROLLBACK").catch(()=>{});
  if(e.code==="23505")return res.status(409).json({error:"This M-Pesa receipt is already linked to another payment."});
  console.error("manual payment review failed",e.message);
  return res.status(500).json({error:"Could not review this payment receipt."});
 }finally{client.release();}
});
app.get("/api/admin/subscriptions",requireAuth,requireAdmin,requireAdminRoles("finance"),async(req,res)=>{
 try{
  const r=await pool.query("SELECT s.id,s.member_id,m.email,s.plan_key,s.status,s.starts_at,s.ends_at,s.message_limit,s.messages_used,s.voice_minutes,s.video_minutes,s.payment_transaction_id FROM subscriptions s JOIN members m ON m.id=s.member_id ORDER BY s.created_at DESC LIMIT 200");
  res.json({subscriptions:r.rows});
 }catch(e){res.status(500).json({error:"Could not load subscription records."})}
});
app.get("/api/admin/members",requireAuth,requireAdmin,requireAdminRoles("support"),async(req,res)=>{
 try{
  const r=await pool.query("SELECT m.id,m.email,m.status,m.created_at,m.last_login_at,p.display_name,p.age,p.city FROM members m LEFT JOIN member_profiles p ON p.member_id=m.id ORDER BY m.created_at DESC LIMIT 200");
  res.json({members:r.rows});
 }catch(e){res.status(500).json({error:"Could not load member records."})}
});
app.post("/api/admin/reports/:id/review",requireAuth,requireAdmin,requireAdminRoles("safety"),async(req,res)=>{
 const status=String(req.body?.status||"");
 if(!["reviewing","resolved","dismissed"].includes(status))return res.status(400).json({error:"Choose reviewing, resolved or dismissed."});
 const note=String(req.body?.note||"").slice(0,500);
 const client=await pool.connect();
 try{
  await client.query("BEGIN");
  const updated=await client.query("UPDATE member_reports SET status=$1 WHERE id=$2 RETURNING id,reporter_id,reported_id,reason,status",[status,req.params.id]);
  if(!updated.rowCount){await client.query("ROLLBACK");return res.status(404).json({error:"Report not found."});}
  await client.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES($1,'safety.report.reviewed',$2,$3)",[req.member.id,String(req.params.id),JSON.stringify({status,note,reportedMemberId:updated.rows[0].reported_id})]);
  await client.query("COMMIT");
  res.json({report:updated.rows[0],message:"Report status saved and action recorded."});
 }catch(e){await client.query("ROLLBACK").catch(()=>{});res.status(500).json({error:"Could not update report."});}
 finally{client.release();}
});
app.post("/api/admin/members/:id/status",requireAuth,requireAdmin,requireAdminRoles(),async(req,res)=>{
 const status=String(req.body?.status||"");
 if(!["active","suspended"].includes(status))return res.status(400).json({error:"Choose active or suspended."});
 if(req.params.id===req.member.id)return res.status(400).json({error:"You cannot suspend your own administrator account."});
 const client=await pool.connect();
 try{
  await client.query("BEGIN");
  const target=await client.query("SELECT id,email,status FROM members WHERE id=$1 FOR UPDATE",[req.params.id]);
  if(!target.rowCount){await client.query("ROLLBACK");return res.status(404).json({error:"Member not found."});}
  const configuredOwner=(process.env.OWNER_EMAIL||"").trim().toLowerCase();
  if(target.rows[0].email.toLowerCase()===configuredOwner){await client.query("ROLLBACK");return res.status(403).json({error:"The owner account cannot be suspended."});}
  const staff=await client.query("SELECT role FROM admin_roles WHERE member_id=$1",[req.params.id]);
  if(staff.rowCount){await client.query("ROLLBACK");return res.status(403).json({error:"Revoke staff permissions before changing this account status."});}
  await client.query("UPDATE members SET status=$1,token_version=token_version+1 WHERE id=$2",[status,req.params.id]);
  await client.query("UPDATE auth_sessions SET revoked_at=NOW() WHERE member_id=$1 AND revoked_at IS NULL",[req.params.id]);
  await client.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES($1,'member.status.changed',$2,$3)",[req.member.id,req.params.id,JSON.stringify({from:target.rows[0].status,to:status})]);
  await client.query("INSERT INTO security_notifications(member_id,event_type,details) VALUES($1,'account.status.changed',$2)",[req.params.id,JSON.stringify({status})]);
  await client.query("COMMIT");
  res.json({member:{id:req.params.id,status},message:"Member status updated; existing sessions revoked."});
 }catch(e){await client.query("ROLLBACK").catch(()=>{});res.status(500).json({error:"Could not update member status."});}
 finally{client.release();}
});
app.get("/api/admin/audit",requireAuth,requireAdmin,requireAdminRoles(),async(req,res)=>{
 const r=await pool.query("SELECT id,actor_id,action,target_id,details,created_at FROM audit_events ORDER BY created_at DESC LIMIT 200");res.json({events:r.rows});
});
app.get("/api/admin/verification/:id/photo/:index",requireAuth,requireAdmin,requireAdminRoles("safety"),async(req,res)=>{
 const index=Number(req.params.index);
 if(!Number.isInteger(index)||index<0||index>4)return res.status(400).json({error:"Photo index must be 0–4."});
 try{
  const r=await pool.query("SELECT content_type,image_data FROM verification_evidence_photos WHERE verification_request_id=$1 AND sort_order=$2",[req.params.id,index]);
  if(!r.rowCount)return res.status(404).json({error:"Private profile photo evidence not found."});
  await audit(req.member.id,"verification.evidence.viewed",String(req.params.id),{kind:"profile_photo",index:index+1});
  res.set("Content-Type",r.rows[0].content_type).set("Cache-Control","private, no-store").set("X-Content-Type-Options","nosniff").send(r.rows[0].image_data);
 }catch(e){res.status(500).json({error:"Could not load private profile photo."})}
});
app.get("/api/admin/verification/:id/selfie",requireAuth,requireAdmin,requireAdminRoles("safety"),async(req,res)=>{
 try{
  const r=await pool.query(`SELECT s.content_type,s.image_data FROM verification_requests v
   JOIN verification_selfies s ON s.id::text=substring(v.selfie_storage_key from 11)
   WHERE v.id=$1 AND v.selfie_storage_key LIKE 'db-selfie:%'`,[req.params.id]);
  if(!r.rowCount)return res.status(404).json({error:"Private verification selfie not found."});
  await audit(req.member.id,"verification.evidence.viewed",String(req.params.id),{kind:"selfie"});
  res.set("Content-Type",r.rows[0].content_type).set("Cache-Control","private, no-store").set("X-Content-Type-Options","nosniff").send(r.rows[0].image_data);
 }catch(e){console.error("admin verification selfie fetch failed",e.message);res.status(500).json({error:"Could not load private verification evidence."})}
});
app.post("/api/admin/verification/:id/review",requireAuth,requireAdmin,requireAdminRoles("safety"),async(req,res)=>{
 if(!["approved","rejected","reviewing"].includes(req.body?.status))return res.status(400).json({error:"Choose a valid review status."});

 try{
  const prior=await pool.query(`SELECT v.review_method,v.face_match_passed,v.liveness_passed,
   (CASE WHEN v.review_method='manual' THEN (SELECT COUNT(*) FROM verification_evidence_photos p WHERE p.verification_request_id=v.id) ELSE (SELECT COUNT(*) FROM didit_verification_jobs j WHERE j.verification_request_id=v.id AND j.status='approved') END)::int AS cleared,
   (SELECT COUNT(*) FROM verification_evidence_photos p WHERE p.verification_request_id=v.id)::int AS photos,
   EXISTS(SELECT 1 FROM verification_selfies s WHERE v.selfie_storage_key='db-selfie:'||s.id::text AND s.member_id=v.member_id) AS has_selfie,
   EXISTS(SELECT 1 FROM verification_liveness_evidence l WHERE l.verification_request_id=v.id AND l.member_id=v.member_id) AS has_liveness_video,
   EXISTS(SELECT 1 FROM audit_events a WHERE a.actor_id=$2 AND a.action='verification.evidence.viewed' AND a.target_id=v.id AND a.details->>'kind'='liveness_video') AS reviewer_watched_liveness
   FROM verification_requests v WHERE v.id=$1`,[req.params.id,req.member.id]);
  if(!prior.rowCount)return res.status(404).json({error:"Verification request not found."});
  const v=prior.rows[0];
  if(req.body.status==="approved"){
   if(v.review_method==="manual"){
    if(!String(req.body.note||"").trim())return res.status(400).json({error:"A reviewer note is required for manual identity approval."});
    if(!v.has_liveness_video)return res.status(409).json({error:"Manual approval requires the member's private live camera challenge recording."});
    if(!v.reviewer_watched_liveness)return res.status(409).json({error:"Open and watch the private liveness video before approving this member."});
    if(req.body.confirmFaceMatch!==true||req.body.confirmLiveLiveness!==true)return res.status(400).json({error:"The safety reviewer must explicitly confirm the five-photo face match and observed live challenge."});
    if(!canApproveVerification({faceMatchPassed:true,livenessPassed:true,approvedPhotoMatches:v.cleared,photoCount:v.photos,hasSelfie:v.has_selfie}))return res.status(400).json({error:"Approval requires a private selfie, exactly five profile photos and a recorded liveness challenge."});
   }else if(!canApproveVerification({faceMatchPassed:v.face_match_passed,livenessPassed:v.liveness_passed,approvedPhotoMatches:v.cleared,photoCount:v.photos,hasSelfie:v.has_selfie}))return res.status(400).json({error:"Approval requires a private selfie, exactly five profile photos, five approved provider face matches and a passed liveness check."});
  }
  const r=await pool.query("UPDATE verification_requests SET status=$1,face_match_passed=CASE WHEN review_method='manual' AND $1='approved' THEN TRUE ELSE face_match_passed END,liveness_passed=CASE WHEN review_method='manual' AND $1='approved' THEN TRUE ELSE liveness_passed END,reviewer_id=$2,reviewer_note=$3,reviewed_at=NOW() WHERE id=$4 RETURNING id,member_id,status,review_method",[req.body.status,req.member.id,String(req.body.note||"").slice(0,500),req.params.id]);
  if(!r.rowCount)return res.status(404).json({error:"Verification request not found."});
  await audit(req.member.id,"verification.reviewed",String(req.params.id),{status:req.body.status,method:v.review_method,manualHumanReview:v.review_method==="manual"});
  res.json({verification:r.rows[0]});
 }catch(e){res.status(500).json({error:"Could not review verification."})}
});

// No third-party checkout adapter is enabled. M-Pesa Till/Pochi instructions are displayed in-app;
// subscription and pass access remain locked until a trusted payment confirmation provider is connected.

app.post("/api/payments/provider-confirmation",async(req,res)=>{
 const secret=process.env.PAYMENT_WEBHOOK_SECRET;
 if(!secret||req.get("x-pata-webhook-secret")!==secret)return res.status(401).json({error:"Payment provider authentication failed."});
 const reference=String(req.body?.providerReference||"");const transactionId=Number(req.body?.transactionId);
 if(!reference||!Number.isInteger(transactionId))return res.status(400).json({error:"A provider reference and transaction ID are required."});
 const client=await pool.connect();
 try{
  await client.query("BEGIN");
  const tx=await client.query("SELECT * FROM wallet_transactions WHERE id=$1 FOR UPDATE",[transactionId]);
  if(!tx.rowCount) {await client.query("ROLLBACK");return res.status(404).json({error:"Payment intent not found."})}
  const paidAmount=Number(req.body?.amountKes);
  if(tx.rows[0].status==="confirmed"){
   const sameReference=String(tx.rows[0].provider_reference||"")===reference;
   const sameAmount=paidAmount===Number(tx.rows[0].amount_kes);
   if(!sameReference||!sameAmount||!["subscription","live_pass"].includes(tx.rows[0].kind)){await client.query("ROLLBACK");return res.status(409).json({error:"This transaction was already confirmed with different payment details."});}
   await client.query("COMMIT");return res.json({confirmed:true,duplicate:true});
  }
  if(tx.rows[0].status!=="pending"||!["subscription","live_pass"].includes(tx.rows[0].kind)){await client.query("ROLLBACK");return res.status(409).json({error:"Only a pending subscription or Live/Night pass can be activated."})}
  if(paidAmount!==Number(tx.rows[0].amount_kes)){await client.query("ROLLBACK");return res.status(409).json({error:"Confirmed amount does not match the payment intent."})}
  if(tx.rows[0].kind==="live_pass"){
   const order=await client.query("SELECT * FROM live_pass_orders WHERE transaction_id=$1 AND status='pending' FOR UPDATE",[transactionId]);
   if(!order.rowCount){await client.query("ROLLBACK");return res.status(409).json({error:"No pending Live/Night pass is attached to this payment."})}
   await client.query("UPDATE wallet_transactions SET status='confirmed',provider=$1,provider_reference=$2,confirmed_at=NOW() WHERE id=$3",[String(req.body.provider||"provider").slice(0,80),reference,transactionId]);
   const pass=order.rows[0];
   const activated=await client.query("INSERT INTO member_live_passes(member_id,room_type,pass_role,starts_at,ends_at,transaction_id) VALUES($1,$2,$3,NOW(),NOW()+($4::int*INTERVAL '1 second'),$5) RETURNING id,room_type,pass_role,starts_at,ends_at",[pass.member_id,pass.room_type,pass.pass_role,pass.duration_seconds,transactionId]);
   await client.query("UPDATE live_pass_orders SET status='active' WHERE id=$1",[pass.id]);
   await client.query("INSERT INTO security_notifications(member_id,event_type,details) VALUES($1,'payment.live_pass.confirmed',$2)",[pass.member_id,JSON.stringify({roomType:pass.room_type,role:pass.pass_role,packageKey:pass.package_key})]);
   await client.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES(NULL,'live.pass.confirmed',$1,$2)",[String(transactionId),JSON.stringify({providerReference:reference,amountKes:paidAmount})]);
   await client.query("COMMIT");return res.json({confirmed:true,livePass:activated.rows[0]});
  }
  const pendingSub=await client.query("SELECT id,member_id,plan_key FROM subscriptions WHERE payment_transaction_id=$1 AND status='pending' FOR UPDATE",[transactionId]);
  if(!pendingSub.rowCount){await client.query("ROLLBACK");return res.status(409).json({error:"No pending subscription is attached to this payment."})}
  await client.query("SELECT id FROM members WHERE id=$1 FOR UPDATE",[pendingSub.rows[0].member_id]);
  await client.query("UPDATE wallet_transactions SET status='confirmed',provider=$1,provider_reference=$2,confirmed_at=NOW() WHERE id=$3",[String(req.body.provider||"provider").slice(0,80),reference,transactionId]);
  const activated=await client.query("UPDATE subscriptions AS target SET status='active',starts_at=GREATEST(NOW(),COALESCE((SELECT MAX(s.ends_at) FROM subscriptions s WHERE s.member_id=target.member_id AND s.status='active' AND s.ends_at>NOW()),NOW())),ends_at=GREATEST(NOW(),COALESCE((SELECT MAX(s.ends_at) FROM subscriptions s WHERE s.member_id=target.member_id AND s.status='active' AND s.ends_at>NOW()),NOW()))+(CASE target.plan_key WHEN 'africa_6h' THEN 6 WHEN 'africa_24h' THEN 24 WHEN 'africa_weekly' THEN 168 WHEN 'africa_vip_weekly' THEN 168 WHEN 'africa_monthly' THEN 720 WHEN 'international_6h' THEN 6 WHEN 'international_24h' THEN 24 WHEN 'international_weekly' THEN 168 WHEN 'international_vip_weekly' THEN 168 WHEN 'international_monthly' THEN 720 ELSE 0 END)*INTERVAL '1 hour' WHERE target.payment_transaction_id=$1 AND target.status='pending' RETURNING id",[transactionId]);
  if(!activated.rowCount){await client.query("ROLLBACK");return res.status(409).json({error:"Subscription activation could not be completed."})}
  await client.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES(NULL,'payment.confirmed',$1,$2)",[String(transactionId),JSON.stringify({providerReference:reference,amountKes:paidAmount})]);
  await client.query("COMMIT");res.json({confirmed:true});
 }catch(e){await client.query("ROLLBACK");console.error("payment confirmation failed",e.message);res.status(500).json({error:"Could not confirm payment."})}
 finally{client.release()}
});


app.get("/api/support/tickets",requireAuth,async(req,res)=>{
 try{const r=await pool.query("SELECT id,subject,category,priority,status,escalation_reason,created_at,updated_at FROM support_tickets WHERE member_id=$1 ORDER BY updated_at DESC LIMIT 30",[req.member.id]);res.json({tickets:r.rows,aiConfigured:isSupportAIConfigured()});}
 catch(e){res.status(500).json({error:"Could not load support cases."});}
});
app.post("/api/support/tickets",requireAuth,async(req,res)=>{
 const first=String(req.body?.message||"").trim();if(first.length<3||first.length>4000)return res.status(400).json({error:"Describe your complaint in 3–4000 characters."});
 const subject=String(req.body?.subject||"Member support").trim().slice(0,160)||"Member support";
 const risk=supportRisk(first),id=crypto.randomUUID(),priority=risk?.priority||"normal",category=risk?.category||"general";
 const client=await pool.connect();
 try{
  await client.query("BEGIN");
  await client.query("INSERT INTO support_tickets(id,member_id,subject,category,priority,status,escalation_reason) VALUES($1,$2,$3,$4,$5,$6,$7)",[id,req.member.id,subject,category,priority,risk?"escalated":"open",risk?.reason||""]);
  await client.query("INSERT INTO support_messages(ticket_id,sender_type,sender_id,body) VALUES($1,'member',$2,$3)",[id,req.member.id,first]);
  await client.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES($1,'support.ticket.created',$2,$3)",[req.member.id,id,JSON.stringify({category,priority,escalated:!!risk})]);
  await client.query("COMMIT");
  let answer,provider=process.env.GROQ_API_KEY?"groq":process.env.OPENAI_API_KEY?"openai":"fallback",escalated=!!risk;
  if(risk)answer="I’m sorry this happened. I’ve sent your complaint to the Pata Mpenzi owner for personal review. Your case is marked "+priority+" priority. Please keep any evidence; never share your password, OTP or M-Pesa PIN here.";
  else{
   try{
    const ai=await supportAssistantReply({memberMessage:first,history:[]});answer=ai.text;provider=ai.provider;
    if(provider==="fallback"){
     escalated=true;provider="fallback";
     answer="Your complaint has been saved. The live AI service is not connected, so I’ve sent this case to the owner for follow-up. Please do not share your password, OTP or M-Pesa PIN.";
     await pool.query("UPDATE support_tickets SET status='escalated',priority='high',escalation_reason='Live AI assistant is not configured',updated_at=NOW() WHERE id=$1",[id]);
    }
   }catch{
    answer="I’ve saved your complaint, but the assistant service is temporarily unavailable. I’m forwarding this case to the owner for follow-up.";
    provider="unavailable";escalated=true;
    await pool.query("UPDATE support_tickets SET status='escalated',priority='high',escalation_reason='AI assistant unavailable',updated_at=NOW() WHERE id=$1",[id]);
   }
  }
  await pool.query("INSERT INTO support_messages(ticket_id,sender_type,body,metadata) VALUES($1,'assistant',$2,$3)",[id,answer,JSON.stringify({provider,escalated})]);
  const saved=await pool.query("SELECT status,priority FROM support_tickets WHERE id=$1",[id]);
  res.status(201).json({ticket:{id,status:saved.rows[0].status,priority:saved.rows[0].priority,category},reply:answer,escalated:saved.rows[0].status==="escalated",aiConfigured:isSupportAIConfigured()});
 }catch(e){await client.query("ROLLBACK").catch(()=>{});console.error("support ticket create failed",e.message);res.status(500).json({error:"Could not save your complaint."});}
 finally{client.release();}
});
app.get("/api/support/tickets/:id/messages",requireAuth,async(req,res)=>{
 try{const own=await pool.query("SELECT id FROM support_tickets WHERE id=$1 AND member_id=$2",[req.params.id,req.member.id]);if(!own.rowCount)return res.status(404).json({error:"Support case not found."});const r=await pool.query("SELECT id,sender_type,body,created_at FROM support_messages WHERE ticket_id=$1 ORDER BY created_at",[req.params.id]);res.json({messages:r.rows});}
 catch(e){res.status(500).json({error:"Could not load this support conversation."});}
});
app.post("/api/support/tickets/:id/messages",requireAuth,async(req,res)=>{
 const message=String(req.body?.message||"").trim();if(message.length<1||message.length>4000)return res.status(400).json({error:"Message must be 1–4000 characters."});
 const client=await pool.connect();
 try{
  await client.query("BEGIN");const t=await client.query("SELECT * FROM support_tickets WHERE id=$1 AND member_id=$2 FOR UPDATE",[req.params.id,req.member.id]);if(!t.rowCount){await client.query("ROLLBACK");return res.status(404).json({error:"Support case not found."});}
  if(t.rows[0].status==="resolved"){await client.query("ROLLBACK");return res.status(409).json({error:"This case is closed. Open a new support case if you still need help."});}
  await client.query("INSERT INTO support_messages(ticket_id,sender_type,sender_id,body) VALUES($1,'member',$2,$3)",[req.params.id,req.member.id,message]);
  const risk=supportRisk(message);const history=await client.query("SELECT sender_type,body FROM support_messages WHERE ticket_id=$1 ORDER BY created_at DESC LIMIT 12",[req.params.id]);
  if(risk){await client.query("UPDATE support_tickets SET status='escalated',priority=$1,category=$2,escalation_reason=$3,updated_at=NOW() WHERE id=$4",[risk.priority,risk.category,risk.reason,req.params.id]);}
  await client.query("COMMIT");
  let answer,provider=process.env.GROQ_API_KEY?"groq":process.env.OPENAI_API_KEY?"openai":"fallback";
  if(risk)answer="I understand. I’m escalating this case to the owner now so a person can take over. Your complaint and conversation are saved for review. Please do not share passwords, OTPs or payment PINs.";
  else{
   try{
    const ai=await supportAssistantReply({memberMessage:message,history:history.rows.reverse()});answer=ai.text;provider=ai.provider;
    if(provider==="fallback"){
     answer="Your message is saved. The live AI service is unavailable, so I’ve escalated this case to the owner for follow-up. You can continue adding details here; never share your password, OTP or payment PIN.";
     await pool.query("UPDATE support_tickets SET status='escalated',priority='high',escalation_reason='Live AI assistant is unavailable or not configured',updated_at=NOW() WHERE id=$1",[req.params.id]);
    }
   }catch{answer="I’m unable to resolve this right now, so I’ve passed your case to the owner. You can continue adding details here.";provider="unavailable";await pool.query("UPDATE support_tickets SET status='escalated',priority='high',escalation_reason='AI assistant unavailable',updated_at=NOW() WHERE id=$1",[req.params.id]);}
  }
  await pool.query("INSERT INTO support_messages(ticket_id,sender_type,body,metadata) VALUES($1,'assistant',$2,$3)",[req.params.id,answer,JSON.stringify({provider,escalated:!!risk||(provider==="fallback"||provider==="unavailable")})]);
  const updated=await pool.query("SELECT status,priority FROM support_tickets WHERE id=$1",[req.params.id]);
  res.json({reply:answer,status:updated.rows[0].status,priority:updated.rows[0].priority,escalated:updated.rows[0].status==="escalated"});
 }catch(e){await client.query("ROLLBACK").catch(()=>{});console.error("support message failed",e.message);res.status(500).json({error:"Could not send your support message."});}
 finally{client.release();}
});
app.get("/api/admin/support",requireAuth,requireAdmin,requireAdminRoles("support"),async(_req,res)=>{
 try{const r=await pool.query("SELECT t.id,t.subject,t.category,t.priority,t.status,t.escalation_reason,t.created_at,t.updated_at,m.email FROM support_tickets t JOIN members m ON m.id=t.member_id WHERE t.status<>'resolved' ORDER BY CASE t.priority WHEN 'urgent' THEN 0 WHEN 'high' THEN 1 ELSE 2 END,t.updated_at DESC LIMIT 200");res.json({tickets:r.rows});}
 catch(e){res.status(500).json({error:"Could not load the owner support queue."});}
});
app.get("/api/admin/support/:id/messages",requireAuth,requireAdmin,requireAdminRoles("support"),async(req,res)=>{
 try{const r=await pool.query("SELECT sm.id,sm.sender_type,sm.body,sm.created_at,m.email FROM support_messages sm JOIN support_tickets t ON t.id=sm.ticket_id LEFT JOIN members m ON m.id=sm.sender_id WHERE sm.ticket_id=$1 ORDER BY sm.created_at",[req.params.id]);res.json({messages:r.rows});}
 catch(e){res.status(500).json({error:"Could not load support conversation."});}
});
app.post("/api/admin/support/:id/reply",requireAuth,requireAdmin,requireAdminRoles("support"),async(req,res)=>{
 const body=String(req.body?.message||"").trim();if(!body||body.length>4000)return res.status(400).json({error:"Reply must be 1–4000 characters."});
 try{const t=await pool.query("UPDATE support_tickets SET status='escalated',assigned_to=$1,updated_at=NOW() WHERE id=$2 AND status<>'resolved' RETURNING id",[req.member.id,req.params.id]);if(!t.rowCount)return res.status(404).json({error:"Open support case not found."});await pool.query("INSERT INTO support_messages(ticket_id,sender_type,sender_id,body) VALUES($1,'owner',$2,$3)",[req.params.id,req.member.id,body]);await pool.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES($1,'support.owner.replied',$2,'{}')",[req.member.id,req.params.id]);res.json({sent:true});}
 catch(e){res.status(500).json({error:"Could not send owner reply."});}
});
app.post("/api/admin/support/:id/resolve",requireAuth,requireAdmin,requireAdminRoles("support"),async(req,res)=>{
 try{const r=await pool.query("UPDATE support_tickets SET status='resolved',assigned_to=$1,updated_at=NOW() WHERE id=$2 AND status<>'resolved' RETURNING id",[req.member.id,req.params.id]);if(!r.rowCount)return res.status(404).json({error:"Open support case not found."});await pool.query("INSERT INTO audit_events(actor_id,action,target_id,details) VALUES($1,'support.owner.resolved',$2,'{}')",[req.member.id,req.params.id]);res.json({resolved:true});}
 catch(e){res.status(500).json({error:"Could not close support case."});}
});

app.get("/api/integrations/status",requireAuth,async(_req,res)=>{
 res.set("Cache-Control","no-store");
 // Keep authenticated and public readiness responses aligned. Never expose credentials.
 res.json(getIntegrationStatus());
});
app.use((_req,res)=>res.status(404).json({error:"Not found"}));
